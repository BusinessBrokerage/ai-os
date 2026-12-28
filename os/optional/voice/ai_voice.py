"""Opt-in offline voice experiment, intentionally not installed as a service.

Private stdio transport only. No microphone, playback, network, authorization,
model download, or proof of zero VRAM. Requests are serial: cancellation drops
unsynthesized clauses, not an already running native call or external playback.
"""
import argparse
import array
import base64
import binascii
import json
import math
from pathlib import Path
import sys

MAX_CLAUSES = 8
MAX_CLAUSE_CHARS = 250
INPUT_RATE = 16000
MAX_INPUT_BYTES = INPUT_RATE * 2 * 8
MAX_OUTPUT_SECONDS = 30
MAX_LINE = 360000


def pcm_bytes(samples):
    values = array.array('h', (int(max(-1.0, min(1.0, float(x))) * 32767) for x in samples))
    if sys.byteorder != 'little':
        values.byteswap()
    return values.tobytes()


def decode_pcm(encoded):
    if not isinstance(encoded, str) or len(encoded) > (MAX_INPUT_BYTES + 2) // 3 * 4:
        raise ValueError('invalid audio')
    raw = base64.b64decode(encoded, validate=True)
    if not raw or len(raw) > MAX_INPUT_BYTES or len(raw) % 2:
        raise ValueError('invalid audio')
    values = array.array('h')
    values.frombytes(raw)
    if sys.byteorder != 'little':
        values.byteswap()
    return values


class SherpaBackend:
    def __init__(self, root):
        root = Path(root).resolve(strict=True)

        def asset(relative, directory=False):
            path = (root / relative).resolve(strict=True)
            if not path.is_relative_to(root) or not (path.is_dir() if directory else path.is_file()):
                raise ValueError('missing or out-of-root model asset')
            return str(path)

        # Explicit local assets. Candidate Kitten v0.8 is not the proposed Mini 2.
        encoder = asset('moonshine-v2/encoder_model.ort')
        decoder = asset('moonshine-v2/decoder_model_merged.ort')
        stt_tokens = asset('moonshine-v2/tokens.txt')
        model = asset('kitten-mini-en-v0_8/model.onnx')
        voices = asset('kitten-mini-en-v0_8/voices.bin')
        tts_tokens = asset('kitten-mini-en-v0_8/tokens.txt')
        data = asset('kitten-mini-en-v0_8/espeak-ng-data', directory=True)
        import sherpa_onnx
        self.recognizer = sherpa_onnx.OfflineRecognizer.from_moonshine_v2(
            encoder=encoder, decoder=decoder, tokens=stt_tokens,
            num_threads=2, provider='cpu', debug=False,
        )
        config = sherpa_onnx.OfflineTtsConfig(model=sherpa_onnx.OfflineTtsModelConfig(
            kitten=sherpa_onnx.OfflineTtsKittenModelConfig(
                model=model, voices=voices, tokens=tts_tokens, data_dir=data),
            num_threads=2, provider='cpu', debug=False,
        ))
        if not config.validate():
            raise ValueError('invalid TTS config')
        self.tts = sherpa_onnx.OfflineTts(config)

    def transcribe(self, samples):
        import numpy as np
        stream = self.recognizer.create_stream()
        stream.accept_waveform(INPUT_RATE, np.asarray(samples, dtype=np.float32) / 32768.0)
        self.recognizer.decode_stream(stream)
        return stream.result.text

    def synthesize(self, text):
        result = self.tts.generate(text=text, sid=0, speed=1.0)
        return result.sample_rate, result.samples


class VoiceWorker:
    def __init__(self, backend):
        self.backend = backend
        self.queue = []

    def handle(self, request):
        try:
            if not isinstance(request, dict):
                raise ValueError('invalid request')
            action = request.get('action')
            expected = {'status': set(), 'enqueue': {'clauses'}, 'next': set(), 'cancel': set(), 'speech': {'pcm16_b64'}}
            if not isinstance(action, str) or action not in expected or set(request) != expected[action] | {'action'}:
                raise ValueError('invalid action or fields')
            if action == 'status':
                return {'ok': True, 'ready': True, 'provider': 'cpu', 'mic_active': False, 'vram_mb': None, 'queued': len(self.queue)}
            if action == 'enqueue':
                clauses = request['clauses']
                if not isinstance(clauses, list) or not clauses or len(clauses) + len(self.queue) > MAX_CLAUSES or any(not isinstance(x, str) or not x.strip() or len(x) > MAX_CLAUSE_CHARS for x in clauses):
                    raise ValueError('invalid clauses')
                self.queue.extend(clauses)
                return {'ok': True, 'queued': len(self.queue)}
            if action == 'cancel':
                dropped = len(self.queue)
                self.queue.clear()
                return {'ok': True, 'dropped': dropped, 'inflight_cancelled': False}
            if action == 'speech':
                samples = decode_pcm(request['pcm16_b64'])
                rms = math.sqrt(sum(x * x for x in samples) / len(samples))
                if rms < 300:  # Prototype energy gate, not a learned VAD.
                    return {'ok': True, 'speech': False, 'queued': len(self.queue)}
                self.queue.clear()
                text = self.backend.transcribe(samples)
                if not isinstance(text, str) or len(text) > 4000:
                    raise ValueError('invalid transcript')
                return {'ok': True, 'speech': True, 'text': text, 'trust': 'TAINTED_EXTERNAL', 'queued': 0}
            if not self.queue:
                return {'ok': True, 'empty': True}
            rate, samples = self.backend.synthesize(self.queue.pop(0))
            if not isinstance(rate, int) or not 8000 <= rate <= 48000 or not 0 < len(samples) <= rate * MAX_OUTPUT_SECONDS or not all(math.isfinite(x) for x in samples):
                raise ValueError('invalid synthesized audio')
            return {'ok': True, 'sample_rate': rate, 'pcm16_b64': base64.b64encode(pcm_bytes(samples)).decode('ascii'), 'queued': len(self.queue)}
        except (ValueError, TypeError, binascii.Error):
            return {'ok': False, 'error': 'invalid request or result'}
        except Exception:
            self.queue.clear()
            return {'ok': False, 'error': 'voice backend failed'}


def serve(worker, stream, out):
    while True:
        line = stream.readline(MAX_LINE + 1)
        if not line:
            return 0
        if len(line) > MAX_LINE:
            print(json.dumps({'ok': False, 'error': 'request too large'}), file=out, flush=True)
            return 2
        try:
            request = json.loads(line)
            result = worker.handle(request)
        except (ValueError, RecursionError):
            result = {'ok': False, 'error': 'invalid JSON'}
        print(json.dumps(result), file=out, flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--model-root', required=True)
    args = parser.parse_args()
    try:
        worker = VoiceWorker(SherpaBackend(args.model_root))
    except Exception:
        print(json.dumps({'ok': False, 'ready': False, 'error': 'offline voice initialization failed', 'vram_mb': None}), flush=True)
        return 1
    return serve(worker, sys.stdin.buffer, sys.stdout)


if __name__ == '__main__':
    raise SystemExit(main())
