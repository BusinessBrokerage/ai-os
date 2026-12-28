# Optional offline voice worker (P1-6 candidate)

This is an experimental private stdio worker, **not** a shipped daemon. The
existing roadmap design decision and installer exclusion remain in force.
Neither the voice service nor push-to-talk may be enabled from this prototype.

The adapter requests CPU execution with two threads per engine, loads both models
once and produces a bounded pull queue of text clauses. It accepts explicit
16 kHz mono little-endian PCM16 audio via base64. A simple RMS energy gate can
clear queued clauses before offline transcription; the output is untrusted
external text, not an authorized intent. This is not streaming STT, learned VAD,
barge-in during native synthesis or playback drain. No microphone or speaker
is opened and this process never downloads models. CPU provider selection is
configuration, not measured VRAM usage.

Candidate local assets (not pinned or approved for release):

- `moonshine-v2/{encoder_model.ort,decoder_model_merged.ort,tokens.txt}`
- `kitten-mini-en-v0_8/{model.onnx,voices.bin,tokens.txt,espeak-ng-data/}`

Kitten Mini v0.8 is a separate experimental model, not an assertion that the
planned Kitten-TTS-2-Mini is compatible. See the upstream
[Moonshine v2 example](https://github.com/k2-fsa/sherpa-onnx/blob/master/python-api-examples/offline-moonshine-decode-files-v2.py)
and [Kitten Mini v0.8 instructions](https://k2-fsa.github.io/sherpa/onnx/tts/all/English/kitten-mini-en-v0_8.html).
Only an explicitly supplied local model root with trusted artifacts should be
used. Missing assets or runtime initialization errors exit nonzero. No actual
native runtime or model has been verified here.

Future isolated Linux acceptance: ADR and approved, digest-pinned models/runtime;
install and service lifecycle; actual VAD, asynchronous cancellation and playback
drain; authenticated input/taint propagation; repeated first-audio/interruption
latency measurements with timestamps, CPU/RAM/VRAM and gaming-yield observations.
No runtime or timing evidence is inferred from fake-backend tests.
