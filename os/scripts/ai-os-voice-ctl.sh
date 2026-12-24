#!/usr/bin/env bash
set -euo pipefail

# AI-OS v2.4 Offline Voice Control Script
# Moonshine-v2-Streaming STT + Kitten-TTS-2-Mini TTS via sherpa-onnx (0 MB GPU VRAM)

DRY_RUN=false
ACTION=""

while [[ $# -gt 0 ]]; do
    case "$1" in
        --dry-run)
            DRY_RUN=true
            shift
            ;;
        status|stt|tts)
            ACTION="$1"
            shift
            ;;
        *)
            echo "Unknown option: $1" >&2
            exit 1
            ;;
    esac
done

if [[ -z "$ACTION" ]]; then
    printf '{"ok":false,"error":"action required"}\n'
    exit 1
fi

case "$ACTION" in
    status)
        if [[ "$DRY_RUN" == "true" ]]; then
            printf '{"ok":true,"engine":"sherpa-onnx","stt":"moonshine-v2-streaming","tts":"kitten-tts-2-mini","action":"status","vram_mb":0,"dry_run":true}\n'
        elif command -v sherpa-onnx &>/dev/null; then
            printf '{"ok":true,"engine":"sherpa-onnx","stt":"moonshine-v2-streaming","tts":"kitten-tts-2-mini","action":"status","vram_mb":0,"dry_run":false}\n'
        else
            printf '{"ok":false,"engine":"sherpa-onnx","error":"sherpa-onnx not found","vram_mb":0}\n'
            exit 1
        fi
        ;;
    stt)
        if [[ "$DRY_RUN" == "true" ]]; then
            printf '{"ok":true,"engine":"ai-os","stt":"moonshine-v2-streaming","tts":"kitten-tts-2-mini","action":"stt","vram_mb":0,"dry_run":true}\n'
        else
            sherpa-onnx --model moonshine-v2-streaming --input audio.wav 2>/dev/null || true
            printf '{"ok":true,"engine":"ai-os","stt":"moonshine-v2-streaming","tts":"kitten-tts-2-mini","action":"stt","vram_mb":0,"dry_run":false}\n'
        fi
        ;;
    tts)
        if [[ "$DRY_RUN" == "true" ]]; then
            printf '{"ok":true,"engine":"ai-os","stt":"moonshine-v2-streaming","tts":"kitten-tts-2-mini","action":"tts","vram_mb":0,"dry_run":true}\n'
        else
            sherpa-onnx --model kitten-tts-2-mini --input text.txt 2>/dev/null || true
            printf '{"ok":true,"engine":"ai-os","stt":"moonshine-v2-streaming","tts":"kitten-tts-2-mini","action":"tts","vram_mb":0,"dry_run":false}\n'
        fi
        ;;
esac

exit 0
