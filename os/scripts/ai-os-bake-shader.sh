#!/usr/bin/env bash
set -euo pipefail
if [[ $# -ne 2 || ! -f "$1" ]]; then echo "usage: $0 SOURCE.frag OUTPUT.qsb" >&2; exit 2; fi
source_file="$1"
output_file="$2"
qsb=""
for candidate in /usr/lib64/qt6/bin/qsb /usr/lib64/qt6/bin/qsb-qt6; do
    if [[ -x "$candidate" ]]; then qsb="$candidate"; break; fi
done
if [[ -z "$qsb" ]]; then qsb="$(command -v qsb-qt6 || command -v qsb || true)"; fi
if [[ -z "$qsb" || ! -x "$qsb" ]]; then echo "Qt Shader Baker (qsb) missing" >&2; exit 1; fi
temp_file="$(mktemp "$output_file.tmp.XXXXXX")"
trap 'rm -f -- "$temp_file"' EXIT
"$qsb" --glsl "330,300 es" -o "$temp_file" "$source_file"
[[ -s "$temp_file" ]] || { echo "Shader output missing or empty" >&2; exit 1; }
mv -f -- "$temp_file" "$output_file"
trap - EXIT
