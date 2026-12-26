#!/bin/sh
# Usage: scripts/pre-build.sh [--preflight] [--online] [Containerfile]
set -eu
case "$(uname -s)" in
    MINGW*|MSYS*|CYGWIN*) python=python ;;
    *) python=python3 ;;
esac
exec "$python" "$(dirname "$0")/validate.py" "$@"
