#!/bin/sh
set -eu
exec sh "$(dirname "$0")/pre-build.sh" "$@"
