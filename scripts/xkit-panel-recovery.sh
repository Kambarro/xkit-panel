#!/bin/sh
# Installed by a verified panel build; the independent worker never needs the
# primary panel executable or its HTTP API. Run --help for recovery options.
set -eu
ROOT=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
exec python3 "$ROOT/update_worker.py" recover "$@"

