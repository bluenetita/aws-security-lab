#!/bin/sh
# Laboratory wrapper only. No native systemd backend is installed or called.
set -eu
if [ "$#" -ne 4 ] || [ "$1" != "--fixture" ] || [ "$3" != "--output" ]; then
    echo 'usage: offline.sh --fixture FILE --output NEW_PRIVATE_DIRECTORY' >&2
    exit 2
fi
script_dir=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
exec python3 -B "$script_dir/harness.py" --fixture "$2" --output "$4"
