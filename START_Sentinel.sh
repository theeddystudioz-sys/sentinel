#!/usr/bin/env bash
# Launch the Sentinel local web console on Linux / macOS (Kali Linux included).
set -e
cd "$(dirname "$0")"

if ! command -v python3 >/dev/null 2>&1; then
  echo "Python 3.10+ is required to run Sentinel."
  exit 1
fi

if ! python3 -c 'import sys; sys.exit(0 if sys.version_info >= (3, 10) else 1)'; then
  echo "Python 3.10+ is required (found: $(python3 --version 2>&1))."
  exit 1
fi

echo "Starting Sentinel web console..."
exec python3 run.py ui "$@"
