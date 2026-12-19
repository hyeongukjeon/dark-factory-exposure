#!/usr/bin/env bash
# Usage: run.sh up <stage folder>   build and start verify-a (18081) and verify-b (18082)
#        run.sh test [pytest args]  run the checks
#        run.sh down                remove the two containers this script started
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
py=${PY:-python3}      # needs httpx and pytest
case "$1" in
  up)
    docker build --no-cache -t verify-exposure "$2"
    for pair in verify-a:18081 verify-b:18082; do
      name=${pair%:*}; port=${pair#*:}
      docker run -d --name "$name" --cpus 2 --memory 3g -e PORT=9137 -p "127.0.0.1:$port:9137" verify-exposure >/dev/null
    done
    cd "$here" && "$py" -B -c 'from common import *; print(wait_healthy(URL), wait_healthy(URL2))';;
  test)
    shift; cd "$here" && "$py" -B -m pytest -p no:cacheprovider -q "$@";;
  down)
    docker rm -f verify-a verify-b;;
esac
