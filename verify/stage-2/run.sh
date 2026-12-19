#!/usr/bin/env bash
# Usage: run.sh up [stage-2 folder] [stage-1 folder]  build; start verify2-a (18181), verify2-b
#                                  (18182) and verify2-s1, the stage-1 service (18183)
#        run.sh test [pytest args] | down
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
py=${PY:-python3}      # needs httpx, pytest; test_dashboard.py needs playwright
case "$1" in
  up)
    docker build --no-cache -t verify2-exposure "${2:-$here/../../stage-2}"
    docker build -t verify2-exposure-s1 "${3:-$here/../../stage-1}"
    for trio in verify2-a:18181:verify2-exposure verify2-b:18182:verify2-exposure verify2-s1:18183:verify2-exposure-s1; do
      IFS=: read -r name port image <<<"$trio"
      docker run -d --name "$name" --cpus 2 --memory 3g -e PORT=9137 -p "127.0.0.1:$port:9137" "$image" >/dev/null
    done
    cd "$here/.." && "$py" -B -c 'from common import *
for p in (18181, 18182, 18183): print(wait_healthy(f"http://127.0.0.1:{p}"))';;
  test)
    shift; cd "$here" && "$py" -B -m pytest -p no:cacheprovider -q "$@";;
  down)
    docker rm -f verify2-a verify2-b verify2-s1;;
esac
