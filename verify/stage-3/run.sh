#!/usr/bin/env bash
# Usage: run.sh up      build stage-3, stage-2 and stage-1; start verify3-a (18301),
#                       verify3-b (18302), verify3-s2 (18303) and verify3-s1 (18304)
#        run.sh test [pytest args] | down
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
py=${PY:-python3}      # needs httpx, pytest; test_dashboard3.py needs playwright
case "$1" in
  up)
    docker build --no-cache -t verify3-exposure "$here/../../stage-3"
    docker build -t verify3-exposure-s2 "$here/../../stage-2"
    docker build -t verify3-exposure-s1 "$here/../../stage-1"
    for trio in a:18301:verify3-exposure b:18302:verify3-exposure s2:18303:verify3-exposure-s2 s1:18304:verify3-exposure-s1; do
      IFS=: read -r name port image <<<"$trio"
      docker run -d --name "verify3-$name" --cpus 2 --memory 3g -e PORT=9137 -p "127.0.0.1:$port:9137" "$image" >/dev/null
    done
    cd "$here" && "$py" -B -c 'from model3 import *
for p in (18301, 18302, 18303, 18304): print(wait_healthy(f"http://127.0.0.1:{p}"))';;
  test)
    shift; cd "$here" && "$py" -B -m pytest -p no:cacheprovider -q "$@";;
  down)
    docker rm -f verify3-a verify3-b verify3-s2 verify3-s1;;
esac
