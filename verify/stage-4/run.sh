#!/usr/bin/env bash
# Usage: run.sh up [stage-4 folder]  build stage-4 (--no-cache) and stages 3, 2, 1; start verify4-a
#                                    (18401), verify4-b (18402), verify4-s3/s2/s1 (18403-18405)
#        run.sh test [pytest args] | down
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
root="$here/../.."
py=${PY:-python3}      # needs httpx, pytest; test_dashboard4.py needs playwright
case "$1" in
  up)
    docker build --no-cache -t verify4-exposure "${2:-$root/stage-4}"
    for n in 3 2 1; do docker build -q -t "verify4-exposure-s$n" "$root/stage-$n"; done
    for t in a:18401:verify4-exposure b:18402:verify4-exposure s3:18403:verify4-exposure-s3 \
             s2:18404:verify4-exposure-s2 s1:18405:verify4-exposure-s1; do
      IFS=: read -r name port image <<<"$t"
      docker run -d --name "verify4-$name" --cpus 2 --memory 3g -e PORT=9137 -p "127.0.0.1:$port:9137" "$image" >/dev/null
    done
    cd "$here" && "$py" -B -c 'from model4 import *
for p in range(18401, 18406): print(p, wait_healthy(f"http://127.0.0.1:{p}"))';;
  test)
    shift; cd "$here" && "$py" -B -m pytest -p no:cacheprovider -q "$@";;
  down)
    docker rm -f verify4-a verify4-b verify4-s3 verify4-s2 verify4-s1;;
esac
