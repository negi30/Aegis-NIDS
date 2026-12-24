#!/bin/bash
# Real attack tools against the detector, inside a private Docker network.
#   tests/lab/run.sh record benign  -> normal.pcap     (normal traffic only)
#   tests/lab/run.sh record attacks -> attacks.pcap
#   tests/lab/run.sh live attacks   -> attacks.jsonl   (the real sniffer's events)
set -eu
mode=$1; traffic=$2; name=${3:-$traffic}; secs=45
repo=$(cd "$(dirname "$0")/../.." && pwd)
out=${LAB_OUT:-$repo/data/lab}; mkdir -p "$out"; rm -f "$out/$name.log"
net=aegis-lab-$name; img=aegis-lab
sub=10.231.$(( $(cksum <<<"$name" | cut -d' ' -f1) % 250 ))
docker build -q -t $img -f "$repo/tests/lab/Dockerfile" "$repo" >/dev/null
docker network create --internal --subnet $sub.0/24 "$net" >/dev/null
trap 'docker ps -q --filter network=$net | xargs docker kill >/dev/null 2>&1 || true; docker network rm $net >/dev/null' EXIT
box() { ip=$1; shift; docker run -d --rm --network "$net" --ip $sub.$ip -v "$repo":/app:ro -w /app -e PYTHONDONTWRITEBYTECODE=1 "$@" >/dev/null; }

box 2 --name "$net-victim" --network-alias victim --cap-add NET_ADMIN -v "$out":/out $img bash tests/lab/victim.sh "$mode" $secs "$name"
sleep 6
box 10 $img bash tests/lab/benign.sh 32
if [ "$traffic" = attacks ]; then
  box 21 $img nmap -sS -Pn -n -p1-1000 victim
  box 22 $img nmap -sT -Pn -n -p1-1000 victim
  box 23 $img bash -c 'seq 40 | xargs -P 8 -I{} sh -c "sshpass -p bad{} ssh -o StrictHostKeyChecking=no -o PreferredAuthentications=password lab@victim true || true"'
  box 24 $img python tests/lab/slow_http.py
  box 25 $img bash -c 'seq 400 | xargs -P 20 -I{} curl -s "victim/4?{}" -o /dev/null'
  sleep 20
  box 26 $img timeout 5 hping3 -q -S -p 80 -i u1000 victim
fi
docker wait "$net-victim" >/dev/null
