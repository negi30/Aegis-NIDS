# Web, SSH and DNS server, 10 ms away from the other containers.
tc qdisc add dev eth0 root netem delay 10ms 3ms
/usr/sbin/sshd -o MaxStartups=100
dnsmasq --address=/lab.test/10.9.9.9
mkdir -p /w
for kb in 1 4 20 80 300 3000; do head -c ${kb}000 /dev/urandom > /w/$kb; done
python -m http.server 80 -d /w >/dev/null 2>&1 &
if [ "$1" = record ]; then
  timeout "$2" tcpdump -q -i eth0 -s 100 -w "/out/$3.pcap" 2>/out/$3.log
else
  python -m tests.lab.live "$2" "/out/$3.jsonl" >/out/$3.log 2>&1
fi
