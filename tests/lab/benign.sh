# Ordinary mixed use: browsing, downloads, DNS lookups, an occasional SSH login.
get() { curl -s "$@" -o /dev/null; }
end=$((SECONDS + $1)); i=0
while [ $SECONDS -lt $end ]; do
  i=$((i + 1))
  get victim/$(shuf -n1 -e 1 4 20 80 300) &
  get victim/$(shuf -n1 -e 1 4 20) -o /dev/null victim/$(shuf -n1 -e 1 4 20 80)
  dig +short @victim h$RANDOM.lab.test >/dev/null
  [ $((i % 10)) = 0 ] && get victim/3000
  [ $((i % 15)) = 5 ] && sshpass -p labpass ssh -o StrictHostKeyChecking=no lab@victim "ls -la /etc; sleep 1; uptime" >/dev/null 2>&1
  sleep 0.$((RANDOM % 6 + 1))
done
wait
