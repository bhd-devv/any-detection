#!/bin/sh
# Файл із можливостями (setcap +ep) ядро відмовляється запускати, якщо
# контейнеру ці можливості не видано (bounding set) — тоді виконуємо копію
# без них: проксі працює, захоплення SYN вимикається з повідомленням у лозі.
bnd=$(awk '/^CapBnd:/ {print $2}' /proc/self/status)
need=$(( (1 << 13) | (1 << 10) )) # CAP_NET_RAW | CAP_NET_BIND_SERVICE
if [ -n "$bnd" ] && [ $(( 0x$bnd & need )) -eq "$need" ]; then
  exec /usr/local/bin/antidetect-proxy "$@"
fi
echo "WARN: container lacks NET_RAW/NET_BIND_SERVICE: starting without passive TCP SYN capture" >&2
exec /usr/local/bin/antidetect-proxy-nocap "$@"
