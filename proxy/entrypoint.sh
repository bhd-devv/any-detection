#!/bin/sh
set -e

# Сертифікат Traefik/Coolify: acme.json має права 0600 root, тому, поки ми ще
# root, копіюємо його у файл, доступний лише користувачу proxy, і оновлюємо
# копію кожні 5 хвилин (Traefik поновлює сертифікат за 30 днів до кінця).
# Сам проксі приймає з'єднання вже без root.
RUNAS=""
if [ "$(id -u)" = "0" ]; then
  RUNAS="su-exec proxy"
  if [ -n "$TLS_ACME_SOURCE" ]; then
    mkdir -p /run/acme
    chown proxy:proxy /run/acme
    chmod 0700 /run/acme
    sync_acme() {
      if [ -r "$TLS_ACME_SOURCE" ] && ! cmp -s "$TLS_ACME_SOURCE" /run/acme/acme.json 2>/dev/null; then
        cp "$TLS_ACME_SOURCE" /run/acme/acme.json.tmp
        chown proxy:proxy /run/acme/acme.json.tmp
        chmod 0600 /run/acme/acme.json.tmp
        mv -f /run/acme/acme.json.tmp /run/acme/acme.json
      fi
    }
    if [ -r "$TLS_ACME_SOURCE" ]; then
      sync_acme
    else
      echo "WARN: $TLS_ACME_SOURCE not found: is the Coolify proxy directory mounted? Using self-signed until it appears" >&2
    fi
    ( while sleep 300; do sync_acme || true; done ) &
    export TLS_ACME_JSON=/run/acme/acme.json
  fi
fi

# Файл із можливостями (setcap +ep) ядро відмовляється запускати, якщо
# контейнеру ці можливості не видано (bounding set) — тоді виконуємо копію
# без них: проксі працює, захоплення SYN вимикається з повідомленням у лозі.
bnd=$(awk '/^CapBnd:/ {print $2}' /proc/self/status)
need=$(( (1 << 13) | (1 << 10) )) # CAP_NET_RAW | CAP_NET_BIND_SERVICE
if [ -n "$bnd" ] && [ $(( 0x$bnd & need )) -eq "$need" ]; then
  exec $RUNAS /usr/local/bin/antidetect-proxy "$@"
fi
echo "WARN: container lacks NET_RAW/NET_BIND_SERVICE: starting without passive TCP SYN capture" >&2
exec $RUNAS /usr/local/bin/antidetect-proxy-nocap "$@"
