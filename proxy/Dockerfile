FROM golang:1.27.4-alpine AS builder
WORKDIR /src
COPY go.mod go.sum* ./
COPY *.go ./
RUN go mod tidy && CGO_ENABLED=0 GOOS=linux go build -trimpath -ldflags="-s -w" -o /out/antidetect-proxy .

FROM alpine:3.21
RUN apk add --no-cache ca-certificates libcap-utils su-exec \
  && addgroup -S proxy && adduser -S -G proxy proxy
WORKDIR /app
COPY --from=builder /out/antidetect-proxy /usr/local/bin/antidetect-proxy
COPY --from=builder /out/antidetect-proxy /usr/local/bin/antidetect-proxy-nocap
COPY entrypoint.sh /usr/local/bin/entrypoint.sh
# Процес працює не від root, тому `cap_add: [NET_RAW]` у compose сам по собі
# не дає йому прав на AF_PACKET: можливості треба видати файлу.
# cap_net_raw — пасивне захоплення TCP SYN (JA4T/TTL/WScale);
# cap_net_bind_service — щоб слухати 443 без root.
# Без цих можливостей у контейнері такий файл не запуститься (EPERM) —
# тоді entrypoint.sh виконує копію antidetect-proxy-nocap.
RUN setcap cap_net_raw,cap_net_bind_service+ep /usr/local/bin/antidetect-proxy \
  && chmod 0755 /usr/local/bin/entrypoint.sh
# Контейнер стартує від root лише для того, щоб прочитати acme.json Traefik
# (0600 root); entrypoint.sh одразу запускає проксі від користувача proxy
# через su-exec.
EXPOSE 8443 443
ENTRYPOINT ["/usr/local/bin/entrypoint.sh"]
