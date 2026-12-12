FROM golang:1.27.4-alpine AS builder
WORKDIR /src
COPY go.mod go.sum* ./
COPY *.go ./
RUN go mod tidy && CGO_ENABLED=0 GOOS=linux go build -trimpath -ldflags="-s -w" -o /out/antidetect-proxy .

FROM alpine:3.21
RUN apk add --no-cache ca-certificates \
  && addgroup -S proxy && adduser -S -G proxy proxy
WORKDIR /app
COPY --from=builder /out/antidetect-proxy /usr/local/bin/antidetect-proxy
USER proxy
EXPOSE 8443 443
ENTRYPOINT ["/usr/local/bin/antidetect-proxy"]
