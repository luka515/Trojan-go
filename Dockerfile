FROM golang:1.27-alpine AS builder
WORKDIR /src

RUN apk add --no-cache git make wget ca-certificates

COPY . .
RUN go mod tidy && \
    make && \
    wget -q https://github.com/v2fly/domain-list-community/raw/release/dlc.dat -O build/geosite.dat && \
    wget -q https://github.com/v2fly/geoip/raw/release/geoip.dat -O build/geoip.dat && \
    wget -q https://github.com/v2fly/geoip/raw/release/geoip-only-cn-private.dat -O build/geoip-only-cn-private.dat

FROM alpine:3.21
WORKDIR /
RUN apk add --no-cache tzdata ca-certificates
COPY --from=builder /src/build/ /usr/local/bin/
COPY --from=builder /src/example/server-optimized.json /etc/trojan-go/config.json

ENTRYPOINT ["/usr/local/bin/trojan-go", "-config"]
CMD ["/etc/trojan-go/config.json"]
