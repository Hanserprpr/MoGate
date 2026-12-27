# Build at the repository root with docker build -f deploy/Dockerfile -t mogate .
# Run with -p 127.0.0.1:9443:9443 -p 8080:8080 --memory=512m --cpus=2
# and -v mogate-data:/var/lib/mogate. Change the initial password at https://127.0.0.1:9443.
FROM node:24-alpine AS console
WORKDIR /src/web
COPY web/package.json web/package-lock.json ./
RUN npm ci --no-audit --no-fund
COPY web/ ./
COPY internal/visitor/assets/ /src/internal/visitor/assets/
RUN npm run build

FROM golang:1.26-alpine AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY cmd/ cmd/
COPY internal/ internal/
COPY --from=console /src/web/dist web/dist
ENV CGO_ENABLED=0
RUN go generate ./cmd/mogate && go test -tags embed_ui ./cmd/mogate && \
    go build -trimpath -tags embed_ui -ldflags="-s -w" -o /out/mogate ./cmd/mogate

FROM alpine:3.23
RUN addgroup -S -g 10001 mogate && adduser -S -D -H -G mogate -u 10001 mogate && \
    mkdir -p /var/lib/mogate && chown mogate:mogate /var/lib/mogate && \
    chmod 0700 /var/lib/mogate
COPY --from=build /out/mogate /usr/local/bin/mogate
WORKDIR /var/lib/mogate
ENV GOMEMLIMIT=384MiB GOMAXPROCS=2
USER 10001:10001
EXPOSE 8080 9443
STOPSIGNAL SIGTERM
ENTRYPOINT ["/usr/local/bin/mogate"]
CMD ["-admin-addr", ":9443", "-admin-tls-self-signed", "-data-dir", "/var/lib/mogate"]
