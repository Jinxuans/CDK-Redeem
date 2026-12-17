# syntax=docker/dockerfile:1
FROM golang:1.26-alpine AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
ARG TARGETARCH
RUN CGO_ENABLED=0 GOOS=linux GOARCH=${TARGETARCH} go build -trimpath -ldflags="-s -w" -o /out/cdk . \
 && CGO_ENABLED=0 GOOS=linux GOARCH=${TARGETARCH} go build -trimpath -ldflags="-s -w" -o /out/example_tier.bin ./plugins/example_tier

FROM alpine:3.20
# python3 仅用于 kiro.py 示例插件；不需要可删（并删除 plugins/kiro.py）
RUN apk add --no-cache python3 ca-certificates \
 && adduser -D -u 10001 app && mkdir -p /data /app/plugins && chown app /data
WORKDIR /app
COPY --from=build /out/cdk /app/cdk
COPY --from=build /out/example_tier.bin /app/plugins/example_tier.bin
COPY plugins/kiro.py /app/plugins/kiro.py
COPY templates/ /app/templates/
RUN chmod +x /app/plugins/kiro.py
USER app
ENV PORT=8080 DB_PATH=/data/data.db TEMPLATE_DIR=/app/templates PLUGIN_DIR=/app/plugins
VOLUME /data
EXPOSE 8080
HEALTHCHECK --interval=30s --timeout=3s CMD wget -qO- http://127.0.0.1:8080/healthz || exit 1
CMD ["/app/cdk"]
