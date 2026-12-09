
FROM node:24-alpine AS frontend
WORKDIR /app/frontend
COPY frontend/package.json frontend/pnpm-lock.yaml ./
RUN npm install --global "$(node -p 'require("./package.json").packageManager')" \
    && pnpm install --frozen-lockfile
COPY frontend/ ./
RUN mkdir -p /app/internal/core/adminweb/dist
RUN pnpm run build
FROM golang:1.27.3-alpine AS backend
RUN apk add --no-cache gcc musl-dev
WORKDIR /app
COPY go.mod go.sum ./
COPY third_party/go-sqlite-shim/ ./third_party/go-sqlite-shim/
RUN go mod download
COPY . .
COPY --from=frontend /app/frontend/out ./internal/core/adminweb/dist
RUN CGO_ENABLED=1 go build -tags=quickjs -ldflags="-s -w" -o /app/bin/my-openwaf ./cmd/...
FROM alpine:3.21
RUN apk add --no-cache ca-certificates tzdata font-dejavu libwebp-dev
WORKDIR /app
COPY --from=backend /app/bin/my-openwaf /app/my-openwaf
RUN mkdir -p /app/data
ENV MY_OPENWAF_DB_DRIVER=sqlite \
    MY_OPENWAF_DSN=/app/data/waf.db \
    MY_OPENWAF_DATA=/app/data \
    MY_OPENWAF_ADMIN_BIND=:9443
EXPOSE 9443
VOLUME ["/app/data"]
ENTRYPOINT ["/app/my-openwaf"]
