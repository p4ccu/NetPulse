# syntax=docker/dockerfile:1
# =====================================================================
# NetPulse —— 单镜像（Vue 前端 + Go 后端 + 网络排障工具链）
# 多阶段：frontend(node 构建 dist) → backend(golang embed 编译) → runtime(alpine)
# 构建：./build-and-push.sh        本地调试：docker build -t netpulse:dev .
# =====================================================================
ARG NODE_IMAGE=node:22.14.0-alpine
ARG GO_IMAGE=golang:1.23.4-alpine
ARG RUNTIME_IMAGE=alpine:3.21.1

# ----- 阶段 1：前端构建（vite outDir: ../backend/web/dist → /src/backend/web/dist）-----
FROM ${NODE_IMAGE} AS frontend
WORKDIR /src/frontend
ARG NPM_REGISTRY=https://registry.npmmirror.com
COPY frontend/package.json frontend/package-lock.json ./
RUN --mount=type=cache,target=/root/.npm \
    npm ci --no-audit --no-fund --registry="${NPM_REGISTRY}"
COPY frontend/ ./
RUN npm run build

# ----- 阶段 2：Go 编译（embed 前端产物到单二进制）-----
FROM ${GO_IMAGE} AS backend
WORKDIR /src/backend
ARG APP_VERSION=dev
ARG GOPROXY=https://goproxy.cn,direct
ENV GOPROXY=${GOPROXY} \
    CGO_ENABLED=0 \
    GOOS=linux
COPY backend/go.mod backend/go.sum ./
RUN --mount=type=cache,target=/go/pkg/mod go mod download
COPY backend/ ./
COPY --from=frontend /src/backend/web/dist ./web/dist
RUN --mount=type=cache,target=/go/pkg/mod \
    --mount=type=cache,target=/root/.cache/go-build \
    go build -trimpath -ldflags="-s -w -X main.version=${APP_VERSION}" -o /out/netpulse ./cmd/server

# ----- 阶段 3：运行镜像（排障工具链 + 非 root 运行）-----
FROM ${RUNTIME_IMAGE}
ARG APP_VERSION=dev
ARG APK_MIRROR=mirrors.tuna.tsinghua.edu.cn
LABEL org.opencontainers.image.title="netpulse" \
      org.opencontainers.image.description="自托管家庭网络监控与自动诊断工具（OpenClash/Mihomo 深度对接）" \
      org.opencontainers.image.version="${APP_VERSION}" \
      org.opencontainers.image.source="https://github.com/llllalex/NetPulse" \
      org.opencontainers.image.revision="${APP_VERSION}"

ENV TZ=Asia/Shanghai \
    APP_PORT=10090 \
    DATA_DIR=/app/data \
    APP_DIRS="/app/data" \
    APP_VERSION=${APP_VERSION}

# 诊断阶段依赖：tcpdump（抓包）/ iproute2 / bind-tools / iputils（ping）/ openssh-client / tzdata
# 说明：tcpdump 通过文件 capability 获取 NET_RAW/NET_ADMIN；iputils ping 依赖 setuid。
RUN set -eux; \
    if [ -n "${APK_MIRROR}" ]; then \
      sed -i "s#dl-cdn.alpinelinux.org#${APK_MIRROR}#g" /etc/apk/repositories; \
    fi; \
    apk add --no-cache \
      tcpdump \
      iproute2 \
      bind-tools \
      iputils \
      openssh-client \
      ca-certificates \
      tzdata \
      su-exec \
      libcap; \
    setcap cap_net_raw,cap_net_admin+ep /usr/bin/tcpdump

COPY --from=backend /out/netpulse /usr/local/bin/netpulse
COPY --chmod=0755 scripts/entrypoint.sh /entrypoint.sh
RUN sed -i 's/\r$//' /entrypoint.sh \
 && mkdir -p /app/data \
 && chown -R 1000:1000 /app

WORKDIR /app
VOLUME ["/app/data"]
EXPOSE 10090

HEALTHCHECK --interval=30s --timeout=5s --start-period=15s --retries=3 \
    CMD ["/usr/local/bin/netpulse", "--healthcheck"]

ENTRYPOINT ["/entrypoint.sh"]
CMD ["/usr/local/bin/netpulse"]
