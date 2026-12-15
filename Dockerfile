# 文件名: Dockerfile
# 描述: CoreOps 多阶段构建：前端产物 + 中心/节点二进制，最终镜像默认运行中心节点
# 作者: 江超欢
# 创建日期: 2026-12-11

# 前端构建：Node 产出静态文件
FROM node:22-alpine AS web
WORKDIR /src/web
COPY web/package.json web/package-lock.json ./
RUN npm ci
COPY web/ ./
RUN npm run build

# Go 构建：中心与控制节点共用同一镜像
FROM golang:1.27-alpine AS build
ARG VERSION=dev
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . ./
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /out/coreops-server ./cmd/coreops-server \
 && CGO_ENABLED=0 go build -trimpath -ldflags="-s -w -X github.com/coreops/coreops/internal/nodeagent.Version=${VERSION}" -o /out/coreops-node ./cmd/coreops-node

# 运行镜像：默认启动中心；控制节点用 --entrypoint /usr/local/bin/coreops-node 启动
FROM alpine:3.20
RUN apk add --no-cache ca-certificates tzdata
WORKDIR /app
COPY --from=build /out/coreops-server /usr/local/bin/coreops-server
COPY --from=build /out/coreops-node /usr/local/bin/coreops-node
COPY --from=web /src/web/dist /app/web
ENV COREOPS_WEB_DIR=/app/web \
    COREOPS_DATA_DIR=/data \
    COREOPS_LISTEN=:8443
EXPOSE 8443
ENTRYPOINT ["/usr/local/bin/coreops-server"]
