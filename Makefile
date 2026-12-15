# CoreOps 常用命令
.PHONY: build node test run

# 版本号，构建时通过 -ldflags 注入节点二进制
VERSION ?= dev

# 构建中心节点二进制
build:
	go build -o bin/coreops-server ./cmd/coreops-server

# 构建控制节点二进制（注入版本号）
node:
	go build -ldflags "-X github.com/coreops/coreops/internal/nodeagent.Version=$(VERSION)" -o bin/coreops-node ./cmd/coreops-node

# 全量单元测试
test:
	go test ./...

# 本地启动中心节点（需先设置 COREOPS_DATABASE_URL）
run:
	go run ./cmd/coreops-server
