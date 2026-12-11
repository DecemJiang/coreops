# CoreOps 常用命令
.PHONY: build test run

# 构建中心节点二进制
build:
	go build -o bin/coreops-server ./cmd/coreops-server

# 全量单元测试
test:
	go test ./...

# 本地启动中心节点（需先设置 COREOPS_DATABASE_URL）
run:
	go run ./cmd/coreops-server
