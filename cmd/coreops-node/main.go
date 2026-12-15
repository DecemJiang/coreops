// 文件名: main.go
// 描述: 控制节点进程入口，从环境变量加载配置并运行节点 Agent
// 作者: 江超欢
// 创建日期: 2026-12-11
package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"log"
	"os"
	"os/signal"
	"strconv"
	"syscall"

	"github.com/coreops/coreops/internal/nodeagent"
)

// main 加载节点配置，注册/重连中心直到收到退出信号
func main() {
	if err := run(os.Args[1:], os.Stdout); err != nil {
		log.Fatal(err)
	}
}

// run 解析命令行参数；--version 直接输出并返回，否则加载配置运行节点
func run(args []string, stdout io.Writer) error {
	fs := flag.NewFlagSet("coreops-node", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	showVersion := fs.Bool("version", false, "打印版本号并退出")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *showVersion {
		fmt.Fprintf(stdout, "coreops-node %s\n", nodeagent.Version)
		return nil
	}

	retentionDays, err := strconv.Atoi(getenv("COREOPS_BACKUP_RETENTION_DAYS", "7"))
	if err != nil || retentionDays < 1 {
		return fmt.Errorf("COREOPS_BACKUP_RETENTION_DAYS 必须为正整数")
	}
	cfg := nodeagent.Config{
		ServerURL:           os.Getenv("COREOPS_NODE_SERVER_URL"),
		Token:               os.Getenv("COREOPS_NODE_TOKEN"),
		CAFile:              os.Getenv("COREOPS_NODE_CA_FILE"),
		DataDir:             getenv("COREOPS_DATA_DIR", "./data"),
		NodeName:            getenv("COREOPS_NODE_NAME", hostname()),
		BackupRetentionDays: retentionDays,
	}
	if cfg.ServerURL == "" {
		return fmt.Errorf("COREOPS_NODE_SERVER_URL 不能为空")
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := nodeagent.Run(ctx, cfg); err != nil {
		return fmt.Errorf("节点退出: %w", err)
	}
	log.Printf("节点 %s 已停止", cfg.NodeName)
	return nil
}

// getenv 读取环境变量，未设置或为空时返回默认值
func getenv(key, def string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return def
}

// hostname 返回主机名，取不到时回退为固定名
func hostname() string {
	name, err := os.Hostname()
	if err != nil || name == "" {
		return "coreops-node"
	}
	return name
}
