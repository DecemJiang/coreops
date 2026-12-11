// 文件名: recorder.go
// 描述: asciicast v2 录制器，把终端输出/输入事件逐行写成 JSON
// 作者: 江超欢
// 创建日期: 2026-12-11
package recording

import (
	"encoding/json"
	"fmt"
	"io"
	"sync"
	"time"
)

// Recorder 把终端事件写成 asciicast v2；同一会话的输出与输入来自不同协程，需串行写
type Recorder struct {
	w     io.Writer
	start time.Time

	mu  sync.Mutex
	err error
}

// New 写 asciicast v2 头部并返回录制器；头部写失败会保留错误，由后续 Output/Close 返回
func New(w io.Writer, cols, rows uint16, startedAt time.Time) *Recorder {
	r := &Recorder{w: w, start: startedAt}
	header := map[string]any{
		"version":   2,
		"width":     cols,
		"height":    rows,
		"timestamp": startedAt.Unix(),
		"env":       map[string]string{"SHELL": "/bin/sh", "TERM": "xterm-256color"},
	}
	r.err = r.writeLine(header)
	return r
}

// Output 记录一段终端输出
func (r *Recorder) Output(b []byte) error {
	return r.event("o", b)
}

// Input 记录一段终端输入
func (r *Recorder) Input(b []byte) error {
	return r.event("i", b)
}

// Close 结束录制；asciicast v2 无需尾帧，这里只返回已发生的写入错误
func (r *Recorder) Close() error {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.err
}

// event 写一条 [elapsed, kind, data] 事件行
func (r *Recorder) event(kind string, b []byte) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.err != nil {
		return r.err
	}
	elapsed := time.Since(r.start).Seconds()
	// 用 encoding/json 编码切片，保证 data 内的引号与换行被正确转义
	r.err = r.writeLine([]any{elapsed, kind, string(b)})
	return r.err
}

// writeLine 编码一行 JSON 并补换行；调用方需持有 mu（New 阶段尚未暴露，安全）
func (r *Recorder) writeLine(v any) error {
	line, err := json.Marshal(v)
	if err != nil {
		return fmt.Errorf("编码 asciicast 行: %w", err)
	}
	line = append(line, '\n')
	if _, err := r.w.Write(line); err != nil {
		return fmt.Errorf("写入 asciicast: %w", err)
	}
	return nil
}
