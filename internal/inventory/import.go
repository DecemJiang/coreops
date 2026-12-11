// 文件名: import.go
// 描述: 主机 CSV 导入解析，固定表头 name,address,port,os,node,domain,tags
// 作者: 江超欢
// 创建日期: 2026-12-11
package inventory

import (
	"encoding/csv"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"
)

// hostCSVHeader 是主机导入文件固定的表头
var hostCSVHeader = []string{"name", "address", "port", "os", "node", "domain", "tags"}

// HostRow 一行待导入主机；Line 为 CSV 中的 1-based 行号
type HostRow struct {
	Line       int
	Name       string
	Address    string
	Port       int
	OS         string
	NodeName   string
	DomainName string
	Tags       map[string]string
}

// ImportError 单行导入或解析错误，Line 为 1-based 行号
type ImportError struct {
	Line    int    `json:"line"`
	Message string `json:"message"`
}

// Error 实现 error，输出带行号的错误文本
func (e ImportError) Error() string {
	return fmt.Sprintf("第 %d 行: %s", e.Line, e.Message)
}

// ImportErrors 行级错误集合；解析器保留有效行，用它携带坏行错误
type ImportErrors []ImportError

// Error 汇总全部行级错误
func (e ImportErrors) Error() string {
	parts := make([]string, len(e))
	for i := range e {
		parts[i] = e[i].Error()
	}
	return strings.Join(parts, "; ")
}

// ParseHostCSV 逐行解析主机 CSV；坏行记入 ImportErrors 后继续，返回其余有效行
func ParseHostCSV(r io.Reader) ([]HostRow, error) {
	reader := csv.NewReader(r)
	reader.FieldsPerRecord = -1

	header, err := reader.Read()
	if err != nil {
		return nil, fmt.Errorf("%w: 读取 CSV 表头失败: %v", ErrInvalid, err)
	}
	// 兼容 Excel 等工具保存时带 UTF-8 BOM 的表头
	if len(header) > 0 {
		header[0] = strings.TrimPrefix(header[0], "\uFEFF")
	}
	if !equalFields(header, hostCSVHeader) {
		return nil, fmt.Errorf("%w: CSV 表头应为 %s", ErrInvalid, strings.Join(hostCSVHeader, ","))
	}

	rows := make([]HostRow, 0)
	var rowErrs ImportErrors
	for {
		record, err := reader.Read()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			// csv 语法错误按自带行号记录，后续行仍尝试读取
			var parseErr *csv.ParseError
			if errors.As(err, &parseErr) {
				rowErrs = append(rowErrs, ImportError{
					Line:    parseErr.Line,
					Message: "CSV 格式错误: " + parseErr.Err.Error(),
				})
				continue
			}
			return nil, fmt.Errorf("读取 CSV: %w", err)
		}
		line, _ := reader.FieldPos(0)
		row, msg := parseHostRow(line, record)
		if msg != "" {
			rowErrs = append(rowErrs, ImportError{Line: line, Message: msg})
			continue
		}
		rows = append(rows, row)
	}
	if len(rowErrs) > 0 {
		return rows, rowErrs
	}
	return rows, nil
}

// parseHostRow 解析单行记录，返回错误消息（空字符串表示成功）
func parseHostRow(line int, record []string) (HostRow, string) {
	if len(record) != len(hostCSVHeader) {
		return HostRow{}, fmt.Sprintf("列数 = %d, 期望 %d", len(record), len(hostCSVHeader))
	}
	row := HostRow{
		Line:       line,
		Name:       strings.TrimSpace(record[0]),
		Address:    strings.TrimSpace(record[1]),
		OS:         strings.TrimSpace(record[3]),
		NodeName:   strings.TrimSpace(record[4]),
		DomainName: strings.TrimSpace(record[5]),
	}
	if row.NodeName == "" {
		return HostRow{}, "node 不能为空"
	}

	port := strings.TrimSpace(record[2])
	if port == "" {
		row.Port = 22
	} else {
		p, err := strconv.Atoi(port)
		if err != nil {
			return HostRow{}, "端口不合法: " + port
		}
		row.Port = p
	}

	tags, msg := parseTags(record[6])
	if msg != "" {
		return HostRow{}, msg
	}
	row.Tags = tags
	return row, ""
}

// parseTags 解析 k=v;k2=v2 形式的标签，键值两端的空白会被去除
func parseTags(raw string) (map[string]string, string) {
	tags := map[string]string{}
	for _, item := range strings.Split(raw, ";") {
		item = strings.TrimSpace(item)
		if item == "" {
			continue
		}
		k, v, ok := strings.Cut(item, "=")
		k = strings.TrimSpace(k)
		v = strings.TrimSpace(v)
		if !ok || k == "" || v == "" {
			return nil, "标签格式不合法: " + item
		}
		tags[k] = v
	}
	return tags, ""
}

// equalFields 判断两段表头是否完全一致
func equalFields(got, want []string) bool {
	if len(got) != len(want) {
		return false
	}
	for i := range want {
		if got[i] != want[i] {
			return false
		}
	}
	return true
}
