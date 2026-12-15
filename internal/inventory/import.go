// 文件名: import.go
// 描述: 主机 CSV 导入解析，固定表头 name,address,port,os,node,domain,tags 加可选资产列（中英文别名）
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

// hostCSVBaseHeader 是主机导入文件必填的基础表头
var hostCSVBaseHeader = []string{"name", "address", "port", "os", "node", "domain", "tags"}

// hostCSVHeaderAliases 表头列名（小写去空白后）到规范列名的映射，资产列支持中英文别名
var hostCSVHeaderAliases = map[string]string{
	"name":    "name",
	"address": "address",
	"port":    "port",
	"os":      "os",
	"node":    "node",
	"domain":  "domain",
	"tags":    "tags",
	"idc":     "idc", "机房": "idc",
	"rack": "rack", "机柜": "rack",
	"purpose": "purpose", "用途": "purpose",
	"owner": "owner", "负责人": "owner",
	"env": "env", "环境": "env",
	"cpu_cores": "cpu_cores", "cpu核数": "cpu_cores",
	"mem_mb": "mem_mb", "内存mb": "mem_mb", "内存(mb)": "mem_mb",
	"disk_gb": "disk_gb", "磁盘gb": "disk_gb", "磁盘(gb)": "disk_gb",
	"asset_no": "asset_no", "资产编号": "asset_no",
	"ssh_host_key": "ssh_host_key", "主机密钥指纹": "ssh_host_key",
}

// HostRow 一行待导入主机；Line 为 CSV 中的 1-based 行号；未提供或为空的资产列保持零值
type HostRow struct {
	Line       int
	Name       string
	Address    string
	Port       int
	OS         string
	NodeName   string
	DomainName string
	Tags       map[string]string
	IDC        string
	Rack       string
	Purpose    string
	Owner      string
	Env        string
	AssetNo    string
	CPUCores   *int
	MemMB      *int
	DiskGB     *int
	SSHHostKey string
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

// fatalFieldError 列格式解析失败，需要作为致命错误返回 400 并指出行号
type fatalFieldError struct {
	field string
	raw   string
}

// Error 输出列名与非法原值
func (e *fatalFieldError) Error() string {
	return e.field + " 不合法: " + e.raw
}

// ParseHostCSV 逐行解析主机 CSV；坏行记入 ImportErrors 后继续，返回其余有效行；
// 资产数值列解析失败直接返回带行号的 ErrInvalid；表头中英文兼容，未知或重复列拒绝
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
	cols, idx, err := parseHostCSVHeader(header)
	if err != nil {
		return nil, err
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
		row, err := parseHostRow(line, record, cols, idx)
		if err != nil {
			var fieldErr *fatalFieldError
			if errors.As(err, &fieldErr) {
				return nil, fmt.Errorf("%w: 第 %d 行: %s", ErrInvalid, line, fieldErr.Error())
			}
			rowErrs = append(rowErrs, ImportError{Line: line, Message: err.Error()})
			continue
		}
		rows = append(rows, row)
	}
	if len(rowErrs) > 0 {
		return rows, rowErrs
	}
	return rows, nil
}

// parseHostCSVHeader 按别名表归一化表头，要求全部基础列存在且无未知或重复列
func parseHostCSVHeader(header []string) ([]string, map[string]int, error) {
	cols := make([]string, 0, len(header))
	idx := make(map[string]int, len(header))
	for i, raw := range header {
		key := strings.ToLower(strings.TrimSpace(strings.TrimPrefix(raw, "\uFEFF")))
		canonical, ok := hostCSVHeaderAliases[key]
		if !ok {
			return nil, nil, fmt.Errorf("%w: CSV 表头包含未知列 %q", ErrInvalid, strings.TrimSpace(raw))
		}
		if _, dup := idx[canonical]; dup {
			return nil, nil, fmt.Errorf("%w: CSV 表头包含重复列 %s", ErrInvalid, canonical)
		}
		idx[canonical] = i
		cols = append(cols, canonical)
	}
	for _, required := range hostCSVBaseHeader {
		if _, ok := idx[required]; !ok {
			return nil, nil, fmt.Errorf("%w: CSV 表头缺少列 %s，必填列应为 %s",
				ErrInvalid, required, strings.Join(hostCSVBaseHeader, ","))
		}
	}
	return cols, idx, nil
}

// parseHostRow 解析单行记录，返回错误（nil 表示成功）
func parseHostRow(line int, record []string, cols []string, idx map[string]int) (HostRow, error) {
	if len(record) != len(cols) {
		return HostRow{}, fmt.Errorf("列数 = %d, 期望 %d", len(record), len(cols))
	}
	value := func(name string) string {
		i, ok := idx[name]
		if !ok {
			return ""
		}
		return strings.TrimSpace(record[i])
	}
	row := HostRow{
		Line:       line,
		Name:       value("name"),
		Address:    value("address"),
		OS:         value("os"),
		NodeName:   value("node"),
		DomainName: value("domain"),
		IDC:        value("idc"),
		Rack:       value("rack"),
		Purpose:    value("purpose"),
		Owner:      value("owner"),
		Env:        value("env"),
		AssetNo:    value("asset_no"),
		SSHHostKey: value("ssh_host_key"),
	}
	if err := ValidateHostKeyFingerprint(row.SSHHostKey); err != nil {
		return HostRow{}, &fatalFieldError{field: "ssh_host_key", raw: row.SSHHostKey}
	}
	if row.NodeName == "" {
		return HostRow{}, errors.New("node 不能为空")
	}

	port := value("port")
	if port == "" {
		row.Port = 22
	} else {
		p, err := strconv.Atoi(port)
		if err != nil {
			return HostRow{}, errors.New("端口不合法: " + port)
		}
		row.Port = p
	}

	tags, msg := parseTags(value("tags"))
	if msg != "" {
		return HostRow{}, errors.New(msg)
	}
	row.Tags = tags

	var err error
	if row.CPUCores, err = parseOptionalInt(value("cpu_cores"), "cpu_cores"); err != nil {
		return HostRow{}, err
	}
	if row.MemMB, err = parseOptionalInt(value("mem_mb"), "mem_mb"); err != nil {
		return HostRow{}, err
	}
	if row.DiskGB, err = parseOptionalInt(value("disk_gb"), "disk_gb"); err != nil {
		return HostRow{}, err
	}
	return row, nil
}

// parseOptionalInt 解析可空非负整数资产列，空串返回 nil
func parseOptionalInt(raw, field string) (*int, error) {
	if raw == "" {
		return nil, nil
	}
	n, err := strconv.Atoi(raw)
	if err != nil || n < 0 {
		return nil, &fatalFieldError{field: field, raw: raw}
	}
	return &n, nil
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
