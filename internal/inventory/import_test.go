// 文件名: import_test.go
// 描述: 主机 CSV 解析的单元测试
// 作者: 江超欢
// 创建日期: 2026-12-11
package inventory

import (
	"errors"
	"strings"
	"testing"
)

// TestParseHostCSV 校验按固定表头解析一行主机并拆分标签
func TestParseHostCSV(t *testing.T) {
	in := "name,address,port,os,node,domain,tags\nweb-1,10.0.0.5,22,linux,node-a,order,env=prod;role=web\n"
	rows, err := ParseHostCSV(strings.NewReader(in))
	if err != nil {
		t.Fatalf("解析失败: %v", err)
	}
	if len(rows) != 1 {
		t.Fatalf("行数 = %d, 期望 1", len(rows))
	}
	row := rows[0]
	if row.Name != "web-1" || row.Address != "10.0.0.5" || row.Port != 22 || row.OS != "linux" {
		t.Fatalf("基础字段不符: %+v", row)
	}
	if row.NodeName != "node-a" || row.DomainName != "order" {
		t.Fatalf("节点或业务域不符: %+v", row)
	}
	if row.Tags["env"] != "prod" || row.Tags["role"] != "web" || len(row.Tags) != 2 {
		t.Fatalf("标签不符: %+v", row.Tags)
	}
}

// TestParseHostCSVRowsAreIndependent 校验坏行不影响后续好行，错误携带 1-based 行号
func TestParseHostCSVRowsAreIndependent(t *testing.T) {
	in := "name,address,port,os,node,domain,tags\n" +
		"web-1,10.0.0.5,,linux,node-a,order,env=prod\n" + // 第 2 行合法，端口默认 22
		"web-2,10.0.0.6,22,linux,node-a,order,env\n" + // 第 3 行标签缺少 =
		"web-3,10.0.0.7,2222,,node-b,,role=db\n" + // 第 4 行合法，os 留空
		"web-4,10.0.0.8,22,linux,,order,\n" // 第 5 行 node 为空

	rows, err := ParseHostCSV(strings.NewReader(in))
	if len(rows) != 2 {
		t.Fatalf("有效行数 = %d, 期望 2", len(rows))
	}
	if rows[0].Port != 22 || rows[0].Line != 2 {
		t.Fatalf("首行解析不符: %+v", rows[0])
	}
	if rows[1].OS != "" || rows[1].Line != 4 {
		t.Fatalf("次行解析不符: %+v", rows[1])
	}

	var perrs ImportErrors
	if !errors.As(err, &perrs) {
		t.Fatalf("错误类型 = %T, 期望 ImportErrors", err)
	}
	if len(perrs) != 2 {
		t.Fatalf("行级错误数 = %d, 期望 2", len(perrs))
	}
	if perrs[0].Line != 3 || perrs[1].Line != 5 {
		t.Fatalf("错误行号 = %d,%d, 期望 3,5", perrs[0].Line, perrs[1].Line)
	}
}

// TestParseHostCSVRejectsBadHeader 校验表头不符时返回致命错误
func TestParseHostCSVRejectsBadHeader(t *testing.T) {
	in := "name,address,port\nweb-1,10.0.0.5,22\n"
	if _, err := ParseHostCSV(strings.NewReader(in)); !errors.Is(err, ErrInvalid) {
		t.Fatalf("err = %v, 期望 ErrInvalid", err)
	}
}

// TestParseHostCSVTrimsTagWhitespace 校验标签键值两端的空白被去除，避免存成无法匹配的键
func TestParseHostCSVTrimsTagWhitespace(t *testing.T) {
	in := "name,address,port,os,node,domain,tags\nweb-1,10.0.0.5,22,linux,node-a,order,env = prod\n"
	rows, err := ParseHostCSV(strings.NewReader(in))
	if err != nil {
		t.Fatalf("解析失败: %v", err)
	}
	if len(rows) != 1 || rows[0].Tags["env"] != "prod" || len(rows[0].Tags) != 1 {
		t.Fatalf("标签未去除空白: %+v", rows)
	}
}
