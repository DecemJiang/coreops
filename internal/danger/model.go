// 文件名: model.go
// 描述: 危险命令规则领域模型、动作常量、哨兵错误与编译后规则结构
// 作者: 江超欢
// 创建日期: 2026-12-15
package danger

import (
	"errors"
	"regexp"
	"time"

	"github.com/google/uuid"
)

// 危险规则动作：block 直接阻断，confirm 要求浏览器二次确认
const (
	// ActionBlock 阻断命中的命令
	ActionBlock Action = "block"
	// ActionConfirm 命中后要求用户确认
	ActionConfirm Action = "confirm"
)

// MaxEnabledRules 允许启用的危险规则上限
const MaxEnabledRules = 200

// 危险规则相关哨兵错误，供 HTTP 层映射状态码
var (
	// ErrInvalid 参数不合法或违反业务约束
	ErrInvalid = errors.New("参数不合法")
	// ErrNotFound 规则不存在
	ErrNotFound = errors.New("资源不存在")
)

// Action 危险规则动作类型
type Action string

// Rule 危险命令规则实体
type Rule struct {
	ID          uuid.UUID `json:"id"`
	Name        string    `json:"name"`
	Pattern     string    `json:"pattern"`
	Action      Action    `json:"action"`
	Enabled     bool      `json:"enabled"`
	Description string    `json:"description"`
	CreatedAt   time.Time `json:"created_at"`
	UpdatedAt   time.Time `json:"updated_at"`
}

// RuleInput 规则创建/更新接口输入；不含由数据库生成的 ID 与时间戳
type RuleInput struct {
	Name        string
	Pattern     string
	Action      Action
	Enabled     bool
	Description string
}

// CompiledRule 已编译正则的启用规则；Task 3 在 EnabledCompiled 中填充 RE
type CompiledRule struct {
	// Rule 原始规则元数据
	Rule Rule
	// RE 编译后的正则表达式
	RE *regexp.Regexp
}
