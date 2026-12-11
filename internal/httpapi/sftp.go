// 文件名: sftp.go
// 描述: SFTP 路由注册，全部要求登录；实际授权与节点交互由 internal/sftp 完成
// 作者: 江超欢
// 创建日期: 2026-12-11
package httpapi

import (
	"net/http"

	"github.com/coreops/coreops/internal/auth"
	"github.com/coreops/coreops/internal/sftp"
)

// SFTP SFTP 路由注册器
type SFTP struct {
	svc *sftp.Service
}

// NewSFTP 构造 SFTP 路由注册器
func NewSFTP(svc *sftp.Service) *SFTP {
	return &SFTP{svc: svc}
}

// Register 注册列表、下载与上传路由，全部要求登录
func (h *SFTP) Register(mux *http.ServeMux, sessions *auth.Sessions) {
	require := func(fn http.HandlerFunc) http.Handler {
		return RequireUser(sessions)(fn)
	}
	mux.Handle("GET /api/hosts/{id}/sftp/list", require(h.svc.List))
	mux.Handle("GET /api/hosts/{id}/sftp/download", require(h.svc.Download))
	mux.Handle("POST /api/hosts/{id}/sftp/upload", require(h.svc.Upload))
}
