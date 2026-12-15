// 文件名: nodepackages.go
// 描述: 节点升级包 HTTP 接口：管理员上传/列表，节点凭 mTLS 客户端证书下载
// 作者: 江超欢
// 创建日期: 2026-12-15
package httpapi

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"net/http"
	"unicode"

	"github.com/google/uuid"

	"github.com/coreops/coreops/internal/audit"
	"github.com/coreops/coreops/internal/auth"
	"github.com/coreops/coreops/internal/nodepkg"
	"github.com/coreops/coreops/internal/nodes"
)

// maxNodePackageSize 单个升级包大小上限 200 MiB
const maxNodePackageSize = int64(200 << 20)

// maxNodePackageBodyBytes 请求体上限：升级包上限 + multipart 头部开销余量
var maxNodePackageBodyBytes = maxNodePackageSize + 1<<20

// NodePackageStore 升级包存储接口，*nodepkg.Store 满足
type NodePackageStore interface {
	Save(ctx context.Context, version, arch string, r io.Reader, uploadedBy uuid.UUID) (nodepkg.Package, error)
	List(ctx context.Context) ([]nodepkg.Package, error)
	Open(ctx context.Context, id uuid.UUID) (nodepkg.Package, io.ReadCloser, error)
}

// NodePackages 节点升级包接口
type NodePackages struct {
	store   NodePackageStore
	status  NodeStatusLookup
	auditor *audit.Service
}

// NewNodePackages 构造升级包接口；status 用于下载时校验节点状态与证书指纹
func NewNodePackages(store NodePackageStore, status NodeStatusLookup, auditor *audit.Service) *NodePackages {
	return &NodePackages{store: store, status: status, auditor: auditor}
}

// Register 注册升级包路由；上传与列表仅平台管理员，下载仅节点 mTLS 客户端证书
func (h *NodePackages) Register(mux *http.ServeMux, sessions *auth.Sessions) {
	mux.Handle("POST /api/node-packages", RequireUser(sessions)(http.HandlerFunc(h.upload)))
	mux.Handle("GET /api/node-packages", RequireUser(sessions)(http.HandlerFunc(h.list)))
	mux.HandleFunc("GET /api/node/packages/{id}/file", h.download)
}

// requirePlatformAdmin 校验当前用户是平台管理员，失败时写回响应
func requirePlatformAdmin(w http.ResponseWriter, r *http.Request) (auth.User, bool) {
	user, ok := UserFrom(r.Context())
	if !ok {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return auth.User{}, false
	}
	if !user.IsPlatformAdmin {
		http.Error(w, "forbidden", http.StatusForbidden)
		return auth.User{}, false
	}
	return user, true
}

// validPackageField 校验版本/架构字段：非空且不超长、不含空白或控制字符
func validPackageField(s string, maxLen int) bool {
	if len(s) == 0 || len(s) > maxLen {
		return false
	}
	for _, c := range s {
		if unicode.IsSpace(c) || unicode.IsControl(c) {
			return false
		}
	}
	return true
}

// upload 处理 POST /api/node-packages；先写审计再落盘落库，审计失败中止上传
func (h *NodePackages) upload(w http.ResponseWriter, r *http.Request) {
	user, ok := requirePlatformAdmin(w, r)
	if !ok {
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxNodePackageBodyBytes)
	if err := r.ParseMultipartForm(1 << 20); err != nil {
		var tooLarge *http.MaxBytesError
		if errors.As(err, &tooLarge) {
			http.Error(w, "request body too large", http.StatusRequestEntityTooLarge)
			return
		}
		http.Error(w, "invalid multipart form", http.StatusBadRequest)
		return
	}
	defer r.MultipartForm.RemoveAll()

	version := r.FormValue("version")
	if !validPackageField(version, 128) {
		http.Error(w, "invalid version", http.StatusBadRequest)
		return
	}
	arch := r.FormValue("arch")
	if arch != "" && !validPackageField(arch, 64) {
		http.Error(w, "invalid arch", http.StatusBadRequest)
		return
	}
	file, _, err := r.FormFile("file")
	if err != nil {
		http.Error(w, "missing file", http.StatusBadRequest)
		return
	}
	defer file.Close()

	// 先流式计算 sha256 并回卷，使审计能在落盘前携带摘要且保持 fail-closed
	hash := sha256.New()
	size, err := io.Copy(hash, file)
	if err != nil {
		http.Error(w, "invalid upload", http.StatusBadRequest)
		return
	}
	if size == 0 {
		http.Error(w, "empty file", http.StatusBadRequest)
		return
	}
	if size > maxNodePackageSize {
		http.Error(w, "request body too large", http.StatusRequestEntityTooLarge)
		return
	}
	if _, err := file.Seek(0, io.SeekStart); err != nil {
		http.Error(w, "internal server error", http.StatusInternalServerError)
		return
	}
	sha := hex.EncodeToString(hash.Sum(nil))

	if !writeAudit(w, r, h.auditor, audit.Entry{
		ActorID:    auditActor(r),
		Action:     "node.package.upload",
		TargetType: "node_package",
		TargetID:   version,
		Detail:     map[string]any{"version": version, "arch": arch, "sha256": sha},
	}) {
		return
	}

	pkg, err := h.store.Save(r.Context(), version, arch, file, user.ID)
	if errors.Is(err, nodepkg.ErrEmpty) {
		http.Error(w, "empty file", http.StatusBadRequest)
		return
	}
	if err != nil {
		http.Error(w, "internal server error", http.StatusInternalServerError)
		return
	}
	writeJSON(w, http.StatusCreated, pkg)
}

// list 处理 GET /api/node-packages，仅平台管理员可见
func (h *NodePackages) list(w http.ResponseWriter, r *http.Request) {
	if _, ok := requirePlatformAdmin(w, r); !ok {
		return
	}
	pkgs, err := h.store.List(r.Context())
	if err != nil {
		http.Error(w, "internal server error", http.StatusInternalServerError)
		return
	}
	writeJSON(w, http.StatusOK, pkgs)
}

// download 处理 GET /api/node/packages/{id}/file；仅接受已注册、未禁用且证书指纹匹配的节点证书
func (h *NodePackages) download(w http.ResponseWriter, r *http.Request) {
	if r.TLS == nil || len(r.TLS.VerifiedChains) == 0 || len(r.TLS.PeerCertificates) == 0 {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	nodeID, err := uuid.Parse(r.TLS.VerifiedChains[0][0].Subject.CommonName)
	if err != nil {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	status, err := h.status.NodeStatus(r.Context(), nodeID)
	if errors.Is(err, nodes.ErrNodeNotFound) {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	if err != nil {
		http.Error(w, "internal server error", http.StatusInternalServerError)
		return
	}
	if status == "disabled" {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	fp, err := h.status.CertFingerprint(r.Context(), nodeID)
	if errors.Is(err, nodes.ErrNodeNotFound) {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	if err != nil {
		http.Error(w, "internal server error", http.StatusInternalServerError)
		return
	}
	if fp == "" || fp != certFingerprint(r.TLS.PeerCertificates[0]) {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}

	id, ok := pathUUID(w, r)
	if !ok {
		return
	}
	pkg, rc, err := h.store.Open(r.Context(), id)
	if errors.Is(err, nodepkg.ErrNotFound) {
		http.Error(w, "not found", http.StatusNotFound)
		return
	}
	if err != nil {
		http.Error(w, "internal server error", http.StatusInternalServerError)
		return
	}
	defer rc.Close()

	var rs io.ReadSeeker
	if seeker, ok := rc.(io.ReadSeeker); ok {
		rs = seeker
	} else {
		body, err := io.ReadAll(rc)
		if err != nil {
			http.Error(w, "internal server error", http.StatusInternalServerError)
			return
		}
		rs = bytes.NewReader(body)
	}
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Disposition", `attachment; filename="coreops-node"`)
	// ServeContent 按 Range 分片返回，支持节点升级重试续传
	http.ServeContent(w, r, "coreops-node", pkg.CreatedAt, rs)
}
