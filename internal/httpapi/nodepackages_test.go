// 文件名: nodepackages_test.go
// 描述: 节点升级包接口测试：下载仅节点 mTLS 证书可用、上传仅平台管理员
// 作者: 江超欢
// 创建日期: 2026-12-15
package httpapi

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"io"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/coreops/coreops/internal/audit"
	"github.com/coreops/coreops/internal/auth"
	"github.com/coreops/coreops/internal/nodepkg"
	"github.com/coreops/coreops/internal/nodes"
)

// fakePackageStore 内存版升级包存储，供无需数据库的下载测试使用
type fakePackageStore struct {
	pkgs  map[uuid.UUID]nodepkg.Package
	files map[uuid.UUID][]byte
}

// Save 内存保存升级包
func (s *fakePackageStore) Save(_ context.Context, version, arch string, r io.Reader, uploadedBy uuid.UUID) (nodepkg.Package, error) {
	body, err := io.ReadAll(r)
	if err != nil {
		return nodepkg.Package{}, err
	}
	sum := sha256.Sum256(body)
	pkg := nodepkg.Package{
		ID:         uuid.New(),
		Version:    version,
		Arch:       arch,
		Size:       int64(len(body)),
		SHA256:     hex.EncodeToString(sum[:]),
		UploadedBy: uploadedBy,
		CreatedAt:  time.Now(),
	}
	if s.pkgs == nil {
		s.pkgs = map[uuid.UUID]nodepkg.Package{}
		s.files = map[uuid.UUID][]byte{}
	}
	s.pkgs[pkg.ID] = pkg
	s.files[pkg.ID] = body
	return pkg, nil
}

// List 返回内存中的全部升级包
func (s *fakePackageStore) List(context.Context) ([]nodepkg.Package, error) {
	out := make([]nodepkg.Package, 0, len(s.pkgs))
	for _, p := range s.pkgs {
		out = append(out, p)
	}
	return out, nil
}

// Open 返回内存中的升级包与内容读取器
func (s *fakePackageStore) Open(_ context.Context, id uuid.UUID) (nodepkg.Package, io.ReadCloser, error) {
	pkg, ok := s.pkgs[id]
	if !ok {
		return nodepkg.Package{}, nil, nodepkg.ErrNotFound
	}
	return pkg, io.NopCloser(bytes.NewReader(s.files[id])), nil
}

// sha256Hex 计算 DER 字节的 SHA-256 十六进制指纹
func sha256Hex(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

// newPackageDownloadServer 构造带节点 CA 校验的 TLS 测试服务
func newPackageDownloadServer(t *testing.T, ca *nodes.CA, status NodeStatusLookup, store NodePackageStore) *httptest.Server {
	t.Helper()
	mux := http.NewServeMux()
	NewNodePackages(store, status, nil).Register(mux, nil)
	srv := httptest.NewUnstartedServer(mux)
	srv.TLS = &tls.Config{ClientCAs: ca.CertPool(), ClientAuth: tls.VerifyClientCertIfGiven}
	srv.StartTLS()
	t.Cleanup(srv.Close)
	return srv
}

// newPackageCA 创建测试用节点 CA
func newPackageCA(t *testing.T) *nodes.CA {
	t.Helper()
	ca, err := nodes.LoadOrCreateCA(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	return ca
}

// packageHTTPClient 返回信任测试服务并携带指定客户端证书的 HTTP 客户端
func packageHTTPClient(t *testing.T, srv *httptest.Server, cert *tls.Certificate) *http.Client {
	t.Helper()
	tr := srv.Client().Transport.(*http.Transport).Clone()
	if cert != nil {
		tr.TLSClientConfig.Certificates = []tls.Certificate{*cert}
	}
	return &http.Client{Transport: tr}
}

// TestNodePackageDownloadRequiresNodeCert 校验下载仅接受合法节点证书，禁用与指纹不一致返回 403
func TestNodePackageDownloadRequiresNodeCert(t *testing.T) {
	pkgID := uuid.New()
	body := []byte("coreops-node binary")
	store := &fakePackageStore{
		pkgs:  map[uuid.UUID]nodepkg.Package{pkgID: {ID: pkgID, Version: "1.2.3", Size: int64(len(body))}},
		files: map[uuid.UUID][]byte{pkgID: body},
	}
	nodeID := uuid.New()
	urlPath := "/api/node/packages/" + pkgID.String() + "/file"

	t.Run("无客户端证书返回 403", func(t *testing.T) {
		srv := newPackageDownloadServer(t, newPackageCA(t), stubNodeStatus{status: "online"}, store)
		resp, err := packageHTTPClient(t, srv, nil).Get(srv.URL + urlPath)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusForbidden {
			t.Fatalf("状态码 = %d, 期望 403", resp.StatusCode)
		}
	})

	t.Run("仅用户会话无客户端证书返回 403", func(t *testing.T) {
		srv := newPackageDownloadServer(t, newPackageCA(t), stubNodeStatus{status: "online"}, store)
		req, err := http.NewRequest(http.MethodGet, srv.URL+urlPath, nil)
		if err != nil {
			t.Fatal(err)
		}
		req.AddCookie(&http.Cookie{Name: sessionCookieName, Value: "user-session-token"})
		resp, err := packageHTTPClient(t, srv, nil).Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusForbidden {
			t.Fatalf("状态码 = %d, 期望 403", resp.StatusCode)
		}
	})

	t.Run("合法节点证书返回 200 且内容一致", func(t *testing.T) {
		ca := newPackageCA(t)
		cert := clientCertFor(t, ca, nodeID.String())
		srv := newPackageDownloadServer(t, ca, stubNodeStatus{status: "online", fp: sha256Hex(cert.Certificate[0])}, store)
		resp, err := packageHTTPClient(t, srv, &cert).Get(srv.URL + urlPath)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("状态码 = %d, 期望 200", resp.StatusCode)
		}
		got, err := io.ReadAll(resp.Body)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(got, body) {
			t.Fatalf("下载内容不一致: %q", got)
		}
		// 校验 Range 续传：只取前 4 字节返回 206
		req, err := http.NewRequest(http.MethodGet, srv.URL+urlPath, nil)
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Range", "bytes=0-3")
		rangeResp, err := packageHTTPClient(t, srv, &cert).Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer rangeResp.Body.Close()
		if rangeResp.StatusCode != http.StatusPartialContent {
			t.Fatalf("Range 状态码 = %d, 期望 206", rangeResp.StatusCode)
		}
		part, err := io.ReadAll(rangeResp.Body)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(part, body[:4]) {
			t.Fatalf("Range 返回内容 = %q, 期望 %q", part, body[:4])
		}
	})

	t.Run("禁用节点返回 403", func(t *testing.T) {
		ca := newPackageCA(t)
		cert := clientCertFor(t, ca, nodeID.String())
		srv := newPackageDownloadServer(t, ca, stubNodeStatus{status: "disabled", fp: sha256Hex(cert.Certificate[0])}, store)
		resp, err := packageHTTPClient(t, srv, &cert).Get(srv.URL + urlPath)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusForbidden {
			t.Fatalf("状态码 = %d, 期望 403", resp.StatusCode)
		}
	})

	t.Run("证书指纹不一致返回 403", func(t *testing.T) {
		ca := newPackageCA(t)
		cert := clientCertFor(t, ca, nodeID.String())
		srv := newPackageDownloadServer(t, ca, stubNodeStatus{status: "online", fp: "sha256:deadbeef"}, store)
		resp, err := packageHTTPClient(t, srv, &cert).Get(srv.URL + urlPath)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusForbidden {
			t.Fatalf("状态码 = %d, 期望 403", resp.StatusCode)
		}
	})
}

// newPackageUploadRequest 构造 multipart 上传请求
func newPackageUploadRequest(t *testing.T, path, version, arch string, content []byte) *http.Request {
	t.Helper()
	var buf bytes.Buffer
	mw := multipart.NewWriter(&buf)
	if err := mw.WriteField("version", version); err != nil {
		t.Fatal(err)
	}
	if err := mw.WriteField("arch", arch); err != nil {
		t.Fatal(err)
	}
	fw, err := mw.CreateFormFile("file", "coreops-node")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := fw.Write(content); err != nil {
		t.Fatal(err)
	}
	if err := mw.Close(); err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodPost, path, &buf)
	req.Header.Set("Content-Type", mw.FormDataContentType())
	return req
}

// TestUploadNodePackageAdminOnly 集成：平台管理员上传返回 201，普通用户 403，超限 413
func TestUploadNodePackageAdminOnly(t *testing.T) {
	ctx, pool := integrationPool(t)
	// 清理本测试创建的升级包记录，避免共享库残留
	adminID := insertTestUser(t, pool, true)
	userID := insertTestUser(t, pool, false)
	sessions := auth.NewSessions(pool, time.Hour)
	adminCookie := newTestSession(t, sessions, adminID)
	userCookie := newTestSession(t, sessions, userID)
	store := nodepkg.NewStore(pool, t.TempDir())
	auditor := audit.New(pool)
	mux := http.NewServeMux()
	NewNodePackages(store, nodes.NewRegistry(pool, nil, auditor), auditor).Register(mux, sessions)

	// 普通用户无上传权限
	req := newPackageUploadRequest(t, "/api/node-packages", "1.2.3", "amd64", []byte("payload"))
	req.AddCookie(userCookie)
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("普通用户状态码 = %d, 期望 403", rec.Code)
	}

	// 平台管理员上传成功
	content := []byte("coreops-node payload")
	req = newPackageUploadRequest(t, "/api/node-packages", "1.2.3", "amd64", content)
	req.AddCookie(adminCookie)
	rec = httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusCreated {
		t.Fatalf("管理员状态码 = %d, 期望 201, body=%s", rec.Code, rec.Body.String())
	}
	var pkg nodepkg.Package
	if err := json.Unmarshal(rec.Body.Bytes(), &pkg); err != nil {
		t.Fatalf("解析响应: %v", err)
	}
	t.Cleanup(func() {
		pool.Exec(context.Background(), `delete from node_packages where id = $1`, pkg.ID)
	})
	wantSHA := sha256Hex(content)
	if pkg.Version != "1.2.3" || pkg.Arch != "amd64" || pkg.SHA256 != wantSHA || pkg.Size != int64(len(content)) {
		t.Fatalf("返回元信息不正确: %+v", pkg)
	}
	var detail string
	if err := pool.QueryRow(ctx,
		`select detail->>'sha256' from audit_logs where action = 'node.package.upload' and detail->>'sha256' = $1`,
		wantSHA).Scan(&detail); err != nil {
		t.Fatalf("未找到上传审计: %v", err)
	}

	// 空版本号返回 400
	req = newPackageUploadRequest(t, "/api/node-packages", "", "", content)
	req.AddCookie(adminCookie)
	rec = httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("空版本号状态码 = %d, 期望 400", rec.Code)
	}

	// 调小上限验证请求体超限返回 413
	oldLimit := maxNodePackageBodyBytes
	maxNodePackageBodyBytes = 64 << 10
	defer func() { maxNodePackageBodyBytes = oldLimit }()
	req = newPackageUploadRequest(t, "/api/node-packages", "9.9.9", "amd64", bytes.Repeat([]byte("x"), 128<<10))
	req.AddCookie(adminCookie)
	rec = httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("超限状态码 = %d, 期望 413, body=%s", rec.Code, strings.TrimSpace(rec.Body.String()))
	}
}
