# 文件名: smoke.ps1
# 描述: 冒烟脚本：构建前后端、生成证书、起 compose 依赖与中心节点，执行端到端测试后清理
# 作者: 江超欢
# 创建日期: 2026-12-11

$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
Set-Location $root

$centerProc = $null
$centerOut = Join-Path $root 'data\center.out.log'
$centerErr = Join-Path $root 'data\center.err.log'

# Wait-Port 轮询本机端口，直到可连接或超时
function Wait-Port([int]$port, [int]$seconds) {
    $deadline = (Get-Date).AddSeconds($seconds)
    while ((Get-Date) -lt $deadline) {
        $client = New-Object Net.Sockets.TcpClient
        try {
            $client.Connect('127.0.0.1', $port)
            $client.Close()
            return
        } catch {
            $client.Dispose()
        }
        Start-Sleep -Milliseconds 500
    }
    throw "等待端口 $port 超时"
}

# Wait-Health 轮询中心健康检查接口；curl 直接跳过自签名证书校验
function Wait-Health([int]$seconds) {
    $deadline = (Get-Date).AddSeconds($seconds)
    while ((Get-Date) -lt $deadline) {
        $code = curl.exe -k -s -o NUL -w '%{http_code}' --noproxy '*' --max-time 3 https://localhost:8443/healthz 2>$null
        if ($code -eq '200') { return }
        Start-Sleep -Milliseconds 500
    }
    throw '等待中心健康检查超时'
}

# Show-CenterLog 输出中心日志尾部，便于定位失败
function Show-CenterLog {
    foreach ($path in @($centerErr, $centerOut)) {
        if (Test-Path $path) {
            Write-Host "--- $path (tail) ---" -ForegroundColor Yellow
            Get-Content $path -Tail 40
        }
    }
}

try {
    if (-not (Get-Command docker -ErrorAction SilentlyContinue)) {
        throw '未找到 docker 命令，请安装 Docker Desktop 并确保 docker compose 可用'
    }

    New-Item -ItemType Directory -Force bin, data | Out-Null

    Write-Host '构建中心与控制节点...'
    go build -o bin/coreops-server.exe ./cmd/coreops-server
    if ($LASTEXITCODE -ne 0) { throw '构建 coreops-server 失败' }
    go build -o bin/coreops-node.exe ./cmd/coreops-node
    if ($LASTEXITCODE -ne 0) { throw '构建 coreops-node 失败' }

    Write-Host '构建前端...'
    Push-Location web
    try {
        if (-not (Test-Path node_modules)) { npm ci }
        npm run build
        if ($LASTEXITCODE -ne 0) { throw '构建前端失败' }
    } finally {
        Pop-Location
    }

    Write-Host '生成自签名 CA 与服务端证书...'
    go run ./scripts/gencert -dir data/tls
    if ($LASTEXITCODE -ne 0) { throw '生成证书失败' }

    Write-Host '启动 PostgreSQL 与测试 SSH 服务...'
    docker compose up -d postgres sshd
    if ($LASTEXITCODE -ne 0) { throw 'docker compose up 失败' }
    Wait-Port 5432 90
    Wait-Port 2222 90

    Write-Host '启动中心节点...'
    $env:COREOPS_LISTEN = ':8443'
    $env:COREOPS_DATABASE_URL = 'postgres://coreops:coreops@localhost:5432/coreops?sslmode=disable'
    $env:COREOPS_DATA_DIR = (Join-Path $root 'data\center')
    $env:COREOPS_TLS_CERT = (Join-Path $root 'data\tls\server.crt')
    $env:COREOPS_TLS_KEY = (Join-Path $root 'data\tls\server.key')
    $env:COREOPS_WEB_DIR = (Join-Path $root 'web\dist')
    $env:COREOPS_BOOTSTRAP_ADMIN_USER = 'admin'
    $env:COREOPS_BOOTSTRAP_ADMIN_PASSWORD = 'admin-pass'

    $centerProc = Start-Process -FilePath (Join-Path $root 'bin\coreops-server.exe') `
        -NoNewWindow -PassThru -RedirectStandardOutput $centerOut -RedirectStandardError $centerErr
    Wait-Health 60

    Write-Host '执行端到端测试...'
    $env:COREOPS_E2E_BASE_URL = 'https://localhost:8443'
    $env:COREOPS_E2E_USER = 'admin'
    $env:COREOPS_E2E_PASS = 'admin-pass'
    $env:COREOPS_E2E_NODE_BIN = (Join-Path $root 'bin\coreops-node.exe')
    $env:COREOPS_E2E_CA_FILE = (Join-Path $root 'data\tls\ca.crt')
    go test ./test/e2e -count=1 -v
    if ($LASTEXITCODE -ne 0) { throw '端到端测试失败' }

    Write-Host 'SMOKE OK' -ForegroundColor Green
} catch {
    Write-Host "SMOKE FAILED: $_" -ForegroundColor Red
    Show-CenterLog
    exit 1
} finally {
    if ($centerProc -and -not $centerProc.HasExited) {
        Stop-Process -Id $centerProc.Id -Force -ErrorAction SilentlyContinue
    }
    if (Get-Command docker -ErrorAction SilentlyContinue) {
        # -v 一并删除 postgres 数据卷，避免每次冒烟残留数据
        docker compose down -v 2>$null
    }
}
