#Requires -Version 5.1
<#
  Seep Reverse Lab —— OMP (oh-my-pi) 专属一键更新器 (update-omp.ps1)
  ====================================================================
  严格隔离原则：
    · 仅操作 OMP 目录（默认 ~/.omp/agent 或 -Profile <name> 对应目录），
      绝不读取 PI_CODING_AGENT_DIR / PI_CONFIG_DIR / SEEP_AGENT_DIR，
      绝不调用 setup\install.ps1 / setup\install-pi.ps1，
      内置物理路径硬护栏禁止任何落入 ~/.pi 的读写操作。
    · 仅调用 setup\install-omp.ps1 与 setup\verify-omp.ps1。
    · 更新前记录 OMP 自有数据指纹（config.yml / models.yml / 原有 mcpServers），
      更新后强制校验零丢失；若 mcp.json 解析失败直接返回非零退出码。

  用法：
    powershell -ExecutionPolicy Bypass -File .\setup\update-omp.ps1
    powershell -ExecutionPolicy Bypass -File .\setup\update-omp.ps1 -DryRun
    powershell -ExecutionPolicy Bypass -File .\setup\update-omp.ps1 -NoPull
    powershell -ExecutionPolicy Bypass -File .\setup\update-omp.ps1 -Check
    powershell -ExecutionPolicy Bypass -File .\setup\update-omp.ps1 -Profile seep
#>
[CmdletBinding()]
param(
    [string]$Profile = '',
    [string]$AgentDir = '',
    [ValidateSet('native', 'playwright')]
    [string]$BrowserMode = 'native',
    [ValidateSet('auto', 'headless', 'gui')]
    [string]$IdaMode = 'auto',
    [string]$IdaRoot = '',
    [switch]$DryRun,
    [switch]$NoPull,
    [switch]$Check,
    [switch]$SkipVerify
)

$ErrorActionPreference = 'Continue'
try { [Console]::OutputEncoding = [System.Text.UTF8Encoding]::new($false); $OutputEncoding = [System.Text.UTF8Encoding]::new($false) } catch { }

$ScriptDir     = Split-Path -Parent $MyInvocation.MyCommand.Path
$Root          = Split-Path -Parent $ScriptDir
$VersionFile   = Join-Path $Root 'VERSION'
$ChangeLogFile = Join-Path $Root 'CHANGELOG.md'

function Write-Step($m)  { Write-Host "`n>>> $m" -ForegroundColor Cyan }
function Write-Ok($m)    { Write-Host "    [OK] $m" -ForegroundColor Green }
function Write-Warn2($m) { Write-Host "    [!!] $m" -ForegroundColor Yellow }
function Write-Info($m)  { Write-Host "    [..] $m" -ForegroundColor Gray }
function Write-Fail($m)  { Write-Host "    [FAIL] $m" -ForegroundColor Red }

function Resolve-SafeOmpAgentDir {
    param([string]$ExplicitDir, [string]$ProfileName)

    $ompRoot = if (-not [string]::IsNullOrWhiteSpace($env:OMP_CONFIG_DIR)) {
        $env:OMP_CONFIG_DIR.Trim()
    } else {
        Join-Path $env:USERPROFILE '.omp'
    }

    $candidate = if (-not [string]::IsNullOrWhiteSpace($ExplicitDir)) {
        $ExplicitDir.Trim()
    } elseif (-not [string]::IsNullOrWhiteSpace($env:SEEP_OMP_AGENT_DIR)) {
        $env:SEEP_OMP_AGENT_DIR.Trim()
    } elseif (-not [string]::IsNullOrWhiteSpace($ProfileName)) {
        Join-Path $ompRoot ("profiles\" + $ProfileName.Trim() + "\agent")
    } else {
        Join-Path $ompRoot 'agent'
    }

    $full = [System.IO.Path]::GetFullPath($candidate).TrimEnd('\', '/')
    $piHome = [System.IO.Path]::GetFullPath((Join-Path $env:USERPROFILE '.pi')).TrimEnd('\', '/')
    $userHome = [System.IO.Path]::GetFullPath($env:USERPROFILE).TrimEnd('\', '/')

    if ($full.Equals($piHome, [System.StringComparison]::OrdinalIgnoreCase) -or
        $full.StartsWith($piHome + '\', [System.StringComparison]::OrdinalIgnoreCase) -or
        $full -match '(?i)(^|[\\/])\.pi([\\/]|$)') {
        throw "安全护栏拦截：OMP 更新程序严禁操作 Pi 目录 ($full)！请检查 -AgentDir / SEEP_OMP_AGENT_DIR / OMP_CONFIG_DIR。"
    }
    if ($full.Equals($userHome, [System.StringComparison]::OrdinalIgnoreCase) -or
        $full.Length -le 3) {
        throw "安全护栏拦截：目标目录过于宽泛，拒绝操作 ($full)。"
    }
    return $full
}

try {
    $ResolvedAgentDir = Resolve-SafeOmpAgentDir -ExplicitDir $AgentDir -ProfileName $Profile
} catch {
    Write-Fail $_.Exception.Message
    exit 2
}

$McpJson = Join-Path $ResolvedAgentDir 'mcp.json'

function Get-Version {
    if (Test-Path -LiteralPath $VersionFile) {
        return ([System.IO.File]::ReadAllText($VersionFile, [System.Text.Encoding]::UTF8)).Trim()
    }
    return 'unknown'
}

function Read-McpKeysStrict {
    param([string]$Path)
    if (-not (Test-Path -LiteralPath $Path)) {
        return [PSCustomObject]@{ Ok = $true; Keys = @(); Error = '' }
    }
    try {
        $raw = [System.IO.File]::ReadAllText($Path, [System.Text.Encoding]::UTF8)
        if ($raw.Length -gt 0 -and [int]$raw[0] -eq 0xFEFF) { $raw = $raw.Substring(1) }
        $obj = $raw | ConvertFrom-Json
        $keys = if ($obj -and $obj.mcpServers) { @($obj.mcpServers.PSObject.Properties.Name) } else { @() }
        return [PSCustomObject]@{ Ok = $true; Keys = $keys; Error = '' }
    } catch {
        return [PSCustomObject]@{ Ok = $false; Keys = @(); Error = $_.Exception.Message }
    }
}

function Test-ProxyPort {
    param([int[]]$Ports)
    foreach ($p in $Ports) {
        $c = Get-NetTCPConnection -LocalPort $p -State Listen -ErrorAction SilentlyContinue
        if ($c) { return $p }
    }
    return $null
}

Write-Host @"
================================================================================
        Seep Reverse Lab — OMP (oh-my-pi) 隔离更新器 (update-omp)
================================================================================
  工作台根目录 : $Root
  目标 OMP 目录: $ResolvedAgentDir
  Pi 隔离状态  : 已启用硬护栏（严禁触碰 ~/.pi）
"@ -ForegroundColor Cyan

$oldVersion = Get-Version
$isGitRepo  = Test-Path -LiteralPath (Join-Path $Root '.git')

if ($Check) {
    Write-Step '正在检查远程最新版本...'
    $proxyPort = Test-ProxyPort -Ports @(10808, 7897, 7890)
    $proxyArgs = if ($proxyPort) { @('-c', "http.proxy=http://127.0.0.1:$proxyPort", '-c', "https.proxy=http://127.0.0.1:$proxyPort") } else { @() }
    if ($isGitRepo) {
        Push-Location $Root
        try {
            $remoteLine = (& git @proxyArgs ls-remote origin refs/heads/main 2>$null)
            $localSha   = (& git rev-parse HEAD 2>$null)
            if ($remoteLine -and $localSha) {
                $remoteSha = ($remoteLine -split '\s+')[0]
                if ($remoteSha -eq $localSha) {
                    Write-Ok "当前已与上游 main 同步 (v$oldVersion, commit $($localSha.Substring(0,7)))"
                    exit 0
                } else {
                    Write-Warn2 "上游有新提交 (本地: $($localSha.Substring(0,7)), 远程: $($remoteSha.Substring(0,7)))"
                    exit 2
                }
            }
        } finally { Pop-Location }
    }
    Write-Info "当前本地版本: v$oldVersion"
    exit 0
}

$beforeMcp = Read-McpKeysStrict -Path $McpJson
if (-not $beforeMcp.Ok) {
    Write-Fail "现有 OMP mcp.json 语法损坏 ($McpJson): $($beforeMcp.Error)"
    Write-Info "为避免覆盖损坏配置，更新已中止；请先修复 mcp.json 后重跑。"
    exit 1
}

$protectedFiles = @(
    (Join-Path $ResolvedAgentDir 'config.yml'),
    (Join-Path $ResolvedAgentDir 'models.yml')
)
$protectedHashes = @{}
foreach ($pf in $protectedFiles) {
    if (Test-Path -LiteralPath $pf) {
        $protectedHashes[$pf] = (Get-FileHash -LiteralPath $pf -Algorithm SHA256).Hash
    }
}

# 同时记录更新前已被用户修改过的受管文件指纹，确保更新后 100% 保留用户修改
$userModifiedHashes = @{}
$manifestFile = Join-Path $ResolvedAgentDir '.seep-omp-manifest.json'
if (Test-Path -LiteralPath $manifestFile) {
    try {
        $rawMan = [System.IO.File]::ReadAllText($manifestFile, [System.Text.Encoding]::UTF8)
        if ($rawMan.Length -gt 0 -and [int]$rawMan[0] -eq 0xFEFF) { $rawMan = $rawMan.Substring(1) }
        $manObj = $rawMan | ConvertFrom-Json
        if ($manObj -and $manObj.files) {
            foreach ($prop in $manObj.files.PSObject.Properties) {
                $full = Join-Path $ResolvedAgentDir ($prop.Name.Replace('/', '\').TrimStart('\'))
                if (-not (Test-Path -LiteralPath $full)) { continue }
                $curHash = (Get-FileHash -LiteralPath $full -Algorithm SHA256).Hash.ToLowerInvariant()
                if ([bool]$prop.Value.existedBefore -or ($curHash -ne ([string]$prop.Value.sha256).ToLowerInvariant())) {
                    $userModifiedHashes[$full] = $curHash
                }
            }
        }
    } catch { }
}

Write-Host "  当前版本     : v$oldVersion" -ForegroundColor White
Write-Host "  更新前 MCP   : $(if ($beforeMcp.Keys.Count) { $beforeMcp.Keys -join ', ' } else { '（无）' })" -ForegroundColor Gray

if ($DryRun) {
    Write-Host "`n  [DRY RUN] OMP 专属更新计划（不触碰 ~/.pi）：" -ForegroundColor Yellow
    Write-Host "    1. $(if ($NoPull) { '跳过 git pull（-NoPull）' } else { '拉取仓库最新提交（存在本地提交时使用 --rebase 保护）' })" -ForegroundColor Gray
    Write-Host "    2. 调用 setup\install-omp.ps1 -AgentDir `"$ResolvedAgentDir`" 执行 OMP 增量同步与自动备份" -ForegroundColor Gray
    Write-Host "    3. 校验 config.yml / models.yml 与原有 MCP 服务零丢失" -ForegroundColor Gray
    Write-Host "    4. $(if ($SkipVerify) { '跳过体检（-SkipVerify）' } else { '运行 setup\verify-omp.ps1 -Detailed 完成 OMP 全量体检' })" -ForegroundColor Gray
    Write-Host "`n  未修改任何文件。`n" -ForegroundColor Yellow
    exit 0
}

# 1. 拉取代码
Write-Step '1/4 拉取仓库更新'
$stashed = $false
if ($NoPull) {
    Write-Info '已指定 -NoPull，跳过 git pull'
} elseif (-not $isGitRepo) {
    Write-Warn2 '当前目录不是 Git 仓库，跳过 git pull'
} else {
    $proxyPort = Test-ProxyPort -Ports @(10808, 7897, 7890)
    $proxyArgs = if ($proxyPort) { @('-c', "http.proxy=http://127.0.0.1:$proxyPort", '-c', "https.proxy=http://127.0.0.1:$proxyPort") } else { @() }
    Push-Location $Root
    try {
        $dirty = & git status --porcelain 2>$null
        if ($dirty) {
            Write-Warn2 "工作区存在未提交改动，先 stash 暂存保护"
            & git stash push -u -m "seep-omp-update-$(Get-Date -Format 'yyyyMMdd-HHmmss')" 2>&1 | ForEach-Object { Write-Info $_ }
            $stashed = $true
        }
        & git @proxyArgs pull --rebase origin main 2>&1 | ForEach-Object { Write-Info $_ }
        if ($LASTEXITCODE -ne 0) {
            Write-Fail 'git pull 失败，请检查网络/代理或冲突状态'
            if ($stashed) { Write-Warn2 '本地改动保存在 git stash 中，可用 git stash pop 恢复' }
            exit 1
        }
        Write-Ok '仓库已拉取最新更新'
    } finally { Pop-Location }
}

# 2. 调用 OMP 专属安装器（绝不调用 install.ps1 / install-pi.ps1）
Write-Step '2/4 同步 OMP 技能、扩展与 MCP 配置 (install-omp.ps1)'
$installParams = @{
    AgentDir    = $ResolvedAgentDir
    BrowserMode = $BrowserMode
    IdaMode     = $IdaMode
}
if (-not [string]::IsNullOrWhiteSpace($IdaRoot)) { $installParams['IdaRoot'] = $IdaRoot }

& (Join-Path $ScriptDir 'install-omp.ps1') @installParams
if ($LASTEXITCODE -ne 0) {
    Write-Fail "install-omp.ps1 执行失败（退出码 $LASTEXITCODE）"
    exit $LASTEXITCODE
}

# 3. 校验 OMP 原有数据零丢失
Write-Step '3/4 校验 OMP 用户配置与 MCP 零丢失'
$afterMcp = Read-McpKeysStrict -Path $McpJson
if (-not $afterMcp.Ok) {
    Write-Fail "更新后 mcp.json 解析失败: $($afterMcp.Error)"
    exit 1
}
$lostKeys = @($beforeMcp.Keys | Where-Object { $afterMcp.Keys -notcontains $_ })
if ($lostKeys.Count -gt 0) {
    Write-Fail "检测到原有 MCP 条目丢失: $($lostKeys -join ', ')"
    exit 1
}
Write-Ok "原有 MCP 条目完整保留 ($($beforeMcp.Keys.Count) 个)"

foreach ($pf in $protectedHashes.Keys) {
    if (-not (Test-Path -LiteralPath $pf)) {
        Write-Fail "受保护文件缺失: $pf"
        exit 1
    }
    $newHash = (Get-FileHash -LiteralPath $pf -Algorithm SHA256).Hash
    if ($newHash -ne $protectedHashes[$pf]) {
        Write-Fail "受保护文件哈希发生变化: $(Split-Path -Leaf $pf)"
        exit 1
    } else {
        Write-Ok "受保护文件未改动: $(Split-Path -Leaf $pf)"
    }
}

foreach ($uf in $userModifiedHashes.Keys) {
    if (-not (Test-Path -LiteralPath $uf)) {
        Write-Fail "用户修改过的受管文件丢失: $uf"
        exit 1
    }
    $newHash = (Get-FileHash -LiteralPath $uf -Algorithm SHA256).Hash.ToLowerInvariant()
    if ($newHash -ne $userModifiedHashes[$uf]) {
        Write-Fail "用户自定义修改在更新时被覆盖: $uf"
        exit 1
    }
}
if ($userModifiedHashes.Count -gt 0) {
    Write-Ok "用户自定义修改的受管文件全部完整保留 ($($userModifiedHashes.Count) 个)"
}

# 4. 运行 OMP 全量体检
if (-not $SkipVerify) {
    Write-Step '4/4 执行 OMP 全量体检 (verify-omp.ps1)'
    & (Join-Path $ScriptDir 'verify-omp.ps1') -AgentDir $ResolvedAgentDir -Detailed
    if ($LASTEXITCODE -ne 0) {
        Write-Fail "OMP 体检未通过（退出码 $LASTEXITCODE）"
        exit $LASTEXITCODE
    }
} else {
    Write-Step '4/4 跳过体检 (-SkipVerify)'
}

$newVersion = Get-Version
Write-Host "`n================================================================================" -ForegroundColor Green
Write-Host ("  OMP 工作台更新完成: v{0} -> v{1}（~/.pi 零触碰）" -f $oldVersion, $newVersion) -ForegroundColor Green
Write-Host "================================================================================`n" -ForegroundColor Green
if ($stashed) {
    Write-Warn2 "之前暂存的本地改动请执行 git -C `"$Root`" stash pop 恢复"
}
exit 0
