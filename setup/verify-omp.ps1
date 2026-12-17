#Requires -Version 5.1
<#
  Seep Reverse Lab — OMP (oh-my-pi) 全量体检与闭环验收脚本
  ------------------------------------------------------------------
  包含两部分：
    A. 原生仓库与核心工具链基准校验（复用 setup/verify.ps1，以临时 SEEP_AGENT_DIR 隔离指向 OMP 目录）
    B. OMP 专属接线、隔离护栏、入口一致性、所有权清单、扩展协议、MCP Schema 与日常零干扰验证
  用法：
    powershell -NoProfile -ExecutionPolicy Bypass -File .\setup\verify-omp.ps1
    powershell -NoProfile -ExecutionPolicy Bypass -File .\setup\verify-omp.ps1 -Detailed
    powershell -NoProfile -ExecutionPolicy Bypass -File .\setup\verify-omp.ps1 -Profile seep -Detailed
#>
[CmdletBinding()]
param(
    [Alias('Audit')]
    [switch]$Detailed,
    [string]$Profile = '',
    [string]$AgentDir = '',
    [switch]$SkipBaseVerify
)

$ErrorActionPreference = 'Continue'
try { [Console]::OutputEncoding = [System.Text.UTF8Encoding]::new($false); $OutputEncoding = [System.Text.UTF8Encoding]::new($false) } catch { }

$ScriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$Root      = Split-Path -Parent $ScriptDir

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

    $full   = [System.IO.Path]::GetFullPath($candidate).TrimEnd('\', '/')
    $piHome = [System.IO.Path]::GetFullPath((Join-Path $env:USERPROFILE '.pi')).TrimEnd('\', '/')

    if ($full.Equals($piHome, [System.StringComparison]::OrdinalIgnoreCase) -or
        $full.StartsWith($piHome + '\', [System.StringComparison]::OrdinalIgnoreCase) -or
        $full -match '(?i)(^|[\\/])\.pi([\\/]|$)') {
        throw "安全护栏拦截：OMP 体检脚本严禁指向原版 Pi 目录 ($full)！"
    }
    return $full
}

try {
    $ResolvedAgentDir = Resolve-SafeOmpAgentDir -ExplicitDir $AgentDir -ProfileName $Profile
} catch {
    Write-Host "  [FAIL] $($_.Exception.Message)" -ForegroundColor Red
    exit 2
}

$OmpExe = (Get-Command omp -ErrorAction SilentlyContinue).Source
if (-not $OmpExe -and (Test-Path -LiteralPath (Join-Path $env:LOCALAPPDATA 'omp\omp.exe'))) {
    $OmpExe = Join-Path $env:LOCALAPPDATA 'omp\omp.exe'
}

$script:OmpPass = 0
$script:OmpFail = @()
$script:OmpOpt  = @()

function Test-OmpItem {
    param(
        [string]$Name,
        [scriptblock]$Check,
        [string]$Fix,
        [switch]$Optional
    )
    $ok = $false
    $errMsg = ''
    try { $ok = [bool](& $Check) } catch { $ok = $false; $errMsg = $_.Exception.Message }
    if ($ok) {
        Write-Host ("  [√ PASS] {0}" -f $Name) -ForegroundColor Green
        $script:OmpPass++
    } elseif ($Optional) {
        Write-Host ("  [! OPTN] {0} ({1})" -f $Name, $Fix) -ForegroundColor Yellow
        $script:OmpOpt += @{ Name = $Name; Note = $Fix }
    } else {
        $tail = if ($errMsg) { " ($errMsg)" } else { '' }
        Write-Host ("  [X FAIL] {0}{1}" -f $Name, $tail) -ForegroundColor Red
        $script:OmpFail += @{ Name = $Name; Fix = $Fix }
    }
}

# ---------------------------------------------------------------- A. 运行原生基准校验
$baseRc = 0
if (-not $SkipBaseVerify) {
    $prevAgent = $env:SEEP_AGENT_DIR
    try {
        $env:SEEP_AGENT_DIR = $ResolvedAgentDir
        $baseArgs = @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', (Join-Path $ScriptDir 'verify.ps1'))
        if ($Detailed) { $baseArgs += '-Detailed' }
        & powershell @baseArgs
        $baseRc = $LASTEXITCODE
    } finally {
        if ($null -eq $prevAgent) { Remove-Item Env:SEEP_AGENT_DIR -ErrorAction SilentlyContinue }
        else { $env:SEEP_AGENT_DIR = $prevAgent }
    }
}

# ---------------------------------------------------------------- B. OMP 专属闭环检验
Write-Host "`n================================================================================" -ForegroundColor Cyan
Write-Host "       Seep Reverse Lab — OMP (oh-my-pi) 专项接线与安全隔离核验" -ForegroundColor Cyan
Write-Host "================================================================================" -ForegroundColor Cyan
Write-Host "  目标 OMP Agent 目录: $ResolvedAgentDir" -ForegroundColor White
Write-Host "  OMP 可执行文件     : $(if ($OmpExe) { $OmpExe } else { '未找到' })`n" -ForegroundColor White

Test-OmpItem "OMP 二进制可执行 (omp --version)" {
    if (-not $OmpExe) { return $false }
    $v = (& $OmpExe --version 2>&1 | Out-String).Trim()
    ($LASTEXITCODE -eq 0) -and ($v -match 'omp/\d+')
} "确认 omp 已安装于 PATH 或 %LOCALAPPDATA%\omp\omp.exe"

Test-OmpItem "根目录更新与体检入口一致隔离至 OMP (update.bat/ps1 + check.bat/ps1)" {
    $uBat = [System.IO.File]::ReadAllText((Join-Path $Root 'update.bat'), [System.Text.Encoding]::UTF8)
    $uPs1 = [System.IO.File]::ReadAllText((Join-Path $Root 'update.ps1'), [System.Text.Encoding]::UTF8)
    $cBat = [System.IO.File]::ReadAllText((Join-Path $Root 'check.bat'),  [System.Text.Encoding]::UTF8)
    $cPs1 = [System.IO.File]::ReadAllText((Join-Path $Root 'check.ps1'),  [System.Text.Encoding]::UTF8)
    ($uBat -match 'setup\\update-omp\.ps1') -and
    ($uPs1 -match 'setup\\update-omp\.ps1') -and
    ($cBat -match 'setup\\verify-omp\.ps1') -and
    ($cPs1 -match 'setup\\verify-omp\.ps1') -and
    (Test-Path -LiteralPath (Join-Path $ScriptDir 'update-omp.ps1'))
} "核查根目录 update.bat / update.ps1 / check.bat / check.ps1 是否全部指向 OMP 专属脚本"

Test-OmpItem "安装所有权清单在位且合法 (.seep-omp-manifest.json)" {
    $mp = Join-Path $ResolvedAgentDir '.seep-omp-manifest.json'
    if (-not (Test-Path -LiteralPath $mp)) { return $false }
    $m = ([System.IO.File]::ReadAllText($mp, [System.Text.Encoding]::UTF8)) | ConvertFrom-Json
    ($m.installedBy -eq 'seep-omp-installer') -and (@($m.files.PSObject.Properties).Count -ge 240)
} "运行 powershell -File setup\install-omp.ps1 生成受管文件所有权清单"

Test-OmpItem "OMP 原生拦截扩展已部署且使用 @oh-my-pi/pi-coding-agent 与闭包会话隔离" {
    $ext = Join-Path $ResolvedAgentDir 'extensions\security-audit-interceptor.ts'
    if (-not (Test-Path -LiteralPath $ext)) { return $false }
    $txt = [System.IO.File]::ReadAllText($ext, [System.Text.Encoding]::UTF8)
    $codeLines = ($txt -split "`r?`n" | Where-Object { $_ -notmatch '^\s*(//|\*|/\*)' }) -join "`n"
    ($codeLines -match '@oh-my-pi/pi-coding-agent') -and
    ($codeLines -notmatch '@earendil-works/pi-coding-agent') -and
    ($codeLines -notmatch 'action:\s*"transform"') -and
    ($codeLines -match 'Array\.isArray\(event\.systemPrompt\)') -and
    ($codeLines -match 'registerCommand\("lab"')
} "运行 powershell -File setup\install-omp.ps1 部署 OMP 原生扩展"

Test-OmpItem "无旧版冲突文件（全局静态 SYSTEM.md / load-system-prompt.ts 不存在）" {
    (-not (Test-Path -LiteralPath (Join-Path $ResolvedAgentDir 'SYSTEM.md'))) -and
    (-not (Test-Path -LiteralPath (Join-Path $ResolvedAgentDir 'extensions\load-system-prompt.ts')))
} "移除 ~/.omp/agent/SYSTEM.md 与 extensions/load-system-prompt.ts"

Test-OmpItem "纪律正文、中性底座与仓库定位标记均在位 (seep-system.md / AGENTS.md / seep-root.txt)" {
    (Test-Path -LiteralPath (Join-Path $ResolvedAgentDir 'seep-system.md')) -and
    (Test-Path -LiteralPath (Join-Path $ResolvedAgentDir 'AGENTS.md')) -and
    (Test-Path -LiteralPath (Join-Path $ResolvedAgentDir 'seep-root.txt'))
} "运行 powershell -File setup\install-omp.ps1 重新同步"

Test-OmpItem "全部 10 个核心技能已同步至 OMP 且 SKILL.md 零 BOM" {
    $required = @(
        'softseep', 'apkseep', 'exe-reverse', 'webseep', 'client-license-validation-bypass',
        'apk-reverse', 'ida-reverse', 'mcp-js-reverse-playbook', 'radare2', 'reverse-engineering'
    )
    foreach ($sk in $required) {
        $f = Join-Path $ResolvedAgentDir "skills\$sk\SKILL.md"
        if (-not (Test-Path -LiteralPath $f)) { return $false }
        $b = [System.IO.File]::ReadAllBytes($f)
        if ($b.Length -ge 3 -and $b[0] -eq 0xEF -and $b[1] -eq 0xBB -and $b[2] -eq 0xBF) { return $false }
    }
    return $true
} "运行 powershell -File setup\install-omp.ps1 重新同步技能并去除 BOM"

Test-OmpItem "OMP mcp.json 为合法 UTF-8 No BOM 且正确挂载 seep + js-reverse" {
    $mp = Join-Path $ResolvedAgentDir 'mcp.json'
    if (-not (Test-Path -LiteralPath $mp)) { return $false }
    $b = [System.IO.File]::ReadAllBytes($mp)
    if ($b.Length -ge 3 -and $b[0] -eq 0xEF -and $b[1] -eq 0xBB -and $b[2] -eq 0xBF) { return $false }
    $j = ([System.IO.File]::ReadAllText($mp, [System.Text.Encoding]::UTF8)) | ConvertFrom-Json
    ($null -ne $j.mcpServers.seep) -and
    ($j.mcpServers.seep.type -eq 'stdio') -and
    ($null -ne $j.mcpServers.'js-reverse') -and
    ($j.mcpServers.'js-reverse'.type -eq 'stdio')
} "运行 powershell -File setup\install-omp.ps1 生成 OMP 规范 mcp.json"

Test-OmpItem "OMP mcp.json 已接入 IDA Pro MCP（可选，无 IDA 自动降级 Radare2）" {
    $mp = Join-Path $ResolvedAgentDir 'mcp.json'
    if (-not (Test-Path -LiteralPath $mp)) { return $false }
    $j = ([System.IO.File]::ReadAllText($mp, [System.Text.Encoding]::UTF8)) | ConvertFrom-Json
    ($null -ne $j.mcpServers.ida) -and (Test-Path -LiteralPath $j.mcpServers.ida.command)
} "若已安装 IDA Pro，重跑 setup\install-omp.ps1 -IdaRoot <路径>" -Optional

Test-OmpItem "全量外部工具实跑验证（resolve-tools.ps1 -Verify 零缺失零降级）" {
    $raw = & powershell -NoProfile -ExecutionPolicy Bypass -File (Join-Path $ScriptDir 'resolve-tools.ps1') -Verify -Json | Out-String
    $rep = $raw | ConvertFrom-Json
    ($rep.summary.missing -eq 0) -and ($rep.summary.degraded -eq 0)
} "运行 powershell -File setup\resolve-tools.ps1 -Verify 排查异常工具"

Test-OmpItem "OMP render-system 正常加载技能与底座，且默认未泄露作战纪律（日常零干扰）" {
    if (-not $OmpExe) { return $false }
    $argsList = @('render-system')
    if (-not [string]::IsNullOrWhiteSpace($Profile)) { $argsList = @('--profile', $Profile) + $argsList }
    $out = (& $OmpExe @argsList 2>&1 | Out-String)
    ($LASTEXITCODE -eq 0) -and
    ($out -match 'softseep') -and
    ($out -match 'apkseep') -and
    ($out -notmatch '反退缩规则（十项硬约束）')
} "检查 ~/.omp/agent/extensions/security-audit-interceptor.ts 与 ~/.omp/agent/skills 是否加载异常"

Test-OmpItem "seep MCP 38 工具全量自检通过 (test_seep_mcp.py)" {
    $py = (Get-Command python -ErrorAction SilentlyContinue).Source
    if (-not $py) { return $false }
    & $py (Join-Path $Root 'Tool\mcp\test_seep_mcp.py') 2>&1 | Out-Null
    ($LASTEXITCODE -eq 0)
} "运行 python Tool\mcp\test_seep_mcp.py 查看报错明细"

Write-Host "`n--------------------------------------------------------------------------------" -ForegroundColor DarkGray
Write-Host ("  [OMP 专项核验] 通过: {0} 项 | 阻断失败: {1} 项 | 可选提示: {2} 项" -f $script:OmpPass, $script:OmpFail.Count, $script:OmpOpt.Count) -ForegroundColor White
foreach ($f in $script:OmpFail) {
    Write-Host ("    * [FAIL] {0} -> {1}" -f $f.Name, $f.Fix) -ForegroundColor Red
}
foreach ($o in $script:OmpOpt) {
    Write-Host ("    * [OPTN] {0} -> {1}" -f $o.Name, $o.Note) -ForegroundColor Yellow
}
Write-Host "================================================================================`n" -ForegroundColor Cyan

if ($baseRc -eq 0 -and $script:OmpFail.Count -eq 0) {
    Write-Host "  🎉 结论: Seep Reverse Lab (OMP 移植版) 处于 [READY / 完备就绪] 状态！" -ForegroundColor Green
    exit 0
}
exit 1
