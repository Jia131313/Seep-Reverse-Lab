#Requires -Version 5.1
<#
  Seep Reverse Lab —— 一键部署到 OMP (oh-my-pi) 运行环境（含所有权清单与 Pi 隔离护栏）
  ------------------------------------------------------------------
  安全与隔离特性：
    1. 严格目录隔离：仅支持默认 ~/.omp/agent、-Profile <name>（配合 OMP_CONFIG_DIR）、
       显式 -AgentDir 或 SEEP_OMP_AGENT_DIR；绝不读取 PI_CODING_AGENT_DIR / PI_CONFIG_DIR / SEEP_AGENT_DIR；
       物理路径命中 ~/.pi 或任意 .pi 段时立即报错终止（exit 2）。
    2. 完整备份保护：首次覆盖前自动备份原有 config.yml / mcp.json / AGENTS.md / seep-system.md /
       extensions/security-audit-interceptor.ts 以及已存在的同名技能目录。
    3. 严格 MCP 解析：若现有 mcp.json 语法损坏，默认报错终止（exit 1），绝不静默覆盖；
       仅显式传入 -ResetCorruptMcp 时才重建。
    4. 安装所有权清单 (.seep-omp-manifest.json)：记录每个写入文件的 existedBefore 与 SHA-256、
       以及每个写入 MCP 条目的 existedBefore 与配置指纹，供 uninstall-omp.ps1 精准卸载且零误删用户资产。
#>
[CmdletBinding()]
param(
    [string]$Profile = '',
    [string]$AgentDir = '',
    [ValidateSet('native', 'playwright')]
    [string]$BrowserMode = 'native',
    [ValidateSet('auto', 'headless', 'gui')]
    [string]$IdaMode = 'auto',
    [string]$ExtraToolbox = '',
    [string]$IdaRoot = '',
    [switch]$SkipIda,
    [switch]$SkipToolPaths,
    [switch]$ResetCorruptMcp,
    [switch]$ForceOverwrite
)

$ErrorActionPreference = 'Continue'
try { [Console]::OutputEncoding = [System.Text.UTF8Encoding]::new($false); $OutputEncoding = [System.Text.UTF8Encoding]::new($false) } catch { }

$ScriptDir      = Split-Path -Parent $MyInvocation.MyCommand.Path
$Root           = Split-Path -Parent $ScriptDir
$NormalizedRoot = $Root.Replace('\', '/')
$ToolDir        = Join-Path $Root 'Tool'
$ExtraToolboxRoot = if (-not [string]::IsNullOrWhiteSpace($ExtraToolbox)) {
    $ExtraToolbox.Trim()
} elseif (-not [string]::IsNullOrWhiteSpace($env:SEEP_EXTRA_TOOLBOX)) {
    $env:SEEP_EXTRA_TOOLBOX.Trim()
} else {
    ''
}

function Write-Ok($m)   { Write-Host "    [OK] $m" -ForegroundColor Green }
function Write-Warn($m) { Write-Host "    [!!] $m" -ForegroundColor Yellow }
function Write-Keep($m) { Write-Host "    [KEEP-USER] $m" -ForegroundColor Cyan }
function Write-Info($m) { Write-Host "    [..] $m" -ForegroundColor Gray }
function Write-Fail($m) { Write-Host "    [FAIL] $m" -ForegroundColor Red }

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

    $full     = [System.IO.Path]::GetFullPath($candidate).TrimEnd('\', '/')
    $piHome   = [System.IO.Path]::GetFullPath((Join-Path $env:USERPROFILE '.pi')).TrimEnd('\', '/')
    $userHome = [System.IO.Path]::GetFullPath($env:USERPROFILE).TrimEnd('\', '/')

    if ($full.Equals($piHome, [System.StringComparison]::OrdinalIgnoreCase) -or
        $full.StartsWith($piHome + '\', [System.StringComparison]::OrdinalIgnoreCase) -or
        $full -match '(?i)(^|[\\/])\.pi([\\/]|$)') {
        throw "安全护栏拦截：OMP 安装程序严禁写入原版 Pi 目录 ($full)！"
    }
    if ($full.Equals($userHome, [System.StringComparison]::OrdinalIgnoreCase) -or $full.Length -le 3) {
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

$SkillsDir    = Join-Path $ResolvedAgentDir 'skills'
$ExtDir       = Join-Path $ResolvedAgentDir 'extensions'
$ManifestPath = Join-Path $ResolvedAgentDir '.seep-omp-manifest.json'

function Write-Utf8NoBom([string]$Path, [string]$Content) {
    $dir = Split-Path -Parent $Path
    if ($dir -and -not (Test-Path -LiteralPath $dir)) {
        New-Item -ItemType Directory -Path $dir -Force | Out-Null
    }
    [System.IO.File]::WriteAllText($Path, $Content, (New-Object System.Text.UTF8Encoding $false))
}

function Read-Utf8Text([string]$Path) {
    $raw = [System.IO.File]::ReadAllText($Path, [System.Text.Encoding]::UTF8)
    if ($raw.Length -gt 0 -and [int]$raw[0] -eq 0xFEFF) { $raw = $raw.Substring(1) }
    return $raw
}

function Get-StringSha256([string]$Text) {
    $sha = [System.Security.Cryptography.SHA256]::Create()
    try {
        $bytes = [System.Text.Encoding]::UTF8.GetBytes($Text)
        $hash  = $sha.ComputeHash($bytes)
        return ([BitConverter]::ToString($hash)).Replace('-', '').ToLowerInvariant()
    } finally { $sha.Dispose() }
}

function Get-FileSha256([string]$Path) {
    return (Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash.ToLowerInvariant()
}

function Strip-BomIfPresent([string]$FilePath) {
    if (-not (Test-Path -LiteralPath $FilePath)) { return }
    $bytes = [System.IO.File]::ReadAllBytes($FilePath)
    if ($bytes.Length -ge 3 -and $bytes[0] -eq 0xEF -and $bytes[1] -eq 0xBB -and $bytes[2] -eq 0xBF) {
        $trimmed = New-Object byte[] ($bytes.Length - 3)
        [Array]::Copy($bytes, 3, $trimmed, 0, $trimmed.Length)
        [System.IO.File]::WriteAllBytes($FilePath, $trimmed)
    }
}

function Resolve-SeepPython {
    $cands = @()
    if ($env:SEEP_PYTHON) { $cands += $env:SEEP_PYTHON }
    foreach ($v in @(
        (Join-Path $ResolvedAgentDir 'seep-venv\Scripts\python.exe'),
        (Join-Path $env:USERPROFILE '.omp\agent\seep-venv\Scripts\python.exe')
    )) {
        if (Test-Path -LiteralPath $v) { $cands += $v }
    }
    $onPath = Get-Command python -ErrorAction SilentlyContinue
    if ($onPath) { $cands += $onPath.Source }
    $pyLauncher = Get-Command py -ErrorAction SilentlyContinue
    if ($pyLauncher) {
        foreach ($ver in @('3.12', '3.11', '3.13', '3.10')) {
            try {
                $cand = & py "-$ver" -c "import sys; print(sys.executable)" 2>$null
                if ($LASTEXITCODE -eq 0 -and $cand) { $cands += $cand.Trim() }
            } catch { }
        }
    }
    foreach ($c in ($cands | Select-Object -Unique)) {
        if (-not (Test-Path -LiteralPath $c)) { continue }
        try {
            & $c -c "import mcp" 2>$null | Out-Null
            if ($LASTEXITCODE -eq 0) { return (Resolve-Path -LiteralPath $c).Path }
        } catch { }
    }
    return $null
}

function Resolve-IdaInfo {
    $rootHit = $null
    $cands = @()
    if (-not [string]::IsNullOrWhiteSpace($IdaRoot)) { $cands += $IdaRoot }
    if (-not [string]::IsNullOrWhiteSpace($env:SEEP_IDA_ROOT)) { $cands += $env:SEEP_IDA_ROOT }
    $cands += @(
        'C:\Program Files\IDA Professional 9.4',
        'C:\Program Files\IDA Pro 9.4',
        'C:\Program Files\IDA Professional 9.3',
        'C:\Program Files\IDA Pro 9.3',
        'C:\Program Files\IDA Professional 9.2',
        'C:\Program Files\IDA Pro 9.2',
        'C:\Program Files\IDA Professional 9.1',
        'C:\Program Files\IDA Professional 9.0',
        'C:\Program Files\IDA Pro',
        'D:\Tool\IDA Pro'
    )
    foreach ($c in ($cands | Select-Object -Unique)) {
        if ($c -and (Test-Path -LiteralPath (Join-Path $c 'ida.exe'))) {
            $rootHit = (Resolve-Path -LiteralPath $c).Path
            break
        }
    }

    $pyCands = @()
    if ($env:SEEP_IDA_PYTHON) { $pyCands += $env:SEEP_IDA_PYTHON }
    if ($ExtraToolboxRoot -and (Test-Path -LiteralPath $ExtraToolboxRoot)) {
        $pyCands += @(
            (Join-Path $ExtraToolboxRoot 'mcp\ida-pro-mcp\venv\Scripts\python.exe'),
            (Join-Path $ExtraToolboxRoot 'mcp\rea\ida-venv\Scripts\python.exe')
        )
    }
    if ($mcpConfig -and $mcpConfig.mcpServers -and $mcpConfig.mcpServers.ida -and $mcpConfig.mcpServers.ida.command) {
        $pyCands += [string]$mcpConfig.mcpServers.ida.command
    }
    $pyCands += (Join-Path $ToolDir 'mcp\Tool\safe\ida-pro-mcp\.venv\Scripts\python.exe')
    if ($rootHit) {
        $pyCands += @(
            (Join-Path $rootHit 'python311\python.exe'),
            (Join-Path $rootHit 'python3\python.exe')
        )
    }

    $pyHit = $null
    $hasIdalib = $false
    foreach ($p in ($pyCands | Select-Object -Unique)) {
        if ($p -and (Test-Path -LiteralPath $p)) {
            try {
                $chk = (& $p -c "import ida_pro_mcp, importlib.util; print('IDALIB' if importlib.util.find_spec('idapro') else 'GUI')" 2>$null | Out-String).Trim()
                if ($LASTEXITCODE -eq 0 -and $chk) {
                    $pyHit = (Resolve-Path -LiteralPath $p).Path
                    $hasIdalib = ($chk -eq 'IDALIB')
                    break
                }
            } catch { }
        }
    }

    return [PSCustomObject]@{ IdaRoot = $rootHit; IdaPython = $pyHit; HasIdalib = $hasIdalib }
}

Write-Host "`n=================================================================" -ForegroundColor Cyan
Write-Host "  Seep Reverse Lab — OMP (oh-my-pi) 一键部署" -ForegroundColor Cyan
Write-Host "=================================================================" -ForegroundColor Cyan
Write-Host "  工作台根目录 : $Root" -ForegroundColor White
Write-Host "  目标 OMP 目录: $ResolvedAgentDir" -ForegroundColor White
Write-Host "  浏览器路线   : $BrowserMode" -ForegroundColor White

# 读取已有安装清单（多次重跑时继承首次安装前的 existedBefore 事实，避免洗白用户原有资产）
$prevFilesManifest = @{}
$prevMcpManifest   = @{}
$prevSkillManifest = @{}
if (Test-Path -LiteralPath $ManifestPath) {
    try {
        $pm = (Read-Utf8Text $ManifestPath) | ConvertFrom-Json
        if ($pm.files) {
            foreach ($p in $pm.files.PSObject.Properties) { $prevFilesManifest[$p.Name.ToLowerInvariant()] = $p.Value }
        }
        if ($pm.mcpServers) {
            foreach ($p in $pm.mcpServers.PSObject.Properties) { $prevMcpManifest[$p.Name] = $p.Value }
        }
        if ($pm.skills) {
            foreach ($p in $pm.skills.PSObject.Properties) { $prevSkillManifest[$p.Name.ToLowerInvariant()] = $p.Value }
        }
    } catch {
        Write-Warn "已有清单 .seep-omp-manifest.json 读取异常，将重新生成清单"
    }
}

# 0. 前置严格校验现有 mcp.json（若语法损坏先中止，避免半途落盘）
$dstMcp = Join-Path $ResolvedAgentDir 'mcp.json'
$mcpConfig = [PSCustomObject]@{
    '$schema'  = 'https://raw.githubusercontent.com/can1357/oh-my-pi/main/packages/coding-agent/src/config/mcp-schema.json'
    mcpServers = [PSCustomObject]@{}
}
$existingMcpKeysBefore = @{}
if (Test-Path -LiteralPath $dstMcp) {
    try {
        $parsedMcp = (Read-Utf8Text $dstMcp) | ConvertFrom-Json
        if ($null -eq $parsedMcp) { throw "JSON 内容为空" }
        $mcpConfig = $parsedMcp
        if ($mcpConfig.mcpServers) {
            foreach ($prop in $mcpConfig.mcpServers.PSObject.Properties) {
                $existingMcpKeysBefore[$prop.Name] = $true
            }
        }
    } catch {
        if (-not $ResetCorruptMcp) {
            Write-Fail "现有 mcp.json 语法损坏 ($dstMcp): $($_.Exception.Message)"
            Write-Info "已中止部署以保护您的配置。请先修复 JSON，或显式附加 -ResetCorruptMcp 重建。"
            exit 1
        }
        Write-Warn "现有 mcp.json 语法损坏，因显式指定 -ResetCorruptMcp，将在备份后重建"
    }
}

# ---------------------------------------------------------------- 1. 目录准备与完整备份
foreach ($d in @($ResolvedAgentDir, $SkillsDir, $ExtDir)) {
    if (-not (Test-Path -LiteralPath $d)) { New-Item -ItemType Directory -Path $d -Force | Out-Null }
}

$backupDir = Join-Path $ResolvedAgentDir ("seep-backup-" + (Get-Date -Format 'yyyyMMdd-HHmmss'))
$backupItems = @(
    'config.yml',
    'mcp.json',
    'AGENTS.md',
    'seep-system.md',
    'seep-root.txt',
    'extensions\security-audit-interceptor.ts',
    '.seep-omp-manifest.json'
)
$backed = 0
foreach ($rel in $backupItems) {
    $src = Join-Path $ResolvedAgentDir $rel
    if (Test-Path -LiteralPath $src) {
        $dst = Join-Path $backupDir $rel
        $dstParent = Split-Path -Parent $dst
        if (-not (Test-Path -LiteralPath $dstParent)) { New-Item -ItemType Directory -Path $dstParent -Force | Out-Null }
        Copy-Item -LiteralPath $src -Destination $dst -Force
        $backed++
    }
}

# 备份非清单记录的已有同名技能（保护用户手工创建的同名技能）
$srcSkills = Join-Path $ToolDir 'skill'
$skillSources = [ordered]@{}
if (Test-Path -LiteralPath $srcSkills) {
    foreach ($s in (Get-ChildItem -LiteralPath $srcSkills -Directory)) {
        if ($s.Name -eq 'safe-skills') {
            foreach ($sub in (Get-ChildItem -LiteralPath $s.FullName -Directory)) {
                $skillSources[$sub.Name] = $sub.FullName
            }
        } elseif ($s.Name -ne 'update') {
            $skillSources[$s.Name] = $s.FullName
        }
    }
}
foreach ($skName in $skillSources.Keys) {
    $dstSk = Join-Path $SkillsDir $skName
    $skKey = $skName.ToLowerInvariant()
    if ((Test-Path -LiteralPath $dstSk) -and (-not $prevSkillManifest.ContainsKey($skKey))) {
        $bakSk = Join-Path $backupDir "skills\$skName"
        $bakParent = Split-Path -Parent $bakSk
        if (-not (Test-Path -LiteralPath $bakParent)) { New-Item -ItemType Directory -Path $bakParent -Force | Out-Null }
        Copy-Item -LiteralPath $dstSk -Destination $bakSk -Recurse -Force
        $backed++
    }
}
if ($backed -gt 0) {
    Write-Ok "已备份原有 OMP 配置/资产 ($backed 项) -> $backupDir"
}

# 用于记录新清单与保留统计
$newFilesManifest  = [ordered]@{}
$newSkillsManifest = [ordered]@{}
$newMcpManifest    = [ordered]@{}
$script:PreservedUserFiles = 0
$script:PreservedUserMcps  = 0

function Test-ShouldPreserveUserFile {
    <#
      判断目标文件是否应跳过覆盖以保留用户修改：
      1. 若旧清单中记录了该文件且当前磁盘 SHA-256 != 清单记录的 SHA-256 -> 用户安装后修改过，必须保留；
      2. 若旧清单中记录了 existedBefore=true 且磁盘上当前仍存在（更新时不再覆写用户原有同名文件）；
      3. 磁盘上已有但旧清单未登记的文件也归用户所有，包括新版新增的同名文件。
      4. 若显式传入 -ForceOverwrite，则返回 $false 允许覆写。
    #>
    param([string]$RelPath)
    if ($ForceOverwrite) { return $false }
    $normRel  = $RelPath.Replace('/', '\').TrimStart('\')
    $full     = Join-Path $ResolvedAgentDir $normRel
    if (-not (Test-Path -LiteralPath $full -ErrorAction Stop)) { return $false }
    if (-not (Test-Path -LiteralPath $full -PathType Leaf -ErrorAction Stop)) {
        throw "目标文件位置已被目录占用，已停止写入: $full"
    }
    $keyLower = $normRel.ToLowerInvariant()
    if (-not $prevFilesManifest.ContainsKey($keyLower)) { return $true }

    $prev = $prevFilesManifest[$keyLower]
    if ([bool]$prev.existedBefore) { return $true }

    $expectedHash = [string]$prev.sha256
    $actualHash   = Get-FileSha256 $full
    if ($actualHash -ne $expectedHash) { return $true }
    return $false
}

function Record-ManagedFile {
    param([string]$RelPath, [bool]$ExistedBeforeWrite, [switch]$Preserved)
    $normRel  = $RelPath.Replace('/', '\').TrimStart('\')
    $full     = Join-Path $ResolvedAgentDir $normRel
    $keyLower = $normRel.ToLowerInvariant()
    if ($Preserved -and $prevFilesManifest.ContainsKey($keyLower)) {
        # 关键：保留用户修改时维持旧清单原始 sha256 与 existedBefore，确保后续卸载依然识别为“用户修改过”而受保护
        $prev = $prevFilesManifest[$keyLower]
        $newFilesManifest[$normRel] = [ordered]@{
            sha256        = [string]$prev.sha256
            existedBefore = [bool]$prev.existedBefore
        }
        return
    }
    $finalExistedBefore = if ($prevFilesManifest.ContainsKey($keyLower)) {
        [bool]$prevFilesManifest[$keyLower].existedBefore
    } else {
        $ExistedBeforeWrite
    }
    $newFilesManifest[$normRel] = [ordered]@{
        sha256        = (Get-FileSha256 $full)
        existedBefore = $finalExistedBefore
    }
}

# ---------------------------------------------------------------- 2. 同步 10 个核心 Skill（逐文件增量写入，保留用户修改与自建文件）
Write-Host "`n[1/5] 同步 10 个核心技能到 OMP ..." -ForegroundColor White
$syncedSkills = 0
foreach ($skName in $skillSources.Keys) {
    $srcDir = $skillSources[$skName]
    $dstDir = Join-Path $SkillsDir $skName
    $skKey  = $skName.ToLowerInvariant()
    $dirExistedBefore = if ($prevSkillManifest.ContainsKey($skKey)) {
        [bool]$prevSkillManifest[$skKey].existedBefore
    } else {
        Test-Path -LiteralPath $dstDir
    }
    if (-not (Test-Path -LiteralPath $dstDir)) {
        New-Item -ItemType Directory -Path $dstDir -Force -ErrorAction Stop | Out-Null
    }
    $srcRootFull = (Resolve-Path -LiteralPath $srcDir).Path.TrimEnd('\', '/')
    $skFiles = @()
    $skPreserved = 0
    foreach ($f in (Get-ChildItem -LiteralPath $srcRootFull -Recurse -File)) {
        $relInSkill = $f.FullName.Substring($srcRootFull.Length).TrimStart('\', '/')
        $relInAgent = "skills\$skName\$relInSkill"
        $dstFile    = Join-Path $ResolvedAgentDir $relInAgent
        if (Test-ShouldPreserveUserFile -RelPath $relInAgent) {
            Record-ManagedFile -RelPath $relInAgent -ExistedBeforeWrite $true -Preserved
            $skPreserved++
            $script:PreservedUserFiles++
            $skFiles += $relInAgent
            continue
        }
        $existedBefore = Test-Path -LiteralPath $dstFile
        $dstParent = Split-Path -Parent $dstFile
        if (-not (Test-Path -LiteralPath $dstParent)) {
            New-Item -ItemType Directory -Path $dstParent -Force -ErrorAction Stop | Out-Null
        }
        Copy-Item -LiteralPath $f.FullName -Destination $dstFile -Force -ErrorAction Stop
        if ($f.Name -eq 'SKILL.md') { Strip-BomIfPresent $dstFile }
        Record-ManagedFile -RelPath $relInAgent -ExistedBeforeWrite $existedBefore
        $skFiles += $relInAgent
    }
    $newSkillsManifest[$skName] = [ordered]@{
        existedBefore = $dirExistedBefore
        fileCount     = $skFiles.Count
    }
    $syncedSkills++
    if ($skPreserved -gt 0) {
        Write-Keep "skill: $skName（共 $($skFiles.Count) 个文件，保留用户已修改 $skPreserved 个）"
    } else {
        Write-Ok "skill: $skName ($($skFiles.Count) 个文件)"
    }
}
Write-Info "共同步 $syncedSkills 个技能（保留用户修改文件: $($script:PreservedUserFiles)，已校验无 UTF-8 BOM）"

# ---------------------------------------------------------------- 3. 同步提示词、仓库定位标记与 OMP 扩展
Write-Host "`n[2/5] 同步提示词与 OMP 原生拦截扩展 ..." -ForegroundColor White
$srcPrompt = Join-Path $ToolDir 'prompts'

$rootMarkerPath = Join-Path $ResolvedAgentDir 'seep-root.txt'
if (Test-ShouldPreserveUserFile -RelPath 'seep-root.txt') {
    Record-ManagedFile -RelPath 'seep-root.txt' -ExistedBeforeWrite $true -Preserved
    $script:PreservedUserFiles++
    Write-Keep "seep-root.txt（保留用户自定义修改）"
} else {
    $rootMarkerExisted = Test-Path -LiteralPath $rootMarkerPath
    Write-Utf8NoBom $rootMarkerPath ($Root + "`n")
    Record-ManagedFile -RelPath 'seep-root.txt' -ExistedBeforeWrite $rootMarkerExisted
    Write-Ok "seep-root.txt -> $Root"
}

$srcSystem = Join-Path $srcPrompt 'SYSTEM.md'
if (Test-Path -LiteralPath $srcSystem) {
    $dstSys = Join-Path $ResolvedAgentDir 'seep-system.md'
    if (Test-ShouldPreserveUserFile -RelPath 'seep-system.md') {
        Record-ManagedFile -RelPath 'seep-system.md' -ExistedBeforeWrite $true -Preserved
        $script:PreservedUserFiles++
        Write-Keep "prompt: seep-system.md（保留用户自定义修改）"
    } else {
        $existedSys = Test-Path -LiteralPath $dstSys
        Copy-Item -LiteralPath $srcSystem -Destination $dstSys -Force -ErrorAction Stop
        Record-ManagedFile -RelPath 'seep-system.md' -ExistedBeforeWrite $existedSys
        Write-Ok "prompt: seep-system.md (lab: 会话按需注入)"
    }
    $oldGlobalSystem = Join-Path $ResolvedAgentDir 'SYSTEM.md'
    if (Test-Path -LiteralPath $oldGlobalSystem) {
        Write-Warn "检测到静态全局 SYSTEM.md（$oldGlobalSystem），为避免干扰日常对话建议手工核查或移出"
    }
}

$srcAgents = Join-Path $srcPrompt 'AGENTS.md'
if (Test-Path -LiteralPath $srcAgents) {
    $dstAgents = Join-Path $ResolvedAgentDir 'AGENTS.md'
    if (Test-ShouldPreserveUserFile -RelPath 'AGENTS.md') {
        Record-ManagedFile -RelPath 'AGENTS.md' -ExistedBeforeWrite $true -Preserved
        $script:PreservedUserFiles++
        Write-Keep "prompt: AGENTS.md（保留用户自定义修改）"
    } else {
        $existedAgents = Test-Path -LiteralPath $dstAgents
        Copy-Item -LiteralPath $srcAgents -Destination $dstAgents -Force -ErrorAction Stop
        Record-ManagedFile -RelPath 'AGENTS.md' -ExistedBeforeWrite $existedAgents
        Write-Ok "prompt: AGENTS.md (中性底座，日常零干扰)"
    }
}

$srcInterceptor = Join-Path $srcPrompt 'extensions\security-audit-interceptor.ts'
if (Test-Path -LiteralPath $srcInterceptor) {
    $dstExt = Join-Path $ExtDir 'security-audit-interceptor.ts'
    if (Test-ShouldPreserveUserFile -RelPath 'extensions\security-audit-interceptor.ts') {
        Record-ManagedFile -RelPath 'extensions\security-audit-interceptor.ts' -ExistedBeforeWrite $true -Preserved
        $script:PreservedUserFiles++
        Write-Keep "extension: security-audit-interceptor.ts（保留用户自定义修改）"
    } else {
        $existedExt = Test-Path -LiteralPath $dstExt
        Copy-Item -LiteralPath $srcInterceptor -Destination $dstExt -Force -ErrorAction Stop
        Record-ManagedFile -RelPath 'extensions\security-audit-interceptor.ts' -ExistedBeforeWrite $existedExt
        Write-Ok "extension: security-audit-interceptor.ts (OMP 原生协议 + 会话闭包隔离 + /lab /seep-status /seep-check)"
    }
} else {
    Write-Fail "未找到扩展源码: $srcInterceptor"
    exit 1
}

# ---------------------------------------------------------------- 4. 无损增量合并 ~/.omp/agent/mcp.json (OMP 原生 Schema)
Write-Host "`n[3/5] 增量合并 OMP mcp.json ..." -ForegroundColor White
if (-not ($mcpConfig.PSObject.Properties.Name -contains '$schema')) {
    $mcpConfig | Add-Member -NotePropertyName '$schema' -NotePropertyValue 'https://raw.githubusercontent.com/can1357/oh-my-pi/main/packages/coding-agent/src/config/mcp-schema.json' -Force
}
if (-not $mcpConfig.mcpServers) {
    $mcpConfig | Add-Member -NotePropertyName 'mcpServers' -NotePropertyValue ([PSCustomObject]@{}) -Force
}

function Set-ManagedMcpServer {
    param([string]$Name, $EntryObj)
    $hasCurrent = ($mcpConfig.mcpServers.PSObject.Properties.Name -contains $Name)
    if ((-not $ForceOverwrite) -and $hasCurrent) {
        if (-not $prevMcpManifest.ContainsKey($Name)) {
            # 没有归属记录的同名条目保持原样，不纳入卸载清单。
            $script:PreservedUserMcps++
            Write-Keep "MCP [$Name] 已存在且不在旧清单中，保留用户配置"
            return $false
        }
        $prevMeta = $prevMcpManifest[$Name]
        $curHash  = Get-StringSha256 ($mcpConfig.mcpServers.$Name | ConvertTo-Json -Depth 10 -Compress)
        if ([bool]$prevMeta.existedBefore -or ($curHash -ne [string]$prevMeta.configHash)) {
            # 用户原有或手动修改过的 MCP 条目：保留用户配置，且清单维持旧指纹以便卸载继续保护
            $newMcpManifest[$Name] = [ordered]@{
                existedBefore = [bool]$prevMeta.existedBefore
                configHash    = [string]$prevMeta.configHash
            }
            $script:PreservedUserMcps++
            Write-Keep "MCP [$Name] 检测到用户自定义配置，已保留未覆盖"
            return $false
        }
    }
    $existedBefore = if ($prevMcpManifest.ContainsKey($Name)) {
        [bool]$prevMcpManifest[$Name].existedBefore
    } else {
        $existingMcpKeysBefore.ContainsKey($Name)
    }
    $mcpConfig.mcpServers | Add-Member -NotePropertyName $Name -NotePropertyValue $EntryObj -Force
    $fingerprint = Get-StringSha256 ($EntryObj | ConvertTo-Json -Depth 10 -Compress)
    $newMcpManifest[$Name] = [ordered]@{
        existedBefore = $existedBefore
        configHash    = $fingerprint
    }
    return $true
}

# 4.1 seep MCP (38 工具)
$seepPython = Resolve-SeepPython
if (-not $seepPython) {
    $seepPython = 'python'
    Write-Warn "未检测到已安装 mcp 库的 Python，暂写 'python'，请运行 setup\install-python.ps1"
} else {
    Write-Ok "seep Python 解释器: $seepPython"
}
$seepEntry = [PSCustomObject]@{
    type    = 'stdio'
    command = $seepPython
    args    = @("$NormalizedRoot/Tool/mcp/seep_mcp_server.py")
    cwd     = $Root
    timeout = 900000
    env     = [PSCustomObject]@{
        PYTHONIOENCODING        = 'utf-8'
        PYTHONDONTWRITEBYTECODE = '1'
        SEEP_ROOT               = $Root
        SEEP_OMP_AGENT_DIR      = $ResolvedAgentDir
    }
}
if (Set-ManagedMcpServer -Name 'seep' -EntryObj $seepEntry) {
    Write-Ok "MCP [seep] 已挂载 (38 工具, timeout=900s)"
}

# 4.2 js-reverse MCP（优先本地编译版）
$nodeExe = (Get-Command node -ErrorAction SilentlyContinue).Source
if (-not $nodeExe) { $nodeExe = 'node' }
$jsRevLocalCands = @()
if ($ExtraToolboxRoot) {
    $jsRevLocalCands += (Join-Path $ExtraToolboxRoot 'mcp\js-reverse-mcp\build\src\index.js')
}
$jsRevLocalCands += @(
    (Join-Path $ToolDir 'mcp\Tool\safe\js-reverse-mcp\build\src\index.js'),
    (Join-Path $ToolDir 'mcp\Tool\safe\js-reverse-mcp\node_modules\js-reverse-mcp\build\src\index.js')
)
$jsRevScript = $null
foreach ($c in $jsRevLocalCands) {
    if (Test-Path -LiteralPath $c) { $jsRevScript = (Resolve-Path -LiteralPath $c).Path; break }
}
if ($jsRevScript) {
    $jsRevEntry = [PSCustomObject]@{
        type    = 'stdio'
        command = $nodeExe
        args    = @($jsRevScript)
        cwd     = (Split-Path -Parent (Split-Path -Parent (Split-Path -Parent $jsRevScript)))
        timeout = 600000
        env     = [PSCustomObject]@{ PYTHONIOENCODING = 'utf-8' }
    }
    Write-Ok "MCP [js-reverse] 已挂载 (本地入口: $jsRevScript)"
} else {
    $jsRevEntry = [PSCustomObject]@{
        type    = 'stdio'
        command = 'npx'
        args    = @('-y', 'js-reverse-mcp')
        timeout = 600000
    }
    Write-Ok "MCP [js-reverse] 已挂载 (npx 回退模式)"
}
if (Set-ManagedMcpServer -Name 'js-reverse' -EntryObj $jsRevEntry) {
    if ($jsRevScript) { Write-Ok "MCP [js-reverse] 已挂载 (本地入口: $jsRevScript)" }
    else { Write-Ok "MCP [js-reverse] 已挂载 (npx 回退模式)" }
}

# 4.3 IDA Pro MCP
if (-not $SkipIda) {
    $idaInfo = Resolve-IdaInfo
    if ($idaInfo.IdaRoot -and $idaInfo.IdaPython) {
        $useHeadless = ($IdaMode -eq 'headless') -or ($IdaMode -eq 'auto' -and $idaInfo.HasIdalib)
        $idaArgs = if ($useHeadless) {
            @('-B', '-m', 'ida_pro_mcp.idalib_supervisor', '--stdio', '--max-workers', '1')
        } else {
            @('-B', '-m', 'ida_pro_mcp.server', '--transport', 'stdio')
        }
        $idaModeLabel = if ($useHeadless) { 'headless-idalib (66 工具开箱即用)' } else { 'gui-bridge' }
        $idaEntry = [PSCustomObject]@{
            type    = 'stdio'
            command = $idaInfo.IdaPython
            args    = $idaArgs
            timeout = 300000
            env     = [PSCustomObject]@{
                PYTHONIOENCODING        = 'utf-8'
                PYTHONDONTWRITEBYTECODE = '1'
                IDADIR                  = $idaInfo.IdaRoot
                SEEP_IDA_ROOT           = $idaInfo.IdaRoot
                IDA_MCP_MAX_WORKERS     = '1'
            }
        }
        if (Set-ManagedMcpServer -Name 'ida' -EntryObj $idaEntry) {
            Write-Ok "MCP [ida] 已挂载 [$idaModeLabel] (IDA=$($idaInfo.IdaRoot), py=$($idaInfo.IdaPython))"
        }
    } elseif ($idaInfo.IdaRoot) {
        Write-Warn "检测到 IDA ($($idaInfo.IdaRoot)) 但未找到可用 ida-pro-mcp Python 环境，暂不挂载 ida MCP"
    } else {
        Write-Info "未检测到 IDA Pro，已默认由内置 Radare2 引擎承接"
    }
}

# 4.4 浏览器路线处理
if ($BrowserMode -eq 'playwright') {
    $pwLocalCands = @()
    if ($ExtraToolboxRoot) {
        $pwLocalCands += (Join-Path $ExtraToolboxRoot 'mcp\playwright-mcp\node_modules\@playwright\mcp\cli.js')
    }
    $pwLocalCands += (Join-Path $ToolDir 'mcp\Tool\safe\playwright-mcp\cli.js')
    $pwCli = $null
    foreach ($c in $pwLocalCands) {
        if (Test-Path -LiteralPath $c) { $pwCli = (Resolve-Path -LiteralPath $c).Path; break }
    }
    if ($pwCli) {
        $pwEntry = [PSCustomObject]@{
            type    = 'stdio'
            command = $nodeExe
            args    = @($pwCli)
            timeout = 120000
        }
    } else {
        $pwEntry = [PSCustomObject]@{
            type    = 'stdio'
            command = 'npx'
            args    = @('-y', '@playwright/mcp@latest')
            timeout = 120000
        }
    }
    if (Set-ManagedMcpServer -Name 'playwright' -EntryObj $pwEntry) {
        Write-Ok "MCP [playwright] 已挂载"
    }
} else {
    Write-Info "浏览器路线采用 OMP 原生内置浏览器（eval browser + js-reverse）"
}

$finalMcpJson = ($mcpConfig | ConvertTo-Json -Depth 10) + "`n"
Write-Utf8NoBom $dstMcp $finalMcpJson
Write-Ok "mcp.json 已无损增量写入 ($dstMcp, UTF-8 No BOM)"

# 写入安装所有权清单（供 uninstall-omp.ps1 精准校验）
$manifestObj = [ordered]@{
    schemaVersion = 1
    installedBy   = 'seep-omp-installer'
    installedAt   = (Get-Date).ToString('o')
    repoRoot      = $Root
    agentDir      = $ResolvedAgentDir
    backupDir     = if ($backed -gt 0) { $backupDir } else { '' }
    skills        = $newSkillsManifest
    files         = $newFilesManifest
    mcpServers    = $newMcpManifest
}
Write-Utf8NoBom $ManifestPath (($manifestObj | ConvertTo-Json -Depth 8) + "`n")
Write-Ok "安装所有权清单已落盘: $ManifestPath ($($newFilesManifest.Count) 个受管文件, $($newMcpManifest.Count) 个受管 MCP)"

# ---------------------------------------------------------------- 5. 增量合并 tool-paths.local.json 与同步配置生成物
Write-Host "`n[4/5] 对齐本地工具链路径 ..." -ForegroundColor White
if (-not $SkipToolPaths) {
    $localPathFile = Join-Path $ScriptDir 'tool-paths.local.json'
    $localPaths = [ordered]@{}
    # 先保留已有的有效人工路径（防止未传 -ExtraToolbox 重跑时冲掉本机已对齐的本地路径）
    if (Test-Path -LiteralPath $localPathFile) {
        try {
            $oldObj = (Read-Utf8Text $localPathFile) | ConvertFrom-Json
            if ($oldObj -and $oldObj.tools) {
                foreach ($p in $oldObj.tools.PSObject.Properties) {
                    if ($p.Value -and (Test-Path -LiteralPath ([string]$p.Value))) {
                        $localPaths[$p.Name] = [string]$p.Value
                    }
                }
            }
        } catch { }
    }

    $ompAndroidVenv = Join-Path $env:USERPROFILE '.omp\agent\seep-toolbox\android\venv\Scripts'
    $probeMap = [ordered]@{
        'ida'           = @($IdaRoot, 'C:\Program Files\IDA Professional 9.4\ida.exe', 'C:\Program Files\IDA Pro 9.4\ida.exe', 'C:\Program Files\IDA Professional 9.3\ida.exe', 'C:\Program Files\IDA Pro 9.3\ida.exe')
        'frida'         = @((Join-Path $ompAndroidVenv 'frida.exe'))
        'objection'     = @((Join-Path $ompAndroidVenv 'objection.exe'))
        'apkid'         = @((Join-Path $ompAndroidVenv 'apkid.exe'))
        'frida-dexdump' = @((Join-Path $ompAndroidVenv 'frida-dexdump.exe'))
        'nuclei'        = @()
        'ffuf'          = @()
    }
    if ($ExtraToolboxRoot) {
        $probeMap['frida']  = @((Join-Path $ExtraToolboxRoot 'frida\venv\Scripts\frida.exe'), (Join-Path $ExtraToolboxRoot 'bin\frida.bat')) + $probeMap['frida']
        $probeMap['nuclei'] = @((Join-Path $ExtraToolboxRoot 'pentest\bin\nuclei.exe'), (Join-Path $ExtraToolboxRoot 'bin\nuclei.bat'))
        $probeMap['ffuf']   = @((Join-Path $ExtraToolboxRoot 'pentest\bin\ffuf.exe'), (Join-Path $ExtraToolboxRoot 'bin\ffuf.bat'))
    }
    foreach ($tid in $probeMap.Keys) {
        if ($localPaths.Contains($tid) -and (Test-Path -LiteralPath $localPaths[$tid])) { continue }
        foreach ($cand in $probeMap[$tid]) {
            if (-not [string]::IsNullOrWhiteSpace($cand) -and (Test-Path -LiteralPath $cand)) {
                $localPaths[$tid] = (Resolve-Path -LiteralPath $cand).Path
                break
            }
        }
    }
    $payload = [ordered]@{
        _comment = '人工/自动对齐的本机工具路径（不入 git，优先级最高）。'
        tools    = $localPaths
    }
    Write-Utf8NoBom $localPathFile (($payload | ConvertTo-Json -Depth 5) + "`n")
    Write-Ok "已写入本地工具映射 ($($localPaths.Count) 项) -> $localPathFile"
}

Write-Host "`n[5/5] 同步根目录 AGENTS.md 与辅助生成物 ..." -ForegroundColor White
$genScript = Join-Path $ScriptDir 'generate-configs.ps1'
if (Test-Path -LiteralPath $genScript) {
    & powershell -NoProfile -ExecutionPolicy Bypass -File $genScript | Out-Null
    Write-Ok "根目录 AGENTS.md 与 cordis.generated.yml 已同步"
}

Write-Host "`n=================================================================" -ForegroundColor Green
Write-Host "  Seep Reverse Lab 已完整部署到 OMP！" -ForegroundColor Green
Write-Host "=================================================================" -ForegroundColor Green
Write-Host @"

使用指南:
  1) 重新打开终端并运行: omp
  2) 日常对话零干扰；输入 lab： 或 /lab on 激活当前会话作战模式
  3) 终端内可用命令: /lab | /seep-status [--verify] | /seep-check | /seep-safe
  4) 完整体检: powershell -ExecutionPolicy Bypass -File "$Root\check.ps1" -Detailed

"@ -ForegroundColor Cyan

exit 0
