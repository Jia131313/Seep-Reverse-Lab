#Requires -Version 5.1
<#
  Seep Reverse Lab —— OMP (oh-my-pi) 安全卸载与备份还原脚本
  ------------------------------------------------------------------
  核心安全铁律：
    1. 绝不触碰原版 Pi：不读取 PI_CODING_AGENT_DIR / PI_CONFIG_DIR / SEEP_AGENT_DIR，
       仅接受显式 -AgentDir / SEEP_OMP_AGENT_DIR / -Profile（配合 OMP_CONFIG_DIR）；
       物理路径命中 ~/.pi 或含 .pi 路径段时立即硬拒绝（exit 2）。
    2. 严格所有权校验（Manifest + SHA-256）：
       - 必须基于 install-omp.ps1 生成的 .seep-omp-manifest.json 执行卸载；无清单时拒绝盲删。
       - 仅移除 manifest 中记录 existedBefore=false 且当前 SHA-256 仍与安装时完全一致的文件与 MCP 条目。
       - 用户安装前已存在的同名文件/技能/MCP、或安装后被用户修改的文件、或用户在技能目录中自建的文件，
         一律默认跳过保护（[SKIP-USER]），绝不列入删除清单！
    3. 相对路径安全还原 (-Restore)：先将备份目录规范解析为绝对路径，再做路径边界校验，
       杜绝相对路径截断错位或路径穿越。
    4. 严格失败退出码：mcp.json 解析异常、清单损坏、备份路径无效均输出 [FAIL] 并返回非零退出码。

  用法：
    powershell -ExecutionPolicy Bypass -File .\setup\uninstall-omp.ps1 -DryRun
    powershell -ExecutionPolicy Bypass -File .\setup\uninstall-omp.ps1
    powershell -ExecutionPolicy Bypass -File .\setup\uninstall-omp.ps1 -Restore .\seep-backup-20261215-110455
#>
[CmdletBinding()]
param(
    [string]$Profile = '',
    [string]$AgentDir = '',
    [switch]$DryRun,
    [string]$Restore = '',
    [switch]$Force
)

$ErrorActionPreference = 'Continue'
try { [Console]::OutputEncoding = [System.Text.UTF8Encoding]::new($false); $OutputEncoding = [System.Text.UTF8Encoding]::new($false) } catch { }

function Write-Act($m)  { Write-Host "  $(if ($DryRun) { '[DRY-RUN]' } else { '[REMOVE]' }) $m" -ForegroundColor Yellow }
function Write-Skip($m) { Write-Host "  [SKIP-USER] $m" -ForegroundColor Cyan }
function Write-Ok($m)   { Write-Host "  [OK] $m" -ForegroundColor Green }
function Write-Info($m) { Write-Host "  [..] $m" -ForegroundColor Gray }
function Write-Fail($m) { Write-Host "  [FAIL] $m" -ForegroundColor Red }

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
        throw "安全护栏拦截：OMP 卸载/还原程序严禁操作原版 Pi 目录 ($full)！"
    }
    if ($full.Equals($userHome, [System.StringComparison]::OrdinalIgnoreCase) -or $full.Length -le 3) {
        throw "安全护栏拦截：目标目录过于宽泛，拒绝操作 ($full)。"
    }
    return $full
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

try {
    $ResolvedAgentDir = Resolve-SafeOmpAgentDir -ExplicitDir $AgentDir -ProfileName $Profile
} catch {
    Write-Fail $_.Exception.Message
    exit 2
}

$AgentDirPrefix = $ResolvedAgentDir + '\'

# ============================================================================
# 分支 A：备份还原模式 (-Restore)
# ============================================================================
if ($PSBoundParameters.ContainsKey('Restore')) {
    if ([string]::IsNullOrWhiteSpace($Restore)) {
        Write-Fail "备份还原参数 -Restore 不能为空路径（已拦截，避免误进入卸载流程）。"
        exit 1
    }
    $restoreCandidate = $Restore.Trim()
    if (-not (Test-Path -LiteralPath $restoreCandidate)) {
        $underAgent = Join-Path $ResolvedAgentDir $restoreCandidate
        if (Test-Path -LiteralPath $underAgent) {
            $restoreCandidate = $underAgent
        } else {
            Write-Fail "备份目录不存在: $Restore"
            exit 1
        }
    }

    try {
        $restoreItem = Get-Item -LiteralPath $restoreCandidate -ErrorAction Stop
    } catch {
        Write-Fail "无法读取备份路径 ($Restore): $($_.Exception.Message)"
        exit 1
    }
    if (-not $restoreItem.PSIsContainer) {
        Write-Fail "指定的备份路径不是目录: $($restoreItem.FullName)"
        exit 1
    }

    # 关键修复：先将相对路径规范解析为绝对路径，并禁止自恢复或从父目录递归覆盖目标目录
    $restoreRootFull = [System.IO.Path]::GetFullPath($restoreItem.FullName).TrimEnd('\', '/')
    if ($restoreRootFull.Equals($ResolvedAgentDir, [System.StringComparison]::OrdinalIgnoreCase) -or
        $ResolvedAgentDir.StartsWith($restoreRootFull + '\', [System.StringComparison]::OrdinalIgnoreCase)) {
        Write-Fail "安全护栏拦截：备份源目录不得与目标目录相同或是其上级目录 ($restoreRootFull -> $ResolvedAgentDir)"
        exit 2
    }

    try {
        $backupFiles = @(Get-ChildItem -LiteralPath $restoreRootFull -Recurse -File -ErrorAction Stop)
    } catch {
        Write-Fail "枚举备份目录失败 ($restoreRootFull): $($_.Exception.Message)"
        exit 1
    }
    if ($backupFiles.Count -eq 0) {
        Write-Fail "备份目录为空，无可还原文件: $restoreRootFull"
        exit 1
    }

    Write-Host "`n=== Seep Reverse Lab (OMP) 备份还原$(if ($DryRun) { ' [预览模式]' } else { '' }) ===" -ForegroundColor Cyan
    Write-Host "  备份源目录: $restoreRootFull" -ForegroundColor White
    Write-Host "  目标目录  : $ResolvedAgentDir`n" -ForegroundColor White

    $restoredCount = 0
    $restoreFailed = 0
    foreach ($file in $backupFiles) {
        $fileFull = [System.IO.Path]::GetFullPath($file.FullName)
        if (-not $fileFull.StartsWith($restoreRootFull + '\', [System.StringComparison]::OrdinalIgnoreCase)) {
            Write-Fail "路径异常拦截，拒绝处理: $fileFull"
            $restoreFailed++
            continue
        }
        $rel     = $fileFull.Substring($restoreRootFull.Length + 1)
        $dstFull = [System.IO.Path]::GetFullPath((Join-Path $ResolvedAgentDir $rel))

        # 边界保护：确保还原目标严格落在 $ResolvedAgentDir 内
        if (-not $dstFull.StartsWith($AgentDirPrefix, [System.StringComparison]::OrdinalIgnoreCase)) {
            Write-Fail "路径越界拦截，拒绝写入目标目录之外: $dstFull"
            $restoreFailed++
            continue
        }

        try {
            if (Test-Path -LiteralPath $dstFull -PathType Container -ErrorAction Stop) {
                throw "目标位置被同名目录占用，无法还原文件: $dstFull"
            }
            # 预览与实际恢复共用检查。上级路径可能是普通文件，且其下还有多层待建目录。
            $dstDir = Split-Path -Parent $dstFull
            $ancestor = $dstDir
            while ($ancestor -and -not (Test-Path -LiteralPath $ancestor -ErrorAction Stop)) {
                $ancestor = Split-Path -Parent $ancestor
            }
            if (-not $ancestor -or -not (Test-Path -LiteralPath $ancestor -PathType Container -ErrorAction Stop)) {
                throw "目标父路径不可用，无法创建目录: $dstDir（现有路径: $ancestor）"
            }
            if ($DryRun) {
                Write-Host "  [DRY-RUN] 还原 $rel -> $dstFull" -ForegroundColor Cyan
                $restoredCount++
                continue
            }
            if ($ancestor -ne $dstDir) {
                New-Item -ItemType Directory -Path $dstDir -Force -ErrorAction Stop | Out-Null
            }

            $srcHash = Get-FileSha256 $fileFull
            Copy-Item -LiteralPath $fileFull -Destination $dstFull -Force -ErrorAction Stop
            $dstHash = Get-FileSha256 $dstFull
            if ($dstHash -ne $srcHash) {
                throw "还原后 SHA-256 校验不一致 (src=$srcHash, dst=$dstHash)"
            }
            Write-Ok "已还原 $rel -> $dstFull"
            $restoredCount++
        } catch {
            Write-Fail "还原失败 [$rel -> $dstFull]: $($_.Exception.Message)"
            $restoreFailed++
        }
    }

    if ($restoreFailed -gt 0) {
        Write-Fail "备份还原存在失败项（成功: $restoredCount，失败: $restoreFailed），请排查上方 [FAIL] 详情。"
        exit 1
    }

    $restoreMsg = if ($DryRun) { "备份还原预览完成（共 $restoredCount 个文件，未修改磁盘）" } else { "备份还原完成（共还原 $restoredCount 个文件，SHA-256 全部校验一致）" }
    Write-Ok $restoreMsg
    exit 0
}

# ============================================================================
# 分支 B：基于所有权清单 (.seep-omp-manifest.json) 的安全卸载
# ============================================================================
Write-Host "`n=== Seep Reverse Lab (OMP) 安全卸载$(if ($DryRun) { ' [预览模式]' } else { '' }) ===" -ForegroundColor Cyan
Write-Host "  目标目录: $ResolvedAgentDir" -ForegroundColor White
Write-Host "  隔离护栏: 已锁定 OMP 目录，~/.pi 不可达`n" -ForegroundColor Gray

$ManifestPath = Join-Path $ResolvedAgentDir '.seep-omp-manifest.json'
if (-not (Test-Path -LiteralPath $ManifestPath)) {
    Write-Info "未检测到 Seep OMP 安装清单 ($ManifestPath)。"
    Write-Info "为防止误删用户自行创建的同名文件、技能或 MCP 配置，卸载程序拒绝盲删。"
    Write-Info "若确认曾通过旧版本安装，请先运行 setup\install-omp.ps1 生成清单或手动核查后清理。"
    exit 0
}

try {
    $rawManifest = [System.IO.File]::ReadAllText($ManifestPath, [System.Text.Encoding]::UTF8)
    if ($rawManifest.Length -gt 0 -and [int]$rawManifest[0] -eq 0xFEFF) { $rawManifest = $rawManifest.Substring(1) }
    $manifest = $rawManifest | ConvertFrom-Json
    if (-not $manifest -or $manifest.installedBy -ne 'seep-omp-installer') {
        throw "清单缺少合法 installedBy 标记"
    }
} catch {
    Write-Fail "安装清单解析失败 ($ManifestPath): $($_.Exception.Message)"
    exit 1
}

$hadError      = $false
$removedFiles  = 0
$skippedFiles  = 0
$touchedDirs   = New-Object System.Collections.Generic.HashSet[string] ([System.StringComparer]::OrdinalIgnoreCase)

# 1. 按清单逐文件校验所有权与 SHA-256
if ($manifest.files) {
    foreach ($prop in $manifest.files.PSObject.Properties) {
        $rel  = $prop.Name.Replace('/', '\').TrimStart('\')
        $meta = $prop.Value
        $full = [System.IO.Path]::GetFullPath((Join-Path $ResolvedAgentDir $rel))

        if (-not $full.StartsWith($AgentDirPrefix, [System.StringComparison]::OrdinalIgnoreCase)) {
            Write-Fail "清单路径越界，已跳过: $rel"
            $hadError = $true
            continue
        }
        if (-not (Test-Path -LiteralPath $full)) { continue }

        $existedBefore = [bool]$meta.existedBefore
        $expectedHash  = [string]$meta.sha256
        $actualHash    = Get-FileSha256 $full

        if ($existedBefore -and (-not $Force)) {
            Write-Skip "文件安装前已存在（保留用户原有资产，可用 -Restore 还原）: $rel"
            $skippedFiles++
            continue
        }
        if (($actualHash -ne $expectedHash) -and (-not $Force)) {
            Write-Skip "文件已被用户修改（哈希不一致，拒绝删除）: $rel"
            $skippedFiles++
            continue
        }

        Write-Act "受管文件: $full"
        if (-not $DryRun) {
            try {
                Remove-Item -LiteralPath $full -Force -ErrorAction Stop
            } catch {
                Write-Fail "移除文件失败 ($full): $($_.Exception.Message)"
                $hadError = $true
                continue
            }
        }
        $removedFiles++

        # 记录涉及的子目录，后续仅清理已彻底变空的目录（保留含用户自建文件的目录）
        $parent = Split-Path -Parent $full
        while ($parent -and $parent.StartsWith($AgentDirPrefix, [System.StringComparison]::OrdinalIgnoreCase)) {
            [void]$touchedDirs.Add($parent)
            $parent = Split-Path -Parent $parent
        }
    }
}

# 1b. 清理仅由 Seep 产生的运行时标记文件（若存在）
foreach ($flagName in @('gemini-safe.flag', 'l1-log.flag')) {
    $fp = Join-Path $ResolvedAgentDir $flagName
    if (Test-Path -LiteralPath $fp) {
        Write-Act "运行时标记: $fp"
        if (-not $DryRun) { Remove-Item -LiteralPath $fp -Force }
    }
}

# 1c. 从深到浅仅移除已变空的技能/扩展子目录（若用户在技能目录里放了自己的文件，目录完整保留）
if (-not $DryRun) {
    $sortedDirs = @($touchedDirs | Sort-Object { $_.Length } -Descending)
    foreach ($d in $sortedDirs) {
        if (-not (Test-Path -LiteralPath $d)) { continue }
        # 不删除顶层 skills / extensions 根，只清其内部空目录
        if ($d.Equals((Join-Path $ResolvedAgentDir 'skills'), [System.StringComparison]::OrdinalIgnoreCase) -or
            $d.Equals((Join-Path $ResolvedAgentDir 'extensions'), [System.StringComparison]::OrdinalIgnoreCase)) {
            continue
        }
        $remaining = @(Get-ChildItem -LiteralPath $d -Force -ErrorAction SilentlyContinue)
        if ($remaining.Count -eq 0) {
            Remove-Item -LiteralPath $d -Force
        }
    }
}

# 2. 按清单严格校验并清理 mcp.json 中的受管 MCP 条目
$mcpPath = Join-Path $ResolvedAgentDir 'mcp.json'
$removedMcp = @()
$skippedMcp = @()
if ((Test-Path -LiteralPath $mcpPath) -and $manifest.mcpServers) {
    try {
        $rawMcp = [System.IO.File]::ReadAllText($mcpPath, [System.Text.Encoding]::UTF8)
        if ($rawMcp.Length -gt 0 -and [int]$rawMcp[0] -eq 0xFEFF) { $rawMcp = $rawMcp.Substring(1) }
        $mcpObj = $rawMcp | ConvertFrom-Json
        if ($null -eq $mcpObj) { throw "mcp.json 内容为空" }
    } catch {
        Write-Fail "mcp.json 解析失败 ($mcpPath): $($_.Exception.Message)"
        Write-Info "为避免破坏损坏配置，未修改 mcp.json，并将返回非零退出码。"
        $hadError = $true
        $mcpObj = $null
    }

    if ($null -ne $mcpObj -and $mcpObj.mcpServers) {
        foreach ($prop in $manifest.mcpServers.PSObject.Properties) {
            $srvName = $prop.Name
            $meta    = $prop.Value
            if (-not ($mcpObj.mcpServers.PSObject.Properties.Name -contains $srvName)) { continue }

            $existedBefore = [bool]$meta.existedBefore
            $expectedHash  = [string]$meta.configHash
            $currentEntry  = $mcpObj.mcpServers.$srvName
            $actualHash    = Get-StringSha256 ($currentEntry | ConvertTo-Json -Depth 10 -Compress)

            if ($existedBefore -and (-not $Force)) {
                Write-Skip "MCP 条目 [$srvName] 安装前已存在（保留用户原有配置）"
                $skippedMcp += $srvName
                continue
            }
            if (($actualHash -ne $expectedHash) -and (-not $Force)) {
                Write-Skip "MCP 条目 [$srvName] 已被用户自定义修改（配置哈希不一致，保留）"
                $skippedMcp += $srvName
                continue
            }

            $removedMcp += $srvName
            if (-not $DryRun) {
                $mcpObj.mcpServers.PSObject.Properties.Remove($srvName)
            }
        }

        if ($removedMcp.Count -gt 0) {
            Write-Act "从 mcp.json 移除受管条目: $($removedMcp -join ', ')（其余第三方与用户修改条目完整保留）"
            if (-not $DryRun) {
                try {
                    $outJson = ($mcpObj | ConvertTo-Json -Depth 10) + "`n"
                    [System.IO.File]::WriteAllText($mcpPath, $outJson, (New-Object System.Text.UTF8Encoding $false))
                } catch {
                    Write-Fail "写回 mcp.json 失败 ($mcpPath): $($_.Exception.Message)"
                    $hadError = $true
                }
            }
        }
    }
}

# 3. 清理安装清单本身（仅当全部无错误且非 DryRun）
if (-not $hadError) {
    Write-Act "安装所有权清单: $ManifestPath"
    if (-not $DryRun -and (Test-Path -LiteralPath $ManifestPath)) {
        Remove-Item -LiteralPath $ManifestPath -Force
    }
}

if ($hadError) {
    Write-Fail "卸载过程中出现错误（已移除文件: $removedFiles，保护跳过: $skippedFiles），请排查上方 [FAIL] 项。"
    exit 1
}

$doneMsg = if ($DryRun) {
    "预览完成（拟移除受管文件: $removedFiles，拟移除 MCP: $($removedMcp.Count)，用户保护跳过文件: $skippedFiles / MCP: $($skippedMcp.Count)；未修改磁盘）"
} else {
    "卸载完成（已移除受管文件: $removedFiles，已移除 MCP: $($removedMcp.Count)，用户保护跳过文件: $skippedFiles / MCP: $($skippedMcp.Count)）"
}
Write-Ok $doneMsg
exit 0
