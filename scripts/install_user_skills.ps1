[CmdletBinding()]
param(
    [string]$CodexHome = $env:CODEX_HOME,
    [string]$AgentsHome = $env:AGENTS_HOME,
    [string]$ClaudeHome = $env:CLAUDE_HOME,
    [string]$GeminiConfigHome = $env:GEMINI_CONFIG_HOME,
    [string]$BinDir = "",
    [switch]$Check,
    [switch]$AllSkills,
    [switch]$InstallArchiveCli,
    [string[]]$Skills = @("codex-session-analysis")
)

$ErrorActionPreference = "Stop"

# Windows installs standalone atomic copies (no symlinks required).
# Default mode installs only `codex-session-analysis` into `$CodexHome\skills`.
# Pass `-AllSkills` to install all 4 skills across `.codex`, `.agents`, `.claude`,
# and `.gemini\config` plus the `session-archive.cmd` wrapper in `%USERPROFILE%\.local\bin`.
$ScriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$RepoRoot = (Resolve-Path (Join-Path $ScriptDir "..")).Path

if (-not $CodexHome) {
    $CodexHome = Join-Path $HOME ".codex"
}
if (-not $AgentsHome) {
    $AgentsHome = Join-Path $HOME ".agents"
}
if (-not $ClaudeHome) {
    $ClaudeHome = Join-Path $HOME ".claude"
}
if (-not $GeminiConfigHome) {
    $GeminiConfigHome = Join-Path (Join-Path $HOME ".gemini") "config"
}
if (-not $BinDir) {
    $BinDir = Join-Path (Join-Path $HOME ".local") "bin"
}

if ($AllSkills) {
    $Skills = @(
        "codex-session-analysis",
        "claude-session-analysis",
        "agy-session-analysis",
        "session-analysis"
    )
    $DestRoots = @(
        (Join-Path $CodexHome "skills"),
        (Join-Path $AgentsHome "skills"),
        (Join-Path $ClaudeHome "skills"),
        (Join-Path $GeminiConfigHome "skills")
    )
    $InstallArchiveCli = $true
}
else {
    $DestRoots = @(
        (Join-Path $CodexHome "skills")
    )
}

function Install-SkillAtomic {
    param(
        [Parameter(Mandatory = $true)][string]$SkillName,
        [Parameter(Mandatory = $true)][string]$SourceDir,
        [Parameter(Mandatory = $true)][string]$DestRoot,
        [switch]$CheckOnly
    )

    $TargetDir = Join-Path $DestRoot $SkillName
    if ($CheckOnly) {
        $TargetSkill = Join-Path $TargetDir "SKILL.md"
        if (-not (Test-Path -LiteralPath $TargetSkill -PathType Leaf)) {
            throw "Skill not installed: $TargetSkill"
        }
        Write-Host "OK: $TargetDir"
        return
    }

    New-Item -ItemType Directory -Force -Path $DestRoot | Out-Null

    $StageDir = Join-Path $DestRoot ".$SkillName.staging.$PID"
    $BackupDir = Join-Path $DestRoot ".$SkillName.backup.$PID"
    foreach ($Tmp in @($StageDir, $BackupDir)) {
        if (Test-Path -LiteralPath $Tmp) {
            Remove-Item -LiteralPath $Tmp -Recurse -Force
        }
    }

    New-Item -ItemType Directory -Force -Path $StageDir | Out-Null
    Get-ChildItem -LiteralPath $SourceDir -Force | Where-Object { $_.Name -ne "__pycache__" } | ForEach-Object {
        Copy-Item -LiteralPath $_.FullName -Destination $StageDir -Recurse -Force
    }

    if (Test-Path -LiteralPath $TargetDir) {
        Move-Item -LiteralPath $TargetDir -Destination $BackupDir
    }

    try {
        Move-Item -LiteralPath $StageDir -Destination $TargetDir
        if (Test-Path -LiteralPath $BackupDir) {
            Remove-Item -LiteralPath $BackupDir -Recurse -Force
        }
    }
    catch {
        if (Test-Path -LiteralPath $TargetDir) {
            Remove-Item -LiteralPath $TargetDir -Recurse -Force
        }
        if (Test-Path -LiteralPath $BackupDir) {
            Move-Item -LiteralPath $BackupDir -Destination $TargetDir
        }
        if (Test-Path -LiteralPath $StageDir) {
            Remove-Item -LiteralPath $StageDir -Recurse -Force
        }
        throw
    }

    Write-Host "Installed $SkillName -> $TargetDir (standalone copy)"
}

foreach ($SkillName in $Skills) {
    if (-not $AllSkills -and $SkillName -eq "session-analysis") {
        Write-Warning "Skipping multi-harness coordinator 'session-analysis' in default single-skill mode (use -AllSkills to install all 4 skills)."
        continue
    }

    $SourceDir = Join-Path (Join-Path $RepoRoot "skills") $SkillName
    $SkillFile = Join-Path $SourceDir "SKILL.md"
    if (-not (Test-Path -LiteralPath $SkillFile -PathType Leaf)) {
        throw "Skill source missing: $SkillFile"
    }

    foreach ($DestRoot in $DestRoots) {
        Install-SkillAtomic -SkillName $SkillName -SourceDir $SourceDir -DestRoot $DestRoot -CheckOnly:$Check
    }
}

if ($InstallArchiveCli) {
    $ArchiverScript = Join-Path (Join-Path $RepoRoot "scripts") "session_archive.py"
    if (-not (Test-Path -LiteralPath $ArchiverScript -PathType Leaf)) {
        throw "Archiver script missing: $ArchiverScript"
    }
    $WrapperPath = Join-Path $BinDir "session-archive.cmd"
    if ($Check) {
        if (-not (Test-Path -LiteralPath $WrapperPath -PathType Leaf)) {
            throw "Archive CLI wrapper not installed: $WrapperPath"
        }
        Write-Host "OK: $WrapperPath"
    }
    else {
        New-Item -ItemType Directory -Force -Path $BinDir | Out-Null
        $WrapperContent = "@echo off`r`nuv run --no-project --with tzdata -- python `"$ArchiverScript`" %*`r`n"
        [System.IO.File]::WriteAllText($WrapperPath, $WrapperContent, [System.Text.UTF8Encoding]::new($false))
        Write-Host "Installed session-archive wrapper -> $WrapperPath"
        $PathEntries = ($env:PATH -split ";") | Where-Object { $_ } | ForEach-Object { $_.TrimEnd("\") }
        if ($PathEntries -notcontains $BinDir.TrimEnd("\")) {
            Write-Host "Note: add '$BinDir' to your User PATH to run 'session-archive' from any terminal."
        }
    }
}
