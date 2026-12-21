[CmdletBinding()]
param(
    [string]$CodexHome = $env:CODEX_HOME,
    [switch]$Check,
    [string[]]$Skills = @("codex-session-analysis")
)

$ErrorActionPreference = "Stop"

# Windows installs standalone atomic copies (no symlinks) and NEVER installs
# the Linux-only multi-harness `session-analysis` coordinator by default.
$ScriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$RepoRoot = Resolve-Path (Join-Path $ScriptDir "..")

if (-not $CodexHome) {
    $CodexHome = Join-Path $HOME ".codex"
}

$DestRoot = Join-Path $CodexHome "skills"
New-Item -ItemType Directory -Force -Path $DestRoot | Out-Null

foreach ($SkillName in $Skills) {
    if ($SkillName -eq "session-analysis") {
        Write-Warning "Skipping Linux-only coordinator 'session-analysis' on Windows."
        continue
    }

    $SourceDir = Join-Path (Join-Path $RepoRoot "skills") $SkillName
    $SkillFile = Join-Path $SourceDir "SKILL.md"
    if (-not (Test-Path -LiteralPath $SkillFile -PathType Leaf)) {
        throw "Skill source missing: $SkillFile"
    }

    $TargetDir = Join-Path $DestRoot $SkillName
    if ($Check) {
        $TargetSkill = Join-Path $TargetDir "SKILL.md"
        if (-not (Test-Path -LiteralPath $TargetSkill -PathType Leaf)) {
            throw "Skill not installed: $TargetSkill"
        }
        Write-Host "OK: $TargetDir"
        continue
    }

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
