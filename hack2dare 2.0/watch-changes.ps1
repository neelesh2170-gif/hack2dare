param(
    [string]$WatchPath = $PSScriptRoot,
    [string]$ReadmePath = (Join-Path $PSScriptRoot "README.md")
)

$ErrorActionPreference = "Stop"

if (-not (Test-Path $WatchPath)) {
    throw "Watch path not found: $WatchPath"
}

if (-not (Test-Path $ReadmePath)) {
    @"
# hack2dare

Project overview and change log.

## Overview

<!-- Describe your program, setup, and usage here -->

## Change Log

<!-- Auto-updated entries will appear below -->
"@ | Set-Content -Path $ReadmePath -Encoding UTF8
}

$watcher = New-Object System.IO.FileSystemWatcher
$watcher.Path = $WatchPath
$watcher.IncludeSubdirectories = $true
$watcher.NotifyFilter = [System.IO.NotifyFilters]'FileName, LastWrite, DirectoryName'
$watcher.EnableRaisingEvents = $true

$recentEvents = @{}

function Write-ChangeLogEntry {
    param(
        [string]$Action,
        [string]$RelativePath
    )

    $timestamp = Get-Date -Format "yyyy-MM-dd HH:mm:ss"
    $entry = "- ``$timestamp`` - **$Action**: ``$RelativePath``"
    Add-Content -Path $ReadmePath -Value $entry -Encoding UTF8
    Write-Host $entry
}

function Should-LogPath {
    param([string]$FullPath)

    if ([string]::IsNullOrWhiteSpace($FullPath)) { return $false }
    if ($FullPath -eq $ReadmePath) { return $false }
    if ($FullPath -like "*\.git\*") { return $false }
    if ($FullPath -match '\.(tmp|swp|bak)$' -or $FullPath -match '~$') { return $false }
    return $true
}

function Get-RelativePath {
    param([string]$FullPath)
    $base = $WatchPath.TrimEnd('\', '/') + '\'
    if ($FullPath.StartsWith($base, [System.StringComparison]::OrdinalIgnoreCase)) {
        return $FullPath.Substring($base.Length) -replace '\\', '/'
    }
    return $FullPath
}

Write-Host "Watching '$WatchPath' for changes. Updating '$ReadmePath'. Press Ctrl+C to stop."

try {
    while ($true) {
        $result = $watcher.WaitForChanged([System.IO.WatcherChangeTypes]::All, 1000)
        if ($result.TimedOut) { continue }

        $fullPath = Join-Path $WatchPath $result.Name
        if (-not (Should-LogPath -FullPath $fullPath)) { continue }

        $action = $result.ChangeType.ToString()
        $key = "$action|$fullPath"
        $now = Get-Date
        if ($recentEvents.ContainsKey($key) -and ($now - $recentEvents[$key]).TotalSeconds -lt 1.5) {
            continue
        }
        $recentEvents[$key] = $now

        $relPath = Get-RelativePath -FullPath $fullPath
        if ($result.ChangeType -eq [System.IO.WatcherChangeTypes]::Renamed -and $result.OldName) {
            $oldRel = Get-RelativePath -FullPath (Join-Path $WatchPath $result.OldName)
            Write-ChangeLogEntry -Action "Renamed" -RelativePath "$oldRel -> $relPath"
        } else {
            Write-ChangeLogEntry -Action $action -RelativePath $relPath
        }
    }
}
finally {
    $watcher.EnableRaisingEvents = $false
    $watcher.Dispose()
    Write-Host "File watcher stopped."
}
