# Nextcloud Sentinel Edition - start check for the package of package-dev.ps1
#
# SPDX-FileCopyrightText: 2026 Nextcloud Sentinel Project
# SPDX-License-Identifier: GPL-2.0-or-later
#
# For a disposable machine (CI): starts nextclouddev.exe next to a made-up
# configuration of the official client, and checks that it stays alive, loads
# nothing from outside its folder and Windows, and leaves the official files alone.
# It refuses to run where a real configuration exists.
#
# Usage: .\smoke-test-package.ps1 -PackageDir <folder>

[CmdletBinding()]
param([Parameter(Mandatory)] [string]$PackageDir)

$ErrorActionPreference = "Stop"

$PackageDir = (Resolve-Path $PackageDir).Path
$exe = Join-Path $PackageDir "bin\nextclouddev.exe"
$official = Join-Path $env:APPDATA "Nextcloud"
$dev = Join-Path $env:APPDATA "NextcloudDev"
$runKey = "HKCU:\Software\Microsoft\Windows\CurrentVersion\Run"
$crashLog = Join-Path $env:TEMP "NextcloudDev-crash.log"
$clientLog = Join-Path $env:TEMP "nextclouddev-smoke.log"

foreach ($path in @($official, $dev, $crashLog)) {
    if (Test-Path $path) { throw "$path exists: this check is only for a disposable machine" }
}
if ((Get-ItemProperty $runKey -ErrorAction SilentlyContinue).Nextcloud) { throw "The official client is set to start with Windows: this check is only for a disposable machine" }

New-Item -ItemType Directory -Path $official | Out-Null
Set-Content "$official\nextcloud.cfg" -Encoding ASCII -Value "[General]", "clientVersion=3.0.0", "official=untouched"
if (-not (Test-Path $runKey)) { New-Item $runKey -Force | Out-Null }
Set-ItemProperty $runKey -Name "Nextcloud" -Value "C:\official\nextcloud.exe"

function Get-Fingerprint {
    $files = Get-ChildItem $official -Recurse -File | Sort-Object FullName | ForEach-Object { "$($_.FullName) $((Get-FileHash $_.FullName).Hash)" }
    return (@($files) + (Get-ItemProperty $runKey).Nextcloud) -join "`n"
}
$before = Get-Fingerprint

# Only Windows itself on the PATH: no Qt, Craft or Visual Studio to lean on
$env:PATH = "$env:SystemRoot\System32;$env:SystemRoot"
Get-ChildItem env: | Where-Object { $_.Name -like "QT*" } | ForEach-Object { Remove-Item "env:$($_.Name)" }

Write-Host "== Start for 25 seconds"
$process = Start-Process $exe -ArgumentList "--logfile", "`"$clientLog`"" -PassThru
$null = $process.Handle # keeps ExitCode readable
Start-Sleep -Seconds 25
$process.Refresh()
$problems = @()
if ($process.HasExited) {
    $problems += "The client stopped by itself (exit code $($process.ExitCode))"
} else {
    $modules = @($process.Modules | ForEach-Object { $_.FileName })
    Write-Host "$($modules.Count) modules loaded, window: '$($process.MainWindowTitle)'"
    $foreign = @($modules | Where-Object { $_ -notlike "$PackageDir\*" -and $_ -notlike "$env:SystemRoot\*" })
    if ($foreign) { $problems += "Loaded from outside the package: $($foreign -join ', ')" }
    Get-Process nextclouddev, QtWebEngineProcess -ErrorAction SilentlyContinue | Stop-Process -Force
    $process.WaitForExit()
}

Write-Host "== Client log"
if (Test-Path $clientLog) { Get-Content $clientLog -Tail 40 }
if (Test-Path $crashLog) {
    Get-Content $crashLog -Tail 40
    $problems += "The client left a crash log"
}
Write-Host "== Files written"
Get-ChildItem $dev, $official -Recurse -File -ErrorAction SilentlyContinue | ForEach-Object { Write-Host $_.FullName }

if (-not (Test-Path "$dev\nextclouddev.cfg")) { $problems += "No $dev\nextclouddev.cfg: is this really the Dev variant?" }
if ($before -ne (Get-Fingerprint)) { $problems += "The configuration of the official client was modified" }

if ($problems) {
    $problems | ForEach-Object { Write-Host "::error::$_" }
    exit 1
}
Write-Host "The package starts and leaves the official configuration alone"
