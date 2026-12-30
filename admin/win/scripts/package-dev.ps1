# Nextcloud Sentinel Edition - ready-to-run folder of the Dev variant (Windows)
#
# SPDX-FileCopyrightText: 2026 Nextcloud Sentinel Project
# SPDX-License-Identifier: GPL-2.0-or-later
#
# Collects nextclouddev.exe, Qt, every library it needs from the Craft prefix and
# the attack simulator in one folder that runs on a machine without Craft, Qt or
# Visual Studio. Run it after: .\test-sentinel.ps1 -Build
#
# Usage: .\package-dev.ps1 [-OutputDir <new folder>] [-BuildType Release]
#
# Layout: the same as the Craft prefix, so Qt finds its files the same way.
#   bin\nextclouddev.exe, bin\*.dll, bin\qt.conf, plugins\, qml\, translations\
#   simulate-ransomware.py, COPYING

[CmdletBinding()]
param(
    [string]$OutputDir = "",
    [ValidateSet("Release", "RelWithDebInfo")]
    [string]$BuildType = "Release"
)

$ErrorActionPreference = "Stop"
$ProgressPreference = "SilentlyContinue"

$RepoDir = Split-Path -Parent (Split-Path -Parent (Split-Path -Parent $PSScriptRoot))
$BuildDir = Join-Path $RepoDir "build-windows-$BuildType-dev"
$CraftRoot = if ($env:SENTINEL_CRAFT_ROOT) { $env:SENTINEL_CRAFT_ROOT } else { "C:\CraftRoot" }
$Prefix = Join-Path $CraftRoot "windows-msvc2022_64-cl"
if (-not $OutputDir) { $OutputDir = Join-Path $RepoDir "nextclouddev-windows-x64" }

function Write-Step { param([string]$Message) Write-Host "[*] $Message" -ForegroundColor Green }

# Where Qt was built to keep its files, rather than a guess at the Craft layout
function Get-QtFolder {
    param([string]$Property)
    $qtpaths = Get-ChildItem "$Prefix\bin\*" -Include "qtpaths6.exe", "qtpaths.exe", "qmake6.exe", "qmake.exe" | Select-Object -First 1
    if (-not $qtpaths) { throw "No qtpaths or qmake in $Prefix\bin" }
    $folder = & $qtpaths.FullName -query $Property
    if (-not $folder -or -not (Test-Path $folder)) { throw "$Property is '$folder', which does not exist" }
    return $folder
}

if (-not (Test-Path "$BuildDir\bin\nextclouddev.exe")) { throw "Not built yet: $BuildDir\bin\nextclouddev.exe. Run .\test-sentinel.ps1 -Build first." }
if (-not (Test-Path "$Prefix\bin\Qt6Core.dll")) { throw "Craft prefix not found: $Prefix. Run .\install-craft.ps1, or set SENTINEL_CRAFT_ROOT." }
if (Test-Path $OutputDir) { throw "$OutputDir already exists. Remove it or pass another -OutputDir." }

$vswhere = "${env:ProgramFiles(x86)}\Microsoft Visual Studio\Installer\vswhere.exe"
if (-not (Test-Path $vswhere)) { throw "vswhere.exe not found; Visual Studio 2022 with the C++ tools is needed" }
$vsPath = & $vswhere -latest -products * -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath
$dumpbin = Get-ChildItem "$vsPath\VC\Tools\MSVC\*\bin\Hostx64\x64\dumpbin.exe" | Sort-Object FullName | Select-Object -Last 1
$crtDir = Get-ChildItem "$vsPath\VC\Redist\MSVC\*\x64\Microsoft.VC*.CRT" -Directory | Sort-Object FullName | Select-Object -Last 1
if (-not $dumpbin -or -not $crtDir) { throw "dumpbin.exe or the Visual C++ runtime not found under $vsPath" }

$bin = Join-Path $OutputDir "bin"
New-Item -ItemType Directory -Path $bin | Out-Null

Write-Step "Client"
# Named one by one: the build's bin folder also holds the tests. The virtual files
# plugins and shell extensions stay out on purpose: they register the same class
# ids as the official client and would take over its Explorer integration.
foreach ($name in @("nextclouddev.exe", "nextclouddevsync.dll", "nextclouddev_csync.dll", "sync-exclude.lst")) {
    Copy-Item "$BuildDir\bin\$name" $bin
}
$translations = Get-ChildItem $BuildDir -Recurse -Filter "client_*.qm"
if (-not $translations) { throw "No client_*.qm under $BuildDir" }
New-Item -ItemType Directory -Path "$bin\i18n" | Out-Null
$translations | Copy-Item -Destination "$bin\i18n" -Force

Write-Step "Qt plugins, QML modules, translations and WebEngine files"
foreach ($pair in @(@("plugins", "QT_INSTALL_PLUGINS"), @("qml", "QT_INSTALL_QML"), @("translations", "QT_INSTALL_TRANSLATIONS"))) {
    Copy-Item (Get-QtFolder $pair[1]) "$OutputDir\$($pair[0])" -Recurse
}
foreach ($folder in @("plugins\designer", "plugins\qmltooling", "plugins\sqldrivers\qsqlmysql.dll", "plugins\sqldrivers\qsqlpsql.dll", "plugins\sqldrivers\qsqlodbc.dll")) {
    if (Test-Path "$OutputDir\$folder") { Remove-Item "$OutputDir\$folder" -Recurse }
}
Get-ChildItem $OutputDir -Recurse -Include *.pdb, *.lib | Remove-Item
# Craft keeps these in bin\, a standard Qt in resources\
Get-ChildItem "$Prefix\bin\*", "$Prefix\resources\*" -Include "QtWebEngineProcess.exe", "qtwebengine_*.pak", "icudtl.dat", "v8_context_snapshot*.bin" -ErrorAction SilentlyContinue |
    Copy-Item -Destination $bin -Force
foreach ($name in @("QtWebEngineProcess.exe", "qtwebengine_resources.pak")) {
    if (-not (Test-Path "$bin\$name")) { throw "$name not found under $Prefix" }
}
# Qt from Craft has the prefix of the build machine compiled in
Set-Content -Path "$bin\qt.conf" -Encoding ASCII -Value @(
    "[Paths]", "Prefix = ..", "Binaries = bin", "Data = bin", "LibraryExecutables = bin",
    "Plugins = plugins", "QmlImports = qml", "Translations = translations")

Write-Step "Libraries (following the imports of every executable and DLL)"
Copy-Item "$($crtDir.FullName)\*.dll" $bin
# Loaded by name at run time, so not in any import table
Get-ChildItem "$Prefix\bin\*" -Include "libssl-3*.dll", "libcrypto-3*.dll", "libEGL.dll", "libGLESv2.dll", "d3dcompiler_47.dll", "opengl32sw.dll" |
    Copy-Item -Destination $bin -Force
$missing = @{}
$todo = @(Get-ChildItem $OutputDir -Recurse -Include *.exe, *.dll | ForEach-Object { $_.FullName })
while ($todo.Count -gt 0) {
    $names = @{}
    for ($i = 0; $i -lt $todo.Count; $i += 40) {
        $batch = $todo[$i..([Math]::Min($i + 39, $todo.Count - 1))]
        $out = & $dumpbin.FullName /nologo /dependents @batch
        if ($LASTEXITCODE -ne 0) { throw "dumpbin failed: $($out | Select-Object -Last 3)" }
        foreach ($line in $out) {
            if ($line -match '^\s+(\S+\.dll)\s*$') { $names[$Matches[1].ToLowerInvariant()] = $true }
        }
    }
    $todo = @()
    foreach ($name in $names.Keys) {
        if (Test-Path "$bin\$name") { continue }
        if (Test-Path "$Prefix\bin\$name") {
            Copy-Item "$Prefix\bin\$name" $bin
            $todo += "$bin\$name"
        } elseif ($name -notlike "api-ms-*" -and $name -notlike "ext-ms-*" -and -not (Test-Path "$env:SystemRoot\System32\$name")) {
            $missing[$name] = $true
        }
    }
}
if ($missing.Count -gt 0) { Write-Host "[!] Not found, probably used by an optional plugin: $($missing.Keys -join ', ')" -ForegroundColor Yellow }

Write-Step "Attack simulator and license"
Copy-Item "$RepoDir\test\scripts\simulate-ransomware.py", "$RepoDir\COPYING" $OutputDir

$files = Get-ChildItem $OutputDir -Recurse -File
Write-Step ("{0}: {1} files, {2:n0} MB" -f $OutputDir, $files.Count, (($files | Measure-Object Length -Sum).Sum / 1MB))
