# TeleWEB for Windows
# Install (elevated PowerShell, from the extracted package directory):
#   powershell -ExecutionPolicy Bypass -File .\install.ps1
# Uninstall:
#   powershell -ExecutionPolicy Bypass -File .\install.ps1 -Uninstall
param([switch]$Uninstall)

$ErrorActionPreference = "Stop"
$Dest = Join-Path $env:ProgramData "teleweb"
$ServiceName = "TeleWEB"

function Assert-Admin {
    $id = [Security.Principal.WindowsIdentity]::GetCurrent()
    $p = New-Object Security.Principal.WindowsPrincipal($id)
    if (-not $p.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
        throw "Administrator rights are required. Re-run PowerShell as Administrator."
    }
}

Assert-Admin

if ($Uninstall) {
    sc.exe stop $ServiceName 2>$null | Out-Null
    $stopDeadline = (Get-Date).AddSeconds(10)
    while ((Get-Date) -lt $stopDeadline) {
        if (-not (Get-Process -Name "tgws" -ErrorAction SilentlyContinue)) { break }
        Start-Sleep -Milliseconds 250
    }
    if (Test-Path (Join-Path $Dest "tgws.exe")) {
        & (Join-Path $Dest "tgws.exe") stop 2>$null | Out-Null
        & (Join-Path $Dest "tgws.exe") svc-uninstall 2>$null | Out-Null
    }
    sc.exe delete $ServiceName 2>$null | Out-Null
    Write-Host "TeleWEB service removed. Files kept in $Dest (delete manually if not needed)."
    exit 0
}

$Src = $PSScriptRoot
if (-not (Test-Path (Join-Path $Src "tgws.exe"))) {
    throw "Missing tgws.exe next to install.ps1"
}
$hasDriver = (Test-Path (Join-Path $Src "WinDivert.dll")) -and ((Test-Path (Join-Path $Src "WinDivert64.sys")) -or (Test-Path (Join-Path $Src "WinDivert32.sys")))

# Stop any running service or standalone binary BEFORE overwriting locked exe / WinDivert driver files.
sc.exe stop $ServiceName 2>$null | Out-Null
$existingExe = Join-Path $Dest "tgws.exe"
if (Test-Path $existingExe) {
    & $existingExe stop 2>$null | Out-Null
}
$stopDeadline = (Get-Date).AddSeconds(6)
while ((Get-Date) -lt $stopDeadline) {
    $running = Get-Process -Name "tgws" -ErrorAction SilentlyContinue
    if (-not $running) { break }
    Start-Sleep -Milliseconds 250
}
if (Get-Process -Name "tgws" -ErrorAction SilentlyContinue) {
    throw "Existing tgws process did not stop within 6 seconds; stop it manually before upgrading."
}

New-Item -ItemType Directory -Force -Path $Dest | Out-Null
Copy-Item (Join-Path $Src "tgws.exe") $Dest -Force
if ($hasDriver) {
    Copy-Item (Join-Path $Src "WinDivert.dll") $Dest -Force
    if (Test-Path (Join-Path $Src "WinDivert64.sys")) {
        Copy-Item (Join-Path $Src "WinDivert64.sys") $Dest -Force
    }
    if (Test-Path (Join-Path $Src "WinDivert32.sys")) {
        Copy-Item (Join-Path $Src "WinDivert32.sys") $Dest -Force
    }
} else {
    Write-Host "WinDivert driver not bundled (Windows ARM64): transparent interception not supported." -ForegroundColor Yellow
}

& (Join-Path $Dest "tgws.exe") svc-install
if ($LASTEXITCODE -ne 0) { throw "tgws.exe svc-install failed (exit $LASTEXITCODE)" }
sc.exe start $ServiceName | Out-Null
if ($LASTEXITCODE -ne 0) { throw "sc.exe start $ServiceName failed (exit $LASTEXITCODE)" }
Start-Sleep -Seconds 3

Write-Host ""
Write-Host "TeleWEB installed."
Write-Host ("  state/logs: {0}" -f $Dest)
Write-Host "  status:     $Dest\tgws.exe status"
Write-Host ""
Write-Host "Note: the WinDivert kernel driver is installed on first start (signed by the WinDivert maintainer)."
