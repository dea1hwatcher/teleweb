# TeleWEB desktop build script (local developer helper).
# Windows: amd64/386/arm64 — standalone tgws.exe (WinUI 3 GUI + embedded WinDivert driver).
# Linux: amd64/arm64 — standalone tgws + installers.
# Produces packages under dist/.
param(
    [ValidateSet("all", "windows", "linux")]
    [string]$Platform = "all"
)

$ErrorActionPreference = "Stop"

$RootDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$SrcDir = Join-Path $RootDir "src"
$DistDir = Join-Path $RootDir "dist"

$GoPath = "go"
if (Test-Path "C:\Program Files\Go\bin\go.exe") { $GoPath = "C:\Program Files\Go\bin\go.exe" }

function Build-Target([string]$goos, [string]$goarch, [string]$outFile, [string]$tags = "") {
    Write-Host ">>> $goos/$goarch -> $outFile" -ForegroundColor Yellow
    $env:CGO_ENABLED = "0"
    $env:GOOS = $goos
    $env:GOARCH = $goarch
    Remove-Item Env:\GOARM -ErrorAction SilentlyContinue
    $ldflags = "-s -w"
    if ($goos -eq "windows" -and $tags -match "nativegui") {
        # GUI subsystem: double-clicking opens the window without a console
        # behind it. CLI output still works, because startConsole attaches the
        # process to the console it was launched from.
        $ldflags += " -H=windowsgui"
    }
    $buildArgs = @("build", "-trimpath", "-ldflags", $ldflags)
    if ($tags -ne "") { $buildArgs += @("-tags", $tags) }
    $buildArgs += @("-o", $outFile, ".")
    Push-Location $SrcDir
    try {
        & $GoPath @buildArgs
        if ($LASTEXITCODE -ne 0) { throw "build failed for $goos/$goarch" }
    } finally {
        Pop-Location
    }
}

New-Item -ItemType Directory -Force -Path $DistDir | Out-Null

$builtDirs = @()

# ---- Windows (standalone exe per architecture) ----
# amd64/386 get transparent mode (embedded WinDivert); arm64 has no WinDivert driver.
if ($Platform -in @("all", "windows")) {
    if (Test-Path "$RootDir\icon.png") {
        Copy-Item "$RootDir\icon.png" "$SrcDir\app_icon.png" -Force
    }
    Get-ChildItem $DistDir -File -Filter "tgws-windows-*.exe" -ErrorAction SilentlyContinue | Remove-Item -Force -ErrorAction SilentlyContinue

    $winTargets = @(
        @{ Arch = "amd64"; Driver = $true },
        @{ Arch = "386";   Driver = $true },
        @{ Arch = "arm64"; Driver = $false }
    )
    foreach ($t in $winTargets) {
        $arch = $t.Arch
        $dir = Join-Path $DistDir "teleweb-windows-$arch"
        if (Test-Path $dir) { Remove-Item $dir -Recurse -Force }
        New-Item -ItemType Directory -Force -Path $dir | Out-Null
        Build-Target "windows" $arch (Join-Path $dir "tgws.exe") "nativegui"
        if ($t.Driver) {
            Copy-Item (Join-Path $SrcDir "drivers\$arch\*") $dir -Force
            Copy-Item (Join-Path $SrcDir "drivers\LICENSE") (Join-Path $dir "WinDivert-LICENSE.txt") -Force
        }
        Copy-Item (Join-Path $RootDir "desktop\windows\install.ps1") $dir -Force
        # Single-file exe asset: driver is embedded in the binary.
        Copy-Item (Join-Path $dir "tgws.exe") (Join-Path $DistDir "tgws-windows-$arch.exe") -Force -ErrorAction SilentlyContinue
        $builtDirs += (Get-Item $dir)
    }
}

# ---- Linux amd64 / arm64 (transparent mode via iptables) ----
if ($Platform -in @("all", "linux")) {
    foreach ($arch in @("amd64", "arm64")) {
        $dir = Join-Path $DistDir "teleweb-linux-$arch"
        if (Test-Path $dir) { Remove-Item $dir -Recurse -Force }
        New-Item -ItemType Directory -Force -Path $dir | Out-Null
        Build-Target "linux" $arch (Join-Path $dir "tgws")
        Copy-Item (Join-Path $RootDir "desktop\linux\install.sh") $dir -Force
        Copy-Item (Join-Path $RootDir "desktop\linux\uninstall.sh") $dir -Force
        $builtDirs += (Get-Item $dir)
    }
}

# ---- Archives ----
Add-Type -AssemblyName System.IO.Compression
$tarExe = if ($env:SystemRoot) { Join-Path $env:SystemRoot "System32\tar.exe" } else { "tar" }
$hasTar = [bool](Get-Command $tarExe -ErrorAction SilentlyContinue)
$pyCmd = Get-Command python -ErrorAction SilentlyContinue
if (-not $pyCmd) { $pyCmd = Get-Command python3 -ErrorAction SilentlyContinue }

$pyZipScript = @'
import os, sys, zipfile
src, out = sys.argv[1], sys.argv[2]
with zipfile.ZipFile(out, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=9) as zf:
    for root, _, files in os.walk(src):
        for fname in sorted(files):
            full = os.path.join(root, fname)
            rel = os.path.relpath(full, src).replace(os.sep, "/")
            zi = zipfile.ZipInfo(rel)
            zi.create_system = 3
            zi.compress_type = zipfile.ZIP_DEFLATED
            is_exec = rel.endswith(".sh") or fname == "tgws"
            zi.external_attr = (0o100755 if is_exec else 0o100644) << 16
            with open(full, "rb") as fp:
                zf.writestr(zi, fp.read())
'@

foreach ($dir in $builtDirs) {
    if (-not $env:SystemRoot) {
        # Shell scripts must stay executable inside the Linux packages.
        Get-ChildItem $dir.FullName -Filter "*.sh" | ForEach-Object { chmod +x $_.FullName }
    }
    $zip = "$($dir.FullName).zip"
    if (Test-Path $zip) { Remove-Item $zip -Force }
    $packedWithPy = $false
    if ($pyCmd) {
        $pyZipScript | & $pyCmd.Source - $dir.FullName $zip
        if ($LASTEXITCODE -eq 0) { $packedWithPy = $true }
    }
    if (-not $packedWithPy) {
        # Both Compress-Archive and ZipFile.CreateFromDirectory emit backslash
        # separators on Windows, which breaks extraction on Linux/macOS. Write the
        # entries explicitly with forward slashes.
        $zipStream = [System.IO.File]::Create($zip)
        $archive = New-Object System.IO.Compression.ZipArchive($zipStream, [System.IO.Compression.ZipArchiveMode]::Create)
        try {
            foreach ($f in Get-ChildItem $dir.FullName -Recurse -File) {
                $rel = $f.FullName.Substring($dir.FullName.Length + 1).Replace('\', '/')
                $entry = $archive.CreateEntry($rel, [System.IO.Compression.CompressionLevel]::Optimal)
                $isExec = $rel.EndsWith(".sh") -or ($f.Name -eq "tgws")
                $entry.ExternalAttributes = $(if ($isExec) { 0x81ED -shl 16 } else { 0x81A4 -shl 16 })
                $es = $entry.Open()
                $fs = [System.IO.File]::OpenRead($f.FullName)
                try { $fs.CopyTo($es) } finally { $fs.Dispose(); $es.Dispose() }
            }
        } finally {
            $archive.Dispose()
            $zipStream.Dispose()
        }
    }
    $tgz = "$($dir.FullName).tar.gz"
    if (Test-Path $tgz) { Remove-Item $tgz -Force }
    $packedTgzWithPy = $false
    if ($pyCmd) {
        $pyTarScript = @'
import os, sys, tarfile
src, out, root_name = sys.argv[1], sys.argv[2], sys.argv[3]
with tarfile.open(out, "w:gz") as tf:
    for root, _, files in os.walk(src):
        for fname in sorted(files):
            full = os.path.join(root, fname)
            rel = os.path.relpath(full, src).replace(os.sep, "/")
            ti = tf.gettarinfo(full, arcname=f"{root_name}/{rel}")
            ti.mode = 0o755 if (rel.endswith(".sh") or fname == "tgws") else 0o644
            with open(full, "rb") as fp:
                tf.addfile(ti, fp)
'@
        $pyTarScript | & $pyCmd.Source - $dir.FullName $tgz $dir.Name
        if ($LASTEXITCODE -eq 0) { $packedTgzWithPy = $true }
    }
    if (-not $packedTgzWithPy) {
        if ($hasTar) {
            & $tarExe -czf $tgz -C $DistDir $dir.Name
        } else {
            Write-Warning "tar not found; skipping $($dir.Name).tar.gz"
        }
    }
    Write-Host "packed $($dir.Name)" -ForegroundColor Green
}

Write-Host "`nDesktop packages ready in $DistDir" -ForegroundColor Cyan
