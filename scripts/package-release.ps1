param(
    [string]$Version = "0.9.34",
    [string]$OutputDir = ""
)

$ErrorActionPreference = "Stop"

$RepoRoot = Split-Path -Parent $PSScriptRoot
$SrcDir = Join-Path $RepoRoot "src"
if ([string]::IsNullOrWhiteSpace($OutputDir)) {
    $OutputDir = Join-Path $RepoRoot "dist"
}

$CleanVersion = $Version.TrimStart("v")
if ([string]::IsNullOrWhiteSpace($CleanVersion) -or ($CleanVersion -notmatch '^[0-9]+\.[0-9]+\.[0-9]+([.-][A-Za-z0-9._-]+)?$')) {
    throw "Invalid -Version value: $Version"
}
# pluginstore requires the dynamic library at the zip root to be named exactly <id><ext>.
$BinName = "cpa-awsquick.dll"
$ZipName = "cpa-awsquick_${CleanVersion}_windows_amd64.zip"

New-Item -ItemType Directory -Force -Path $OutputDir | Out-Null
$ResolvedOut = (Resolve-Path $OutputDir).Path
$BinPath = Join-Path $ResolvedOut $BinName
$ZipPath = Join-Path $ResolvedOut $ZipName
$ChecksumsPath = Join-Path $ResolvedOut "checksums.txt"

Push-Location $SrcDir
$PrevCGOEnabled = $env:CGO_ENABLED
$PrevGOOS = $env:GOOS
$PrevGOARCH = $env:GOARCH
$PrevGOAMD64 = $env:GOAMD64
$PrevCGOFlags = $env:CGO_CFLAGS
try {
    $env:CGO_ENABLED = "1"
    $env:GOOS = "windows"
    $env:GOARCH = "amd64"
    $env:GOAMD64 = "v1"
    if ([string]::IsNullOrWhiteSpace($PrevCGOFlags)) {
        $env:CGO_CFLAGS = "-march=x86-64"
    } else {
        $env:CGO_CFLAGS = "-march=x86-64 $PrevCGOFlags"
    }

    Write-Host "Building $BinPath (pluginVersion=$CleanVersion)..."
    & go build -buildmode=c-shared -ldflags "-s -w -X main.pluginVersion=$CleanVersion" -o $BinPath ./cmd/plugin
    if ($LASTEXITCODE -ne 0) {
        throw "go build failed with exit code $LASTEXITCODE"
    }
}
finally {
    $env:CGO_ENABLED = $PrevCGOEnabled
    $env:GOOS = $PrevGOOS
    $env:GOARCH = $PrevGOARCH
    $env:GOAMD64 = $PrevGOAMD64
    $env:CGO_CFLAGS = $PrevCGOFlags
    Pop-Location
}
$HeaderPath = Join-Path $ResolvedOut "cpa-awsquick.h"
if (Test-Path $HeaderPath) {
    Remove-Item $HeaderPath -Force
}

# ZipArchiveMode lives in System.IO.Compression, which Windows PowerShell 5.1 does not load by default.
Add-Type -AssemblyName System.IO.Compression
Add-Type -AssemblyName System.IO.Compression.FileSystem
if (Test-Path $ZipPath) {
    Remove-Item $ZipPath -Force
}

$zip = [System.IO.Compression.ZipFile]::Open($ZipPath, [System.IO.Compression.ZipArchiveMode]::Create)
try {
    [System.IO.Compression.ZipFileExtensions]::CreateEntryFromFile(
        $zip,
        $BinPath,
        $BinName,
        [System.IO.Compression.CompressionLevel]::Optimal
    ) | Out-Null
}
finally {
    $zip.Dispose()
}

$hash = (Get-FileHash -Path $ZipPath -Algorithm SHA256).Hash.ToLowerInvariant()
$entry = "$hash  $ZipName"
$lines = @()
if (Test-Path $ChecksumsPath) {
    $lines = @(Get-Content -Path $ChecksumsPath | Where-Object { $_.Trim() -ne "" -and ($_ -notmatch "\s+$([regex]::Escape($ZipName))$") })
}
$lines += $entry
# Write UTF-8 without BOM so Windows PowerShell 5.1 checksums.txt stays compatible with sha256sum -c.
[System.IO.File]::WriteAllText($ChecksumsPath, ($lines -join "`n") + "`n", (New-Object System.Text.UTF8Encoding($false)))

Write-Host "Packaged:"
Write-Host "  DLL:       $BinPath"
Write-Host "  Archive:   $ZipPath"
Write-Host "  Checksums: $ChecksumsPath ($hash  $ZipName)"
