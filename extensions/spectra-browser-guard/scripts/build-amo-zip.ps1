# ============================================================================
# Spectra Browser Guard — 1-Click Mozilla AMO & Extension ZIP Builder
# ============================================================================
# Packages ONLY the runtime WebExtension files (manifest, rules, background,
# popup, content.css, icons/*, and content/*) with Mozilla-compliant POSIX
# forward slashes ('/') into:
#   dist/spectra-browser-guard-v<version>-amo.zip
# Keeps your root source folder 100% clean!
# ============================================================================

[CmdletBinding()]
param()

$ErrorActionPreference = "Stop"
$extRoot = (Resolve-Path (Join-Path $PSScriptRoot "..")).Path
$manifestPath = Join-Path $extRoot "manifest.json"
$manifest = Get-Content -Path $manifestPath -Raw | ConvertFrom-Json
$ver = $manifest.version

$distDir = Join-Path $extRoot "dist"
if (-not (Test-Path $distDir)) {
    New-Item -ItemType Directory -Force -Path $distDir | Out-Null
}

# Remove older *-amo.zip builds from dist/ so only the current version remains
Get-ChildItem -Path $distDir -Filter "spectra-browser-guard-v*-amo.zip" -ErrorAction SilentlyContinue | Remove-Item -Force

$outZip = Join-Path $distDir "spectra-browser-guard-v$ver-amo.zip"
if (Test-Path $outZip) {
    Remove-Item -Path $outZip -Force
}

Add-Type -AssemblyName System.IO.Compression
Add-Type -AssemblyName System.IO.Compression.FileSystem

$includeRelativePaths = @(
    "manifest.json",
    "rules.json",
    "background.js",
    "content.css",
    "popup.html",
    "popup.js"
)

foreach ($iconFile in (Get-ChildItem -Path (Join-Path $extRoot "icons") -Filter "*.png" | Sort-Object Name)) {
    $includeRelativePaths += "icons/$($iconFile.Name)"
}

foreach ($contentFile in (Get-ChildItem -Path (Join-Path $extRoot "content") -Filter "*.js" | Sort-Object Name)) {
    $includeRelativePaths += "content/$($contentFile.Name)"
}

$zipStream = [System.IO.File]::Open($outZip, [System.IO.FileMode]::Create)
try {
    $archive = New-Object System.IO.Compression.ZipArchive($zipStream, [System.IO.Compression.ZipArchiveMode]::Create, $false)
    try {
        foreach ($relPath in $includeRelativePaths) {
            $fullPath = Join-Path $extRoot ($relPath -replace '/', '\')
            if (-not (Test-Path $fullPath)) {
                throw "Missing required extension file: $fullPath"
            }
            # Always store POSIX forward-slash paths inside the archive for Mozilla AMO & cross-platform Firefox compatibility
            [System.IO.Compression.ZipFileExtensions]::CreateEntryFromFile(
                $archive,
                $fullPath,
                $relPath,
                [System.IO.Compression.CompressionLevel]::Optimal
            ) | Out-Null
        }
    } finally {
        $archive.Dispose()
    }
} finally {
    $zipStream.Dispose()
}

Write-Host "[Spectra Browser Guard] Packaged v$ver cleanly -> $outZip" -ForegroundColor Green
