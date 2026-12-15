[CmdletBinding()]
param(
    [string]$Configuration = "Release",
    [switch]$SkipTests
)

$ErrorActionPreference = "Stop"
$ProgressPreference = "SilentlyContinue"
Set-Location $PSScriptRoot

$env:DOTNET_CLI_WORKLOAD_UPDATE_NOTIFY_DISABLE = "1"
$env:DOTNET_SKIP_FIRST_TIME_EXPERIENCE = "1"
$env:DOTNET_CLI_TELEMETRY_OPTOUT = "1"
$env:DOTNET_NOLOGO = "1"

# Read version from Directory.Build.props
[xml]$props = Get-Content "Directory.Build.props"
$Version = $props.Project.PropertyGroup.Version
if (-not $Version) { $Version = "1.0.1" }

Write-Host "==========================================" -ForegroundColor Cyan
Write-Host " SpectraNetworkManager v$Version Release and Packaging Pipeline" -ForegroundColor Cyan
Write-Host "==========================================" -ForegroundColor Cyan

# 1. Run all tests
if (-not $SkipTests) {
    Write-Host "`n[1/4] Running automated test suite..." -ForegroundColor Yellow
    dotnet test SpectraNetworkManager.sln -c $Configuration --no-restore --disable-build-servers -m:1
    if ($LASTEXITCODE -ne 0) {
        Write-Error "Tests failed! Aborting package build."
        exit $LASTEXITCODE
    }
    Write-Host "All test suites passed cleanly." -ForegroundColor Green
} else {
    Write-Host "`n[1/4] Skipping automated test suite (-SkipTests specified)." -ForegroundColor DarkGray
}

# 2. Publish binaries
Write-Host "`n[2/4] Publishing application and engine binaries (Self-Contained win-x64)..." -ForegroundColor Yellow
if (Test-Path "publish") {
    Remove-Item -Recurse -Force "publish"
}
New-Item -ItemType Directory -Force -Path "publish\app" | Out-Null
New-Item -ItemType Directory -Force -Path "publish\_stage" | Out-Null

function Get-BinaryComparisonVersion {
    param([string]$FilePath)
    try {
        $asm = [System.Reflection.AssemblyName]::GetAssemblyName($FilePath)
        if ($asm -and $asm.Version) {
            return $asm.Version
        }
    } catch { }
    try {
        $fvi = [System.Diagnostics.FileVersionInfo]::GetVersionInfo($FilePath)
        if ($fvi.FileVersion) {
            $parsed = $null
            if ([System.Version]::TryParse(($fvi.FileVersion -split '[^0-9.]')[0], [ref]$parsed)) {
                return $parsed
            }
        }
    } catch { }
    return $null
}

function Merge-PublishDirectory {
    param(
        [string]$SourceDir,
        [string]$DestDir
    )
    Get-ChildItem -Path $SourceDir -Recurse -File | ForEach-Object {
        $rel = $_.FullName.Substring($SourceDir.Length).TrimStart('\', '/')
        $target = Join-Path $DestDir $rel
        $targetParent = Split-Path -Parent $target
        if (-not (Test-Path $targetParent)) {
            New-Item -ItemType Directory -Force -Path $targetParent | Out-Null
        }

        if (-not (Test-Path $target)) {
            Copy-Item $_.FullName $target -Force
            return
        }

        if ($_.Extension -in @('.dll', '.exe')) {
            $srcVer = Get-BinaryComparisonVersion $_.FullName
            $dstVer = Get-BinaryComparisonVersion $target
            if ($srcVer -and $dstVer -and $srcVer -lt $dstVer) {
                # Never overwrite a higher assembly/file version with an older runtimepack copy
                return
            }
        }

        Copy-Item $_.FullName $target -Force
    }
}

$appStageTargets = @(
    @{ Name = "app"; Project = "src/SpectraNetworkManager.App/SpectraNetworkManager.App.csproj" },
    @{ Name = "browserhost"; Project = "src/SpectraNetworkManager.BrowserHost/SpectraNetworkManager.BrowserHost.csproj" },
    @{ Name = "commitapp"; Project = "src/SpectraCommitManager.App/SpectraCommitManager.App.csproj" },
    @{ Name = "commitprobe"; Project = "src/SpectraCommitManager.Probe/SpectraCommitManager.Probe.csproj" },
    @{ Name = "spectragravity"; Project = "src/SpectraGravity.App/SpectraGravity.App.csproj" }
)

foreach ($target in $appStageTargets) {
    $stageDir = Join-Path "publish\_stage" $target.Name
    dotnet publish $target.Project -c $Configuration -r win-x64 --self-contained true --no-restore --disable-build-servers -m:1 -o $stageDir
    if ($LASTEXITCODE -ne 0) { Write-Error "Publish $($target.Name) failed!"; exit $LASTEXITCODE }
    Merge-PublishDirectory -SourceDir (Resolve-Path $stageDir).Path -DestDir (Resolve-Path "publish\app").Path
}

dotnet publish src/SpectraNetworkManager.Engine/SpectraNetworkManager.Engine.csproj -c $Configuration -r win-x64 --self-contained true --no-restore --disable-build-servers -m:1 -o publish/engine
if ($LASTEXITCODE -ne 0) { Write-Error "Publish Engine failed!"; exit $LASTEXITCODE }

Remove-Item -Recurse -Force "publish\_stage"

# Verify zero assembly version downgrades across all published .deps.json manifests
Write-Host "`nVerifying published assembly versions against *.deps.json manifests..." -ForegroundColor Yellow
foreach ($pubDir in @("publish\app", "publish\engine")) {
    $pubRoot = (Resolve-Path $pubDir).Path
    foreach ($depsFile in Get-ChildItem -Path $pubRoot -Filter "*.deps.json") {
        $depsJson = Get-Content $depsFile.FullName -Raw | ConvertFrom-Json
        foreach ($tProp in $depsJson.targets.PSObject.Properties) {
            foreach ($libProp in $tProp.Value.PSObject.Properties) {
                if (-not $libProp.Value.runtime) { continue }
                foreach ($dllProp in $libProp.Value.runtime.PSObject.Properties) {
                    $relPath = $dllProp.Name
                    $fileName = Split-Path $relPath -Leaf
                    $expectedAsmStr = $dllProp.Value.assemblyVersion
                    if (-not $expectedAsmStr) { continue }
                    $actualPath = Join-Path $pubRoot $fileName
                    if (-not (Test-Path $actualPath)) { $actualPath = Join-Path $pubRoot $relPath }
                    if (-not (Test-Path $actualPath)) {
                        Write-Error "Missing runtime dependency '$fileName' required by $($depsFile.Name) ($($libProp.Name))"
                        exit 1
                    }
                    $actualVer = [System.Reflection.AssemblyName]::GetAssemblyName($actualPath).Version
                    $expectedVer = [System.Version]::Parse($expectedAsmStr)
                    if ($actualVer -lt $expectedVer) {
                        Write-Error "Assembly version downgrade detected in $($depsFile.Name): $fileName expected >= $expectedVer ($($libProp.Name)), found $actualVer"
                        exit 1
                    }
                }
            }
        }
    }
}
Write-Host "All published *.deps.json dependencies verified cleanly (0 downgrades)." -ForegroundColor Green

# Live smoke test for SpectraNetworkManager.BrowserHost Native Messaging protocol
Write-Host "Running BrowserHost Native Messaging smoke test..." -ForegroundColor Yellow
$browserHostExe = (Resolve-Path "publish\app\SpectraNetworkManager.BrowserHost.exe").Path
$bhIn = [System.IO.Path]::GetTempFileName()
$bhOut = [System.IO.Path]::GetTempFileName()
$bhErrFile = [System.IO.Path]::GetTempFileName()
try {
    $inStream = New-Object System.IO.MemoryStream
    foreach ($payloadText in @('{"type":"ping"}', '{"type":"get_rules"}')) {
        $msgBytes = [System.Text.Encoding]::UTF8.GetBytes($payloadText)
        $lenBytes = [BitConverter]::GetBytes([int]$msgBytes.Length)
        $inStream.Write($lenBytes, 0, 4)
        $inStream.Write($msgBytes, 0, $msgBytes.Length)
    }
    [System.IO.File]::WriteAllBytes($bhIn, $inStream.ToArray())

    $bhProc = Start-Process -FilePath $browserHostExe `
        -RedirectStandardInput $bhIn `
        -RedirectStandardOutput $bhOut `
        -RedirectStandardError $bhErrFile `
        -NoNewWindow -Wait -PassThru

    $outBytes = [System.IO.File]::ReadAllBytes($bhOut)
    $bhErr = if (Test-Path $bhErrFile) { [System.IO.File]::ReadAllText($bhErrFile) } else { "" }
    $responses = New-Object System.Collections.Generic.List[string]
    $pos = 0
    while (($pos + 4) -le $outBytes.Length) {
        $respLen = [BitConverter]::ToInt32($outBytes, $pos)
        $pos += 4
        if ($respLen -le 0 -or ($pos + $respLen) -gt $outBytes.Length) {
            throw "Malformed BrowserHost frame length ($respLen bytes at offset $pos / $($outBytes.Length))."
        }
        $responses.Add([System.Text.Encoding]::UTF8.GetString($outBytes, $pos, $respLen))
        $pos += $respLen
    }

    if ($bhProc.ExitCode -ne 0 -or $responses.Count -lt 2 -or ($responses[0] -notmatch '"pong"') -or ($responses[1] -notmatch '"rules_update"')) {
        Write-Error "BrowserHost smoke test failed! ExitCode=$($bhProc.ExitCode) Responses=$($responses.Count) OutBytes=$($outBytes.Length) StdErr=$bhErr"
        exit 1
    }
    Write-Host "BrowserHost smoke test passed cleanly (pong + rules_update received, exit 0)." -ForegroundColor Green
} finally {
    Remove-Item $bhIn, $bhOut, $bhErrFile -Force -ErrorAction SilentlyContinue
}

# Package and copy Browser Guard extension to publish folder
if (Test-Path "extensions/spectra-browser-guard") {
    $extFiles = Get-ChildItem "extensions/spectra-browser-guard" -File | Where-Object { $_.Extension -ne '.xpi' -and $_.Extension -ne '.zip' }
    Compress-Archive -Path $extFiles.FullName -DestinationPath "extensions/spectra-browser-guard/spectra-browser-guard.zip" -Force
    # Keep the official signed XPI if present; only copy unsigned zip if no XPI exists
    if (-not (Test-Path "extensions/spectra-browser-guard/spectra-browser-guard.xpi")) {
        Copy-Item "extensions/spectra-browser-guard/spectra-browser-guard.zip" "extensions/spectra-browser-guard/spectra-browser-guard.xpi" -Force
    }
    Copy-Item -Recurse -Force "extensions/spectra-browser-guard" "publish/app/extensions/spectra-browser-guard"
}
Write-Host "Published self-contained win-x64 binaries to publish/." -ForegroundColor Green

# 3. Compile Inno Setup installer
Write-Host "`n[3/4] Compiling Inno Setup installer..." -ForegroundColor Yellow
$isccCandidates = @(
    (Join-Path $env:LOCALAPPDATA "Programs\Inno Setup 6\ISCC.exe"),
    "C:\Program Files (x86)\Inno Setup 6\ISCC.exe",
    "C:\Program Files\Inno Setup 6\ISCC.exe"
)

$isccPath = $null
foreach ($cand in $isccCandidates) {
    if (Test-Path $cand) {
        $isccPath = $cand
        break
    }
}

if (-not $isccPath) {
    $cmd = Get-Command iscc.exe -ErrorAction SilentlyContinue
    if ($cmd) {
        $isccPath = $cmd.Source
    }
}

if (-not $isccPath) {
    Write-Warning "Inno Setup compiler (ISCC.exe) not found. Skipping installer exe creation."
} else {
    Write-Host "Using Inno Setup compiler: $isccPath" -ForegroundColor DarkGray
    $proc = Start-Process -FilePath $isccPath -ArgumentList "installer\SpectraNetworkManager.iss" -Wait -NoNewWindow -PassThru
    if ($proc.ExitCode -eq 0) {
        Write-Host "Installer created at installer\output\SpectraNetworkManager-v$Version-Setup.exe" -ForegroundColor Green
    } else {
        Write-Error "Inno Setup compilation failed with exit code $($proc.ExitCode)."
        exit $proc.ExitCode
    }
}

# Create Portable ZIP package
Write-Host "`nCreating Portable ZIP package..." -ForegroundColor Yellow
$portableZip = "installer\output\SpectraNetworkManager-v$Version-Portable.zip"
if (Test-Path $portableZip) {
    Remove-Item -Force $portableZip
}
Add-Type -AssemblyName System.IO.Compression.FileSystem
[System.IO.Compression.ZipFile]::CreateFromDirectory((Resolve-Path "publish\app").Path, (Join-Path (Resolve-Path "installer\output").Path "SpectraNetworkManager-v$Version-Portable.zip"), [System.IO.Compression.CompressionLevel]::Optimal, $false)
Write-Host "Portable package created at $portableZip" -ForegroundColor Green

# 4. Compute SHA-256 checksums
Write-Host "`n[4/4] Generating SHA-256 checksums..." -ForegroundColor Yellow
$installerExe = "installer\output\SpectraNetworkManager-v$Version-Setup.exe"
$hashes = @()
if (Test-Path $installerExe) {
    $hash = Get-FileHash $installerExe -Algorithm SHA256
    $hashes += "$($hash.Hash)  $($hash.Path | Split-Path -Leaf)"
    Write-Host "Installer SHA-256: $($hash.Hash)" -ForegroundColor Cyan
}
if (Test-Path $portableZip) {
    $zipHash = Get-FileHash $portableZip -Algorithm SHA256
    $hashes += "$($zipHash.Hash)  $($zipHash.Path | Split-Path -Leaf)"
    Write-Host "Portable ZIP SHA-256: $($zipHash.Hash)" -ForegroundColor Cyan
}
if ($hashes.Count -gt 0) {
    Set-Content -Path "installer\output\SHA256SUMS.txt" -Value ($hashes -join "`r`n")
}

Write-Host "`n==========================================" -ForegroundColor Green
Write-Host " Build and Packaging Complete for v$Version!" -ForegroundColor Green
Write-Host "==========================================" -ForegroundColor Green
