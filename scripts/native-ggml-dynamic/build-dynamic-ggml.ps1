$ErrorActionPreference = "Stop"
$repoRoot = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
$engineDir = Join-Path $repoRoot "src\SpectraGravity.Engine\Engine"
$workDir = Join-Path $env:TEMP "spectra_ggml_dynamic_build"
if (Test-Path $workDir) { Remove-Item -Recurse -Force $workDir }
New-Item -ItemType Directory -Force -Path $workDir | Out-Null

$vcvarsCandidates = @(
    "C:\Program Files\Microsoft Visual Studio\2022\Community\VC\Auxiliary\Build\vcvars64.bat",
    "C:\Program Files (x86)\Microsoft Visual Studio\2022\BuildTools\VC\Auxiliary\Build\vcvars64.bat",
    "C:\Program Files\Microsoft Visual Studio\2022\Professional\VC\Auxiliary\Build\vcvars64.bat",
    "C:\Program Files\Microsoft Visual Studio\2022\Enterprise\VC\Auxiliary\Build\vcvars64.bat"
)
$vcvars = $vcvarsCandidates | Where-Object { Test-Path $_ } | Select-Object -First 1
if (-not $vcvars) { throw "Visual Studio 2022 vcvars64.bat not found." }

@"
LIBRARY "ggml-base.dll"
EXPORTS
    ggml_backend_reg_name
    ggml_backend_reg_dev_count
    ggml_backend_reg_dev_get
    ggml_backend_dev_name
    ggml_backend_dev_type
    ggml_backend_dev_backend_reg
    ggml_backend_dev_init
"@ | Set-Content -Path (Join-Path $workDir "ggml-base.def") -Encoding ASCII

@"
LIBRARY "ggml-cpu.dll"
EXPORTS
    ggml_backend_cpu_reg
"@ | Set-Content -Path (Join-Path $workDir "ggml-cpu.def") -Encoding ASCII

$cppSrc = Join-Path $PSScriptRoot "ggml_backend_reg_dynamic.cpp"
$cmdScript = @"
call "$vcvars" >nul
if errorlevel 1 exit /b 1
cd /d "$workDir"
lib /NOLOGO /MACHINE:X64 /DEF:ggml-base.def /OUT:ggml-base.lib
if errorlevel 1 exit /b 1
lib /NOLOGO /MACHINE:X64 /DEF:ggml-cpu.def /OUT:ggml-cpu.lib
if errorlevel 1 exit /b 1
cl /nologo /O2 /MD /EHsc /std:c++17 "$cppSrc" /LD /Fe:ggml.dll ggml-base.lib ggml-cpu.lib kernel32.lib /link /MACHINE:X64
if errorlevel 1 exit /b 1
"@
$batFile = Join-Path $workDir "build.bat"
Set-Content -Path $batFile -Value $cmdScript -Encoding ASCII

& cmd.exe /c $batFile
if ($LASTEXITCODE -ne 0) { throw "Failed to compile dynamic ggml.dll (exit $LASTEXITCODE)" }

Copy-Item -Path (Join-Path $workDir "ggml.dll") -Destination (Join-Path $engineDir "ggml.dll") -Force
Write-Host "Built and installed dynamic-backend ggml.dll -> $engineDir\ggml.dll" -ForegroundColor Green

# Copy VC++ CRT & OpenMP x64 Redistributables so CPU inference works on fresh laptops without VC++ Redist
$redistRoots = @(
    "C:\Program Files\Microsoft Visual Studio\2022\Community\VC\Redist\MSVC",
    "C:\Program Files (x86)\Microsoft Visual Studio\2022\BuildTools\VC\Redist\MSVC"
)
foreach ($rRoot in $redistRoots) {
    if (-not (Test-Path $rRoot)) { continue }
    $verDir = Get-ChildItem -Path $rRoot -Directory | Sort-Object Name -Descending | Select-Object -First 1
    if (-not $verDir) { continue }
    $x64Dir = Join-Path $verDir.FullName "x64"
    $allRedistFiles = Get-ChildItem -Path $x64Dir -Recurse -File
    foreach ($dllName in @("vcomp140.dll", "msvcp140.dll", "msvcp140_1.dll", "msvcp140_2.dll", "vcruntime140.dll", "vcruntime140_1.dll")) {
        $found = $allRedistFiles | Where-Object { $_.Name -ieq $dllName } | Select-Object -First 1
        if ($found) {
            Copy-Item $found.FullName (Join-Path $engineDir $dllName) -Force
            Write-Host "Bundled redist DLL: $dllName ($($found.Length) bytes)" -ForegroundColor Cyan
        }
    }
    break
}
