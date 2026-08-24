$ErrorActionPreference = "Stop"

$repo = Split-Path -Parent $PSScriptRoot
$binary = Join-Path $PSScriptRoot "main_stage1_test.exe"
Push-Location $repo
try {
    & gcc -std=c11 -Wall -Wextra -Werror -Wno-unused-variable `
        -Wno-unused-but-set-variable `
        -Wno-unused-function `
        -Itests/host_stubs -I. main.c cpu_bpu_correlator.c `
        tests/host_stubs/runtime_stubs.c `
        -o $binary
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

    $output = & $binary -B -p 1 -i 1 2>&1 | Out-String
    if ($LASTEXITCODE -ne 0) {
        Write-Error "main integration executable failed:`n$output"
    }

    $markers = @(
        "STUB_BPU_INIT",
        "STUB_BPU_ADD_RECURSIVE tgid=1",
        "STUB_BPU_POLL",
        "STUB_BPU_STATS",
        "STUB_BPU_SYSFS",
        "STUB_BPU_QUALITY",
        "STUB_BPU_DESTROY"
    )
    foreach ($marker in $markers) {
        if (-not $output.Contains($marker)) {
            Write-Error "missing marker '$marker':`n$output"
        }
    }
} finally {
    Pop-Location
}

