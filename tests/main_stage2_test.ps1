$ErrorActionPreference = "Stop"

$repo = Split-Path -Parent $PSScriptRoot
$binary = Join-Path $PSScriptRoot "main_stage2_test.exe"
Push-Location $repo
try {
    & gcc -std=c11 -Wall -Wextra -Werror -Wno-unused-variable `
        -Wno-unused-but-set-variable -Wno-unused-function `
        -Itests/host_stubs -I. main.c cpu_bpu_correlator.c `
        tests/host_stubs/runtime_stubs.c -o $binary
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

    $output = & $binary -X -p 1 -i 1 2>&1 | Out-String
    if ($LASTEXITCODE -ne 0) {
        Write-Error "stage-two main executable failed:`n$output"
    }

    $markers = @(
        "STUB_CPU_BPU_INIT",
        "STUB_CPU_BPU_ADD_RECURSIVE tgid=1",
        "STUB_CPU_BPU_POLL",
        "[CPU_BPU_TIMELINE]",
        "[CPU_BPU_QUALITY]",
        "STUB_CPU_BPU_DESTROY"
    )
    foreach ($marker in $markers) {
        if (-not $output.Contains($marker)) {
            Write-Error "missing marker '$marker':`n$output"
        }
    }

    $cpuPolls = ([regex]::Matches($output, "STUB_CPU_BPU_POLL")).Count
    $bpuPolls = ([regex]::Matches($output, "STUB_BPU_POLL")).Count
    if ($cpuPolls -lt 3 -or $bpuPolls -lt 3) {
        Write-Error "shutdown did not drain both ring buffers: $output"
    }
    $cpuDestroy = $output.IndexOf("STUB_CPU_BPU_DESTROY")
    $bpuDestroy = $output.IndexOf("STUB_BPU_DESTROY")
    if ($cpuDestroy -lt 0 -or $bpuDestroy -lt 0 -or
        $cpuDestroy -gt $bpuDestroy) {
        Write-Error "collectors were not destroyed in reverse dependency order:`n$output"
    }
} finally {
    Pop-Location
}
