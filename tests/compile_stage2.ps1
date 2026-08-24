$ErrorActionPreference = "Stop"

$repo = Split-Path -Parent $PSScriptRoot
Push-Location $repo
try {
    & powershell -ExecutionPolicy Bypass -File tests\compile_stage1.ps1
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

    & gcc -std=c11 -Wall -Wextra -Werror -Wno-unused-variable `
        -Wno-unused-but-set-variable `
        -Itests/host_stubs -I. -fsyntax-only cpu_bpu_trace_loader.c
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

    & gcc -std=c11 -Wall -Wextra -Werror -Wno-unused-variable `
        -Wno-unused-but-set-variable `
        -Itests/host_stubs -I. -fsyntax-only cpu_bpu_correlator.c
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

    & gcc -std=c11 -Wall -Wextra -Werror -Wno-unused-variable `
        -Wno-unused-but-set-variable `
        -Itests/host_stubs -I. -fsyntax-only main.c
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
} finally {
    Pop-Location
}
