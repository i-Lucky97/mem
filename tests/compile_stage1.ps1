$ErrorActionPreference = "Stop"

$repo = Split-Path -Parent $PSScriptRoot
Push-Location $repo
try {
    & gcc -std=c11 -Wall -Wextra -Werror -Wno-unused-variable `
        -Wno-unused-but-set-variable `
        -Itests/host_stubs -I. -fsyntax-only bpu_trace_loader.c
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

    & gcc -std=c11 -Wall -Wextra -Werror -Wno-unused-variable `
        -Wno-unused-but-set-variable `
        -Itests/host_stubs -I. -fsyntax-only main.c
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
} finally {
    Pop-Location
}

