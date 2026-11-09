# Build the plugin package from THIS checkout, build the engine environment from its bundled wheel, and run the model-session harness.
# Windows only (ConPTY via pywinpty). Needs: uv, Claude Code, an isolated Claude Code profile that is logged in (never your everyday profile: this spends tokens).
#
#   powershell -File tests\model_harness\run.ps1 -Profile C:\path\to\isolated-profile -Mode sessions
#   powershell -File tests\model_harness\run.ps1 -Profile C:\path\to\isolated-profile -Mode approval
#
# Nothing outside this repository is read. Output (results.jsonl, logs, screens, the built package) goes to -OutDir.
param(
    [ValidateSet("sessions", "approval")][string]$Mode = "sessions",
    [string]$Profile = $env:VEILGATE_E2E_CLAUDE_PROFILE,
    [string]$OutDir = "",
    [string]$EnvDir = (Join-Path $env:LOCALAPPDATA "veilgate-model-harness\engine-env"),
    [string]$UvCache = (Join-Path $env:LOCALAPPDATA "veilgate-model-harness\uv-cache"),
    [string]$Python = "",
    [string]$ClaudeBin = ""
)
$ErrorActionPreference = "Stop"
$here = Split-Path -Parent $MyInvocation.MyCommand.Path
$repo = Resolve-Path (Join-Path $here "..\..")
if (-not $Profile) { throw "Set -Profile (or VEILGATE_E2E_CLAUDE_PROFILE) to an isolated, logged-in Claude Code profile folder." }
if (-not $OutDir) { $OutDir = Join-Path $repo "build\model-harness\$Mode" }
if (-not $Python) { $venv = Join-Path $repo ".venv\Scripts\python.exe"; $Python = if (Test-Path $venv) { $venv } else { "python" } }
if (-not $ClaudeBin) {
    $cmd = Get-Command claude -ErrorAction SilentlyContinue
    $ClaudeBin = if ($cmd) { Split-Path -Parent $cmd.Source } else { Join-Path $env:APPDATA "npm\node_modules\@anthropic-ai\claude-code\bin" }
}
New-Item -ItemType Directory -Force $OutDir | Out-Null
$env:ENV_FILE = "/nonexistent"

# 1. the plugin package, built from this checkout (wheel + marketplace + zip)
$pkg = Join-Path $OutDir "pkg"
$env:PYTHONPATH = Join-Path $repo "src"
& $Python (Join-Path $repo "plugin\build_release.py") $pkg
if ($LASTEXITCODE -ne 0) { throw "plugin/build_release.py failed" }
$zip = Get-ChildItem $pkg -Filter "veilgate-plugin-*.zip" | Select-Object -First 1
$tmp = Join-Path $OutDir "pkg-extract"
Remove-Item $tmp -Recurse -Force -ErrorAction SilentlyContinue
Expand-Archive -LiteralPath $zip.FullName -DestinationPath $tmp
$wheel = Get-ChildItem $tmp -Recurse -Filter "veilgate-*.whl" | Select-Object -First 1

# 2. the engine environment (also runs adopt / prepare / handoff) from that exact wheel
uv venv $EnvDir --python 3.11 --allow-existing
uv pip install --python "$EnvDir\Scripts\python.exe" --reinstall-package veilgate $wheel.FullName pywinpty pyyaml
$have = (& "$EnvDir\Scripts\veilgate.exe" version | ConvertFrom-Json).source_digest
$digestCode = "import sys; from pathlib import Path; from veilgate.build_info import package_digest; print(package_digest(Path(sys.argv[1])))"
$want = (& $Python -c $digestCode (Join-Path $repo "src\veilgate")).Trim()
if ($have -ne $want) { throw "engine environment runs code digest $have, this checkout is $want" }
Write-Host "package $($zip.Name); engine code digest $have"

# 3. the harness
$env:W9I_MODE = $Mode
& "$EnvDir\Scripts\python.exe" (Join-Path $here "run_model_sessions.py") $OutDir "$EnvDir\Scripts" $pkg $Profile $ClaudeBin $UvCache
exit $LASTEXITCODE
