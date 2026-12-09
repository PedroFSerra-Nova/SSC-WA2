$ErrorActionPreference = "Stop"
$Root = Split-Path -Parent $PSScriptRoot
& "$PSScriptRoot\build.ps1"
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

Push-Location $Root
try {
    & java -cp "bin;lib/*" -ea tests.ProtocolTest @args
    exit $LASTEXITCODE
} finally {
    Pop-Location
}
