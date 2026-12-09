$ErrorActionPreference = "Stop"
$Root = Split-Path -Parent $PSScriptRoot
Push-Location $Root
try {
    if (Test-Path bin) { Remove-Item -Recurse -Force bin }
    New-Item -ItemType Directory -Force -Path bin | Out-Null

    $sources = Get-ChildItem -Path src -Recurse -Filter *.java | ForEach-Object { $_.FullName }
    & javac -cp "lib/*" -d bin -sourcepath src @sources
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
    Write-Host "[build] Compiled $($sources.Count) Java source files into bin/"
} finally {
    Pop-Location
}
