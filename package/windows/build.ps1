# Windows build: PyInstaller folder in dist\seedkeeper-agent\. The CI signs the .exe files, then runs Inno Setup
# (package\windows\seedkeeper-agent.iss) and signs the installer (.github/workflows/build.yml).
$ErrorActionPreference = "Stop"
Set-Location (Join-Path $PSScriptRoot "..\..")
Remove-Item -Recurse -Force build, dist -ErrorAction SilentlyContinue

python -m venv .build-venv
.\.build-venv\Scripts\python -m pip install --upgrade pip
.\.build-venv\Scripts\python -m pip install ".[gui,sync]" "pyinstaller>=6.10,<7" pillow
.\.build-venv\Scripts\python package\make_icons.py
.\.build-venv\Scripts\python -m PyInstaller --noconfirm package\seedkeeper_agent.spec

# Smoke test: the agent runs
& dist\seedkeeper-agent\seedkeeper-agent.exe print-manifest firefox --path C:\x.exe | Out-Null
if ($LASTEXITCODE -ne 0) { throw "seedkeeper-agent.exe does not run" }
# Optional parts bundled (Nostr sync, Qt, card, data files). The agent has no console (windowed): it writes its report
# to a file, shown here.
& dist\seedkeeper-agent\seedkeeper-agent.exe self-test --report self-test.txt | Out-Null
$selfTest = $LASTEXITCODE
Get-Content self-test.txt -ErrorAction SilentlyContinue
Remove-Item self-test.txt -ErrorAction SilentlyContinue
if ($selfTest -ne 0) { throw "seedkeeper-agent.exe self-test failed" }
$version = (Select-String -Path seedkeeper_agent\__init__.py -Pattern '__version__ = "(.+)"').Matches[0].Groups[1].Value
if ($env:GITHUB_ENV) { "VERSION=$version" | Out-File -FilePath $env:GITHUB_ENV -Append -Encoding utf8 }
Write-Host "Built Seedkeeper Agent $version in dist\seedkeeper-agent"
