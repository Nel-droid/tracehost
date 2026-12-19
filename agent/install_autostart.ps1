# ===================================================================
#  LabMonitor - install auto-start for the current user
#  (no admin required, no visible window, runs at every logon)
#
#  Usage:
#     powershell -ExecutionPolicy Bypass -File install_autostart.ps1
#  Or with a custom server:
#     powershell -ExecutionPolicy Bypass -File install_autostart.ps1 -Server http://10.0.0.5:8000
# ===================================================================

param(
    [string]$Server = "http://127.0.0.1:8000"
)

$ErrorActionPreference = "Stop"

$here = Split-Path -Parent $MyInvocation.MyCommand.Path
$dest = Join-Path $env:LOCALAPPDATA "LabMonitor"

Write-Host ""
Write-Host "=== LabMonitor auto-start installer ===" -ForegroundColor Cyan
Write-Host ""

# 1. Copy agent files to a stable location
Write-Host "[+] Installing to $dest"
New-Item -ItemType Directory -Force -Path $dest | Out-Null
Copy-Item -Force (Join-Path $here "agent.py")         $dest
Copy-Item -Force (Join-Path $here "requirements.txt") $dest

# 2. Find a working Python (prefer pythonw.exe to suppress console window)
$python = $null
$pyCmd  = Get-Command python.exe -ErrorAction SilentlyContinue
if ($pyCmd) { $python = $pyCmd.Source }
if (-not $python) {
    Write-Host "[!] python.exe not found on PATH. Install Python first (run.bat does this)." -ForegroundColor Red
    exit 1
}

$pythonw = $python -replace "python\.exe$", "pythonw.exe"
if (-not (Test-Path $pythonw)) {
    Write-Host "[!] pythonw.exe not next to python.exe -- will use python.exe wrapped by wscript" -ForegroundColor Yellow
    $pythonw = $python
}
Write-Host "[+] Python: $pythonw"

# 3. Make sure deps are installed (idempotent)
Write-Host "[+] Ensuring dependencies are installed"
& $python -m pip install --quiet --disable-pip-version-check -r (Join-Path $dest "requirements.txt")
if ($LASTEXITCODE -ne 0) {
    & $python -m pip install --user --quiet --disable-pip-version-check -r (Join-Path $dest "requirements.txt")
}

# 4. Write a VBS launcher that runs pythonw hidden
$vbsPath = Join-Path $dest "launch.vbs"
$agentPy = Join-Path $dest "agent.py"
$vbs = @"
' LabMonitor hidden launcher
Set WshShell = CreateObject("WScript.Shell")
WshShell.CurrentDirectory = "$dest"
WshShell.Run """$pythonw"" ""$agentPy"" --server ""$Server""", 0, False
"@
$vbs | Out-File -FilePath $vbsPath -Encoding ASCII -Force
Write-Host "[+] Launcher: $vbsPath"

# 5. Register in HKCU Run key (per-user auto-start, no admin needed)
$runKey = "HKCU:\Software\Microsoft\Windows\CurrentVersion\Run"
$cmd    = "wscript.exe `"$vbsPath`""
New-ItemProperty -Path $runKey -Name "LabMonitorAgent" -Value $cmd -PropertyType String -Force | Out-Null
Write-Host "[+] Registered HKCU Run entry 'LabMonitorAgent'"

# 6. Start it right now
Write-Host "[+] Starting agent now (hidden)..."
Start-Process wscript.exe -ArgumentList "`"$vbsPath`""

Write-Host ""
Write-Host "Done. The agent will start at every logon for user '$env:USERNAME'." -ForegroundColor Green
Write-Host "Reporting to: $Server"
Write-Host ""
Write-Host "To remove later, run:" -ForegroundColor DarkGray
Write-Host "  Remove-ItemProperty -Path '$runKey' -Name 'LabMonitorAgent'" -ForegroundColor DarkGray
Write-Host "  Remove-Item -Recurse -Force '$dest'" -ForegroundColor DarkGray
Write-Host "  Stop-Process -Name pythonw -ErrorAction SilentlyContinue" -ForegroundColor DarkGray
Write-Host ""
