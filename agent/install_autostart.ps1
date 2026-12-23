# ===================================================================
#  tracehost - install auto-start for the CURRENT user
#  (no admin needed; registers an HKCU Run entry and a hidden
#   VBS launcher in %LOCALAPPDATA%\LabMonitor)
#
#  Settings (SERVER, NAME) are read from agent.conf next to this
#  script if present; -Server and -Name override.
# ===================================================================

param(
    [string]$Server = "",
    [string]$Name   = ""
)

$ErrorActionPreference = "Stop"
$here = Split-Path -Parent $MyInvocation.MyCommand.Path
$dest = Join-Path $env:LOCALAPPDATA "LabMonitor"

Write-Host ""
Write-Host "=== tracehost auto-start installer (user: $env:USERNAME) ===" -ForegroundColor Cyan
Write-Host ""

# 1. Copy agent files to a stable location
Write-Host "[+] Installing to $dest"
New-Item -ItemType Directory -Force -Path $dest | Out-Null
Copy-Item -Force (Join-Path $here "agent.py")         $dest
Copy-Item -Force (Join-Path $here "requirements.txt") $dest

# 1b. Carry the local agent.conf over (so SERVER/NAME survive), and apply overrides.
$srcConf = Join-Path $here "agent.conf"
$dstConf = Join-Path $dest "agent.conf"
if (Test-Path $srcConf) { Copy-Item -Force $srcConf $dstConf }
if ($Server -or $Name) {
    $lines = @()
    if (Test-Path $dstConf) {
        $lines = Get-Content -LiteralPath $dstConf | Where-Object { $_ -notmatch '^\s*(SERVER|NAME)\s*=' -and $_ -notmatch '^\s*#' }
    }
    if ($Server) { $lines += "SERVER=$Server" }
    if ($Name)   { $lines += "NAME=$Name" }
    Set-Content -LiteralPath $dstConf -Value $lines -Encoding ASCII
    Write-Host "[+] Wrote config:  $dstConf"
}

# 2. Find a working Python (prefer pythonw.exe to suppress console window).
#    Resolve via `py -0p` (launcher's install list) first, then PATH.
$python = $null
try {
    $py0 = & py -0p 2>$null
    foreach ($line in $py0) {
        if ($line -match '(?i)(C:\\[^ ]+python(w)?\.exe)') {
            $candidate = $Matches[1]
            if (Test-Path $candidate) { $python = $candidate; break }
        }
    }
} catch { }
if (-not $python) {
    $cmd = Get-Command python.exe -ErrorAction SilentlyContinue
    if ($cmd) { $python = $cmd.Source }
}
if (-not $python) {
    Write-Host "[!] python.exe not found. Install Python first (run.bat does this)." -ForegroundColor Red
    exit 1
}
$pythonw = $python -replace '(?i)python\.exe$', 'pythonw.exe'
if (-not (Test-Path $pythonw)) { $pythonw = $python }
Write-Host "[+] Python: $pythonw"

# 3. Make sure deps are installed (idempotent)
Write-Host "[+] Installing dependencies"
& $python -m pip install --quiet --disable-pip-version-check -r (Join-Path $dest "requirements.txt")
if ($LASTEXITCODE -ne 0) {
    & $python -m pip install --user --quiet --disable-pip-version-check -r (Join-Path $dest "requirements.txt")
}

# 4. Hidden VBS launcher
$vbsPath = Join-Path $dest "launch.vbs"
$agentPy = Join-Path $dest "agent.py"
$vbs = @"
' tracehost hidden launcher
Set W = CreateObject("WScript.Shell")
W.CurrentDirectory = "$dest"
W.Run """$pythonw"" ""$agentPy""", 0, False
"@
Set-Content -LiteralPath $vbsPath -Value $vbs -Encoding ASCII -Force
Write-Host "[+] Launcher: $vbsPath"

# 5. HKCU Run entry (per-user autostart, no admin)
$runKey = "HKCU:\Software\Microsoft\Windows\CurrentVersion\Run"
$cmd    = "wscript.exe `"$vbsPath`""
New-ItemProperty -Path $runKey -Name "LabMonitorAgent" -Value $cmd -PropertyType String -Force | Out-Null
Write-Host "[+] Registered HKCU Run entry 'LabMonitorAgent'"

# 6. Start it now (hidden)
Write-Host "[+] Starting agent now (hidden)..."
Start-Process wscript.exe -ArgumentList "`"$vbsPath`""

Write-Host ""
Write-Host "Done. The agent will start at every logon for user '$env:USERNAME'." -ForegroundColor Green
Write-Host "Config:  $dstConf"
Write-Host ""
Write-Host "To remove later:  uninstall.bat"
Write-Host ""
