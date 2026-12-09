$ErrorActionPreference = "Stop"
$ScriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
Set-Location $ScriptDir

# 1. Load settings from .env if present
$EnvFile = Join-Path $ScriptDir ".env"
$Port = "8787"
$LogDir = Join-Path $ScriptDir "logs"

if (Test-Path $EnvFile) {
    foreach ($line in Get-Content $EnvFile) {
        $trimmed = $line.Trim()
        if ($trimmed -and -not $trimmed.StartsWith("#") -and $trimmed.Contains("=")) {
            $parts = $trimmed.Split("=", 2)
            $k = $parts[0].Trim()
            $v = $parts[1].Trim().Trim('"').Trim("'")
            if ($k -eq "AGENT_PORT" -and $v) { $Port = $v }
            if ($k -eq "AGENT_LOG_DIR" -and $v) { $LogDir = $v }
        }
    }
}

# Resolve relative AGENT_LOG_DIR paths against the script folder
if (-not [System.IO.Path]::IsPathRooted($LogDir)) {
    $LogDir = [System.IO.Path]::GetFullPath((Join-Path $ScriptDir $LogDir))
}
New-Item -ItemType Directory -Force -Path $LogDir | Out-Null
$ActivityLog = Join-Path $LogDir "activity.log"
if (-not (Test-Path $ActivityLog)) { New-Item -ItemType File -Path $ActivityLog | Out-Null }

# 2. Pick virtual environment Python if available
$VenvPython = Join-Path $ScriptDir ".venv\Scripts\python.exe"
$PythonExe = if (Test-Path $VenvPython) { $VenvPython } else { "python" }

Write-Host "Starting Agent Bridge on port $Port..." -ForegroundColor Cyan
$BridgeProc = Start-Process -FilePath $PythonExe -ArgumentList "agent_bridge.py" -WorkingDirectory $ScriptDir -PassThru

Start-Sleep -Seconds 2

# 3. Enable Tailscale Funnel in the background
Write-Host "Enabling Tailscale Funnel on port $Port..." -ForegroundColor Cyan
tailscale funnel --bg $Port
tailscale funnel status

Write-Host "`nBridge & Funnel are LIVE. Tailing $ActivityLog (Press Ctrl+C to shut everything down)...`n" -ForegroundColor Green

# 4. Tail live log until Ctrl+C, then cleanly tear down Funnel + Server
try {
    Get-Content -Path $ActivityLog -Tail 20 -Wait
}
finally {
    Write-Host "`nShutting down Tailscale Funnel and Agent Bridge..." -ForegroundColor Yellow
    tailscale funnel off | Out-Null
    if ($BridgeProc -and -not $BridgeProc.HasExited) {
        Stop-Process -Id $BridgeProc.Id -Force -ErrorAction SilentlyContinue
    }
    Write-Host "Cleanly stopped." -ForegroundColor Green
}