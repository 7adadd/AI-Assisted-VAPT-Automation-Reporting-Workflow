# Start AegisVAPT on a fresh, empty presentation database (demo-pack/demo-session.db is wiped each launch).
# Usage: right-click > Run with PowerShell, or:  powershell -ExecutionPolicy Bypass -File demo-pack\start-demo.ps1
$ErrorActionPreference = "Stop"
$root = Split-Path -Parent $PSScriptRoot
Set-Location $root

$busy = Get-NetTCPConnection -LocalPort 8000 -State Listen -ErrorAction SilentlyContinue
if ($busy) {
    Write-Host "Port 8000 is already in use (PID $($busy.OwningProcess)). Close the other AegisVAPT window first." -ForegroundColor Yellow
    exit 1
}
function Get-OllamaModels {
    try { return (Invoke-RestMethod -Uri "http://127.0.0.1:11434/api/tags" -TimeoutSec 3).models.name } catch { return $null }
}
$models = Get-OllamaModels
if (-not $models) {
    $ollama = (Get-Command ollama -ErrorAction SilentlyContinue).Source
    if (-not $ollama) { $ollama = Join-Path $env:LOCALAPPDATA "Programs\Ollama\ollama.exe" }
    if (Test-Path $ollama) {
        Write-Host "Starting local Ollama..." -ForegroundColor Cyan
        Start-Process -FilePath $ollama -ArgumentList "serve" -WindowStyle Minimized
        for ($i = 0; $i -lt 30 -and -not $models; $i++) { Start-Sleep -Milliseconds 500; $models = Get-OllamaModels }
    }
}
if ($models) {
    Write-Host "Local Ollama OK: $($models -join ', ')" -ForegroundColor Green
    try {
        # Load the model now so the first live AI call in the demo is not slow.
        $body = '{"model":"qwen2.5:3b","prompt":"hi","stream":false,"keep_alive":"60m"}'
        Invoke-RestMethod -Uri "http://127.0.0.1:11434/api/generate" -Method Post -Body $body -ContentType "application/json" -TimeoutSec 180 | Out-Null
        Write-Host "qwen2.5:3b warmed up." -ForegroundColor Green
    } catch { Write-Host "Model warm-up failed: $($_.Exception.Message)" -ForegroundColor Yellow }
} else {
    Write-Host "Local Ollama is not running - Stage 1 works, but start Ollama for the live AI part." -ForegroundColor Yellow
}
Start-Process "http://127.0.0.1:8000/#engagements"
python run_gui.py --demo
