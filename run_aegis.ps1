# AEGIS SOC Platform Startup Script (PowerShell)
Write-Host "====================================================" -ForegroundColor Cyan
Write-Host "   AEGIS - Autonomous Threat Detection & SOC       " -ForegroundColor Cyan
Write-Host "====================================================" -ForegroundColor Cyan

$WorkspaceRoot = $PSScriptRoot

# 1. Start FastAPI Backend
Write-Host "[1/3] Starting AEGIS Backend on http://127.0.0.1:8000 ..." -ForegroundColor Yellow
$BackendProcess = Start-Process -FilePath "python" `
    -ArgumentList "-m", "uvicorn", "app.main:app", "--host", "127.0.0.1", "--port", "8000" `
    -WorkingDirectory "$WorkspaceRoot\backend" `
    -PassThru

Start-Sleep -Seconds 3

# Verify backend health
try {
    $response = Invoke-RestMethod -Uri "http://127.0.0.1:8000/healthz" -Method Get
    Write-Host "[✓] Backend is healthy: $($response.status)" -ForegroundColor Green
} catch {
    Write-Host "[!] Backend starting up in background..." -ForegroundColor Yellow
}

# 2. Start Next.js Frontend
Write-Host "[2/3] Starting Next.js SOC Frontend on http://localhost:3000 ..." -ForegroundColor Yellow
$FrontendProcess = Start-Process -FilePath "npm" `
    -ArgumentList "run", "dev" `
    -WorkingDirectory "$WorkspaceRoot\frontend" `
    -PassThru

Start-Sleep -Seconds 4

# 3. Ready
Write-Host "====================================================" -ForegroundColor Cyan
Write-Host "   AEGIS Platform Ready!                            " -ForegroundColor Green
Write-Host "   SOC Console: http://localhost:3000               " -ForegroundColor Cyan
Write-Host "   API Docs:    http://127.0.0.1:8000/docs          " -ForegroundColor Cyan
Write-Host "   Credentials: analyst / AnalystPass123!           " -ForegroundColor White
Write-Host "====================================================" -ForegroundColor Cyan
Write-Host "Press Ctrl+C or close this window to stop services."

# Wait on processes
Wait-Process -Id $FrontendProcess.Id, $BackendProcess.Id
