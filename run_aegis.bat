@echo off
title AEGIS Autonomous Threat Detection SOC Platform
echo ====================================================
echo    AEGIS - Autonomous Threat Detection & SOC
echo ====================================================

echo [1/2] Starting AEGIS Backend on port 8000...
start "AEGIS Backend (FastAPI)" cmd /k "cd backend && python -m uvicorn app.main:app --host 127.0.0.1 --port 8000"

timeout /t 3 /nobreak >nul

echo [2/2] Starting AEGIS Frontend on port 3000...
start "AEGIS Frontend (Next.js)" cmd /k "cd frontend && npm run dev"

timeout /t 4 /nobreak >nul

echo ====================================================
echo    AEGIS Platform Ready!
echo    SOC Console: http://localhost:3000
echo    API Docs:    http://127.0.0.1:8000/docs
echo    Credentials: analyst / AnalystPass123!
echo ====================================================
start http://localhost:3000
