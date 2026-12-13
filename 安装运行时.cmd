@echo off
chcp 65001 >nul 2>&1
mode con cols=110 lines=42 >nul 2>&1
setlocal
cd /d "%~dp0"
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%~dp0core\SetupEntry.ps1"
if errorlevel 1 (
  echo.
  echo [ERROR] Setup exited abnormally.
  pause
)
