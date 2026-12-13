@echo off
chcp 65001 >nul 2>&1
mode con cols=110 lines=42 >nul 2>&1
setlocal
cd /d "%~dp0"
if not exist "core\App.ps1" (
  echo [ERROR] core\App.ps1 not found. Keep the folder structure intact.
  pause
  exit /b 1
)
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%~dp0core\App.ps1"
if errorlevel 1 (
  echo.
  echo [ERROR] Toolkit exited abnormally. Check the logs folder.
  pause
)
