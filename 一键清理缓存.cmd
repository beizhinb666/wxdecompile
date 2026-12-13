@echo off
chcp 65001 >nul 2>&1
mode con cols=110 lines=42 >nul 2>&1
setlocal
cd /d "%~dp0"
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%~dp0core\App.ps1" -Action H
if errorlevel 1 pause
