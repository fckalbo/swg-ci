@echo off
:: Right-click -> Run as administrator
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%~dp0Uninstall-SWG-Agent.ps1"
if errorlevel 1 pause
