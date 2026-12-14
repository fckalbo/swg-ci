@echo off
:: Right-click -> Run as administrator
:: Note: %~dp0 trailing backslash must not sit before the closing quote (breaks paths).
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%~dp0Install-SWG-Agent.ps1" -Source "%~dp0."
if errorlevel 1 pause
