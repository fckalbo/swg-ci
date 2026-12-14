@echo off
:: Setup wizard: Welcome, Next, install progress, Finish.
:: Right-click -> Run as administrator. Silent install remains Install-SWG-Agent.bat.
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%~dp0Setup-SWG-Agent.ps1"
if errorlevel 1 pause
