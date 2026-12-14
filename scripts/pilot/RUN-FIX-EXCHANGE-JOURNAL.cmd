@echo off
REM Run on exchangesrv (RDP) as SWG\Administrateur — fixes journal recipient + send connector.
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%~dp0fix-exchange-journal-to-swg.ps1"
pause
