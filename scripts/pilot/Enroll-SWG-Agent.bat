@echo off
:: Usage: Enroll-SWG-Agent.bat YOUR_ENROLLMENT_CODE SERVER_URL
:: SERVER_URL: the enrolment address the Admin UI shows (http://DATA-ADDRESS:8010).
:: Never the appliance's management address or the Admin UI (:8080).
:: P3 ENROL-CODE-PS-EVENTLOG: the code goes to PowerShell in this window's environment, never on
:: its command line (the "Windows PowerShell" event log records that line and every user of the PC
:: can read it). It is cleared as soon as PowerShell exits.
:: A double quote in SERVER_URL would end the quoted -Server argument: refused first (delayed
:: expansion compares the value without parsing it), exit 3, nothing run.
setlocal EnableDelayedExpansion
set "SWG_SERVER_ARG=%~2"
set "SWG_SERVER_NQ=!SWG_SERVER_ARG:"=!"
if not "!SWG_SERVER_NQ!"=="!SWG_SERVER_ARG!" goto badserver
endlocal
if "%~1"=="" goto usage
if "%~2"=="" goto usage
setlocal
set "SWG_ENROLL_CODE=%~1"
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%~dp0Enroll-SWG-Agent.ps1" -Server "%~2"
set "SWG_ENROLL_CODE="
endlocal
pause
goto :eof
:usage
echo Usage: Enroll-SWG-Agent.bat ENROLLMENT_CODE SERVER_URL
echo SERVER_URL is the enrolment address shown in the Admin UI: http://DATA-ADDRESS:8010
pause
exit /b 1
:badserver
echo SERVER_URL must not contain a double quote. Nothing was sent.
pause
exit /b 3
