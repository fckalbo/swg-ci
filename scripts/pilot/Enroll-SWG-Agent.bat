@echo off
:: Usage: Enroll-SWG-Agent.bat YOUR_ENROLLMENT_CODE SERVER_URL
:: SERVER_URL: the enrolment address the Admin UI shows (http://DATA-ADDRESS:8010).
:: Never the appliance's management address or the Admin UI (:8080).
if "%~1"=="" goto usage
if "%~2"=="" goto usage
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%~dp0Enroll-SWG-Agent.ps1" -Code "%~1" -Server "%~2"
pause
goto :eof
:usage
echo Usage: Enroll-SWG-Agent.bat ENROLLMENT_CODE SERVER_URL
echo SERVER_URL is the enrolment address shown in the Admin UI: http://DATA-ADDRESS:8010
pause
exit /b 1
