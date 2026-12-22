@echo off
:: Usage: Enroll-SWG-Agent.bat YOUR_ENROLLMENT_CODE SERVER_URL
:: SERVER_URL: the enrolment address the Admin UI shows (http://DATA-ADDRESS:8010).
:: Never the appliance's management address or the Admin UI (:8080).
:: P3 ENROL-CODE-PS-EVENTLOG: the code goes to PowerShell in this window's environment, never on
:: its command line (the "Windows PowerShell" event log records that line and every user of the PC
:: can read it). It is cleared as soon as PowerShell exits.
:: The arguments are never re-embedded (tilde form) inside quotes added here: an embedded quote
:: would end that quote and the rest would run as a command. Each is used once, raw, in a FOR set
:: with delayed expansion off: a raw argument keeps the quoting it had on the caller's command line
:: (what the caller quoted stays quoted; an odd quote only breaks the FOR line, which stops the
:: script) and the FOR variable is expanded after cmd has parsed the line. Each value is then
:: allowlisted with delayed expansion on (expanded, never parsed): CODE letters, digits, _ and -;
:: SERVER_URL also . : / [ ]. Anything else: exit 3, nothing run. Comments name no argument with a
:: percent sign: cmd expands those even on comment lines.
:: Residual (accepted): a caller that caret-escapes & | < > into its own argument injects here, but it controls that command line anyway.
setlocal DisableDelayedExpansion
set "SWG_ENROLL_CODE="
set "SWG_SERVER_ARG="
for %%A in (%1) do set "SWG_ENROLL_CODE=%%~A"
for %%A in (%2) do set "SWG_SERVER_ARG=%%~A"
if not defined SWG_ENROLL_CODE goto usage
if not defined SWG_SERVER_ARG goto usage
setlocal EnableDelayedExpansion
set "SWG_LEFT=!SWG_ENROLL_CODE!"
for %%c in (a b c d e f g h i j k l m n o p q r s t u v w x y z 0 1 2 3 4 5 6 7 8 9 _ -) do if defined SWG_LEFT set "SWG_LEFT=!SWG_LEFT:%%c=!"
if defined SWG_LEFT goto badarg
set "SWG_LEFT=!SWG_SERVER_ARG!"
for %%c in (a b c d e f g h i j k l m n o p q r s t u v w x y z 0 1 2 3 4 5 6 7 8 9 _ - . : / [ ]) do if defined SWG_LEFT set "SWG_LEFT=!SWG_LEFT:%%c=!"
if defined SWG_LEFT goto badarg
endlocal
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%~dp0Enroll-SWG-Agent.ps1" -Server "%SWG_SERVER_ARG%"
set "SWG_ENROLL_CODE="
endlocal
pause
goto :eof
:usage
echo Usage: Enroll-SWG-Agent.bat ENROLLMENT_CODE SERVER_URL
echo SERVER_URL is the enrolment address shown in the Admin UI: http://DATA-ADDRESS:8010
pause
exit /b 1
:badarg
echo The code may hold only letters, digits, _ and -; SERVER_URL only letters, digits and _ - . : / [ ]. Nothing was sent.
pause
exit /b 3
