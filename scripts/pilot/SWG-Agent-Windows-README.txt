SWG Agent — technician install
================================

Required files:
  SWG-Agent.exe            Tray + troubleshooting window
  SWG-Agent-Service.exe    Windows service (reconcile + browser MSI)
  SWG-Agent-CLI.exe        Enroll / heartbeat / software
  ca.crt                   Appliance MITM CA
  box-public-key.pem       Appliance key the agent pins at enrolment (bundle from the Admin UI)
  Setup-SWG-Agent.bat      Technician path (Run as administrator)
  Install-SWG-Agent.bat    Silent install (no enroll)
  Enroll-SWG-Agent.bat     Silent enroll
  Uninstall-SWG-Agent.bat  Clean remove

Technician path
---------------
1. Right-click Setup-SWG-Agent.bat -> Run as administrator
2. Next (install). Finish with enrollment code.
   Server: filled in when this package was downloaded from your appliance's
   Admin UI; otherwise the enrolment address the Admin UI shows
   (http://DATA-ADDRESS:8010). Never the management address or the Admin UI (:8080).

After a successful Setup you should have:
- Amastan icon in the notification area (or ^ overflow)
- Desktop / Start Menu shortcut "Amastan Agent"
- Settings -> Network -> Proxy: the appliance's data address, port 80, ON
  (set at install when the package came from your appliance; otherwise set
  by the agent once the PC is enrolled)
- Service SWGAgent Running

To install a browser on this PC: tray -> Software, or open Amastan Agent
and use Download and install. Packages come from the appliance only.

Silent path
-----------
  Install-SWG-Agent.bat
  Enroll-SWG-Agent.bat YOUR_CODE http://DATA-ADDRESS:8010

Clean rebuild
-------------
  Uninstall-SWG-Agent.bat
  then Setup again. Add -PurgeState to wipe C:\ProgramData\AI-SWG\pilot
