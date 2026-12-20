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
   Lab server: http://192.168.122.79:8010
   Never 192.168.122.78 or Admin UI :8080

After a successful Setup you should have:
- Amastan icon in the notification area (or ^ overflow)
- Desktop / Start Menu shortcut "Amastan Agent"
- Settings -> Network -> Proxy: 192.168.122.79 port 80 ON
- Service SWGAgent Running

To install a browser on this PC: tray -> Software, or open Amastan Agent
and use Download and install. Packages come from the appliance only.

Silent path
-----------
  Install-SWG-Agent.bat
  Enroll-SWG-Agent.bat YOUR_CODE http://192.168.122.79:8010

Clean rebuild
-------------
  Uninstall-SWG-Agent.bat
  then Setup again. Add -PurgeState to wipe C:\ProgramData\AI-SWG\pilot

Uninstall
---------
  Right-click Uninstall-SWG-Agent.bat -> Run as administrator, or from an
  elevated prompt: Uninstall-SWG-Agent.bat [-PurgeState] [-NoPause]
  Run the .bat, not Uninstall-SWG-Agent.ps1: under the default Restricted
  execution policy Windows refuses to run the .ps1 on its own. The .bat passes
  -ExecutionPolicy Bypass for that one run; no machine policy is changed.
  It removes the service, tray, shortcuts and the product's scheduled tasks, and
  undoes what the installer and the agent added:
  - the appliance CAs in Root (machine store, and the user Root store of each
    logged-on user and SYSTEM, where the agent's CA install can fall back) and
    the code-signing leaf in TrustedPublisher, only those whose files this
    install holds (by thumbprint);
  - the WinHTTP proxy and the WinINET proxy values (machine, policy, each
    logged-on user), only while they still point at the agent's gateway;
  - the agent's intent keys: HKLM\SOFTWARE\Policies\AI-SWG and, where the agent
    fell back to it, HKCU\SOFTWARE\AI-SWG of each logged-on user and SYSTEM.
  Everything else stays and is listed under "Left on this PC" (for example an
  appliance CA from an earlier install, your own proxy, or a user who is not
  logged on, whose settings cannot be read).
  Enrolment state in C:\ProgramData\AI-SWG\pilot is kept unless -PurgeState.
  Exit code: 0 = uninstalled, 1 = something could not be removed, or the run
  stopped on an error (listed under "Could not remove"; run it again after a fix).
  After a failure the window waits up to 10 minutes (or until a key is pressed)
  so you can read that list. It does not wait after a success, with -NoPause,
  or when it runs as SYSTEM (Intune, a GPO startup script, most RMM tools), and
  it gives up at once when its input is not a console. Limit: an unattended run
  under a user account whose input is still a console waits up to 10 minutes,
  so pass -NoPause there.
  The .bat leaves a copy of itself, Uninstall-SWG-Agent-run.bat, in %TEMP%.
