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
  The .bat hands the code to PowerShell in its environment, never on a command
  line. Type it in an elevated Command Prompt; never pass the code to
  Enroll-SWG-Agent.ps1 or powershell.exe yourself (the Windows PowerShell event
  log, readable by every user of the PC, records that command line).
  Pass the code and the address as plain values (no quotes, ^, & or %).
  The .bat refuses anything but letters, digits and - _ (code), plus
  . : / [ ] (address). Recommended: the Setup wizard or the MSI
  (msiexec /i Amastan-Agent.msi /qn ENROLLCODE=... SERVER=...).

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
  It runs the 64-bit Windows PowerShell on a 64-bit Windows: through
  %SystemRoot%\Sysnative when a 32-bit program starts it (the Intune agent, some
  RMM tools), System32 otherwise. The MSI uninstall runs the 64-bit one too. A
  32-bit PowerShell on a 64-bit Windows would read the 32-bit registry view, so
  the .ps1 stops there with exit 1.
  It removes the service, tray, shortcuts and the product's scheduled tasks, and
  undoes what the installer and the agent added:
  - the appliance CAs in Root (machine store, and the user Root store of each
    user and SYSTEM, where the agent's CA install can fall back) and the
    code-signing leaf in TrustedPublisher, only those whose files this install
    holds (by thumbprint);
  - the WinHTTP proxy and the WinINET proxy values (machine, policy, each
    user), only while they still point at the agent's gateway. That gateway
    is the one recorded on this PC, never a built-in address: appliance.json
    in the install folder (the install's proxy), runtime-status.json in
    C:\ProgramData\AI-SWG\pilot (the agent's last gateway) and the agent's
    AI-SWG Network key. When no gateway record can be read (missing or
    damaged), a proxy that is still set is not touched and is listed under
    "Could not remove" (exit 1) with what to do: remove it by hand if it is
    the appliance's (Settings > Network & internet > Proxy; WinHTTP, from an
    elevated prompt: netsh winhttp reset proxy), or put appliance.json back
    and run the uninstall again;
  - the agent's intent keys: HKLM\SOFTWARE\Policies\AI-SWG and, where the agent
    fell back to it, HKCU\SOFTWARE\AI-SWG of each user and SYSTEM.
  Each user includes users who are not signed in (Intune and the MSI run it as
  SYSTEM, often with nobody signed in): their NTUSER.DAT is loaded for the run
  as HKEY_USERS\AI-SWG-Uninstall-<id>, gets the same steps, and is unloaded.
  A user who signs in during those seconds may get a temporary profile.
  Everything else stays and is listed under "Left on this PC" (for example an
  appliance CA from an earlier install, your own proxy by its value, or a
  profile that could not be loaded, with the reason). A WinHTTP proxy set to
  direct access (no proxy) is not listed. A profile that could not be unloaded
  is listed under "Could not remove" (exit 1): restart the PC, then run the
  uninstall again.
  Enrolment state in C:\ProgramData\AI-SWG\pilot is kept unless -PurgeState.
  The endpoint activity record (activity-spool.v1.enc, activity-spool.quarantine
  in that folder) is always removed, with or without -PurgeState, and the
  Amastan-Activity trace session is stopped; what was there is listed under
  "Removed".
  Exit code: 0 = uninstalled, 1 = something could not be removed, or the run
  stopped on an error (listed under "Could not remove"; run it again after a fix).
  After a failure the window waits up to 10 minutes (or until a key is pressed)
  so you can read that list. It does not wait after a success, with -NoPause,
  or when it runs as SYSTEM (Intune, a GPO startup script, most RMM tools), and
  it gives up at once when its input is not a console. Limit: an unattended run
  under a user account whose input is still a console waits up to 10 minutes,
  so pass -NoPause there.
  The .bat leaves a copy of itself, Uninstall-SWG-Agent-run.bat, in %TEMP%.
