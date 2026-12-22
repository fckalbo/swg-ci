// MSI custom action SwgEnroll (P3 ENROL-CODE-PS-EVENTLOG): deferred, as SYSTEM (Impersonate="no"),
// HideTarget. Built into the MSI's Binary table by scripts/pilot/build-swg-agent-msi.sh.
// CustomActionData (set by SwgEnrollData, hidden by MsiHiddenProperties):
//   enrolment code | server | powershell.exe | INSTALLDIR (ends with a backslash)
// The code goes to Enroll-SWG-Agent.ps1 in its environment (SWG_ENROLL_CODE), never on its command
// line: the "Windows PowerShell" event log records powershell.exe's command line and every user of
// the PC can read it. Only the server address is on the command line. Nothing is written to the log.
// Returns 1 (success) when Enroll-SWG-Agent.ps1 exits 0, else 3: Return="check" fails the install.
function SwgEnroll() {
  var d = String(Session.Property("CustomActionData")).split("|");
  if (d.length != 4 || d[0] == "" || d[1] == "" || d[2] == "" || d[3] == "") {
    return 3;
  }
  // A double quote would end a quoted argument below and add arguments of its own: refused.
  if (d[1].indexOf("\"") >= 0 || d[2].indexOf("\"") >= 0 || d[3].indexOf("\"") >= 0) {
    return 3;
  }
  var sh = new ActiveXObject("WScript.Shell");
  var env = sh.Environment("PROCESS");
  var rc = 1;
  env("SWG_ENROLL_CODE") = d[0];
  try {
    rc = sh.Run("\"" + d[2] + "\" -NoProfile -NonInteractive -ExecutionPolicy Bypass -File \"" + d[3] +
      "Enroll-SWG-Agent.ps1\" -Server \"" + d[1] + "\"", 0, true);
  } finally {
    env.Remove("SWG_ENROLL_CODE");
    d[0] = "";
  }
  return rc == 0 ? 1 : 3;
}
