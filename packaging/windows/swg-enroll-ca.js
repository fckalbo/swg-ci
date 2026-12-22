// MSI custom action SwgEnroll (P3 ENROL-CODE-PS-EVENTLOG): deferred, as SYSTEM (Impersonate="no"),
// HideTarget. Built into the MSI's Binary table by scripts/pilot/build-swg-agent-msi.sh.
// CustomActionData (set by SwgEnrollData, hidden by MsiHiddenProperties):
//   enrolment code | server | powershell.exe | INSTALLDIR (ends with a backslash)
// The code goes to Enroll-SWG-Agent.ps1 in its environment (SWG_ENROLL_CODE), never on its command
// line: the "Windows PowerShell" event log records powershell.exe's command line and every user of
// the PC can read it. Only the server address is on the command line.
// P3 M3 (W6F run 4): a refused or failed enrolment gave a 1603 with no reason in the MSI log. SwgLog
// writes one line saying why (and one Info line naming the server before PowerShell runs): fixed
// text, the server once it is a valid enrolment address, or an exit code. Never the code, never the
// CustomActionData.
// Returns 1 (success) when Enroll-SWG-Agent.ps1 exits 0, else 3 (also when PowerShell cannot be
// started): Return="check" fails the install.

// Session.Message types (msi.h): msiMessageTypeError, msiMessageTypeInfo. An Error line also reaches
// the Application event log and, with a UI, a message box.
var SWG_MSG_ERROR = 0x01000000;
var SWG_MSG_INFO = 0x04000000;

// One line in the MSI log. Field 0 "[1]" prints field 1 as it is (no [property] formatting of it).
function SwgLog(type, text) {
  var rec = Session.Installer.CreateRecord(1);
  rec.StringData(0) = "[1]";
  rec.StringData(1) = "SwgEnroll: " + text;
  Session.Message(type, rec);
}

// The data-plane enrolment address as Enroll-SWG-Agent.ps1 first checks it: http, port 8010, no
// path, query or user (frozen baseline: enrolment is plain http on data :8010, never :8080 or TLS).
function SwgIsEnrolUrl(s) {
  return /^http:\/\/([A-Za-z0-9.-]+|\[[0-9A-Fa-f:.]+\]):8010\/?$/i.test(s);
}

function SwgEnroll() {
  var d = String(Session.Property("CustomActionData")).split("|");
  if (d.length != 4 || d[0] == "" || d[1] == "" || d[2] == "" || d[3] == "") {
    SwgLog(SWG_MSG_ERROR, "enrolment not started: ENROLLCODE and SERVER must both be set and hold no vertical bar. Nothing was sent.");
    return 3;
  }
  // A double quote would end a quoted argument below and add arguments of its own: refused.
  if (d[1].indexOf("\"") >= 0 || d[2].indexOf("\"") >= 0 || d[3].indexOf("\"") >= 0) {
    SwgLog(SWG_MSG_ERROR, "enrolment refused: a double quote in SERVER, the PowerShell path or the install folder. Nothing was sent.");
    return 3;
  }
  // Not echoed: a SERVER that is not an address may be the code (ENROLLCODE and SERVER swapped).
  if (!SwgIsEnrolUrl(d[1])) {
    SwgLog(SWG_MSG_ERROR, "enrolment refused: SERVER is not the data-plane enrolment address http://<data address>:8010 shown in the Admin UI (never the management address or the Admin UI :8080). Nothing was sent.");
    return 3;
  }
  SwgLog(SWG_MSG_INFO, "enrolling against " + d[1] + " (Enroll-SWG-Agent.ps1; the code is not logged)");
  var sh = new ActiveXObject("WScript.Shell");
  var env = sh.Environment("PROCESS");
  var rc = 1;
  var started = false;
  var runErr = 0;
  env("SWG_ENROLL_CODE") = d[0];
  try {
    rc = sh.Run("\"" + d[2] + "\" -NoProfile -NonInteractive -ExecutionPolicy Bypass -File \"" + d[3] +
      "Enroll-SWG-Agent.ps1\" -Server \"" + d[1] + "\"", 0, true);
    started = true;
  } catch (e) {
    // Only the error number is kept: fixed text in the log, never the command line or the data.
    runErr = e.number || 0;
  } finally {
    env.Remove("SWG_ENROLL_CODE");
    d[0] = "";
  }
  if (!started) {
    SwgLog(SWG_MSG_ERROR, "enrolment failed: PowerShell could not be started (error " + runErr +
      "). Nothing was sent. The install was stopped; C:\\Windows\\Logs\\Amastan-Agent-Rollback.log lists what was undone (nothing when an agent was already installed).");
    return 3;
  }
  if (rc != 0) {
    SwgLog(SWG_MSG_ERROR, "enrolment failed: Enroll-SWG-Agent.ps1 exit " + rc + " (" + d[1] +
      " did not answer as the data-plane enrolment listener, the appliance refused the code, or the agent health check failed). The install was stopped; C:\\Windows\\Logs\\Amastan-Agent-Rollback.log lists what was undone (nothing when an agent was already installed). Run Enroll-SWG-Agent.bat CODE SERVER as Administrator to see the reason.");
  }
  return rc == 0 ? 1 : 3;
}
