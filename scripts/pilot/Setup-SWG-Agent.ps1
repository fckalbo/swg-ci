# SWG Agent setup wizard: Welcome, install progress, Finish (enroll code).
# Silent install remains Install-SWG-Agent.ps1. Run this file as Administrator.
$ErrorActionPreference = 'Stop'

$here = Split-Path -Parent $MyInvocation.MyCommand.Path
$identity = [Security.Principal.WindowsIdentity]::GetCurrent()
$principal = New-Object Security.Principal.WindowsPrincipal($identity)
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
  Start-Process -FilePath 'powershell.exe' -Verb RunAs -ArgumentList @(
    '-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', $PSCommandPath
  )
  exit 0
}

Add-Type -AssemblyName System.Windows.Forms
Add-Type -AssemblyName System.Drawing

# W6F-INSTALL-R4: the enrolment address comes from this package (appliance.json, written by the
# appliance download); a package without one leaves the Server box empty for the address the
# Admin UI shows. Never a built-in address.
$packageServer = ''
try {
  . (Join-Path $here 'SWG-Agent-Common.ps1')
  $info = Get-SWGApplianceInfo -Dir $here
} catch {
  [System.Windows.Forms.MessageBox]::Show("This package cannot be used: $_", 'SWG Agent Setup') | Out-Null
  exit 1
}
if ($info) {
  $packageServer = $info.EnrollServerUrl
}

$form = New-Object System.Windows.Forms.Form
$form.Text = 'SWG Agent Setup'
$form.StartPosition = 'CenterScreen'
$form.FormBorderStyle = 'FixedDialog'
$form.MaximizeBox = $false
$form.MinimizeBox = $false
$form.ClientSize = New-Object System.Drawing.Size(520, 320)
$form.Font = New-Object System.Drawing.Font('Segoe UI', 9)

$pages = @{}
function New-Page {
  $panel = New-Object System.Windows.Forms.Panel
  $panel.Dock = 'Fill'
  $panel.Visible = $false
  $form.Controls.Add($panel)
  return $panel
}

$welcome = New-Page
$title = New-Object System.Windows.Forms.Label
$title.Text = 'Install SWG Agent'
$title.Font = New-Object System.Drawing.Font('Segoe UI', 16)
$title.AutoSize = $true
$title.Location = New-Object System.Drawing.Point(24, 24)
$welcome.Controls.Add($title)
$body = New-Object System.Windows.Forms.Label
$body.Text = @"
This installs the Amastan Endpoint Agent on this PC.

It copies the agent, trusts the appliance CA, starts the Windows service,
shows the tray icon, and sets the appliance proxy in Settings when this
package came from your appliance (otherwise the agent sets it once enrolled).
The last page asks for an enrollment code.
"@
$body.Size = New-Object System.Drawing.Size(460, 120)
$body.Location = New-Object System.Drawing.Point(24, 80)
$welcome.Controls.Add($body)
$pages.Welcome = $welcome

$progress = New-Page
$progTitle = New-Object System.Windows.Forms.Label
$progTitle.Text = 'Installing'
$progTitle.Font = New-Object System.Drawing.Font('Segoe UI', 16)
$progTitle.AutoSize = $true
$progTitle.Location = New-Object System.Drawing.Point(24, 24)
$progress.Controls.Add($progTitle)
$bar = New-Object System.Windows.Forms.ProgressBar
$bar.Location = New-Object System.Drawing.Point(24, 80)
$bar.Size = New-Object System.Drawing.Size(470, 22)
$bar.Style = 'Marquee'
$progress.Controls.Add($bar)
$log = New-Object System.Windows.Forms.TextBox
$log.Location = New-Object System.Drawing.Point(24, 116)
$log.Size = New-Object System.Drawing.Size(470, 120)
$log.Multiline = $true
$log.ReadOnly = $true
$log.ScrollBars = 'Vertical'
$progress.Controls.Add($log)
$pages.Progress = $progress

$finish = New-Page
$finTitle = New-Object System.Windows.Forms.Label
$finTitle.Text = 'Finish'
$finTitle.Font = New-Object System.Drawing.Font('Segoe UI', 16)
$finTitle.AutoSize = $true
$finTitle.Location = New-Object System.Drawing.Point(24, 24)
$finish.Controls.Add($finTitle)
$finBody = New-Object System.Windows.Forms.Label
$finBody.Text = 'Enter the enrollment code from the Admin console, then click Finish.'
$finBody.Size = New-Object System.Drawing.Size(460, 40)
$finBody.Location = New-Object System.Drawing.Point(24, 72)
$finish.Controls.Add($finBody)
$codeLabel = New-Object System.Windows.Forms.Label
$codeLabel.Text = 'Enrollment code'
$codeLabel.AutoSize = $true
$codeLabel.Location = New-Object System.Drawing.Point(24, 120)
$finish.Controls.Add($codeLabel)
$codeBox = New-Object System.Windows.Forms.TextBox
$codeBox.Location = New-Object System.Drawing.Point(24, 142)
$codeBox.Size = New-Object System.Drawing.Size(470, 24)
$finish.Controls.Add($codeBox)
$serverLabel = New-Object System.Windows.Forms.Label
$serverLabel.Text = 'Server (the enrolment address shown in the Admin UI)'
$serverLabel.AutoSize = $true
$serverLabel.Location = New-Object System.Drawing.Point(24, 176)
$finish.Controls.Add($serverLabel)
$serverBox = New-Object System.Windows.Forms.TextBox
$serverBox.Text = $packageServer
$serverBox.Location = New-Object System.Drawing.Point(24, 198)
$serverBox.Size = New-Object System.Drawing.Size(470, 24)
$finish.Controls.Add($serverBox)
$pages.Finish = $finish

$back = New-Object System.Windows.Forms.Button
$back.Text = '< Back'
$back.Size = New-Object System.Drawing.Size(90, 28)
$back.Location = New-Object System.Drawing.Point(220, 276)
$back.Enabled = $false
$form.Controls.Add($back)

$next = New-Object System.Windows.Forms.Button
$next.Text = 'Next >'
$next.Size = New-Object System.Drawing.Size(90, 28)
$next.Location = New-Object System.Drawing.Point(318, 276)
$form.Controls.Add($next)

$cancel = New-Object System.Windows.Forms.Button
$cancel.Text = 'Cancel'
$cancel.Size = New-Object System.Drawing.Size(90, 28)
$cancel.Location = New-Object System.Drawing.Point(416, 276)
$cancel.Add_Click({ $form.Close() })
$form.Controls.Add($cancel)

$script:step = 'Welcome'
$script:installProc = $null

function Show-Page([string]$name) {
  foreach ($key in $pages.Keys) { $pages[$key].Visible = ($key -eq $name) }
  $script:step = $name
  $back.Enabled = $false
  if ($name -eq 'Welcome') { $next.Text = 'Next >'; $next.Enabled = $true }
  elseif ($name -eq 'Progress') { $next.Text = 'Next >'; $next.Enabled = $false }
  else { $next.Text = 'Finish'; $next.Enabled = $true }
}

function Start-Install {
  $log.Text = 'Running Install-SWG-Agent.ps1...'
  $bar.Style = 'Marquee'
  $installer = Join-Path $here 'Install-SWG-Agent.ps1'
  $arg = "-NoProfile -ExecutionPolicy Bypass -File `"$installer`" -Source `"$here`""
  $script:installProc = Start-Process -FilePath 'powershell.exe' -PassThru -WindowStyle Hidden -ArgumentList $arg
}

$timer = New-Object System.Windows.Forms.Timer
$timer.Interval = 400
$timer.Add_Tick({
  if ($script:step -ne 'Progress' -or -not $script:installProc) { return }
  if (-not $script:installProc.HasExited) { return }
  $timer.Stop()
  $bar.Style = 'Continuous'
  $bar.Value = 100
  if ($script:installProc.ExitCode -eq 0) {
    $log.AppendText("`r`nInstall finished.")
    $next.Enabled = $true
  } else {
    $log.AppendText("`r`nInstall failed (exit $($script:installProc.ExitCode)).")
    $cancel.Text = 'Close'
  }
})

$next.Add_Click({
  if ($script:step -eq 'Welcome') {
    Show-Page 'Progress'
    Start-Install
    $timer.Start()
    return
  }
  if ($script:step -eq 'Progress') {
    Show-Page 'Finish'
    return
  }
  $enrollCode = $codeBox.Text.Trim()
  $server = $serverBox.Text.Trim()
  if (-not $enrollCode -or -not $server) {
    [System.Windows.Forms.MessageBox]::Show(
      'Enter an enrollment code and server, or click Cancel to enroll later.',
      'SWG Agent Setup'
    ) | Out-Null
    return
  }
  # A double quote would end the quoted -Server argument below and add arguments of its own.
  if ($server.Contains('"')) {
    [System.Windows.Forms.MessageBox]::Show(
      'The server address must not contain a double quote.',
      'SWG Agent Setup'
    ) | Out-Null
    return
  }
  $next.Enabled = $false
  $enroll = Join-Path $here 'Enroll-SWG-Agent.ps1'
  $arg = "-NoProfile -ExecutionPolicy Bypass -File `"$enroll`" -Server `"$server`""
  # P3 ENROL-CODE-PS-EVENTLOG: the code goes to the enrol child in its environment, never on its
  # command line (the Windows PowerShell event log records that line, readable by every user).
  $env:SWG_ENROLL_CODE = $enrollCode
  try {
    $proc = Start-Process -FilePath 'powershell.exe' -Wait -PassThru -WindowStyle Hidden -ArgumentList $arg
  } finally {
    Remove-Item -Path Env:\SWG_ENROLL_CODE -ErrorAction SilentlyContinue
  }
  if ($proc.ExitCode -ne 0) {
    [System.Windows.Forms.MessageBox]::Show("Enrollment failed (exit $($proc.ExitCode)).", 'SWG Agent Setup') | Out-Null
    $next.Enabled = $true
    return
  }
  $common = Join-Path $here 'SWG-Agent-Common.ps1'
  $verifyText = 'Enrollment finished.'
  if (Test-Path $common) {
    . $common
    $check = Test-SWGAgentReady -RequireEnroll
    if (-not $check.Ok) {
      $verifyText = "Enrollment ran but the agent is not ready:`r`n" + ($check.Errors -join "`r`n")
      [System.Windows.Forms.MessageBox]::Show($verifyText, 'SWG Agent Setup') | Out-Null
      $next.Enabled = $true
      return
    }
    $verifyText = "SWG Agent is installed and enrolled.`r`nService and tray are up; the agent keeps the appliance proxy set.`r`nUse the Amastan tray or desktop app to install browsers."
  }
  [System.Windows.Forms.MessageBox]::Show($verifyText, 'SWG Agent Setup') | Out-Null
  $form.Close()
})

Show-Page 'Welcome'
[void]$form.ShowDialog()
$timer.Stop()
