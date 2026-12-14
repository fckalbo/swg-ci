# Map S: to the SWG lab Samba share at user logon.
$ErrorActionPreference = 'SilentlyContinue'
$host = '192.168.122.78'
$share = 'swg-lab'
$unc = "\\$host\$share"
$user = 'WORKGROUP\swg'
$pass = 'swg'
if (Test-Path 'S:\') { return }
$sec = ConvertTo-SecureString $pass -AsPlainText -Force
$cred = New-Object System.Management.Automation.PSCredential($user, $sec)
New-PSDrive -Name S -PSProvider FileSystem -Root $unc -Credential $cred -Persist | Out-Null
