# One-shot fix for Exchange 2016 journal -> SWG (lab). Writes log to C:\Temp\swg-journal-fix.log
$log = 'C:\Temp\swg-journal-fix.log'
$ErrorActionPreference = 'Continue'
function Log($msg) { $line = "$(Get-Date -Format o) $msg"; Add-Content -Path $log -Value $line }

try {
    Log 'START'
    Add-PSSnapin Microsoft.Exchange.Management.PowerShell.SnapIn -ErrorAction Stop
    Log 'Exchange snapin loaded'

    $addr = 'journal@swg-journal.local'
    $name = 'SWG Journal Relay'
    $connector = 'SWG Email Ingester'

    if (-not (Get-Recipient -Identity $addr -ErrorAction SilentlyContinue)) {
        $created = $false
        if (Get-Command New-MailUser -ErrorAction SilentlyContinue) {
            try {
                New-MailUser -Name $name -ExternalEmailAddress $addr | Out-Null
                Log 'created New-MailUser'
                $created = $true
            } catch { Log "New-MailUser failed: $($_.Exception.Message)" }
        }
        if (-not $created -and (Get-Command New-MailContact -ErrorAction SilentlyContinue)) {
            try {
                New-MailContact -Name $name -ExternalEmailAddress $addr | Out-Null
                Log 'created New-MailContact'
                $created = $true
            } catch { Log "New-MailContact failed: $($_.Exception.Message)" }
        }
        if (-not $created) {
            $db = (Get-MailboxDatabase | Select-Object -First 1).Name
            $sec = ConvertTo-SecureString 'Lab!Pass2026#Xk9' -AsPlainText -Force
            New-Mailbox -Name $name -Alias 'swg-journal' -Database $db `
                -UserPrincipalName $addr -PrimarySmtpAddress $addr `
                -Password $sec -ResetPasswordOnNextLogon $false | Out-Null
            Log 'created New-Mailbox fallback'
        }
    } else {
        Log 'recipient already exists'
    }

    $existing = Get-SendConnector -Identity $connector -ErrorAction SilentlyContinue
    if ($existing) {
        Set-SendConnector -Identity $connector -SmartHosts '192.168.122.78' -Port 2525 `
            -AddressSpaces 'swg-journal.local' -DNSRoutingEnabled $false -Enabled $true | Out-Null
        Log 'updated send connector'
    } else {
        New-SendConnector -Name $connector -AddressSpaces 'swg-journal.local' `
            -SmartHosts '192.168.122.78' -Port 2525 -DNSRoutingEnabled $false `
            -UseExternalDNSServersEnabled $false -Custom | Out-Null
        Log 'created send connector'
    }

    $rule = Get-JournalRule -ErrorAction SilentlyContinue | Where-Object { $_.Name -eq 'Journal to SWG' }
    if (-not $rule) {
        New-JournalRule -Name 'Journal to SWG' -JournalEmailAddress $addr -Scope Global -Enabled $true | Out-Null
        Log 'created journal rule'
    } else {
        Set-JournalRule -Identity 'Journal to SWG' -JournalEmailAddress $addr -Scope Global | Out-Null
        Enable-JournalRule -Identity 'Journal to SWG' -Confirm:$false
        Log 'updated journal rule'
    }

    Restart-Service MSExchangeTransport -Force
    Log 'restarted transport'

    $r = Get-Recipient -Identity $addr -ErrorAction SilentlyContinue
    Log "recipient=$($r.Name) type=$($r.RecipientTypeDetails)"
    $c = Get-SendConnector -Identity $connector -ErrorAction SilentlyContinue
    Log "connector smarthost=$($c.SmartHosts) port=$($c.Port) enabled=$($c.Enabled)"
    Get-JournalRule | ForEach-Object { Log "journal rule=$($_.Name) addr=$($_.JournalEmailAddress) enabled=$($_.Enabled)" }
    Log 'SETUP_OK'
} catch {
    Log "FATAL $($_.Exception.Message)"
    exit 1
}
