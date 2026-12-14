# Exchange 2016 — journal outbound mail to SWG email ingester (lab).
# Run on exchangesrv (192.168.122.13) as SWG\Administrateur in elevated PowerShell.
#Requires -Version 5.1
$ErrorActionPreference = "Stop"

$SwgHost = if ($env:SWG_HOST) { $env:SWG_HOST } else { "192.168.122.78" }
$SwgPort = if ($env:SWG_SMTP_PORT) { [int]$env:SWG_SMTP_PORT } else { 2525 }
$SmartHost = if ($SwgPort -eq 25) { $SwgHost } else { "${SwgHost}:${SwgPort}" }
$JournalDomain = "swg-journal.local"
$JournalAddress = "journal@swg-journal.local"
$ContactName = "SWG Journal Relay"
$ConnectorName = "SWG Email Ingester"
$RuleName = "Journal to SWG"

Write-Host "==> SWG email journal setup"
Write-Host "    Smart host: ${SwgHost}:${SwgPort}"
Write-Host "    Journal address: ${JournalAddress}"

# Load Exchange cmdlets (Exchange 2016 on-box)
Add-PSSnapin Microsoft.Exchange.Management.PowerShell.SnapIn -ErrorAction Stop

Write-Host "==> Connectivity test to SWG SMTP"
try {
    $tcp = New-Object System.Net.Sockets.TcpClient
    $tcp.Connect($SwgHost, $SwgPort)
    $tcp.Close()
    Write-Host "OK: TCP ${SwgHost}:${SwgPort} reachable"
} catch {
    Write-Warning "Cannot reach ${SwgHost}:${SwgPort} - start SWG email ingester first"
    Write-Warning "  Run setup-lab-email-exchange-integration.sh on the appliance"
    throw
}

Write-Host "==> Accepted domain (internal relay)"
if (-not (Get-AcceptedDomain -Identity $JournalDomain -ErrorAction SilentlyContinue)) {
    New-AcceptedDomain -Name $JournalDomain -DomainName $JournalDomain -DomainType InternalRelay | Out-Null
    Write-Host "Created accepted domain $JournalDomain"
} else {
    Write-Host "Accepted domain $JournalDomain already exists"
}

Write-Host "==> Mail recipient for journal address"
$recipient = Get-Recipient -Identity $JournalAddress -ErrorAction SilentlyContinue
if (-not $recipient) {
    $created = $false
    if (Get-Command New-MailUser -ErrorAction SilentlyContinue) {
        try {
            New-MailUser -Name $ContactName -ExternalEmailAddress $JournalAddress | Out-Null
            Write-Host "Created mail user $ContactName"
            $created = $true
        } catch {
            Write-Warning "New-MailUser failed: $($_.Exception.Message)"
        }
    }
    if (-not $created -and (Get-Command New-MailContact -ErrorAction SilentlyContinue)) {
        try {
            New-MailContact -Name $ContactName -ExternalEmailAddress $JournalAddress | Out-Null
            Write-Host "Created mail contact $ContactName"
            $created = $true
        } catch {
            Write-Warning "New-MailContact failed: $($_.Exception.Message)"
        }
    }
    if (-not $created) {
        $db = (Get-MailboxDatabase | Select-Object -First 1).Name
        $sec = ConvertTo-SecureString "Lab!Pass2026#Xk9" -AsPlainText -Force
        New-Mailbox -Name $ContactName -Alias "swg-journal" -Database $db `
            -UserPrincipalName $JournalAddress -PrimarySmtpAddress $JournalAddress `
            -Password $sec -ResetPasswordOnNextLogon $false | Out-Null
        Write-Host "Created user mailbox $ContactName (fallback)"
    }
} else {
    Write-Host "Journal recipient already exists: $($recipient.Identity)"
}

Write-Host "==> Send connector to SWG ingester"
$existing = Get-SendConnector -Identity $ConnectorName -ErrorAction SilentlyContinue
$hasPortParam = (Get-Command New-SendConnector -ErrorAction Stop).Parameters.ContainsKey('Port')
$connectorArgs = @{
    Name              = $ConnectorName
    AddressSpaces     = $JournalDomain
    SmartHosts        = $(if ($hasPortParam) { $SwgHost } else { $SmartHost })
    DNSRoutingEnabled = $false
    UseExternalDNSServersEnabled = $false
    Custom            = $true
}
if ($hasPortParam) {
    $connectorArgs['Port'] = $SwgPort
}
if (-not $existing) {
    New-SendConnector @connectorArgs | Out-Null
    Write-Host "Created send connector $ConnectorName -> $SmartHost"
} else {
    if ($hasPortParam) {
        Set-SendConnector -Identity $ConnectorName -SmartHosts $SwgHost -Port $SwgPort -AddressSpaces $JournalDomain | Out-Null
    } else {
        Set-SendConnector -Identity $ConnectorName -SmartHosts $SmartHost -AddressSpaces $JournalDomain | Out-Null
    }
    Write-Host "Updated send connector $ConnectorName -> $SmartHost"
}

Write-Host "==> Journal rule (global scope)"
$existingRule = Get-JournalRule -ErrorAction SilentlyContinue | Where-Object { $_.Name -eq $RuleName }
if (-not $existingRule) {
    New-JournalRule -Name $RuleName -JournalEmailAddress $JournalAddress -Scope Global -Enabled $true | Out-Null
    Write-Host "Created journal rule $RuleName"
} else {
    Set-JournalRule -Identity $RuleName -JournalEmailAddress $JournalAddress -Scope Global | Out-Null
    Enable-JournalRule -Identity $RuleName -Confirm:$false
    Write-Host "Updated journal rule $RuleName"
}

Write-Host ""
Write-Host "==> Done. Test:"
Write-Host "  1. Alice sends Carol an email containing https://example.com"
Write-Host "  2. On SWG appliance: docker logs swg-project-email-ingester-1 --tail 40"
Write-Host "  3. Check eml-outbox or quarantine inside the ingester container"
Write-Host ""
Write-Host "Journal rule status:"
Get-JournalRule | Format-Table Name, JournalEmailAddress, Scope, Enabled -AutoSize
