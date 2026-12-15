#Requires -Version 5.1
<#
.SYNOPSIS
  Create a Hyper-V Generation 2 Amastan appliance VM from a shipped .vhdx.

.DESCRIPTION
  W4-HW-b Hyper-V template helper. Always Gen 2 (UEFI). Dynamic Memory is
  explicitly off (DynamicMemoryEnabled = $false) so the guest sees fixed RAM —
  matching the OVA memoryReservationLockedToMax policy.

  Does not publish or build images; operators run this on a Hyper-V host after
  copying amastan-<edition>-<version>.vhdx into place.

.PARAMETER VhdxPath
  Path to the Amastan .vhdx disk.

.PARAMETER Name
  Hyper-V VM name (default: Amastan).

.PARAMETER MemoryBytes
  Startup (and maximum) memory. Default 16 GiB. Dynamic Memory stays off.

.PARAMETER SwitchName
  Existing virtual switch for the first network adapter.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [string] $VhdxPath,

    [string] $Name = 'Amastan',

    [long] $MemoryBytes = 16GB,

    [Parameter(Mandatory = $true)]
    [string] $SwitchName
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

if (-not (Test-Path -LiteralPath $VhdxPath)) {
    throw "VHDX not found: $VhdxPath"
}

# Generation = 2 → UEFI (Hyper-V Gen 2). Never Gen 1.
$vm = New-VM -Name $Name -Generation 2 -MemoryStartupBytes $MemoryBytes -VHDPath $VhdxPath -SwitchName $SwitchName

# Disable Dynamic Memory (no ballooning). Keep startup == maximum.
Set-VMMemory -VM $vm -DynamicMemoryEnabled $false -StartupBytes $MemoryBytes -MaximumBytes $MemoryBytes -MinimumBytes $MemoryBytes

# Secure Boot: Microsoft UEFI CA template (Ubuntu under Gen 2).
Set-VMFirmware -VM $vm -EnableSecureBoot On -SecureBootTemplate 'MicrosoftUEFICertificateAuthority'

# Second NIC for Isolated (management + data roles stay separate in guest).
Add-VMNetworkAdapter -VM $vm -SwitchName $SwitchName

Write-Host "Created Gen 2 VM '$Name' with DynamicMemoryEnabled=`$false from $VhdxPath"
return $vm
