#Requires -RunAsAdministrator
<#
.SYNOPSIS
    Create a Hyper-V lab VM from the flytrap VHDX, configured from a config ISO.

.DESCRIPTION
    Hyper-V has no vApp/OVF properties, so configuration comes from an ISO holding
    flytrap.toml (and optionally mail.key), read on first boot. Build both with:
        build/make-hyperv.sh <config.toml> [mail.key]      (in WSL/Linux)

    The VM is Generation 1 (the image boots with BIOS). The VHDX is copied, so the original
    stays clean for the next lab VM.

.EXAMPLE
    .\New-FlytrapLabVM.ps1 -Vhdx ..\..\dist\Flytrap-1.0.3.vhdx -ConfigIso ..\..\local\lab-config.iso
#>
param(
    [Parameter(Mandatory)] [string] $Vhdx,
    [Parameter(Mandatory)] [string] $ConfigIso,
    [string] $Name = 'flytrap-lab',
    [string] $SwitchName = 'Default Switch',
    [string] $VmRoot = (Join-Path (Get-VMHost).VirtualHardDiskPath 'flytrap'),
    [ValidateRange(1, 8)] [int] $AdapterCount = 1,   # one per [[interface]] nicN (Gen 1 allows 8 synthetic NICs)
    [ValidateRange(0, 4)] [int] $LegacyAdapterCount = 0,  # plus up to 4 emulated (legacy) NICs: 12 decoys on one VM
    [switch] $AllowMacSpoofing    # needed only when the config sets a custom MAC
)
$ErrorActionPreference = 'Stop'

if (Get-VM -Name $Name -ErrorAction SilentlyContinue) {
    throw "A VM called '$Name' already exists. Remove it first (Remove-VM -Name $Name -Force) or pass -Name."
}
if (-not (Get-VMSwitch -Name $SwitchName -ErrorAction SilentlyContinue)) {
    throw "No virtual switch '$SwitchName'. Available: $((Get-VMSwitch).Name -join ', ')"
}

New-Item -ItemType Directory -Force -Path $VmRoot | Out-Null
$disk = Join-Path $VmRoot "$Name.vhdx"
$iso  = Join-Path $VmRoot "$Name-config.iso"
Copy-Item -LiteralPath $Vhdx -Destination $disk -Force
Copy-Item -LiteralPath $ConfigIso -Destination $iso -Force

$vm = New-VM -Name $Name -Generation 1 -MemoryStartupBytes 1GB -VHDPath $disk -SwitchName $SwitchName -Path $VmRoot
Set-VM -VM $vm -ProcessorCount 2 -StaticMemory -AutomaticCheckpointsEnabled $false `
       -AutomaticStartAction Nothing -AutomaticStopAction ShutDown
Set-VMDvdDrive -VMName $Name -ControllerNumber 1 -ControllerLocation 0 -Path $iso
for ($i = 2; $i -le $AdapterCount; $i++) { Add-VMNetworkAdapter -VMName $Name -SwitchName $SwitchName -Name "nic$i" }
# legacy adapters are emulated DEC 21140s (Debian's tulip driver): slower, but fine for a decoy
for ($i = 1; $i -le $LegacyAdapterCount; $i++) {
    Add-VMNetworkAdapter -VMName $Name -SwitchName $SwitchName -IsLegacy $true -Name "legacy$i"
}
if ($AllowMacSpoofing) { Set-VMNetworkAdapter -VMName $Name -MacAddressSpoofing On }
Start-VM -VM $vm

Write-Host ""
Write-Host "Started '$Name'. First boot takes about 30 seconds."
Write-Host "Its IP address is shown on the VM console (vmconnect localhost '$Name')."
Write-Host "Admin SSH:  ssh -p 22222 ftadmin@<ip>      (from an address in admin_ips)"
Write-Host "After first boot, detach the ISO (it holds the mail API key):"
Write-Host "    Set-VMDvdDrive -VMName '$Name' -ControllerNumber 1 -ControllerLocation 0 -Path `$null"
