<#
.SYNOPSIS
    Create a Flytrap VM on Hyper-V from the release VHDX and a flytrap.toml.

.DESCRIPTION
    Hyper-V has no vApp properties, so the VM reads its settings from a config ISO on first boot.
    Give this script your flytrap.toml (and the mail API key file) and it:
      - copies the VHDX, so the download stays clean for the next VM;
      - adds one network adapter per nicN in the config (Generation 1 allows 8 synthetic
        adapters; nic9 to nic12 become emulated legacy adapters);
      - gives each adapter a fixed MAC and writes it into the config as match_mac. The guest
        sees Hyper-V adapters in no fixed order, so this is what keeps each decoy on the
        network you meant. An adapter whose interface sets `mac` gets that MAC from Hyper-V;
      - puts each adapter on its access VLAN (-Vlan) or makes it a trunk (-Trunk), for
        sub-interfaces such as nic1.40;
      - builds the config ISO (New-FlytrapConfigIso.ps1), attaches it and starts the VM.

    Run it as a member of Hyper-V Administrators, or elevated.

.EXAMPLE
    # one decoy per VLAN on an external switch
    .\New-FlytrapVM.ps1 -Vhdx .\Flytrap-1.2.4.vhdx -Config .\flytrap.toml -MailKey .\mail.key `
        -Name PRN-FLOOR2 -SwitchName 'Production' -Vlan @{ nic1 = 16; nic2 = 40; nic3 = 100 }

.EXAMPLE
    # lab on the Default Switch (use address = "dhcp" in the config)
    .\New-FlytrapVM.ps1 -Vhdx .\Flytrap-1.2.4.vhdx -Config .\lab.toml
#>
param(
    [Parameter(Mandatory)] [string] $Vhdx,
    [Parameter(Mandatory)] [string] $Config,
    [string] $MailKey,
    [string] $Name = 'flytrap',
    [string] $SwitchName = 'Default Switch',
    [hashtable] $Vlan = @{},      # @{ nic2 = 40 }: access VLAN per adapter
    [hashtable] $Trunk = @{},     # @{ nic1 = '1-4094' }: trunk adapter for nicN.VLAN sub-interfaces
    [string] $VmRoot,
    [switch] $AllowMacSpoofing    # only if a VLAN sub-interface sets its own mac
)
$ErrorActionPreference = 'Stop'

if (Get-VM -Name $Name -ErrorAction SilentlyContinue) {
    throw "A VM called '$Name' already exists. Remove it first (Remove-VM -Name $Name -Force) or pass -Name."
}
if (-not (Get-VMSwitch -Name $SwitchName -ErrorAction SilentlyContinue)) {
    throw "No virtual switch '$SwitchName'. Available: $((Get-VMSwitch).Name -join ', ')"
}
if (-not $VmRoot) { $VmRoot = Join-Path (Get-VMHost).VirtualHardDiskPath $Name }

# ---- read the adapters the config uses, and pick a MAC for each
$lines = [IO.File]::ReadAllLines((Resolve-Path -LiteralPath $Config).Path)
$section = ''; $blocks = @(); $cur = $null; $mgmt = 'nic1'
for ($i = 0; $i -lt $lines.Count; $i++) {
    $l = $lines[$i].Trim()
    if ($l -match '^\[\[\s*interface\s*\]\]') { $section = 'interface'; $cur = @{ start = $i; keys = @{} }; $blocks += $cur; continue }
    if ($l -match '^\[([^\]]+)\]') { $section = $Matches[1].Trim(); $cur = $null; continue }
    if ($l -match '^([A-Za-z_]+)\s*=\s*"([^"]*)"') {
        if ($cur) { $cur.keys[$Matches[1]] = @{ value = $Matches[2]; line = $i } }
        elseif ($section -eq 'management' -and $Matches[1] -eq 'interface') { $mgmt = $Matches[2] }
    }
}
$nicOf = { param($n) if ($n -match '^nic(\d+)(\.\d+)?$') { [int]$Matches[1] } else { 0 } }
$count = (@(& $nicOf $mgmt) + @($blocks | ForEach-Object { & $nicOf $_.keys['name'].value })) | Measure-Object -Maximum
$count = [int]$count.Maximum
if ($count -lt 1) { throw "No nicN interfaces in $Config." }
if ($count -gt 12) { throw "nic$count is more than one VM can take (8 synthetic + 4 legacy adapters)." }

$norm = { param($m) ($m -replace '[^0-9A-Fa-f]', '').ToUpper() }
$hw = @{}
foreach ($b in $blocks) {      # a MAC the config already names for nicN (not a sub-interface) wins
    $n = $b.keys['name'].value
    if ($n -notmatch '^nic\d+$') { continue }
    foreach ($k in 'match_mac', 'mac') {
        if ($b.keys[$k] -and $b.keys[$k].value -and -not $hw[$n]) { $hw[$n] = & $norm $b.keys[$k].value }
    }
}
$rng = [Security.Cryptography.RandomNumberGenerator]::Create()
for ($i = 1; $i -le $count; $i++) {
    if (-not $hw["nic$i"]) {
        $r = [byte[]]::new(3); $rng.GetBytes($r)
        $hw["nic$i"] = '00155D' + (($r | ForEach-Object { $_.ToString('X2') }) -join '')
    }
}
$colon = { param($m) (($m -split '(..)' -ne '') -join ':').ToLower() }

# ---- write match_mac into each interface (bottom up, so line numbers hold)
$out = [Collections.Generic.List[string]]::new([string[]]$lines)
foreach ($b in ($blocks | Sort-Object { $_.start } -Descending)) {
    $n = $b.keys['name'].value; $p = & $nicOf $n
    if ($p -lt 1 -or $b.keys['match_mac']) { continue }
    $out.Insert($b.keys['name'].line + 1, "match_mac = `"$(& $colon $hw["nic$p"])`"   # set by New-FlytrapVM.ps1")
}

New-Item -ItemType Directory -Force -Path $VmRoot | Out-Null
$cfgOut = Join-Path $VmRoot "$Name-flytrap.toml"
[IO.File]::WriteAllText($cfgOut, (($out -join "`n") + "`n"), [Text.UTF8Encoding]::new($false))
$iso = Join-Path $VmRoot "$Name-config.iso"
$isoArgs = @{ Config = $cfgOut; Out = $iso }
if ($MailKey) { $isoArgs.MailKey = $MailKey }
& (Join-Path $PSScriptRoot 'New-FlytrapConfigIso.ps1') @isoArgs

# ---- the VM
$disk = Join-Path $VmRoot "$Name.vhdx"
Copy-Item -LiteralPath $Vhdx -Destination $disk -Force
$vm = New-VM -Name $Name -Generation 1 -MemoryStartupBytes 1GB -VHDPath $disk -Path $VmRoot
Set-VM -VM $vm -ProcessorCount 2 -StaticMemory -AutomaticCheckpointsEnabled $false `
       -AutomaticStartAction Start -AutomaticStopAction ShutDown
Get-VMNetworkAdapter -VMName $Name | Remove-VMNetworkAdapter
for ($i = 1; $i -le $count; $i++) {
    $legacy = $i -gt 8      # legacy adapters are emulated DEC 21140s: slower, fine for a decoy
    $a = Add-VMNetworkAdapter -VMName $Name -SwitchName $SwitchName -Name "nic$i" -IsLegacy $legacy -Passthru
    Set-VMNetworkAdapter -VMNetworkAdapter $a -StaticMacAddress $hw["nic$i"]
    if ($AllowMacSpoofing) { Set-VMNetworkAdapter -VMNetworkAdapter $a -MacAddressSpoofing On }
    if ($Trunk["nic$i"]) {
        Set-VMNetworkAdapterVlan -VMNetworkAdapter $a -Trunk -AllowedVlanIdList ([string]$Trunk["nic$i"]) -NativeVlanId 0
    } elseif ($Vlan["nic$i"]) {
        Set-VMNetworkAdapterVlan -VMNetworkAdapter $a -Access -VlanId ([int]$Vlan["nic$i"])
    }
}
$subs = $blocks | Where-Object { $_.keys['name'].value -match '^nic(\d+)\.\d+$' } | ForEach-Object { "nic$($Matches[1])" } | Sort-Object -Unique
foreach ($s in $subs) { if (-not $Trunk[$s]) { Write-Warning "$s carries VLAN sub-interfaces: pass -Trunk @{ $s = '1-4094' } (or the VLAN list)." } }
Set-VMDvdDrive -VMName $Name -ControllerNumber 1 -ControllerLocation 0 -Path $iso
Start-VM -VM $vm

Write-Host ""
Write-Host "Started '$Name' with $count adapter(s):"
for ($i = 1; $i -le $count; $i++) {
    $v = if ($Trunk["nic$i"]) { "trunk $($Trunk["nic$i"])" } elseif ($Vlan["nic$i"]) { "VLAN $($Vlan["nic$i"])" } else { 'untagged' }
    Write-Host ("  nic{0,-3} {1}  {2}{3}" -f $i, (& $colon $hw["nic$i"]), $v, $(if ($i -gt 8) { '  (legacy)' } else { '' }))
}
Write-Host "First boot takes about 30 seconds; the console shows the addresses (vmconnect localhost '$Name')."
Write-Host "Admin SSH:  ssh -p 22222 ftadmin@<ip>      (from an address in admin_ips)"
Write-Host "The config with its match_mac lines is ${cfgOut}: keep it for later changes."
Write-Host "After first boot, detach the ISO and delete it (it holds the mail API key):"
Write-Host "    Set-VMDvdDrive -VMName '$Name' -ControllerNumber 1 -ControllerLocation 0 -Path `$null"
