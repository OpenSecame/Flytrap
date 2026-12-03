Flytrap for Hyper-V
===================

This zip holds the Flytrap appliance disk for Hyper-V and two PowerShell scripts. Nothing else
needs installing: no WSL, no ISO tools.

  Flytrap-<version>.vhdx       the appliance disk (Generation 1 VM; the same image as the OVA)
  New-FlytrapVM.ps1            creates and starts the VM from your flytrap.toml
  New-FlytrapConfigIso.ps1     makes the config ISO (New-FlytrapVM.ps1 calls it for you)
  flytrap.toml.example         every setting, commented

1. Copy flytrap.toml.example to flytrap.toml and fill it in: hostname, one [[interface]] per
   decoy (nic1, nic2, ...), admin_ips, your SSH public key, and the [alerts] provider, sender
   and recipients. Put the mail API key in a file of its own, such as mail.key.

2. In PowerShell, as a member of Hyper-V Administrators (or elevated):

     Unblock-File .\*.ps1
     .\New-FlytrapVM.ps1 -Vhdx .\Flytrap-<version>.vhdx -Config .\flytrap.toml -MailKey .\mail.key `
         -Name PRN-FLOOR2 -SwitchName 'Production' -Vlan @{ nic1 = 16; nic2 = 40 }

   One adapter is added per nicN, each with a fixed MAC that the script writes into the config
   as match_mac, so every decoy lands on the adapter, and the VLAN, you meant. Use -Trunk
   @{ nic1 = '1-4094' } instead of -Vlan for sub-interfaces such as nic1.40.

3. When the console shows the addresses, detach the config ISO and delete it: it holds the
   mail API key. Then check alerting over admin SSH:

     ssh -p 22222 ftadmin@<ip>
     sudo flytrap-test-email

Upgrades: attach the release's flytrap-update-<version>.iso to the VM's DVD drive and reboot.

Full documentation: https://github.com/OpenSecame/Flytrap
