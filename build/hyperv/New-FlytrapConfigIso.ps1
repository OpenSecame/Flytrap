<#
.SYNOPSIS
    Make a Flytrap config ISO on Windows, with nothing to install.

.DESCRIPTION
    Hyper-V has no vApp properties, so a Flytrap VM reads its settings from a CD labelled
    FTCONFIG that holds flytrap.toml and, optionally, mail.key. This writes that ISO with the
    image writer built into Windows (IMAPI2).

    New-FlytrapVM.ps1 calls this for you. Use it on its own to re-configure an existing VM:
    attach the ISO, then on the appliance run  sudo touch /etc/flytrap/reconfigure  and reboot.

    The ISO holds the mail API key in clear. Detach it after first boot and delete the file.

.EXAMPLE
    .\New-FlytrapConfigIso.ps1 -Config .\flytrap.toml -MailKey .\mail.key -Out .\flytrap-config.iso
#>
param(
    [Parameter(Mandatory)] [string] $Config,
    [string] $MailKey,
    [string] $Out = ([IO.Path]::ChangeExtension($Config, '.iso'))
)
$ErrorActionPreference = 'Stop'

$Config = (Resolve-Path -LiteralPath $Config).Path
$Out = [IO.Path]::GetFullPath($Out)
$stage = Join-Path ([IO.Path]::GetTempPath()) ("flytrap-iso-" + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $stage | Out-Null
try {
    # LF line endings and no BOM, as the appliance expects
    $text = [IO.File]::ReadAllText($Config) -replace "`r`n", "`n"
    [IO.File]::WriteAllText((Join-Path $stage 'flytrap.toml'), $text, [Text.UTF8Encoding]::new($false))
    if ($MailKey) {
        $key = ([IO.File]::ReadAllText((Resolve-Path -LiteralPath $MailKey).Path)).Trim()
        [IO.File]::WriteAllText((Join-Path $stage 'mail.key'), "$key`n", [Text.UTF8Encoding]::new($false))
    }

    if (-not ('FlytrapIsoWriter' -as [type])) {
        Add-Type -TypeDefinition @'
using System;
using System.IO;
using System.Runtime.InteropServices.ComTypes;
public static class FlytrapIsoWriter {
    public static void Save(object image, string path) {
        IStream s = (IStream)image;
        STATSTG st; s.Stat(out st, 1);
        byte[] buf = new byte[65536];
        IntPtr pRead = System.Runtime.InteropServices.Marshal.AllocHGlobal(4);
        try {
            using (FileStream fs = File.Create(path)) {
                long left = st.cbSize;
                while (left > 0) {
                    s.Read(buf, buf.Length, pRead);
                    int n = System.Runtime.InteropServices.Marshal.ReadInt32(pRead);
                    if (n <= 0) break;
                    fs.Write(buf, 0, n); left -= n;
                }
            }
        } finally { System.Runtime.InteropServices.Marshal.FreeHGlobal(pRead); }
    }
}
'@
    }
    $fsi = New-Object -ComObject IMAPI2FS.MsftFileSystemImage
    $fsi.FileSystemsToCreate = 3          # ISO 9660 + Joliet
    $fsi.VolumeName = 'FTCONFIG'
    $fsi.Root.AddTree($stage, $false)
    $img = $fsi.CreateResultImage()
    if (Test-Path -LiteralPath $Out) { Remove-Item -LiteralPath $Out -Force }
    [FlytrapIsoWriter]::Save($img.ImageStream, $Out)
    Write-Host "wrote $Out$(if ($MailKey) { ' (holds the mail API key: detach it after first boot)' })"
}
finally {
    Remove-Item -LiteralPath $stage -Recurse -Force -ErrorAction SilentlyContinue
}
