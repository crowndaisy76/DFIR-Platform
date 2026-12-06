# Create a private copy of Microsoft installation media with its matching
# no-prompt EFI boot image. The ISO's UDF filesystem and WIM stay intact.
[CmdletBinding()]
param([Parameter(Mandatory)][string]$Source, [Parameter(Mandatory)][string]$Target)
$ErrorActionPreference = 'Stop'
$mountedHere = $false
$output = $null
$inputIso = $null
try {
    $disc = Get-DiskImage -ImagePath $Source
    if (!$disc.Attached) {
        $disc = Mount-DiskImage -ImagePath $Source -PassThru
        $mountedHere = $true
    }
    $letter = ($disc | Get-Volume).DriveLetter
    $efi = "${letter}:\efi\microsoft\boot"
    $standard = [IO.File]::ReadAllBytes("$efi\efisys.bin")
    $unattended = [IO.File]::ReadAllBytes("$efi\efisys_noprompt.bin")
    if ($mountedHere) {
        Dismount-DiskImage -ImagePath $Source | Out-Null
        $mountedHere = $false
    }
    if (!$standard.Length -or $standard.Length -ne $unattended.Length) { throw 'Unexpected EFI boot image size' }
    $inputIso = [IO.File]::Open($Source,'Open','Read','ReadWrite')
    $reader = [IO.BinaryReader]::new($inputIso)
    $inputIso.Position = 17 * 2048
    $descriptor = $reader.ReadBytes(2048)
    if ([Text.Encoding]::ASCII.GetString($descriptor,7,23) -ne 'EL TORITO SPECIFICATION') { throw 'Missing El Torito descriptor' }
    $inputIso.Position = [long][BitConverter]::ToUInt32($descriptor,71) * 2048
    $catalog = $reader.ReadBytes(2048)
    # Microsoft dual BIOS/EFI media: EFI section, one bootable entry.
    if ($catalog[64] -notin 0x90,0x91 -or $catalog[65] -ne 0xef -or $catalog[96] -ne 0x88) { throw 'Unexpected EFI boot catalog' }
    $offset = [long][BitConverter]::ToUInt32($catalog,104) * 2048
    $inputIso.Position = $offset
    $embedded = $reader.ReadBytes($standard.Length)
    $sha = [Security.Cryptography.SHA256]::Create()
    try {
        if ([Convert]::ToBase64String($sha.ComputeHash($embedded)) -cne [Convert]::ToBase64String($sha.ComputeHash($standard))) {
            throw 'EFI boot image does not match the same ISO'
        }
    } finally { $sha.Dispose() }
    $inputIso.Position = 0
    $output = [IO.File]::Open($Target,'CreateNew','Write','None')
    $inputIso.CopyTo($output,16MB)
    $output.Position = $offset
    $output.Write($unattended,0,$unattended.Length)
} finally {
    if ($output) { $output.Dispose() }
    if ($inputIso) { $inputIso.Dispose() }
    if ($mountedHere) { Dismount-DiskImage -ImagePath $Source | Out-Null }
}
