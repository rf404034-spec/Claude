# Run elevated. Restores ONLY the USB SD card identified below to its layout from before make_card.ps1 (seen 2026-12-06):
# MBR, one primary partition from 16 MiB to the very end of the card (type 0x07), exFAT, 128 KB clusters, no label.
# Refuses to touch the card unless it is the expected reader/size and is either still the RATEST FAT32 test card or
# the empty exFAT card left by the first run of this script (diskpart aligned that partition 15 MiB short).
$ErrorActionPreference = 'Stop'
$here = Split-Path -Parent $MyInvocation.MyCommand.Path
$log = Join-Path $here 'restore_card.log'
function Log($m) { $line = (Get-Date -Format 'HH:mm:ss') + ' ' + $m; Add-Content -LiteralPath $log -Value $line; Write-Host $line }

$expectId = 'USBSTOR\DISK&VEN_GENERIC-&PROD_SD/MMC&REV_1.00\158F84688461&0:DESKTOP-K8IOHI9'
$expectSize = 62292754432
$origOffset = 16777216
$origSize = 62275977216

try {
    Log 'start (exact layout)'
    $disks = @(Get-Disk | Where-Object { $_.UniqueId -eq $expectId })
    if ($disks.Count -ne 1) { throw "expected exactly one matching disk, found $($disks.Count)" }
    $d = $disks[0]
    $n = $d.Number
    Log ("disk {0}: {1} bus={2} size={3} boot={4} system={5} style={6}" -f $n, $d.FriendlyName, $d.BusType, $d.Size, $d.IsBoot, $d.IsSystem, $d.PartitionStyle)
    if ($n -eq 0 -or $d.IsBoot -or $d.IsSystem -or $d.BusType -ne 'USB' -or $d.Size -ne $expectSize -or $d.PartitionStyle -ne 'MBR') { throw 'safety check failed, nothing changed' }
    $parts = @(Get-Partition -DiskNumber $n)
    $vols = @($parts | Get-Volume -ErrorAction SilentlyContinue)
    Log ('partitions before: ' + (($parts | ForEach-Object { "#$($_.PartitionNumber) offset=$($_.Offset) size=$($_.Size)" }) -join ', '))
    Log ('volumes before: ' + (($vols | ForEach-Object { "$($_.DriveLetter):'$($_.FileSystemLabel)'/$($_.FileSystem)" }) -join ', '))
    $isTest = [bool]($vols | Where-Object { $_.FileSystemLabel -eq 'RATEST' -and $_.FileSystem -eq 'FAT32' })
    $isFirstRun = $parts.Count -eq 1 -and $parts[0].Offset -eq $origOffset -and $vols.Count -eq 1 -and $vols[0].FileSystem -eq 'exFAT' -and $vols[0].FileSystemLabel -eq '' -and ($vols[0].Size - $vols[0].SizeRemaining) -lt 64MB
    if (-not ($isTest -or $isFirstRun)) { throw 'card is in an unexpected state, nothing changed' }

    foreach ($q in $parts) { Remove-Partition -DiskNumber $n -PartitionNumber $q.PartitionNumber -Confirm:$false }
    $p = New-Partition -DiskNumber $n -Offset $origOffset -Size $origSize -MbrType IFS -AssignDriveLetter
    Start-Sleep -Seconds 2
    $null = Format-Volume -Partition $p -FileSystem exFAT -AllocationUnitSize 131072 -NewFileSystemLabel '' -Confirm:$false -Force
    Start-Sleep -Seconds 2
    $p = Get-Partition -DiskNumber $n -PartitionNumber $p.PartitionNumber
    $v = $p | Get-Volume
    Log ("partition {0}: offset={1} size={2} mbrtype={3} letter={4} fs={5} label='{6}' cluster={7} volsize={8}" -f $p.PartitionNumber, $p.Offset, $p.Size, $p.MbrType, $p.DriveLetter, $v.FileSystem, $v.FileSystemLabel, $v.AllocationUnitSize, $v.Size)
    if ($v.FileSystem -ne 'exFAT') { throw 'not exFAT after format' }
    if ($p.Offset -ne $origOffset -or $p.Size -ne $origSize -or $p.MbrType -ne 7) { Log 'WARNING: partition differs from the original' } else { Log 'partition matches the original exactly' }
    Log 'done ok'
    exit 0
} catch {
    Log ("ERROR: " + $_.Exception.Message)
    Start-Sleep -Seconds 8
    exit 1
}
