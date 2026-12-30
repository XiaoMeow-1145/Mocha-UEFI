# Tests the Windows version on a virtual disk (a file of this computer). Run as administrator:  windows.ps1 PACKAGE TOOL PICTURES
# PACKAGE is a small one of tests/mini.py, TOOL one of tests/mini.py --make. Nothing but the virtual disk and these folders is written.
param([Parameter(Mandatory)][string]$Package, [Parameter(Mandatory)][string]$Tool, [Parameter(Mandatory)][string]$Pictures)
$ErrorActionPreference = 'Stop'
$here = Split-Path -Parent $MyInvocation.MyCommand.Path
$test = Join-Path $here '..\windows\test.exe'
& $test make (Resolve-Path $Tool).Path
$made = $LASTEXITCODE
$file = Join-Path $env:TEMP 'mocha-flash-test.vhdx'
if (Test-Path $file) { throw "$file is there already" }
function Part($lines) { $lines | diskpart | Out-Host; if ($LASTEXITCODE) { throw 'diskpart' } }
$before = @(Get-Disk | ForEach-Object Number)
Part @("create vdisk file=`"$file`" maximum=20480 type=expandable", "select vdisk file=`"$file`"", 'attach vdisk')
try {
    Start-Sleep 3
    $disk = @(Get-Disk | Where-Object { $_.Number -notin $before -and "$($_.BusType)" -eq 'File Backed Virtual' })
    if ($disk.Count -ne 1) { throw 'the virtual disk is not there' }
    & $test card (Resolve-Path $Package).Path $disk[0].Number
    $card = $LASTEXITCODE
    # and the package that was just made out of an image
    & $test card (Resolve-Path $Tool).Path $disk[0].Number
    $card = $card -bor $LASTEXITCODE
    # and as many files as a real system has: the window must always have something to show
    & $test many (Resolve-Path $Package).Path $disk[0].Number
    $card = $card -bor $LASTEXITCODE
} finally {
    Part @("select vdisk file=`"$file`"", 'detach vdisk')
    Remove-Item $file
}
& $test pictures $Pictures (Resolve-Path $Tool).Path
if ($made -or $card -or $LASTEXITCODE) { exit 1 }
