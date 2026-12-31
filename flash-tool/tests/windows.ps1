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
$seen = $LASTEXITCODE

# The patch for cards that were written before, on a virtual disk of its own: a file that not even an administrator may change, as on a card
$env:PYTHONUTF8 = '1'
[Console]::OutputEncoding = New-Object Text.UTF8Encoding $false         # what the patch says is compared below
$here2 = Join-Path $env:TEMP 'mocha patch 补丁'
python -B (Join-Path $here '..\pack.py') patch "$env:TEMP\mocha-patch.zip"
if ($LASTEXITCODE) { throw 'pack.py patch' }
Expand-Archive "$env:TEMP\mocha-patch.zip" $here2
$patch = @(Get-ChildItem $here2 -Recurse -Filter patch.ps1)[0].FullName
$dll = Join-Path (Split-Path $patch) 'mochatmr.dll'
$script:bad = 0
function Expect($ok, $what) { Write-Host "$(if ($ok) { 'ok   ' } else { 'FAIL ' }) patch: $what"; if (-not $ok) { $script:bad++ } }
function Hash($f) { (Get-FileHash -LiteralPath $f).Hash.ToLowerInvariant() }
$free = @([char[]]'PQRSTUVW' | Where-Object { -not (Test-Path "${_}:\") })[0]
$disk2 = Join-Path $env:TEMP 'mocha-patch-test.vhdx'
Part @("create vdisk file=`"$disk2`" maximum=300 type=expandable", "select vdisk file=`"$disk2`"", 'attach vdisk', 'create partition primary', 'format fs=ntfs quick', "assign letter=$free")
try {
    $folder = "${free}:\Windows\System32"
    New-Item -ItemType Directory $folder | Out-Null
    $file = Join-Path $folder 'mochatmr.dll'
    $system, $admins, $installer = '*S-1-5-18', '*S-1-5-32-544', '*S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464'
    function Lay($bytes) {
        & takeown.exe /f $folder /a | Out-Null; & icacls.exe $folder /grant "${admins}:(OI)(CI)F" /q | Out-Null
        if (Test-Path $file) { & takeown.exe /f $file /a | Out-Null; & icacls.exe $file /grant "${admins}:F" /q | Out-Null; Remove-Item $file -Force }
        [IO.File]::WriteAllBytes($file, $bytes)
        foreach ($x in $file, $folder) {
            & icacls.exe $x /inheritance:r /grant:r "${installer}:F" "${admins}:RX" "${system}:RX" /q | Out-Null
            & icacls.exe $x /setowner $installer /q | Out-Null
        }
    }
    $old = New-Object byte[] 6600
    (New-Object Random 1).NextBytes($old)
    [IO.File]::WriteAllBytes("${free}:\old.bin", $old)
    $was = Hash "${free}:\old.bin"
    Lay $old
    $refused = $false
    try { [IO.File]::WriteAllBytes($file, $old) } catch { $refused = $true }
    Expect $refused 'the file cannot simply be written'
    $rights = (Get-Acl $file).Sddl
    $run = { param($more) & powershell.exe -NoProfile -ExecutionPolicy Bypass -File $patch -Yes @more | Out-Host; $LASTEXITCODE }
    Expect ((& $run @()) -eq 1 -and (Hash $file) -eq $was) 'a file that it does not know stays'
    Expect ((& $run @('-Broken', $was)) -eq 0 -and (Hash $file) -eq (Hash $dll)) 'finds the card by itself and repairs it'
    Expect ((Get-Acl $file).Sddl -eq $rights) 'owner and rights of the file are what they were'
    Expect (@(Get-ChildItem $folder -Force).Count -eq 1) 'nothing else is there'
    Expect ((& $run @('-Root', "${free}:\", '-Broken', $was)) -eq 0 -and (Hash $file) -eq (Hash $dll)) 'a second time changes nothing'
    Lay $old
    $said = (& powershell.exe -NoProfile -ExecutionPolicy Bypass -File $patch -Yes -Root "${env:SystemDrive}\" -Broken $was | Out-String)
    Write-Host $said
    Expect ($LASTEXITCODE -eq 1 -and (Hash $file) -eq $was -and $said -notmatch '出错' -and $said -match '没有找到') 'a drive without our system'
    # the way of a user: the file to click on, with the keys in a file. The made-up file is not the one of v0.2.2, so nothing may change.
    [IO.File]::WriteAllText("$env:TEMP\mocha-keys.txt", "y`r`n`r`n`r`n")
    $cmd = @(Get-ChildItem (Split-Path $patch) -Filter *.cmd)[0].FullName
    $p = Start-Process cmd.exe -ArgumentList '/c', "`"`"$cmd`"`"" -RedirectStandardInput "$env:TEMP\mocha-keys.txt" -RedirectStandardOutput "$env:TEMP\mocha-said.txt" -NoNewWindow -PassThru
    $null = $p.Handle
    Expect ($p.WaitForExit(60000) -and $p.ExitCode -eq 1 -and (Hash $file) -eq $was) "the file to click on starts it ($($p.ExitCode))"
    $said = [IO.File]::ReadAllText("$env:TEMP\mocha-said.txt")
    Write-Host $said
    Expect ($said.Contains("${free}:\") -and $said.Contains('没有动它')) 'and it speaks Chinese'
    $bytes = [IO.File]::ReadAllBytes($dll); $bytes[3000] = $bytes[3000] -bxor 1; [IO.File]::WriteAllBytes($dll, $bytes)
    Expect ((& $run @('-Broken', $was)) -eq 1 -and (Hash $file) -eq $was) 'a damaged patch is not used'
    Remove-Item $patch
    $p = Start-Process cmd.exe -ArgumentList '/c', "`"`"$cmd`"`"" -RedirectStandardInput "$env:TEMP\mocha-keys.txt" -RedirectStandardOutput "$env:TEMP\mocha-said.txt" -NoNewWindow -PassThru
    Expect ($p.WaitForExit(60000) -and [IO.File]::ReadAllText("$env:TEMP\mocha-said.txt").Contains('解压')) 'opened inside the archive, it says what to do'
} finally {
    Part @("select vdisk file=`"$disk2`"", 'detach vdisk')
    Remove-Item $disk2
}
if ($made -or $card -or $seen -or $script:bad) { exit 1 }
