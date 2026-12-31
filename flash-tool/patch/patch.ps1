# Puts the repaired timer extension on a card that was written with version v0.2.0, v0.2.1 or v0.2.2 of the flash tool.
#   patch.ps1 [-Root X:\] [-Yes]      without -Root it looks at all drives; -Yes asks nothing (for tests/windows.ps1)
# One file is written: Windows\System32\mochatmr.dll on the card. Everything else on the card stays as it is.
param([string]$Root, [switch]$Yes, [string]$Broken = '2a46cc2f04bbc9d32acf8c1d7e80fa714148b721f40f54b9c64e2bbdf8dc1863')
$ErrorActionPreference = 'Stop'
$good = '1acc17e6470910fc153baea7eb8a1163125860ae0ebd47e981cb7da6d05eef91'
$name = 'mochatmr.dll'
$new = Join-Path $PSScriptRoot $name

function End($code, $text, $colour) {
    Write-Host ''
    Write-Host $text -ForegroundColor $colour
    if (-not $Yes) { Read-Host '按回车键关闭' | Out-Null }
    exit $code
}
function Hash($file) {
    $sha = [Security.Cryptography.SHA256]::Create()                 # Get-FileHash is not there on every computer
    -join ($sha.ComputeHash([IO.File]::ReadAllBytes($file)) | ForEach-Object { $_.ToString('x2') })
}

$me = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $me.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    # The files of a Windows system belong to the system: only an administrator can change them.
    try { Start-Process powershell.exe -Verb RunAs -ArgumentList '-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', ('"' + $PSCommandPath + '"') }
    catch { End 1 '没有得到管理员权限，什么都没有改。请再双击一次，在弹出的窗口里点“是”。' 'Yellow' }
    exit 0
}

try {
    Write-Host '小米平板 1：修复刚开机就蓝屏'
    Write-Host '（SYSTEM_THREAD_EXCEPTION_NOT_HANDLED，第一个参数 0xC0000094）'
    Write-Host ''
    if (-not (Test-Path -LiteralPath $new) -or (Hash $new) -ne $good) { End 1 '补丁不完整。请把压缩包里的东西全部解压出来，再试一次。' 'Red' }

    if ($Root) { $places = @($Root) }
    else { $places = @([IO.DriveInfo]::GetDrives() | Where-Object { $_.IsReady -and $_.Name.Substring(0, 2) -ne $env:SystemDrive } | ForEach-Object { $_.Name }) }
    $found = @($places | Where-Object { Test-Path -LiteralPath (Join-Path $_ "Windows\System32\$name") })
    if ($found.Count -eq 0) {
        End 1 ('没有找到用刷系统工具刷过的卡，什么都没有改。', '  1. 平板先完全关机，再把卡拔下来，用读卡器插到这台电脑上。',
               '  2. 卡上最大的那个分区要有盘符。没有的话，在“磁盘管理”里给它加一个，再试一次。' -join "`n") 'Yellow'
    }

    $done = 0; $already = 0
    foreach ($place in $found) {
        $folder = Join-Path $place 'Windows\System32'
        $old = Join-Path $folder $name
        $size = [math]::Round((New-Object IO.DriveInfo($place.Substring(0, 1))).TotalSize / 1e9)
        $is = Hash $old
        if ($is -eq $good) { Write-Host "$place（$size GB）已经修好了，不用再修。" -ForegroundColor Green; $already++; continue }
        if ($is -ne $Broken) { Write-Host "$place（$size GB）上的文件不是要修的那个版本，没有动它。" -ForegroundColor Yellow; continue }
        Write-Host "找到了：$place（$size GB）"
        if (-not $Yes) {
            $answer = Read-Host '只换掉卡上的一个文件，别的都不动。输入 y 再按回车开始'
            if ($answer.Trim().ToLowerInvariant() -ne 'y') { Write-Host '没有改。'; continue }
        }
        # /B: with the rights of a backup, so that owner and access rights of the file stay what they are
        & robocopy.exe (Join-Path $PSScriptRoot '.') $folder $name /B /COPY:DT /IS /IT /R:2 /W:1 /NJH /NJS /NDL /NP | Out-Null
        if ($LASTEXITCODE -ge 8) { End 1 "没有写进去（robocopy $LASTEXITCODE）。卡是不是锁住了，或者别的程序正在用它？" 'Red' }
        try { Write-VolumeCache -DriveLetter $place.Substring(0, 1) } catch { }
        if ((Hash $old) -ne $good) { End 1 '写进去了，但读回来不对。这张卡可能有问题，请重新刷一次或者换一张卡。' 'Red' }
        Write-Host '写好了，读回来核对也对。' -ForegroundColor Green
        $done++
    }
    if ($done) { End 0 '修好了。请先点电脑右下角的“安全删除硬件”，再拔卡。平板完全关机以后插上卡，照原来的办法启动。' 'Green' }
    if ($already) { End 0 '不用修。还是蓝屏的话，请拍下整个屏幕，发到项目网页的 Issues。' 'Green' }
    End 1 '什么都没有改。' 'Yellow'
} catch {
    End 1 ('出错了：' + $_.Exception.Message) 'Red'
}
