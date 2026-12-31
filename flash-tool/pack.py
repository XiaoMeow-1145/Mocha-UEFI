#!/usr/bin/python3 -B
"""The flash tool as a download: the tool, what it needs to make a system package, and the boot firmware. No Windows.

  pack.py linux|windows FILE.zip      (windows needs windows/flash.exe)
  pack.py patch FILE.zip              only the patch for cards that were written with v0.2.0 to v0.2.2; it is in the other two as well

made/ has what cannot be built on another computer: additions.json and ours.bin.gz (additions.py), the boot firmware (../triad-r7/touch-any-1) and
the timer extension (../triad-r7/timer-ext-2)."""
import gzip
import hashlib
import json
from pathlib import Path
import sys
import zipfile

HERE = Path(__file__).resolve().parent
MADE = HERE / 'made'
OUT = HERE.parent / 'build'
SOURCES = {'additions.json': OUT / 'flash-tool/additions/additions.json', 'ours.bin.gz': OUT / 'flash-tool/additions/ours.bin.gz',      # where they are in the project
           'boot.img': OUT / 'windows-triad-r7/tf-ap-desk4-touch-any-1/mocha-tf-ap-desk4-touch-any-1.img'}
TIMER, TIMER_SHA = OUT / 'windows-triad-r7/timer-ext-2-release/mochatmr.dll', '1acc17e6470910fc153baea7eb8a1163125860ae0ebd47e981cb7da6d05eef91'
BOOT = '775b0daf3f6bf519739a1058300359e72edcd1a36239b1e7575b51d8d56a89f1'
TOP = '小米平板1刷系统工具'
READ_ME = """小米平板 1 刷系统工具
====================

用你自己的 Windows 10 ARM32（15035）映像，做成小米平板 1（mocha）能用的系统，写进内存卡。

怎么打开
{open}

第一次用，照着这几步做
  1. 准备好 Windows 映像：Windows 10 的 ARM32 版，版本号 10.0.15035，企业版，英文，没有改过。
     要用的是安装光盘里 sources 文件夹的 install.wim。
     这里没有它，也不能告诉你去哪里下载：它是微软的，没有正式公开过。选错了没关系，工具会马上说哪里不对。
  2. 想要 WiFi，再准备小米官方系统 V9.2.4.0.KXFCNEK 的完整包（zip）。没有也能做，只是没有 WiFi。
  3. 打开工具，选好映像，点“开始制作”。要空出大约 2 GB 的地方，几分钟就好。
  4. 照着提示写进内存卡。会清空整张卡，请先备份。卡至少 16 GB，建议 64 GB。{room}
  5. 从电脑启动平板：
       拔掉平板的线，关机；按住音量减和电源键，进到 fastboot 画面；用数据线连上电脑，运行
       fastboot boot 平板固件/带无线-从电脑临时启动.img
     fastboot 在谷歌的“Android SDK Platform-Tools”里。平板里什么都不会改，关机再开就回到安卓。

出了问题
  * 一开机就蓝屏，写着 SYSTEM_THREAD_EXCEPTION_NOT_HANDLED，第一个参数是 0xC0000094：
    是 v0.2.2 和更早的版本做的系统有错，和卡的大小、牌子都没有关系。新版已经改好。
    已经刷好的卡不用重刷，用“旧卡蓝屏补丁”文件夹里的补丁修一下就行。
    旧版做的“系统”文件夹不能再用，请删掉，用新版重新做。
  * 停在几行英文，里面有 Card did not respond to voltage select：
    卡没有回答，还没读到里面的东西，和卡的容量也没有关系。请这样再试：
      1. 拔掉充电器和数据线，把平板完全关机，不要用“重启”。等 10 秒以上。
      2. 把卡拔出来，擦一下触点，再插紧。
      3. 按住音量减和电源键进 fastboot，看到画面以后再插数据线。
    还是一样，就换一张卡试。

要知道的
  * 用旧版做的系统，别人试过，一开机就蓝屏。这一版修好了那个错，在电脑上用 Windows 自己的内核代码检查过，还没有在平板上开过机。
    请用一张空卡试。不管成不成，都欢迎到项目网页的 Issues 说一声。
  * 只能刷到内存卡。刷到平板的内部存储暂时不支持。
  * 小米平板 1 有三种触摸芯片。启动固件三种都会认，但真机上只试过 Atmel 1664T。没认出来的话，屏幕上会有几行 MTCH 开头的字，
    停 8 秒，再没有触摸地启动。请拍下那几行，发到项目网页的 Issues。这套系统里还没有 USB 驱动，接鼠标也用不了。
  * 启动固件会把处理器定在 1.02 GHz，没有过热保护。平板发烫就关机。
  * 做好的“系统”文件夹里有微软的文件，请只给自己用，不要发到网上。
  * 这是半成品，后果自负。

里面有什么
  旧卡蓝屏补丁 给已经用旧版刷好的卡用。新刷的卡不需要。
  制作        做系统包要用的东西：驱动、设置和文件清单。都是这个项目自己做的，或者只是文件的名字和编号。
  平板固件    启动固件，U-Boot 改的，源码在项目网页上。
"""
PATCH = """小米平板 1 蓝屏补丁
==================

给谁用
  用刷系统工具 v0.2.0、v0.2.1 或 v0.2.2 刷好的卡，平板一开机就蓝屏，写着
  SYSTEM_THREAD_EXCEPTION_NOT_HANDLED，第一个参数是 0xC0000094。
  用新版刷的卡不需要。

怎么用（Windows 电脑）
  1. 平板完全关机，拔出卡，用读卡器插到电脑上。
     Windows 如果问要不要格式化，一定点“取消”。
  2. 把这个压缩包里的东西全部解压出来。
  3. 双击“双击修复.cmd”，在弹出的窗口里点“是”。它会自己找到卡，问一次，输入 y 再按回车。
  4. 看到“修好了”，点电脑右下角的“安全删除硬件”，再拔卡。
  5. 平板完全关机以后插上卡，照原来的办法启动。

怎么用（Linux 电脑）
  在文件管理器里点开卡上最大的那个分区，然后在这个文件夹里打开终端，运行：
  sh 修复-Linux.sh

它改了什么
  只换掉卡上的一个文件：Windows\\System32\\mochatmr.dll，这是我们自己写的定时器程序。
  旧的那个少了一张 Windows 要查的表，内核自检通不过，就停在蓝屏。
  你的文件和设置都不动，不用重新刷。

要知道的
  * 新的这个在电脑上用 Windows 自己的内核代码检查过，已经能通过那一步；还没有在平板上开过机。
    修了以后还是蓝屏，请拍下整个屏幕，发到项目网页的 Issues。
  * 停在“Card did not respond to voltage select”是另一个问题，这个补丁不管它。请拔掉线、完全关机等 10 秒以上，
    把卡擦一下重新插紧，再按音量减和电源键进 fastboot。
"""
ROOM = {'linux': '', 'windows': '\n     工具会先在电脑上把系统做好，再写进卡，所以电脑上要另外空出大约 5 GB，写完自动删掉。\n     中途失败的话，请把工具旁边“日志”文件夹里最新的文件发到项目网页的 Issues，不然看不出是哪里的问题。'}
OPEN = {'linux': '  右键点“刷系统”→“作为程序运行”。写卡的时候会问这台电脑的密码。\n  Ubuntu 24.04 上要先装：python3-gi gir1.2-gtk-4.0 gir1.2-adw-1 ntfs-3g wimtools pkexec',
        'windows': '  双击“刷系统.exe”，在弹出的窗口里点“是”。需要 64 位的 Windows 10（1703）或更新的版本。\n  程序没有数字签名，Windows 可能会提醒“未知发布者”。'}


def made(name):
    return (MADE / name if (MADE / name).is_file() else SOURCES[name]).read_bytes()


def patch(before=''):
    """The patch: Windows PowerShell wants a mark at the beginning to read Chinese, and cmd wants its own ends of lines."""
    here, windows = HERE / 'patch', lambda n: (here / n).read_text().replace('\n', '\r\n').encode()
    timer = (MADE / 'mochatmr.dll' if (MADE / 'mochatmr.dll').is_file() else TIMER).read_bytes()
    if hashlib.sha256(timer).hexdigest() != TIMER_SHA or any(TIMER_SHA not in (here / n).read_text() for n in ('patch.ps1', '修复-Linux.sh')):
        sys.exit('the patch does not fit together')
    return {before + '说明.txt': (PATCH.replace('\n', '\r\n').encode('utf-8-sig'), 0o644), before + '双击修复.cmd': (windows('双击修复.cmd'), 0o755),
            before + 'patch.ps1': (b'\xef\xbb\xbf' + windows('patch.ps1'), 0o644), before + '修复-Linux.sh': ((here / '修复-Linux.sh').read_bytes(), 0o755), before + 'mochatmr.dll': (timer, 0o644)}


def pack(out, top, files):
    licence = HERE.parent / 'LICENSE'
    if licence.is_file():
        files['LICENSE.txt'] = (licence.read_bytes(), 0o644)
    with zipfile.ZipFile(out, 'w', zipfile.ZIP_DEFLATED, compresslevel=9) as z:
        for n, (data, mode) in files.items():
            i = zipfile.ZipInfo(f'{top}/{n}', (2027, 1, 1, 0, 0, 0))
            i.external_attr, i.compress_type, i.create_system = (0o100000 | mode) << 16, zipfile.ZIP_DEFLATED, 3
            z.writestr(i, data)
    print(out, out.stat().st_size, *files)


def main():
    kind, out = sys.argv[1], Path(sys.argv[2])
    if kind == 'patch':
        return pack(out, '小米平板1蓝屏补丁', patch())
    files = {'先看这里.txt': (READ_ME.format(open=OPEN[kind], room=ROOM[kind]).replace('\n', '\r\n').encode('utf-8-sig'), 0o644)}
    if kind == 'linux':
        files['刷系统'] = ((HERE / '刷系统').read_bytes(), 0o755)
        for n in ('刷系统.py', 'maker.py', 'writer.py', 'words.json'):
            files['程序/' + n] = ((HERE / 'app' / n).read_bytes(), 0o755 if n.endswith('.py') else 0o644)
    else:
        files['刷系统.exe'] = ((HERE / 'windows/flash.exe').read_bytes(), 0o755)
    additions, ours, boot = (made(n) for n in SOURCES)
    want = json.loads(additions)['ours']
    if (len(ours) < 1 << 20) or hashlib.sha256(gzip.decompress(ours)).hexdigest() != want['sha256'] or hashlib.sha256(boot).hexdigest() != BOOT:
        sys.exit('made/ does not fit together')
    files.update({'制作/additions.json': (additions, 0o644), '制作/' + want['file']: (ours, 0o644), '制作/capture.ini': ((HERE / 'capture.ini').read_bytes(), 0o644),
                  '平板固件/带无线-从电脑临时启动.img': (boot, 0o644), **patch('旧卡蓝屏补丁/')})
    pack(out, TOP, files)


if __name__ == '__main__':
    main()
