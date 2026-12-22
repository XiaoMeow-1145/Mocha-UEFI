#!/usr/bin/env python3
"""Temporarily boot verified firmware on one USB-connected Mocha."""
import argparse
import datetime as dt
import hashlib
import json
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import uuid

RELEASE = Path(__file__).resolve().parents[1] / 'build/mocha-winpe-desktop'
IMAGE = RELEASE / 'mocha-winpe-desktop-ramboot.img'
SD_RELEASE = RELEASE.with_name('mocha15035-storage')
PIO_RELEASE = SD_RELEASE / 'pio-1m'
BOARD_PE_RELEASE = PIO_RELEASE / 'board-pe-15035'
GUARDED_PE_RELEASE = PIO_RELEASE / 'board-pe-details/guarded-driver-pe'
COMPAT_PE_RELEASE = PIO_RELEASE / 'board-pe-details/tegra124-compat-pe'
READONLY_PE_RELEASE = PIO_RELEASE / 'one-card-readonly/pe'
READONLY_V4_RELEASE = PIO_RELEASE / 'one-card-readonly/pe-v4'
READONLY_V5_RELEASE = PIO_RELEASE / 'one-card-readonly/pe-v5'
READBACK_RELEASE = PIO_RELEASE / 'board-pe-details/tegra124-readback/physical-probe'
READBACK_IMAGE = 'mocha-sdmmc3-readback-ramboot.img'
READBACK_SHA256 = '2a8fd7131d3ad504ee7839cadab7a753275deab8670164c869d095b2aec43e7e'
SD_LOGO_RELEASE = PIO_RELEASE / 'boot-logo'
SD_IMAGE = 'mocha15035-original-sd-windows-logo-portrait-ramboot.img'
SD_SHA256 = '40c616d1732d50c2eed88f6ccc85be07a002ac4c685aef3d2a6d42269464f96e'
SD_CLIENT_IMAGE = 'mocha15035-sd-windows-logo-portrait-ramboot.img'
SD_CLIENT_SHA256 = 'cd9bef014eee65238b9d9f52ed67d0b3cc2d578974e93052262aefb390af7bbe'
SD_LOGO_SHA256 = '41235c722781fca496316feabcd71e315ff77f1fe9e81de490593ca649276eca'
BOARD_PE_IMAGE = 'mocha15035-sdport-pe-ramboot.img'
BOARD_PE_SHA256 = '7c5d63b3ea1fd9095c5c9419c5b51868373c1627b9dee60a013a38897b9d70b9'
GUARDED_PE_SHA256 = '46c3da045c1021807b52e7fdf6c60a0282bbee39ee8a7e853596320d03ec38e6'
GUARDED_PACKAGE_SHA256 = 'cd759f3fbd6c033b725f9325b20129014cc375d39781af7e74a8d554f48ba3ec'
GUARDED_MANIFEST_SHA256 = '7b5c2bf36af16134b956bf84c853d5fef5265b61783666de1da8e01644ff677e'
COMPAT_PE_SHA256 = '2b957dcd36deab09168ff62baa6104b9b4f1167e9cf1c469585a6b5dcc0afd30'
COMPAT_PACKAGE_SHA256 = '4603f73bdfd4c67b70d69d15da15f469137bae7d8e78d27b310339e332974ed4'
COMPAT_MANIFEST_SHA256 = '9184e4cec13d7fc36b79dbd3055f5c9c6b6dad3460a01d2ddf56a1f4f3bcff73'
READONLY_PE_SHA256 = 'f0c2e272936ef11337ee57e63d88c09edab18e7af4bc7290387a194f97453b49'
READONLY_PACKAGE_SHA256 = 'c1a706c35b81ff9a04e72fd6e796c3e63a7c4e33d12548541a63a82af939cafe'
READONLY_MANIFEST_SHA256 = '04cb5427cd7efcd547b4e781addb8006b22dbac272c0e8272e748eeceefb18e2'
BOARD_RW_SHA256 = '8d95dc63c3676b6e7c19d1c74c56cc296ea361254f3f50754ca64d5fff5e7c12'
ORIGINAL_CARD = uuid.UUID('8f22961c-9594-5393-b178-e83833404299')

PATCHED_PE = {
    'guarded': (GUARDED_PE_RELEASE / 'verified', GUARDED_MANIFEST_SHA256, GUARDED_PE_SHA256, GUARDED_PACKAGE_SHA256),
    'tegra124-compat': (COMPAT_PE_RELEASE / 'verified', COMPAT_MANIFEST_SHA256, COMPAT_PE_SHA256, COMPAT_PACKAGE_SHA256),
    'one-card-readonly': (READONLY_PE_RELEASE / 'verified', READONLY_MANIFEST_SHA256, READONLY_PE_SHA256, READONLY_PACKAGE_SHA256),
    'one-card-readonly-v4': (
        READONLY_V4_RELEASE / 'candidate',
        'e22823e6100e7904c17210207ad2b7d9e94a2f480eb9e6ab5582c8b5619a59ea',
        '1c5c125c4856a1115bb709c98b8e6e806f1cbac6ed54fe409981e7ef6510a0d0',
        '49e963f839b6e11998b6fa1c756e247fe15ce602a311183854e4297ff08efe96',
    ),
    'one-card-readonly-v5': (
        READONLY_V5_RELEASE / 'candidate',
        '9db948f0dddfb2fb93bce61da8289866ef36e4f1df293950a3a9d70a67331ddc',
        '2bf345a7039aad378c72052f86dd5b9b345660250e849b11a90a8fab710e71f1',
        'fea7415cf9b2c82d4ac5128d055b09a8db626b77c59522c4d3086ca8f6709c05',
    ),
}


def verified_image(release=RELEASE):
    image = release / IMAGE.name
    record = json.loads((release / 'board.json').read_text())
    if record['self_check'] or not record['board_touch']:
        raise ValueError('请选择已打包的 Mocha 板载触屏桌面镜像。')
    medium_record = release / 'desktop.img.json'
    if medium_record.is_file():
        medium = json.loads(medium_record.read_text())
        if medium['gzip_sha256'] != record['disk_sha256']:
            raise ValueError('Windows 桌面盘已更新，等待对应的板级镜像构建完成。')
    verify_file(image, record['image_bytes'], record['image_sha256'])
    return record


def verify_file(image, size, sha256):
    with image.open('rb') as f:
        if f.read(8) != b'ANDROID!':
            raise ValueError('镜像的 Android 引导头无效。')
        f.seek(0)
        digest = hashlib.file_digest(f, 'sha256').hexdigest()
    if digest != sha256 or image.stat().st_size != size:
        raise ValueError('镜像与构建记录中的 SHA-256 或长度不一致。')
    print(f'{image.name}  {size} bytes  SHA-256 {digest}', flush=True)


def verified_sd_firmware(image, expected_sha256, hardware_id):
    record = json.loads(image.with_suffix('.json').read_text())
    graphics = record['boot_graphics']
    if (record['firmware'] != image.name or record['image_sha256'] != expected_sha256
            or record['format'] != 'Android boot image v0' or record['hardware_id'] != hardware_id
            or record['gsiv'] != 51 or record['emmc'] != 'disabled' or record['efi_writable_partitions'] != []
            or graphics['acpi'] != 'BGRT v1' or graphics['bitmap_sha256'] != SD_LOGO_SHA256
            or graphics['shape'] != [282, 284]):
        raise ValueError('固件清单与所选 Mocha 系统卡或竖屏徽标不符。')
    verify_file(image, record['image_bytes'], expected_sha256)
    return record


def verified_sd_image(release=SD_LOGO_RELEASE):
    return verified_sd_firmware(release / SD_IMAGE, SD_SHA256, r'ACPI\PNP0D40')


def verified_sd_client(release=SD_LOGO_RELEASE):
    return verified_sd_firmware(release / SD_CLIENT_IMAGE, SD_CLIENT_SHA256, r'ACPI\MOCH0003')


def verified_board_pe(release=BOARD_PE_RELEASE, *, expected_sha256=BOARD_PE_SHA256):
    image = release / BOARD_PE_IMAGE
    firmware = json.loads(image.with_suffix('.json').read_text())
    media = json.loads((release / 'media.json').read_text())
    identity = ('firmware', 'image_bytes', 'image_sha256', 'disk_offset', 'raw_bytes', 'raw_sha256')
    if (any(firmware[key] != media[key] for key in identity) or firmware['firmware'] != image.name
            or firmware['hardware_id'] != r'ACPI\MOCH0003' or firmware['physical_card_required'] is not False
            or media['operating_system'] != 'Windows 10 ARM32 15035 Setup PE'
            or firmware['image_sha256'] != expected_sha256):
        raise ValueError('固件或内存盘清单与所选 Mocha 15035 板测 PE 不符。')
    verify_file(image, firmware['image_bytes'], expected_sha256)
    return firmware


def verified_pe_release(profile):
    publication, manifest_sha, image_sha, package_sha = PATCHED_PE[profile]
    data = (publication / 'manifest.json').read_bytes()
    if hashlib.sha256(data).hexdigest() != manifest_sha:
        raise ValueError('修复版 WinPE 发布清单的 SHA-256 与项目记录不符。')
    manifest = json.loads(data)
    if (manifest['direct_source_sha256'] != BOARD_PE_SHA256 or manifest['image_sha256'] != image_sha
            or manifest['package_sha256'] != package_sha):
        raise ValueError('修复版 WinPE 的基础镜像或签名包与发布记录不符。')
    return publication, manifest


def verify_proof_parent(proof, media):
    if proof['schema'] == 'mocha-board-file-proof-v1' and proof['base_pe_sha256'] == BOARD_PE_SHA256:
        return
    compat = proof['schema'] == 'mocha-board-file-proof-v3'
    if compat:
        manifest_key, manifest_sha = 'tegra124_compat_manifest_sha256', COMPAT_MANIFEST_SHA256
    elif proof['schema'] == 'mocha-board-file-proof-v2':
        manifest_key, manifest_sha = 'guarded_manifest_sha256', GUARDED_MANIFEST_SHA256
    else:
        raise ValueError('备用卡镜像的基础 WinPE 与所选版本不符。')
    _, source = verified_pe_release('tegra124-compat' if compat else 'guarded')
    additions = media['additions_sha256']
    if (proof['base_pe_sha256'] != source['image_sha256'] or proof['base_wim_sha256'] != source['wim_sha256']
            or proof[manifest_key] != manifest_sha or proof['package_sha256'] != source['package_sha256']
            or media['package_zip_sha256'] != source['package_sha256']
            or any(additions.get(name) != member['new'] for name, member in source['changed_members'].items())):
        raise ValueError('备用卡镜像的源 WIM 或驱动包与修复版发布记录不符。')

    # Recreate the terminal from the local kit with this card and run as its inputs.
    kit_paths = [str(PIO_RELEASE / 'board-files'), str(PIO_RELEASE / 'guarded/board-files')]
    sys.path[:0] = kit_paths
    try:
        from build_proof_pe import proof_payload
        parent = {'tegra124_compat': source} if compat else {'guarded': source}
        _, expected = proof_payload(proof['disk_guid'], proof['run_id'], **parent)
    finally:
        del sys.path[:len(kit_paths)]
    if any(proof[key] != expected[key] for key in ('startup_sha256', 'winpeshl_sha256')):
        raise ValueError('备用卡启动脚本与指定的磁盘 GUID 和运行号不符。')


def verified_board_proof(release):
    proof = json.loads((release / 'proof.json').read_text())
    media = json.loads((release / 'media.json').read_text())
    if not isinstance(proof, dict) or not isinstance(proof.get('disk_guid'), str):
        raise ValueError('备用卡构建记录缺少 GPT 磁盘 GUID。')
    disk = uuid.UUID(proof['disk_guid'])
    run_id = proof.get('run_id')
    if (str(disk) != proof['disk_guid'] or not disk.int or disk == ORIGINAL_CARD
            or not isinstance(run_id, str) or not re.fullmatch(r'[0-9a-f]{32}', run_id)):
        raise ValueError('备用卡身份或运行号与构建记录不符。')
    verify_proof_parent(proof, media)

    # Independently reproduce the marker and file bytes of the board proof protocol.
    filename = f'P{run_id}.BIN'
    tag = f'MOCHA-BOARD-RW-V1\r\ndisk={disk}\r\nrun={run_id}\r\ncreate={filename}\r\n'
    token = run_id.encode('ascii')
    payload = bytes((offset * 13 + (offset >> 8) + token[offset % 32]) & 255 for offset in range(65536))
    expected = hashlib.sha256(payload).hexdigest()
    if (proof['file_name'] != filename or proof['expected_file_sha256'] != expected
            or proof['tag_sha256'] != hashlib.sha256(tag.encode('ascii')).hexdigest()):
        raise ValueError('备用卡的运行号、授权标记或文件 SHA-256 与构建记录不符。')

    additions = media['additions_sha256']
    if (proof['helper_sha256'] != BOARD_RW_SHA256 or additions['/Mocha/BOARDRW.EXE'] != BOARD_RW_SHA256
            or proof['startup_sha256'] != additions['/Mocha/BOARDPROOF.CMD']
            or proof['winpeshl_sha256'] != additions['/Windows/System32/winpeshl.ini']
            or proof['original_start_sha256'] != additions['/Mocha/START.CMD']
            or proof['wim_sha256'] != media['esp_files_sha256']['sources/boot.wim']
            or proof['image_sha256'] != media['image_sha256'] or proof['raw_sha256'] != media['raw_sha256']):
        raise ValueError('备用卡启动脚本、读写程序或板测镜像与构建记录不符。')
    record = verified_board_pe(release, expected_sha256=proof['image_sha256'])
    print(f'备用卡 GPT {disk}  运行号 {run_id}  预期文件 SHA-256 {expected}', flush=True)
    return record


def patched_board_pe(profile, check, requested_serial):
    publication, manifest = verified_pe_release(profile)
    patch = publication / manifest['patch']
    with patch.open('rb') as stream:
        if (patch.stat().st_size != manifest['patch_bytes']
                or hashlib.file_digest(stream, 'sha256').hexdigest() != manifest['patch_sha256']):
            raise ValueError('修复版 WinPE 增量文件与发布记录不符。')
    with tempfile.TemporaryDirectory(prefix=f'mocha-{profile}-') as directory:
        image = Path(directory) / f'mocha15035-{profile}-pe.img'
        restore = PIO_RELEASE / 'board-pe-details/restore.py'
        result = subprocess.run([sys.executable, '-B', restore,
                                 BOARD_PE_RELEASE / BOARD_PE_IMAGE, patch, image],
                                capture_output=True, text=True, timeout=120)
        if result.returncode:
            raise RuntimeError(result.stderr.strip() or '无法复原修复版 WinPE 镜像。')
        verify_file(image, manifest['image_bytes'], manifest['image_sha256'])
        if not check:
            boot(manifest, requested_serial, image.parent, image.name, receipt_dir=publication.parent)


def query(*args):
    try:
        result = subprocess.run(['fastboot', *args], capture_output=True, text=True, timeout=10)
    except subprocess.TimeoutExpired as exc:
        raise RuntimeError(f'Fastboot 查询 {args[-1]} 等待 10 秒超时。') from exc
    output = result.stdout + result.stderr
    # Some platform-tools versions exit 0 when the bootloader returns FAIL.
    if result.returncode or re.search(r'\bFAILED\b|^fastboot: error:', output, re.M | re.I):
        raise RuntimeError(output.strip() or f'Fastboot 查询失败，退出码 {result.returncode}')
    return output


def variable(serial, key):
    text = query('-s', serial, 'getvar', key)
    match = re.search(r'^(?:\(bootloader\)\s*)?' + re.escape(key) + r':\s*(\S+)\s*$', text, re.M | re.I)
    if not match:
        raise ValueError(f'Fastboot 未返回 {key}。')
    return match[1]


def transfer_status(output):
    """Recognise both current and legacy fastboot acknowledgements in wire order."""
    # Legacy fastboot prints the accompanying OKAY on the next line.
    ack = r"[^\r\n]*?(?:\r?\n[ \t]*)?\bOKAY\b"
    sent = re.search(r"^(?:Sending|downloading) ['\"]boot\.img['\"]" + ack, output, re.I | re.M)
    booted = re.search(r"^Booting\b" + ack, output, re.I | re.M)
    failed = re.search(r'\bFAILED\b|^fastboot: error:', output, re.I | re.M)
    return {'sending_okay': bool(sent), 'booting_okay': bool(booted),
            'acknowledged': bool(sent and booted and sent.end() <= booted.start() and not failed)}


def boot(record, requested_serial, release=RELEASE, image_name=IMAGE.name, *, receipt_dir=None):
    devices = query('devices').splitlines()
    rows = (line.split() for line in devices)
    serials = [row[0] for row in rows if len(row) >= 2 and row[1] == 'fastboot']
    if not serials:
        if any(line.lstrip().lower().startswith('no permissions') for line in devices):
            raise ValueError('电脑已检测到 Fastboot USB 接口，当前账户需要该 USB 节点的读写权限。')
        raise ValueError('请将平板保持在 Fastboot 画面并用 USB 数据线连接电脑。')
    if requested_serial is None and len(serials) != 1:
        raise ValueError('检测到多台设备。请用 --serial 选择要启动的平板。')
    serial = requested_serial or serials[0]
    if serial not in serials:
        raise ValueError('指定的设备未出现在当前 Fastboot 列表中。')
    product = variable(serial, 'product')
    if product.casefold() != 'mocha':
        raise ValueError(f'所选设备报告型号 {product}，此镜像需要 Mocha。')
    limit = int(variable(serial, 'max-download-size'), 0)
    if record['image_bytes'] > limit:
        raise ValueError(f'镜像超出设备报告的 {limit} 字节下载上限。')
    started = dt.datetime.now(dt.timezone.utc)
    print('Mocha 已连接，正在通过 fastboot boot 临时启动。', flush=True)
    evidence = dict(time=started.isoformat(), serial=serial, product=product, firmware=image_name, max_download_bytes=limit,
                    image_sha256=record['image_sha256'], image_bytes=record['image_bytes'])
    try:
        result = subprocess.run(['fastboot', '-s', serial, 'boot', str(release / image_name)],
                                stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, timeout=90)
    except subprocess.TimeoutExpired as exc:
        # Python can return bytes in TimeoutExpired even when text=True.
        output = exc.output or ''
        if isinstance(output, bytes):
            output = output.decode(errors='replace')
        exit_code, timed_out = None, True
    else:
        output, exit_code, timed_out = result.stdout or '', result.returncode, False
    status = transfer_status(output)
    accepted = None if timed_out else exit_code == 0 and status['acknowledged']
    evidence.update(accepted=accepted, sending_okay=status['sending_okay'], booting_okay=status['booting_okay'],
                    exit_code=exit_code, timed_out=timed_out, transfer=output,
                    finished=dt.datetime.now(dt.timezone.utc).isoformat())
    if timed_out:
        evidence['message'] = '等待 Fastboot 响应超时，需查看平板当前画面。'
    elif not accepted:
        evidence['message'] = 'Fastboot 临时启动失败。请核对下载与启动两阶段的回执。'
    if output.strip():
        print(output.strip(), flush=True)
    name = (receipt_dir or release) / ('physical-ramboot-' + started.strftime('%Y%m%dT%H%M%S.%fZ') + '.json')
    with name.open('x') as f:
        json.dump(evidence, f, ensure_ascii=False, indent=2)
        f.write('\n')
    print(f'电脑端传输记录  {name.name}')
    if not accepted:
        raise RuntimeError(evidence['message'])


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--check', action='store_true', help='仅校验电脑上所选的 RAM 启动镜像')
    parser.add_argument('--serial', help='选择 fastboot devices 列出的设备')
    profiles = parser.add_mutually_exclusive_group()
    profiles.add_argument('--native', action='store_true', help='选择原生 Windows VHF 驱动的 RAM 镜像')
    profiles.add_argument('--sd', action='store_true', help='从平板内置卡槽的 Windows 15035 启动盘引导')
    profiles.add_argument('--sd-client', action='store_true', help='从已装 1 MiB 板级驱动的外置备用卡临时引导完整 15035')
    profiles.add_argument('--sd-readback', action='store_true', help='在平板屏幕读取 SDMMC3 寄存器与卡槽引脚')
    profiles.add_argument('--board-pe', action='store_true', help='从内存启动 15035 SDMMC3 板测 WinPE，可空槽使用')
    profiles.add_argument('--board-pe-guarded', dest='patched_pe', action='store_const', const='guarded',
                          help='临时启动带初始化状态报告的修复版 SDMMC3 WinPE')
    profiles.add_argument('--board-pe-compat', dest='patched_pe', action='store_const', const='tegra124-compat',
                          help='临时启动 Tegra124 SDMMC3 兼容驱动 0.2.0.2 板测 WinPE')
    profiles.add_argument('--board-pe-readonly', dest='patched_pe', action='store_const', const='one-card-readonly',
                          help='复现 0.2.0.3 只读 WinPE（已知模型 PRE=22），可用 --check 核对镜像')
    profiles.add_argument('--board-pe-readonly-v4', dest='patched_pe', action='store_const', const='one-card-readonly-v4',
                          help='从空槽临时启动 0.2.0.4 只读 WinPE，按平板蓝色插卡页测试原卡')
    profiles.add_argument('--board-pe-readonly-v5', dest='patched_pe', action='store_const', const='one-card-readonly-v5',
                          help='临时启动支持 SD 卡身份查询的 0.2.0.5 只读 WinPE，可用 --check 离线校验镜像')
    profiles.add_argument('--board-proof', type=Path, metavar='DIR', help='用指定目录的板测镜像验证已授权的独立备用卡')
    args = parser.parse_args()
    release = RELEASE.with_name('mocha-winpe-native-desktop') if args.native else RELEASE
    try:
        if args.sd_readback:
            record = {'image_bytes': 1060864, 'image_sha256': READBACK_SHA256}
            verify_file(READBACK_RELEASE / READBACK_IMAGE, record['image_bytes'], READBACK_SHA256)
            if not args.check:
                boot(record, args.serial, READBACK_RELEASE, READBACK_IMAGE)
            return 0
        if args.patched_pe:
            patched_board_pe(args.patched_pe, args.check, args.serial)
            return 0
        if args.board_pe or args.board_proof is not None:
            board_release = BOARD_PE_RELEASE if args.board_pe else args.board_proof
            record = verified_board_pe(board_release) if args.board_pe else verified_board_proof(board_release)
            if not args.check:
                boot(record, args.serial, board_release, BOARD_PE_IMAGE)
            return 0
        if args.sd or args.sd_client:
            record = verified_sd_client() if args.sd_client else verified_sd_image()
            if not args.check:
                boot(record, args.serial, SD_LOGO_RELEASE, record['firmware'])
            return 0
        record = verified_image(release)
        expected = 'native-vhf' if args.native else 'win32-bridge'
        if record.get('input_profile', 'win32-bridge') != expected:
            raise ValueError('所选触屏模式与板级构建记录不同。')
        if args.native and record.get('touch_ssdt', {}).get('hid') != 'MCHA0001':
            raise ValueError('原生驱动镜像缺少对应的 ACPI 设备构建记录。')
        if not args.check:
            boot(record, args.serial, release)
    except (OSError, KeyError, ValueError, RuntimeError, subprocess.TimeoutExpired) as exc:
        print(exc, file=sys.stderr)
        return 1
    return 0


if __name__ == '__main__':
    sys.exit(main())
