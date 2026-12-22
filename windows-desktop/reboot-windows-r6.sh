#!/system/bin/sh
# On the tablet: sh reboot-windows-r6.sh. On Linux: sh reboot-windows-r6.sh --wait or --boot.
set -eu
serial=YOUR_SERIAL
folder=/storage/emulated/0/Download/Mocha-Windows-R6
image=mocha-tf-r6.img
expected=c56fa2f65b9c1478d840f90a4bb10f1b0240c88857c381c0bfdfe4e0a8d9947c

die() { printf '%s\n' "$*" >&2; exit 1; }
verify_image() {
    [ -f "$1" ] || die "找不到 R6 桌面固件：$1"
    actual=$(sha256sum < "$1") || die '无法读取固件。'
    [ "${actual%% *}" = "$expected" ] || die '固件 SHA-256 与实机验收版不同，已停止。'
}
usage() {
    printf '%s\n' '平板：sh reboot-windows-r6.sh（电脑先运行 --wait），或加 --check 只作校验。' \
        'Linux 电脑：sh reboot-windows-r6.sh --boot（直接启动）、--wait（等平板发起）或 --check（只校验）。' \
        '启动 Windows 桌面需要 USB 连接以及装有已验收 Windows 15035 的 TF 卡。'
}
[ "$#" -le 1 ] || { usage; exit 2; }
mode=${1:-}
case "$mode" in --help|-h) usage; exit 0;; esac

if [ -x /system/bin/getprop ]; then
    case "$mode" in ''|--check) ;; *) usage; exit 2;; esac
    [ "$(/system/bin/getprop ro.product.device)" = mocha ] || die '这份固件仅适用于小米平板 1（mocha）。'
    verify_image "$folder/$image"
    [ "$mode" != --check ] || { echo 'R6 桌面固件校验通过。'; exit 0; }
    IFS= read -r ticket < "$folder/.windows-host" 2>/dev/null || die '请先在 USB 电脑上运行同一脚本的 --wait。'
    case "$ticket" in ''|*[!0-9a-f]*) die '电脑会话无效，请重新运行 --wait。';; esac
    [ "${#ticket}" -eq 32 ] || die '电脑会话无效，请重新运行 --wait。'
    printf '%s\n' "$ticket" > "$folder/.windows-go-$ticket" || die '当前 Android 终端没有此下载目录的写权限。'
    echo '已向等待中的电脑发出 RAM 启动请求，请保持 USB 连接。'
    exit 0
fi

case "$mode" in --check|--boot|--wait) ;; *) usage; exit 2;; esac
for tool in adb fastboot sha256sum timeout mktemp; do
    command -v "$tool" >/dev/null || die "电脑缺少 $tool。"
done
adb_mocha() { adb -s "$serial" "$@"; }
[ "$(adb_mocha get-state)" = device ] || die '需要通过 USB 连接并授权序列号 YOUR_SERIAL 的 Android 平板。'
model=$(adb_mocha shell getprop ro.product.device | tr -d '\r')
[ "$model" = mocha ] || die "Android 设备型号不符：$model"
cache=$(mktemp -d) || exit 1
ticket=
cleanup() {
    if [ -n "$ticket" ]; then
        timeout 3 adb -s "$serial" shell -T sh -s -- "$folder" "$ticket" >/dev/null 2>&1 <<'CLEAN' || :
cd "$1" || exit 1
if [ "$(cat .windows-host 2>/dev/null)" = "$2" ]; then rm -f .windows-host; fi
rm -f ".windows-go-$2" ".windows-host-$2"
CLEAN
    fi
    rm -f "$cache/$image"
    rmdir "$cache"
}
trap cleanup 0
trap 'exit 130' HUP INT TERM
adb_mocha exec-out cat "$folder/$image" > "$cache/$image" || die '从平板内置存储读取固件失败。'
verify_image "$cache/$image"
[ "$mode" != --check ] || { echo '已回读平板上的 R6 桌面固件，SHA-256 与实机验收版一致。'; exit 0; }
if [ "$mode" = --wait ]; then
    ticket=$(od -An -N16 -tx1 /dev/urandom | tr -d ' \n')
    [ "${#ticket}" -eq 32 ] || die '无法建立本次等待会话。'
    adb_mocha shell "cd '$folder' && printf '%s\\n' '$ticket' > '.windows-host-$ticket' && mv '.windows-host-$ticket' .windows-host" || die '无法建立平板启动请求入口。'
    echo '电脑就绪。请在 120 秒内在平板上用 sh 运行 reboot-windows-r6.sh。'
    timeout 125 adb -s "$serial" shell -T sh -s -- "$folder" "$ticket" <<'WAIT' || die '等待结束，未收到本次启动请求。'
cd "$1" || exit 1
i=0
while [ "$(cat .windows-host 2>/dev/null)" = "$2" ] && [ "$i" -lt 120 ]; do
    if [ "$(cat ".windows-go-$2" 2>/dev/null)" = "$2" ]; then
        rm -f ".windows-go-$2"
        exit 0
    fi
    i=$((i+1))
    sleep 1
done
exit 1
WAIT
    adb_mocha shell -T sh -s -- "$folder" "$ticket" <<'FINISH' || die '电脑未能确认启动会话。'
cd "$1" && [ "$(cat .windows-host)" = "$2" ] && rm -f .windows-host
FINISH
    ticket=
fi
printf '%s\n' '正在让已核对的 Mocha 进入 Fastboot，请保持 USB 连接。'
adb_mocha reboot bootloader || die 'Android 未接受重启请求。'
i=0
while ! fastboot devices | awk -v id="$serial" '$1==id && $2=="fastboot" {found=1} END {exit !found}'; do
    i=$((i+1)); [ "$i" -lt 60 ] || die '60 秒内未取得这台平板的 Fastboot 连接，请检查 USB 权限。'
    sleep 1
done
product=$(timeout 8 fastboot -s "$serial" getvar product 2>&1) || die '无法核对 Fastboot 产品名。'
printf '%s\n' "$product" | tr -d '\r' | grep -Eiq '^([(]bootloader[)] *)?product: *mocha *$' || die 'Fastboot 产品名与 Mocha 不符。'
timeout 45 fastboot -s "$serial" boot "$cache/$image" || die 'R6 临时启动未获 Fastboot 确认。'
echo 'Fastboot 已接受 R6 RAM 启动。请在平板上确认 Windows 桌面。'
