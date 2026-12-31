#!/bin/sh
# 小米平板 1：修复刚开机就蓝屏。只换掉卡上的 Windows/System32/mochatmr.dll。
#   sh 修复-Linux.sh [卡上 Windows 分区的位置]
good=1acc17e6470910fc153baea7eb8a1163125860ae0ebd47e981cb7da6d05eef91
broken=${MOCHA_BROKEN:-2a46cc2f04bbc9d32acf8c1d7e80fa714148b721f40f54b9c64e2bbdf8dc1863}
name=Windows/System32/mochatmr.dll
new=$(dirname "$(readlink -f "$0")")/mochatmr.dll
hash() { sha256sum < "$1" | cut -d' ' -f1; }
stop() { echo "$1"; exit 1; }

[ -f "$new" ] && [ "$(hash "$new")" = "$good" ] || stop "补丁不完整。请把压缩包里的东西全部解压出来，再试一次。"
if [ -n "$1" ]; then
  places=$1
else
  places=$(while read -r _ where kind _; do case $kind in ntfs|ntfs3|fuse|fuseblk) printf '%b\n' "$(printf '%s' "$where" | sed 's/\\/\\0/g')";; esac; done < /proc/mounts)
fi
found=
IFS='
'
for p in $places; do
  f=$p/$name
  [ -f "$f" ] || continue
  found=1
  is=$(hash "$f")
  if [ "$is" = "$good" ]; then echo "$p：已经修好了，不用再修。"; continue; fi
  if [ "$is" != "$broken" ]; then echo "$p：上面的文件不是要修的那个版本，没有动它。"; continue; fi
  if [ -z "$MOCHA_YES" ]; then
    printf '找到了：%s\n只换掉卡上的一个文件，别的都不动。输入 y 再按回车开始：' "$p"
    read -r answer
    case $answer in y|Y) ;; *) echo "没有改。"; continue;; esac
  fi
  cat "$new" > "$f" || stop "没有写进去。这个分区可能是只读的：先把平板完全关机一次，再插到电脑上试。"      # 写进原来的文件，访问权限不变
  sync
  [ "$(hash "$f")" = "$good" ] || stop "写进去了，但读回来不对。这张卡可能有问题，请重新刷一次或者换一张卡。"
  echo "修好了，读回来核对也对。请先“安全弹出”，再拔卡。"
done
[ -n "$found" ] || stop "没有找到用刷系统工具刷过的卡。请先在文件管理器里点开卡上最大的那个分区，再试一次。"
