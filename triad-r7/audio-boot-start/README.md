# 声卡驱动：开机时也能启动（未签名构建，2026-12-22）

状态：**只在主机上编译和回放。没有签名，没有装到卡上，没有被 Windows 加载过，没有声音结果。**

## 为什么改

【真机照片，12/22】桌面开机后设备报代码 10、"Insufficient system resources"；在设备管理器里禁用再启用后变为正常。
原因分析和照片记录见 `../audio-desktop/README.md` 第 8、9 节：驱动在启动时创建 `\BaseNamedObjects\MochaI2C1BusV1`，开机枚举设备时这个目录还不存在。

## 改了什么

`boot-start.patch`（89aaca9aefd82b129e48b9d0998723d7c0ca4f650cac1c326594267ed9e72da8），叠加在 `../audio-buffer-latch/cleanup.patch` 之上：

- `audio-speaker/board.c`：`MochaBoardOpen` 不再创建这个命名事件。
- `audio-speaker/tegra.c`：`MochaBusEnter` 第一次被调用时才创建；创建失败返回 `STATUS_DEVICE_NOT_READY`，下次再试。
- 调用 `MochaBusEnter` 的三处都持有 `controls` 互斥锁，所以不需要另外加锁。板级结构布局不变。

项目里的 `audio-speaker/`、`audio-windows/` 源文件没有改；和 buffer-latch 一样，构建在临时源码树里打补丁。

## 产物

`build/windows-triad-r7/audio-boot-start-1/unsigned/MochaAud.sys`，31,232 字节，
SHA-256 `cd4e6c5c9933d82e3c7f4fb856c1a55c3e8c84263eb51c64200346696c28410a`。INF 与 buffer-latch 的逐字节相同。

## 检查【离线】

```sh
/usr/bin/python3 -B triad-r7/audio-boot-start/check.py --verify
```

回执 `receipt.json`（7926d8c270b0c5bc98fd49b9835d5b3ef2383eb90e418ce869c87d734ce15a0e）：

- 引用"创建命名事件"接口的函数：旧链接是 `MochaBoardOpen`，新链接只有 `MochaBusEnter`。
- 在 Unicorn 里执行新链接的 `MochaBusEnter`：目录不存在时返回 `0xc00000a3`，寄存器写入 0 次；之后目录存在时创建成功并正常进入；第二次进入不再创建。
- buffer-latch 的 8 个生命周期用例在新链接上结果逐项相同；45 个导入不变。

没有做的：

- `MochaBoardOpen` 整体没有在回放里执行（只确认它不再引用那个接口）。
- 格式查询的回放没有在新链接上重跑；依据是 `filters.cpp`、`stream.cpp` 的源码哈希与 buffer-latch 相同（`build.py` 强制检查只有三个文件有差异）。
- `../audio-contract/compare.py` 和 `registration.py` 绑定项目里的现行源码，不适用于这个临时源码树的构建（对 buffer-latch 也一样）。

## 还缺什么

签名（要新签一张本地开发证书并装到卡上，机主决定）、装到卡上、上板看设备和播放端点、听测。真机上"端点不可用"是否由格式查询引起仍是推断。

## 签名与安装包（2026-12-22，主机上）

状态：**已签名并打包，只在主机上核对过。没有写卡，没有被 Windows 加载过。**（上文"还缺什么"里的"签名"一项已完成。）

```sh
/usr/bin/python3 -B triad-r7/audio-boot-start/sign.py --verify
```

- 用项目的统一签名脚本 `windows-desktop/avwifi-package/package.py` 签发，和卡上现有驱动同一套做法。
- 发布目录 `build/windows-triad-r7/audio-boot-start-release/aud-cd4e6c5c-r1/`：
  - `Mocha-AVWiFi-15035-ARM32.zip` `e312f03545cf6c5e2d70ba6a9ec3d752187e3c5ea749c0c91382a85f464b4381`
  - `Mocha-AVWiFi-15035-LOCAL-DEV.cer` `bba77196c59d2ece8ccced77f74440a346500ec0bef7563f5e8d85d177bab6f2`
- 包内 `packages/01/`：`MochaAud.sys`（已签，33,248 字节）`f79cf3dad31dabe22bf8a130a6f8224abd7de3f0e06d9b85a7c98ee0f8f70e3c`，
  `MochaAud.inf` `90e93a5c7c51d6f68a46a725adfeaec38879ce546c2bb32df333593eb273059d`（DriverVer 03/02/2017,0.2.0.0），
  `MochaAud.cat` `9458f46f59d4b55f3111dac2638b0ff3dbe1a3d4895fb584ee9fb7b4e6641d2c`。
- 证书：自签的本地开发证书，`CN=Mocha AVWiFi aud-cd4e6c5c-r1 ARM32 15035 local development`，
  SHA-1 指纹 `200865caa272e13e3f8f5ef8d6ec70bcde6fbcc3`，有效期 2017-02-09 至 2027-01-20 18:18:36 UTC，无时间戳。私钥只在签名进程的内存里，签完即弃。
- 回执 `sign-receipt.json`（0d10d97dd703d6d32a79b1bd4c15edf826bcce5e031bffe94a35e891d7b556c7）。

核对【离线】：

- 统一脚本的 `verify` 通过（包字节、目录文件签名、成员、内嵌签名、与输入目录一致）。
- 另外独立计算：已签驱动的映像摘要 `3852f55410f1c90ffe8099ca5e7c5a999539042e904d679e1646ffe344d95a4b` 出现在内嵌签名和目录文件里；INF 的摘要也在目录文件里；两处签名里的证书都是上面这张。
- 没有做的：没有用第二个工具验证签名的数学正确性（本机 openssl 不认这种签名内容格式）；没有在任何 Windows 里验证。

Windows 接受它的条件：测试签名模式（卡上系统已是），并把这张证书加进受信任根和受信任发布者。平板里的 Windows 时钟显示 2026/11/27，在有效期内。

## 写卡（2026-12-22）

记录 `../2026-12-22T0222+0800-card-audio-boot-start.json`。只换了 `Windows\System32\drivers\MochaAud.sys`（`ee77bd57…` → `f79cf3da…`），读回一致；驱动库里的同名文件是同一个文件的硬链接，随之改变。没有改注册表、证书库、INF。未上板验证。
