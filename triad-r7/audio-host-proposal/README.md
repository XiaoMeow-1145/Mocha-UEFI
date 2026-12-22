# Windows 15035 如何发现 Mocha 的 PCM 播放引脚

**在原版 ARM32 15035 的格式查询方法中，只改一个驱动返回值，就能使同一份 64 字节 PCM 能力查询从“不支持”变为“支持”。这不等于板上端点已激活或扬声器已出声。**

### 同一查询的两条路径

| 播放引脚 0 对格式提议的回答 | Windows 接下来做什么 | 方法返回 |
|---|---|---|
| 原签名驱动、同源码未修对照：`STATUS_NO_MATCH` | 将结果映射为 `0x80070491`，直接结束，不读引脚声明的格式范围 | `S_OK / FALSE` |
| 私有修复候选：`STATUS_NOT_SUPPORTED` | 将结果映射为 `0x80070032`，查询范围的大小和数据。声明的 88 字节范围与查询的三个 GUID 完全相同 | `S_OK / TRUE` |

驱动侧执行的是[三份实际 ARMNT 二进制](<measured.json>)的已注册回调；Windows 侧执行的是[原版系统的格式查询方法和比较函数](<../audio-host-decision/README.md>)。后者按给定的设备回答运行，并分别从两份链接成品取出相同的范围数据；它没有加载驱动或运行完整端点服务。在这两条路径中都没有发出数据交集查询。因此，[直接调用数据交集成功](<../qemu-audio-format/measured.json>)与原驱动在这里回答“不支持”并不矛盾。

### 修复改了什么

[补丁](<pcm-discovery.patch>)只改播放引脚 0 的格式提议 SET：实参和声明长度都恰好为 64 字节，且类型、子类型、说明符分别为 AUDIO、PCM、WAVEFORMATEX 时，交由 Windows 查询格式范围。它不把短头当作可播放格式，不改流创建、格式设置或音频硬件代码。变化限于两份[私有配对构建](<../../build/windows-triad-r7/audio-host-proposal-1/pair.json>)之间的比较；原签名版本是第三个对照。

- 每份驱动各测 28 个格式提议。只有播放引脚的两种初始填充值下的短 PCM 查询改变返回值；桥接引脚、错误标识或长度、完整的 48 kHz PCM、44.1 kHz、单声道和 24 位请求的结果不变。每份驱动另测 10 次 `NewStream`、8 次 `SetFormat`：所有短头仍被拒绝，完整的 48 kHz、16 位立体声流可在模型内创建并释放，未执行实际播放。
- Windows 侧有[九组结果](<../audio-host-decision/receipt.json>)。读取范围失败、空范围或仅有浮点格式时，它继续尝试数据交集；在**交集也回答不匹配**的对照中才最终返回假。修复不是无条件返回真。
- [目标系统导入检查](<../../build/windows-triad-r7/audio-host-proposal-1/target-15035.json>)在原版 Enterprise 索引 1 为候选解析了全部 45 个导入；这不是 Windows 签名校验、实机加载或 PnP 成功的记录。

### 发布与现场边界

[目录成员对照](<check_catalog.py>)固定原发布的证书、INF 和签名目录，仅替换待核验的 SYS：原签名驱动通过，候选以 `CAT does not cover final bytes: MochaAud.sys` 被拒绝。候选无内嵌签名。[发布签发器](<../../windows-desktop/avwifi-package/package.py#L45>)为每次发布生成新密钥，不保留原签发私钥。旧目录或公开证书不能为这次改动签名。上板需要可在**既有**策略和信任下验证的新驱动包；本次未签发、未加证书、未生成或修改板用镜像。

[现场照片记录](<../2026-12-03-passive-audio-presence.json>)只有一个拓扑归属本板的播放端点，公共状态和原始 DWORD 均为 4，活动端点为零，检查停在 `NO_ACTIVE`。对照[未启动镜像的注册表](<../audio-presence-field/check_preboot.py>)可知该成品未预置本地播放端点，但不能确定是谁、在何时写下状态 4，也不能证明现场服务走过以上查询。验收仍须在独立 RAM 上取得归属本板的活动端点，再从机身两侧分别听到相应声道。

### 离线复验

从 Mocha 工程根目录运行，使用已保存的配对构建，不连接平板：

~~~sh
/usr/bin/python3 -B triad-r7/audio-host-proposal/check.py --verify triad-r7/audio-host-proposal/measured.json
/usr/bin/python3 -B triad-r7/audio-host-interfaces/verify.py
set -o pipefail
/usr/bin/python3 -B triad-r7/audio-host-decision/replay.py --json | cmp - triad-r7/audio-host-decision/receipt.json
/usr/bin/python3 -B triad-r7/audio-host-proposal/check_catalog.py
~~~
