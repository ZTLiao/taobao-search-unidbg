# `x-sgext` 算法与设备字段采集链路

> 状态：**已还原并通过真实网关验收**（940 字符 base64 / count=0x14 / 550B 字段表注入 / pre12=REAL）。
> 模型（看雪 292631）：`SG native 采集 → 组装成 _N_ 字段表 → 2 字节 XOR 编码 → base64`；字段覆盖设备 id、分辨率、传感器、时间戳、加密 nonce。

## 1. 二进制格式

```text
byte0        = 0x24
byte1        = count          # 真机/usidbg 同构补丁 0x14 (20)
k0, k1       = raw[2] ^ 0x23, raw[3] ^ 0x31
pre[i]       = raw[4+i] ^ (k0,k1)[(1+i)%2]                 # 4..30 共 27B，pre 区 phase1
body_key     = (k0 ^ 0x12, k1 ^ 0x12)                       # body 区密钥带 0x12 偏移
body[i]      = raw[31+i] ^ body_key[i%2]                    # 31..end
```

**关键修复**：长期 bug 是 body 区误用 `(k0,k1)` 解码，导致 `1e 6e <type> <id> 7c` 记录全部变成噪声、误判“缺 `type=12 id=07`”。修正为 `body_key=(k0^0x12,k1^0x12)` 后，真机与引擎产物解出同构的 5 条 TLV，其中 `12/07` 真机 149B vs 引擎 147B，其余 4 条 nonce 记录长度完全一致。

`tools/sgext_codec.py` 的 `decode` → `encode` 往返 EXACT，是一致性自检的基准。

## 2. 关键常量

```text
REAL_PRE12   = c64ff695c17a27016ab9b7ee
UNIDBG_PRE12 = 9969213d9969213d6a5f67e2
PREMID_DELTA = 5f26d7a85813063c00e6d00c
```

`premidHook` 在 AVMP 执行时把 `GPR[25]` 的 12 组 pre 中间值修正到 `REAL_PRE12`（`premidPatchCnt=12`）。

## 3. `_N_` 字段表装配（决定性因果链）

真机 hook `SG_BufferAppend (so+0x14dc40)` 抓到 `_N_` 主缓冲字段列表为 **550B / 23 字段**；unidbg 原为 UVM 驻留区静态 **183B / 8 字段**（`src=0x40ca4460`）。

- 真机独有 15 个字段 id：`0, 9, a, b, f, 12, 14, 1b, 1c, 1d, 1e, 20, 23, 24, 33`
- 字段值保存于 `config/sgext-device-fields.json`（设备能力/传感器/几何量，非身份 token）
- `SgextFieldListBuilder.java` 读取配置时**必须**用 `JSON.parseObject(text, Feature.OrderedField)` 保持原始顺序，否则 fastjson 默认 HashMap 打乱顺序导致字节失配
- 因果验证：注入 550B 字段列表后，unidbg `x-sgext` raw 339B → 705B、body 308B → 674B，对齐真机量级

`SecurityGuardEngine` 在 `so+0x14dc40` 安装 `fieldHook`：按 `0_0Aw_` 前缀 + `len>=100` 识别静态模板，替换为 `0x45000000` 处的 550B 字段列表（`fieldPatchCnt=1`）。该判定不依赖 `sgextSigning` 窗口，避免字段表在 init/后台线程预构造时漏命中。

## 4. AVMP 相关坐标

| 地址 | 语义 |
|---|---|
| `so+0x18f774` | `bl #0x170d1c` 真 VM 入口 |
| `so+0x1867e4` | 外层 AVMP dispatch tail，`x21=vmPc`、`x25=GPR[32]` |
| `so+0x187608` | 内层 AVMP dispatch tail，stride 16B |
| `so+0x18e074` | store8 handler |
| `so+0x18621c` | base64/raw 首写点，`r8(x25[8])` 指向最终 raw `x-sgext` |
| `so+0x17b6c0` | `op=0x1f9`：`GPR[code[2]] = *(u64*)(GPR[code[3]] + GPR[code[7]])` |
| `so+0x186f00` | `seg01` 写出循环 `op=0x2a1` 条件回跳 |
| `so+0x18e05c` | `seg01` 写出循环 `op=0x273`：`byte[r27+r26] = r3` |

`countHook` 在 `imm=0x13` 处把 count 固定为 `0x14`（`countPatchCnt=1`）。

## 5. 与 `x-sign` 的耦合

`APPENDED = '&' + x-mini-wua + '&&' + x-sgext`，`c434 = MD5(a1 || APPENDED)`。因此 `x-sgext` 必须与 `x-mini-wua` / `a1` 同源生成，不能离线单独替换。

## 6. 最终生产配置与校验（2026-12-26）

- 生产链路通过 `-Dsg.sgext.fields.config=config/pure-server-sgext-fields.json` 加载 550B / 23 字段表，
  与 `config/sgext-device-fields.json` 同源；`JSON.parseObject(..., Feature.OrderedField)` 保序约束不变。
- 在 209B 长 wua 生产链路上，70102 现场输出稳定为
  `FOUR signLen=102 sgextLen=940 sgextCount=0x14 miniLen=209 gstLen=60`
  `fidelity={installed=true, premidPatchCnt=12, countPatchCnt=1, fieldPatchCnt=1}`。
- 与 `x-mini-wua` 的绑定关系不变：`APPENDED = '&' + x-mini-wua + '&&' + x-sgext`，
  `c434 = MD5(a1 || APPENDED)`；因此修长 wua 时必须同步由 70102 重产 `x-sgext` 与 `x-sign`，
  不能只替换 `x-mini-wua`。
- `x-sgext` 与 `x-mini-wua` 同属「设备指纹」但语义不同：`x-sgext` 为采集字段表（设备指纹 A），
  `x-mini-wua` 为 SG native 高熵 crypto blob（设备指纹 B），详见
  [`X_MINI_WUA.md`](X_MINI_WUA.md) §0 与 [`FOUR_HEADERS_SPEC.md`](FOUR_HEADERS_SPEC.md)。

## 7. 相关文件

| 路径 | 作用 |
|---|---|
| `src/main/java/com/taobao/search/sign/SgextFieldListBuilder.java` | 550B 字段列表构造器 |
| `src/main/java/com/taobao/search/sign/SecurityGuardEngine.java` | premid / count / field 三类 fidelity 补丁 |
| `config/sgext-device-fields.json` | 23 字段值表 |
| `tools/sgext_codec.py` | 编解码器（含 `BODY_KEY_XOR=0x12`） |
| `tools/decode_sgext.py` | 离线 TLV 解析 |
| `docs/research/XSGEXT_ANALYSIS.md` | 完整追踪日志（续一~续九十八） |
