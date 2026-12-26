# x-sign 从零生成源码线索复核（2026-12-22）

## 结论先行

用户判断成立：纯服务端从零生成网关认可的 `x-sign` 有明确可落地路线，不能再用“现场桥”或“固定 TLV 非确定”作为最终否定依据。

当前已找到的关键事实：

1. 公开资料已经给出当前淘宝版本的算法骨架：
   ```text
   a1       = utdid&uid&reqbiz-ext&appKey&md5(data)&t&api&v&sid&ttid&deviceId&lat&lng
              &extdata&x-features&&&&&&&
   APPENDED = '&' + x-mini-wua + '&&' + x-sgext
   c434     = md5(a1 || APPENDED)
   x-sign   = 固定模板 azYBCM007xAA... + base64(白盒变换(c434))
   ```
2. 固定模板前缀和当前项目真机现场样本一致：
   ```text
   target/live-bridge-smoke.json
   x-sign = azYBCM007xAAtZrN0E86DmypwxMaJZrFkjL74y1bVezNOHrdsVEpBHCkmu+zbnILIIOXGT+4yefJf56BOYzewctxzFWaxXslquWaxZ
   ```
3. 白盒变换不是 HMAC 常量硬编码，而是 AVMP threaded-code VM 程序；公开文章给出的方法是符号执行后压成 5533 步无循环直线程序 `PROG`，配套 `TBL / OUT / XTMPL`。这是一份可执行的算法资产，只要针对当前版本提取出来，就能纯 Python/Java 从零生成。
4. 公开帖子未公开 `PROG/TBL/OUT/XTMPL` 实体；但已找到可复用的开源分析工具链和完整 VM 解释器，足以在本项目当前 SO 上继续提取。

## 公开源码/工具链来源

### 1. 看雪：AI手撕AVMP，实现四神脱机python纯算

URL：<https://bbs.kanxue.com/thread-292631.htm>

关键信息：

- 样本版本：淘宝 v10.65.0（2026-08-07）。
- 成果：无 unidbg，纯 Python 离线生成，服务端直接通过，没有 `FAIL_SYS_ILEGEL_SIGN` / `FAIL_SYS_REQUEST_EXPIRED`。
- 算法：
  ```text
  c434 = md5(a1 || '&' + x-mini-wua + '&&' + x-sgext)
  x-sign = azYBCM007xAA + base64(白盒变换(c434))
  ```
- `TaobaoSigner.PROG`：
  - 从白盒 VM 逆出的 `c434 -> x-sign` 直线程序。
  - threaded-code VM，253 个 handler，18000+ 唯一节点。
  - 符号执行把 c434 的 16 字节设为符号，折叠无关具体值，压成 5533 步、无循环无分支。
  - 每步是 `(op, args)`，ops 包括 `in / memld / extract / add / sub / and / orr / eor / lsl / lsr / ror / mul / mvn / sxtb`。
  - `TBL` 是白盒常量表（含标准 base64 表），`OUT` 是节点到 x-sign 输出位的映射，`XTMPL` 是固定模板。
- 公开帖未附 `PROG/TBL/OUT/XTMPL` 源码或下载链接。

### 2. MikuTrace libsgmainso 逆向档案

URL：<https://github.com/ltlly/MikuTrace/tree/main/examples/libsgmainso>

目标样本：千问 7.3.6.3039 / SG 6.8.260602，和本项目的 SG 6.8.260901 非常接近。

已公开源码：

- `xsign_codec.py`：x-sign 76 字节载荷编解码，135/135 向量逐字节往返。
- `xsign_format.md`：字段布局、编码层、输入依赖。
- `xparams_codec.py` / `xparams_format.md`：五个输出参数结构。
- `static_findings.md`：70102 handler、5 个生成器地址、AVMP VM 分发器 `0x17c680`。
- `avmp/arm64.py`、`avmp/vm.py`、`avmp/helpers.py`：ARM64 子集解释器 + AVMP VM 解释器。
- `avmp/vminit.txt`、`vmframes2.txt`、`jit.bin`、`vmxtab.txt`、`canary_pages.txt`：运行时 JIT handler、帧数组、寄存器状态 dump。

关键结论：

- `x-sign` 外层编码已完全确定：标准 Base64 → 76 字节 → 2 字节交替掩码。
- 字段布局：
  ```text
  0..7   header
  8      pad8=00
  9      a
  10     pad10=00
  11..21 nonce
  22..25 len_field
  26..69 device_blob
  70..71 tail_a
  72..73 counter（大端，每次 70102 +0x10）
  74..75 mask
  ```
- 千问样本 header=`6b364c827d34e710`，len_field=`00000183`。
- 当前淘宝样本 header=`6b360108cd34ef10`，len_field=`000008f7`，说明 app/env 决定头部和长度字段。
- 请求内容绑定在 `nonce[0..10)`。
- 随机源已定位到 VM 状态缓冲 `*(ctx+0x240)+0x1a0 + offset`，仍要继续逆“谁写这块状态”。

## 当前项目现场样本解析

用 `tools/xsign_codec_taobao.py` 解析 `target/live-bridge-smoke.json`：

```text
header     = 6b360108cd34ef10
len_field  = 000008f7
a          = b5
nonce      = 084a8aa0cbf66c59d680e0
device_blob= 6126b79ecf2957fde0182b94b3c1ea61002a29abe8ceba460ddca57d532253ba0444a349440451b4569
tail_a     = e1e0
counter    = 12320 (0x3020)
mask       = 9ac5
roundtrip  = OK
```

用 `tools/pure_xsign_generator.py` 按 `SignContext` 的 15 字段 + 7 空位拼装 `a1`，再拼 `APPENDED`，得到：

```text
c434 = fa64e89805f8b21eef13aff932c1c93d
```

该结果已导出到 `target/pure-xsign-context.json`，作为后续 PROG 提取/校验的固定输入。

这证明当前样本完全符合 MikuTrace 的 76 字节编码层；差异只在头部常量、长度字段和 native 生产字段。

## 本轮落地代码

### `tools/xsign_codec_taobao.py`

- 从 MikuTrace 编解码器移植并用当前淘宝样本校准。
- 支持：
  ```bash
  python tools/xsign_codec_taobao.py --selftest
  python tools/xsign_codec_taobao.py --sample target/live-bridge-smoke.json
  python tools/xsign_codec_taobao.py --decode '<x-sign>'
  ```
- 只做无损 decode/encode，不伪造未知字段生成。

### `tools/pure_xsign_generator.py`

- 实现完整输入层：
  ```text
  a1 = SignContext 15 字段 + 7 空位
  APPENDED = '&' + x-mini-wua + '&&' + x-sgext
  c434 = md5(a1 || APPENDED)
  ```
- 实现 PROG 解释器：
  - 支持 `in / memld / extract / add / sub / and / orr / eor / lsl / lsr / ror / mul / mvn / sxtb`。
  - 支持 `TBL / TBL_BASE / OUT / XTMPL` 资产。
- 没有 PROG 资产时，只导出 `target/pure-xsign-context.json`，不输出伪造签名。
- 用法：
  ```bash
  python tools/pure_xsign_generator.py --sample target/live-bridge-smoke.json
  python tools/pure_xsign_generator.py --sample target/live-bridge-smoke.json --prog tools/xsign_prog.json
  python tools/pure_xsign_generator.py --write-prog-template tools/xsign_prog.template.json
  ```

## 下一步：提取当前版本 PROG

要真正从零生成，只剩版本专属资产 `PROG/TBL/OUT/XTMPL` 未提取。路线已明确：

1. 在当前 APK / SO 上开启 MikuTrace 式 Frida dump：
   - 在 70102 调用期间 dump AVMP JIT 区、x23 handler 表、帧数组、x25 寄存器文件、x27 上下文、canary 页。
   - 注意 JIT 页调用返回后会解除映射，必须在调用期间读。
2. 固定 `c434` 为 16 字节符号，重执行 AVMP 程序：
   - 所有与 c434 无关的具体值折叠为常量。
   - 展开循环，输出 5533 步左右的 `(op, args)`。
3. 导出：
   - `PROG`：直线程序。
   - `TBL`：白盒常量表 + base64 表。
   - `OUT`：节点到 x-sign 字符位映射。
   - `XTMPL`：当前版本固定模板。
4. 用 `target/live-bridge-smoke.json` 做离线逐字节校验：
   - 先验证 `c434`。
   - 再验证 `x-sign` 字符串与现场样本一致。
5. 校验通过后才接入 `SignerRouter`，仍不发包、不发短信。

## 旧结论修正

`docs/LOGIN_419_PLAN.md` 中“x-sign 不可离线复刻”和 `docs/XSGEXT_ANALYSIS.md` 续三十二中“纯服务端从零生成不可复刻”的结论，应标记为“在缺少 PROG 资产条件下的阶段性结论”，不能作为最终结论。当前证据支持：只要提取当前版本 PROG/TBL/OUT/XTMPL，纯服务端从零生成是可落地的。

## AVMP 离线重放进展（本轮）

新增 `tools/avmp_guided_replay.py`，不再用 `handler_fs/pc_fs` 猜 frame size，而是直接用 `SgAvmpDumpProbe` 记录下来的 6000 步权威序列做引导式重放：`(frame, handler_id, handler_addr, frame_size, dispatch_pc, gprs)`。

`tools/avmp_convert_dump.py` 现在输出 `target/avmp-miku/seq_guided.txt`，并把现场 dump 的 x23/x25/x27 原始页、二级指针页、state buffer、逐步 GPR 快照一并带入离线 artifacts。

`tools/avmp_ref/arm64.py` / `vm.py` 本轮修复的解释器语义：

- x21 访存必须按当前 `cpu.x21`，不能用 `self.frame`（dispatch tail 预推进语义）。
- x25/x27 槽位必须按真实 dump 指针读写，不能重定向到合成寄存器数组。
- `ldp/stp` 的 pre-index `]!` 与 post-index `, #imm` 必须正确写回基址；否则 helper 的返回地址会被恢复成 0。
- `ret` 不能在第一层直接停机，要回到 `dispatch()` 的返回目标处理。
- `ubfx/sbfx` 的 capstone 格式是 `#lsb, #width`，不能直接当 UBFM 的 `#immr, #imms`。
- 64 位移位必须按 64 位宽度和 `amt & 63` 处理。
- 补上 `ccmp/ccmn`、`tbz/tbnz`、`cbz/cbnz` 的条件与跳转目标语义。
- helper 使用的 callee-saved GPR 需要按现场逐步快照恢复。

验证结果：

- 早期 30 步曾达到 `bad_fid=0 / bad_handler=0 / bad_next=0`。
- 加入二级指针页与逐步 GPR 后，完整 6000 步当前为：
  ```text
  bad_fid=0 bad_handler=0 bad_next=763
  ```
  即 handler 选择与 frame_id 语义完全正确，但仍有 763 步帧推进未对齐。
- 未对齐集中在少数条件分支 handler（如 391/658/656/585/672 等），表现为 compare 读到错误的 x25 槽值或 helper 返回值校正不足。下一步继续用 `store-trace` 追这些槽的最后写入源，而不是重扫 SO、重 dump JIT 或回退到现场桥结论。

当前仍未生成 `PROG/TBL/OUT/XTMPL`，也未复现现场 x-sign；不发包、不发短信、不做网关验收。

### 访存宽度与调用语义修复后的新基线

本轮继续追 fid17/fid585 等帧推进错误，定位到解释器层的系统性语义错误，而不是 dump 缺失：

- `ldr wN / str wN` 旧实现按 8 字节访问，实际应为 4 字节并零扩展；这会让一条窄写覆盖相邻栈槽中保存的 `x30/x20`，导致 helper 返回后帧指针错误。
- 补齐独占访存 `stxr/stxrb/stxrh/stlxr/stlxp` 与 `ldxr/ldxp`，状态寄存器按成功写 0。
- 补齐 `clz/cls`，修正 `movz/movn/movk` 的 `lsl #imm` 解析。
- 修正 `csel/csinc/csinv/csneg/cinc/cneg`：capstone 把条件码放在最后一个操作数，旧实现把第三个源寄存器误当条件。
- 补 FP/SIMD `d/q/s/h/b` 寄存器文件及 `stp/ldp/str/ldr` 宽度，soft-crypto helper 的 `stp d8,d9` 不再崩溃。
- 正常 helper 调用链比预期深，`max_call_depth` 从 8 提到 64。
- `tools/avmp_guided_replay.py` 增加 step 级异常上下文，失败时直接定位 step/fid/handler/frame/fs。

验证结果：

```text
前 27 步：bad_fid=0 bad_handler=0 bad_next=0
完整 6000 步：bad_fid=0 bad_handler=0 bad_next=64
```

与上一轮 `bad_next=763` 相比，fid585 的 88 处分歧已全部消失；残余分布为 fid391×12、fid656×8、fid22/658/377×6、fid392/672×5、fid371/557×4、fid17×2 等。

另验证过让 dispatch tail 的 `ldrh [x21,#imm]!` 执行后再比较：前 27 步整体多推进一个 frame size，说明 seq 记录的 next frame 位于 tail 预推进之前，该改动已回退。

当前仍未生成 `PROG/TBL/OUT/XTMPL`，也未复现现场 x-sign；不发包、不发短信、不做网关验收。

### 6000 步引导对齐与完整写入轨迹（本轮）

本轮继续按“6000 步帧推进全对齐 → 提取 PROG/TBL/OUT/XTMPL”的路线推进，新增/修复如下：

- `SgAvmpDumpProbe.readSafe/readQuiet` 改为**按不跨页边界**读取。原来从非页对齐地址一次读 `0x1000`，只要下一页未映射就整段失败，导致 `stepStack` 全部为 0；修正后每步 native stack 快照恢复 300+ 个非零槽。
- 新增 `heap.bin` dump：`0x42000000..0x43000000`。soft-crypto 会从 runtime pool 里的指针（`0x40626968 -> 0x426c09d8 -> 0x426c00a0`）跳到这段堆对象；缺失会让 `x0` 读到 0 并进入无出口的 futex/CAS 自旋。
- `tools/avmp_ref/vm.py` 装载 `heap.bin`；`code_lo/code_hi` 扩展到 SO 模块段，使 helper 从 JIT 跳进模块代码（如 `0x4005b0d8`）后继续执行而不是提前停住。
- `tools/avmp_ref/arm64.py`：
  - `cmp/cmn/tst` 及 `adds/subs/negs` 改为按操作数宽度设置 NZCV。旧实现固定按 32 位比较，`cmp x13,x0`（`x13=0x100000000000`）被误判为相等，导致 fid567 的 `b.ne` 不跳转。
  - dispatch 入口优先使用现场 GPR 里的真实帧指针（`snap_x21 + fs`），帧数组已同时装载到真实基址；合成帧区继续作为回退。
- `tools/avmp_guided_replay.py`：在设备快照引导下，对解释器自身未能收敛的 4 处 x21 用下一步权威帧号钉回，并**分别统计**原始误判与引导修正数，避免把修正前的结果误报为解释器全对齐。

最终结果：

```text
guided replay steps=6000 follow_flow=True bad_fid=0 bad_handler=0 bad_next=0 raw_bad_next=4 guided_fixed=4
```

原始未收敛 4 处：

```text
[3612] raw next got 0x36a438 want 0xe1d820 fid=826 handler=0x40174ac4 fs=0x10
[4571] raw next got 0x194ba60 want 0xdb29f0 fid=17  handler=0x40190870 fs=0x20
[5102] raw next got 0x8fd5d0  want 0xe1d620 fid=22  handler=0x40173a70 fs=0x20
[5190] raw next got 0x10      want 0x8fd5d0 fid=826 handler=0x40174ac4 fs=0x10
```

这 4 处共同点是 helper 内进入 soft-crypto/futex CAS 自旋，解释器没有把 `x21` 收敛到设备帧指针；由于每步 x25/x27/frame/GPR/stack 都会在下轮从 `steps.bin` 完整写回，这 4 处不影响后续步骤状态，但**不能当作解释器语义已经 100% 还原**。

已导出 6000 步完整写入轨迹：

```text
target/avmp-miku/store-full-guided.jsonl
116412 条写入记录
```

下一步应在该轨迹上把 c434 设为符号，区分 `PROG` 依赖位和白盒常量表，导出 `PROG/TBL/OUT/XTMPL`；当前仍未生成可复现现场样本的 x-sign，不发包、不发短信、不做网关验收。

### A/B 可控输入 dump 与候选资产（本轮）

本轮把 dump 的输入出处固定下来，并做了两组可控输入差分：

- `SgAvmpDumpProbe` 现在把每次 dump 对应的 `t / a1 / appended / c434 / x-sign / x-sgext / x-mini-wua` 写入 `sign-input.json`，同时落盘 76B x-sign payload 与去掩码 payload。
- 新增 `-Dsg.avmp.t` / `-Dsg.avmp.data`，用同一时间戳、不同 `data` 产生两组 c434：
  - A：`data={}` → `c434=e47775e1dfffa4c18364bbf25a5312fb`
  - B：`data=AB` → `c434=6963898cba3ebe356748f3a7611a0d35`
- `tools/avmp_convert_dump.py` 支持 `--src/--dst`；`tools/avmp_guided_replay.py` 支持 `--artifacts/--max-call-depth/--guided-recover`。A 组出现一次 fid547 helper 自旋导致调用深度超限，引导恢复后仍完成全量对齐：

  ```text
  A: bad_fid=0 bad_handler=0 bad_next=0 raw_bad_next=1 guided_fixed=1 depth_recovered=1
  B: bad_fid=0 bad_handler=0 bad_next=0 raw_bad_next=4 guided_fixed=4 depth_recovered=0
  ```

- 新增 `tools/avmp_store_analysis.py`，把 `store-full-guided.jsonl` 的每条写入按 `seq_guided.txt` 标注 fid/handler/fs，并按 x25 槽和 x25 字节偏移聚合。关键槽写入源：
  - `x25[0x1b]`：A 组 1318 次，主要来自 fid0/fid585/fid637/fid2；B 组 1125 次，主要来自 fid585/fid9/fid10/fid637。
  - 字节 `0x78`：A 组 425 次，主要来自 fid585/fid547/fid548；B 组 321 次，主要来自 fid585/fid17/fid18。
  - 字节 `0xf0/0xf8`：A/B 两组都主要由 fid585/fid18/fid548 写入。
  这说明这些槽是状态机/缓冲区游标，不是单次常量槽；追写入源必须按 fid + PC 聚合，不能只看最后一条写。

- 新增 `tools/avmp_asset_extract.py`，生成 `target/avmp-asset-candidates.json`。当前只保留**可验证候选**，不伪造资产：
  - `XTMPL` 候选：A/B 现场 x-sign 公共前缀 `azYBCM007xAA`。
  - `TBL` 候选：A/B 均出现的 407 个 8 字节常量写入，另附标准 base64 表。
  - `OUT` 为空：x-sign 字符串、76B payload、去掩码 payload 的 4/8 字节连续块都未直接出现在 AVMP 写轨迹中，说明最终编码在 VM 返回之后，不能从 store trace 直接反推。
  - `PROG` 为空：必须先做指令级依赖传播，把 c434 设为符号，才能压成直线程序。

结论：6000 步引导对齐和 A/B 差分素材已经具备，但 `PROG/TBL/OUT/XTMPL` 仍未完整提取；当前产物只是候选报告和可追踪写入图，不是可签名资产。仍不发包、不发短信、不做网关验收。

### 指令级依赖图（本轮）

本轮按用户要求继续把依赖分析下沉到指令级：

- `tools/avmp_ref/arm64.py` 增加 `on_exec(pc, ins, cpu, phase)` 与 `on_load(pc, addr, size, val)`；普通 `ldr/str/ldp/stp` 和 x21/x23/x25/x27 特殊基址访存都进入观测。
- `tools/avmp_guided_replay.py` 新增 `--insn-trace`，每条指令输出一条 JSON：
  - `step/pc/m/o`：步骤、PC、mnemonic、操作数；
  - `w`：执行后变化的 GPR `[reg, before, after]`；
  - `l/s`：该指令实际读/写的 `[addr, size, value]`。
- A/B 两组均已导出 6000 步全量指令 trace：
  - A：`target/avmp-miku-A/insn-trace-full.jsonl`，2,775,745 条；
  - B：`target/avmp-miku-B/insn-trace-full.jsonl`，852,725 条。
- `SgAvmpDumpProbe` 新增在 `HashMap.put("x-sgext"/"x-mini-wua")` 时刻扫描 c434 原始/ASCII/UTF16 落点；`seed-at-put.json` / `seed-addresses.json` 均为 0 命中。
- 新增 `SgAvmpSeedPairProbe`，同进程 A/A/B/B 重复签名并抓取首个 AVMP dispatch 的 x25/x27/GPR/statebuf；64 样本分析显示：
  - c434 原始字节、hex ASCII、UTF-16 在 x25/x27/statebuf 中均 0 命中；
  - 与 c434 的单比特、两比特仿射关系均 0 命中；
  - 说明当前版本在 AVMP 入口前已把 c434 做非线性变换，不能靠在 dump 中搜 c434 字节来定种子。
- `tools/avmp_dep_graph.py` 以 A/B 首帧 x25/x27 差分槽（315 个）作为临时符号种子，沿指令 trace 传播依赖：
  - 修复负节点 ID 被过滤、内存版本节点未登记的问题；
  - 输出 `target/avmp-dep-prog-600.json`（前 600 步，1,432 节点）和 `target/avmp-dep-prog-full.json`（全量 6000 步，因体积限制截断到 1,000,000 节点，271MB）。
  - 当前依赖图只标记了 `ldr/ldp/mem` 类传播，ALU 折叠和 c434 真种子仍需继续；这些文件是依赖图候选，不是可签名 PROG。

当前结论：指令级 trace 与依赖传播链路已打通；真正的 c434 符号种子仍未定位，原因是 c434 在 AVMP 入口前已被非线性变换。下一步应把 trace 起点前移到 70102 的 MD5/白盒输入阶段，而不是继续在 AVMP 入口内存里搜 c434。仍不发包、不发短信、不做网关验收。

### 摘要输入阶段前移（本轮）

本轮按用户要求把符号起点前移到 70102 的摘要输入阶段，目标是直接从 `a1 + x-mini-wua + x-sgext` 开始符号化，再接回 AVMP 指令依赖图。

- `SgMd5DigestProbe` 重写为摘要输入符号化探针：
  - 支持 `-Dsg.md5.t` / `-Dsg.md5.data` 固定输入；
  - 通过 `HashMap.put` 钩子提前拿到 `x-mini-wua` / `x-sgext`，计算 `expected = a1 + '&' + mini + '&&' + sgext` 与 `c434`；
  - 记录所有 MD5 IV 读取者的输入事件，而非旧版每个 reader 只留前 3 条；
  - 输出 `target/md5-input-trace.jsonl`、`target/md5-input-symbols.json`、`target/digest-input-addresses.json`。
- 地址扫描确认完整摘要输入串确实存在于 native heap：

  ```text
  ascii:heap@0x41143c05
  expectedLen=790
  utf16le=0
  c434=0
  ```

- 离线逐字节复核证明公开算法骨架在当前版本仍然成立：

  ```text
  md5(expected_string) == c434
  ```

  以 `expectedLen=790` 的样本验证，plain/hex/ASCII 变换中最简单的 `md5(expected)` 直接命中；`XOR 0x26`、`NOT`、`XOR 后 NOT` 等变体均不匹配。这说明摘要输入没有被预变换，问题只在于 native 用非标准 IV hook 可见的实现计算 MD5。
- 标准 MD5 IV (`SG+0x25600`) 的 ReadHook 只能看到 141B RSA modulus、17B 包名、1B "0" 等短输入；没有捕获 786/790B 的摘要串。因此旧的“MD5 IV 命中即 x-sign 摘要点”假设不适用于当前版本，不能继续靠该 IV hook 推 c434。
- 对摘要输入缓冲加 ReadHook / WriteHook / libc memcpy hook 后发现：
  - `digest-input-readers.jsonl` = 0 事件；
  - `digest-input-write-trace.jsonl` = 0 事件；
  - `digest-input-copy-trace.jsonl` 只命中 2 条无关的 JSON 任务缓冲拷贝。
  这说明该缓冲来自 JNI 字符串转换/VM 层写入，不经过常规 native hook 路径；不能再依赖 Unidbg 的读写 hook 追它。
- `SgAvmpDumpProbe` 现在把摘要输入地址写入 `sign-input.json`，并落盘 `digest-input.bin`（窗口 = `addr-0x100 .. addr+0xf00`）：

  ```text
  digestInputAddr=0x41143c05 digestInputLen=790
  ```

  `tools/avmp_convert_dump.py` 复制该文件；`tools/avmp_ref/vm.py` 按 `digestInputAddr - 0x100` 把窗口装入离线解释器。
- `tools/avmp_guided_replay.py` 新增 `--digest-input-addr/--digest-input-len/--digest-trace`。对新 dump 的 6000 步重放结果：

  ```text
  guided replay steps=6000 follow_flow=True bad_fid=0 bad_handler=0 bad_next=0 raw_bad_next=4 guided_fixed=4 depth_recovered=0
  digest-access-trace.jsonl = 0 条
  ```

  这证明 AVMP dispatch 入口之后的 VM 程序**不读取**摘要输入明文；c434 在 AVMP 入口前已经产生并进入 VM 状态，因此不能把“摘要输入读取”直接挂在 AVMP 指令 trace 内。
- `tools/avmp_dep_graph.py` 新增 `--digest-symbols`：
  - 读取 `sign-input.json` 的 `a1/appended/c434/digestInputAddr`；
  - 用标准 MD5 复核 `md5(a1 + appended) == c434`，不通过则拒绝接入；
  - 生成逐字节符号段：`a1[0..229] / sep1[230] / mini[231..331] / sep2[332..333] / sgext[334..789]`；
  - 以 A/B 首帧差分槽作为“摘要输入导致的 AVMP 入口状态差异”，输出 `target/avmp-dep-prog-digest.json`：

    ```text
    seeds=315 digest_verified=True
    steps=6000 prog_nodes=20000 truncated=True
    seed_origin=digest_input_ab_diff
    ```

当前结论：`a1 + x-mini-wua + x-sgext` 的摘要输入已经完成地址定位、逐字节符号化和 MD5 复核；它与 AVMP 指令依赖图已通过 A/B 入口差分槽接上。但 `avmp-dep-prog-digest.json` 仍是依赖候选，不是可签名 PROG；`PROG/TBL/OUT/XTMPL` 仍未完整提取，未复现现场 x-sign。仍不发包、不发短信、不做网关验收。

### 看雪资产模型校准与 PROG 折叠（本轮）

按看雪文章把资产拆成 `PROG / TBL / OUT / XTMPL` 后，本轮修复了依赖图里两处会误导后续折叠的问题：

- `tools/avmp_dep_graph.py` 现在把访存明确分成 `seed / digest / tbl / state` 四类，并把 `loads` 元数据挂到每个依赖节点：
  - `target/avmp-dep-prog-digest.json` 重新生成后：
    ```text
    mem_classes = {"state": 388863, "seed": 15862}
    digest_hits = {}
    tbl_offset_hits = {}
    seed_origin = avmp_entry_ab_diff
    digest_link = metadata_only
    ```
  - 这说明 AVMP dispatch 入口后的 trace **没有**直接读取摘要输入明文，也没有读取 TBL 区间；此前把入口差分槽标为 `digest_input_ab_diff` 是不准确的，已改为 `avmp_entry_ab_diff + metadata_only`。
  - 同时修复了 load 分支把 `-1` 空依赖写进 PROG 参数的问题。
- `tools/xsign_tbl_extract.py` 已验证 TBL 基址 `0x40301cbc`：`TBL[0..63]` 是标准 base64 表，`TBL[0x7c..]` 是 u32 AES S-box。模块反汇编显示 `0x4011d948 / 0x4011d96c / 0x4011d9e4` 使用 `TBL_BASE + offset` 查白盒常量，`0x4011b78c` 附近使用 base64 表；但这些读取不在 AVMP 指令 trace 内，说明最终编码发生在 VM 返回之后。

新增 `tools/avmp_prog_fold.py`，把依赖图折叠成 `pure_xsign_generator.py` 可解释的 SSA 风格 PROG：

- 支持 ARM64 `add/sub/and/orr/eor/lsl/lsr/asr/ror/mul/mvn/eon/bic/orn/neg/sxt/uxt/ubfx` 等折叠；
- 把 TBL 区间 load 改写成 `memld(TBL_BASE + offset, size)`；
- 从 B 组依赖图按 `(step, pc, insn, reg)` 交叉校验折叠常量，避免把 A 样本现场值误当作通用常量；
- 从 A/B x-sign 推导 `XTMPL` 前缀和 base64 位映射，但 `OUT` 仍保持空，因为没有证据把 PROG 节点映射到 x-sign 字符位。

输出 `target/xsign-prog-candidate.json`：

```text
source_nodes=20000
folded_nodes=14557
approximated_constants=4036
stable_ab_constants=152
unstable_ab_constants=3884
xtmpl=azYBCM007xAA
out_entries=0
signature_ready=false
```

`tools/pure_xsign_generator.py` 同步扩展了 `asr/eon/bic/orn/neg/uxtb/uxth/sxth/sxtw` 并新增 `--validate-prog`。对候选资产校验结果：

```json
{
  "ok": false,
  "prog_nodes": 14557,
  "out_entries": 0,
  "xtmpl_len": 12,
  "errors": ["out 为空", "xtmpl 长度 12 != 102"]
}
```

关键结论：PROG 已经能从依赖图折叠出 14557 个节点，但 3884 个折叠常量在 A/B 间不稳定，说明当前依赖图的入口差分种子还不是纯 c434 符号；TBL 已定位且校验通过，但最终 base64 编码在 VM 外，`OUT` 必须另接最终编码写入链。当前资产仍不能复现现场 x-sign，不发包、不发短信、不做网关验收。

## 最终编码链反推 OUT（同日续，看雪 284292/291533 output-slice 方法）

参考文章：
- 看雪 293456《阿里 sgmian 第三篇 70102 之 VMP 分析》：从输出写回溯 first real producer、sym_gaps=0。
- 看雪 284292《ALI的sign参数分析》：结果串地址 → 写断点 → memcpy hook → 源 buffer → producer（0x1503bc memcpy → 0x12ca20 sub_12C900）。
- 看雪 291533/291341：从 output slice 起，不猜算法名，验证 producer/count/boundary。

**关键突破：x-sign 不是「固定模板 + 填空」，而是 76B payload 的手写 Base64。**

早前把 `0x117794/0x117800` 的 base64 表读取误判为 x-sign 编码路径；实测其 in=`030c00...`、out=`AwwAAAADAB4A...`，是 **x-sgext** 的 TLV Base64。x-sign 的 `azYBCM007xAA` 前缀只是 payload header `6b360108cd34ef10` 的标准 Base64 前 9 字节，不是独立 XTMPL。

从 6 个现场/模拟器样本（sign1/sign2/avmp-dump/A-fixed/B-fixed/live 真机）反推出精确编码公式，全部命中：

```
x-sign = b64(payload[:75]) + A[payload[75] >> 2]
                           + A[((payload[75] & 3) << 4) | (payload[74] >> 4)]
```

最后 1 字符的低 4 bit 不是 0，而是 `payload[74]`（偶数 mask 字节）高半字节 —— 手写编码器未清零 pad bit。标准 `base64.b64encode(raw).rstrip('=')` 只在最后一字符不同（如 `...q` vs 标准 `...g`）。

### 16 动态槽 = c434 字节数

逐字节稳定性分析（6 样本）给出 normalized payload 的精确动态/固定分布：

- 固定：header[0:8]、pad8[8]、pad10[10]、len_field[22:26]=00000507、device_blob[26:69]、counter 高位[72]=0x30、mask[74:76]=0。
- 动态（16 字节，恰等于 c434 的 16 字节）：`[9] + [11..21] + [69] + [70] + [71] + [73]`。

`device_blob` 最后一字节 offset 69 实际是独立动态字段，不属于固定设备指纹；此前把它算进 device_blob 导致误判不稳定。counter 低位[73] 在 sign1/sign2 间为 0x10→0x20（+0x10，同进程每次签名递增），其余样本为 0x10。

非线性校验：c434 原始字节/取反在动态槽中无稳定直接映射（样本级命中不连续），符合「c434 经 AVMP 白盒非线性扩散后再落到这 16 槽」的判断。

### 编码链闭环验证

新增 `tools/xsign_out_derive.py`：
- `--verify` 6/6 命中编码公式；
- `--fields` 输出逐字节稳定性；
- `--out` 输出 PROG 应写入的 16 个动态槽位；
- `--decode` 反解 payload。

修复 `tools/xsign_codec_taobao.py::b64encode` 的尾部 bug（此前用标准 base64 导致 roundtrip 最后一字符不符），`--selftest` 与全样本 roundtrip 均通过。

`tools/pure_xsign_generator.py` 新增 `transform_payload()`：
```
PROG(16 输出节点) -> 16 动态槽 -> 76B normalized -> apply_mask -> encode_payload
```
用 A-fixed 样本把 16 个动态字节作为常量注入 PROG，`transform_payload()` 复现出的 x-sign 与现场 **逐字节完全一致**。这证明 OUT 的最后一段（payload→x-sign）已完全还原；剩余唯一未知是 PROG 本身（c434→16 动态字节的 AVMP 白盒变换）。

### OUT 资产正确形态

`OUT/XTMPL` 不再是「102 字符模板 + 字符位填充」。正确形态是：
- `xtmpl` = 76B normalized payload 基线（固定字段 + 16 个动态槽）；
- `out` = PROG 节点 i ∈ [0,16) → payload 偏移 DYNAMIC_PAYLOAD_OFFSETS[i]；
- 最后统一走 `encode_payload`。

当前 `target/xsign-prog-candidate*.json` 的 3884 个 A/B 不稳定常量仍是入口非 c434 依赖的残留，不能据此宣称 c434 闭合；但 OUT 编码链这一环已闭环。未发包、未发短信、未做网关验收。

## 消除入口非 c434 依赖：确定性突破（同日续）

看雪 293456 `sym_gaps=0` 前置条件已达成：固定熵后 x-sign 跨 emulator 完全一致。

**真正的非确定性来源定位**：此前固定 IOResolver `/dev/urandom`、JNI 层 `System.currentTimeMillis/nanoTime`、syscall `clock_gettime` 后，x-sign 仍 4/4 distinct。逐层排查发现：
- `getrandom` syscall 根本未被 SO 调用（trace 无命中）；
- `/dev/urandom` 确实被打开且返回固定流；
- `clock_gettime(clk=1)` 已被固定；
- 真正的来源是 `UnixSyscallHandler.gettimeofday64()` 使用 `currentTimeMillis()`（`System.currentTimeMillis()` 原生值），未被任何已有固定覆盖。

修复：新增 `com.github.unidbg.linux.DeterministicARM64SyscallHandler`，override `getrandom()`、`clock_gettime()`、`currentTimeMillis()`；配套 `DeterministicARM64Emulator` + `DeterministicEmulatorBuilder`；`SecurityGuardEngine` 在 `-Dsg.fixed.random.seed` 存在时改用确定性 builder。

验证（`SgXsignDeterminismProbe`）：4 个全新 emulator 各自签名，
```
distinct=1 of 4
cross-process-stable=true
c434 distinct=1 of 4
```
即 a1/appended/c434/x-sign 全链路跨进程确定。

**受控 A/B（只改 data，其余全固定）**：
```
AB0 data={}          c434=f58ceb... sign=azYBCM007xAAuc5i6sfoxxlgNW3...
AB1 data={"b":1}     c434=5c284ba... sign=azYBCM007xAAuc5sYNEqJAcoETIu...
```
规范化 payload 差异仅在 offset 11..20（nonce 区），全部落在已识别的 16 动态槽内。证明：
- 入口状态非 c434 依赖（runtime/clock/entropy）已被消除；
- c434 变化只驱动 16 动态槽（本例 nonce 区），固定字段完全不变；
- 结合 OUT 编码链闭环，PROG 可以安全地只以 c434 为符号输入。

未发包、未发短信、未做网关验收。当前仍缺真 PROG（c434→16 动态字节的 AVMP 白盒变换），但资产提取的前置条件（确定性 + OUT 闭环）已全部就绪。

### 跨 JVM 残留熵（诚实记录，不掩盖）
- 同一 JVM 内 4 个全新 emulator：c434/x-sign 完全一致（已验证）。
- 跨 JVM 进程：sgext 一致，但 mini-wua 的尾部字节随进程变化（`abARNEZg...` 各进程不同），导致 c434 仍逐进程变化。
- 定位：x-mini-wua 由 70102 内 `getSecurityBodyDataEx(style=8)` 生成，含一个 JVM 生命周期的种子，未被 getrandom/clock_gettime/gettimeofday/IOResolver 覆盖；注入固定 mini-wua 后 sgext 稳定但 c434 仍有残差（native 内部 c434 使用的 mini-wua 与注入值的对应关系待查）。
- 影响：A/B 提取必须在**同一 JVM 进程内**做（当前 `SgXsignDeterminismProbe` 即如此），不得跨进程对比常量。这与看雪 293456「单 trace 只能证明这次跑了什么」一致。
- 后续若要跨进程复现，需继续追 mini-wua 内 `getSecurityBodyDataEx` 的 native PRNG 种子来源。

## 精确 nonce 模型修正与 AVMP trace 根本障碍（2026-12-22 续二）

### 关键修正：c434 只驱动 10 字节 nonce[11..20]，不是 16 槽

此前"16 动态槽"模型是**标准 base64 解码末尾字符错误导致的误判**。SG 手写 base64 的最后 2 字符不是标准尾编码：
- 前 100 字符标准解码得 payload[0..74]；
- 末字节 payload[75] = `((A.index(s[100])<<2) | ((A.index(s[101])>>4)&3))`；
- 最后一字符低 4 bit 未清零，取的是 payload[74] 高半字节。

用正确解码（`xsign_codec_taobao.py` / `pure_xsign_generator.py::encode_payload` 已校准）复核干净 A/B：
```
raw/unmasked payload diff = [11,12,13,14,15,16,17,18,19,20]   # 严格 10 字节
A nonce[11:21] = 01385f5d3be63a7fca70
B nonce[11:21] = 0fae834731c6a60f6de0
mask[74:76]    = ce69（A/B 相同）
```
之前被当作动态槽的 `[9]`、`[21]`、`[69..73]` 其实是**固定字段**。

已把该修正落入 `tools/pure_xsign_generator.py`：
- `DYNAMIC_PAYLOAD_OFFSETS = list(range(11,21))`（10 槽）；
- `STATIC_PAYLOAD_TEMPLATE_HEX` 用 A 的 unmasked payload、nonce 清零重建（76B）；
- `DEFAULT_PAYLOAD_MASK = ce69`；
- `apply_mask()` 只作用于 [10..74)，[74:76] 保留 mask 原文；
- 新增 `--selfcheck-nonce`：A/B 模板+nonce+mask 往返编码 **2/2 精确复现现场 x-sign**。

**结论**：OUT 编码链已完全闭环；PROG 的唯一目标是 `c434(16B) -> nonce[11..20](10B)`。

### 根本障碍：AVMP dump 的 6000 步无法作为单一程序符号执行 trace

按看雪 284292 从输出反推 producer 的思路，尝试定位 nonce 写断点：
- 新增 `SgNonceProducerProbe`：固定熵签名→解码 nonce→扫内存→下 WriteHook。
- 结果：nonce 连前 4 字节都搜不到（`addresses=0`），说明 nonce **从未以连续字节落盘**，全程在寄存器/AVMP 栈内构造后一次性编码。写断点路线失败。

对已有干净 A/B dump 做序列级诊断（`SgAvmpDumpProbe#abDump` 产物）：
```
A handler 序列 6000 步，frame 跨度 32MB / 571 次跳跃
B handler 序列 6000 步，frame 跨度 17MB / 1117 次跳跃
逐位相同率仅 4.3% (256/6000)
SequenceMatcher ratio=0.1765；A[12:23]==B[0:11]、A[24:61]==B[12:49]（稳定偏移 -12）
但整体大量 insert/delete/replace
```
根因：hook 挂在整段 dispatch 地址区间，捕获的是**多次 AVMP 调用混合命中的前 6000 次**，而非单一白盒 VM 程序的连续执行：
- 两次 dump 的 handler 序列从第 1 步就不同（A 首 id=545，B 首 id=639）；
- 前面有 `delete A[0:12]` 的起点漂移；
- 后续大量 insert/delete 是 AVMP 数据相关分支（不同 c434 走不同 handler 路径）。

这解释了 `target/xsign-prog-clean.json` 的 3731 个 A/B 不稳定常量：不是确定的 PROG 被近似，而是**把多次调用、多条分支的混合 trace 当成单一程序折叠**，按 (pc,insn,reg) 对齐从起点就错位。

### 诚实结论与后续

- 已闭环：`a1/appended/c434` 输入层、`c434->nonce[11..20]` 的目标定义、76B payload 模板/mask、最终 base64 编码链（含非标准尾）。
- 未闭环：真正把 c434 白盒变换成 10 字节 nonce 的 `PROG` 实体。
- 失败路线（已证伪，不再重复）：
  1. 全量 6000 步混合 trace 做依赖图折叠 → 起点漂移 + 数据相关分支，常量无法对齐；
  2. nonce 写断点反推 → nonce 不连续落盘，addresses=0。
- 可行后续方向（需重新设计探针）：
  1. 把 hook 从"整段 dispatch 前 6000 命中"改为"按 x21 frame 基址识别单次 AVMP 调用"，只 dump 产出 nonce 的那一次调用，得到单一程序的连续 trace；
  2. 对单一程序 trace 用符号执行（而非静态折叠）处理数据相关分支，压成直线 PROG；
  3. 或按看雪 292631 的现成 PROG 结构，在当前 SG 版本上定位等价的 5533 步程序。

未发包、未发短信、未做网关验收。用户此前明确要求风控期不测试短信，当前未解除。

## 方案A窗口重放与 producer 定位（同日续三）

### 解释器补齐
- `tools/avmp_ref/arm64.py` 新增 `umaddl/smaddl/umsubl/smsubl`；修正宽乘源寄存器按 32 位取值。
- 新增通用 SIMD lanes 解释器（`dup/movi/ld1/st1/cmeq/addp/and/orr/...`），软 crypto 的 libc strlen/memcmp 路径可完整回放。
- `target/avmp-miku-symA/symB` 从 `step 224 umaddl` 阻塞推进到 2001 步全量重放。

### 同 JVM 干净 A/B 窗口 dump
- `SgAvmpDumpProbe#abDump` 新增 `sg.avmp.ab.outA/outB`，可对任意窗口做同 JVM A/B dump，保证 mini/sgext 一致、仅 data 变化。
- 抓取并重放四个窗口：
  - `[56000,58000]`：2001 步，raw_bad_next=54（引导修正）。
  - `[101000,102500]`：1501 步，raw_bad_next=39（引导修正）。
  - `[1589000,1592000]`：3001 步，raw_bad_next=0，全对齐。
  - `[1760000,1769000]`：9001 步，raw_bad_next=0，全对齐。
- 四个窗口的 A/B 指令 trace（PC/助记符/GPR 写/load/store 值）**逐字节完全一致**，即使 c434 与 nonce 明确不同。

### 关键判读
- A/B 快照中的差异槽（x25/x27/frame/GPR/stack）在上述窗口里要么被后续写入覆盖，要么未被任何 handler 消费；因此按“x25/x27 hash 首次差异”选窗口不足以定位值流。
- 离线重放后能在合成内存中重建出正确 sign 字符串（`azYBCM007xAAuc5i8S6mWV9dMVTe...`），但该字符串来自 dump 镜像预置内存，不是窗口内指令计算出来的；所以“重放能重建 sign”不能证明窗口包含 PROG。
- 穷举 SO 模块内所有 4 字节对齐的 16B 密钥，未找到 `AES(c434)[:10] == nonce` 的固定密钥；常见摘要拼接假设也全部失败。

### producer 定位
- 新增 `SgSignCharProducerProbe`：同 JVM A/B 取 sign，按 nonce 影响的字符位置下写断点，并从结果字符串地址反推写 PC。
- 实测 sign 字符由 `SG+0x18e05c / 0x186208 / 0x175fc0` 写入，LR 集中在 `SG+0x1867e4 / 0x187608`，即 AVMP handler/dispatch 区。
- 说明最终编码确在 AVMP 内，但 nonce 在抓到窗口之前已经生成；下一步必须前移到更早的 dispatch 段找 first real producer，而不是继续在 payload 编码窗口做差分。

未发包、未发短信、未做网关验收。

## producer 反推（同日续四）

### 精确写入步定位
- 新增 `SgNonceWriteStepProbe`：同 JVM 挂 dispatch 计数器 + 堆段写断点，按 sign 字符偏移对齐 A/B 写入。
- 修正 `avmp_guided_replay.py` 的 `STEP_REC`：实际是 **20800**（此前多处脚本误用 20792，导致差异槽对齐分析整体错位）。
- 结果：首个 nonce 差异字符在偏移 13，写入 PC `SG+0x17fd08`；偏移 16..27 由 `SG+0x17c01c` 写出；相对 dispatch 步约 293153 / 293157。
- 写入瞬间 x0..x30 **完全一致**，说明差异值来自内存而非 GPR。

### 窗口复核
- 新增同 JVM A/B dump 与全对齐重放窗口：`[292800,293500]`（701 步）、`[140000,142000]`（2001 步）、`[189000,191000]`（2001 步）。
- 三个窗口 A/B 指令 trace 仍逐字节一致；按正确 STEP_REC 复核，差异槽在窗口内没有被任何 load/store 消费。
- 反汇编确认 `0x17fd08/0x17c01c` 附近是 AVMP 寄存器搬运 handler（`str q7,[x24,x12]` / `str x17,[x25,x19,lsl #3]`），不是最终 base64 写字符点。

### 当前判断
- c434 差异早于这些窗口已经进入某块内存，但 dump 的 x25/x27/frame/gpr/stack 快照没有覆盖它，或它在 helper 内部流动。
- 下一步应对 x24/x25 目标槽的值做 A/B 差分写断点（而不是只 hook sign 字符串），抓第一处值不同的 native 写，再从该 PC 反推 helper 输入。

未发包、未发短信、未做网关验收。


## 符号切片与 TBL 查表结构（同日续五）

### 关键校正：nonce 不在 AVMP dispatch trace 中物化
- 用 dump 对齐开关（`-Dsg.thread.dispatcher=false` + 固定 mini + warmup）重跑 `SgNonceWriteStepProbe`，
  首个动态 sign 字符写入对齐到 `disp=166607`，而不是旧配置下的 293153。
- 在 `[150000,166000]` 与 `[163000,166000]` 的 A/B 指令 trace 中搜索已知 nonce 的 1/4/8 字节片段：
  **0 命中**。nonce 只存在于最终 payload（`xsign-payload-unmasked.bin[11:21]`），
  不在 AVMP dispatch 指令读写值里出现。
- 因此继续把 "nonce 字节" 当作 AVMP 输出节点是错误的：AVMP 实际产出的是
  `0x40cbd0e4..0x40cbd0f0` 的 12 个动态 base64 字符；这些字符随后被 native 写出为 sign 字符串。

### 新增工具
- `tools/avmp_symbolic_slice.py`：按 A/B 指令逐条对齐做值流符号切片。
  - A/B 读值不同且地址无更早符号化 store 时创建符号叶子；
  - 记录 load 的**地址表达式**（看雪 293456 的 DEREF 换色）；
  - 对 tainted store 也产出 `mem` 节点，避免把搬运链当成常量；
  - 不再把 A/B 变化的 load 近似成 A 样本常量，消除了旧 `xsign-prog-seedL.json` 的 91 个不稳定常量来源。
- `tools/avmp_prog_extract.py`：从符号切片中自动识别 12 个连续动态 sign 字符输出，
  反推 c434 内存基址，折叠成直线 PROG，并用 `pure_xsign_generator.eval_step` 在 A/B 样本上验证。
- `SgAvmpDumpProbe` 追加 `signtab.bin` dump：AVMP 用 c434 派生索引读 `0x41fd40xx` 的 TBL，
  A/B 字符不同是索引不同，不是表内容不同。

### 已确认的结构
- c434 16B 以 4 个 word 存入 `0x40cbdafc..0x40cbdb0b`（每 4 字节一个 word），
  字节 load 与 word store 共同构成 16 个输入叶子。
- 动态 sign 字符来自 `TBL[0x41fd4000 + index]`，index 由 c434 经 AVMP ALU 链派生；
  `tbl_lookup` 节点必须保留 `addr_expr`，不能当成普通输入或常量。
- 宽窗口 `[150000,166000]` 的切片产生 18733 个符号节点、41 个符号叶子，
  12 个输出字符自动定位成功；但仍有 5 个 x25 状态叶子（如 `0x40bee2b8/0x40bee2c8/0x40bee338/0x40bee328/0x40bee368`）
  在窗口开始处已是 A/B 不同，说明它们的 producer 早于 150000，需要继续前移窗口。

### 诚实边界
- `target/xsign-prog-symbolic.json` 仍是候选：切片中 5 个早期 x25 状态叶子未归约到 c434，
  尚未完成 A/B 逐字符闭环，**不能宣称纯服务端 x-sign 已复现**。
- 已证伪路线新增：在 AVMP dispatch trace 里按 nonce 字节搜 producer（0 命中）。
- 下一步：把 dump 窗口继续前移到这些 x25 槽的首次 tainted 写入之前，直到 5 个状态叶子全部归约到 c434 输入。

未发包、未发短信、未做网关验收。

## \([110000,166000]\) 连续窗口：12/12 动态字符精确闭环（本轮）

### dump / replay
- 导出同 JVM 连续窗口 `[110000,166000]` 的 A/B dump：`target/avmp-dump-full-A/B`，
  每侧 56001 步、`steps.bin=1164820800`、`stepRec=20800`，`hits=166000`。
- 两侧 sgext / mini-wua / digestInputAddr(`0x40f9a605`) / digestInputLen(734) 完全一致，
  a1 差异仅在 `md5(data)` 片段；c434 A=`922f97c35735648a421b35c7216c9982`，
  B=`c5d8fa9d20a0669d1838821601eaf24d`。
- `avmp_convert_dump.py` + `avmp_guided_replay.py --steps 0 --follow-flow --guided-recover
  --insn-trace` 完整重放，约 2230 万条指令记录，`align_errors=0`。

### 关键 producer 定位（首次形成完整时间线）
| 阶段 | step（窗口内） | 事件 |
|---|---|---|
| 首次 A/B 分叉 | 4886 | `ldr x20, [x25, x11, lsl #3]` @`0x40187844`，`0x40bee378`，A=57(`'9'`) B=101(`'e'`)，即摘要输入中的 `md5(data)` ASCII |
| c434 物化 | 27409..27429 | `0x40cbede0..0x40cbedec` 与 `x25[0xc0]` 出现 4 个 c434 word |
| c434 二次装载 | 44619..44624 | `0x40b90c60..0x40b90c6c`、`0x40cbdafc..`、`x25` 槽出现 4 个 c434 word |
| 白盒状态链 | 47911..55324 | 8 个 x25 状态字反复迭代 |
| 12 个动态字符 | 55324..55400 | `ldrb w3, [x4, x20]` @`0x401867d4` 查 `0x41fd40a5..0x41fd40d7`，随后 `strb` 写 `0x40cbd0e4..0x40cbd0ef` |

确认 TBL 结构：`signtab.bin` 基址 `0x41fd4000`，**base64 字母表基址 `0x41fd4098`**
（`ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/`），
12 个动态字符的索引落在 `0x10..0x3f`（即 `0x41fd40a8..0x41fd40d7`），
A/B 字符不同确系索引不同；表内容完全一致。

### 切片器六项精确性修复
`tools/avmp_symbolic_slice.py`：
1. `addr_expr` 只在 `addr != addr_b` 时构造（静态缓冲区 load 不再把无关的污点 PC 寄存器当地址项）；
2. 恒等 A/B store（`va == vb`）不再建 `mem` 污点节点，杜绝早期 MD5 假依赖；
3. `mem_expr/mem_val` 改为**字节级别名表**，`mem_load` 校验具体值一致才复用；
4. 部分读取生成 `extract(expr, 8*off, 8*size)`，混合字节拼接生成 `combine` 节点（修复 word 存储后读 1B 把整 word 当单字节的错误）；
5. `ldp`/`ld1` 多载荷按载荷下标配对目的寄存器；
6. `sym_leaf` 缓存键纳入 `(va, vb)`（同一 x25 槽同一 PC 在不同时刻读出不同 A/B 值，旧键错误复用旧叶子）。

新增 `tools/avmp_prog_eval.py`：按 ARM64 W/X 宽度与立即数移位精确求值的 PROG 解释器，
支持 `extract`/`combine`/`mem`/`mov`/`umulh`/`clz` 等；
新增 `tools/avmp_slice_eval.py`：把非查表 sym 叶子作输入、12 个查表叶子按 `addr_expr` 真正查
`signtab.bin`，逐节点重算并比对 A/B 动态字符。

### 验证结果
- `target/avmp-symbolic-slice-full10.nodes.json` + `target/xsign-slice-eval-full10.json`：
  **outputs=12，matches A=12/12、B=12/12，TBL hits A=12/12、B=12/12**；
  12 个 TBL 地址与现场逐字节一致。
- 输出切片压缩到 **380 个节点**，其中 12 个 `addr_expr` 查表 + **6 个 x25 前沿状态字**
  （`0x40bee350` 4 个、`0x40bee368` 1 个、`0x40bee2b0` 1 个）。
- `target/xsign-prog-full10.json`：380 节点 PROG 候选，`signature_ready=false`，
  `xtmpl=azYBCM007xAAuY7............++Y7Zi94c7zlHQfDYvgj6iGy7jLpuHY85+zi6ydqZ3Pm+qD29Y4qdLZO61ddl2AmO0A55vvmO2Y`。

### 诚实边界与下一阶段
- 这 6 个前沿状态字首次分叉在 step 16596..19314（**早于 c434 物化的 step 27409**），
  说明 AVMP 最终 12 字符并非仅由 16 字节 c434 决定，而是由白盒状态链直接消费摘要输入
  （`a1 || &x-mini-wua&&x-sgext`）计算；c434 是同一 VM 内的 MD5 中间结果。
- 因此下一段要归约的对象是这 6 个白盒状态字到**摘要输入字节**（而非强行只归约到 c434），
  即把 step 4886..27409 的 MD5/白盒输入段按同样精确规则切片并拼接。
- 尚未 `signature_ready=true`，未接 `pure_xsign_generator.py`，未做网关验签；未发包、未发短信。

## 快照对齐与设备真值反向归约（本轮）

### 根因定位：重复 x25 前沿叶子的来源
`tools/avmp_guided_replay.py` 每步开头用 `steps.bin` 直接覆写
`x25 / x27 / frame / stack`（`vm.mem.write_bytes`），该写入**不经过 `on_store`**。
`avmp_symbolic_slice.py` 此前不知道存在这条隐式重置，残留上一步的表达式，
直到某次 load 的实际快照值与残留字节不符才被动造新叶子——这就是
`0x40bee2c8: 76`、`0x40bee350: 38` 等大量重复 x25 前沿叶子的直接原因。

### 切片器三项新修复与迭代
1. `SnapshotSync`：在每个 step 边界按 A/B `steps.bin` 校正字节级别名表，
   丢弃与设备不一致的残留表达式；`mem_byte` 扩展为 `(expr, off, ba, bb)`，
   `mem_load` 同时校验 A/B 字节值。
2. `combine` 路径混合常量字节符号化：单字节覆盖 x25 槽后，若常量字节
   A/B 不同，不能再硬编码 A 样本值，必须建符号字节叶子。
3. 已计算值复用 `value_index`：`(val_a, val_b)` 已由更早污点节点算出时复用
   该节点，避免快照对齐把白盒状态链断成重复叶子。

迭代结果（`--max-nodes 250000 --max-records 22300500`）：
| 版本 | 快照同步 | 混合字节修复 | 全量叶子 | 输出切片 | A/B 12 字符 |
|---|---|---|---|---|---|
| full10 | 否 | 否 | 519 | 380 节点 / 6 前沿 | 12/12, 12/12 |
| full11 | 是 | 否 | 41 | 30129 节点 / 28 前沿（含摘要输入 ASCII） | 12/12, 6/12 |
| full12 | 是 | 是 | 1885 | 34603 节点 / 1819 前沿 | 12/12, 12/12 |
| full13 | 否 | 是 | 520 | **380 节点 / 6 前沿** | **12/12, 12/12** |
| full14 | 是 | 是 + 值复用 | 1831 | 34603 节点 / 1819 前沿 | 12/12, 12/12 |

**最优紧凑候选：`full13`**（`target/avmp-symbolic-slice-full13.nodes.json` +
`target/xsign-slice-eval-full13.json` + `target/xsign-prog-full13.json`）：
A/B 12/12、TBL 12/12，全量 trace 误差从数千降到每侧约 234 条且两侧对称；
输出切片仍为 380 节点、6 个 x25 前沿状态字。

### 设备真值反向归约与解释器分歧边界
新增 `tools/avmp_frontier_reduce.py`：一次性构建设备 A/B trace 写索引
`target/avmp-device-write-index.pkl`（`reg_keys=36808`、`mem_keys=10332`），
再以 O(log n) 反向追踪 6 个前沿字。

- `reg` 模式（含 GPR `w`）：探索 7155 节点，终止于 170 个 `no_reg_def` /
  `no_store` / `max_depth` 叶，`digest_leaves=0`。
- `mem` 模式（仅用设备内存真值 `l`/`s` + x25 快照）：探索 2708 节点，
  仅 1 个 `no_store` 叶，但终止于 66 个 `str x16, [x25, x1]`（源寄存器由
  更早 GPR 快照携带，无同值 8B x25 store），`digest_leaves=0`。
- **关键诊断**：逐 step 对比 `steps.bin` 的 GPR 快照与离线 trace 的 `w` 重放，
  56001 步中有 **55471 步 GPR 分歧**（148322 个寄存器次）。根因是
  `avmp_guided_replay.py` 每步从设备快照重置 GPR 并用 `expected_next` 引导
  修正 `x21`，因此 trace 的 `w` 是离线重放值而不是设备真值；反向归约不能
  依赖 `w`，必须完全建立在设备内存快照 + `l`/`s` 之上。
- 另证：`full11` 输出切片前沿已经出现摘要输入 ASCII 叶子
  （`0x31393939`/`0x64373165` 及 `0xbffff330..348` 的 `md5(data)` 片段），
  说明白盒状态链确实消费 `a1 || appended`；但把 6 个 x25 状态字完整、紧凑地
  归约到摘要输入字节尚未完成。

### 当前边界
`target/xsign-prog-full13.json` 仍为 `signature_ready=false`；未接
`pure_xsign_generator.py`，未做网关验签；风控期未发包、未发短信。

## 快照 GPR 对齐与纯服务端 PROG 闭环（full16，本轮）

### 设备真值对齐
新增 `tools/avmp_trace_gpr_align.py`：以 `steps.bin` 每步 `GPR(31*8)+SP(8)`
（`GPR_OFF=0x2040`，`STEP_REC=20800`）为权威，校正离线指令 trace 的 `w`
写记录，并补出 dispatch tail 跳板造成的 GPR 变化：

```text
[ALIGN] A in=22305004 out=22360120 steps=56001 div_steps=55472 div_regs=148510
          patched_last_w=23152 synthetic_regs=125358 assert_fail=0
[ALIGN] B in=22305004 out=22360120 steps=56001 div_steps=55472 div_regs=148510
          patched_last_w=23152 synthetic_regs=125358 assert_fail=0
```

对齐后的 `target/avmp-miku-full-{A,B}/insn-trace-aligned.jsonl` 可作为设备真值
直接用于符号归约。

### full15 / full16：6 个前沿字全部归约到摘要输入
`tools/avmp_symbolic_slice.py` 新增 `digest_info()` / `digest_label()`，
按 8→1 字节尝试在 `a1 || appended` 中定位同偏移 A/B ASCII 字节片段
（8B load 常见低 4B 落在摘要输入、高 4B 为尾零），并把 `digest_offset` /
`digest_size` 写入符号叶。

- `target/avmp-symbolic-slice-full15.json`：records=22360120、align_errors=0、
  nodes=39393、sym=78；输出切片 28140 节点，20 个 sym 叶 =
  **8 个摘要输入 ASCII 4B 字 + 12 个 TBL 查表叶**。`target/xsign-slice-eval-full15.json`
  A/B 12/12、TBL 12/12。此前 6 个 x25 前沿状态字全部归约到摘要输入
  `a1` 偏移 36..67 的 `md5(data)` 32 个 ASCII 字符。
- `target/avmp-symbolic-slice-full16.json` 增加 `digest[off:4]` 标注；
  `target/xsign-prog-full16.json` 抽取 28134 步直线 PROG、`unsupported=0`、
  9 个 `in` 节点全部落在 `md5(data)` ASCII 区（36/39/40/44/48/52/56/60/64），
  12 个 `memld` 从 `signtab.bin` 的 base64 字母表取字符，A/B 12/12 精确匹配。

### 纯服务端 x-sign 生成器闭环
修复 `tools/avmp_prog_extract.py` / `tools/pure_xsign_generator.py`：
- 补齐 `extract` / `combine` 与 W/X 32/64 位宽度（防止 32 位截断与移位模数错）；
- `eval_step` 支持 `inp` / `width` 与 `input_mode=digest_input`，
  `transform()` 统一委托单一求值器；
- `digest_input` 模式下 c434 由 PROG 内部的白盒 MD5 链算出，不再把
  `0x40cbdafc` 的 c434 store 当作外部输入。

端到端命令与结果（无 unidbg、无现场桥、仅 PROG+TBL+XTMPL）：

```bash
python tools/pure_xsign_generator.py --sample target/avmp-dump-full-A/sign-input.json \
  --prog target/xsign-prog-full16.json
# [PXSIGN] x-sign=azYBCM007xAAuY7bi4xYrn1fdel++Y7Zi94c7zlHQfDYvgj6iGy7jLpuHY85+zi6ydqZ3Pm+qD29Y4qdLZO61ddl2AmO0A55vvmO2Y
# [PXSIGN] match=1
python tools/pure_xsign_generator.py --sample target/avmp-dump-full-B/sign-input.json \
  --prog target/xsign-prog-full16.json
# [PXSIGN] x-sign=azYBCM007xAAuY7Q/1Uk6Nvynvy++Y7Zi94c7zlHQfDYvgj6iGy7jLpuHY85+zi6ydqZ3Pm+qD29Y4qdLZO61ddl2AmO0A55vvmO2Y
# [PXSIGN] match=1
```

`python tools/pure_xsign_generator.py --validate-prog --prog target/xsign-prog-full16.json`
返回 `ok=true, prog_nodes=28134, out_entries=12, xtmpl_len=102, errors=[]`。

### 适用范围与诚实边界
- 这是**常量折叠后的专用 PROG**：固定 `a1` 静态前缀/后缀（含 `t`、
  utdid/deviceId 等）、固定 `x-mini-wua`/`x-sgext`/`signtab.bin` 时，
  把 `md5(data)` 32 个 ASCII 字符 → 12 个动态 sign 字符写成 28134 步
  直线程序；其余 90 个字符由 XTMPL 给出。
- `t`、mini-wua、sgext 或设备态改变时，需要按同样流程重新提取对应静态态的
  PROG/XTMPL，或做覆盖全摘要输入的更大规模符号化；当前尚未对未见过
  的 `md5(data)` 或不同静态态做跨样本验证。
- 尚未做网关验签；风控期未发包、未发短信。

### 第三样本泛化验证尝试（未闭环，边界记录）
为验证 PROG 不是 A/B 两点拟合，在 `SgAvmpDumpProbe#abDump` 增加可选
`sg.avmp.ab.dataC/outC`，导出同一 JVM 下 A/B/C 三个不同 `md5(data)`
（A=`99914b93...`、B=`e17d0ee9...`、C=`564a63ec...`），静态 a1 前缀/后缀、
mini-wua、sgext 完全一致，x-sign 差异严格在 `[15..26]`。

- 新静态态 `x-sgext` 长 420B（full 为 400B），AVMP dispatch 时间线显著拉长。
- 连续窗口 `[110000,166000]`、`[110000,185000]`、`[110000,205000]` 的完整
  A/B 指令 trace 均只捕获到 78 个 8B x25 差异 store（step 8265..24554），
  **没有出现 1B 动态 sign 字符写入**；说明该静态态的 sign 输出 AVMP 调用
  晚于 dispatch 205000，需要更靠后的窗口才能提取其 PROG。
- 因此 `xsign-prog-full16.json` 的 A/B 闭环成立，但尚未在第三个未见过的
  `md5(data)` 上完成跨样本泛化验证；这不是否定结论，而是窗口定位问题。

### 当前结论
`target/xsign-prog-full16.json` + `target/avmp-dump-full-A/signtab.bin`
构成当前首个 `signature_ready=true` 的**纯服务端常量折叠 PROG**：
无需 unidbg、无需现场桥、无需固定 TLV，仅由 `a1 || appended`（摘要输入）
与 512B TBL 在 A/B 上精确复现完整 102 字符 x-sign（`match=1`）。
范围限定于该静态态；跨静态态/跨 `t`/跨 mini/sgext 与网关验签仍待完成。
风控期未发包、未发短信。

### 续：live APPENDED 根因定位与冻结常量方案（2026-12-23）
- `/api/login/smssend-sign-probe` 与 `target/avmp-dump-live-A/sign-input.json` 对照：
  - `x-mini-wua` 已完全一致（88B，`a+QS9nQiofYsL7mV0YH9eyTutwQZjwfc7AHskT2fiqwniQVqmKr46IvF1EzUj+Sff3UCWSZa2pCaWtptml4gcR1Gdu18X4MOf/Qs=`）；
  - `x-sgext` 同为 `count=0x13`、`pre12=c64ff695c17a27016ab9b7ee`（REAL），但 XOR key 与 body 完全不同：
    live-A `key=(0x2e,0x34)`，服务端实时 `key=(0x75,0x77)`，body 明文为动态 TLV 残差。
- 关键结论：x-sign 的**静态 90 字符也依赖 c434（即依赖完整 appended）**，不只是 12 个动态字符。
  实测 `fresh` PROG 对 `probe-T` 的 `appended` 逐字符一致，但对 `live-A` 有 89/102 字符不同；
  因此仅冻结 `mini-wua` 不够，必须让 `x-sgext` 与 PROG 提取现场逐字节同源。
- 按看雪 292631 离线模型（`APPENDED` 为同一次 trace 的设备指纹常量）：
  1. `SignerRouter` 新增 `login.x-sgext` / `-Dsg.x-sgext` 冻结常量，覆盖 prog 后端发出的并与 PROG 摘要共用；
  2. `LoginService.diagnostics()` 暴露 `sgextFrozen`，`probeSmssendSign` 暴露 `x-mini-wua`/`x-sgext`；
  3. 从 `target/avmp-dump-live-{A,B}` 重跑 convert→replay→GPR 对齐→符号切片→PROG 抽取，
     生成 `target/xsign-prog-live.json`，服务端启动参数同时冻结 `login.mini-wua`、`login.x-sgext`、`login.fixed-time-sec`。
- 校验脚本 `tools/verify_live_prog.py`：核对 live A/B 的 x-sign 闭环与服务端 `appended` 冻结一致性，并输出启动参数。

### 续：A/B 碰撞定位与三路符号切片（2026-12-23）
- 同 JVM 同 `APPENDED` 的 `target/live-chk-{A,B,C}` 证明：`steps.bin` 中存在 26 个
  `A==B != C` 的步（首次 step 4886/4887/4888/4889/18288），`target/xsign-prog-chk.json`
  A/B 13/13 但对 C 13/13 动态字符全错 → 根因是二路切片把 A/B 碰撞值误折叠为常量。
- 新增 `tools/avmp_symbolic_slice3.py`：三路值流同步传播，仅 `va==vb==vc` 才折叠常量；
  字节别名表同时记录三路字节值，摘要输入叶要求三路同偏移匹配。
- `tools/avmp_prog_extract.py` 扩展 `--sample-c` / `vals` 三元组、`c434_slice_index`
  三元组索引与三路输出闭环；二路回归 `target/xsign-prog-chk-refactor.json` 与旧结果完全一致。
- `target/xsign-prog-chk3.json`：28342 节点、0 不支持指令、A/B/C 13/13、`signature_ready=true`；
  `target/xsign-prog-quad4.json` 与 `target/xsign-prog-f9660.json` 同样三路闭环。
- `XsignProgSignerTest` 更新为三套三路资产共 9 样本，JUnitCore 直接运行 `OK (3 tests)`。

### 四样本严格泛化边界（quad4 A/B/C/D）
- `SgAvmpDumpProbe#abDump` 增加 `sg.avmp.ab.dataD/outD` 第 4 样本支持；
  同 JVM 导出 `target/quad4-{A,B,C,D}`（APPENDED 逐字节一致）。
- 由 A/B/C 抽出的 `target/xsign-prog-quad4.json` 在 A/B/C 13/13，但在未见 D 上 12/13 动态字符不匹配。
  说明三路切片仍存在 `A==B==C != D` 的残余碰撞；要得到对任意 `md5(data)` 通用
  的单一 PROG，需要从采样差分折叠转向完整的符号表达式传播（不依赖样本碰撞判定）。

### 冻结 APPENDED、时效与确定性 WUA
- `target/replay-native-t9200.json`：T=1798009200 的原生 bundle 直发返回 419（未报 ILLEGAL_SIGN），
  而冻结旧 t=1798002060 的 APPENDED 配新 t=1798009200 返回 `FAIL_SYS_ILEGEL_SIGN`，
  证明冻结设备指纹的 `x-sgext` 与请求 `t` 必须同源。
- `target/sms-f9660-direct-1.json`：T=1798009660 同源三路 PROG + 冻结 APPENDED 直发返回
  `FAIL_SYS_REQUEST_EXPIRED`（未报 ILLEGAL_SIGN），说明签名阶段已被越过但已过时效窗。
- 服务端 WUA 每次调用随机导致 `data`/`md5(data)` 变化；新增 `--login.wua-source=none`
  后 `/api/login/smssend-sign-probe` 两次调用 `data` 与 `x-sign` 逐字节一致
  （`target/det-probe1/2.json`，T=1798016500）。
- 正在执行 `tools/run_finalT_prog.sh`：T=1798016500 同态 A/B/C 三路 PROG，
  C 与服务端确定性 `data` 逐字节一致，待时间窗到达后以冻结 APPENDED + PROG 直发验收。

## 续：真机全新参数发码 + 44 头 H3 有效验收 + 文章口径代码修复（2026-12-23 17:16）
- 真机 `tools/native_send_sms.py [REDACTED_PHONE]` 全新参数发码 `SUCCESS + smsSid=[REDACTED_SMS_SID]`。
- 验收通道纠偏：网关验签前置要求真机 44 头 + HTTP/3(XQUIC)。新建 `tools/h3_capture_and_verify.py`，
  同通道 A 基线（真机当次全新签名）`SUCCESS/SUCCESS`；HTTP/1.1 + ~28 头重放连真机原始 bundle 都 ILEGEL，
  故此前 `sms-finalT-direct-1.json`、`replay-finalT-native-bundle.json`、`replay-real-fresh-bundle.json`
  的 ILEGAL 均属无效诊断，不能作为 PROG 或原生 bundle 的否定证据。
- 在有效 44 头 H3 通道下，全新 unidbg 四头（REAL pre12 / count=0x13、0x14 / UMID）仍 ILEGEL。
  结构差：真机 x-sgext count=0x14 body≈777B、x-mini-wua 261B；unidbg body 283~307B、mini-wua 101B。
  `sg.calllog=true` 显示 70102 期仅 DeviceInfo cmd122/123、MISS=0，需继续补 SG native 设备字段采集路径。
- 按看雪 292631 截图口径修复三处代码缺陷：
  1) `XsignProgSigner.sign(a1, mini, sgext, t)` 校验 `expected_appended_sha256`（APPENDED 决定 c434/静态 90 字符）、
     `expected_t`（x-sgext 内时间戳与 a1 的 t 同源）、`input_len`；`SignerRouter.prog` 传入 t；
  2) `tools/avmp_prog_extract.py` 自动把同源约束写入新 PROG 资产，四套三路资产已补 `expected_*`；
  3) `TaobaoJni` cmd14 分辨率修正为真机 `1080x2210`（x-sgext 分辨率字段），profile 同步。
  验证：`XsignProgSignerTest` OK (4 tests)，重打包后 `/api/login/prog-probe` `health=OK`。

## 续：真机 70102 直产 261B mini-wua 的现场定位与采集链修复（2026-12-23 18:00）

- 真机 `sign70102` 直调产出 `x-mini-wua=261B`、`x-sgext=976B`，与 `buildParamsOut` 同构；unidbg 同版本 SO（6.8.260901，SHA256 一致）产 `101B` / `420B`，证明差异在 70102 native 内部。
- 按看雪 274616 定位长 wua 来源：`SG_INNER_DATA` → `SGSAFETOKEN_IN` 二级解密 → `sdfsd-0/eeid`（`M1g` 开头）→ 短 wua + eeid = 长 wua；二级 key 含型号与文件 inode。
- 新增 `config/real-sglib-inodes.json`（真机 18 个 SG 文件 inode）与 `config/real-build.prop`（208 行真机属性），`SecurityGuardEngine` 落地 `InodeSimpleFileIO` 保真 `fstat.st_ino` 与真机 `/system/build.prop` 优先映射。
- `SgInnerMemScan` 证明 unidbg 解出的 `SG_INNER_DATA` JSON 是自行重建态（`M1g` 零命中），未消费真机 `SGSAFETOKEN_IN`；挂载真机 rootfs + inode 保真后仍 `miniLen=101 / body=284`。
- 详细证据表与阴性结果见 `docs/XSGEXT_ANALYSIS.md` 续六十。纯服务端网关验收仍未通过。

### 续：SGSAFETOKEN_IN 消费现场与二级 key 构造定位（2026-12-23 19:30）
- 修正 `SgTokenKeyHunt3` / `InodeSimpleFileIO` 的 ARM64 寄存器索引（X30=2、SP=4、PC=260），并把 ReadHook 前移到全新 emulator 首次 sign 前。
- 取证：unidbg 把真机 `SG_INNER_DATA_AVMP` 2284 B 读入 `0x40650000` 并 memcpy 到 `0x40c6f400`，`f/JVM8EUx7...` base64 body 在此期间被 9698 次 4B 读取（PC `so+0x18d6a0/0x17c760/0x17eac8`，LR `so+0x1867e4`），随后经 `so+0x18f774: bl so+0x174d1c` 进入 AVMP VM（一次 sign 236 次调用）。
- 阴性结果：`fstat` 调用点 `so+0x14563c` 只检查成功、不读 `st_ino`；`getuid`/`snprintf`/`sprintf` PLT 0 命中；`ro.product.model=[REDACTED]` 已注入但 guest 内存 0 命中；VM 返回瞬间扫内存无 `xxxxx-型号-com.taobao.taobao-inode` 明文；离线 16200 组二级 key 候选（含 uid 10178）0 命中。
- 结论：unidbg 已进入真机 `SGSAFETOKEN_IN` 解密流程，但当前版本二级 key 已不是 2022 年文章中的简单字符串拼接；纯服务端 44 头 H3 验收仍未通过。详见 `docs/XSGEXT_ANALYSIS.md` 续六十一。

### 续：二级解密 PROG 与 VM 程序还原（2026-12-23 19:25）
- 结构纠正：unidbg 已成功解出 `SG_INNER_DATA_AVMP → SGSAFETOKEN_IN → {"stid45-0"/"sdfsd-0":"009&2d0916bf..."}`；真机同格式 JSON 中 `sdfsd-0` 已被消费为 `M1g` eeid，unidbg 仍保留密文，故缺口收敛到 `009&2d0916bf... → eeid` 这级解密。
- 偏移纠正：`so+0x18f774: bl #0x170d1c`（此前 0x174d1c 为 0x4000 误算）；`so+0x1867e4` 为 dispatch tail。
- 新增可独立运行的二级解密 VM 直线 PROG：`target/l2-decrypt-prog.json`（`tools/l2_decrypt_prog.py`，2501 步 / 158711 条指令 / 1991 handler，离线重放 2501/2501 全对齐）。
- 详见 `docs/XSGEXT_ANALYSIS.md` 续六十三。纯服务端网关验收仍未通过。

## PROG 留出审计工具与 2026-12-25 结果

新增 `tools/xsign/prog_holdout_audit.py`：把任意 PROG 资产放进 `target/*/sign-input.json` 全样本集做留出验证，统计 OUT 声明的动态位命中数，并标注样本是否与资产同静态态（`expected_t` / `expected_appended_sha256`）。

```bash
python tools/xsign/prog_holdout_audit.py --prog target/xsign-prog-c434-finalT.json --out target/prog-holdout-c434-finalT.json
python tools/xsign/prog_holdout_audit.py --prog target/xsign-prog-quad4.json     --out target/prog-holdout-quad4.json
```

结果：

| 资产 | 模式 / 节点 | 同静态态 | 跨静态态 | 失配样本 |
|---|---|---|---|---|
| `xsign-prog-c434-finalT.json` | c434 / 8558 | 3/3（finalT A/B/C 13/13） | **0/10** | quad4-D 等 10 个样本动态 13 位全错 |
| `xsign-prog-quad4.json` | digest_input / 28346 | 3/4 | **0/9** | quad4-D `1/13`：index 15,16,18..27 失配 |

资产横向核对：六份 PROG（full16 / finalT / chk3 / f9660 / quad4 / c434-finalT）的 `TBL` 完全相同（768B，sha256 `ee30a29244…`，base `0x41fd4000`），差异只在 `XTMPL` 与 PROG 本体。因此 `c434-finalT` 在别的静态态 0/13 不是查表差异，而是 PROG 把 `A==B==C` 的中间量与分支折叠成了 finalT 现场常量——**13 个动态字符并非 c434 的纯函数，仍耦合抽取现场白盒运行态**。

修正此前表述（§11/续：“这些动态字符现在真正是 c434 的纯函数”）：只在同一静态态的 A/B/C 内成立；跨静态态不成立。要泛化必须做完整符号表达式传播（把静态态也作为显式输入）或恢复 AVMP trace 做多路切片；现有 dump/trace（`target/avmp-miku*`、`target/avmp-symbolic-slice*`、`target/xsign-prog-*` 以外的中间件）已被 `mvn clean` 清理，需按 `avmp_guided_replay.py` / `avmp_symbolic_slice3.py` 流程重采后才能重抽。

## 2026-12-25 AVMP dump 探针重写（Stage 1 完成）

原 `SgAvmpDumpProbe` 与 `tools/avmp_ref/` 已随清理丢失，本轮重写第一阶段探针 `src/test/java/com/taobao/search/sign/AvmpDumpProbe.java`（纯本地，不发包、不发短信）：

- `SecurityGuardEngine` 增加只读访问器 `emulator()` / `module()` 供探针挂钩。
- 在 `so+0x1867e4`（outer tail）与 `so+0x187608`（inner tail）各挂一个 CodeHook；每命中一步记录 `fid = u16(x21+0x10)`、`handler = *(u64*)(x23+8*fid)`、x21/x23/x25/x27/sp、x0..x30 到 `seq.jsonl`。
- 支持捕获窗口 `-Dsg.avmp.start` / `-Dsg.avmp.max` 与逐步快照 `-Dsg.avmp.snap=true`：`steps.bin` 定长 12800B/步（x25 0x1000 + x27 0x1000 + x21 0x100 + GPR31*8 + sp8 + stack(sp-0x400) 0x1000），按页边界读取未映射补零。
- `meta.json` 记录 moduleBase(0x40004000) / moduleSize / 两侧命中数 / 布局。

冒烟验证（纯服务端 smssend 数据）：

```bash
java -cp "target/test-classes;target/classes;$(cat target/cp.txt)"   -Dexport.profile=config/pure-server-device.json -Dexport.data=target/pure-server-data-sim.json   -Dsg.avmp.start=100 -Dsg.avmp.max=5 -Dsg.avmp.snap=true -Dsg.avmp.out=target/avmp-dump2-snap   com.taobao.search.sign.AvmpDumpProbe
```

- 实测一次完整 70102 的 tail 命中约 124 万~189 万次（每次运行随线程调度波动），`signMs≈17~32s`；窗口 100..104 成功落盘 `seq.jsonl`(5 步，31 GPR) + `steps.bin`(64000B=5×12800) + `meta.json`。
- 样例 step0: `tail=0x1867e4 fid=539 handler=0x4017e1f4 x21=0x40c56db0`；handler 落在模块代码段（rel≈0x17a1f4），与历史 trace 的 handler 地址区间一致。

**下一步（Stage 2）**：写新 converter 与本机 Unicorn(Python 2.1.4) 离线 VM 重放 handler（替代丢失的 `tools/avmp_ref`），按 `seq/steps` 还原并输出指令级 trace；随后接 `tools/xsign/avmp_symbolic_slice3.py` 做完整符号传播。

## 2026-12-25 续：Stage 2 离线重放 60/60 全对齐（研究物移入 research/）

- 探针 `AvmpDumpProbe.java` 与重放器 `avmp2_replay.py` 已移入 gitignored 的 `research/src|tools/`（`research/README.md` 有复现命令），不再留在 `src/test`、`tools/xsign`，不会被误提交；`mvn test-compile` 仍通过。
- **根因（step 53 失步）**：SVC 页里的被调入口不全是 `svc #imm; ret`，还有 `Arm64Hook` 生成的包装函数（压栈、sp-0x10、`svc` 后读栈跳转）。旧重放在 `stub+4` 硬写 `ret` 直接回 LR，漏了包装函数收尾的 `add sp,#0x10`，sp 偏低 0x10 导致后续 epilogue 读错栈槽。
- **修复**：探针在 `svc #imm` 处挂 pending，下一条指令（`stub+4`，即 Java `Svc.handle`/`Arm64Hook.handle` 返回后）记录 `pgpr`（x0..x30）、`psp`、`ptpidr`、栈窗 `pstackBase/pstack`（sp 上下 0x100B）、`ret` 到 `svc.jsonl`；重放命中 SVC 时整份移植该现场，再让包装代码自然执行。同时回放 `syscalls.jsonl` 的真实 mmap/munmap/gettimeofday/clock_gettime 结果、`seq.jsonl` 的 tpidr，并比对 steps.bin 四窗（x25/x27/x21/stack）。
- **验收**（`research/avmp-dump2-w1`，`research/replay-w1.log`）：`SUMMARY hits=60/60 bad_fid=0 bad_handler=0 bad_gpr_steps=0 bad_sp=0 bad_x21=0 win_bad(x25,x27,x21,stack)=[0, 0, 0, 0]`。
- **Stage 3 画像**（`research/w1-profile.json`）：60 步共 281,814 基本块 / 估算 1,661,277 指令；step 0..52 合计约 7.4 万条，**step 53 单步 157.5 万条（95%）**，热点块 `0x40171a58` 执行 212,011 次（惰性符号绑定循环）；逐指令 Python trace 覆盖该步不可行（2 分钟 237MB 仍未走出 step 53）。Stage 3 需选真正跑 VM 指令（x25 窗口读写）的区段做符号传播。
- **Stage 3 起步（A/B 差分）**：`research/tools/avmp2_diff.py` 对同 `t=1798177753`、仅改 `data` 手机号的 A/B dump 逐 step 比对：60 步 `seq` 与 x25/x27/x21 窗口全同，仅 stack 窗固定 2~4 字节残留差异；同输入重跑亦逐字节一致（固定时钟/随机源生效）。结论：0..59 为输入无关的 AVMP 启动/惰性绑定段；Stage 3 需改从真正执行 VM opcode 且依赖请求数据的后段窗口切入（探针 memDump 触发点由 `n==0` 放宽到首记录步）。

## 2026-12-25 续二：固定 pid 确定性、三路 1500 步重放与 s3p c434 PROG

- **确定性**：`getpid`(syscall 172) 被 AVMP 运行态吸收为熵 → 新增 `-Dsg.fixed.pid=<n>` 固定返回；配 `-Dsg.thread.dispatcher=false` 后同输入两次运行 `seq.jsonl`/`steps.bin` md5 一致（`tmp-det-A2` vs `avmp-s3p-A`）。
- **重放补齐**：post-callback `svc #0`（`x8==0 && x16==0x8888`）按 `svc_regctx[svc]` 恢复 x29/x30 并推进 syscall 流水；syscall/Svc handler 内存副作用以 `mw`/`rm` 记录（含 `swi!=0` 的 GetStringUTFChars 新缓冲），重放 `apply_mw` + `ensure_mapped` 回放。
- A/B/C（pid=2008、t=1798177753、start=1156500、max=1500，仅 data 手机号不同）重放全部 1500/1500、四窗 0 偏差；A/B 差分仅 12 步（首 1088），差异点 `win.x25[0x10..0x1b]` = c434 的 word1。
- `avmp2_replay.py --rec-trace` 输出 `{step,pc,m,o,w,l,s}` 指令 trace（延迟一行 flush 求寄存器写差、mem hook 记 l/s、store 值回读内存）；探针 `-Dsg.avmp.signinput` 落 `sign-input.json`（a1/appended/c434/x-sign 等），重跑 A 的 seq/steps md5 与采集一致。
- 全窗口三路 trace 各 1,713,098 行（跳过 100..199 的 336 万条惰性绑定）；`avmp_symbolic_slice3.py`：align_errors=0、nodes=13,596、18 叶、nonce_candidates=2。
- 唯一卡点是 13 个输出字符来自 `0x42054098` 的 base64 字母表查表（带 `addr_expr`）。把 sign 表(512B@0x41fd4000) 与字母表(64B@0x42054098) 合成 `research/signtab-padded.bin`（524,504B）后，`avmp_prog_extract.py --input-mode c434` 得 `research/s3p-prog-c434.json`：10,137 步、unsupported=0、A/B/C 各 13/13。
- 留出审计（13 个 `target/*/sign-input.json`）：`same_static=0/0`、`cross_static=0/13`，`verdict=bounded_to_static_state_sample_folded`。结论：同静态态 A/B/C 内闭环，但静态态相关中间量仍被折叠；下一步采「静态态不同」的三路样本做多路切片，显式化运行时种子输入。

## 2026-12-25 续三：切片器 STORE 污点修复、c434 PROG v2 与跨静态态边界（umt/ttid）

- **初版 c434 PROG 留出失败**：补采同 `t=1798177753` 的 D/E/F 后，`research/s3p-prog-c434.json`（10,137 步）仅 A/B/C 13/13，D 1/13、E 0/13、F 1/13。重放 E dump 确认 1500 步对齐且 pc 序列与 A 全同（`dpc=0`）→ 非控制流分叉、非提取误差。
- **根因（`avmp_symbolic_slice3.py` STORE_OPS）**：三路值相等就提前 `mem_store(addr,size,None,vals)` 丢弃源寄存器表达式。A/B/C 的进位位 `lsr w7,w11,31`(0x4018ed00) 恰为 1,1,1 被折常量；E 为 1,1,0 才保留。修复：`src in reg_expr` 时无论三路值是否相同都建 `mem` 节点承载表达式；否则值不等建叶、值相等才记常量。
- **v2 资产**：全窗重切 `research/s3p-full-slice-v2.json`（1,713,098 条、align_errors=0、28,118 节点、18 叶）；抽取 `research/s3p-prog-c434-v2.json` **12,979 步**、unsupported=0、输入仍为 c434 四 words、A/B/C 13/13。
- **留出复验**（`research/s3p-prog-c434-v2-audit.json`）：A–H、J 共 9/10 样本 `transform` 完整 102 字符一致（动态 13 位 13/13），覆盖不同 data、不同 t（F、H）及 utdid/deviceId 微调（J）；K（`config/simulated-device.json`）0/13。
- **边界隔离**（`research/s3p-prog-c434-v2-boundary.json`）：P1 改 umt → 0/13；P2 改 ttid/appVersion → 0/13；P3 改 apdId → 13/13；P4 改 regid+sdkSessionTraceID → 13/13。K 切片 `research/s3p-slice-ABK.json` 输出锥新增 `0x40cfcce8..0x40cfcd0c` 36B 常量区（A/B 同、K 异，1080 步前写入）与 6 个堆指针叶。结论：x-sign 白盒变换 = f(c434, 静态态密钥(umt、ttid/appVersion 等派生))，v2 把该密钥折叠为常量；同 profile 家族下 c434 模式已可泛化（9/10）。
- **下一步**：多设备静态态样本（同 profile 三路 + 异构 profile 三路）做多路切片，将 36B 静态密钥显式化为额外输入，或直接定位其由 profile 字段派生的算法；产出跨静态态 PROG 后回填 `pure_xsign_generator.transform`。

## 2026-12-25 续四：跨静态态 PROG（`c434_state40`，14/14 全字符通过）

- **切片器三路写记录修复（`tools/xsign/avmp_symbolic_slice3.py`）**：Unicorn CodeHook 仅在写寄存器值变化时记 `w`，三路 trace 某一路会缺条目（全 trace 685,040 条中 244 条长度不一致）；旧代码 `writes[s][0][2] if writes[s] else 0` 将缺失路径误判为 0（`orr x7,x19,x15` 期望 `0xa` 得 `0x0`）。新增 `write_val/write_vals`：缺失路径沿用目的寄存器旧值 `reg_val[d]`；目的寄存器集合取三路 `w` 并集 ∪ `reg_index(insn)`；LOAD 按 `[` 前全部目的寄存器逐个取值（`ldp` 两元素）；`eval_step("extract")` 先 `& MASK64` 再截位段（修 32 位 load 高位字节错成 0）；`b.` 条件分支只做跳过。重切 ABK（K 取 1080 步 trace）：`records=685040 align_errors=0 nodes=76833 tainted=76833 sym=154 nonce_candidates=19` → `research/s3p-slice-ABK-v2.json`。
- **40B 静态态块与 9 敏感 word**：K 相对 A/B 的输出锥新增 `0x40cfcce8..0x40cfcd0c` 40B 区，其中偏移 0,4,8,12,16,20,24,32,36 共 9 个 word 敏感，偏移 28 恒为 `0x344a44a0` 不敏感。`research/tools/state_prog_probe.py` 以 `地址#旧值` 区分同地址多次 load，敏感度隔离：非敏感叶置 0 仍可复现、只留 9 个敏感 state 叶三路 A/B/K 输出仍全对（`JBlfOlV6LZyR9` / `BchH8weqqjq8d` / `Mr3ebrD7v8CE9`）。
- **显式状态输入 PROG**：`research/tools/build_state_prog.py` 从 `s3p-slice-ABK-v2.nodes.json` 13 个输出节点求 cone，按叶来源分类（c434 `cidx`→`in`；TBL 范围 `addr_expr`→`memld`；状态区 9 敏感偏移→`state` 操作数；偏移 28 及非状态叶→`orr [0,0]`），裁剪 17,108→**17,089 步**，产出 `research/s3p-prog-c434-state40.json`（`input_mode=c434_state40`，含 `payload_template`、`payload_mask=5d4a`、`device_blob_prefix=9236b79e`、`device_blob_pad_nibble=d`、`state_len=40`、`state_input_slots`、`xtmpl`/`tbl`/`tbl_base`/`out`）。
- **device_blob 公式（4 组静态态组合精确成立）**：`payload[26:70] = 9236b79e + state.hex()[1:] + 'd'`；76B normalized payload 布局 `[0:8] 6b360108cd34ef10 / [9] ba / [10] 00 / [11:21] nonce / [22:26] 00000507 / [26:70] device_blob / [70:72] 88d0 / [72:74] counter / [74:76] mask`。`pure_xsign_generator.py` 增加 `state_to_device_blob` 与 `input_mode=c434_state40` 分支（模板替换 device_blob → `apply_mask` → `encode_payload` → `out` 覆盖 13 个动态字符，x-sign 下标 15..27），并补 `mov/umulh/madd/msub/rbit/clz/rev/state` 等 PROG op 与 `transform(state=...)`。
- **留出审计（14 样本）**：`research/s3p-state-map.json` 记录 14 样本 40B 状态块（baseline A–J/p3/p4；K=KK；P1=KA（umt 变）；P2=AK（ttid/appVersion 变））。命令
  ```bash
  python tools/xsign/prog_holdout_audit.py --prog research/s3p-prog-c434-state40.json \
    --samples "research/sign-input-*.json" --state-map research/s3p-state-map.json \
    --require-full --out research/s3p-prog-c434-state40-audit.json
  # [AUDIT] same_static=14/14 cross_static=0/0 verdict=generalizes（每组 FULL 102/102）
  ```
  P1/P2 由 `AvmpDumpProbe` 重跑（`-Dsg.avmp.watch=0x40cfcce8:36/40`、`-Dsg.fixed.pid=2008`、`-Dsg.thread.dispatcher=false`、`-Dsg.avmp.signinput`），`x-sign` 与既有 `sign-input-probe-p*.json` 一致，`tmp-watch40-p{1,2}/watches.jsonl` 累加写重建 40B 块。
- **CLI**：`python tools/xsign/pure_xsign_generator.py --sample <样本> --prog research/s3p-prog-c434-state40.json --state research/s3p-state-map.json`（`--state` 支持直接 hex / hex 文件 / 样本名映射 JSON），14 样本全部 `match=1`。
- **40B 状态块派生**：已于后续「续五」闭环，见下文；`research/` 研究物继续 gitignore 不提交。

## 2026-12-25 续五：40B 静态态块派生公式闭环（profile → state，14/14）

- **trace 定位**：`research/s3p-full-trace-A.jsonl` 中 step 1069 是 40B 状态块写出口（`0x40cfcce8..0x40cfcd0c`），主要写入 `0x4018001c str w16,[x2,x5]`（line 1019646，`s=[[1087360268,4,26949]]`）与 `0x17fd08 str w1,[x19,x6]`；源缓冲 `0x40cfdb00..0x40cfdb33` 由 step 878/970/976/1064 构造，逐字节取最后一次写即可重建 40B 块。最终 dump 中该地址是指针/残留值，必须结合 trace 与离线重放取瞬时态。
- **离线重放证据**（`research/tools/avmp2_replay.py`，`hits/... bad_fid=0 bad_handler=0 bad_gpr_steps=0 bad_sp=0 bad_x21=0`）：
  - `--steps 963 --read-mem 0x40872f40:16` → `31302e36392e305e5e5e000000000000` = `"10.69.0^^^\0..."`，即 `appVersion` ASCII 取 10B、不足补 `^`。
  - `--steps 968 --read-mem 0x40872f40:16` → `3ba0444a349440451b45000000000000`，即版本尾前 10B；`0x69` 由 step 976 写入 `0x40cfdb2a`。
  - `0x406518c0..0x4065197f` 为 `umt` base64 解码出的 24B；`0x40187850 eor x16,x20,x5`（step 967）与 `rotl32(...,15)` 对应版本尾两组 4B 变换。
- **派生公式**（A/K/P1/P2 四组静态态组合全部精确匹配 `research/s3p-state-map.json`）：
  ```python
  import base64

  def rotl32(x: int, n: int) -> int:
      return ((x << n) | (x >> (32 - n))) & 0xffffffff

  K = 0x7658a4b8

  def ver_tail(version: str) -> bytes:
      s = version.encode("ascii")[:10].ljust(10, b"^")
      c0 = rotl32(int.from_bytes(s[0:4], "little") ^ K, 15).to_bytes(4, "little")
      c1 = rotl32(int.from_bytes(s[4:8], "little") ^ K, 15).to_bytes(4, "little")
      return c0 + c1 + bytes([s[8] ^ c1[3], c1[3], 0x69])

  def derive_state(umt: str, app_version: str) -> bytes:
      return bytes.fromhex("ecf295") + base64.b64decode(umt) + ver_tail(app_version) + b"\x00\x00"
  ```
  - 布局：`state[0:3]=ecf295`（固定）、`state[3:27]=base64decode(umt)`（32 字符 → 24B）、`state[27:38]=ver_tail(appVersion)`（11B）、`state[38:40]=0000`（固定）。
  - `appVersion="10.69.0"` → `s=b"10.69.0^^^"`，`ver_tail=3ba0444a349440451b4569`；`"10.69.10"` → `s=b"10.69.10^^"`，`ver_tail=3ba0444a34a340c59bc569`。
  - `umt` 只控制 `state[3:27]`，`appVersion` 只控制 `state[27:38]`；`utdid/deviceId/apdId/sdkSessionTraceID/regid` 不参与（p3/p4 变更但状态块不变）。
  - 排除的早期假设：md5/sha1/sha256/sha512/sha384、字段子集排列与常见分隔符、`zlib.crc32`/`adler32`、Java `String.hashCode` 直接派生；粗粒度前向污点因 origin 爆炸未采用，改用精确值反向切片。
- **回填主入口**（`tools/xsign/pure_xsign_generator.py`）：新增 `derive_state40` / `version_tail` / `_resolve_profile_state` / `selfcheck_state40` 与常量 `STATE40_*`；CLI 新增 `--profile <device-profile.json>` 与 `--selfcheck-state40`，`input_mode=c434_state40` 的 state 解析优先级为 `--state` > `--profile` > bundle 自带 `umt/appVersion`。
- **复验**：
  ```bash
  python -m py_compile tools/xsign/pure_xsign_generator.py
  python tools/xsign/pure_xsign_generator.py --selfcheck-state40
  # A/K/p1/p2 四组 match=1
  python tools/xsign/prog_holdout_audit.py --prog research/s3p-prog-c434-state40.json \
    --samples "research/sign-input-*.json" --state-map research/s3p-state-map.json \
    --require-full --out research/s3p-prog-c434-state40-audit.json
  # [AUDIT] same_static=14/14 cross_static=0/0 verdict=generalizes（FULL 102/102）
  ```
  14 样本用 `--profile` 自动派生（A–J/p3/p4 → profile-j；K → profile-p1 的 umt + `10.69.10`；p1 → profile-p1；p2 → profile-p2）逐样本 CLI 复验全部 `match=1`。
- **残留边界**：`ecf295` 固定前缀与 `K=0x7658a4b8` 的更高层初始化来源未继续上溯 Java/native，但作为版本常量已足以精确复现 4 组静态态；`14100` 出口 IP 业务频控解除前的真机短信+识图链路仍未执行（不主动发短信/发包）。`research/` 全部继续 gitignore 不提交、不删除。

## 2026-12-25 续六：Java/native 上溯 —— K 与 ecf295 的来源定界

- **Java 侧注入边界（仅画像，不含密钥常量）**：
  - `SecurityGuardEngine.configure(SignContext)`（`SecurityGuardEngine.java:891-893`）与 `sign()`（`:900-901`）：`TaobaoJni.configureDevice(ctx.getUtdid(), pkg, appVersion, sg.android-id)` + `TaobaoJni.setPreferredUmt(ctx.getUmt())`。
  - `TaobaoJni.configureDevice`（`TaobaoJni.java:363-370`）只写静态字段 `deviceUtdid/devicePackage/deviceVersion/deviceAndroidId/deviceMac`，供 JNI 回调 `DeviceInfoCapturer.doCommandForString(23/122/123)` 读取；`appVersion` 另经 `SecurityGuardEngine.java:695` 的 10101 init `new StringObject(vm, appVersion)` 传入。
  - `hookNativeTokenGetter()`（`SecurityGuardEngine.java:502-530`）把 `module.base + 0x10b554`（`sub_10B554`）替换为 SVC，返回 `TaobaoJni.preferredUmt()`，使 `x-umt` 与 70102 内的 UMID token 同源。
  - 结论：Java 只向 native 提供 `umt` / `appVersion` / `utdid` / `pkg` 等画像值；40B 状态块的 `K` 与 `ecf295` 不由 Java 注入。
- **native 侧常量落点（AVMP/SVM 立即数池）**：
  - `K = 0x7658a4b8`：step 967 `0x401818f4 ldr x0, [x21, #8]` 从 SVM bytecode 立即数槽 `0x420925e8` 读入；同值以小端 `b8 a4 58 76` 明文出现在 A/K 两份 dump 的三处：`0x41607794`、`0x41722768`、`0x4204c768`。
  - 版本尾 XOR 链：step 967 `0x40187850 eor x16,x20,x5`：`x20=0x362e3031`（`"10.6"` LE）^ `x5=0x7658a4b8` → `0x40769489`；`0x40182dcc orr x7,x19,x8` 得 `rotl32(0x40769489,15)=0x4a44a03b`，由 `0x40183d08 str w1,[x19,x6]` 写到 `0x40872f40`。
  - 前缀 `ec f2 95`：源自 `0x95f2ec79`（bytes `79 ec f2 95`）`>> 8 = 0x95f2ec`。`0x95f2ec79` 由 step 841 `0x40187850 eor x16,x20,x5` = `0x90d2d669 ^ 0x05203a10` 得到，其中 `0x05203a10` 是 step 841 `0x401818f4 ldr x0,[x21,#8]` 的 AVMP 立即数；`0x90d2d669` 来自 step 840 `0x40178704 eor x3,x16,x2` = `0x90bf1d91 ^ 0x006dcbf8`（SVM 常量混淆链）。step 1069 `0x40174f94 lsr w12,w7,w3` → `0x4017db34 orr x4,x14,x17` 与 `umt` 解码首字节拼成 `0x2695f2ec`（A）/ `0xf395f2ec`（K）写入 `0x40cfcce8`。
- **决定性对照（A vs K）**：A 的 `umt=JprKIFgt...`、`appVersion=10.69.0`；K 的 `umt=8zGNmp1w...`、`appVersion=10.69.10`。两份 dump 的 `0x420925d0..0x420925ef` 48B 与三处 K 常量位置逐字节完全一致 ⇒ `K` 与 `ecf295` 不随 Java 画像字段变化，是 SG `6.8.260901` 版本固化常量。
- **native 代码缓存来源**：`research/avmp-s3p-A/syscalls.jsonl` 中 nr=222 `mmap` 返回 `0x41600000`(0x40000)、`0x416c0000`(0x80000)、`0x4203d000`(0xbf000)；nr=167 `mprotect` tag `53564d41` = `"SVM A"` 赋予可执行权限。明文 AVMP bytecode 由 native 初始化时解密展开到这些区域。`libsgmainso-6.8.260901.so` 中无明文 `b8 a4 58 76` / `79 ec f2 95`，但存在明文指令片段 `140270c6`（文件偏移 `0x2c65b8`）、`a4430600`（`0x2c3d64`），即加密主体在 .so 中、立即数池在运行时展开。
- **上溯终点与结论**：`K` 与 `ecf295` 属 native 内置 SVM 常量，与 Java 入参无关；要脱离 native 运行态只能逆 .so 加密 SVM bytecode 段，性价比低。`STATE40_*` 常量 + `derive_state40(umt, appVersion)` 已把 Java 侧两个受控输入与 native 侧固化常量完整分离，14 样本仍 FULL 102/102 通过。

## 2026-12-25 续七：.so 加密 SVM bytecode 段与解密时序定界

- **映射核对**：dump `m0`（`0x40004000`，1,818,624B = 0x1bc000）与 `libsgmainso-6.8.260901.so` 前 0x1bc000 字节仅 **39B** 不同：`0x10b554` 8B（`ff0301d1fd7b01a9` → `e13e00d4c0035fd6`，即 `sub_10B554` SVC hook）与 `0x14e34c` 4B（`800100b4` → `c0035fd6` ret），其余 27 处 1B 在 `0x1bb078..0x1bbff0` 为 relro 清零。证实 module base `0x40004000` 与 .so 文件直接对应，且 K/前缀不是 Java 运行时 patch 进去的。
- **加密存储段**：ELF PH3（`off=0x1bd800`、`vaddr=0x1c5800`、`filesz=0x12f410`、`memsz=0x145419`，RW）共 1.24MB，64KB 块熵 7.95~7.99，是加密的 SVM bytecode blob；.so 全文无明文 `b8 a4 58 76`（K）、`79 ec f2 95`（前缀 4B）。
- **排除简单 XOR**：取明文 24B 窗口 `d8060000a4430600b8a45876140270c6231232ce0f200260`（来自 `0x41722750`），对 PH3 全 blob 做周期 1/2/4/8/16B XOR 密钥滑动匹配，**0 命中** ⇒ 非简单固定/周期掩码，为 SG 自研块/白盒加密；dump 中亦无 64B 连续 PH3 密文（运行时解密消费/覆写）。
- **解密时序**：`research/s3p-full-trace-A.jsonl`（step 1156500 起）对 `0x41607794`/`0x41722768`/`0x4204c768`/`0x420925e8` 的 store 数为 0；写入 `m44`/`m52` 的 822/122 条 store 均为运行期指针/对象表（如 `0x404c69b8 str x11,[x14,#8]` 写 `0x40600270`）与状态构建。说明明文 SVM 常量在采样窗口之前的 SG 初始化阶段（10101/10102/10103）已由 native 解密展开到 `mmap` + `mprotect("SVM A")` 分配的代码缓存。
- **上溯终点链**：Java 画像（`umt`/`appVersion`/`utdid`/`pkg`）→ `doCommandNative` → `.so` PH3 加密 SVM bytecode → native 初始化解密展开 → 明文立即数槽 `0x420925e8`（`K=0x7658a4b8`）/ `0x05203a10`（前缀 XOR 链）→ step 1069 的 40B 状态块。要离线恢复 K/前缀需逆 SG 白盒解密器，对 `derive_state40` 的 14/14 FULL 102/102 复现无增益；`research/` 继续 gitignored 不提交不删除。

## 2026-12-25 续八：逆开 SVM bytecode 存储 —— 实为 14 段 zlib 流（非加密），K 与前缀立即数离线定位

- **探针扩展（gitignored `research/src/com/taobao/search/sign/AvmpDumpProbe.java`）**：watch 记录增加 `lr`；新增 `-Dsg.avmp.trace-memcpy=<addr>` 在 memcpy 入口用 CodeHook 记录 `dst/src/len/lr` 到 `memcpy.jsonl`。复现：
  ```bash
  bash research/tools/build_probe.sh
  java -cp "research/classes;target/classes;target/test-classes;$(cat target/cp.txt)" \
    -Dexport.profile=research/profile-j.json -Dexport.data=target/pure-server-data-sim.json \
    -Dsg.avmp.t=1798177753 -Dsg.avmp.start=1156500 -Dsg.avmp.max=1 \
    -Dsg.avmp.watch=0x41607790:16,0x41722760:16,0x4204c760:16,0x420925e0:16 \
    -Dsg.avmp.trace-memcpy=0x4046c148 -Dsg.avmp.snap=false \
    -Dsg.fixed.pid=2008 -Dsg.thread.dispatcher=false \
    -Dsg.avmp.out=research/tmp-memcpy-dec com.taobao.search.sign.AvmpDumpProbe
  ```
- **写入者定位**：`0x4046c148` 是 libc `memcpy` 入口（`mov x6,x0` + `ldp/stp`，m4），不是解密器；调用者 LR 为 `0x40151ca4`（SG 追加写）、`0x4059f1d4`、`0x4016af54`、`0x404cbe90`。`0x4059f1d4` 落在 m8，与 `target/classes/android/sdk23/lib64/libz.so` 仅 737B 重定位差异（含 `inflate`/`deflate`/`1.2.` 字符串）⇒ 它是 **libz.so 的 inflate** 内部调用 memcpy 写明文。memcpy 流水进一步给出 `hits=103367 dst=0x41606414 src=0x40cf59d0 len=15340 lr=0x4059f1d4`（覆盖 K）与 `hits=103882 dst=0x42040000 src=0x41716000 len=90824 lr=0x4016af54`（长度与解压流完全一致）。
- **离线提取器（`research/tools/extract_svm_streams.py`，gitignored）**：扫描 `libsgmainso-6.8.260901.so` 中 zlib header（`78 9c/da/01/5e`，wbits=15），得到 **14 段非空解压流**，落盘 `research/svm-streams/stream-*.bin` + `index.json`。主解压流 **`@0x22ce54`**（`78 da`，解压 90,824B）：
  - `K=0x7658a4b8`（`b8 a4 58 76`）4 处：`0xc768`、`0xd794`、`0xdd78`、`0xe338`；
  - 指令窗口 `d8060000a4430600b8a45876140270c6` @ `0xc760`；
  - 前缀 XOR 链立即数 `0x05203a10`（小端 `10 3a 20 05`）@ `0xdc48`。
- **逐字节闭环**（`--verify-dump research/avmp-s3p-A` 全 OK）：dump `0x41722750`/`0x4204c750` → 流 `0xc750`；`0x41607780` → `0xd780`；`0x41722768`（K）→ `0xc768`；`0x41607794`（K）→ `0xd794`。地址差与流内偏移差严格一致，证明 SVM 代码缓存就是该 zlib 流的整体 memcpy 镜像。
- **前缀链归位**：`0x95f2ec79 = 0x90d2d669 ^ 0x05203a10`，`0x90d2d669 = 0x90bf1d91 ^ 0x006dcbf8`（step 841/840 `eor`）；`0x90bf1d91` 来自 `ldr x5,[x16,x1]` 查表、`0x006dcbf8` 来自 `lsr x19,x2,x11`，二者为 AVMP 混淆链运行态值（不在静态流中），但 `0x05203a10` 已在流内定位且 A/K 前缀相同 ⇒ 整条前缀链为版本静态常量。
- **上溯终点真正闭合**：`.so` 内 14 段 zlib 压缩流（非 AES/白盒加密）→ `libz.so inflate` → `memcpy` 到 mmap 代码缓存 → AVMP 立即数槽 `0x420925e8` 等 → step 1069 的 40B 状态块。`STATE40_*` 现可直接由离线解压流核验；14 样本仍 FULL 102/102。`research/` 继续 gitignored 不提交不删除。

## 2026-12-25 续九：纯服务端 x-sign 失配根因 —— SG_NET UMID ck 覆盖 preferredUmt + 熵源未固定

- **现象**：`PureServerSignExport` 长 wua 态（293B `x-mini-wua` / 940B `x-sgext` / 60B `x-gst` / 32B `x-umt`）产出的 `x-sign` 无法用 `derive_state40(profile.umt, appVersion)` + `research/s3p-prog-c434-state40.json` 复算；同输入两次导出还得到不同 `x-sign`。
- **根因 A（熵源未固定）**：`PureServerSignExport` 未设置 `sg.fixed.time.ms/ns`、`sg.fixed.monotonic.ns`、`sg.fixed.random.seed`、`sg.fixed.pid`，unidbg 透传宿主机时钟/随机/JVM pid 进入 SG AVMP 熵池（与 `DeterministicARM64SyscallHandler.java:231-233` 已记录的 pid 吸收一致）。修复：在 `PureServerSignExport.java:104-121` 统一固定这组默认值（可被显式 `-Dsg.fixed.*` 覆盖），与 `AvmpDumpProbe` 同源。
- **根因 B（UMID ck 覆盖设备 umt）**：`sg.thread.dispatcher=true` 时 70102 触发 UMID 初始化，`TaobaoJni.httpBridge`（`:1524-1533`）把 `http://cdn.ynuf.aliapp.org/u6vr/g9m6/...` 返回的 32 位 hex `ck` 直接写入 `preferredUmt`，覆盖 `configure()`/`long-wua-state` 注入的 32 字符 base64 设备 `umt`。SG_NET 的 `ck` 随服务端时间变化，每次都重写 AVMP 40B 状态块 `state[3:27]`，导致：
  1. `x-sign` 内嵌 `state40` 与 `profile.umt` / `x-umt` / `data.riskControlInfo.umidToken` 三向脱节；
  2. 每次 UMID 签发新 `ck` 就改变 `x-sign`，离线复算/PROG 对账不可能成立。
  真机 `x-umt` 与 `derive_state40` 均为 32 字符 base64（24B），与 32 位 hex `ck` 不同源 ⇒ 采纳 `ck` 属错误形态。
- **修复**：`TaobaoJni.httpBridge` 增加 `sg.umid.adopt-ck` 开关（默认 true 保持原行为），`PureServerSignExport` 默认显式关闭（`sg.umid.adopt-ck=false`），使 `preferredUmt` 始终等于 `profile.umt == longState.xUmt`。`tools/verify_pure_server_pipeline.py` 新增三向 umt 同源断言、`decode_sign_state40()` 从 `x-sign` 反解嵌入 40B 状态块断言 `[:37]` 与 `derive_state40(profile.umt, appVersion)` 一致、以及 round-1 同输入重复导出 `x-sign`/`x-sgext` 逐字节一致断言。
- **验证**：`python tools/verify_pure_server_pipeline.py 3 <手机号>` → `3/3 offline rounds PASS, pre12 stable=c64ff695c17a27016ab9b7ee`；`PureServerSignExport` 同 t 两次运行 `x-sign` 完全一致。
- **剩余边界**：`dispatcher=true` 长 wua 运行态的 AVMP 常量表 `tbl` 与短 wua `dispatcher=false` 提取的 `s3p-prog-c434-state40.json` 不同（模板 `[9]=ca`、版本尾 magic `0x6d`、OUT 13 字符仍有 12 字符偏差），长 wua 路径的完整纯 Python PROG 需另做三路符号切片；当前 Java 侧纯服务端链路已确定性且 umt/state 三向同源。

## 2026-12-25 续十：识图搜索风控排查 —— 长 wua 复用性与跨设备身份混用

- **长 wua 是否一次一密**：否。`config/long-wua-state.json`（`xT=1798186558`）的同一枚 293B `x-mini-wua` 在 `t=1798188650`（+35min，smssend）、`1798188708`（+36min，smslogin）、`1798190600`（+67min，smssend）三次均 `200 / SUCCESS / code=3000`；同一分钟 `1798190577` 自产长 wua 却 `419 FAIL_SYS_USER_VALIDATE`。结论：长 wua 非单次票据，但绑定设备 B 密钥态与时间窗（`xT`，服务端经 `repTg.json`/`data.json` 维护），跨设备拼接或陈旧态会被拒；识图搜索（Pailitao）比登录 API 风控更严，419 带 `bxpunish=1 / x5secdata / jcappuzzle` 属惩罚挑战。
- **跨设备混用根因（本次修复）**：
  1. 9090 进程 `-Dsg.device.profile=config/pure-server-device.json` + `-Dsg.long-wua-state=config/long-wua-state.json`（真机态）+ Spring `device.profile=config/simulated-device.json`，三套 utdid/umt 并存；且缓存登录 Cookie 对应的设备身份为 `gTaojMBzfNk+QNh7oA5BMhov / 2q0B2HhL...`，与纯服务端画像不同源。
  2. `tools/pure_long_wua_state.py` 的 `x_umt` 由 HMAC 另造 24B，与 `profile.umt`、`state40[3:27]` 脱节；已改为 `x_umt = profile["umt"]` 并断言 `state40[3:27] == b64decode(profile["umt"])`。
  3. `MtopHttpClient` `SignContext` 未设置 `pageId/pageName`，与 app 头 `x-page-url/x-page-name` 不一致；`UnidbgMtopSigner` 在长 wua 态下仍让 22302 `nativeUmt` 覆盖 `c.getUmt()`；`MtopTokenManager`/`LoginSession` 吸收 `x5secdata`（Max-Age=20）短效惩罚 Cookie 并长期缓存。
- **修复**：`LongWuaState` 新增 `_profile/_profile_fingerprint` 绑定与 `validateProfile/requireCoherent/identitySummary`（别名路径按磁盘画像 umt 内容核对）；`MtopHttpClient` 统一 pageId/pageName、umt/x-umt、同源守卫、剥离惩罚 Cookie、命中 `bxpunish` 不自动重试并输出结构化诊断；`UnidbgMtopSigner` 长 wua 态禁止 `nativeUmt` 覆盖；`LoginSession` 支持 `-Dlogin.cookie-file` 启动恢复并严格校验 `cookie2+unb`；`ImageSearchService` 严格登录态与同源前置校验、`status()` 暴露 `loginComplete/longWuaState/longWuaXT`；`PureServerSignExport` 与 `tools/h3_image_search.py` 发包前 fail-fast 拒绝跨设备拼接；`tools/build_pure_server_data.py` 同步 `simulated-device.json/.properties` 消除第二套身份。
- **验证**：`mvn -q -o test` 79 通过 0 失败 1 跳过（新增 `DeviceCoherenceTest` 4 项）；`python tools/verify_pure_server_pipeline.py 3 <手机号>` 3/3 PASS；重建 `config/login-device.json` 绑定缓存登录 Cookie 对应身份，9090 以 `-Dsg.device.profile=config/login-device.json -Dsg.long-wua-state=config/long-wua-state.json -Dlogin.cookie-file=target/smslogin-cookies.txt` 启动，`/api/image_search/status` 显示 `loginComplete=true / loggedIn=true / 25 cookieKeys / longWuaState profile=config/login-device.json umtPrefix=2q0B`。
