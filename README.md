# SlewBox Archive 回转排土试车匣离线编解码与台阶堆存验签系统

`SlewBox Archive` 面向无稳定外网的露天矿大型全回转排土机联调试车场景，提供车载闪存监测卡带的二进制归档编解码、畸形字节流有界重同步恢复、跨固件协议版本转写，以及 125 米回转扇区排料堆存与趟次封签离线验签能力。

## 核心架构与目录职责

- `src/types/contracts.ts`：定义 `SBR1`（`v1` 定长粗格网）与 `SBR2`（`v2` 位打包差分流）协议常量、五类监测记录帧数据契约、结构化故障码及 `CRC-16/MODBUS`、`CRC-32` 与 `SHA-256` 校验原语。
- `src/bitpack/`：实现位级游标 `BitReader` / `BitWriter` 与 `riceSectorCodec`，支持 72 扇区（每 5 度一格覆盖 360 度回转圆周）稀疏游程掩码和 `ZigZag + Golomb-Rice` 一阶差分编码，严格拦截一元编码商跑飞、扇区越界、重叠倒退游程、尾部非零脏填充比特及非法 UTF-8 标签。
- `src/capsule/`：实现双层校验信封编解码（`envelope.ts`）、支持任意切块输入与伪魔数前瞻边界确认的流式重同步扫描器（`streamScanner.ts`），以及带规范逻辑摘要核验和亚格网精度保护的离线跨版本转写器（`transcoder.ts`）。
- `src/bench/`：实现全回转排土运动学台账（`kinematicsLedger.ts`）与趟次封签审计器（`passAuditor.ts`），管理传感器标定基准、自移步进转场坐标原点切换、未封签趟次零点回溯订正、台阶扇区累计堆存与坡顶沉降阈值，并区分原流重放、跨版本等价重复与同序号载荷篡改冲突。
- `src/cartridge/journalStore.ts`：提供基于原子文件替换与清单摘要校验的离线卡带持久化仓，支持崩溃遗留临时文件清理、进程重启确定性重放及绑定原始字节偏移切片的试车放行凭据签发与复验；并承载维修校验条构件、采集台缺损报告、维修包事实与证据到达历史的持久化，签发含“原卡实际读数 + 维修条依据”双链路追溯的维修放行凭据。
- `src/repair/`：离线维修产品路径。`repairStrip.ts` 定义维修校验条组的紧凑二进制编解码（`RSB1` 魔数 + 末尾 SHA-256 组封存）、采集台缺损报告、32 字节单帧定位缺损红线、每组 ≥8 帧/每帧 ≥192 字节与维修条 ≤ 原排料帧 1/4 的预算校验；`repairReconciler.ts` 按卡带绝对坐标把采集台不可读区间与维修条绑定交叉对账，原位补片后走完整帧头 CRC16/整帧 CRC32/内层语义校验并比对登记原帧 SHA-256，唯一确认才重建入账，竞争材料/晚到异内容/超范围分别产出 `AMBIGUOUS`、`LATE_DISTINCT`、`NEEDS_ORIGINAL` 事实；`repairReview.ts` 执行“一趟自动放行最多 1 条维修-only 排料”政策；`repairFixtures.ts` 生成满足全部量化约定的确定性合成来件（坏尾普通帧 + 紧跟完整异机趟次、双维修上限、超 32 字节、竞争条）；`repairScenario.ts` 是一次完整导入与复验的端到端叙事。`maintenanceStrip.ts` 提供 Maintenance* 命名兼容门面。
- `src/fuzz/adversarialMutator.ts`：内置固定种子确定性畸形字节流变异、任意切块等价性比对与尾随合法哨兵帧恢复回归引擎。
- `src/cli/main.ts`：提供 `ingest`、`inspect`、`transcode`、`fuzz-verify`、`demo`、`repair-demo`、`repair-apply` 与 `repair-review` 命令行入口。

## 构建、测试与离线验收

使用 Node.js 22+ 与预装的 TypeScript 编译器在离线环境直接执行：

```bash
npm run build
npm test
npm run acceptance
```

命令行常见用法：

```bash
node dist/src/cli/main.js demo
node dist/src/cli/main.js fuzz-verify --seed 20261211 --iterations 48
node dist/src/cli/main.js ingest --store ./runtime-store --cartridge cart-01 --input ./sample.sbx
node dist/src/cli/main.js inspect --store ./runtime-store
node dist/src/cli/main.js transcode --input ./v1.sbx --output ./v2.sbx --to 2
```

## 维修校验条离线修复产品路径

录卡时随组另外封存的**维修校验条**覆盖一组相邻排料帧，逐帧登记原帧摘要（完整原帧 SHA-256、规范逻辑摘要）、卡带绝对位置与至多 32 字节已定位缺损的原位补片；验收员另从采集台取得实际不可读字节区间报告。归档遇到介质读坏的排料帧时，普通扫描器仍会跳过坏帧继续读后面的好帧，但缺序会使趟次停在 `INCOMPLETE_GAP`；维修路径在仓内完成以下闭环：

1. `ingestCartridge(cartridgeId, damagedBytes)` 照旧入账受损合成卡带，坏帧形成粗坏区、后续好帧与紧跟的完整异机趟次照常恢复；
2. `applyRepairPackage({ cartridgeId, defectReport, strips })`（或一次性的 `importRepairDelivery`）提交采集台报告与维修条构件：对账器按坐标绑定唯一维修条目，把原卡实际读数的坏尾区间原位补回，重跑帧头/整帧 CRC 与内层语义校验，并要求重建帧 SHA-256 等于维修条登记的原帧摘要；
3. 唯一确认的完整记录**按原协议格式**进入同一台账与封签审计，封签摘要重新闭合；签发的放行凭据在 `repairAttestations` 中同时记录原卡实际帧哈希/缺损区间与维修条组、构件哈希、绑定条目，`verifyReleaseCertificate` 沿“实际读数 → 采集报告 → 维修条封存 → 补片重建 → 摘要一致”四环复验；
4. 政策门限：一趟最多 1 条排料仅靠维修材料自动放行（`REPAIR_CONFIRMED_WITHIN_LIMIT`，凭据带维修追溯）；第二条维修-only 帧触发 `REPAIR_LIMIT_HOLD`，两条核对事实都保留但 `issueReleaseCertificate` 抛 `PASS_REPAIR_LIMIT_EXCEEDED`；
5. 不确定（无绑定/补片校验失败/缺损 >32 字节）→ `REPAIR_PENDING_ORIGINAL`（继续报告补原件）；两份维修资料断言不同原帧 → `REPAIR_CONFLICT`（`AMBIGUOUS`，趟次隔离）；维修条晚到而本趟已有内容不同的有效记录 → `LATE_DISTINCT` 冲突且不覆盖既有记录；其他完整趟次（含紧跟的异机趟）仍可办理；
6. 后来导入原始未损卡仍归入同一 `(rigId, passId)` 笔次（同字节读数判定为重放佐证），`reassessPassRelease` 按“仍只靠维修材料支持的条数”重检资格；证据时间线 `getEvidenceEvents` 与新旧两份凭据可区分首次维修放行与后续原件到达分别拿到了什么；旧维修凭据在原件到达后仍可按双链路复验。

现场量化约定由 `repairFixtures.ts` 生成并由 `validateSyntheticRepairConventions` 强制：每组 ≥8 条排料帧、每帧 ≥192 字节、单帧定位缺损 ≤32 字节、全部维修条构件总量 ≤ 原排料帧字节数的 1/4（整数比较 `strip*4 <= original`）。任意切块与重复提交/重复收件均为幂等结论。

```bash
# 一键跑通含主路径、双帧上限、超 32 字节、竞争条与重开复验的完整叙事（退出码 0 表示全部断言通过）
node dist/src/cli/main.js repair-demo --work-dir ./repair-runtime
npm run acceptance:repair

# 现场分步：先入账卡带，再提交采集台报告与一个或多个维修条，最后查询复核状态
node dist/src/cli/main.js ingest --store ./repair-store --cartridge cart-810-11 --input ./damaged.sbx
node dist/src/cli/main.js repair-apply --store ./repair-store --cartridge cart-810-11 \
  --report ./defects.json --strip ./RSG-810-11-G0.rsb --package-id PKG-001
node dist/src/cli/main.js repair-review --store ./repair-store --rig 810 --pass 11
```

代码入口：`src/repair/repairStrip.ts`（类型/编解码/预算）、`src/repair/repairReconciler.ts`（对账与重建）、`src/repair/repairReview.ts`（放行政策）、`src/repair/repairFixtures.ts`（合成来件）、`src/repair/repairScenario.ts`（端到端验收）、`src/cartridge/journalStore.ts`（持久化与凭据）；`tests/repair-strip-path.test.ts` 为 14 项 node:test 回归，`tests/repairAcceptance.ts` 为独立验收脚本（`npm run acceptance` 会依次执行原有验收与维修验收）。
