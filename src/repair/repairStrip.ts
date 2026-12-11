import { createHash } from "node:crypto";
import { sha256Hex } from "../types/contracts.js";

/**
 * 维修校验条（Repair Verification Strip）领域模型与紧凑二进制编解码。
 *
 * 现场约定（见任务说明）：
 * - 一个维修条组（RepairStripGroup）随一组相邻排料帧封存，逐帧登记原帧摘要与位置；
 * - 每组维修条对单条帧最多承担 32 字节已定位缺损，超出必须补原件；
 * - 合成验收卡带每组至少 8 条排料帧、每条原始排料帧不少于 192 字节；
 * - 全部维修条随件字节总量不得超过原排料帧字节数的 1/4；
 * - 一趟自动放行最多允许 1 条排料只靠维修材料确认。
 */

export const REPAIR_STRIP_MAGIC = 0x52534231; // "RSB1"
export const REPAIR_STRIP_VERSION = 1;
export const REPAIR_DEFECT_REPORT_SCHEMA_VERSION = 1;

/** 单帧内可由维修条承担的已定位缺损上限（字节）。 */
export const REPAIR_MAX_LOCATED_DEFECT_BYTES = 32;
/** 维修条随件总量相对原排料帧字节数的预算分子/分母（1/4）。 */
export const REPAIR_STRIP_BUDGET_NUMERATOR = 1;
export const REPAIR_STRIP_BUDGET_DENOMINATOR = 4;
/** 合成卡带每组排料帧下限。 */
export const REPAIR_MIN_GROUP_DISCHARGE_FRAMES = 8;
/** 每条原始排料帧字节下限。 */
export const REPAIR_MIN_DISCHARGE_FRAME_BYTES = 192;
/** 一趟自动放行允许仅靠维修材料确认的排料帧上限。 */
export const AUTO_RELEASE_MAX_REPAIR_ONLY_FRAMES = 1;

export type RepairReasonCode =
  | "REPAIR_CONFIRMED"
  | "REPAIR_CORROBORATED"
  | "REPAIR_DEFECT_RANGE_EXCEEDS_32"
  | "REPAIR_NO_BINDING_STRIP"
  | "REPAIR_PATCH_VERIFY_FAILED"
  | "REPAIR_AMBIGUOUS_MATERIAL"
  | "REPAIR_LATE_DISTINCT_RECORD"
  | "REPAIR_DUPLICATE_PACKAGE"
  | "REPAIR_STRIP_SEAL_INVALID"
  | "REPAIR_STRIP_FORMAT_INVALID";

export class RepairStripError extends Error {
  public readonly reasonCode: RepairReasonCode | "REPAIR_BUDGET_EXCEEDED" | "REPAIR_CONVENTION_VIOLATION";
  public constructor(reasonCode: RepairStripError["reasonCode"], message: string) {
    super(message);
    this.name = "RepairStripError";
    this.reasonCode = reasonCode;
  }
}

/** 维修条为某一帧登记的一段已定位缺损及其恢复字节（按原帧内相对偏移）。 */
export interface RepairDefectPatch {
  /** 缺损区间起点相对原帧首字节的偏移。 */
  readonly frameRelativeOffset: number;
  /** 缺损字节数（1..32），同时等于 replacementBytes 长度。 */
  readonly byteLength: number;
  /** 维修材料保存的原始正确字节，用于原位补回。 */
  readonly replacementBytes: Buffer;
}

/** 维修条组内一条原帧摘要与位置登记。 */
export interface RepairStripFrameEntry {
  /** 组内帧序号（从 0 开始，按相邻排料顺序）。 */
  readonly frameIndex: number;
  /** 原帧的记录序号 recordSeq。 */
  readonly recordSeq: number;
  /** 原帧在绑定卡带镜像中的绝对起始偏移。 */
  readonly frameOffset: number;
  /** 原帧完整字节长度（22 字节帧头 + 载荷 + 4 字节 CRC）。 */
  readonly frameLength: number;
  /** 完整原帧字节的 SHA-256（hex），用于唯一确认重建结果。 */
  readonly originalFrameSha256: string;
  /** 可选的规范逻辑摘要（与 DecodedTelemetryFrame.semanticDigest 一致）。 */
  readonly semanticDigest?: string;
  /** 该帧承担的已定位缺损补片；无缺损时为空数组。 */
  readonly defects: readonly RepairDefectPatch[];
}

/** 一组随组封存的维修校验条。 */
export interface RepairStripGroup {
  readonly schemaVersion: 1;
  /** 维修条组唯一标识（如 RSG-810-11-G1）。 */
  readonly stripGroupId: string;
  /** 绑定的卡带标识；维修条只供该卡带、该组使用。 */
  readonly cartridgeId: string;
  readonly rigId: number;
  readonly passId: number;
  /** 同一趟次内的组序号（从 0 开始）。 */
  readonly groupIndex: number;
  /** 本组分担的单帧缺损上限（现场约定 32）。 */
  readonly maxLocatedDefectBytes: number;
  readonly entries: readonly RepairStripFrameEntry[];
}

/** 采集台取得的一段实际不可读字节区间（卡带绝对坐标）。 */
export interface KnownDefectInterval {
  readonly startOffset: number;
  readonly endOffset: number;
  /** 采集台对该区间实际读到字节的 SHA-256（介质坏读后的真实读数）。 */
  readonly unreadableSha256?: string;
  /** 采集台工位/仪器标识。 */
  readonly station?: string;
}

/** 验收员从采集台另取的已知缺损区间报告。 */
export interface CollectionDefectReport {
  readonly schemaVersion: typeof REPAIR_DEFECT_REPORT_SCHEMA_VERSION;
  readonly reportId: string;
  readonly cartridgeId: string;
  readonly sourceStation: string;
  readonly intervals: readonly KnownDefectInterval[];
}

export interface RepairStripBudgetReport {
  readonly stripArtifactBytes: number;
  readonly originalDischargeFrameBytes: number;
  /** floor(原排料帧字节 / 4) 的预算上限。 */
  readonly budgetLimitBytes: number;
  readonly ratio: number;
  readonly withinBudget: boolean;
  readonly slackBytes: number;
}

export interface SyntheticGroupConventionReport {
  readonly groupCount: number;
  readonly minFrameCount: number;
  readonly frameCounts: readonly number[];
  readonly minFrameBytes: number;
  readonly frameByteLengths: readonly number[];
  readonly allFramesAtLeastMinBytes: boolean;
  readonly allGroupsAtLeastMinFrames: boolean;
  readonly budget: RepairStripBudgetReport;
  readonly satisfiesFieldConventions: boolean;
  readonly violations: readonly string[];
}

function assertU16(value: number, field: string): void {
  if (!Number.isInteger(value) || value < 0 || value > 0xffff) {
    throw new RepairStripError("REPAIR_STRIP_FORMAT_INVALID", `维修条字段 ${field}=${value} 超出 u16 范围`);
  }
}

function assertU32(value: number, field: string): void {
  if (!Number.isInteger(value) || value < 0 || value > 0xffffffff) {
    throw new RepairStripError("REPAIR_STRIP_FORMAT_INVALID", `维修条字段 ${field}=${value} 超出 u32 范围`);
  }
}

function writeLengthPrefixedString(buf: Buffer, offset: number, value: string, field: string): number {
  const bytes = Buffer.from(value, "utf8");
  if (bytes.length === 0 || bytes.length > 255) {
    throw new RepairStripError("REPAIR_STRIP_FORMAT_INVALID", `维修条字符串 ${field} 长度非法: ${bytes.length}`);
  }
  buf.writeUInt8(bytes.length, offset);
  bytes.copy(buf, offset + 1);
  return offset + 1 + bytes.length;
}

function readLengthPrefixedString(view: Buffer, offset: number, field: string): { readonly value: string; readonly nextOffset: number } {
  if (offset + 1 > view.length) throw new RepairStripError("REPAIR_STRIP_FORMAT_INVALID", `维修条 ${field} 长度前缀截断`);
  const len = view.readUInt8(offset);
  const start = offset + 1;
  if (start + len > view.length) throw new RepairStripError("REPAIR_STRIP_FORMAT_INVALID", `维修条 ${field} 内容截断`);
  return { value: view.subarray(start, start + len).toString("utf8"), nextOffset: start + len };
}

/**
 * 将维修条组编码为紧凑二进制构件（末尾 32 字节为覆盖全部前文的 SHA-256 封存摘要）。
 */
export function encodeRepairStripGroup(group: RepairStripGroup): Buffer {
  if (group.schemaVersion !== 1) throw new RepairStripError("REPAIR_STRIP_FORMAT_INVALID", "不支持的维修条 schema 版本");
  if (group.stripGroupId.trim().length === 0) throw new RepairStripError("REPAIR_STRIP_FORMAT_INVALID", "维修条组标识不得为空");
  if (group.cartridgeId.trim().length === 0) throw new RepairStripError("REPAIR_STRIP_FORMAT_INVALID", "维修条必须绑定卡带标识");
  assertU16(group.rigId, "rigId"); assertU16(group.passId, "passId");
  assertU16(group.groupIndex, "groupIndex"); assertU16(group.entries.length, "frameCount");
  if (group.maxLocatedDefectBytes !== REPAIR_MAX_LOCATED_DEFECT_BYTES) {
    throw new RepairStripError("REPAIR_STRIP_FORMAT_INVALID", `维修条单帧缺损上限必须为 ${REPAIR_MAX_LOCATED_DEFECT_BYTES}`);
  }
  for (const entry of group.entries) {
    assertU16(entry.frameIndex, "frameIndex"); assertU32(entry.recordSeq, "recordSeq");
    assertU32(entry.frameOffset, "frameOffset"); assertU16(entry.frameLength, "frameLength");
    if (!/^[0-9a-f]{64}$/.test(entry.originalFrameSha256)) {
      throw new RepairStripError("REPAIR_STRIP_FORMAT_INVALID", `帧 #${entry.recordSeq} 原帧摘要不是 64 位 hex SHA-256`);
    }
    let defectBytesTotal = 0;
    if (entry.defects.length > 255) throw new RepairStripError("REPAIR_STRIP_FORMAT_INVALID", "单帧缺损段数过多");
    for (const defect of entry.defects) {
      if (!Number.isInteger(defect.frameRelativeOffset) || defect.frameRelativeOffset < 0 || defect.frameRelativeOffset > 0xffff) {
        throw new RepairStripError("REPAIR_STRIP_FORMAT_INVALID", "缺损相对偏移越界");
      }
      if (defect.byteLength !== defect.replacementBytes.length || defect.byteLength < 1) {
        throw new RepairStripError("REPAIR_STRIP_FORMAT_INVALID", "单段缺损长度必须与补片字节一致且非空");
      }
      if (defect.byteLength > REPAIR_MAX_LOCATED_DEFECT_BYTES) {
        throw new RepairStripError(
          "REPAIR_DEFECT_RANGE_EXCEEDS_32",
          `单段已定位缺损 ${defect.byteLength} 字节超过每组单帧 ${REPAIR_MAX_LOCATED_DEFECT_BYTES} 字节上限，需补原件`,
        );
      }
      if (defect.frameRelativeOffset + defect.byteLength > entry.frameLength) {
        throw new RepairStripError("REPAIR_STRIP_FORMAT_INVALID", "缺损区间超出登记帧长");
      }
      defectBytesTotal += defect.byteLength;
    }
    if (defectBytesTotal > REPAIR_MAX_LOCATED_DEFECT_BYTES) {
      throw new RepairStripError(
        "REPAIR_DEFECT_RANGE_EXCEEDS_32",
        `帧 #${entry.recordSeq} 已定位缺损合计 ${defectBytesTotal} 字节，超过每组单帧 ${REPAIR_MAX_LOCATED_DEFECT_BYTES} 字节上限，需补原件`,
      );
    }
  }

  // 先估算长度再分配，避免动态拼接。
  let bodyLength = 4 + 1 + 1; // magic + version + flags
  bodyLength += 1 + Buffer.byteLength(group.stripGroupId, "utf8");
  bodyLength += 1 + Buffer.byteLength(group.cartridgeId, "utf8");
  bodyLength += 2 + 2 + 2 + 2 + 1; // rig/pass/groupIndex/count/maxDefect
  for (const entry of group.entries) {
    bodyLength += 1 + 2 + 4 + 4 + 2 + 32;
    bodyLength += 1; // defectCount
    for (const defect of entry.defects) bodyLength += 2 + 1 + defect.byteLength;
  }
  const sealLength = 32;
  const buf = Buffer.alloc(bodyLength + sealLength);
  let off = 0;
  buf.writeUInt32BE(REPAIR_STRIP_MAGIC >>> 0, off); off += 4;
  buf.writeUInt8(REPAIR_STRIP_VERSION, off); off += 1;
  buf.writeUInt8(0, off); off += 1; // flags reserved
  off = writeLengthPrefixedString(buf, off, group.stripGroupId, "stripGroupId");
  off = writeLengthPrefixedString(buf, off, group.cartridgeId, "cartridgeId");
  buf.writeUInt16BE(group.rigId, off); off += 2;
  buf.writeUInt16BE(group.passId, off); off += 2;
  buf.writeUInt16BE(group.groupIndex, off); off += 2;
  buf.writeUInt16BE(group.entries.length, off); off += 2;
  buf.writeUInt8(group.maxLocatedDefectBytes, off); off += 1;

  for (const entry of group.entries) {
    const hasDefect = entry.defects.length > 0;
    buf.writeUInt8(hasDefect ? 0x01 : 0x00, off); off += 1;
    buf.writeUInt16BE(entry.frameIndex, off); off += 2;
    buf.writeUInt32BE(entry.recordSeq >>> 0, off); off += 4;
    buf.writeUInt32BE(entry.frameOffset >>> 0, off); off += 4;
    buf.writeUInt16BE(entry.frameLength, off); off += 2;
    Buffer.from(entry.originalFrameSha256, "hex").copy(buf, off); off += 32;
    buf.writeUInt8(entry.defects.length, off); off += 1;
    for (const defect of entry.defects) {
      buf.writeUInt16BE(defect.frameRelativeOffset, off); off += 2;
      buf.writeUInt8(defect.byteLength, off); off += 1;
      defect.replacementBytes.copy(buf, off); off += defect.byteLength;
    }
  }
  if (off !== bodyLength) throw new RepairStripError("REPAIR_STRIP_FORMAT_INVALID", `维修条编码长度不一致: ${off} != ${bodyLength}`);
  const seal = createHash("sha256").update(buf.subarray(0, bodyLength)).digest();
  seal.copy(buf, bodyLength);
  return buf;
}

export interface DecodedRepairStripGroup extends RepairStripGroup {
  /** 整个维修条构件（含封存摘要）的 SHA-256 hex。 */
  readonly stripArtifactSha256: string;
}

/** 解码并严格核验维修条构件；封存摘要不匹配或结构非法时抛 RepairStripError。 */
export function decodeRepairStripGroup(bytes: Uint8Array): DecodedRepairStripGroup {
  const buf = Buffer.isBuffer(bytes) ? bytes : Buffer.from(bytes);
  if (buf.length < 4 + 1 + 1 + 32) throw new RepairStripError("REPAIR_STRIP_FORMAT_INVALID", "维修条字节过短");
  const magic = buf.readUInt32BE(0);
  if (magic !== REPAIR_STRIP_MAGIC) throw new RepairStripError("REPAIR_STRIP_FORMAT_INVALID", `维修条魔数错误: 0x${magic.toString(16)}`);
  const version = buf.readUInt8(4);
  if (version !== REPAIR_STRIP_VERSION) throw new RepairStripError("REPAIR_STRIP_FORMAT_INVALID", `不支持的维修条版本: ${version}`);
  const flags = buf.readUInt8(5);
  if (flags !== 0) throw new RepairStripError("REPAIR_STRIP_FORMAT_INVALID", "维修条保留标志含脏比特");
  const bodyLength = buf.length - 32;
  const expectedSeal = createHash("sha256").update(buf.subarray(0, bodyLength)).digest();
  const actualSeal = buf.subarray(bodyLength);
  if (!actualSeal.equals(expectedSeal)) {
    throw new RepairStripError("REPAIR_STRIP_SEAL_INVALID", "维修条组封存 SHA-256 校验失败，构件可能被篡改或截断");
  }
  let off = 6;
  const groupIdRead = readLengthPrefixedString(buf, off, "stripGroupId"); off = groupIdRead.nextOffset;
  const cartridgeRead = readLengthPrefixedString(buf, off, "cartridgeId"); off = cartridgeRead.nextOffset;
  if (off + 9 > bodyLength) throw new RepairStripError("REPAIR_STRIP_FORMAT_INVALID", "维修条组头截断");
  const rigId = buf.readUInt16BE(off); off += 2;
  const passId = buf.readUInt16BE(off); off += 2;
  const groupIndex = buf.readUInt16BE(off); off += 2;
  const frameCount = buf.readUInt16BE(off); off += 2;
  const maxLocatedDefectBytes = buf.readUInt8(off); off += 1;
  if (maxLocatedDefectBytes !== REPAIR_MAX_LOCATED_DEFECT_BYTES) {
    throw new RepairStripError("REPAIR_STRIP_FORMAT_INVALID", `维修条单帧缺损上限戳记非法: ${maxLocatedDefectBytes}`);
  }

  const entries: RepairStripFrameEntry[] = [];
  for (let i = 0; i < frameCount; i += 1) {
    if (off + 45 > bodyLength) throw new RepairStripError("REPAIR_STRIP_FORMAT_INVALID", `维修条第 ${i} 条帧登记截断`);
    const entryFlags = buf.readUInt8(off); off += 1;
    if ((entryFlags & ~0x01) !== 0) throw new RepairStripError("REPAIR_STRIP_FORMAT_INVALID", "维修条帧登记保留标志含脏比特");
    const frameIndex = buf.readUInt16BE(off); off += 2;
    const recordSeq = buf.readUInt32BE(off); off += 4;
    const frameOffset = buf.readUInt32BE(off); off += 4;
    const frameLength = buf.readUInt16BE(off); off += 2;
    const originalFrameSha256 = buf.subarray(off, off + 32).toString("hex"); off += 32;
    const defectCount = buf.readUInt8(off); off += 1;
    const defects: RepairDefectPatch[] = [];
    let defectBytesTotal = 0;
    for (let d = 0; d < defectCount; d += 1) {
      if (off + 3 > bodyLength) throw new RepairStripError("REPAIR_STRIP_FORMAT_INVALID", "缺损段头截断");
      const frameRelativeOffset = buf.readUInt16BE(off); off += 2;
      const byteLength = buf.readUInt8(off); off += 1;
      if (byteLength < 1) throw new RepairStripError("REPAIR_STRIP_FORMAT_INVALID", `缺损段长度非法: ${byteLength}`);
      if (byteLength > REPAIR_MAX_LOCATED_DEFECT_BYTES) {
        throw new RepairStripError("REPAIR_DEFECT_RANGE_EXCEEDS_32", `缺损段长度 ${byteLength} 超过 ${REPAIR_MAX_LOCATED_DEFECT_BYTES} 字节上限`);
      }
      if (off + byteLength > bodyLength) throw new RepairStripError("REPAIR_STRIP_FORMAT_INVALID", "缺损补片字节截断");
      const replacementBytes = Buffer.from(buf.subarray(off, off + byteLength)); off += byteLength;
      defects.push({ frameRelativeOffset, byteLength, replacementBytes });
      defectBytesTotal += byteLength;
    }
    if (defectBytesTotal > REPAIR_MAX_LOCATED_DEFECT_BYTES) {
      throw new RepairStripError("REPAIR_DEFECT_RANGE_EXCEEDS_32", `帧 #${recordSeq} 缺损合计 ${defectBytesTotal} 字节超过 32 字节上限`);
    }
    if (frameIndex !== i) throw new RepairStripError("REPAIR_STRIP_FORMAT_INVALID", `维修条帧序位置不连续: 期望 ${i} 实际 ${frameIndex}`);
    entries.push({
      frameIndex, recordSeq, frameOffset, frameLength, originalFrameSha256,
      defects,
    });
  }
  if (off !== bodyLength) throw new RepairStripError("REPAIR_STRIP_FORMAT_INVALID", `维修条存在未消费尾部字节: ${bodyLength - off}`);

  const group: RepairStripGroup = {
    schemaVersion: 1,
    stripGroupId: groupIdRead.value,
    cartridgeId: cartridgeRead.value,
    rigId, passId, groupIndex, maxLocatedDefectBytes,
    entries,
  };
  return { ...group, stripArtifactSha256: sha256Hex(buf) };
}

/** 采集台缺损报告的规范 JSON 序列化（带 schema 标记）。 */
export function encodeCollectionDefectReport(report: CollectionDefectReport): Buffer {
  const normalized: CollectionDefectReport = { ...report, schemaVersion: REPAIR_DEFECT_REPORT_SCHEMA_VERSION };
  return Buffer.from(`${JSON.stringify(normalized, null, 2)}\n`, "utf8");
}

export function parseCollectionDefectReport(bytes: Uint8Array | string): CollectionDefectReport {
  let parsed: unknown;
  try {
    parsed = typeof bytes === "string" ? JSON.parse(bytes) : JSON.parse(Buffer.from(bytes).toString("utf8"));
  } catch (err) {
    throw new RepairStripError("REPAIR_STRIP_FORMAT_INVALID", `采集台缺损报告 JSON 无法解析: ${String(err)}`);
  }
  const r = parsed as Partial<CollectionDefectReport>;
  if (r?.schemaVersion !== REPAIR_DEFECT_REPORT_SCHEMA_VERSION || typeof r.reportId !== "string" ||
    typeof r.cartridgeId !== "string" || typeof r.sourceStation !== "string" || !Array.isArray(r.intervals)) {
    throw new RepairStripError("REPAIR_STRIP_FORMAT_INVALID", "采集台缺损报告结构非法");
  }
  for (const interval of r.intervals) {
    if (!Number.isInteger(interval.startOffset) || !Number.isInteger(interval.endOffset) ||
      interval.startOffset < 0 || interval.endOffset <= interval.startOffset) {
      throw new RepairStripError("REPAIR_STRIP_FORMAT_INVALID", "缺损区间坐标非法");
    }
  }
  return r as CollectionDefectReport;
}

/**
 * 核算维修条随件预算：全部维修条构件字节总量 ≤ 原排料帧字节数的 1/4。
 * 采用整数比较 strip*4 <= original，避免浮点误差。
 */
export function evaluateRepairStripBudget(
  stripArtifacts: readonly Uint8Array[],
  originalDischargeFrameLengths: readonly number[],
): RepairStripBudgetReport {
  const stripArtifactBytes = stripArtifacts.reduce((sum, b) => sum + b.length, 0);
  const originalDischargeFrameBytes = originalDischargeFrameLengths.reduce((sum, n) => sum + n, 0);
  const budgetLimitBytes = Math.floor((originalDischargeFrameBytes * REPAIR_STRIP_BUDGET_NUMERATOR) / REPAIR_STRIP_BUDGET_DENOMINATOR);
  const withinBudget = stripArtifactBytes * REPAIR_STRIP_BUDGET_DENOMINATOR <= originalDischargeFrameBytes * REPAIR_STRIP_BUDGET_NUMERATOR;
  return {
    stripArtifactBytes,
    originalDischargeFrameBytes,
    budgetLimitBytes,
    ratio: originalDischargeFrameBytes === 0 ? Number.POSITIVE_INFINITY : stripArtifactBytes / originalDischargeFrameBytes,
    withinBudget,
    slackBytes: budgetLimitBytes - stripArtifactBytes,
  };
}

/**
 * 校验合成卡带现场约定：每组 ≥8 条排料帧、每条 ≥192 字节、维修条总量 ≤ 1/4。
 * groupFrameCounts/groupFrameByteLengths 按组给出；stripArtifacts 为随件全部维修条构件。
 */
export function validateSyntheticRepairConventions(input: {
  readonly groupFrameCounts: readonly number[];
  readonly groupFrameByteLengths: readonly (readonly number[])[],
  readonly stripArtifacts: readonly Uint8Array[];
}): SyntheticGroupConventionReport {
  const violations: string[] = [];
  const frameCounts = [...input.groupFrameCounts];
  const frameByteLengths = input.groupFrameByteLengths.map((lengths) => [...lengths]);
  const allFramesAtLeastMinBytes = frameByteLengths.every((lengths) => lengths.every((n) => n >= REPAIR_MIN_DISCHARGE_FRAME_BYTES));
  const allGroupsAtLeastMinFrames = frameCounts.every((n) => n >= REPAIR_MIN_GROUP_DISCHARGE_FRAMES);
  if (!allGroupsAtLeastMinFrames) {
    violations.push(`存在排料帧少于 ${REPAIR_MIN_GROUP_DISCHARGE_FRAMES} 条的维修组: [${frameCounts.join(", ")}]`);
  }
  if (!allFramesAtLeastMinBytes) {
    const tooSmall = frameByteLengths.flat().filter((n) => n < REPAIR_MIN_DISCHARGE_FRAME_BYTES);
    violations.push(`存在短于 ${REPAIR_MIN_DISCHARGE_FRAME_BYTES} 字节的原始排料帧: [${tooSmall.join(", ")}]`);
  }
  const allLengths = frameByteLengths.flat();
  const budget = evaluateRepairStripBudget(input.stripArtifacts, allLengths);
  if (!budget.withinBudget) {
    violations.push(
      `维修条随件 ${budget.stripArtifactBytes} 字节超过原排料帧 ${budget.originalDischargeFrameBytes} 字节的 1/4 预算（上限 ${budget.budgetLimitBytes}）`,
    );
  }
  return {
    groupCount: frameCounts.length,
    minFrameCount: REPAIR_MIN_GROUP_DISCHARGE_FRAMES,
    frameCounts,
    minFrameBytes: REPAIR_MIN_DISCHARGE_FRAME_BYTES,
    frameByteLengths: allLengths,
    allFramesAtLeastMinBytes,
    allGroupsAtLeastMinFrames,
    budget,
    satisfiesFieldConventions: violations.length === 0,
    violations,
  };
}

/** 汇总一条报告内每个帧涉及的已定位缺损字节合计（按绝对坐标归属）。 */
export function totalLocatedDefectBytes(intervals: readonly KnownDefectInterval[]): number {
  return intervals.reduce((sum, i) => sum + (i.endOffset - i.startOffset), 0);
}
