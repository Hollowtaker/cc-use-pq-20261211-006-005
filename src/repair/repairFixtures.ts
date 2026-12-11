import { computeSemanticDigest, encodeTelemetryArchive, encodeTelemetryFrame } from "../capsule/envelope.js";
import { Mulberry32Rng, buildSyntheticSealedPassRecords } from "../fuzz/adversarialMutator.js";
import {
  computeSectorMaskTriple, ProtocolRevision, RecordKind, SectorCell,
  TOTAL_SECTORS, TelemetryRecordInput, sha256Hex,
} from "../types/contracts.js";
import {
  CollectionDefectReport, KnownDefectInterval, RepairStripBudgetReport,
  RepairStripGroup, RepairStripFrameEntry,
  SyntheticGroupConventionReport, evaluateRepairStripBudget, encodeRepairStripGroup,
  validateSyntheticRepairConventions, REPAIR_MAX_LOCATED_DEFECT_BYTES,
  REPAIR_MIN_DISCHARGE_FRAME_BYTES, REPAIR_MIN_GROUP_DISCHARGE_FRAMES,
} from "./repairStrip.js";

export interface RepairFixtureSweep {
  readonly globalSweepIndex: number;
  readonly groupIndex: number;
  readonly frameIndexInGroup: number;
  readonly recordSeq: number;
  readonly cells: readonly SectorCell[];
  readonly noteTag: string;
  readonly frame: Buffer;
  /** 帧在整份来件卡带镜像中的绝对起始偏移（组内相邻排料帧位置）。 */
  readonly offset: number;
  readonly length: number;
  readonly sha256: string;
  readonly semanticDigest: string;
}

export interface RepairFixtureDefect {
  readonly sweep: RepairFixtureSweep;
  readonly defectBytes: number;
  /** 缺损窗口相对帧首的偏移（坏尾场景 = frame.length - defectBytes）。 */
  readonly relativeStart: number;
  /** 缺损窗口在来件镜像中的绝对起始。 */
  readonly absoluteStart: number;
  /** 维修条保存的原始正确字节。 */
  readonly replacementBytes: Buffer;
  /** 坏读后实际落在卡带区间的字节。 */
  readonly damagedBytes: Buffer;
}

export interface RepairFixtureGroup {
  readonly groupIndex: number;
  readonly groupId: string;
  readonly strips: RepairStripGroup;
  readonly stripArtifact: Buffer;
  readonly sweeps: readonly RepairFixtureSweep[];
  readonly defect?: RepairFixtureDefect;
}

export interface RepairFixtureCompanion {
  readonly rigId: number;
  readonly passId: number;
  readonly archive: Buffer;
  readonly records: readonly TelemetryRecordInput[];
}

export interface RepairFixtureDelivery {
  readonly cartridgeId: string;
  readonly rigId: number;
  readonly passId: number;
  /** 完整未损原卡镜像（本趟组帧 + 可选异机趟次）。 */
  readonly intactCartridge: Buffer;
  /** 标记了已知缺损区间的合成卡带读数。 */
  readonly damagedCartridge: Buffer;
  /** 本趟组帧区长度（异机趟次之前）。 */
  readonly passArchiveLength: number;
  readonly defectReport: CollectionDefectReport;
  readonly groups: readonly RepairFixtureGroup[];
  /** 随件全部维修条构件（含竞争条由 extraStrips 单独给出时不计入正件预算）。 */
  readonly stripArtifacts: readonly Buffer[];
  readonly extraStrips: readonly { readonly group: RepairStripGroup; readonly artifact: Buffer; readonly role: string }[];
  readonly companion?: RepairFixtureCompanion;
  readonly convention: SyntheticGroupConventionReport;
  readonly budget: RepairStripBudgetReport;
  readonly seed: number;
}

export interface RepairDefectSpec {
  readonly groupIndex: number;
  /** 组内排料帧序号，默认第 4 条（index 3）。 */
  readonly sweepIndexInGroup?: number;
  /** 已定位缺损字节数，现场红线 ≤32；负向用例可给 40。 */
  readonly defectBytes?: number;
  /** report-only：采集台报告该区间，但合规维修条不携带补片（用于超范围用例）。 */
  readonly reportOnly?: boolean;
}

export interface BuildRepairDeliveryOptions {
  readonly cartridgeId: string;
  readonly rigId: number;
  readonly passId: number;
  readonly groupCount?: number;
  readonly groupSize?: number;
  readonly revision?: ProtocolRevision;
  readonly seed?: number;
  readonly defects?: readonly RepairDefectSpec[];
  /** 追加紧跟的完整异机趟次（默认追加 rig+10/pass+10 的 v2 完整趟）。 */
  readonly companion?: boolean | { readonly rigId: number; readonly passId: number };
  readonly reportId?: string;
  readonly sourceStation?: string;
  /** 每条排料帧的最小字节数（现场下限 192，默认取 200 留预算余量）。 */
  readonly minFrameBytes?: number;
}

function deterministicCells(globalIndex: number, seed: number, cellCount: number): { readonly cells: SectorCell[]; readonly noteTag: string } {
  const rng = new Mulberry32Rng(seed * 1000003 + globalIndex * 97 + 17);
  // 严格单调递增的扇区网格（帧内绝不倒退/重叠；跨帧可复用同一网格）。
  const sectors = Array.from({ length: cellCount }, (_, k) =>
    Math.min(TOTAL_SECTORS - 1, Math.round((k * (TOTAL_SECTORS - 1)) / Math.max(1, cellCount - 1))));
  const cells: SectorCell[] = sectors.map((sectorIndex) => {
    const rawDischargeKg = 40_000 + rng.nextInt(0, 180) * 100;
    const inclinationMdeg = (12 + rng.nextInt(0, 12)) * 100;
    const driveTorqueNm = (8_000 + rng.nextInt(0, 200)) * 100;
    const crestSettleUm = (200 + rng.nextInt(0, 80)) * 100;
    return { sectorIndex, rawDischargeKg, inclinationMdeg, driveTorqueNm, crestSettleUm };
  });
  const noteTag = `RPT-G${Math.floor(globalIndex / 8)}-S${globalIndex % 8}-${(seed % 100000).toString().padStart(5, "0")}-${rng.nextInt(1000, 9999)}-${"q".repeat(32)}`;
  return { cells, noteTag };
}

/**
 * 编码一条排料帧并保证达到目标字节数（现场下限 192；夹具目标取 280，
 * 使维修条总量稳定落在原排料帧 1/4 预算内并留足余量）。v2 用满 64 字节备注并递增扇区数扩长；
 * v1 不支持备注，用足够多的定长网格单元扩长。
 */
function encodeSweepAtMinLength(params: {
  readonly revision: ProtocolRevision;
  readonly rigId: number;
  readonly passId: number;
  readonly recordSeq: number;
  readonly globalIndex: number;
  readonly seed: number;
  readonly minFrameBytes: number;
}): { readonly frame: Buffer; readonly cells: SectorCell[]; readonly noteTag: string } {
  const { revision, rigId, passId, recordSeq, globalIndex, seed, minFrameBytes } = params;
  const targetBytes = Math.max(minFrameBytes, 280);
  let cellCount = revision === 2 ? 14 : 24;
  let last: { frame: Buffer; cells: SectorCell[]; noteTag: string } | undefined;
  for (let attempt = 0; attempt < 40; attempt += 1) {
    const base = deterministicCells(globalIndex, seed, cellCount);
    const noteTag = revision === 2 ? base.noteTag.slice(0, 64) : undefined;
    const frame = encodeTelemetryFrame({
      revision, rigId, passId, recordSeq,
      payload: {
        kind: RecordKind.SLEW_SECTOR_SWEEP,
        sweepDurationSec: 45 + (globalIndex % 20),
        cells: base.cells,
        ...(noteTag !== undefined ? { noteTag } : {}),
      },
    });
    last = { frame, cells: base.cells, noteTag: noteTag ?? "" };
    if (frame.length >= targetBytes) return last;
    cellCount += 2;
    if (cellCount > TOTAL_SECTORS) break;
  }
  if (last === undefined || last.frame.length < REPAIR_MIN_DISCHARGE_FRAME_BYTES) {
    throw new Error(`无法构造 ≥${REPAIR_MIN_DISCHARGE_FRAME_BYTES} 字节的排料帧（实际 ${last?.frame.length ?? 0}）`);
  }
  return last;
}

function buildSealRecord(params: {
  readonly revision: ProtocolRevision; readonly rigId: number; readonly passId: number;
  readonly sealSeq: number; readonly firstSweepSeq: number; readonly sweepCount: number;
  readonly allCells: readonly SectorCell[];
  readonly scalePermille?: number; readonly zeroOffsetKg?: number;
}): TelemetryRecordInput {
  const { revision, rigId, passId, sealSeq, firstSweepSeq, sweepCount, allCells } = params;
  const scale = params.scalePermille ?? 1000;
  const zero = params.zeroOffsetKg ?? 0;
  let totalMass = 0;
  let peakTorque = 0;
  const sectors = new Set<number>();
  for (const cell of allCells) {
    sectors.add(cell.sectorIndex);
    totalMass += Math.round((Math.max(0, cell.rawDischargeKg + zero) * scale) / 1000);
    if (cell.driveTorqueNm > peakTorque) peakTorque = cell.driveTorqueNm;
  }
  const mask = computeSectorMaskTriple([...sectors]);
  return {
    revision, rigId, passId, recordSeq: sealSeq,
    payload: {
      kind: RecordKind.PASS_SEAL_DIGEST,
      firstSweepSeq, lastSweepSeq: firstSweepSeq + sweepCount - 1, expectedSweepCount: sweepCount,
      expectedCalibratedMassKg: totalMass, expectedPeakTorqueNm: peakTorque,
      activeSectorMaskLo: mask.lo, activeSectorMaskMid: mask.mid, activeSectorMaskHi: mask.hi,
    },
  };
}

/**
 * 构造一条完整的维修验收合成来件：
 * 一个含 groupCount 个相邻排料组（每组 groupSize 条、帧长 ≥192）的趟次，
 * 在指定坏尾帧上施加 ≤32 字节已定位缺损，生成采集台报告与随组维修条，
 * 并可在同一份卡带镜像尾部紧跟一个完整异机趟次。
 */
export function buildRepairDelivery(options: BuildRepairDeliveryOptions): RepairFixtureDelivery {
  const {
    cartridgeId, rigId, passId,
    groupCount = 1, groupSize = REPAIR_MIN_GROUP_DISCHARGE_FRAMES,
    revision = 2, seed = 20261211, minFrameBytes = REPAIR_MIN_DISCHARGE_FRAME_BYTES,
  } = options;
  const sweepCount = groupCount * groupSize;
  const calSeq = 1;
  const firstSweepSeq = calSeq + 1;
  const sealSeq = firstSweepSeq + sweepCount;

  const calibrationInput: TelemetryRecordInput = {
    revision, rigId, passId, recordSeq: calSeq,
    payload: {
      kind: RecordKind.CALIBRATION_ANCHOR,
      anchorEpoch: 10 + (passId % 1000), scalePermille: 1000, zeroOffsetKg: 0,
      maxSectorLoadKg: 50_000_000, maxCrestSettleUm: 2_000_000,
      ...(revision === 2 ? { noteTag: `rig-${rigId}-repair-cal` } : {}),
    },
  };
  const calibrationFrame = encodeTelemetryFrame(calibrationInput);

  const sweeps: RepairFixtureSweep[] = [];
  const allCells: SectorCell[] = [];
  let cursor = calibrationFrame.length; // 趟次档案以标定帧开头，偏移即来件绝对偏移
  for (let globalIndex = 0; globalIndex < sweepCount; globalIndex += 1) {
    const recordSeq = firstSweepSeq + globalIndex;
    const encoded = encodeSweepAtMinLength({
      revision, rigId, passId, recordSeq, globalIndex, seed, minFrameBytes: Math.max(minFrameBytes, 192),
    });
    const semanticDigest = computeSemanticDigest(rigId, passId, recordSeq, {
      kind: RecordKind.SLEW_SECTOR_SWEEP,
      sweepDurationSec: 45 + (globalIndex % 20),
      cells: encoded.cells,
      ...(encoded.noteTag !== "" ? { noteTag: encoded.noteTag } : {}),
    });
    const meta: RepairFixtureSweep = {
      globalSweepIndex: globalIndex,
      groupIndex: Math.floor(globalIndex / groupSize),
      frameIndexInGroup: globalIndex % groupSize,
      recordSeq, cells: encoded.cells, noteTag: encoded.noteTag,
      frame: encoded.frame, offset: cursor, length: encoded.frame.length,
      sha256: sha256Hex(encoded.frame), semanticDigest,
    };
    sweeps.push(meta);
    allCells.push(...encoded.cells);
    cursor += encoded.frame.length;
  }

  const sealInput = buildSealRecord({
    revision, rigId, passId, sealSeq, firstSweepSeq, sweepCount, allCells,
  });
  const sealFrame = encodeTelemetryFrame(sealInput);
  const passArchiveLength = cursor + sealFrame.length;

  const passArchive = Buffer.concat([
    calibrationFrame,
    ...sweeps.map((s) => s.frame),
    sealFrame,
  ]);
  if (passArchive.length !== passArchiveLength) throw new Error("趟次档案组装长度不一致");

  // 缺损规格索引。
  const defectByGroup = new Map<number, RepairDefectSpec>();
  for (const spec of options.defects ?? []) defectByGroup.set(spec.groupIndex, spec);

  const damagedCartridge = Buffer.from(passArchive);
  const reportIntervals: KnownDefectInterval[] = [];
  const groups: RepairFixtureGroup[] = [];
  const stripArtifacts: Buffer[] = [];

  for (let groupIndex = 0; groupIndex < groupCount; groupIndex += 1) {
    const groupSweeps = sweeps.filter((s) => s.groupIndex === groupIndex);
    const groupId = `RSG-${rigId}-${passId}-G${groupIndex}`;
    const spec = defectByGroup.get(groupIndex);
    let defect: RepairFixtureDefect | undefined;

    if (spec !== undefined) {
      const idxInGroup = spec.sweepIndexInGroup ?? 3;
      const sweep = groupSweeps[idxInGroup];
      if (sweep === undefined) throw new Error(`缺损帧组内索引越界: ${groupIndex}/${idxInGroup}`);
      const defectBytes = spec.defectBytes ?? REPAIR_MAX_LOCATED_DEFECT_BYTES;
      const relativeStart = sweep.length - defectBytes; // 坏尾窗口（含 CRC 尾部）
      const absoluteStart = sweep.offset + relativeStart;
      const replacementBytes = Buffer.from(passArchive.subarray(absoluteStart, absoluteStart + defectBytes));
      const rng = new Mulberry32Rng(seed + groupIndex * 7919 + idxInGroup * 131 + defectBytes);
      const damagedBytes = rng.nextBytes(defectBytes);
      damagedBytes.copy(damagedCartridge, absoluteStart);
      defect = { sweep, defectBytes, relativeStart, absoluteStart, replacementBytes, damagedBytes };
      reportIntervals.push({
        startOffset: absoluteStart,
        endOffset: absoluteStart + defectBytes,
        unreadableSha256: sha256Hex(damagedBytes),
        station: options.sourceStation ?? "collection-station",
      });
    }

    const entries: RepairStripFrameEntry[] = groupSweeps.map((s) => {
      const isDefectFrame = defect !== undefined && defect.sweep.globalSweepIndex === s.globalSweepIndex;
      const carryPatch = isDefectFrame && spec?.reportOnly !== true && (defect?.defectBytes ?? 0) <= REPAIR_MAX_LOCATED_DEFECT_BYTES;
      return {
        frameIndex: s.frameIndexInGroup,
        recordSeq: s.recordSeq,
        frameOffset: s.offset,
        frameLength: s.length,
        originalFrameSha256: s.sha256,
        semanticDigest: s.semanticDigest,
        defects: carryPatch && defect !== undefined
          ? [{ frameRelativeOffset: defect.relativeStart, byteLength: defect.defectBytes, replacementBytes: defect.replacementBytes }]
          : [],
      };
    });

    const stripGroup: RepairStripGroup = {
      schemaVersion: 1,
      stripGroupId: groupId,
      cartridgeId,
      rigId, passId, groupIndex,
      maxLocatedDefectBytes: REPAIR_MAX_LOCATED_DEFECT_BYTES,
      entries,
    };
    const stripArtifact = encodeRepairStripGroup(stripGroup);
    stripArtifacts.push(stripArtifact);
    groups.push({ groupIndex, groupId, strips: stripGroup, stripArtifact, sweeps: groupSweeps, defect });
  }

  // 紧跟的完整异机趟次（不同机组/趟次，全部帧完好）。
  let companion: RepairFixtureCompanion | undefined;
  let intactCartridge = Buffer.from(passArchive);
  let damagedCartridgeFull = damagedCartridge;
  if (options.companion !== false) {
    const companionSpec = options.companion === true || options.companion === undefined
      ? { rigId: rigId + 10, passId: passId + 10 }
      : options.companion;
    const companionRecords = buildSyntheticSealedPassRecords({
      revision: 2, rigId: companionSpec.rigId, passId: companionSpec.passId,
      ...(seed % 2 === 0 ? { fineSubGridPrecision: true } : {}),
    });
    const companionArchive = encodeTelemetryArchive(companionRecords);
    companion = { rigId: companionSpec.rigId, passId: companionSpec.passId, archive: companionArchive, records: companionRecords };
    intactCartridge = Buffer.concat([passArchive, companionArchive]);
    damagedCartridgeFull = Buffer.concat([damagedCartridge, companionArchive]);
  }

  return finalizeDelivery({
    cartridgeId, rigId, passId, intactCartridge, damagedCartridge: damagedCartridgeFull,
    passArchiveLength, reportIntervals, options, groups, stripArtifacts, extraStrips: [], companion, seed,
  });
}

interface FinalizeArgs {
  readonly cartridgeId: string; readonly rigId: number; readonly passId: number;
  readonly intactCartridge: Buffer; readonly damagedCartridge: Buffer; readonly passArchiveLength: number;
  readonly reportIntervals: CollectionDefectReport["intervals"];
  readonly options: BuildRepairDeliveryOptions;
  readonly groups: RepairFixtureGroup[];
  readonly stripArtifacts: Buffer[];
  readonly extraStrips: RepairFixtureDelivery["extraStrips"];
  readonly companion?: RepairFixtureCompanion;
  readonly seed: number;
}

function finalizeDelivery(args: FinalizeArgs): RepairFixtureDelivery {
  const report: CollectionDefectReport = {
    schemaVersion: 1,
    reportId: args.options.reportId ?? `DEF-${args.rigId}-${args.passId}`,
    cartridgeId: args.cartridgeId,
    sourceStation: args.options.sourceStation ?? "collection-station-01",
    intervals: [...args.reportIntervals].sort((a, b) => a.startOffset - b.startOffset),
  };
  const convention = validateSyntheticRepairConventions({
    groupFrameCounts: args.groups.map((g) => g.sweeps.length),
    groupFrameByteLengths: args.groups.map((g) => g.sweeps.map((s) => s.length)),
    stripArtifacts: args.stripArtifacts,
  });
  const budget = evaluateRepairStripBudget(
    args.stripArtifacts,
    args.groups.flatMap((g) => g.sweeps.map((s) => s.length)),
  );
  return {
    cartridgeId: args.cartridgeId, rigId: args.rigId, passId: args.passId,
    intactCartridge: args.intactCartridge, damagedCartridge: args.damagedCartridge,
    passArchiveLength: args.passArchiveLength, defectReport: report,
    groups: args.groups, stripArtifacts: args.stripArtifacts, extraStrips: args.extraStrips,
    companion: args.companion, convention, budget, seed: args.seed,
  };
}

/** 主验收场景：1 组 8 条 ≥192B 排料帧，第 4 条坏尾缺损 24B，尾部紧跟完整异机趟次。 */
export function buildMainRepairScenario(overrides: Partial<BuildRepairDeliveryOptions> = {}): RepairFixtureDelivery {
  return buildRepairDelivery({
    cartridgeId: "SBX-REPAIR-MAIN-810-11",
    rigId: 810, passId: 11,
    groupCount: 1, groupSize: 8, seed: 20261211,
    defects: [{ groupIndex: 0, sweepIndexInGroup: 3, defectBytes: 24 }],
    companion: { rigId: 811, passId: 21 },
    reportId: "DEF-810-11-MAIN",
    sourceStation: "collection-station-A",
    ...overrides,
  });
}

/** 第二条维修-only 上限场景：同一趟 2 个组各 8 条，各有一条坏尾缺损，共 2 条仅维修证据。 */
export function buildRepairLimitScenario(): RepairFixtureDelivery {
  return buildRepairDelivery({
    cartridgeId: "SBX-REPAIR-LIMIT-820-12",
    rigId: 820, passId: 12,
    groupCount: 2, groupSize: 8, seed: 20261212,
    defects: [
      { groupIndex: 0, sweepIndexInGroup: 2, defectBytes: 24 },
      { groupIndex: 1, sweepIndexInGroup: 5, defectBytes: 28 },
    ],
    companion: false,
    reportId: "DEF-820-12-LIMIT",
    sourceStation: "collection-station-B",
  });
}

/** 超 32 字节范围场景：采集台报告 40 字节坏尾区间，合规维修条不承载该补片。 */
export function buildOversizedDefectScenario(): RepairFixtureDelivery {
  return buildRepairDelivery({
    cartridgeId: "SBX-REPAIR-OVER-830-13",
    rigId: 830, passId: 13,
    groupCount: 1, groupSize: 8, seed: 20261213,
    defects: [{ groupIndex: 0, sweepIndexInGroup: 4, defectBytes: 40, reportOnly: true }],
    companion: false,
    reportId: "DEF-830-13-OVERSIZE",
    sourceStation: "collection-station-C",
  });
}

/**
 * 竞争维修资料场景：在主场景同帧位置上再追加一条断言不同原帧摘要的维修条，
 * 两份资料无法支持同一个原帧 → AMBIGUOUS 冲突。
 */
export function buildCompetingStripScenario(): RepairFixtureDelivery {
  const delivery = buildMainRepairScenario({
    cartridgeId: "SBX-REPAIR-CONFLICT-840-14",
    rigId: 840, passId: 14,
    defects: [{ groupIndex: 0, sweepIndexInGroup: 3, defectBytes: 24 }],
    companion: { rigId: 841, passId: 24 },
    reportId: "DEF-840-14-CONFLICT",
    sourceStation: "collection-station-D",
    seed: 20261214,
  });
  const primaryGroup = delivery.groups[0];
  const primaryDefect = primaryGroup?.defect;
  if (primaryGroup === undefined || primaryDefect === undefined) throw new Error("竞争场景缺少主维修组");
  const conflictEntryIndex = primaryDefect.sweep.frameIndexInGroup;
  const wrongPatch = new Mulberry32Rng(999).nextBytes(primaryDefect.defectBytes);
  const competingGroup: RepairStripGroup = {
    schemaVersion: 1,
    stripGroupId: `${primaryGroup.groupId}-COMPETING-B`,
    cartridgeId: delivery.cartridgeId,
    rigId: delivery.rigId,
    passId: delivery.passId,
    groupIndex: 0,
    maxLocatedDefectBytes: REPAIR_MAX_LOCATED_DEFECT_BYTES,
    entries: primaryGroup.strips.entries.map((entry) => {
      if (entry.frameIndex !== conflictEntryIndex) return entry;
      return {
        ...entry,
        // 另一份维修资料声称同一位置是另一个原帧（摘要不同、补片不同）。
        originalFrameSha256: sha256Hex(Buffer.concat([Buffer.from("competing-original-frame-"), wrongPatch])),
        semanticDigest: undefined,
        defects: [{
          frameRelativeOffset: primaryDefect.relativeStart,
          byteLength: primaryDefect.defectBytes,
          replacementBytes: wrongPatch,
        }],
      };
    }),
  };
  const competingArtifact = encodeRepairStripGroup(competingGroup);
  return {
    ...delivery,
    extraStrips: [{ group: competingGroup, artifact: competingArtifact, role: "competing-claim" }],
  };
}
