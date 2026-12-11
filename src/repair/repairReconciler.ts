import { decodeSingleFrameAt, parseFrameHeader } from "../capsule/envelope.js";
import { CodecFaultError, DecodedTelemetryFrame, sha256Hex } from "../types/contracts.js";
import {
  CollectionDefectReport, DecodedRepairStripGroup, KnownDefectInterval,
  REPAIR_MAX_LOCATED_DEFECT_BYTES, RepairReasonCode,
} from "./repairStrip.js";

/** 维修重建所依据的原卡实际读数与维修条依据，全部可序列化追溯。 */
export interface RepairProvenanceDefectInterval {
  readonly startOffset: number;
  readonly endOffset: number;
  readonly frameRelativeOffset: number;
  readonly byteLength: number;
  readonly unreadableSha256?: string;
}

export interface RepairProvenance {
  readonly cartridgeId: string;
  /** 受损帧在原卡镜像中的区间（按维修条登记位置）。 */
  readonly frameStartOffset: number;
  readonly frameEndOffset: number;
  /** 从原卡实际读出的受损帧字节哈希（含坏字节，区别于重建后的原帧哈希）。 */
  readonly actualFrameSha256: string;
  readonly reportId: string;
  readonly defectIntervals: readonly RepairProvenanceDefectInterval[];
  readonly stripGroupId: string;
  readonly stripArtifactSha256: string;
  readonly stripEntryFrameIndex: number;
  readonly boundOriginalFrameSha256: string;
}

export interface RepairCandidateRef {
  readonly stripGroupId: string;
  readonly stripArtifactSha256: string;
  readonly stripEntryFrameIndex: number;
  readonly rigId: number;
  readonly passId: number;
  readonly recordSeq: number;
  /** 维修条登记断言的原帧摘要。 */
  readonly boundOriginalFrameSha256: string;
  /** 实际补片并通过原格式校验后的候选完整帧哈希；未通过校验时等于登记断言。 */
  readonly candidateFrameSha256: string;
  readonly semanticDigest: string;
  readonly patchIntervals: readonly { readonly frameRelativeOffset: number; readonly byteLength: number }[];
  readonly headerIdentityConsistent: boolean;
  /** 补回字节后是否通过帧头/CRC/内层语义全部校验且哈希等于登记摘要。 */
  readonly verified: boolean;
  readonly verificationDetail?: string;
}

export type RepairFindingStatus =
  | "CONFIRMED"
  | "NEEDS_ORIGINAL"
  | "AMBIGUOUS"
  | "LATE_DISTINCT"
  | "CORROBORATED";

export interface RepairFrameFinding {
  /** 稳定事实键: rig:pass:seq 或 cartridge:frameOffset。 */
  readonly key: string;
  readonly rigId: number | undefined;
  readonly passId: number | undefined;
  readonly recordSeq: number | undefined;
  readonly cartridgeId: string;
  readonly frameOffset: number;
  readonly frameLength: number;
  readonly status: RepairFindingStatus;
  readonly reasonCode: RepairReasonCode;
  readonly message: string;
  readonly reportIntervalIndexes: readonly number[];
  readonly actualRead: {
    readonly startOffset: number;
    readonly endOffset: number;
    readonly actualFrameSha256: string;
    readonly intervalHashes: readonly { readonly startOffset: number; readonly endOffset: number; readonly sha256: string }[];
  };
  readonly candidates: readonly RepairCandidateRef[];
  readonly chosenCandidate?: RepairCandidateRef;
  /** CONFIRMED 时的重建完整帧（字节等于登记原帧）。 */
  readonly reconstructed?: DecodedTelemetryFrame;
  /** CONFIRMED 时的双链路凭据。 */
  readonly provenance?: RepairProvenance;
}

export interface RepairCartridgeSource {
  readonly cartridgeId: string;
  readonly bytes: Buffer;
  readonly rawSha256?: string;
}

export interface ReconcileRepairPackageInput {
  readonly report: CollectionDefectReport;
  readonly source: RepairCartridgeSource;
  /** 当前卡带已登记的全部维修条构件（含本包与历史提交，用于发现竞争材料）。 */
  readonly strips: readonly DecodedRepairStripGroup[];
  /** 查阅本趟当前已入账有效记录，用于识别晚到且内容不同的维修条。 */
  readonly existingAccepted?: (rigId: number, passId: number, recordSeq: number) => DecodedTelemetryFrame | undefined;
}

export interface RepairReconciliation {
  readonly findings: readonly RepairFrameFinding[];
  readonly confirmed: ReadonlyArray<{ readonly finding: RepairFrameFinding; readonly frame: DecodedTelemetryFrame; readonly provenance: RepairProvenance }>;
}

interface FrameCase {
  readonly cartridgeId: string;
  readonly frameOffset: number;
  readonly frameLength: number;
  readonly intervals: Array<{ readonly interval: KnownDefectInterval; readonly reportIndex: number }>;
}

interface MatchedBinding {
  readonly strip: DecodedRepairStripGroup;
  readonly entry: DecodedRepairStripGroup["entries"][number];
}

/** 把采集台区间按维修条登记的帧位置归并为“一个受损帧”事实。 */
function groupIntervalsIntoFrameCases(
  report: CollectionDefectReport,
  strips: readonly DecodedRepairStripGroup[],
): FrameCase[] {
  const cases = new Map<string, FrameCase>();
  for (let idx = 0; idx < report.intervals.length; idx += 1) {
    const interval = report.intervals[idx];
    if (interval === undefined) continue;
    let matched: { frameOffset: number; frameLength: number } | undefined;
    for (const strip of strips) {
      if (strip.cartridgeId !== report.cartridgeId) continue;
      for (const entry of strip.entries) {
        const end = entry.frameOffset + entry.frameLength;
        if (interval.startOffset >= entry.frameOffset && interval.endOffset <= end) {
          matched = { frameOffset: entry.frameOffset, frameLength: entry.frameLength };
          break;
        }
      }
      if (matched !== undefined) break;
    }
    // 维修条尚未登记位置时，退化为按区间自身坐标成案（后续无候选 → 需补原件）。
    const frameOffset = matched?.frameOffset ?? interval.startOffset;
    const frameLength = matched?.frameLength ?? (interval.endOffset - interval.startOffset);
    const key = `${report.cartridgeId}:${frameOffset}`;
    const existing = cases.get(key);
    if (existing !== undefined) {
      existing.intervals.push({ interval, reportIndex: idx });
    } else {
      cases.set(key, {
        cartridgeId: report.cartridgeId, frameOffset, frameLength,
        intervals: [{ interval, reportIndex: idx }],
      });
    }
  }
  return [...cases.values()].sort((a, b) => a.frameOffset - b.frameOffset);
}

function headerIdentityConsistent(source: RepairCartridgeSource, binding: MatchedBinding): boolean {
  try {
    const header = parseFrameHeader(source.bytes, binding.entry.frameOffset, 0);
    return header.rigId === binding.strip.rigId
      && header.passId === binding.strip.passId
      && header.recordSeq === binding.entry.recordSeq;
  } catch {
    // 坏尾场景帧头通常仍可读；帧头自身损坏时由完整帧 CRC 与摘要兜底确认。
    return false;
  }
}

/** 对一条维修绑定执行原位补片并走完整原格式解码校验。 */
function verifyBinding(
  source: RepairCartridgeSource,
  binding: MatchedBinding,
): { readonly ref: RepairCandidateRef; readonly patched?: Buffer; readonly frame?: DecodedTelemetryFrame } {
  const { strip, entry } = binding;
  const frameEnd = entry.frameOffset + entry.frameLength;
  const baseRef: RepairCandidateRef = {
    stripGroupId: strip.stripGroupId,
    stripArtifactSha256: strip.stripArtifactSha256,
    stripEntryFrameIndex: entry.frameIndex,
    rigId: strip.rigId,
    passId: strip.passId,
    recordSeq: entry.recordSeq,
    boundOriginalFrameSha256: entry.originalFrameSha256,
    candidateFrameSha256: entry.originalFrameSha256,
    semanticDigest: entry.semanticDigest ?? "",
    patchIntervals: entry.defects.map((d) => ({ frameRelativeOffset: d.frameRelativeOffset, byteLength: d.byteLength })),
    headerIdentityConsistent: headerIdentityConsistent(source, binding),
    verified: false,
  };
  if (entry.frameOffset < 0 || frameEnd > source.bytes.length) {
    return { ref: { ...baseRef, verificationDetail: "维修条登记位置超出卡带字节范围" } };
  }
  const actualFrame = Buffer.from(source.bytes.subarray(entry.frameOffset, frameEnd));
  if (actualFrame.length !== entry.frameLength) {
    return { ref: { ...baseRef, verificationDetail: `登记帧长 ${entry.frameLength} 与实际区间 ${actualFrame.length} 不符` } };
  }
  const patched = Buffer.from(actualFrame);
  for (const defect of entry.defects) {
    if (defect.frameRelativeOffset < 0 || defect.frameRelativeOffset + defect.byteLength > patched.length) {
      return { ref: { ...baseRef, verificationDetail: "补片偏移越界" } };
    }
    defect.replacementBytes.copy(patched, defect.frameRelativeOffset);
  }
  let frame: DecodedTelemetryFrame;
  try {
    frame = decodeSingleFrameAt(patched, 0, entry.frameOffset);
  } catch (err) {
    return {
      ref: {
        ...baseRef,
        verificationDetail: `重建帧重解码失败: ${err instanceof CodecFaultError ? `${err.faultCode} ${err.message}` : String(err)}`,
      },
    };
  }
  const candidateFrameSha256 = sha256Hex(patched);
  if (candidateFrameSha256 !== entry.originalFrameSha256) {
    return {
      ref: { ...baseRef, candidateFrameSha256, semanticDigest: frame.semanticDigest, verificationDetail: "补回后完整帧哈希与登记原帧摘要不一致" },
      patched, frame,
    };
  }
  if (entry.semanticDigest !== undefined && entry.semanticDigest !== frame.semanticDigest) {
    return { ref: { ...baseRef, candidateFrameSha256, semanticDigest: frame.semanticDigest, verificationDetail: "重建帧逻辑摘要与登记摘要不一致" }, patched, frame };
  }
  return {
    ref: { ...baseRef, candidateFrameSha256, semanticDigest: frame.semanticDigest, verified: true },
    patched, frame,
  };
}

/**
 * 离线维修对账：把采集台实际缺损区间与一组维修条依据交叉验证，
 * 产出逐帧可查事实；仅在唯一确认时给出重建帧与双链路凭据。
 */
export function reconcileRepairPackage(input: ReconcileRepairPackageInput): RepairReconciliation {
  const { report, source, strips } = input;
  const findings: RepairFrameFinding[] = [];
  const confirmed: Array<{ readonly finding: RepairFrameFinding; readonly frame: DecodedTelemetryFrame; readonly provenance: RepairProvenance }> = [];
  const cases = groupIntervalsIntoFrameCases(report, strips);

  for (const frameCase of cases) {
    const { frameOffset, frameLength } = frameCase;
    const frameEnd = frameOffset + frameLength;
    const actualFrameSlice = source.bytes.subarray(frameOffset, Math.min(frameEnd, source.bytes.length));
    const actualFrameSha256 = sha256Hex(actualFrameSlice);
    const intervalHashes = frameCase.intervals.map(({ interval }) => ({
      startOffset: interval.startOffset,
      endOffset: interval.endOffset,
      sha256: interval.unreadableSha256 ?? sha256Hex(source.bytes.subarray(interval.startOffset, interval.endOffset)),
    }));
    const reportIntervalIndexes = frameCase.intervals.map((x) => x.reportIndex);
    const locatedBytes = frameCase.intervals.reduce((sum, x) => sum + (x.interval.endOffset - x.interval.startOffset), 0);

    const baseActualRead = {
      startOffset: frameOffset, endOffset: frameEnd, actualFrameSha256, intervalHashes,
    };

    // 字段红线：单帧已定位缺损超过 32 字节，维修条不得承担，继续报告补原件。
    if (locatedBytes > REPAIR_MAX_LOCATED_DEFECT_BYTES) {
      const identityBinding = strips
        .filter((s) => s.cartridgeId === report.cartridgeId)
        .flatMap((s) => s.entries.map((e) => ({ strip: s, entry: e })))
        .find(({ entry }) => entry.frameOffset === frameOffset && entry.frameLength === frameLength);
      findings.push({
        key: `${report.cartridgeId}:${frameOffset}`,
        rigId: identityBinding?.strip.rigId,
        passId: identityBinding?.strip.passId,
        recordSeq: identityBinding?.entry.recordSeq,
        cartridgeId: report.cartridgeId, frameOffset, frameLength,
        status: "NEEDS_ORIGINAL",
        reasonCode: "REPAIR_DEFECT_RANGE_EXCEEDS_32",
        message: `帧区间 [${frameOffset},${frameEnd}) 已定位缺损 ${locatedBytes} 字节超过 ${REPAIR_MAX_LOCATED_DEFECT_BYTES} 字节上限，需补原始卡带`,
        reportIntervalIndexes, actualRead: baseActualRead, candidates: [],
      });
      continue;
    }

    // 收集所有绑定到该帧位置且补片覆盖报告区间的维修条登记。
    const matches: MatchedBinding[] = [];
    for (const strip of strips) {
      if (strip.cartridgeId !== report.cartridgeId) continue;
      for (const entry of strip.entries) {
        if (entry.frameOffset !== frameOffset || entry.frameLength !== frameLength) continue;
        const coversReport = frameCase.intervals.every(({ interval }) => {
          const relStart = interval.startOffset - entry.frameOffset;
          const len = interval.endOffset - interval.startOffset;
          return entry.defects.some((d) => d.frameRelativeOffset === relStart && d.byteLength === len)
            || entry.defects.some((d) => relStart >= d.frameRelativeOffset && relStart + len <= d.frameRelativeOffset + d.byteLength);
        });
        if (coversReport) matches.push({ strip, entry });
      }
    }

    if (matches.length === 0) {
      findings.push({
        key: `${report.cartridgeId}:${frameOffset}`,
        rigId: undefined, passId: undefined, recordSeq: undefined,
        cartridgeId: report.cartridgeId, frameOffset, frameLength,
        status: "NEEDS_ORIGINAL",
        reasonCode: "REPAIR_NO_BINDING_STRIP",
        message: `缺损帧区间 [${frameOffset},${frameEnd}) 没有任何维修条登记可绑定，需补原始卡带`,
        reportIntervalIndexes, actualRead: baseActualRead, candidates: [],
      });
      continue;
    }

    const verifications = matches.map((binding) => ({ binding, result: verifyBinding(source, binding) }));
    const candidates = verifications.map((v) => v.result.ref);
    const distinctClaims = new Set(candidates.map((c) => c.boundOriginalFrameSha256));
    const firstBinding = matches[0];
    const firstRef = candidates[0];

    // 两份维修资料断言了不同原帧 → 支持不了同一个原帧：冲突，全部候选事实保留。
    if (distinctClaims.size > 1) {
      findings.push({
        key: `${report.cartridgeId}:${frameOffset}`,
        rigId: firstBinding?.strip.rigId, passId: firstBinding?.strip.passId, recordSeq: firstBinding?.entry.recordSeq,
        cartridgeId: report.cartridgeId, frameOffset, frameLength,
        status: "AMBIGUOUS",
        reasonCode: "REPAIR_AMBIGUOUS_MATERIAL",
        message: `两份及以上维修资料对同一帧 [${frameOffset},${frameEnd}) 给出不同原帧摘要，无法唯一确认`,
        reportIntervalIndexes, actualRead: baseActualRead, candidates, chosenCandidate: firstRef,
      });
      continue;
    }

    const verified = verifications.filter((v) => v.result.ref.verified && v.result.frame !== undefined);
    if (verified.length === 0) {
      const details = verifications.map((v) => v.result.ref.verificationDetail ?? "校验失败").join("；");
      findings.push({
        key: `${report.cartridgeId}:${frameOffset}`,
        rigId: firstBinding?.strip.rigId, passId: firstBinding?.strip.passId, recordSeq: firstBinding?.entry.recordSeq,
        cartridgeId: report.cartridgeId, frameOffset, frameLength,
        status: "NEEDS_ORIGINAL",
        reasonCode: "REPAIR_PATCH_VERIFY_FAILED",
        message: `维修材料补回后未能通过原格式校验: ${details}`,
        reportIntervalIndexes, actualRead: baseActualRead, candidates,
      });
      continue;
    }

    // 同一断言的多份相同维修资料互为重复佐证，取首个通过完整校验的候选。
    const chosen = verified[0];
    if (chosen === undefined || chosen.result.frame === undefined) continue;
    const ref = chosen.result.ref;
    const frame = chosen.result.frame;
    const key = `${ref.rigId}:${ref.passId}:${ref.recordSeq}`;

    // 维修条晚到且本趟已有另一份内容不同的有效记录 → 冲突，不得覆盖既有记录。
    const existing = input.existingAccepted?.(ref.rigId, ref.passId, ref.recordSeq);
    if (existing !== undefined && existing.rawSha256 !== ref.candidateFrameSha256) {
      findings.push({
        key, rigId: ref.rigId, passId: ref.passId, recordSeq: ref.recordSeq,
        cartridgeId: report.cartridgeId, frameOffset, frameLength,
        status: "LATE_DISTINCT",
        reasonCode: "REPAIR_LATE_DISTINCT_RECORD",
        message: `维修条晚到：趟次 ${ref.rigId}/${ref.passId} 序号 ${ref.recordSeq} 已有内容不同的有效记录 ${existing.rawSha256.slice(0, 12)}，维修候选为 ${ref.candidateFrameSha256.slice(0, 12)}`,
        reportIntervalIndexes, actualRead: baseActualRead, candidates, chosenCandidate: ref,
      });
      continue;
    }

    if (existing !== undefined) {
      findings.push({
        key, rigId: ref.rigId, passId: ref.passId, recordSeq: ref.recordSeq,
        cartridgeId: report.cartridgeId, frameOffset, frameLength,
        status: "CORROBORATED",
        reasonCode: "REPAIR_CORROBORATED",
        message: `维修条与本趟已入账有效记录一致，作为佐证保留`,
        reportIntervalIndexes, actualRead: baseActualRead, candidates, chosenCandidate: ref,
      });
      continue;
    }

    const provenance: RepairProvenance = {
      cartridgeId: report.cartridgeId,
      frameStartOffset: frameOffset,
      frameEndOffset: frameEnd,
      actualFrameSha256,
      reportId: report.reportId,
      defectIntervals: frameCase.intervals.map(({ interval }) => ({
        startOffset: interval.startOffset,
        endOffset: interval.endOffset,
        frameRelativeOffset: interval.startOffset - frameOffset,
        byteLength: interval.endOffset - interval.startOffset,
        ...(interval.unreadableSha256 !== undefined ? { unreadableSha256: interval.unreadableSha256 } : {}),
      })),
      stripGroupId: ref.stripGroupId,
      stripArtifactSha256: ref.stripArtifactSha256,
      stripEntryFrameIndex: ref.stripEntryFrameIndex,
      boundOriginalFrameSha256: ref.boundOriginalFrameSha256,
    };
    const finding: RepairFrameFinding = {
      key, rigId: ref.rigId, passId: ref.passId, recordSeq: ref.recordSeq,
      cartridgeId: report.cartridgeId, frameOffset, frameLength,
      status: "CONFIRMED",
      reasonCode: "REPAIR_CONFIRMED",
      message: `维修条 ${ref.stripGroupId} 唯一确认帧 ${ref.rigId}/${ref.passId}#${ref.recordSeq}，补回 ${locatedBytes} 字节并通过原格式全部校验`,
      reportIntervalIndexes, actualRead: baseActualRead, candidates, chosenCandidate: ref,
      reconstructed: frame, provenance,
    };
    findings.push(finding);
    confirmed.push({ finding, frame, provenance });
  }

  return { findings, confirmed };
}
