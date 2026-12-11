import { StreamScanResult } from "../capsule/streamScanner.js";
import type { RepairProvenance } from "../repair/repairReconciler.js";
import {
  CalibrationAnchorPayload, CorruptSpan, DecodedTelemetryFrame, PassSealDigestPayload,
  ProtocolRevision, RecordKind, SlewSectorSweepPayload, TrimCorrectionPayload,
} from "../types/contracts.js";

export type FrameDisposition =
  | "PRIMARY_ACCEPTED"
  | "EXACT_BYTE_REPLAY"
  | "CROSS_REVISION_EQUIVALENT"
  | "SEQUENCE_PAYLOAD_CONFLICT"
  | "REPAIR_STRIP_CONFIRMED";
export type PassAnomalyCode =
  | "UNCALIBRATED_SWEEP" | "TRIM_ON_SEALED_PASS" | "DUPLICATE_DISTINCT_SEAL"
  | "RETROGRADE_STRIDE_INDEX" | "SWEEP_AFTER_PASS_SEAL" | "REPAIR_MATERIAL_CONFLICT";

export interface FrameOccurrenceEvidence {
  readonly cartridgeId: string; readonly startOffset: number; readonly endOffset: number;
  readonly revision: ProtocolRevision; readonly rawSha256: string;
  readonly semanticDigest: string; readonly disposition: FrameDisposition;
}

export interface PassAnomalyRecord {
  readonly code: PassAnomalyCode; readonly recordSeq: number; readonly cartridgeId: string; readonly detail: string;
}

export interface StoredSweepRecord {
  readonly recordSeq: number; readonly payload: SlewSectorSweepPayload;
  readonly calibration: CalibrationAnchorPayload | undefined; readonly strideIndex: number;
}

export interface StoredTrimRecord {
  readonly recordSeq: number; readonly payload: TrimCorrectionPayload;
}

export interface StoredCorruptExposure {
  readonly cartridgeId: string; readonly span: CorruptSpan;
  readonly precedingSeq: number | undefined; readonly followingSeq: number | undefined;
}

export interface StrideCoordinateSnapshot {
  readonly rigId: number; readonly strideIndex: number; readonly stepDistanceDm: number;
  readonly pivotEastDm: number; readonly pivotNorthDm: number; readonly headingDeg: number;
}

export interface PassLedgerState {
  readonly rigId: number; readonly passId: number; strideIndex: number; quarantinedConflict: boolean;
  readonly conflictSeqs: Set<number>; readonly acceptedSeqs: Map<number, DecodedTelemetryFrame>;
  readonly sweeps: Map<number, StoredSweepRecord>; readonly trims: StoredTrimRecord[];
  sealFrame: { readonly recordSeq: number; readonly payload: PassSealDigestPayload } | undefined;
  readonly anomalies: PassAnomalyRecord[]; readonly corruptExposures: StoredCorruptExposure[];
}

export interface IngestCartridgeSummary {
  readonly cartridgeId: string; readonly acceptedPrimaryCount: number;
  readonly exactReplayCount: number; readonly crossRevisionEquivalentCount: number;
  readonly conflictCount: number; readonly corruptSpanCount: number;
}

const recordKey = (rigId: number, passId: number, recordSeq: number): string => `${rigId}:${passId}:${recordSeq}`;
const passKey = (rigId: number, passId: number): string => `${rigId}:${passId}`;
const strideKey = (rigId: number, strideIndex: number): string => `${rigId}:${strideIndex}`;

export class BenchKinematicsLedger {
  private readonly occurrencesByRecord = new Map<string, FrameOccurrenceEvidence[]>();
  private readonly primaryFrameByRecord = new Map<string, DecodedTelemetryFrame>();
  private readonly activeCalibrationByRig = new Map<number, CalibrationAnchorPayload>();
  private readonly activeStrideByRig = new Map<number, StrideCoordinateSnapshot>();
  private readonly strideSnapshots = new Map<string, StrideCoordinateSnapshot>();
  private readonly passes = new Map<string, PassLedgerState>();
  private readonly allCorruptSpans: Array<{ readonly cartridgeId: string; readonly span: CorruptSpan }> = [];
  /** 每个记录键当前生效的维修条确认依据（重建帧被采纳时登记）。 */
  private readonly repairProvenanceByRecord = new Map<string, RepairProvenance>();

  private exactReplayTotal = 0;
  private crossRevisionEquivalentTotal = 0;
  private conflictTotal = 0;

  public ingestScanResult(cartridgeId: string, scan: StreamScanResult): IngestCartridgeSummary {
    let acceptedPrimaryCount = 0, exactReplayCount = 0, crossRevisionEquivalentCount = 0, conflictCount = 0;
    for (const span of scan.corruptSpans) this.allCorruptSpans.push({ cartridgeId, span });
    for (const frame of scan.frames) {
      const disposition = this.classifyAndRecordOccurrence(cartridgeId, frame);
      if (disposition === "EXACT_BYTE_REPLAY") { exactReplayCount += 1; this.exactReplayTotal += 1; }
      else if (disposition === "CROSS_REVISION_EQUIVALENT") { crossRevisionEquivalentCount += 1; this.crossRevisionEquivalentTotal += 1; }
      else if (disposition === "SEQUENCE_PAYLOAD_CONFLICT") {
        conflictCount += 1; this.conflictTotal += 1;
        const pass = this.ensurePassState(frame.rigId, frame.passId);
        pass.quarantinedConflict = true; pass.conflictSeqs.add(frame.recordSeq);
      } else {
        acceptedPrimaryCount += 1;
        this.applyAcceptedFrame(cartridgeId, frame);
      }
    }
    this.linkCorruptSpansToPasses(cartridgeId, scan.frames, scan.corruptSpans);
    return { cartridgeId, acceptedPrimaryCount, exactReplayCount, crossRevisionEquivalentCount, conflictCount, corruptSpanCount: scan.corruptSpans.length };
  }

  public getPassStates(): readonly PassLedgerState[] {
    return [...this.passes.values()].sort((a, b) => (a.rigId !== b.rigId ? a.rigId - b.rigId : a.passId - b.passId));
  }
  public getPassState(rigId: number, passId: number): PassLedgerState | undefined { return this.passes.get(passKey(rigId, passId)); }
  public getStrideSnapshot(rigId: number, strideIndex: number): StrideCoordinateSnapshot {
    return this.strideSnapshots.get(strideKey(rigId, strideIndex)) ?? { rigId, strideIndex, stepDistanceDm: 0, pivotEastDm: 0, pivotNorthDm: 0, headingDeg: 0 };
  }
  public getRecordOccurrences(rigId: number, passId: number, recordSeq: number): readonly FrameOccurrenceEvidence[] {
    return this.occurrencesByRecord.get(recordKey(rigId, passId, recordSeq)) ?? [];
  }
  public getAllCorruptSpans(): ReadonlyArray<{ readonly cartridgeId: string; readonly span: CorruptSpan }> { return this.allCorruptSpans; }
  public getDeduplicationCounters(): { readonly exactReplayTotal: number; readonly crossRevisionEquivalentTotal: number; readonly conflictTotal: number } {
    return { exactReplayTotal: this.exactReplayTotal, crossRevisionEquivalentTotal: this.crossRevisionEquivalentTotal, conflictTotal: this.conflictTotal };
  }

  /**
   * 采纳一条由维修校验条唯一确认并按原格式重建的排料帧。
   * 与普通扫描帧走同一套入账/封签闭合逻辑，但 occurrence 标记为 REPAIR_STRIP_CONFIRMED，
   * 并保存原卡实际读数 + 维修条依据，供凭据双链路追查与后续原件复验。
   * 同序号已有同字节有效记录（例如重放顺序中原件先入账）时只补登记证据，不重复应用。
   */
  public ingestRepairConfirmedFrame(
    cartridgeId: string,
    frame: DecodedTelemetryFrame,
    provenance: RepairProvenance,
  ): { readonly applied: boolean; readonly alreadyAcceptedSameBytes: boolean } {
    const key = recordKey(frame.rigId, frame.passId, frame.recordSeq);
    const pass = this.ensurePassState(frame.rigId, frame.passId);
    const priorAccepted = pass.acceptedSeqs.get(frame.recordSeq);
    const alreadyAcceptedSameBytes = priorAccepted !== undefined && priorAccepted.rawSha256 === frame.rawSha256;

    if (this.primaryFrameByRecord.get(key) === undefined) this.primaryFrameByRecord.set(key, frame);
    const list = this.occurrencesByRecord.get(key) ?? [];
    const duplicateRepairOccurrence = list.some(
      (o) => o.disposition === "REPAIR_STRIP_CONFIRMED" && o.rawSha256 === frame.rawSha256
        && o.cartridgeId === cartridgeId,
    );
    if (!duplicateRepairOccurrence) {
      list.push({
        cartridgeId, startOffset: frame.startOffset, endOffset: frame.endOffset,
        revision: frame.revision, rawSha256: frame.rawSha256, semanticDigest: frame.semanticDigest,
        disposition: "REPAIR_STRIP_CONFIRMED",
      });
      this.occurrencesByRecord.set(key, list);
    }
    this.repairProvenanceByRecord.set(key, provenance);

    if (priorAccepted === undefined) {
      this.applyAcceptedFrame(cartridgeId, frame);
      return { applied: true, alreadyAcceptedSameBytes: false };
    }
    return { applied: false, alreadyAcceptedSameBytes };
  }

  /** 维修资料竞争或晚到异内容时，把趟次冻结为冲突并保留序号事实。 */
  public markRepairConflict(
    rigId: number, passId: number, recordSeq: number | undefined,
    cartridgeId: string, detail: string,
  ): void {
    const pass = this.ensurePassState(rigId, passId);
    pass.quarantinedConflict = true;
    if (recordSeq !== undefined) pass.conflictSeqs.add(recordSeq);
    pass.anomalies.push({
      code: "REPAIR_MATERIAL_CONFLICT",
      recordSeq: recordSeq ?? 0,
      cartridgeId,
      detail,
    });
  }

  public getRepairProvenance(rigId: number, passId: number, recordSeq: number): RepairProvenance | undefined {
    return this.repairProvenanceByRecord.get(recordKey(rigId, passId, recordSeq));
  }

  public getRepairProvenanceEntries(): ReadonlyArray<{
    readonly rigId: number; readonly passId: number; readonly recordSeq: number; readonly provenance: RepairProvenance;
  }> {
    const out: Array<{ rigId: number; passId: number; recordSeq: number; provenance: RepairProvenance }> = [];
    for (const [key, provenance] of this.repairProvenanceByRecord) {
      const [rigRaw, passRaw, seqRaw] = key.split(":");
      out.push({ rigId: Number(rigRaw), passId: Number(passRaw), recordSeq: Number(seqRaw), provenance });
    }
    return out.sort((a, b) => (a.rigId !== b.rigId ? a.rigId - b.rigId : a.passId !== b.passId ? a.passId - b.passId : a.recordSeq - b.recordSeq));
  }

  /**
   * 列出某趟仍“只靠维修材料支持”的入账序号：
   * 存在维修确认依据，且没有任何来自真实卡带扫描、字节哈希与采纳帧一致的 occurrence
   * （原件未提供同字节读数）。
   */
  public getRepairOnlySequences(rigId: number, passId: number): number[] {
    const pass = this.passes.get(passKey(rigId, passId));
    if (pass === undefined) return [];
    const out: number[] = [];
    for (const seq of [...pass.acceptedSeqs.keys()].sort((a, b) => a - b)) {
      const key = recordKey(rigId, passId, seq);
      if (!this.repairProvenanceByRecord.has(key)) continue;
      const accepted = pass.acceptedSeqs.get(seq);
      const occurrences = this.occurrencesByRecord.get(key) ?? [];
      const hasOriginalRead = occurrences.some(
        (o) => o.disposition !== "REPAIR_STRIP_CONFIRMED" && accepted !== undefined && o.rawSha256 === accepted.rawSha256,
      );
      if (!hasOriginalRead) out.push(seq);
    }
    return out;
  }

  /** 某趟已由原卡完整字节读数支持的入账序号。 */
  public getOriginalBackedSequences(rigId: number, passId: number): number[] {
    const pass = this.passes.get(passKey(rigId, passId));
    if (pass === undefined) return [];
    const repairOnly = new Set(this.getRepairOnlySequences(rigId, passId));
    return [...pass.acceptedSeqs.keys()].filter((seq) => !repairOnly.has(seq)).sort((a, b) => a - b);
  }

  private classifyAndRecordOccurrence(cartridgeId: string, frame: DecodedTelemetryFrame): FrameDisposition {
    const key = recordKey(frame.rigId, frame.passId, frame.recordSeq);
    const existing = this.primaryFrameByRecord.get(key);
    let disposition: FrameDisposition = "PRIMARY_ACCEPTED";
    if (existing === undefined) this.primaryFrameByRecord.set(key, frame);
    else if (existing.rawSha256 === frame.rawSha256) disposition = "EXACT_BYTE_REPLAY";
    else if (existing.semanticDigest === frame.semanticDigest) disposition = "CROSS_REVISION_EQUIVALENT";
    else disposition = "SEQUENCE_PAYLOAD_CONFLICT";
    const list = this.occurrencesByRecord.get(key) ?? [];
    list.push({
      cartridgeId, startOffset: frame.startOffset, endOffset: frame.endOffset,
      revision: frame.revision, rawSha256: frame.rawSha256, semanticDigest: frame.semanticDigest, disposition,
    });
    this.occurrencesByRecord.set(key, list);
    return disposition;
  }

  private ensureRigDefaultStride(rigId: number): StrideCoordinateSnapshot {
    const current = this.activeStrideByRig.get(rigId);
    if (current !== undefined) return current;
    const initial: StrideCoordinateSnapshot = { rigId, strideIndex: 0, stepDistanceDm: 0, pivotEastDm: 0, pivotNorthDm: 0, headingDeg: 0 };
    this.activeStrideByRig.set(rigId, initial);
    this.strideSnapshots.set(strideKey(rigId, 0), initial);
    return initial;
  }

  private ensurePassState(rigId: number, passId: number): PassLedgerState {
    const key = passKey(rigId, passId);
    const existing = this.passes.get(key);
    if (existing !== undefined) return existing;
    const created: PassLedgerState = {
      rigId, passId, strideIndex: this.ensureRigDefaultStride(rigId).strideIndex, quarantinedConflict: false,
      conflictSeqs: new Set<number>(), acceptedSeqs: new Map<number, DecodedTelemetryFrame>(),
      sweeps: new Map<number, StoredSweepRecord>(), trims: [], sealFrame: undefined, anomalies: [], corruptExposures: [],
    };
    this.passes.set(key, created);
    return created;
  }

  private applyAcceptedFrame(cartridgeId: string, frame: DecodedTelemetryFrame): void {
    const pass = this.ensurePassState(frame.rigId, frame.passId);
    pass.acceptedSeqs.set(frame.recordSeq, frame);
    const payload = frame.payload;
    switch (payload.kind) {
      case RecordKind.CALIBRATION_ANCHOR:
        this.activeCalibrationByRig.set(frame.rigId, payload);
        return;
      case RecordKind.STRIDE_RELOCATION: {
        const currentStride = this.ensureRigDefaultStride(frame.rigId);
        if (payload.strideIndex <= currentStride.strideIndex) {
          pass.anomalies.push({ code: "RETROGRADE_STRIDE_INDEX", recordSeq: frame.recordSeq, cartridgeId, detail: `步进号 ${payload.strideIndex} 未递增` });
          return;
        }
        const updated: StrideCoordinateSnapshot = {
          rigId: frame.rigId, strideIndex: payload.strideIndex, stepDistanceDm: payload.stepDistanceDm,
          pivotEastDm: payload.pivotEastDm, pivotNorthDm: payload.pivotNorthDm, headingDeg: payload.headingDeg,
        };
        this.activeStrideByRig.set(frame.rigId, updated);
        this.strideSnapshots.set(strideKey(frame.rigId, updated.strideIndex), updated);
        if (pass.sweeps.size === 0) pass.strideIndex = updated.strideIndex;
        return;
      }
      case RecordKind.SLEW_SECTOR_SWEEP: {
        if (pass.sealFrame !== undefined && frame.recordSeq > pass.sealFrame.recordSeq) {
          pass.anomalies.push({ code: "SWEEP_AFTER_PASS_SEAL", recordSeq: frame.recordSeq, cartridgeId, detail: "封签后出现越界排料帧" });
          return;
        }
        const calibration = this.activeCalibrationByRig.get(frame.rigId);
        if (pass.sweeps.size === 0) pass.strideIndex = this.ensureRigDefaultStride(frame.rigId).strideIndex;
        if (calibration === undefined) pass.anomalies.push({ code: "UNCALIBRATED_SWEEP", recordSeq: frame.recordSeq, cartridgeId, detail: "排料记录缺少标定基准" });
        pass.sweeps.set(frame.recordSeq, { recordSeq: frame.recordSeq, payload, calibration, strideIndex: pass.strideIndex });
        return;
      }
      case RecordKind.TRIM_CORRECTION:
        if (pass.sealFrame !== undefined) pass.anomalies.push({ code: "TRIM_ON_SEALED_PASS", recordSeq: frame.recordSeq, cartridgeId, detail: "已封签趟次拒绝零点订正" });
        else pass.trims.push({ recordSeq: frame.recordSeq, payload });
        return;
      case RecordKind.PASS_SEAL_DIGEST:
        if (pass.sealFrame !== undefined) {
          pass.anomalies.push({ code: "DUPLICATE_DISTINCT_SEAL", recordSeq: frame.recordSeq, cartridgeId, detail: "同一趟次出现多重封签帧" });
          pass.quarantinedConflict = true; pass.conflictSeqs.add(frame.recordSeq);
          return;
        }
        pass.sealFrame = { recordSeq: frame.recordSeq, payload };
        return;
    }
  }

  private linkCorruptSpansToPasses(cartridgeId: string, frames: readonly DecodedTelemetryFrame[], spans: readonly CorruptSpan[]): void {
    if (spans.length === 0 || frames.length === 0) return;
    for (const span of spans) {
      let prevFrame: DecodedTelemetryFrame | undefined;
      let nextFrame: DecodedTelemetryFrame | undefined;
      for (const f of frames) {
        if (f.endOffset <= span.startOffset) prevFrame = f;
        else if (f.startOffset >= span.endOffset && nextFrame === undefined) nextFrame = f;
      }
      const affectedKeys = new Set<string>();
      if (prevFrame !== undefined) affectedKeys.add(passKey(prevFrame.rigId, prevFrame.passId));
      if (nextFrame !== undefined) affectedKeys.add(passKey(nextFrame.rigId, nextFrame.passId));
      for (const key of affectedKeys) {
        const pass = this.passes.get(key);
        if (pass === undefined) continue;
        pass.corruptExposures.push({
          cartridgeId, span,
          precedingSeq: prevFrame !== undefined && passKey(prevFrame.rigId, prevFrame.passId) === key ? prevFrame.recordSeq : undefined,
          followingSeq: nextFrame !== undefined && passKey(nextFrame.rigId, nextFrame.passId) === key ? nextFrame.recordSeq : undefined,
        });
      }
    }
  }
}
