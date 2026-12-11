import * as fs from "node:fs";
import * as path from "node:path";
import { BenchKinematicsLedger, IngestCartridgeSummary, StrideCoordinateSnapshot } from "../bench/kinematicsLedger.js";
import { CommissioningAuditReport, PassAuditor } from "../bench/passAuditor.js";
import { decodeSingleFrameAt } from "../capsule/envelope.js";
import { scanTelemetryBuffer, StreamScannerOptions } from "../capsule/streamScanner.js";
import {
  AUTO_RELEASE_MAX_REPAIR_ONLY_FRAMES,
  CollectionDefectReport,
  DecodedRepairStripGroup,
  RepairStripGroup,
  decodeRepairStripGroup,
  encodeCollectionDefectReport,
  encodeRepairStripGroup,
  parseCollectionDefectReport,
} from "../repair/repairStrip.js";
import {
  RepairFrameFinding,
  reconcileRepairPackage,
} from "../repair/repairReconciler.js";
import { PassRepairReview, evaluatePassRepairReview } from "../repair/repairReview.js";
import { CorruptSpan, sha256Hex } from "../types/contracts.js";

export class JournalIntegrityError extends Error {
  public readonly reasonCode: string;
  public constructor(reasonCode: string, message: string) {
    super(message);
    this.name = "JournalIntegrityError";
    this.reasonCode = reasonCode;
  }
}

export interface StoredCartridgeEntry {
  readonly ingestOrder: number;
  readonly cartridgeId: string;
  readonly blobRelativePath: string;
  readonly byteLength: number;
  readonly rawSha256: string;
  readonly decodedFrameCount: number;
  readonly corruptSpans: readonly CorruptSpan[];
}

export interface CertifiedFrameSliceRef {
  readonly recordSeq: number;
  readonly cartridgeId: string;
  readonly startOffset: number;
  readonly endOffset: number;
  readonly rawSha256: string;
  readonly semanticDigest: string;
}

/** 放行凭据中一条维修-only 切片的双链路追溯（原卡实际读数 + 维修条依据）。 */
export interface RepairCertificateAttestation {
  readonly recordSeq: number;
  readonly evidenceMode: "REPAIR_STRIP";
  readonly cartridgeId: string;
  readonly frameStartOffset: number;
  readonly frameEndOffset: number;
  /** 原卡该帧区间的实际读数哈希（含介质坏字节）。 */
  readonly actualFrameSha256: string;
  readonly reportId: string;
  readonly defectIntervals: readonly {
    readonly startOffset: number; readonly endOffset: number;
    readonly frameRelativeOffset: number; readonly byteLength: number;
    readonly unreadableSha256?: string;
  }[];
  readonly stripGroupId: string;
  readonly stripArtifactSha256: string;
  readonly stripEntryFrameIndex: number;
  readonly boundOriginalFrameSha256: string;
}

export interface CommissioningReleaseCertificate {
  readonly certificateId: string;
  readonly rigId: number;
  readonly passId: number;
  readonly strideCoordinate: StrideCoordinateSnapshot;
  readonly calibratedMassKg: number;
  readonly peakTorqueNm: number;
  readonly sweepCount: number;
  readonly frameSlices: readonly CertifiedFrameSliceRef[];
  /** 仅靠维修材料确认的切片及其追溯依据；全部为原件证据时为空数组。 */
  readonly repairAttestations: readonly RepairCertificateAttestation[];
  readonly certificateDigest: string;
}

export interface StoredRepairStrip {
  readonly stripGroupId: string;
  readonly cartridgeId: string;
  readonly blobRelativePath: string;
  readonly byteLength: number;
  /** 整个维修条构件（含组封存摘要）哈希。 */
  readonly stripSha256: string;
  /** 去掉末尾封存摘要的正文哈希。 */
  readonly groupBodySha256: string;
  readonly rigId: number;
  readonly passId: number;
  readonly groupIndex: number;
  readonly entryCount: number;
}

export interface StoredDefectReport {
  readonly reportId: string;
  readonly cartridgeId: string;
  readonly reportRelativePath: string;
  readonly byteLength: number;
  readonly reportSha256: string;
  readonly report: CollectionDefectReport;
}

export interface StoredRepairPackage {
  readonly packageId: string;
  readonly fingerprint: string;
  readonly cartridgeId: string;
  readonly reportId: string;
  readonly stripGroupIds: readonly string[];
  readonly submittedOrder: number;
  readonly findingStatuses: readonly {
    readonly rigId: number; readonly passId: number; readonly recordSeq: number | undefined;
    readonly status: string; readonly reasonCode: string;
  }[];
}

export interface EvidenceEvent {
  readonly order: number;
  readonly kind: "REPAIR_CONFIRMED" | "ORIGINAL_CARD_ARRIVAL" | "REPAIR_CONFLICT";
  readonly rigId: number;
  readonly passId: number;
  readonly recordSeq?: number;
  readonly cartridgeId: string;
  readonly packageId?: string;
  readonly stripGroupId?: string;
  readonly detail: string;
}

export interface RepairFindingRecord {
  readonly packageId: string;
  readonly finding: RepairFrameFinding;
}

interface PersistedJournalManifestV1 {
  readonly schemaVersion: 1;
  readonly entries: readonly StoredCartridgeEntry[];
  readonly certificates: readonly CommissioningReleaseCertificate[];
  readonly manifestBodySha256: string;
}

interface PersistedJournalManifestV2Body {
  readonly schemaVersion: 2;
  readonly entries: readonly StoredCartridgeEntry[];
  readonly certificates: readonly CommissioningReleaseCertificate[];
  readonly repairStrips: readonly StoredRepairStrip[];
  readonly defectReports: readonly StoredDefectReport[];
  readonly repairPackages: readonly StoredRepairPackage[];
  readonly evidenceEvents: readonly EvidenceEvent[];
}

interface PersistedJournalManifestV2 extends PersistedJournalManifestV2Body {
  readonly manifestBodySha256: string;
}

export interface CartridgeIngestReceipt {
  readonly entry: StoredCartridgeEntry;
  readonly summary: IngestCartridgeSummary;
  readonly auditReport: CommissioningAuditReport;
}

export interface CertificateVerificationResult {
  readonly valid: boolean;
  readonly certificateId: string;
  readonly verifiedFrameCount: number;
  readonly repairBackedFrameCount?: number;
  readonly failureReason?: string;
}

export interface ApplyRepairPackageInput {
  readonly packageId?: string;
  readonly cartridgeId: string;
  readonly defectReport: CollectionDefectReport | Uint8Array | string;
  /** 随本包提交的维修条（组对象或已编码构件）；也可事先 registerRepairStrip。 */
  readonly strips?: readonly (RepairStripGroup | Uint8Array)[];
}

export interface RepairPackageReceipt {
  readonly packageRecord: StoredRepairPackage;
  readonly report: StoredDefectReport;
  readonly stripRecords: readonly StoredRepairStrip[];
  readonly findings: readonly RepairFrameFinding[];
  readonly reviews: readonly PassRepairReview[];
  readonly auditReport: CommissioningAuditReport;
  readonly duplicate: boolean;
}

export interface RepairDelivery {
  readonly packageId?: string;
  readonly cartridgeId: string;
  readonly cartridgeBytes: Uint8Array;
  readonly defectReport: CollectionDefectReport | Uint8Array | string;
  readonly strips?: readonly (RepairStripGroup | Uint8Array)[];
}

export interface PassReleaseReassessment extends PassRepairReview {
  readonly eligibleForAutoRelease: boolean;
  readonly priorCertificateIds: readonly string[];
  readonly evidenceHistory: readonly EvidenceEvent[];
}

function sanitizeIdForFilename(id: string): string {
  const cleaned = id.replace(/[^A-Za-z0-9_.-]+/g, "_").slice(0, 48);
  return cleaned.length > 0 ? cleaned : "cartridge";
}

const computeManifestBodyDigestV1 = (body: {
  readonly schemaVersion: 1; readonly entries: readonly StoredCartridgeEntry[];
  readonly certificates: readonly CommissioningReleaseCertificate[];
}): string => sha256Hex(JSON.stringify(body));

const computeManifestBodyDigestV2 = (body: PersistedJournalManifestV2Body): string =>
  sha256Hex(JSON.stringify(body));

function writeFileAtomic(targetPath: string, data: Uint8Array | string): void {
  const dir = path.dirname(targetPath);
  fs.mkdirSync(dir, { recursive: true });
  const tmpPath = path.join(dir, `${path.basename(targetPath)}.tmp.${process.pid}.${Date.now()}`);
  fs.writeFileSync(tmpPath, data);
  fs.renameSync(tmpPath, targetPath);
}

export class CartridgeJournalStore {
  private readonly storeDir: string;
  private readonly blobsDir: string;
  private readonly repairBlobsDir: string;
  private readonly repairReportsDir: string;
  private readonly manifestPath: string;
  private readonly scannerOptions: StreamScannerOptions;
  private readonly ledger = new BenchKinematicsLedger();
  private readonly auditor = new PassAuditor();
  private readonly entries: StoredCartridgeEntry[] = [];
  private readonly certificates: CommissioningReleaseCertificate[] = [];
  private readonly repairStripRecords: StoredRepairStrip[] = [];
  private readonly defectReportRecords: StoredDefectReport[] = [];
  private readonly repairPackages: StoredRepairPackage[] = [];
  private readonly evidenceEvents: EvidenceEvent[] = [];
  private readonly repairFindingRecords: RepairFindingRecord[] = [];
  private readonly evidenceEventKeys = new Set<string>();
  private readonly cleanedTempFiles: string[] = [];

  private constructor(storeDir: string, scannerOptions: StreamScannerOptions = {}) {
    this.storeDir = path.resolve(storeDir);
    this.blobsDir = path.join(this.storeDir, "blobs");
    this.repairBlobsDir = path.join(this.storeDir, "repair-blobs");
    this.repairReportsDir = path.join(this.storeDir, "repair-reports");
    this.manifestPath = path.join(this.storeDir, "manifest.json");
    this.scannerOptions = { recover: true, ...scannerOptions };
  }

  public static openOrRecover(storeDir: string, scannerOptions: StreamScannerOptions = {}): CartridgeJournalStore {
    const store = new CartridgeJournalStore(storeDir, scannerOptions);
    store.initializeAndReplay();
    return store;
  }

  public getCleanedTempFiles(): readonly string[] { return this.cleanedTempFiles; }
  public getEntries(): readonly StoredCartridgeEntry[] { return [...this.entries]; }
  public getCertificates(): readonly CommissioningReleaseCertificate[] { return [...this.certificates]; }
  public getLedger(): BenchKinematicsLedger { return this.ledger; }
  public auditCurrentState(): CommissioningAuditReport { return this.auditor.auditLedger(this.ledger); }
  public getRepairStripRecords(): readonly StoredRepairStrip[] { return [...this.repairStripRecords]; }
  public getDefectReportRecords(): readonly StoredDefectReport[] { return [...this.defectReportRecords]; }
  public getRepairPackages(): readonly StoredRepairPackage[] { return [...this.repairPackages]; }
  public getEvidenceEvents(): readonly EvidenceEvent[] { return [...this.evidenceEvents]; }
  public getRepairFindings(cartridgeId?: string): readonly RepairFindingRecord[] {
    return this.repairFindingRecords.filter((r) => cartridgeId === undefined || r.finding.cartridgeId === cartridgeId);
  }

  public ingestCartridge(cartridgeId: string, rawBytes: Uint8Array): CartridgeIngestReceipt {
    if (cartridgeId.trim().length === 0) throw new JournalIntegrityError("EMPTY_CARTRIDGE_ID", "卡带标识不得为空");
    const order = this.entries.length + 1;
    const fileName = `${String(order).padStart(4, "0")}-${sanitizeIdForFilename(cartridgeId)}.bin`;
    const relativeBlob = path.posix.join("blobs", fileName);
    const rawCopy = Buffer.from(rawBytes);
    writeFileAtomic(path.join(this.storeDir, "blobs", fileName), rawCopy);

    const scanResult = scanTelemetryBuffer(rawCopy, this.scannerOptions);
    const entry: StoredCartridgeEntry = {
      ingestOrder: order, cartridgeId, blobRelativePath: relativeBlob, byteLength: rawCopy.length,
      rawSha256: sha256Hex(rawCopy), decodedFrameCount: scanResult.frames.length, corruptSpans: scanResult.corruptSpans,
    };
    this.entries.push(entry);
    const summary = this.ledger.ingestScanResult(cartridgeId, scanResult);
    this.recordOriginalArrivals(cartridgeId, scanResult.frames);
    this.persistManifest();
    return { entry, summary, auditReport: this.auditor.auditLedger(this.ledger) };
  }

  /** 完整导入入口：先按原路径入账卡带实际读数，再提交采集台缺损报告与维修条并完成对账。 */
  public importRepairDelivery(delivery: RepairDelivery): {
    readonly cartridgeReceipt: CartridgeIngestReceipt;
    readonly repairReceipt: RepairPackageReceipt;
  } {
    const cartridgeReceipt = this.ingestCartridge(delivery.cartridgeId, delivery.cartridgeBytes);
    const repairReceipt = this.applyRepairPackage({
      packageId: delivery.packageId,
      cartridgeId: delivery.cartridgeId,
      defectReport: delivery.defectReport,
      strips: delivery.strips,
    });
    return { cartridgeReceipt, repairReceipt };
  }

  public registerRepairStrip(strip: RepairStripGroup | Uint8Array): StoredRepairStrip {
    const isGroupObject = Array.isArray((strip as RepairStripGroup).entries);
    const artifact = isGroupObject ? encodeRepairStripGroup(strip as RepairStripGroup) : Buffer.from(strip as Uint8Array);
    const decoded = decodeRepairStripGroup(artifact);
    const existing = this.repairStripRecords.find((r) => r.stripSha256 === decoded.stripArtifactSha256);
    if (existing !== undefined) return existing;

    const order = this.repairStripRecords.length + 1;
    const fileName = `${String(order).padStart(4, "0")}-${sanitizeIdForFilename(decoded.stripGroupId)}.rsb`;
    const relativeBlob = path.posix.join("repair-blobs", fileName);
    writeFileAtomic(path.join(this.storeDir, "repair-blobs", fileName), artifact);
    const record: StoredRepairStrip = {
      stripGroupId: decoded.stripGroupId, cartridgeId: decoded.cartridgeId,
      blobRelativePath: relativeBlob, byteLength: artifact.length,
      stripSha256: decoded.stripArtifactSha256,
      groupBodySha256: sha256Hex(artifact.subarray(0, artifact.length - 32)),
      rigId: decoded.rigId, passId: decoded.passId, groupIndex: decoded.groupIndex,
      entryCount: decoded.entries.length,
    };
    this.repairStripRecords.push(record);
    this.persistManifest();
    return record;
  }

  public submitDefectReport(report: CollectionDefectReport): StoredDefectReport {
    const encoded = encodeCollectionDefectReport(report);
    const reportSha256 = sha256Hex(encoded);
    const existing = this.defectReportRecords.find((r) => r.reportId === report.reportId);
    if (existing !== undefined) {
      if (existing.reportSha256 !== reportSha256) {
        throw new JournalIntegrityError("DUPLICATE_DEFECT_REPORT", `缺损报告编号 ${report.reportId} 已存在且内容不同`);
      }
      return existing;
    }
    const fileName = `${sanitizeIdForFilename(report.reportId)}.json`;
    const relativePath = path.posix.join("repair-reports", fileName);
    writeFileAtomic(path.join(this.storeDir, relativePath), encoded);
    const record: StoredDefectReport = {
      reportId: report.reportId, cartridgeId: report.cartridgeId,
      reportRelativePath: relativePath, byteLength: encoded.length, reportSha256, report,
    };
    this.defectReportRecords.push(record);
    this.persistManifest();
    return record;
  }

  public applyRepairPackage(input: ApplyRepairPackageInput): RepairPackageReceipt {
    const report = typeof input.defectReport === "string" || input.defectReport instanceof Uint8Array
      ? parseCollectionDefectReport(input.defectReport)
      : input.defectReport;
    if (report.cartridgeId !== input.cartridgeId) {
      throw new JournalIntegrityError("REPAIR_BINDING_MISMATCH", `缺损报告绑定卡带 ${report.cartridgeId} 与提交卡带 ${input.cartridgeId} 不一致`);
    }
    const entry = this.entries.find((e) => e.cartridgeId === input.cartridgeId);
    if (entry === undefined) {
      throw new JournalIntegrityError("CARTRIDGE_NOT_INGESTED", `卡带 ${input.cartridgeId} 尚未入账，维修条必须绑定实际卡带读数`);
    }
    const blobPath = path.join(this.storeDir, entry.blobRelativePath);
    if (!fs.existsSync(blobPath)) throw new JournalIntegrityError("BLOB_MISSING", `卡带原件缺失: ${entry.blobRelativePath}`);
    const blob = fs.readFileSync(blobPath);
    if (sha256Hex(blob) !== entry.rawSha256) throw new JournalIntegrityError("BLOB_HASH_MISMATCH", `卡带原件哈希与清单不符: ${entry.cartridgeId}`);

    const reportRecord = this.submitDefectReport(report);
    const stripRecords = (input.strips ?? []).map((s) => this.registerRepairStrip(s));
    for (const stripRecord of stripRecords) {
      if (stripRecord.cartridgeId !== input.cartridgeId) {
        throw new JournalIntegrityError(
          "REPAIR_BINDING_MISMATCH",
          `维修条 ${stripRecord.stripGroupId} 绑定卡带 ${stripRecord.cartridgeId}，不能用于 ${input.cartridgeId}`,
        );
      }
    }

    const fingerprint = sha256Hex(JSON.stringify({
      reportId: report.reportId,
      stripHashes: stripRecords.map((r) => r.stripSha256).sort(),
    }));
    const packageId = input.packageId ?? `PKG-${fingerprint.slice(0, 16)}`;
    const sameId = this.repairPackages.find((p) => p.packageId === packageId);
    if (sameId !== undefined) return this.buildPackageReceipt(sameId, reportRecord, stripRecords, true);
    const sameFingerprint = this.repairPackages.find((p) => p.fingerprint === fingerprint);
    if (sameFingerprint !== undefined) return this.buildPackageReceipt(sameFingerprint, reportRecord, stripRecords, true);

    const { findings, affectedPasses } = this.runPackageOnLedger(input.cartridgeId, report, blob);

    const packageRecord: StoredRepairPackage = {
      packageId, fingerprint, cartridgeId: input.cartridgeId, reportId: report.reportId,
      stripGroupIds: stripRecords.map((r) => r.stripGroupId),
      submittedOrder: this.repairPackages.length + 1,
      findingStatuses: findings.map((f) => ({
        rigId: f.rigId ?? -1, passId: f.passId ?? -1, recordSeq: f.recordSeq,
        status: f.status, reasonCode: f.reasonCode,
      })),
    };
    this.repairPackages.push(packageRecord);
    for (const finding of findings) this.repairFindingRecords.push({ packageId, finding });

    for (const finding of findings) {
      if (finding.status === "CONFIRMED" && finding.provenance !== undefined && finding.rigId !== undefined && finding.passId !== undefined) {
        this.appendEvidenceEvent({
          kind: "REPAIR_CONFIRMED",
          rigId: finding.rigId,
          passId: finding.passId,
          recordSeq: finding.recordSeq,
          cartridgeId: input.cartridgeId, packageId,
          stripGroupId: finding.provenance.stripGroupId,
          detail: finding.message,
        });
      } else if (finding.status === "AMBIGUOUS" || finding.status === "LATE_DISTINCT") {
        if (finding.rigId !== undefined && finding.passId !== undefined) {
          this.appendEvidenceEvent({
            kind: "REPAIR_CONFLICT", rigId: finding.rigId, passId: finding.passId,
            recordSeq: finding.recordSeq, cartridgeId: input.cartridgeId, packageId,
            stripGroupId: finding.chosenCandidate?.stripGroupId, detail: finding.message,
          });
        }
      }
    }

    this.persistManifest();
    const reviews = affectedPasses.map((a) => this.reviewPassRepair(a.rigId, a.passId));
    return {
      packageRecord, report: reportRecord, stripRecords,
      findings: [...findings], reviews,
      auditReport: this.auditor.auditLedger(this.ledger), duplicate: false,
    };
  }

  /** 对已持久化的包按当前全部维修条重新执行对账并作用于台账（回放共用）。 */
  private runPackageOnLedger(
    cartridgeId: string,
    report: CollectionDefectReport,
    blob: Buffer,
  ): { readonly findings: RepairFrameFinding[]; readonly affectedPasses: Array<{ rigId: number; passId: number }> } {
    const allStripRecords = this.repairStripRecords.filter((r) => r.cartridgeId === cartridgeId);
    const strips: DecodedRepairStripGroup[] = allStripRecords.map((r) => {
      const stripBytes = fs.readFileSync(path.join(this.storeDir, r.blobRelativePath));
      return decodeRepairStripGroup(stripBytes);
    });
    const reconciliation = reconcileRepairPackage({
      report,
      source: { cartridgeId, bytes: blob },
      strips,
      existingAccepted: (rigId, passId, seq) => this.ledger.getPassState(rigId, passId)?.acceptedSeqs.get(seq),
    });

    const affected = new Map<string, { rigId: number; passId: number }>();
    for (const item of reconciliation.confirmed) {
      this.ledger.ingestRepairConfirmedFrame(cartridgeId, item.frame, item.provenance);
      affected.set(`${item.frame.rigId}:${item.frame.passId}`, { rigId: item.frame.rigId, passId: item.frame.passId });
    }
    for (const finding of reconciliation.findings) {
      if ((finding.status === "AMBIGUOUS" || finding.status === "LATE_DISTINCT")
        && finding.rigId !== undefined && finding.passId !== undefined) {
        this.ledger.markRepairConflict(finding.rigId, finding.passId, finding.recordSeq, cartridgeId, finding.message);
        affected.set(`${finding.rigId}:${finding.passId}`, { rigId: finding.rigId, passId: finding.passId });
      } else if (finding.status === "NEEDS_ORIGINAL" && finding.rigId !== undefined && finding.passId !== undefined) {
        affected.set(`${finding.rigId}:${finding.passId}`, { rigId: finding.rigId, passId: finding.passId });
      }
    }
    return { findings: [...reconciliation.findings], affectedPasses: [...affected.values()] };
  }

  private buildPackageReceipt(
    packageRecord: StoredRepairPackage,
    reportRecord: StoredDefectReport,
    stripRecords: readonly StoredRepairStrip[],
    duplicate: boolean,
  ): RepairPackageReceipt {
    const findings = this.repairFindingRecords
      .filter((r) => r.packageId === packageRecord.packageId)
      .map((r) => r.finding);
    const reviews = packageRecord.findingStatuses
      .filter((s) => s.rigId > 0 && s.passId > 0)
      .map((s) => this.reviewPassRepair(s.rigId, s.passId));
    const uniqueReviews = [...new Map(reviews.map((r) => [`${r.rigId}:${r.passId}`, r])).values()];
    return {
      packageRecord, report: reportRecord,
      stripRecords: stripRecords.length > 0 ? stripRecords : this.repairStripRecords.filter((r) => packageRecord.stripGroupIds.includes(r.stripGroupId)),
      findings, reviews: uniqueReviews,
      auditReport: this.auditor.auditLedger(this.ledger), duplicate,
    };
  }

  public reviewPassRepair(rigId: number, passId: number): PassRepairReview {
    const auditReport = this.auditor.auditLedger(this.ledger);
    const verdict = auditReport.passes.find((p) => p.rigId === rigId && p.passId === passId);
    const passState = this.ledger.getPassState(rigId, passId);
    const repairOnlySequences = this.ledger.getRepairOnlySequences(rigId, passId);
    const originalBackedSequences = this.ledger.getOriginalBackedSequences(rigId, passId);
    const findings = this.repairFindingRecords
      .map((r) => r.finding)
      .filter((f) => f.rigId === rigId && f.passId === passId);
    const pendingSequences = findings
      .filter((f) => f.status === "NEEDS_ORIGINAL" && f.recordSeq !== undefined)
      .map((f) => f.recordSeq as number);
    return evaluatePassRepairReview({
      rigId, passId,
      auditStatus: verdict?.status ?? "OPEN_UNSEALED",
      auditReasons: verdict?.statusReasons ?? [],
      repairOnlySequences,
      originalBackedSequences,
      pendingSequences: [...new Set(pendingSequences)],
      conflictSequences: passState !== undefined ? [...passState.conflictSeqs] : [],
      findings,
    });
  }

  public getRepairReviews(): readonly PassRepairReview[] {
    const keys = new Set<string>();
    for (const entry of this.ledger.getRepairProvenanceEntries()) keys.add(`${entry.rigId}:${entry.passId}`);
    for (const record of this.repairFindingRecords) {
      const f = record.finding;
      if (f.rigId !== undefined && f.passId !== undefined) keys.add(`${f.rigId}:${f.passId}`);
    }
    for (const verdict of this.auditCurrentState().passes) {
      if (verdict.corruptExposures.length > 0) keys.add(`${verdict.rigId}:${verdict.passId}`);
    }
    return [...keys].map((key) => {
      const [rigRaw, passRaw] = key.split(":");
      return this.reviewPassRepair(Number(rigRaw), Number(passRaw));
    }).sort((a, b) => (a.rigId !== b.rigId ? a.rigId - b.rigId : a.passId - b.passId));
  }

  /**
   * 原件补到后的当期资格重检：按仍只靠维修材料支持的条数重新判定自动放行，
   * 并给出同一笔趟次的两次取得历史与既有凭据编号。
   */
  public reassessPassRelease(rigId: number, passId: number): PassReleaseReassessment {
    const review = this.reviewPassRepair(rigId, passId);
    return {
      ...review,
      eligibleForAutoRelease: review.autoReleaseAllowed && review.auditStatus === "SEALED_RELEASED",
      priorCertificateIds: this.certificates
        .filter((c) => c.rigId === rigId && c.passId === passId)
        .map((c) => c.certificateId),
      evidenceHistory: this.evidenceEvents
        .filter((e) => e.rigId === rigId && e.passId === passId)
        .sort((a, b) => a.order - b.order),
    };
  }

  // —— 维修产品路径的命名别名，便于不同调用习惯按语义引用同一产品入口 ——
  /** 同义于 applyRepairPackage：提交采集台缺损报告与维修条并完成对账入账。 */
  public applyRepairStrips(input: ApplyRepairPackageInput): RepairPackageReceipt {
    return this.applyRepairPackage(input);
  }
  /** 同义于 applyRepairPackage。 */
  public ingestRepairPackage(input: ApplyRepairPackageInput): RepairPackageReceipt {
    return this.applyRepairPackage(input);
  }
  /** 同义于 reviewPassRepair：查询某趟当前维修复核状态。 */
  public getRepairReview(rigId: number, passId: number): PassRepairReview {
    return this.reviewPassRepair(rigId, passId);
  }
  /** 同义于 reassessPassRelease：原件补到后重检当期放行资格。 */
  public recheckPassRelease(rigId: number, passId: number): PassReleaseReassessment {
    return this.reassessPassRelease(rigId, passId);
  }

  private recordOriginalArrivals(cartridgeId: string, frames: readonly import("../types/contracts.js").DecodedTelemetryFrame[]): void {
    for (const frame of frames) {
      const provenance = this.ledger.getRepairProvenance(frame.rigId, frame.passId, frame.recordSeq);
      if (provenance === undefined || frame.rawSha256 !== provenance.boundOriginalFrameSha256) continue;
      this.appendEvidenceEvent({
        kind: "ORIGINAL_CARD_ARRIVAL",
        rigId: frame.rigId, passId: frame.passId, recordSeq: frame.recordSeq,
        cartridgeId,
        detail: `原始未损卡带 ${cartridgeId} 的帧 ${frame.rigId}/${frame.passId}#${frame.recordSeq} 提供同字节完整读数 ${frame.rawSha256.slice(0, 12)}`,
      });
    }
  }

  private appendEvidenceEvent(event: Omit<EvidenceEvent, "order">): EvidenceEvent {
    const key = [event.kind, event.rigId, event.passId, event.recordSeq ?? "-", event.cartridgeId, event.packageId ?? "-", event.stripGroupId ?? "-"].join(":");
    if (this.evidenceEventKeys.has(key)) {
      return this.evidenceEvents.find((e) => [e.kind, e.rigId, e.passId, e.recordSeq ?? "-", e.cartridgeId, e.packageId ?? "-", e.stripGroupId ?? "-"].join(":") === key) as EvidenceEvent;
    }
    this.evidenceEventKeys.add(key);
    const full: EvidenceEvent = { ...event, order: this.evidenceEvents.length + 1 };
    this.evidenceEvents.push(full);
    return full;
  }

  public issueReleaseCertificate(certificateId: string, rigId: number, passId: number): CommissioningReleaseCertificate {
    if (this.certificates.some((c) => c.certificateId === certificateId)) {
      throw new JournalIntegrityError("DUPLICATE_CERTIFICATE_ID", `放行凭据编号重复: ${certificateId}`);
    }
    const verdict = this.auditor.auditLedger(this.ledger).passes.find((p) => p.rigId === rigId && p.passId === passId);
    if (verdict === undefined) throw new JournalIntegrityError("PASS_NOT_FOUND", `未找到机组 ${rigId} 趟次 ${passId}`);
    if (verdict.status !== "SEALED_RELEASED") throw new JournalIntegrityError("PASS_NOT_RELEASABLE", `趟次状态为 ${verdict.status}，禁止放行`);
    const passState = this.ledger.getPassState(rigId, passId);
    if (passState === undefined) throw new JournalIntegrityError("PASS_NOT_FOUND", "台账缺少对应趟次状态");

    const frameSlices: CertifiedFrameSliceRef[] = [];
    const repairAttestations: RepairCertificateAttestation[] = [];
    let repairOnlyCount = 0;
    for (const seq of [...passState.acceptedSeqs.keys()].sort((a, b) => a - b)) {
      const acceptedFrame = passState.acceptedSeqs.get(seq);
      if (acceptedFrame === undefined) throw new JournalIntegrityError("MISSING_PRIMARY_EVIDENCE", `序号 ${seq} 缺少入账帧`);
      const occurrences = this.ledger.getRecordOccurrences(rigId, passId, seq);
      // 优先选用真实卡带扫描得到、字节与采纳帧一致的原件证据（含后来补到的未损卡）。
      const originalOccurrence = occurrences.find(
        (o) => o.disposition !== "REPAIR_STRIP_CONFIRMED" && o.rawSha256 === acceptedFrame.rawSha256,
      );
      if (originalOccurrence !== undefined) {
        frameSlices.push({
          recordSeq: seq, cartridgeId: originalOccurrence.cartridgeId,
          startOffset: originalOccurrence.startOffset, endOffset: originalOccurrence.endOffset,
          rawSha256: originalOccurrence.rawSha256, semanticDigest: originalOccurrence.semanticDigest,
        });
        continue;
      }
      const provenance = this.ledger.getRepairProvenance(rigId, passId, seq);
      if (provenance === undefined) throw new JournalIntegrityError("MISSING_PRIMARY_EVIDENCE", `序号 ${seq} 缺少主证据记录`);
      repairOnlyCount += 1;
      frameSlices.push({
        recordSeq: seq, cartridgeId: provenance.cartridgeId,
        startOffset: provenance.frameStartOffset, endOffset: provenance.frameEndOffset,
        rawSha256: acceptedFrame.rawSha256, semanticDigest: acceptedFrame.semanticDigest,
      });
      repairAttestations.push({
        recordSeq: seq, evidenceMode: "REPAIR_STRIP",
        cartridgeId: provenance.cartridgeId,
        frameStartOffset: provenance.frameStartOffset, frameEndOffset: provenance.frameEndOffset,
        actualFrameSha256: provenance.actualFrameSha256,
        reportId: provenance.reportId,
        defectIntervals: provenance.defectIntervals.map((d) => ({ ...d })),
        stripGroupId: provenance.stripGroupId,
        stripArtifactSha256: provenance.stripArtifactSha256,
        stripEntryFrameIndex: provenance.stripEntryFrameIndex,
        boundOriginalFrameSha256: provenance.boundOriginalFrameSha256,
      });
    }

    if (repairOnlyCount > AUTO_RELEASE_MAX_REPAIR_ONLY_FRAMES) {
      throw new JournalIntegrityError(
        "PASS_REPAIR_LIMIT_EXCEEDED",
        `趟次 ${rigId}/${passId} 有 ${repairOnlyCount} 条排料仅靠维修材料确认，超过一趟自动放行上限 ${AUTO_RELEASE_MAX_REPAIR_ONLY_FRAMES}，保留核对事实并暂缓放行`,
      );
    }

    const bodyForDigest = {
      certificateId, rigId, passId,
      strideCoordinate: this.ledger.getStrideSnapshot(rigId, verdict.strideIndex),
      calibratedMassKg: verdict.calibratedMassKg, peakTorqueNm: verdict.peakTorqueNm,
      sweepCount: verdict.observedSweepCount, frameSlices, repairAttestations,
    };
    const certificate: CommissioningReleaseCertificate = { ...bodyForDigest, certificateDigest: sha256Hex(JSON.stringify(bodyForDigest)) };
    this.persistManifest();
    this.certificates.push(certificate);
    this.persistManifest();
    return certificate;
  }

  public verifyReleaseCertificate(certificateId: string): CertificateVerificationResult {
    const cert = this.certificates.find((c) => c.certificateId === certificateId);
    if (cert === undefined) return { valid: false, certificateId, verifiedFrameCount: 0, failureReason: "未找到指定放行凭据" };
    const attestations = cert.repairAttestations ?? [];
    const expectedDigest = sha256Hex(JSON.stringify({
      certificateId: cert.certificateId, rigId: cert.rigId, passId: cert.passId,
      strideCoordinate: cert.strideCoordinate,
      calibratedMassKg: cert.calibratedMassKg, peakTorqueNm: cert.peakTorqueNm,
      sweepCount: cert.sweepCount, frameSlices: cert.frameSlices, repairAttestations: attestations,
    }));
    if (expectedDigest !== cert.certificateDigest) {
      return { valid: false, certificateId, verifiedFrameCount: 0, failureReason: "放行凭据签名摘要不匹配" };
    }

    let verifiedCount = 0;
    let repairBackedCount = 0;
    for (const sliceRef of cert.frameSlices) {
      const attestation = attestations.find((a) => a.recordSeq === sliceRef.recordSeq);
      if (attestation === undefined) {
        const failure = this.verifyOriginalSlice(sliceRef);
        if (failure !== undefined) return { valid: false, certificateId, verifiedFrameCount: verifiedCount, repairBackedFrameCount: repairBackedCount, failureReason: failure };
      } else {
        const failure = this.verifyRepairAttestation(sliceRef, attestation);
        if (failure !== undefined) return { valid: false, certificateId, verifiedFrameCount: verifiedCount, repairBackedFrameCount: repairBackedCount, failureReason: failure };
        repairBackedCount += 1;
      }
      verifiedCount += 1;
    }
    return { valid: true, certificateId, verifiedFrameCount: verifiedCount, repairBackedFrameCount: repairBackedCount };
  }

  private verifyOriginalSlice(sliceRef: CertifiedFrameSliceRef): string | undefined {
    const entry = this.entries.find((e) => e.cartridgeId === sliceRef.cartridgeId);
    if (entry === undefined) return `缺少卡带卷: ${sliceRef.cartridgeId}`;
    const blobPath = path.join(this.storeDir, entry.blobRelativePath);
    if (!fs.existsSync(blobPath)) return "卡带原件缺失";
    const blob = fs.readFileSync(blobPath);
    if (sliceRef.startOffset < 0 || sliceRef.endOffset > blob.length || sliceRef.startOffset >= sliceRef.endOffset) {
      return "帧偏移越界";
    }
    const rawSlice = blob.subarray(sliceRef.startOffset, sliceRef.endOffset);
    if (sha256Hex(rawSlice) !== sliceRef.rawSha256) return "原始字节哈希不匹配";
    try {
      if (decodeSingleFrameAt(rawSlice, 0, sliceRef.startOffset).semanticDigest !== sliceRef.semanticDigest) {
        return "重解码逻辑摘要不一致";
      }
    } catch (err) {
      return `重解码失败: ${String(err)}`;
    }
    return undefined;
  }

  /**
   * 维修凭据复验链：原卡实际读数哈希 → 采集台报告区间 → 维修条封存与绑定摘要
   * → 原位补片重建 → 完整原格式解码摘要，四环全部一致才有效。
   */
  private verifyRepairAttestation(
    sliceRef: CertifiedFrameSliceRef,
    attestation: RepairCertificateAttestation,
  ): string | undefined {
    const entry = this.entries.find((e) => e.cartridgeId === attestation.cartridgeId);
    if (entry === undefined) return `缺少维修绑定卡带卷: ${attestation.cartridgeId}`;
    const blobPath = path.join(this.storeDir, entry.blobRelativePath);
    if (!fs.existsSync(blobPath)) return "维修绑定的原卡读数缺失";
    const blob = fs.readFileSync(blobPath);
    if (attestation.frameStartOffset < 0 || attestation.frameEndOffset > blob.length || attestation.frameStartOffset >= attestation.frameEndOffset) {
      return "维修帧偏移越界";
    }
    const actualFrame = Buffer.from(blob.subarray(attestation.frameStartOffset, attestation.frameEndOffset));
    if (sha256Hex(actualFrame) !== attestation.actualFrameSha256) {
      return "原卡实际读数哈希与凭据登记不符";
    }

    const reportRecord = this.defectReportRecords.find((r) => r.reportId === attestation.reportId);
    if (reportRecord === undefined) return `缺少采集台缺损报告: ${attestation.reportId}`;
    const stripRecord = this.repairStripRecords.find(
      (r) => r.stripGroupId === attestation.stripGroupId && r.stripSha256 === attestation.stripArtifactSha256,
    );
    if (stripRecord === undefined) return `缺少维修条构件: ${attestation.stripGroupId}`;
    const stripPath = path.join(this.storeDir, stripRecord.blobRelativePath);
    if (!fs.existsSync(stripPath)) return "维修条构件文件缺失";
    let group: ReturnType<typeof decodeRepairStripGroup>;
    try {
      group = decodeRepairStripGroup(fs.readFileSync(stripPath));
    } catch (err) {
      return `维修条封存校验失败: ${String(err)}`;
    }
    const stripEntry = group.entries.find(
      (e) => e.frameIndex === attestation.stripEntryFrameIndex && e.recordSeq === sliceRef.recordSeq,
    );
    if (stripEntry === undefined) return "维修条绑定条目缺失或序号不符";
    if (stripEntry.originalFrameSha256 !== sliceRef.rawSha256) {
      return "维修条登记原帧摘要与放行凭据切片不一致";
    }

    const patched = Buffer.from(actualFrame);
    for (const defect of stripEntry.defects) {
      if (defect.frameRelativeOffset < 0 || defect.frameRelativeOffset + defect.byteLength > patched.length) {
        return "维修补片偏移越界";
      }
      defect.replacementBytes.copy(patched, defect.frameRelativeOffset);
    }
    if (sha256Hex(patched) !== sliceRef.rawSha256) return "维修补片重建后的帧哈希不一致";
    try {
      const decoded = decodeSingleFrameAt(patched, 0, attestation.frameStartOffset);
      if (decoded.semanticDigest !== sliceRef.semanticDigest) return "维修重建帧逻辑摘要不一致";
    } catch (err) {
      return `维修重建帧重解码失败: ${String(err)}`;
    }

    for (const interval of attestation.defectIntervals) {
      const stripDefect = stripEntry.defects.find(
        (d) => d.frameRelativeOffset === interval.frameRelativeOffset && d.byteLength === interval.byteLength,
      );
      if (stripDefect === undefined) return "凭据缺损区间与维修条补片不对应";
      const reportInterval = reportRecord.report.intervals.find(
        (i) => i.startOffset === interval.startOffset && i.endOffset === interval.endOffset,
      );
      if (reportInterval === undefined) return "凭据缺损区间与采集台报告不对应";
    }
    return undefined;
  }

  private initializeAndReplay(): void {
    fs.mkdirSync(this.blobsDir, { recursive: true });
    fs.mkdirSync(this.repairBlobsDir, { recursive: true });
    fs.mkdirSync(this.repairReportsDir, { recursive: true });
    this.cleanupLeftoverTempFiles(this.storeDir);
    this.cleanupLeftoverTempFiles(this.blobsDir);
    this.cleanupLeftoverTempFiles(this.repairBlobsDir);
    this.cleanupLeftoverTempFiles(this.repairReportsDir);
    if (!fs.existsSync(this.manifestPath)) return;

    let parsed: PersistedJournalManifestV1 | PersistedJournalManifestV2;
    try {
      parsed = JSON.parse(fs.readFileSync(this.manifestPath, "utf8")) as PersistedJournalManifestV1 | PersistedJournalManifestV2;
    } catch (err) {
      throw new JournalIntegrityError("MANIFEST_CORRUPT_JSON", `卡带清单无法解析: ${String(err)}`);
    }

    if (parsed.schemaVersion === 1) {
      const v1 = parsed as PersistedJournalManifestV1;
      if (v1.manifestBodySha256 !== computeManifestBodyDigestV1({ schemaVersion: 1, entries: v1.entries, certificates: v1.certificates })) {
        throw new JournalIntegrityError("MANIFEST_DIGEST_MISMATCH", "卡带清单摘要校验失败");
      }
      this.replayEntries(v1.entries);
      for (const cert of v1.certificates) this.certificates.push({ ...cert, repairAttestations: cert.repairAttestations ?? [] });
      return;
    }

    if (parsed.schemaVersion !== 2 || !Array.isArray((parsed as PersistedJournalManifestV2).repairStrips)) {
      throw new JournalIntegrityError("MANIFEST_SCHEMA_INVALID", "卡带清单结构版本非法");
    }
    const v2 = parsed as PersistedJournalManifestV2;
    const body: PersistedJournalManifestV2Body = {
      schemaVersion: 2, entries: v2.entries, certificates: v2.certificates,
      repairStrips: v2.repairStrips, defectReports: v2.defectReports ?? [],
      repairPackages: v2.repairPackages ?? [], evidenceEvents: v2.evidenceEvents ?? [],
    };
    if (v2.manifestBodySha256 !== computeManifestBodyDigestV2(body)) {
      throw new JournalIntegrityError("MANIFEST_DIGEST_MISMATCH", "卡带清单摘要校验失败");
    }

    this.replayEntries(v2.entries);
    for (const cert of v2.certificates) this.certificates.push({ ...cert, repairAttestations: cert.repairAttestations ?? [] });

    for (const strip of v2.repairStrips) {
      const stripPath = path.join(this.storeDir, strip.blobRelativePath);
      if (!fs.existsSync(stripPath)) throw new JournalIntegrityError("REPAIR_STRIP_BLOB_MISSING", `维修条构件缺失: ${strip.blobRelativePath}`);
      const bytes = fs.readFileSync(stripPath);
      if (sha256Hex(bytes) !== strip.stripSha256) {
        throw new JournalIntegrityError("REPAIR_STRIP_BLOB_HASH_MISMATCH", `维修条构件哈希与清单不符: ${strip.stripGroupId}`);
      }
      decodeRepairStripGroup(bytes); // 封存摘要强校验
      this.repairStripRecords.push(strip);
    }
    for (const report of v2.defectReports ?? []) {
      const reportPath = path.join(this.storeDir, report.reportRelativePath);
      if (fs.existsSync(reportPath) && sha256Hex(fs.readFileSync(reportPath)) !== report.reportSha256) {
        throw new JournalIntegrityError("DEFECT_REPORT_HASH_MISMATCH", `采集台缺损报告哈希不符: ${report.reportId}`);
      }
      this.defectReportRecords.push(report);
    }
    for (const event of v2.evidenceEvents ?? []) {
      this.evidenceEvents.push(event);
      this.evidenceEventKeys.add([event.kind, event.rigId, event.passId, event.recordSeq ?? "-", event.cartridgeId, event.packageId ?? "-", event.stripGroupId ?? "-"].join(":"));
    }
    this.repairPackages.push(...(v2.repairPackages ?? []));

    // 确定性重放维修对账，重建台账中的维修证据与冲突状态（不重复落盘事件/包记录）。
    for (const pkg of [...this.repairPackages].sort((a, b) => a.submittedOrder - b.submittedOrder)) {
      const reportRecord = this.defectReportRecords.find((r) => r.reportId === pkg.reportId);
      const entry = this.entries.find((e) => e.cartridgeId === pkg.cartridgeId);
      if (reportRecord === undefined || entry === undefined) continue;
      const blobPath = path.join(this.storeDir, entry.blobRelativePath);
      if (!fs.existsSync(blobPath)) continue;
      const blob = fs.readFileSync(blobPath);
      const { findings } = this.runPackageOnLedger(pkg.cartridgeId, reportRecord.report, blob);
      for (const finding of findings) this.repairFindingRecords.push({ packageId: pkg.packageId, finding });
    }
  }

  private replayEntries(entries: readonly StoredCartridgeEntry[]): void {
    for (const entry of entries) {
      const blobPath = path.join(this.storeDir, entry.blobRelativePath);
      if (!fs.existsSync(blobPath)) throw new JournalIntegrityError("BLOB_MISSING", `卡带原件缺失: ${entry.blobRelativePath}`);
      const rawBytes = fs.readFileSync(blobPath);
      if (rawBytes.length !== entry.byteLength || sha256Hex(rawBytes) !== entry.rawSha256) {
        throw new JournalIntegrityError("BLOB_HASH_MISMATCH", `卡带原件哈希与清单不符: ${entry.cartridgeId}`);
      }
      this.entries.push(entry);
      this.ledger.ingestScanResult(entry.cartridgeId, scanTelemetryBuffer(rawBytes, this.scannerOptions));
    }
  }

  private cleanupLeftoverTempFiles(dirPath: string): void {
    if (!fs.existsSync(dirPath)) return;
    for (const item of fs.readdirSync(dirPath)) {
      if (item.includes(".tmp.")) {
        const full = path.join(dirPath, item);
        fs.rmSync(full, { force: true });
        this.cleanedTempFiles.push(full);
      }
    }
  }

  private persistManifest(): void {
    const body: PersistedJournalManifestV2Body = {
      schemaVersion: 2,
      entries: this.entries,
      certificates: this.certificates,
      repairStrips: this.repairStripRecords,
      defectReports: this.defectReportRecords,
      repairPackages: this.repairPackages,
      evidenceEvents: this.evidenceEvents,
    };
    const manifest: PersistedJournalManifestV2 = { ...body, manifestBodySha256: computeManifestBodyDigestV2(body) };
    writeFileAtomic(this.manifestPath, JSON.stringify(manifest, null, 2));
  }
}
