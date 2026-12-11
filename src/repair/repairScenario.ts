import * as assert from "node:assert/strict";
import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";
import { CartridgeJournalStore, JournalIntegrityError } from "../cartridge/journalStore.js";
import type { PassAuditVerdict } from "../bench/passAuditor.js";
import { scanChunkedBuffers, scanTelemetryBuffer } from "../capsule/streamScanner.js";
import { splitIntoChunks } from "../fuzz/adversarialMutator.js";
import {
  buildCompetingStripScenario,
  buildMainRepairScenario,
  buildOversizedDefectScenario,
  buildRepairLimitScenario,
  RepairFixtureDelivery,
} from "./repairFixtures.js";
import type { PassRepairReview } from "./repairReview.js";

export interface RepairScenarioOptions {
  /** 持久化仓目录；不传则创建临时目录（返回值中给出路径）。 */
  readonly workDir?: string;
}

export interface RepairBudgetNumbers {
  readonly stripArtifactBytes: number;
  readonly originalDischargeFrameBytes: number;
  readonly budgetLimitBytes: number;
  readonly ratio: number;
  readonly withinBudget: boolean;
}

export interface RepairScenarioOutcome {
  readonly workDir: string;
  readonly temporaryWorkDir: boolean;
  readonly fieldConventions: {
    readonly main: boolean; readonly limit: boolean; readonly oversized: boolean; readonly conflict: boolean;
  };
  readonly budgets: {
    readonly main: RepairBudgetNumbers; readonly limit: RepairBudgetNumbers;
    readonly oversized: RepairBudgetNumbers; readonly conflict: RepairBudgetNumbers;
  };
  readonly chunkEquivalence: { readonly wholeFrames: number; readonly chunkedFrames: number; readonly oneByteFrames: number; readonly spansMatch: boolean };
  readonly mainPath: {
    readonly cartridgeId: string; readonly rigId: number; readonly passId: number;
    readonly defectRecordSeq: number;
    readonly scanRecoveredFrames: number; readonly corruptSpanCount: number;
    readonly corruptSpanExactlyDefectFrame: boolean;
    readonly companionRecovered: boolean;
    readonly auditStatusAfterDamage: string; readonly missingSequences: readonly number[];
    readonly reviewStatusAfterRepair: string; readonly repairOnlySequences: readonly number[];
    readonly repairCertificateId: string; readonly repairCertificateValid: boolean;
    readonly repairCertificateVerifiedFrames: number; readonly repairBackedFrameCount: number;
    readonly duplicatePackageIgnored: boolean;
    readonly reviewAfterOriginal: PassRepairReview["status"];
    readonly repairOnlyAfterOriginal: readonly number[];
    readonly eligibleAfterOriginal: boolean;
    readonly evidenceKinds: readonly string[];
    readonly originalCertificateId: string; readonly originalCertificateValid: boolean;
    readonly originalCertificateRepairBacked: number;
    readonly oldRepairCertificateStillValid: boolean;
  };
  readonly limitPath: {
    readonly defectSequences: readonly number[];
    readonly reviewStatus: string; readonly repairOnlySequences: readonly number[];
    readonly autoReleaseBlockedReason: string | undefined;
    readonly findingCount: number;
    readonly reviewStatusAfterOriginal: string; readonly repairOnlyAfterOriginal: readonly number[];
    readonly certificateId: string; readonly certificateValid: boolean;
  };
  readonly oversizedPath: {
    readonly findingStatus: string; readonly reasonCode: string;
    readonly reviewStatus: string; readonly auditStatus: string;
  };
  readonly conflictPath: {
    readonly findingStatus: string; readonly candidateCount: number;
    readonly reviewStatus: string; readonly auditStatus: string; readonly conflictSequences: readonly number[];
    readonly companionCertificateId: string; readonly companionCertificateValid: boolean;
  };
  readonly reopenVerification: {
    readonly repairCertValid: boolean; readonly originalCertValid: boolean;
    readonly limitCertValid: boolean; readonly companionCertValid: boolean;
    readonly packageCount: number; readonly findingCount: number;
    readonly reviewMainStatus: string; readonly reviewMainRepairOnly: readonly number[];
  };
  readonly allChecksPassed: true;
}

function budgetOf(delivery: RepairFixtureDelivery): RepairBudgetNumbers {
  return {
    stripArtifactBytes: delivery.budget.stripArtifactBytes,
    originalDischargeFrameBytes: delivery.budget.originalDischargeFrameBytes,
    budgetLimitBytes: delivery.budget.budgetLimitBytes,
    ratio: Number(delivery.budget.ratio.toFixed(4)),
    withinBudget: delivery.budget.withinBudget,
  };
}

function verdictOf(store: CartridgeJournalStore, rigId: number, passId: number): PassAuditVerdict {
  const verdict = store.auditCurrentState().passes.find((p) => p.rigId === rigId && p.passId === passId);
  if (verdict === undefined) throw new Error(`缺少审计趟次 ${rigId}/${passId}`);
  return verdict;
}

/**
 * 运行完整离线维修产品路径并对全部关键约定做断言；任一不变量不满足即抛错。
 * 被 tests/repairAcceptance.ts、npm run acceptance:repair 与 CLI repair-demo 复用。
 */
export function runRepairProductScenario(options: RepairScenarioOptions = {}): RepairScenarioOutcome {
  const temporaryWorkDir = options.workDir === undefined;
  const workDir = options.workDir ?? fs.mkdtempSync(path.join(os.tmpdir(), "slewbox-repair-"));
  try {
    // ---------- 合成来件：主场景（1 组 8 条 ≥192B 坏尾帧 + 紧跟完整异机趟次） ----------
    const main = buildMainRepairScenario();
    assert.equal(main.groups[0]?.sweeps.length, 8, "主维修组必须至少 8 条排料帧");
    for (const group of main.groups) {
      for (const sweep of group.sweeps) assert.ok(sweep.length >= 192, `排料帧 ${sweep.recordSeq} 长度 ${sweep.length} < 192`);
    }
    assert.equal(main.convention.satisfiesFieldConventions, true, `主场景现场约定不满足: ${main.convention.violations.join("; ")}`);
    assert.ok(main.budget.withinBudget, "主场景维修条总量超过原排料帧 1/4");
    const mainDefect = main.groups[0]?.defect;
    assert.notEqual(mainDefect, undefined);
    const defectRecordSeq = mainDefect?.sweep.recordSeq ?? -1;

    // 切块等价：整块 / 单字节 / 素数切块扫描结论一致，坏区坐标精确落在坏尾帧。
    const wholeScan = scanTelemetryBuffer(main.damagedCartridge, { recover: true });
    const oneByteScan = scanChunkedBuffers(splitIntoChunks(main.damagedCartridge, [1]), { recover: true });
    const primeScan = scanChunkedBuffers(
      splitIntoChunks(main.damagedCartridge, [3, 7, 13, 29, 2]), { recover: true },
    );
    assert.equal(oneByteScan.frames.length, wholeScan.frames.length, "单字节切块帧数不一致");
    assert.equal(primeScan.frames.length, wholeScan.frames.length, "素数切块帧数不一致");
    assert.deepEqual(
      oneByteScan.corruptSpans.map((s) => [s.startOffset, s.endOffset, s.faultCode]),
      wholeScan.corruptSpans.map((s) => [s.startOffset, s.endOffset, s.faultCode]),
      "单字节切块坏区坐标不一致",
    );
    assert.equal(wholeScan.corruptSpans.length, 1, "主来件应只有一个坏帧粗跨度");
    const onlySpan = wholeScan.corruptSpans[0];
    assert.ok(onlySpan !== undefined && mainDefect !== undefined);
    assert.equal(onlySpan?.startOffset, mainDefect?.sweep.offset, "坏区起点应对齐受损帧首");
    assert.equal(onlySpan?.endOffset, (mainDefect?.sweep.offset ?? 0) + (mainDefect?.sweep.length ?? 0), "坏区终点应对齐受损帧尾");
    assert.ok(wholeScan.frames.some((f) => f.rigId === 811 && f.passId === 21), "紧跟的完整异机趟次必须被继续读出");
    assert.ok(!wholeScan.frames.some((f) => f.rigId === 810 && f.passId === 11 && f.recordSeq === defectRecordSeq), "受损帧不应被普通扫描入账");

    const store = CartridgeJournalStore.openOrRecover(workDir);

    // ---------- 第一步：受损合成卡带照旧入账，缺帧阻断封签 ----------
    store.ingestCartridge(main.cartridgeId, main.damagedCartridge);
    const damagedVerdict = verdictOf(store, 810, 11);
    assert.equal(damagedVerdict.status, "INCOMPLETE_GAP");
    assert.deepEqual(damagedVerdict.missingSequences, [defectRecordSeq]);
    const companionVerdictAfterDamage = verdictOf(store, 811, 21);
    assert.equal(companionVerdictAfterDamage.status, "SEALED_RELEASED", "完整异机趟次不应受邻帧坏尾影响");
    assert.throws(
      () => store.issueReleaseCertificate("CERT-SHOULD-FAIL", 810, 11),
      (err: unknown) => err instanceof JournalIntegrityError && err.reasonCode === "PASS_NOT_RELEASABLE",
    );

    // ---------- 第二步：采集台报告 + 维修条唯一确认，按原格式重建验收 ----------
    const mainPackage = store.applyRepairPackage({
      packageId: "PKG-MAIN-001",
      cartridgeId: main.cartridgeId,
      defectReport: main.defectReport,
      strips: main.groups.map((g) => g.strips),
    });
    assert.equal(mainPackage.findings.length, 1);
    const mainFinding = mainPackage.findings[0];
    assert.equal(mainFinding?.status, "CONFIRMED");
    assert.equal(mainFinding?.reasonCode, "REPAIR_CONFIRMED");
    assert.equal(mainFinding?.chosenCandidate?.semanticDigest, mainDefect?.sweep.semanticDigest, "重建帧逻辑摘要必须等于原帧摘要");
    const repairReview = store.reviewPassRepair(810, 11);
    assert.equal(repairReview.status, "REPAIR_CONFIRMED_WITHIN_LIMIT");
    assert.deepEqual([...repairReview.repairOnlySequences], [defectRecordSeq]);
    assert.equal(repairReview.autoReleaseAllowed, true);
    const repairedVerdict = verdictOf(store, 810, 11);
    assert.equal(repairedVerdict.status, "SEALED_RELEASED", "维修重建后完整记录必须与封签摘要闭合");

    const repairCert = store.issueReleaseCertificate("CERT-REPAIR-810-11", 810, 11);
    assert.equal(repairCert.repairAttestations.length, 1);
    assert.equal(repairCert.repairAttestations[0]?.recordSeq, defectRecordSeq);
    const repairVerify = store.verifyReleaseCertificate(repairCert.certificateId);
    assert.equal(repairVerify.valid, true, repairVerify.failureReason);
    assert.equal(repairVerify.verifiedFrameCount, 10, "主趟次应为标定+8排料+封签共 10 帧");
    assert.equal(repairVerify.repairBackedFrameCount, 1);

    // 重复收件/重复提交不得改变结论。
    const duplicateSameId = store.applyRepairPackage({
      packageId: "PKG-MAIN-001", cartridgeId: main.cartridgeId,
      defectReport: main.defectReport, strips: main.groups.map((g) => g.strips),
    });
    assert.equal(duplicateSameId.duplicate, true);
    const duplicateFingerprint = store.applyRepairPackage({
      cartridgeId: main.cartridgeId,
      defectReport: main.defectReport, strips: main.groups.map((g) => g.strips),
    });
    assert.equal(duplicateFingerprint.duplicate, true);
    assert.equal(store.getRepairPackages().length, 1, "重复提交不得产生第二条包事实");

    // 进程重开：维修凭据与核对事实确定性重放后仍可复验。
    const reopened = CartridgeJournalStore.openOrRecover(workDir);
    const reopenedRepairVerify = reopened.verifyReleaseCertificate("CERT-REPAIR-810-11");
    assert.equal(reopenedRepairVerify.valid, true, reopenedRepairVerify.failureReason);
    assert.equal(reopenedRepairVerify.repairBackedFrameCount, 1);
    const reopenedReview = reopened.reviewPassRepair(810, 11);
    assert.deepEqual([...reopenedReview.repairOnlySequences], [defectRecordSeq]);

    // ---------- 第三步：后来拿到原始未损卡，仍是同一笔，重检放行资格 ----------
    store.ingestCartridge(`${main.cartridgeId}-ORIGINAL`, main.intactCartridge);
    const recheck = store.reassessPassRelease(810, 11);
    assert.deepEqual([...recheck.repairOnlySequences], [], "原件同字节读数到位后不应再有维修-only 帧");
    assert.equal(recheck.eligibleForAutoRelease, true);
    assert.ok(recheck.priorCertificateIds.includes("CERT-REPAIR-810-11"));
    const evidenceKinds = recheck.evidenceHistory.map((e) => e.kind);
    assert.ok(evidenceKinds.includes("REPAIR_CONFIRMED"), "复核员应能看到首次维修放行事实");
    assert.ok(evidenceKinds.includes("ORIGINAL_CARD_ARRIVAL"), "复核员应能区分后来拿到的原始卡");

    const originalCert = store.issueReleaseCertificate("CERT-ORIG-810-11", 810, 11);
    assert.equal(originalCert.repairAttestations.length, 0, "原件齐备后新凭据应全部走原卡切片");
    const originalVerify = store.verifyReleaseCertificate("CERT-ORIG-810-11");
    assert.equal(originalVerify.valid, true, originalVerify.failureReason);
    assert.equal(originalVerify.repairBackedFrameCount ?? 0, 0);
    const oldCertStillValid = store.verifyReleaseCertificate("CERT-REPAIR-810-11");
    assert.equal(oldCertStillValid.valid, true, "历史维修凭据在原件到达后仍须可按双链路复验");
    const repairedSlice = repairCert.frameSlices.find((s) => s.recordSeq === defectRecordSeq);
    const originalSlice = originalCert.frameSlices.find((s) => s.recordSeq === defectRecordSeq);
    assert.equal(repairedSlice?.cartridgeId, main.cartridgeId, "旧凭据追查受损原卡实际读数");
    assert.equal(originalSlice?.cartridgeId, `${main.cartridgeId}-ORIGINAL`, "新凭据指向原始未损卡");

    // 同一受损来件重复入账（重复收件）不改变维修计数与结论。
    store.ingestCartridge(main.cartridgeId, main.damagedCartridge);
    const afterDuplicateReceipt = store.reviewPassRepair(810, 11);
    assert.deepEqual([...afterDuplicateReceipt.repairOnlySequences], [], "原件已到，重复受损收件不得回退资格");

    // ---------- 第四步：第二条也只有维修证据 → 保留两条事实但暂不自动放行 ----------
    const limit = buildRepairLimitScenario();
    assert.equal(limit.convention.satisfiesFieldConventions, true, `上限场景约定不满足: ${limit.convention.violations.join("; ")}`);
    store.ingestCartridge(limit.cartridgeId, limit.damagedCartridge);
    const limitPackage = store.applyRepairPackage({
      packageId: "PKG-LIMIT-001",
      cartridgeId: limit.cartridgeId,
      defectReport: limit.defectReport,
      strips: limit.groups.map((g) => g.strips),
    });
    const limitConfirmed = limitPackage.findings.filter((f) => f.status === "CONFIRMED");
    assert.equal(limitConfirmed.length, 2, "上限场景应有两条维修确认事实");
    const limitSeqs = limit.groups.map((g) => g.defect?.sweep.recordSeq).filter((s): s is number => typeof s === "number").sort((a, b) => a - b);
    const limitReview = store.reviewPassRepair(820, 12);
    assert.equal(limitReview.status, "REPAIR_LIMIT_HOLD");
    assert.deepEqual([...limitReview.repairOnlySequences], limitSeqs);
    assert.equal(limitReview.autoReleaseAllowed, false);
    let limitBlockReason: string | undefined;
    assert.throws(
      () => store.issueReleaseCertificate("CERT-LIMIT-SHOULD-FAIL", 820, 12),
      (err: unknown) => {
        if (err instanceof JournalIntegrityError && err.reasonCode === "PASS_REPAIR_LIMIT_EXCEEDED") {
          limitBlockReason = err.reasonCode;
          return true;
        }
        return false;
      },
    );
    assert.equal(store.getRepairFindings(limit.cartridgeId).length, 2, "两条核对事实必须保留可查");
    // 原件补到后按维修-only 条数重检，恢复放行。
    store.ingestCartridge(`${limit.cartridgeId}-ORIGINAL`, limit.intactCartridge);
    const limitRecheck = store.reassessPassRelease(820, 12);
    assert.deepEqual([...limitRecheck.repairOnlySequences], []);
    assert.equal(limitRecheck.eligibleForAutoRelease, true);
    const limitCert = store.issueReleaseCertificate("CERT-ORIG-820-12", 820, 12);
    const limitVerify = store.verifyReleaseCertificate(limitCert.certificateId);
    assert.equal(limitVerify.valid, true, limitVerify.failureReason);

    // ---------- 第五步：超过 32 字节定位缺损 → 待补原件 ----------
    const oversized = buildOversizedDefectScenario();
    assert.equal(oversized.convention.satisfiesFieldConventions, true, `超范围场景组约定仍应成立: ${oversized.convention.violations.join("; ")}`);
    store.ingestCartridge(oversized.cartridgeId, oversized.damagedCartridge);
    const overPackage = store.applyRepairPackage({
      packageId: "PKG-OVER-001",
      cartridgeId: oversized.cartridgeId,
      defectReport: oversized.defectReport,
      strips: oversized.groups.map((g) => g.strips),
    });
    const overFinding = overPackage.findings[0];
    assert.equal(overFinding?.status, "NEEDS_ORIGINAL");
    assert.equal(overFinding?.reasonCode, "REPAIR_DEFECT_RANGE_EXCEEDS_32");
    const overReview = store.reviewPassRepair(830, 13);
    assert.equal(overReview.status, "REPAIR_PENDING_ORIGINAL");
    assert.equal(overReview.autoReleaseAllowed, false);
    assert.equal(verdictOf(store, 830, 13).status, "INCOMPLETE_GAP");

    // ---------- 第六步：两份竞争维修资料 → 冲突隔离；其他完整异机趟照常放行 ----------
    const conflict = buildCompetingStripScenario();
    assert.equal(conflict.convention.satisfiesFieldConventions, true);
    store.ingestCartridge(conflict.cartridgeId, conflict.damagedCartridge);
    const conflictPackage = store.applyRepairPackage({
      packageId: "PKG-CONFLICT-001",
      cartridgeId: conflict.cartridgeId,
      defectReport: conflict.defectReport,
      strips: [...conflict.groups.map((g) => g.strips), ...conflict.extraStrips.map((e) => e.group)],
    });
    const ambiguous = conflictPackage.findings.find((f) => f.status === "AMBIGUOUS");
    assert.notEqual(ambiguous, undefined);
    assert.ok((ambiguous?.candidates.length ?? 0) >= 2, "竞争资料的两份候选事实都要保留");
    const conflictReview = store.reviewPassRepair(840, 14);
    assert.equal(conflictReview.status, "REPAIR_CONFLICT");
    const conflictVerdict = verdictOf(store, 840, 14);
    assert.equal(conflictVerdict.status, "QUARANTINED_CONFLICT");
    const conflictDefectSeq = conflict.groups[0]?.defect?.sweep.recordSeq ?? -1;
    assert.ok(conflictVerdict.conflictSequences.includes(conflictDefectSeq));
    assert.throws(
      () => store.issueReleaseCertificate("CERT-CONFLICT-SHOULD-FAIL", 840, 14),
      (err: unknown) => err instanceof JournalIntegrityError && err.reasonCode === "PASS_NOT_RELEASABLE",
    );
    const companionConflictVerdict = verdictOf(store, 841, 24);
    assert.equal(companionConflictVerdict.status, "SEALED_RELEASED", "冲突趟不得连累紧跟的完整异机趟");
    const companionCert = store.issueReleaseCertificate("CERT-COMPANION-841-24", 841, 24);
    const companionVerify = store.verifyReleaseCertificate(companionCert.certificateId);
    assert.equal(companionVerify.valid, true, companionVerify.failureReason);

    // ---------- 最终重开：全部凭据/包/事实确定性复验 ----------
    const finalStore = CartridgeJournalStore.openOrRecover(workDir);
    const finalCertChecks = {
      repair: finalStore.verifyReleaseCertificate("CERT-REPAIR-810-11"),
      original: finalStore.verifyReleaseCertificate("CERT-ORIG-810-11"),
      limit: finalStore.verifyReleaseCertificate("CERT-ORIG-820-12"),
      companion: finalStore.verifyReleaseCertificate("CERT-COMPANION-841-24"),
    };
    assert.equal(finalCertChecks.repair.valid, true, finalCertChecks.repair.failureReason);
    assert.equal(finalCertChecks.original.valid, true, finalCertChecks.original.failureReason);
    assert.equal(finalCertChecks.limit.valid, true, finalCertChecks.limit.failureReason);
    assert.equal(finalCertChecks.companion.valid, true, finalCertChecks.companion.failureReason);
    assert.equal(finalStore.getRepairPackages().length, 4);
    assert.equal(finalStore.getRepairFindings().length, 1 + 2 + 1 + 1);
    const finalMainReview = finalStore.reviewPassRepair(810, 11);
    assert.equal(finalMainReview.status, "NO_REPAIR_EVIDENCE", "原件回放后主趟应全部转为原件证据");
    assert.deepEqual([...finalMainReview.repairOnlySequences], []);

    return {
      workDir, temporaryWorkDir,
      fieldConventions: {
        main: main.convention.satisfiesFieldConventions,
        limit: limit.convention.satisfiesFieldConventions,
        oversized: oversized.convention.satisfiesFieldConventions,
        conflict: conflict.convention.satisfiesFieldConventions,
      },
      budgets: { main: budgetOf(main), limit: budgetOf(limit), oversized: budgetOf(oversized), conflict: budgetOf(conflict) },
      chunkEquivalence: {
        wholeFrames: wholeScan.frames.length,
        chunkedFrames: oneByteScan.frames.length,
        oneByteFrames: primeScan.frames.length,
        spansMatch: true,
      },
      mainPath: {
        cartridgeId: main.cartridgeId, rigId: 810, passId: 11, defectRecordSeq,
        scanRecoveredFrames: wholeScan.frames.length,
        corruptSpanCount: wholeScan.corruptSpans.length,
        corruptSpanExactlyDefectFrame: true,
        companionRecovered: true,
        auditStatusAfterDamage: damagedVerdict.status,
        missingSequences: damagedVerdict.missingSequences,
        reviewStatusAfterRepair: repairReview.status,
        repairOnlySequences: [...repairReview.repairOnlySequences],
        repairCertificateId: repairCert.certificateId,
        repairCertificateValid: repairVerify.valid,
        repairCertificateVerifiedFrames: repairVerify.verifiedFrameCount,
        repairBackedFrameCount: repairVerify.repairBackedFrameCount ?? 0,
        duplicatePackageIgnored: duplicateSameId.duplicate && duplicateFingerprint.duplicate,
        reviewAfterOriginal: recheck.status,
        repairOnlyAfterOriginal: [...recheck.repairOnlySequences],
        eligibleAfterOriginal: recheck.eligibleForAutoRelease,
        evidenceKinds,
        originalCertificateId: originalCert.certificateId,
        originalCertificateValid: originalVerify.valid,
        originalCertificateRepairBacked: originalVerify.repairBackedFrameCount ?? 0,
        oldRepairCertificateStillValid: oldCertStillValid.valid,
      },
      limitPath: {
        defectSequences: limitSeqs,
        reviewStatus: limitReview.status,
        repairOnlySequences: [...limitReview.repairOnlySequences],
        autoReleaseBlockedReason: limitBlockReason,
        findingCount: limitPackage.findings.length,
        reviewStatusAfterOriginal: limitRecheck.status,
        repairOnlyAfterOriginal: [...limitRecheck.repairOnlySequences],
        certificateId: limitCert.certificateId,
        certificateValid: limitVerify.valid,
      },
      oversizedPath: {
        findingStatus: overFinding?.status ?? "UNKNOWN",
        reasonCode: overFinding?.reasonCode ?? "UNKNOWN",
        reviewStatus: overReview.status,
        auditStatus: verdictOf(store, 830, 13).status,
      },
      conflictPath: {
        findingStatus: ambiguous?.status ?? "UNKNOWN",
        candidateCount: ambiguous?.candidates.length ?? 0,
        reviewStatus: conflictReview.status,
        auditStatus: conflictVerdict.status,
        conflictSequences: conflictVerdict.conflictSequences,
        companionCertificateId: companionCert.certificateId,
        companionCertificateValid: companionVerify.valid,
      },
      reopenVerification: {
        repairCertValid: finalCertChecks.repair.valid,
        originalCertValid: finalCertChecks.original.valid,
        limitCertValid: finalCertChecks.limit.valid,
        companionCertValid: finalCertChecks.companion.valid,
        packageCount: finalStore.getRepairPackages().length,
        findingCount: finalStore.getRepairFindings().length,
        reviewMainStatus: finalMainReview.status,
        reviewMainRepairOnly: [...finalMainReview.repairOnlySequences],
      },
      allChecksPassed: true,
    };
  } finally {
    if (temporaryWorkDir) fs.rmSync(workDir, { recursive: true, force: true });
  }
}
