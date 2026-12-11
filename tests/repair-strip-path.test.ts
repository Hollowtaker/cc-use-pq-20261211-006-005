import { describe, it } from "node:test";
import * as assert from "node:assert/strict";
import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";
import { CartridgeJournalStore, JournalIntegrityError } from "../src/cartridge/journalStore.js";
import { runCli } from "../src/cli/main.js";
import { encodeTelemetryFrame } from "../src/capsule/envelope.js";
import {
  buildMainRepairScenario,
  buildCompetingStripScenario,
  buildOversizedDefectScenario,
  buildRepairLimitScenario,
} from "../src/repair/repairFixtures.js";
import { reconcileRepairPackage } from "../src/repair/repairReconciler.js";
import { runRepairProductScenario } from "../src/repair/repairScenario.js";
import {
  REPAIR_MAX_LOCATED_DEFECT_BYTES,
  REPAIR_MIN_DISCHARGE_FRAME_BYTES,
  REPAIR_MIN_GROUP_DISCHARGE_FRAMES,
  RepairStripError,
  RepairStripGroup,
  decodeRepairStripGroup,
  encodeCollectionDefectReport,
  encodeRepairStripGroup,
  evaluateRepairStripBudget,
  parseCollectionDefectReport,
  validateSyntheticRepairConventions,
} from "../src/repair/repairStrip.js";
import { RecordKind, sha256Hex } from "../src/types/contracts.js";

function tempDir(prefix: string): string {
  return fs.mkdtempSync(path.join(os.tmpdir(), prefix));
}

describe("维修校验条紧凑编解码、封存与现场约定预算", () => {
  it("维修条组二进制往返保留补片字节，末尾封存摘要防篡改，坏构件被拒绝", () => {
    const delivery = buildMainRepairScenario();
    const group = delivery.groups[0]?.strips;
    assert.ok(group);
    const artifact = encodeRepairStripGroup(group);
    const decoded = decodeRepairStripGroup(artifact);
    assert.equal(decoded.stripGroupId, group.stripGroupId);
    assert.equal(decoded.entries.length, 8);
    const defectEntry = decoded.entries.find((e) => e.defects.length > 0);
    assert.notEqual(defectEntry, undefined);
    assert.equal(defectEntry?.defects[0]?.byteLength, 24);
    assert.ok(defectEntry?.defects[0]?.replacementBytes.equals(
      delivery.groups[0]?.defect?.replacementBytes ?? Buffer.alloc(0),
    ));
    assert.equal(decoded.stripArtifactSha256, sha256Hex(artifact));

    const tampered = Buffer.from(artifact);
    tampered.writeUInt8((tampered.readUInt8(40) ?? 0) ^ 0xff, 40);
    assert.throws(
      () => decodeRepairStripGroup(tampered),
      (err: unknown) => err instanceof RepairStripError && err.reasonCode === "REPAIR_STRIP_SEAL_INVALID",
    );

    const badMagic = Buffer.from(artifact);
    badMagic.writeUInt32BE(0xdeadbeef, 0);
    assert.throws(() => decodeRepairStripGroup(badMagic), RepairStripError);
  });

  it("单帧缺损超过 32 字节的补片在编码侧即被现场红线拒绝", () => {
    const delivery = buildMainRepairScenario();
    const group = delivery.groups[0]?.strips;
    assert.ok(group);
    const oversizedGroup: RepairStripGroup = {
      ...group,
      entries: group.entries.map((e) => e.frameIndex === 3
        ? { ...e, defects: [{ frameRelativeOffset: 200, byteLength: 40 as const, replacementBytes: Buffer.alloc(40, 0x5a) }] }
        : e),
    };
    assert.throws(
      () => encodeRepairStripGroup(oversizedGroup),
      (err: unknown) => err instanceof RepairStripError && err.reasonCode === "REPAIR_DEFECT_RANGE_EXCEEDS_32",
    );
  });

  it("预算按整数比较执行 1/4 上限，约定校验识别短帧、少组与超预算", () => {
    assert.equal(REPAIR_MAX_LOCATED_DEFECT_BYTES, 32);
    assert.equal(REPAIR_MIN_GROUP_DISCHARGE_FRAMES, 8);
    assert.equal(REPAIR_MIN_DISCHARGE_FRAME_BYTES, 192);
    const ok = evaluateRepairStripBudget([Buffer.alloc(100)], [400]);
    assert.equal(ok.withinBudget, true);
    const edge = evaluateRepairStripBudget([Buffer.alloc(101)], [400]);
    assert.equal(edge.withinBudget, false);
    const report = validateSyntheticRepairConventions({
      groupFrameCounts: [8],
      groupFrameByteLengths: [Array(8).fill(200)],
      stripArtifacts: [Buffer.alloc(300)],
    });
    assert.equal(report.satisfiesFieldConventions, true);
    const bad = validateSyntheticRepairConventions({
      groupFrameCounts: [7],
      groupFrameByteLengths: [Array(8).fill(120)],
      stripArtifacts: [Buffer.alloc(999)],
    });
    assert.equal(bad.satisfiesFieldConventions, false);
    assert.ok(bad.violations.length >= 3);
  });

  it("采集台缺损报告 JSON 带 schema 并可严格解析", () => {
    const delivery = buildOversizedDefectScenario();
    const bytes = encodeCollectionDefectReport(delivery.defectReport);
    const parsed = parseCollectionDefectReport(bytes);
    assert.equal(parsed.reportId, delivery.defectReport.reportId);
    assert.equal(parsed.intervals.length, 1);
    assert.equal(parsed.intervals[0]?.endOffset - parsed.intervals[0]?.startOffset, 40);
    assert.throws(() => parseCollectionDefectReport("{not-json"), RepairStripError);
  });
});

describe("合成维修来件满足全部现场量化约定且缺损只落在标记区间", () => {
  for (const [name, builder] of [
    ["主场景", buildMainRepairScenario],
    ["双帧上限场景", buildRepairLimitScenario],
    ["超范围场景", buildOversizedDefectScenario],
    ["竞争资料场景", buildCompetingStripScenario],
  ] as const) {
    it(`${name}: 每组≥8帧、每帧≥192B、维修条≤1/4、坏字节与报告区间一致`, () => {
      const d = builder();
      assert.equal(d.convention.satisfiesFieldConventions, true, d.convention.violations.join("; "));
      for (const g of d.groups) {
        assert.ok(g.sweeps.length >= 8);
        for (const s of g.sweeps) assert.ok(s.length >= 192);
      }
      assert.ok(d.budget.withinBudget);
      assert.ok(d.budget.ratio <= 0.25);
      for (const reportInterval of d.defectReport.intervals) {
        const damagedSlice = d.damagedCartridge.subarray(reportInterval.startOffset, reportInterval.endOffset);
        assert.equal(sha256Hex(damagedSlice), reportInterval.unreadableSha256);
      }
      // 受损镜像与完整镜像仅在标记缺损区间不同。
      for (const g of d.groups) {
        const defect = g.defect;
        if (defect === undefined) continue;
        const a = d.intactCartridge.subarray(defect.absoluteStart, defect.absoluteStart + defect.defectBytes);
        const b = d.damagedCartridge.subarray(defect.absoluteStart, defect.absoluteStart + defect.defectBytes);
        assert.ok(!a.equals(b));
        assert.ok(defect.replacementBytes.equals(a));
      }
    });
  }
});

describe("维修对账器的唯一性、重复佐证与竞争判定", () => {
  it("同一断言的两份相同维修条只产生一个 CONFIRMED 且补片重建哈希等于原帧摘要", () => {
    const d = buildMainRepairScenario();
    const decoded = decodeRepairStripGroup(d.groups[0]?.stripArtifact ?? Buffer.alloc(0));
    const result = reconcileRepairPackage({
      report: d.defectReport,
      source: { cartridgeId: d.cartridgeId, bytes: d.damagedCartridge },
      strips: [decoded, decoded],
    });
    assert.equal(result.findings.length, 1);
    assert.equal(result.findings[0]?.status, "CONFIRMED");
    assert.equal(result.confirmed.length, 1);
    const finding = result.findings[0];
    assert.equal(finding?.reconstructed?.rawSha256, d.groups[0]?.defect?.sweep.sha256);
    assert.equal(finding?.provenance?.actualFrameSha256, sha256Hex(
      d.damagedCartridge.subarray(finding.frameOffset, finding.frameOffset + finding.frameLength),
    ));
  });

  it("无维修条绑定与补片校验失败分别报告 NEEDS_ORIGINAL", () => {
    const d = buildMainRepairScenario();
    const noStrip = reconcileRepairPackage({
      report: d.defectReport,
      source: { cartridgeId: d.cartridgeId, bytes: d.damagedCartridge },
      strips: [],
    });
    assert.equal(noStrip.findings[0]?.status, "NEEDS_ORIGINAL");
    assert.equal(noStrip.findings[0]?.reasonCode, "REPAIR_NO_BINDING_STRIP");

    const validGroup = d.groups[0]?.strips;
    assert.ok(validGroup);
    const badGroup: RepairStripGroup = {
      ...validGroup,
      stripGroupId: "RSG-BAD",
      entries: validGroup.entries.map((e) => (e.frameIndex === 3 ? { ...e, originalFrameSha256: "0".repeat(64) } : e)),
    };
    const badDecoded = decodeRepairStripGroup(encodeRepairStripGroup(badGroup));
    const failed = reconcileRepairPackage({
      report: d.defectReport,
      source: { cartridgeId: d.cartridgeId, bytes: d.damagedCartridge },
      strips: [badDecoded],
    });
    assert.equal(failed.findings[0]?.status, "NEEDS_ORIGINAL");
    assert.equal(failed.findings[0]?.reasonCode, "REPAIR_PATCH_VERIFY_FAILED");
  });
});

describe("卡带仓维修产品路径：晚到异内容有效记录冲突、CLI 编排与全流程验收", () => {
  it("维修条晚到且本趟已有内容不同的有效记录时保持冲突，不覆盖既有记录且其他趟可放行", () => {
    const d = buildMainRepairScenario({
      cartridgeId: "SBX-LATE-850-15", rigId: 850, passId: 15,
      reportId: "DEF-850-15-LATE", companion: false,
    });
    const defectSeq = d.groups[0]?.defect?.sweep.recordSeq ?? -1;
    const dir = tempDir("slewbox-late-");
    try {
      const store = CartridgeJournalStore.openOrRecover(dir);
      // 先到一份同序号但内容不同的有效排料记录（另一份有效记录）。
      const rogue = encodeTelemetryFrame({
        revision: 2, rigId: 850, passId: 15, recordSeq: defectSeq,
        payload: {
          kind: RecordKind.SLEW_SECTOR_SWEEP, sweepDurationSec: 37,
          cells: [{ sectorIndex: 70, rawDischargeKg: 666_000, inclinationMdeg: 2_100, driveTorqueNm: 999_000, crestSettleUm: 31_000 }],
        },
      });
      store.ingestCartridge("late-distinct-record-cart", rogue);
      const rogueHash = sha256Hex(rogue);

      store.ingestCartridge(d.cartridgeId, d.damagedCartridge);
      const receipt = store.applyRepairPackage({
        packageId: "PKG-LATE-1", cartridgeId: d.cartridgeId,
        defectReport: d.defectReport, strips: [d.groups[0]?.strips ?? Buffer.alloc(0)],
      });
      const lateFinding = receipt.findings.find((f) => f.status === "LATE_DISTINCT");
      assert.notEqual(lateFinding, undefined);
      const review = store.reviewPassRepair(850, 15);
      assert.equal(review.status, "REPAIR_CONFLICT");
      const verdict = store.auditCurrentState().passes.find((p) => p.rigId === 850 && p.passId === 15);
      assert.equal(verdict?.status, "QUARANTINED_CONFLICT");
      assert.ok(verdict?.conflictSequences.includes(defectSeq));
      // 既有异内容记录原封不动。
      const accepted = store.getLedger().getPassState(850, 15)?.acceptedSeqs.get(defectSeq);
      assert.equal(accepted?.rawSha256, rogueHash);
      assert.throws(
        () => store.issueReleaseCertificate("CERT-LATE-FAIL", 850, 15),
        (err: unknown) => err instanceof JournalIntegrityError && err.reasonCode === "PASS_NOT_RELEASABLE",
      );
      // 冲突事实可查且维修条依据留存。
      assert.equal(store.getRepairFindings(d.cartridgeId).length, 1);
      assert.equal(store.getRepairStripRecords().length, 1);
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });

  it("CLI ingest + repair-apply + repair-review 完整编排维修导入并返回正确退出码", () => {
    const d = buildMainRepairScenario();
    const root = tempDir("slewbox-cli-repair-");
    const storeDir = path.join(root, "store");
    const deliveryDir = path.join(root, "delivery");
    fs.mkdirSync(deliveryDir, { recursive: true });
    const cartPath = path.join(deliveryDir, "cartridge.bin");
    const reportPath = path.join(deliveryDir, "defects.json");
    const stripPath = path.join(deliveryDir, "group.rsb");
    fs.writeFileSync(cartPath, d.damagedCartridge);
    fs.writeFileSync(reportPath, encodeCollectionDefectReport(d.defectReport));
    fs.writeFileSync(stripPath, d.groups[0]?.stripArtifact ?? Buffer.alloc(0));
    try {
      assert.equal(runCli(["ingest", "--store", storeDir, "--cartridge", d.cartridgeId, "--input", cartPath]), 0);
      const applyCode = runCli([
        "repair-apply", "--store", storeDir, "--cartridge", d.cartridgeId,
        "--report", reportPath, "--strip", stripPath, "--package-id", "CLI-PKG-MAIN",
      ]);
      assert.equal(applyCode, 0);
      assert.equal(runCli(["repair-review", "--store", storeDir, "--rig", "810", "--pass", "11"]), 0);

      const reopened = CartridgeJournalStore.openOrRecover(storeDir);
      const review = reopened.reviewPassRepair(810, 11);
      assert.equal(review.status, "REPAIR_CONFIRMED_WITHIN_LIMIT");
      const cert = reopened.issueReleaseCertificate("CERT-CLI-810-11", 810, 11);
      const verified = reopened.verifyReleaseCertificate(cert.certificateId);
      assert.equal(verified.valid, true, verified.failureReason);
      assert.equal(verified.repairBackedFrameCount, 1);
    } finally {
      fs.rmSync(root, { recursive: true, force: true });
    }
  });

  it("repair-demo 命令在独立目录跑通全部叙事且退出码为 0", () => {
    const dir = tempDir("slewbox-repair-demo-cli-");
    try {
      const code = runCli(["repair-demo", "--work-dir", dir]);
      assert.equal(code, 0);
      const store = CartridgeJournalStore.openOrRecover(dir);
      assert.equal(store.getRepairPackages().length, 4);
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });

  it("共享场景运行器在临时仓内完成主路径、上限、超范围、竞争与重开复验全部断言", () => {
    const dir = tempDir("slewbox-repair-runner-");
    try {
      const outcome = runRepairProductScenario({ workDir: dir });
      assert.equal(outcome.allChecksPassed, true);
      assert.equal(outcome.mainPath.repairCertificateValid, true);
      assert.equal(outcome.mainPath.oldRepairCertificateStillValid, true);
      assert.equal(outcome.limitPath.reviewStatus, "REPAIR_LIMIT_HOLD");
      assert.equal(outcome.oversizedPath.reasonCode, "REPAIR_DEFECT_RANGE_EXCEEDS_32");
      assert.equal(outcome.conflictPath.reviewStatus, "REPAIR_CONFLICT");
      assert.equal(outcome.reopenVerification.packageCount, 4);
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });
});
