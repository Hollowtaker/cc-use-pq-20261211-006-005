import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";
import { pathToFileURL } from "node:url";
import { encodeTelemetryArchive, encodeTelemetryFrame } from "../capsule/envelope.js";
import { CapsuleTranscoder } from "../capsule/transcoder.js";
import { CartridgeJournalStore } from "../cartridge/journalStore.js";
import {
  buildSyntheticSealedPassRecords, craftUnaryOverflowBombFrame, runDeterministicFuzzCampaign,
} from "../fuzz/adversarialMutator.js";
import { runRepairProductScenario } from "../repair/repairScenario.js";
import { parseCollectionDefectReport, decodeRepairStripGroup } from "../repair/repairStrip.js";
import { ProtocolRevision, RecordKind } from "../types/contracts.js";

function readFlag(args: readonly string[], flag: string): string | undefined {
  const idx = args.indexOf(flag);
  return idx >= 0 && idx + 1 < args.length ? args[idx + 1] : undefined;
}

export interface DemoExecutionOutcome {
  readonly storeDir: string;
  readonly certifiedReleasedMassKg: number;
  readonly certificateValid: boolean;
  readonly recoveredCorruptSpanCount: number;
  readonly upgradedFrameCount: number;
  readonly fuzzIterations: number;
  readonly fuzzUncaughtExceptions: number;
}

export function executeOfflineCommissioningDemo(workDir?: string): DemoExecutionOutcome {
  const createdTemp = workDir === undefined;
  const storeDir = workDir !== undefined ? path.resolve(workDir) : fs.mkdtempSync(path.join(os.tmpdir(), "slewbox-demo-"));
  try {
    const store = CartridgeJournalStore.openOrRecover(storeDir);
    const passOneV1 = encodeTelemetryArchive(
      buildSyntheticSealedPassRecords({ revision: 1, rigId: 101, passId: 1, includeTrim: true }),
    );
    const relocateFrame = encodeTelemetryFrame({
      revision: 2, rigId: 101, passId: 2, recordSeq: 1,
      payload: {
        kind: RecordKind.STRIDE_RELOCATION, strideIndex: 1, stepDistanceDm: 185,
        pivotEastDm: 2400, pivotNorthDm: -650, headingDeg: 135, noteTag: "bench-step-east",
      },
    });
    const passTwoV2 = encodeTelemetryArchive(
      buildSyntheticSealedPassRecords({ revision: 2, rigId: 101, passId: 2, startSeq: 2, fineSubGridPrecision: true }),
    );
    const corruptedMidStream = Buffer.concat([relocateFrame, craftUnaryOverflowBombFrame(), passTwoV2]);

    store.ingestCartridge("cartridge-01-sbr1", passOneV1);
    const transcoder = new CapsuleTranscoder();
    const upgraded = transcoder.transcodeArchive(passOneV1, { targetRevision: 2, attachProvenanceTagOnUpgrade: true });
    store.ingestCartridge("cartridge-01-upgraded-replay", upgraded.outputBuffer);
    const secondReceipt = store.ingestCartridge("cartridge-02-mixed-corrupt", corruptedMidStream);

    const cert1 = store.issueReleaseCertificate("cert-rig101-pass1", 101, 1);
    const cert2 = store.issueReleaseCertificate("cert-rig101-pass2", 101, 2);

    const reopened = CartridgeJournalStore.openOrRecover(storeDir);
    const verify1 = reopened.verifyReleaseCertificate(cert1.certificateId);
    const verify2 = reopened.verifyReleaseCertificate(cert2.certificateId);
    const report = reopened.auditCurrentState();
    const fuzzSummary = runDeterministicFuzzCampaign({ seed: 20261211, iterations: 24 });

    return {
      storeDir,
      certifiedReleasedMassKg: report.certifiedReleasedMassKg,
      certificateValid: verify1.valid && verify2.valid,
      recoveredCorruptSpanCount: secondReceipt.entry.corruptSpans.length,
      upgradedFrameCount: upgraded.frameMappings.length,
      fuzzIterations: fuzzSummary.iterations,
      fuzzUncaughtExceptions: fuzzSummary.uncaughtExceptions,
    };
  } finally {
    if (createdTemp) fs.rmSync(storeDir, { recursive: true, force: true });
  }
}

export function runCli(argv: readonly string[]): number {
  const subcommand = argv[0] ?? "demo";
  if (subcommand === "demo") {
    const outcome = executeOfflineCommissioningDemo(readFlag(argv, "--work-dir"));
    process.stdout.write(`${JSON.stringify(outcome, null, 2)}\n`);
    return outcome.certificateValid && outcome.fuzzUncaughtExceptions === 0 ? 0 : 1;
  }
  if (subcommand === "ingest") {
    const storeDir = readFlag(argv, "--store");
    const cartridgeId = readFlag(argv, "--cartridge");
    const inputPath = readFlag(argv, "--input");
    if (!storeDir || !cartridgeId || !inputPath) {
      process.stderr.write("用法: ingest --store <目录> --cartridge <卡带号> --input <二进制文件>\n");
      return 2;
    }
    const receipt = CartridgeJournalStore.openOrRecover(storeDir).ingestCartridge(cartridgeId, fs.readFileSync(inputPath));
    process.stdout.write(`${JSON.stringify(receipt, null, 2)}\n`);
    return 0;
  }
  if (subcommand === "inspect") {
    const storeDir = readFlag(argv, "--store");
    if (!storeDir) {
      process.stderr.write("用法: inspect --store <目录>\n");
      return 2;
    }
    const store = CartridgeJournalStore.openOrRecover(storeDir);
    process.stdout.write(`${JSON.stringify({ entries: store.getEntries(), certificates: store.getCertificates(), report: store.auditCurrentState() }, null, 2)}\n`);
    return 0;
  }
  if (subcommand === "transcode") {
    const inputPath = readFlag(argv, "--input");
    const outputPath = readFlag(argv, "--output");
    const toRaw = readFlag(argv, "--to");
    const targetRevision: ProtocolRevision | undefined = toRaw === "1" ? 1 : toRaw === "2" ? 2 : undefined;
    if (!inputPath || !outputPath || targetRevision === undefined) {
      process.stderr.write("用法: transcode --input <源文件> --output <目标文件> --to <1|2>\n");
      return 2;
    }
    const res = new CapsuleTranscoder().transcodeArchive(fs.readFileSync(inputPath), { targetRevision, recover: true });
    if (!res.ok) {
      process.stderr.write(`${JSON.stringify(res, null, 2)}\n`);
      return 1;
    }
    fs.writeFileSync(outputPath, res.outputBuffer);
    process.stdout.write(`${JSON.stringify({ ok: true, outputSha256: res.outputSha256, frameCount: res.frameMappings.length, bypassedSpans: res.bypassedCorruptSpans.length }, null, 2)}\n`);
    return 0;
  }
  if (subcommand === "fuzz-verify") {
    const seed = Number(readFlag(argv, "--seed") ?? "20261211");
    const iterations = Number(readFlag(argv, "--iterations") ?? "48");
    const summary = runDeterministicFuzzCampaign({ seed, iterations });
    process.stdout.write(`${JSON.stringify(summary, null, 2)}\n`);
    return summary.uncaughtExceptions === 0 && summary.sentinelRecoveries === iterations ? 0 : 1;
  }
  if (subcommand === "repair-demo") {
    const workDir = readFlag(argv, "--work-dir");
    const outcome = runRepairProductScenario(workDir !== undefined ? { workDir } : {});
    process.stdout.write(`${JSON.stringify(outcome, null, 2)}\n`);
    return outcome.allChecksPassed ? 0 : 1;
  }
  if (subcommand === "repair-review") {
    const storeDir = readFlag(argv, "--store");
    if (!storeDir) {
      process.stderr.write("用法: repair-review --store <目录> [--rig <机组>] [--pass <趟次>]\n");
      return 2;
    }
    const store = CartridgeJournalStore.openOrRecover(storeDir);
    const rigRaw = readFlag(argv, "--rig");
    const passRaw = readFlag(argv, "--pass");
    if (rigRaw !== undefined && passRaw !== undefined) {
      const review = store.reassessPassRelease(Number(rigRaw), Number(passRaw));
      process.stdout.write(`${JSON.stringify(review, null, 2)}\n`);
    } else {
      process.stdout.write(`${JSON.stringify({
        repairStrips: store.getRepairStripRecords(),
        defectReports: store.getDefectReportRecords(),
        packages: store.getRepairPackages(),
        findings: store.getRepairFindings(),
        reviews: store.getRepairReviews(),
        evidenceEvents: store.getEvidenceEvents(),
      }, null, 2)}\n`);
    }
    return 0;
  }
  if (subcommand === "repair-apply") {
    const storeDir = readFlag(argv, "--store");
    const cartridgeId = readFlag(argv, "--cartridge");
    const reportPath = readFlag(argv, "--report");
    const packageId = readFlag(argv, "--package-id");
    if (!storeDir || !cartridgeId || !reportPath) {
      process.stderr.write("用法: repair-apply --store <目录> --cartridge <卡带号> --report <缺损报告.json> [--strip <维修条.rsb> ...] [--package-id <编号>]\n");
      return 2;
    }
    const stripPaths: string[] = [];
    for (let i = 0; i < argv.length; i += 1) {
      if (argv[i] === "--strip" && i + 1 < argv.length) stripPaths.push(argv[i + 1] as string);
    }
    const report = parseCollectionDefectReport(fs.readFileSync(reportPath, "utf8"));
    const strips = stripPaths.map((p) => decodeRepairStripGroup(fs.readFileSync(p)));
    const receipt = CartridgeJournalStore.openOrRecover(storeDir).applyRepairPackage({
      ...(packageId !== undefined ? { packageId } : {}),
      cartridgeId,
      defectReport: report,
      strips,
    });
    process.stdout.write(`${JSON.stringify(receipt, null, 2)}\n`);
    return receipt.findings.every((f) => f.status !== "AMBIGUOUS" && f.status !== "LATE_DISTINCT") ? 0 : 3;
  }
  process.stderr.write(`未知子命令: ${subcommand}\n`);
  return 2;
}

const entryArg = process.argv[1];
if (entryArg !== undefined && import.meta.url === pathToFileURL(entryArg).href) {
  process.exitCode = runCli(process.argv.slice(2));
}
