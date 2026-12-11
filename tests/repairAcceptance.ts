import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";
import { runRepairProductScenario } from "../src/repair/repairScenario.js";

function runRepairAcceptance(): void {
  const workDir = fs.mkdtempSync(path.join(os.tmpdir(), "slewbox-repair-acceptance-"));
  try {
    const outcome = runRepairProductScenario({ workDir });
    process.stdout.write(`${JSON.stringify({
      acceptance: "REPAIR_PASSED",
      workDir: outcome.workDir,
      fieldConventions: outcome.fieldConventions,
      budgets: outcome.budgets,
      chunkEquivalence: outcome.chunkEquivalence,
      mainPath: {
        defectRecordSeq: outcome.mainPath.defectRecordSeq,
        auditAfterDamage: outcome.mainPath.auditStatusAfterDamage,
        reviewAfterRepair: outcome.mainPath.reviewStatusAfterRepair,
        repairCertificateValid: outcome.mainPath.repairCertificateValid,
        repairBackedFrameCount: outcome.mainPath.repairBackedFrameCount,
        duplicatePackageIgnored: outcome.mainPath.duplicatePackageIgnored,
        reviewAfterOriginal: outcome.mainPath.reviewAfterOriginal,
        eligibleAfterOriginal: outcome.mainPath.eligibleAfterOriginal,
        oldRepairCertificateStillValid: outcome.mainPath.oldRepairCertificateStillValid,
      },
      limitPath: outcome.limitPath,
      oversizedPath: outcome.oversizedPath,
      conflictPath: outcome.conflictPath,
      reopenVerification: outcome.reopenVerification,
    }, null, 2)}\n`);
  } finally {
    fs.rmSync(workDir, { recursive: true, force: true });
  }
}

runRepairAcceptance();
