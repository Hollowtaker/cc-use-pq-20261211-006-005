import type { PassVerdictStatus } from "../bench/passAuditor.js";
import { AUTO_RELEASE_MAX_REPAIR_ONLY_FRAMES } from "./repairStrip.js";
import type { RepairFrameFinding } from "./repairReconciler.js";

/**
 * 维修材料参与后的趟次放行复核状态。
 *
 * - NO_REPAIR_EVIDENCE：该趟所有入账排料帧都有原卡字节证据；
 * - REPAIR_CONFIRMED_WITHIN_LIMIT：恰有 1 条排料仅靠维修材料确认且封签闭合，可自动放行；
 * - REPAIR_LIMIT_HOLD：≥2 条排料只有维修证据，核对事实保留但暂不自动放行；
 * - REPAIR_PENDING_ORIGINAL：存在无法唯一修复/超范围的待补原件事实；
 * - REPAIR_CONFLICT：竞争维修材料或晚到异内容记录，趟次已隔离冲突。
 */
export type PassRepairReviewStatus =
  | "NO_REPAIR_EVIDENCE"
  | "REPAIR_CONFIRMED_WITHIN_LIMIT"
  | "REPAIR_LIMIT_HOLD"
  | "REPAIR_PENDING_ORIGINAL"
  | "REPAIR_CONFLICT"
  | "AUDIT_NOT_RELEASABLE";

export interface PassRepairReview {
  readonly rigId: number;
  readonly passId: number;
  readonly auditStatus: PassVerdictStatus;
  readonly auditReasons: readonly string[];
  /** 仍只靠维修材料支持的排料序号（原件尚未提供同字节读数）。 */
  readonly repairOnlySequences: readonly number[];
  /** 已有原卡完整字节读数支持的入账序号。 */
  readonly originalBackedSequences: readonly number[];
  /** 维修无法确认、等待补原件的帧序号（可能无法从维修条得知序号）。 */
  readonly pendingSequences: readonly number[];
  readonly conflictSequences: readonly number[];
  readonly findings: readonly RepairFrameFinding[];
  readonly status: PassRepairReviewStatus;
  readonly reasons: readonly string[];
  /** 当前是否允许自动放行（签发试车放行凭据）。 */
  readonly autoReleaseAllowed: boolean;
  /** 当期自动放行额度（最多 1 条维修-only 排料）。 */
  readonly repairOnlyLimit: number;
}

export interface EvaluatePassRepairReviewInput {
  readonly rigId: number;
  readonly passId: number;
  readonly auditStatus: PassVerdictStatus;
  readonly auditReasons?: readonly string[];
  readonly repairOnlySequences: readonly number[];
  readonly originalBackedSequences: readonly number[];
  readonly pendingSequences?: readonly number[];
  readonly conflictSequences?: readonly number[];
  readonly findings?: readonly RepairFrameFinding[];
  readonly repairOnlyLimit?: number;
}

export function evaluatePassRepairReview(input: EvaluatePassRepairReviewInput): PassRepairReview {
  const limit = input.repairOnlyLimit ?? AUTO_RELEASE_MAX_REPAIR_ONLY_FRAMES;
  const repairOnly = [...input.repairOnlySequences].sort((a, b) => a - b);
  const originalBacked = [...input.originalBackedSequences].sort((a, b) => a - b);
  const pending = [...(input.pendingSequences ?? [])].sort((a, b) => a - b);
  const conflicts = [...(input.conflictSequences ?? [])].sort((a, b) => a - b);
  const findings = input.findings ?? [];
  const reasons: string[] = [...(input.auditReasons ?? [])];

  const hasRepairConflictFinding = findings.some((f) => f.status === "AMBIGUOUS" || f.status === "LATE_DISTINCT");
  const hasPendingFinding = findings.some((f) => f.status === "NEEDS_ORIGINAL");

  let status: PassRepairReviewStatus;
  if (input.auditStatus === "QUARANTINED_CONFLICT" || conflicts.length > 0 || hasRepairConflictFinding) {
    status = "REPAIR_CONFLICT";
    reasons.push("维修资料冲突或同序号异内容记录未消解，趟次保持冲突待核");
  } else if (hasPendingFinding || pending.length > 0) {
    status = "REPAIR_PENDING_ORIGINAL";
    if (pending.length > 0) reasons.push(`等待补原件的排料序号: [${pending.join(", ")}]`);
    reasons.push("存在维修条无法唯一确认或超出 32 字节定位缺损范围的帧，需补原始卡带");
  } else if (repairOnly.length > limit) {
    status = "REPAIR_LIMIT_HOLD";
    reasons.push(`本趟有 ${repairOnly.length} 条排料仅靠维修材料确认 [${repairOnly.join(", ")}]，超过一趟自动放行上限 ${limit} 条，保留核对事实并暂缓自动放行`);
  } else if (input.auditStatus !== "SEALED_RELEASED") {
    status = "AUDIT_NOT_RELEASABLE";
    reasons.push(`封签审计状态为 ${input.auditStatus}，尚不满足放行条件`);
  } else if (repairOnly.length === 1) {
    status = "REPAIR_CONFIRMED_WITHIN_LIMIT";
    reasons.push(`排料序号 ${repairOnly[0]} 经维修校验条唯一确认，维修-only 计数 ${repairOnly.length}/${limit}，允许本次自动放行并留存双链路凭据`);
  } else {
    status = "NO_REPAIR_EVIDENCE";
    reasons.push("全部排料均有原卡完整读数支持，按常规封签条件放行");
  }

  const autoReleaseAllowed =
    status === "NO_REPAIR_EVIDENCE" || status === "REPAIR_CONFIRMED_WITHIN_LIMIT";

  return {
    rigId: input.rigId, passId: input.passId,
    auditStatus: input.auditStatus, auditReasons: input.auditReasons ?? [],
    repairOnlySequences: repairOnly, originalBackedSequences: originalBacked,
    pendingSequences: pending, conflictSequences: conflicts, findings,
    status, reasons, autoReleaseAllowed, repairOnlyLimit: limit,
  };
}
