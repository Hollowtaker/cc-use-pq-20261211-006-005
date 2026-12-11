/**
 * “维修校验条 / Maintenance Strip” 命名兼容门面。
 * 规范实现集中在 ./repairStrip.ts（编解码、常量、预算与约定校验），
 * 本模块以 Maintenance* 别名再导出同一套能力，避免调用方因命名差异无法接入。
 */
export * from "./repairStrip.js";
export * from "./repairReconciler.js";
export * from "./repairReview.js";
export * from "./repairFixtures.js";

export {
  encodeRepairStripGroup as encodeMaintenanceStripGroup,
  decodeRepairStripGroup as decodeMaintenanceStripGroup,
  encodeCollectionDefectReport as encodeCollectionDefectReportJson,
  parseCollectionDefectReport as parseCollectionDefectReportJson,
  evaluateRepairStripBudget as evaluateMaintenanceStripBudget,
  validateSyntheticRepairConventions as validateMaintenanceFieldConventions,
  RepairStripError as MaintenanceStripError,
} from "./repairStrip.js";

export type {
  RepairStripGroup as MaintenanceStripGroup,
  RepairStripFrameEntry as MaintenanceStripFrameEntry,
  RepairDefectPatch as MaintenanceDefectPatch,
  DecodedRepairStripGroup as DecodedMaintenanceStripGroup,
  CollectionDefectReport as MaintenanceDefectReport,
  KnownDefectInterval as MaintenanceDefectInterval,
  RepairStripBudgetReport as MaintenanceStripBudgetReport,
  SyntheticGroupConventionReport as MaintenanceGroupConventionReport,
  RepairReasonCode as MaintenanceRepairReasonCode,
} from "./repairStrip.js";

export {
  REPAIR_MAX_LOCATED_DEFECT_BYTES as MAINTENANCE_MAX_LOCATED_DEFECT_BYTES,
  REPAIR_STRIP_BUDGET_DENOMINATOR as MAINTENANCE_STRIP_BUDGET_DENOMINATOR,
  REPAIR_MIN_GROUP_DISCHARGE_FRAMES as MAINTENANCE_MIN_GROUP_FRAMES,
  REPAIR_MIN_DISCHARGE_FRAME_BYTES as MAINTENANCE_MIN_FRAME_BYTES,
  AUTO_RELEASE_MAX_REPAIR_ONLY_FRAMES as AUTO_RELEASE_MAX_MAINTENANCE_ONLY_FRAMES,
} from "./repairStrip.js";
