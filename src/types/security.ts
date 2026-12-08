export type SeverityLevel = 'critical' | 'high' | 'medium' | 'low';

export type MappingStatus = 'official' | 'llm-inferred' | 'unmapped';

export interface AttackTactic {
  id: string; // e.g. TA0001
  shortName: string; // e.g. initial-access
  name: string;
  nameKo: string;
  order: number;
}

export interface AttackTechnique {
  id: string; // e.g. T1190
  tacticId: string;
  name: string;
  nameKo: string;
  descriptionKo: string;
  platforms: string[];
  mappingStatus: MappingStatus;
  mappingNoteKo?: string;
  capecIds: string[];
  inferredConfidence?: number; // 0-100 when llm-inferred
}

export interface CapecPattern {
  id: string; // e.g. CAPEC-66
  name: string;
  nameKo: string;
  likelihood: 'High' | 'Medium' | 'Low';
  severity: 'Very High' | 'High' | 'Medium' | 'Low';
  descriptionKo: string;
  prerequisitesKo: string;
  cweIds: string[];
  attackIds: string[];
}

export interface CweWeakness {
  id: string; // e.g. CWE-89
  name: string;
  nameKo: string;
  category: string;
  descriptionKo: string;
  remediationKo: string;
  devsecopsGate: string;
  codeExampleFix: string;
  cveIds: string[];
}

export interface CveRecord {
  id: string; // e.g. CVE-2021-44228
  title: string;
  cvss: number;
  severity: SeverityLevel;
  cweId: string;
  affectedComponent: string;
  summaryKo: string;
}

export type DeviceCategory =
  | '단일 보안장비'
  | 'SIEM 장비'
  | '네트워크 장비'
  | '서버/클라우드'
  | '데이터베이스';

export type LogSourceType =
  | 'WAF'
  | 'Firewall/IPS'
  | 'SIEM-CEF'
  | 'Network-Flow'
  | 'CloudTrail'
  | 'K8s-Audit'
  | 'Linux-Audit'
  | 'Windows-Event'
  | 'Nginx'
  | 'DB-Audit';

export interface SigmaRule {
  id: string;
  title: string;
  sourceType: LogSourceType;
  deviceCategory: DeviceCategory;
  level: SeverityLevel;
  attackId: string;
  capecId: string;
  cweId: string;
  patterns: string[]; // regex patterns
  descriptionKo: string;
  yamlSnippet: string;
}

export interface MonitoredAsset {
  id: string;
  name: string;
  tier: 'Crown Jewel' | 'Production Edge' | 'Internal Service' | 'Dev/Staging';
  criticalityWeight: number;
  techStack: string[];
  ownerTeam: string;
}

export type LogFormat =
  | 'auto'
  | 'syslog'
  | 'cef'
  | 'json'
  | 'csv'
  | 'leef'
  | 'clf'
  | 'welf'
  | 'gelf'
  | 'kv';

export interface LogCollectorConfig {
  id: string;
  name: string;
  enabled: boolean;
  deviceCategory: DeviceCategory;
  sourceType: LogSourceType;
  vendor: string;
  fileFormat: LogFormat;
  lastCollectedAt?: string;
  lastCollectedCount?: number;
  samplePayload: string;
  parserNoteKo: string;
}

export interface AnalyzedEvent {
  id: string;
  timestamp: string;
  sourceType: LogSourceType;
  deviceCategory: DeviceCategory;
  deviceVendor?: string;
  collectionMode?: 'realtime' | 'batch-upload' | 'period-pull';
  ingestBatchId?: string;
  connectorId?: string;
  assetId: string;
  targetAssetName?: string;
  dstIp?: string;
  dstPort?: number;
  sourceIp: string;
  rawLog: string;
  attackId: string;
  tacticId: string;
  capecId: string;
  cweId: string;
  matchedBy: 'Sigma Rule' | 'Gemini LLM Classifier' | 'Sigma + LLM' | 'Local Heuristic';
  sigmaRuleId?: string;
  confidence: number;
  baseSeverityScore: number; // 1-10
  assetRiskScore: number; // computed with frequency & asset weight
  suppressedAsNoise: boolean;
  suppressionReason?: string;
  killChainId?: string;
  reasoningKo: string;
}

export interface LogCollectionBatch {
  id: string;
  name: string;
  collectionMode: 'realtime' | 'batch-upload' | 'period-pull';
  fileFormat: LogFormat;
  periodStart: string;
  periodEnd: string;
  ingestedAt: string;
  totalLines: number;
  activeCount: number;
  suppressedCount: number;
  deviceCategories: DeviceCategory[];
  connectorSummary?: string;
}

export interface KillChainIncident {
  id: string;
  titleKo: string;
  assetId: string;
  assetName?: string;
  sourceIp: string;
  stages: {
    tacticId: string;
    tacticNameKo: string;
    attackId: string;
    capecId: string;
    eventId: string;
    timestamp: string;
  }[];
  compositeScore: number;
  severity: SeverityLevel;
  status: 'Active' | 'Investigating' | 'Contained';
  recommendedActionKo: string;
}

export interface ThreatModelItem {
  id: string;
  tacticId: string;
  tacticNameKo: string;
  attackId: string;
  attackName: string;
  capecId: string;
  capecName: string;
  cweId: string;
  cweName: string;
  targetComponent: string;
  severity: SeverityLevel;
  likelihoodScore: number; // 1-100
  attackPathKo: string;
  devsecopsControlKo: string;
  pipelineStage: 'Design / Threat Model' | 'SAST / Code' | 'IaC / Container' | 'DAST / Runtime';
  verificationRule: string;
}

export interface ThreatModelResult {
  serviceName: string;
  architectureSummaryKo: string;
  overallRiskScore: number;
  analyzedAt: string;
  threats: ThreatModelItem[];
  devsecopsChecklist: {
    stage: string;
    actionKo: string;
    toolRecommendation: string;
    priority: SeverityLevel;
  }[];
}

export interface StixGraphNode {
  id: string;
  stixType: 'x-mitre-tactic' | 'attack-pattern' | 'capec-pattern' | 'weakness' | 'vulnerability';
  externalId: string;
  label: string;
  sublabel?: string;
}

export interface StixGraphEdge {
  id: string;
  source: string;
  target: string;
  relationshipType: string;
  isLlmInferred?: boolean;
}

export interface ParsedStixSummary {
  bundleId: string;
  specVersion: string;
  totalObjects: number;
  countsByType: Record<string, number>;
  nodes: StixGraphNode[];
  edges: StixGraphEdge[];
  validationErrors: string[];
}

// ---------------------------------------------------------------------------
// 지식 DB / 데이터 라벨링 확장 타입
// ---------------------------------------------------------------------------

export type LabelStatus = 'GOLD' | 'AI_PRELABELED' | 'BENIGN' | 'PENDING';

export interface AssetConfig {
  assetId: string;
  name: string;
  tier: MonitoredAsset['tier'];
  criticalityWeight: number; // 1.00 ~ 2.00
  ports: number[];
  techStack: string[];
  ownerTeam: string;
}

export interface EnrichedSecurityEvent {
  id: string;
  timestamp: string;
  sourceType: LogSourceType;
  srcIp: string;
  dstAsset: AssetConfig;
  dstPort: number;
  attackType: string;
  attackId: string;
  tacticId: string;
  capecId: string;
  cweId: string;
  labelStatus: LabelStatus;
  confidence: number;
  baseSeverity: number;
  assetWeight: number;
  riskScore: number;
  rawLogMasked: string;
  reasoningKo: string;
}

export interface CustomKnowledgeRecord {
  recordId: string;
  tenantId: string;
  payloadHash: string;
  rawMasked: string;
  labelStatus: LabelStatus;
  attackId: string;
  capecId: string;
  cweId: string;
  confidence: number;
  ingestedAt: string;
}

// ---------------------------------------------------------------------------
// 문의 / 지원
// ---------------------------------------------------------------------------

export type InquiryType = '서비스 오류' | '일반 문의' | '사업 제휴' | '보안 신고';

export interface ContactInquiry {
  inquiryType: InquiryType;
  name: string;
  email: string;
  title: string;
  content: string;
}

export interface ContactInquiryResponse {
  ok: boolean;
  inquiryId?: string;
  error?: string;
}
