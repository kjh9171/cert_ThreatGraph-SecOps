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
  /** [F10] Sigma 스펙 관행 출처 메타데이터 — 저작자(매칭 화면·리포트에 표시) */
  author: string;
  /** [F10] 규칙 라이선스(SPDX가 아닌 사내 정책 표기 — LICENSE 파일 도입 시 일괄 갱신) */
  license: string;
  /** [F10] 규칙 원본 저장소 URL(리포트에 표시) */
  source: string;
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
  /** Grok/Regex 파싱 패턴 (수집 현황에서 수정 가능) */
  parserPattern?: string;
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
  /** [통합 파이프라인] user.name — 정규화가 원본 로그에서 추출(시드/기존 이벤트는 undefined) */
  userName?: string;
  rawLog: string;
  attackId: string;
  tacticId: string;
  capecId: string;
  cweId: string;
  matchedBy: 'Sigma Rule' | 'LLM Classifier' | 'Sigma + LLM' | 'Local Heuristic';
  sigmaRuleId?: string;
  confidence: number;
  baseSeverityScore: number; // 1-10
  assetRiskScore: number; // computed with frequency & asset weight
  suppressedAsNoise: boolean;
  suppressionReason?: string;
  killChainId?: string;
  reasoningKo: string;
  // [Ingest Pipeline] 웹훅 인제스트 이벤트의 탐지 메타데이터 — 인제스트 이벤트에만
  // 값이 있고(서버가 영속화 시 주입), 기존 수집/시드 이벤트는 undefined다.
  format?: LogFormat;
  parseStatus?: ParseStatus;
  templateId?: string;
  templatePattern?: string;
  /** 결정론적 규칙 점수 0~1 */
  ruleScore?: number;
  /** AI 이상도 점수 0~1 (LLM malicious 보정 포함) */
  anomalyScore?: number;
  /** 결합 점수 0~1 (0.6×rule + 0.4×anomaly) */
  combinedScore?: number;
  threatLevel?: ThreatLevel;
  matchedRules?: DetectionRuleMatchInfo[];
  anomalyReasons?: AnomalyReasonInfo[];
  llmReview?: LlmReviewInfo | null;
}

// ---------------------------------------------------------------------------
// [Ingest Pipeline] 하이브리드 탐지 메타데이터 — 서버(server/detection/*) 형태를
// 미러한다. 웹훅 인제스트 시 영속화되어 XAI 드로어·감사 로그에서 재사용된다.
// ---------------------------------------------------------------------------

export type ThreatLevel = 'SAFE' | 'CAUTION' | 'WARNING' | 'CRITICAL';

export type ParseStatus = 'FULL' | 'PARTIAL';

/** 결정론적 규칙 적중 — server/detection/deterministicEngine.ts DetectionRuleMatch 미러 */
export interface DetectionRuleMatchInfo {
  ruleId: string;
  ruleNameKo: string;
  attackId: string;
  tacticId: string;
  capecId: string;
  cweId: string;
  /** 규칙별 확신도 0~1 */
  score: number;
  /** 적중 근거 — 원문에서 잘라낸 최대 160자(PII 마스킹 완료) */
  evidence: string;
}

export type AnomalyMetricKind = 'request_rate' | 'endpoint_entropy' | 'payload_length';

/** 이상도 발화 근거 — server/detection/aiAnomalyEngine.ts AnomalyReason 미러 */
export interface AnomalyReasonInfo {
  metric: AnomalyMetricKind;
  /** 관측값 (z-score 또는 distinct 엔드포인트 수) */
  value: number;
  /** 발화 임계값 */
  threshold: number;
  textKo: string;
}

export type LlmVerdictKind = 'malicious' | 'suspicious' | 'benign';

/** 조건부 LLM 리뷰 결과 — server/detection/aiAnomalyEngine.ts LlmReview 미러 */
export interface LlmReviewInfo {
  verdict: LlmVerdictKind;
  confidence: number;
  reasonKo: string;
  generatedAt: string;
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
    /** [통합 파이프라인] 5단계 체인의 userName 노드 — 미추출 이벤트는 undefined */
    userName?: string;
  }[];
  compositeScore: number;
  severity: SeverityLevel;
  status: 'Active' | 'Investigating' | 'Contained';
  recommendedActionKo: string;
}

/**
 * [통합 파이프라인] 서버 측 킬체인 승격 인시던트 레코드.
 *
 * 영속화는 audit_logs 재사용(action='kill_chain_incident', target=인시던트 ID) —
 * append-only이므로 상태가 바뀔 때마다 version을 증가시켜 새 행을 추가한다.
 * loadAudit는 최신순(created_at DESC)으로 반환하므로 ID별 첫 행이 최신 상태다.
 */
export interface KillChainIncidentRecord extends KillChainIncident {
  /** 상태 버전 — audit_logs append-only 갱신 시마다 +1 */
  version: number;
  /** 승격 위험 점수 — min(100, max(assetRiskScore) × 1.25) */
  riskScore: number;
  /** 체인에 관련된 고유 전술 ID 목록 */
  tacticIds: string[];
  /** 체인을 구성하는 이벤트 ID 목록(시간 오름차순) */
  eventIds: string[];
  /** 인시던트가 처음 승격된 시각(ISO) */
  firstSeenAt: string;
  /** 마지막 상태 변경 시각(ISO) */
  updatedAt: string;
}

/** GET /api/v1/incidents 응답 */
export interface KillChainIncidentsResponse {
  incidents: KillChainIncidentRecord[];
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

/**
 * [F04] 분석 근거가 없는 이벤트의 검토 상태.
 * UNKNOWN은 위험도 점수·킬체인 형성에서 제외되지만 검토 목록에는 노출된다.
 */
export type LabelStatus = 'GOLD' | 'AI_PRELABELED' | 'BENIGN' | 'PENDING' | 'UNKNOWN';

export interface AssetConfig {
  assetId: string;
  name: string;
  tier: MonitoredAsset['tier'];
  criticalityWeight: number; // M_asset: 0.80 ~ 1.50 (전역 상수 ASSET_CRITICALITY_MIN/MAX)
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
  /** [통합 파이프라인] user.name passthrough — 5단계 공격 체인의 userName 노드 */
  userName?: string;
  labelStatus: LabelStatus;
  confidence: number;
  baseSeverity: number;
  assetWeight: number;
  riskScore: number;
  rawLogMasked: string;
  reasoningKo: string;
  // [Ingest Pipeline] 하이브리드 탐지 메타데이터 passthrough — 웹훅 인제스트 이벤트에만 존재.
  format?: LogFormat;
  parseStatus?: ParseStatus;
  templateId?: string;
  templatePattern?: string;
  ruleScore?: number;
  anomalyScore?: number;
  combinedScore?: number;
  threatLevel?: ThreatLevel;
  matchedRules?: DetectionRuleMatchInfo[];
  anomalyReasons?: AnomalyReasonInfo[];
  llmReview?: LlmReviewInfo | null;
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

// ---------------------------------------------------------------------------
// SecOps 플랫폼 확장 — Risk Score 엔진 설정 / 상세페이지 / 설정·관리
// ---------------------------------------------------------------------------

/** 탐지 처리 상태 (미조치 / 분석중 / 차단 완료) */
export type DetectionStatus = 'OPEN' | 'INVESTIGATING' | 'BLOCKED';

export const DETECTION_STATUS_LABEL: Record<DetectionStatus, string> = {
  OPEN: '미조치',
  INVESTIGATING: '분석중',
  BLOCKED: '차단 완료',
};

/** 위험도 엔진 전역 설정 (설정 탭에서 저장 → 즉시 재계산) */
export interface RiskEngineConfig {
  /** 포화 상수 K (30~500, 기본 120) */
  saturationK: number;
  /** 시간 감쇠 반감기(시간, 기본 6) */
  halfLifeHours: number;
  /** 공격 유형별 기본 점수 S_attack */
  baseScores: Record<string, number>;
  /**
   * [F06] 킬체인 상관분석 시간 창(분, 기본 30).
   * 같은 (테넌트+공격자 IP+대상 자산) 이벤트 중 인접 간격이 이 값을 초과하면
   * 새로운 공격 흐름으로 분리하여 각각 고유한 killChainId를 부여한다.
   */
  killChainWindowMinutes: number;
}

export const DEFAULT_RISK_ENGINE_CONFIG: RiskEngineConfig = {
  saturationK: 120,
  halfLifeHours: 6,
  baseScores: {
    FILE_UPLOAD: 25,
    SQLI: 22,
    PATH_TRAVERSAL: 20,
    INSECURE_AUTH: 18,
    XSS: 16,
    SMTP_ANOMALY: 14,
  },
  killChainWindowMinutes: 30,
};

/** 상세페이지에서 변경되는 탐지별 오버라이드 (라벨/상태/억제/체크리스트/메모) */
export interface DetectionOverride {
  status?: DetectionStatus;
  labelStatus?: LabelStatus;
  suppressed?: boolean;
  checklist?: Record<string, boolean>;
  memo?: string;
}

/** 로그 수집 API 키 — 원문은 발급 시 1회만 노출, 이후 마스킹+해시만 보관 */
export interface ApiKeyRecord {
  keyId: string;
  name: string;
  maskedKey: string;
  keyHashPrefix: string;
  tenantId: string;
  status: 'ACTIVE' | 'REVOKED';
  createdAt: string;
  lastUsedAt: string | null;
}

export type UserRole = 'ADMIN' | 'ANALYST' | 'VIEWER' | 'RESPONDER';
export type UserStatus = 'ACTIVE' | 'LOCKED';

export interface AppUser {
  userId: string;
  name: string;
  email: string;
  role: UserRole;
  status: UserStatus;
  failedLogins: number;
  lastLoginAt: string | null;
  /** [사용자 관리] 관리자 초대/비밀번호 초기화 후 본인 비밀번호 변경 필요 여부(서버 모드). */
  mustChangePassword?: boolean;
}

export interface AuditLogEntry {
  auditId: string;
  actor: string;
  action: string;
  target: string;
  beforeValue: string;
  afterValue: string;
  createdAt: string;
}

export interface NotificationConfig {
  email: string;
  telegramBotToken: string;
  telegramChatId: string;
  llmEndpoint: string;
}

// ---------------------------------------------------------------------------
// [G7] 통합 이벤트 데이터 계약 — GET /api/v1/detections/{id}
// 외부 통합/BFF 전환용 단일 JSON 스키마. 서버(server/app.ts)가 persistStore의
// AnalyzedEvent payload를 프론트엔드와 동일한 점수 엔진(riskScore.ts /
// riskExplainer.ts)으로 조립해 반환한다. 필드명은 REST 관례를 따라 snake_case.
// ---------------------------------------------------------------------------

export interface DetectionV1Risk {
  /** 기본 점수 S_attack(baseSeverity × 2.5, 패밀리 매핑 시 클램프) */
  base_score: number;
  /** AI 신뢰도(0~1) */
  confidence: number;
  /** 응답코드 유효성 가중치 M_status */
  status_multiplier: number;
  /** 자산 중요도 가중치 M_asset(0.8~1.5 클램프) */
  asset_multiplier: number;
  /** 시간 감쇠 e^(-λΔt), 반감기 6시간 */
  time_decay: number;
  /** 최종 개별 기여도 E_i = base×confidence×status×asset×decay */
  final_event_score: number;
  /** 운영자/노이즈 억제 여부 — 조직 Risk Score 집계에서 제외됨 */
  suppressed: boolean;
}

export interface DetectionV1Xai {
  /** 자연어 판정 요약 */
  summary_text: string;
  /** LLM 판정 근거 문장(등급 + 근거) */
  llm_verdict: string;
  /** XSS 안전 렌더링용 원본(PII 마스킹 완료) 페이로드 */
  raw_payload: string;
  /** 키워드 중요도(위치 좌표 포함) */
  highlights: Array<{ token: string; score: number; start: number; end: number }>;
  charts: {
    keyword_importance: { labels: string[]; values: number[] };
    score_factors: { labels: string[]; values: number[] };
  };
}

export interface DetectionV1KillChainStage {
  event_id: string;
  tactic_id: string;
  attack_id: string;
  capec_id: string;
  timestamp: string;
}

export interface DetectionV1KillChain {
  kill_chain_id: string;
  title_ko: string;
  composite_score: number;
  severity: string;
  stages: DetectionV1KillChainStage[];
}

export interface DetectionV1Ontology {
  /** 전술 이름(한글) — 미매핑 시 tacticId 원본 */
  tactic: string;
  technique_id: string;
  capec_id: string;
  cwe_id: string;
  /** CWE 약점에 연결된 CVE 식별자(지식 DB 기준) */
  cve_ids: string[];
}

export interface DetectionV1Contract {
  detection_id: string;
  tenant_id: string;
  timestamp: string;
  source: {
    source_type: string;
    device_category: string;
    connector_id: string | null;
  };
  network: {
    src_ip: string;
    dst_ip: string | null;
    dst_port: number;
  };
  risk: DetectionV1Risk;
  xai: DetectionV1Xai;
  /** 이 이벤트가 속한 킬체인 — 성립한 체인이 없으면 null */
  kill_chain: DetectionV1KillChain | null;
  ontology: DetectionV1Ontology;
  labeling: {
    status: string;
    /** 판정 근거 문장(xai.llm_verdict와 동일 산출물) */
    verdict: string;
    /** 테넌트 내 동일 CWE 약점 이벤트 수(지식 DB RAG 유사도 프록시) */
    rag_similar_count: number;
  };
}

// ---------------------------------------------------------------------------
// [Phase 1] SOAR 플레이북 승인 실행 / 6단계 데이터 파이프라인 상태
//
// 데이터 흐름 가시화: [SIEM/EDR 로그] → [API] → [저장] → [Dashboard ↔ AI Copilot]
//                     → [위협 인사이트] → [SOAR 플레이북 승인 실행]
// 서버(server/app.ts)와 클라이언트가 동일 타입을 공유한다(src/types → server 양방향 import 관례).
// ---------------------------------------------------------------------------

/** SOAR 대응 액션 허용목록 — 서버 POST /api/v1/soar/execute 검증과 동일 목록 */
export type SoarAction =
  | 'block_ip'
  | 'isolate_subnet'
  | 'revoke_credentials'
  | 'notify_telegram'
  | 'create_ticket';

/** 실행 기록 상태 — 정직 기록: 액션이 실제로 완료된 경우만 'executed' */
export type SoarExecutionStatus = 'executed' | 'failed';

/** 외부 커넥터(방화벽/SIEM/티켓팅) 연동 상태 — 'pending'은 커넥터 연동 대기(미배선)를 의미 */
export type SoarConnectorStatus = 'sent' | 'pending' | 'failed';

/** SOAR 실행 기록 — audit_logs 테이블 재사용으로 영속화(신규 테이블/마이그레이션 없음) */
export interface SoarExecutionRecord {
  executionId: string;
  action: SoarAction;
  target: string;
  detectionId: string;
  note: string;
  status: SoarExecutionStatus;
  connectorStatus: SoarConnectorStatus;
  /** 승인자 이메일(감사 로그 actor_email과 동일) */
  approvedBy: string;
  /** 실행 시각(ISO) — 감사 로그 created_at과 동일 */
  executedAt: string;
}

/** SOAR 실행 요청 본문 — approved는 서버에서 true 재검증(게이트) */
export interface SoarExecuteRequest {
  action: SoarAction;
  target: string;
  detectionId?: string;
  note?: string;
  /** 승인 게이트 — UI 확인 체크박스 값을 서버가 재검증한다 */
  approved: true;
}

export interface SoarExecutionsResponse {
  executions: SoarExecutionRecord[];
}

// ---------------------------------------------------------------------------
// [통합 파이프라인] SOAR 이중 승인(4-eyes, dual approval) 요청 — audit_logs
// 재사용(action='soar_request', target=requestId)으로 영속화한다. append-only
// 상태 머신: PENDING_L1 →(approve-l1)→ PENDING_L2 →(approve-l2)→ EXECUTED,
// 어느 단계에서든 reject → REJECTED. L2 승인자는 1차(L1) 승인자와 동일인일
// 수 없다(4-eyes 원칙 — 서버에서 403 강제).
// ---------------------------------------------------------------------------

/** 이중 승인 요청 상태 — PENDING_L1(1차 승인 대기) → PENDING_L2(2차 승인 대기) → EXECUTED */
export type SoarRequestStatus = 'PENDING_L1' | 'PENDING_L2' | 'EXECUTED' | 'REJECTED';

/** 이중 승인 요청 레코드 — audit_logs detail의 최신 버전을 역직렬화한 계약 */
export interface SoarRequestRecord {
  requestId: string;
  action: SoarAction;
  target: string;
  detectionId: string;
  note: string;
  status: SoarRequestStatus;
  /** 요청 생성자 이메일 */
  createdBy: string;
  /** 요청 생성 시각(ISO) */
  createdAt: string;
  /** 상태 버전 — audit_logs append-only 갱신 시마다 +1 */
  version: number;
  /** L1(1차) 승인자 userId — 4-eyes 검사 키(미승인 시 빈 문자열) */
  firstApproverId: string;
  /** L1(1차) 승인자 이메일 */
  firstApproverEmail: string;
  /** L1 승인 시각(ISO, 미승인 시 빈 문자열) */
  l1ApprovedAt: string;
  /** L2 승인 시각(ISO, 미승인 시 빈 문자열) */
  l2ApprovedAt: string;
  /** 반려 정보 — REJECTED일 때만 값 존재 */
  rejectedBy?: string;
  rejectReason?: string;
  rejectedAt?: string;
  /** 실행 기록 — EXECUTED일 때만 존재(soar_executed 감사 행과 동일 내용) */
  execution: SoarExecutionRecord | null;
  /** 마지막 상태 변경 시각(ISO) */
  updatedAt: string;
}

/** POST /api/v1/soar/requests 본문 */
export interface CreateSoarRequestRequest {
  action: SoarAction;
  target: string;
  detectionId?: string;
  note?: string;
}

/** 승인/반려 응답 본문 */
export interface SoarRequestActionResponse {
  ok: boolean;
  request: SoarRequestRecord;
}

/** GET /api/v1/soar/requests 응답 */
export interface SoarRequestsResponse {
  requests: SoarRequestRecord[];
}

// ---------------------------------------------------------------------------
// [P1 트리아지 증거 팩] 원클릭 승인 전 사람이 검증하는 산출물 — ATT&CK 매핑·유사
// 이벤트·판정 근거(reasoning trace). 서버(triageAgent)가 생성하고 audit_logs
// detail로 영속화한다. 이 타입은 실행 권한을 부여하지 않는다 — 실행은 여전히
// soar/execute 승인 게이트(approved:true + requireRole('admin','responder'))를
// 통과한 수동 승인에서만 일어난다.
// ---------------------------------------------------------------------------

/** ATT&CK 기법 1건의 공식 카탈로그 매핑 — 생성 카탈로그(버전 핀) 기준 */
export interface TriageAttackMapping {
  /** 탐지된 기법 ID (예: 'T1190') */
  attackId: string;
  /** 공식 영문 기법명 — 카탈로그 미등록이면 null(정직 표기, 추측 금지) */
  techniqueName: string | null;
  /** 공식 전술 ID 목록 */
  tacticIds: string[];
  /** 전술 공식 이름 — 카탈로그 해석 실패한 항목은 제외(빈 배열 가능) */
  tacticNames: string[];
  /** 폐기(deprecated)/취소(revoked) 기법 여부 — true면 자동 매핑 무효(수동 확인 필요) */
  deprecatedOrRevoked: boolean;
  /** 이번 배치 플래그 이벤트 중 해당 기법 출현 횟수 */
  eventCount: number;
}

/** 유사 이벤트 1건 — 동일 소스 IP 또는 동일 기법의 현재 배치 외 이벤트 */
export interface TriageSimilarEvent {
  eventId: string;
  sourceIp: string;
  attackId: string;
  threatLevel: string;
  timestamp: string;
}

/** 추천 조치 1건의 결정론적 판정 근거 — 승인 전 사람이 확인할 수 있는 추론 단계 */
export interface TriageReasoning {
  action: string;
  target: string;
  /** 한국어 추론 단계(순서대로) — 원시 로그 미포함(프롬프트 인젝션 방어 규율 유지) */
  steps: string[];
}

/** 트리아지 증거 팩 — triage/alerts 응답과 승인 모달에 첨부된다 */
export interface TriageEvidencePack {
  /** 출현 횟수 상위 기법의 카탈로그 매핑(최대 5건) */
  attackMapping: TriageAttackMapping[];
  /** 유사 이벤트 목록(최신순 최대 10건) — 테넌트 스코프 쿼리 결과 */
  similarEvents: TriageSimilarEvent[];
  /** 유사 이벤트 총 건수(목록 상한과 무관) */
  similarEventCount: number;
  /** 추천 조치별 판정 근거 */
  reasoning: TriageReasoning[];
}

/** [P0 트리아지 에이전트] 읽기 전용 자동 트리아지 알림 — audit_logs('agent_triage') 파생 */
export interface TriageAlert {
  id: string;
  createdAt: string;
  /** 요약 생성 출처 — LLM(루프백) 성공 또는 결정론적 규칙 폴백 */
  source: 'llm' | 'deterministic';
  model: string | null;
  summary: string;
  criticalCount: number;
  warningCount: number;
  eventIds: string[];
  /** 실행 권한이 없는 '제안' — 실제 실행은 soar/execute 승인 모달 경유 수동 게이트 */
  recommendedActions: Array<{ action: string; target: string; rationale: string }>;
  /** [P1] 증거 팩 — P1 이전 기록이거나 detail이 오염되면 null */
  evidence: TriageEvidencePack | null;
}

export interface TriageAlertsResponse {
  alerts: TriageAlert[];
}

/** 6단계 파이프라인 스테이지 식별자(데이터 흐름 순서) */
export type PipelineStageId =
  | 'ingest'
  | 'api'
  | 'storage'
  | 'visualize'
  | 'insight'
  | 'response';

/** 스테이지 상태 — ok(활동 중) / idle(관찰 대기) / degraded(저하) */
export type PipelineStageHealth = 'ok' | 'idle' | 'degraded';

export interface PipelineStageStatus {
  id: PipelineStageId;
  health: PipelineStageHealth;
  /** 사람이 읽는 상태 설명(한국어) */
  detail: string;
  /** 스테이지별 수치 지표(최근 24h 이벤트 수, SOAR 실행 수 등) */
  metric?: number;
}

/** 분석 스테이지 진단 — LLM 설정/사용량 + 판정 워커 상태 */
export interface PipelineAnalysisStatus {
  llmEnabled: boolean;
  dailyLimit: number;
  usedToday: number;
  cacheSize: number;
  inflight: number;
  breakerOpen: boolean;
  requestsAttempted: number;
  requestsSucceeded: number;
}

/** GET /api/v1/pipeline/status 응답 */
export interface PipelineStatusResponse {
  generatedAt: string;
  stages: PipelineStageStatus[];
  events: { total: number; last24h: number };
  /** total은 조회 한도(1000건) 기준 집계값 */
  soar: { total: number; last24h: number };
  /** [통합 파이프라인] 킬체인 승격 인시던트 — audit_logs('kill_chain_incident') 파생 */
  incidents?: { total: number; last24h: number };
  /** [통합 파이프라인] SOAR 이중 승인 대기 요청 수 — audit_logs('soar_request') 파생 */
  soarApprovals?: { pendingL1: number; pendingL2: number };
  analysis: PipelineAnalysisStatus;
  storageKind: 'postgres' | 'file';
}

// ---------------------------------------------------------------------------
// [통합 파이프라인] 보안 온톨로지(STIX 2.1 / ATT&CK / CAPEC / CVE / CWE) API
// ---------------------------------------------------------------------------

/** 온톨로지 추적 항목 — 카탈로그 ID +tenant 이벤트 내 관측 횟수 */
export interface OntologyTraceObservedItem {
  id: string;
  labelKo: string;
  eventCount: number;
}

/** GET /api/v1/ontology/trace 응답 — 카탈로그 커버리지 + 테넌트 관측 집계 + STIX 요약 */
export interface OntologyTraceResponse {
  generatedAt: string;
  /** STIX 2.1 명세 버전 핀 */
  specVersion: '2.1';
  catalog: {
    tactics: number;
    techniques: number;
    capec: number;
    cwe: number;
    cve: number;
    sigma: number;
  };
  observed: {
    tactics: OntologyTraceObservedItem[];
    techniques: OntologyTraceObservedItem[];
    capec: OntologyTraceObservedItem[];
    cwe: OntologyTraceObservedItem[];
    cve: OntologyTraceObservedItem[];
    sigma: OntologyTraceObservedItem[];
  };
  /** STIX 2.1 번들 요약(생성 번들 파싱 결과) */
  stix: ParsedStixSummary;
}

/** 공격 체인 5단계 노드 — IP → 자산 → userName → ATT&CK → CWE */
export interface OntologyChainStep {
  step: number;
  kind: 'source_ip' | 'target_asset' | 'user' | 'attack_technique' | 'weakness';
  labelKo: string;
  value: string;
  detailKo: string;
}

/** GET /api/v1/ontology/chain/:eventId 응답 — 5단계 체인 + CAPEC/CVE/STIX 2.1 */
export interface OntologyChainResponse {
  eventId: string;
  timestamp: string;
  sourceIp: string;
  /** 5단계: sourceIp → targetAsset → userName → attackTechnique → weakness */
  chain: OntologyChainStep[];
  /** 이벤트 CAPEC 매핑 — 카탈로그 미등록이면 빈 배열(정직 표기) */
  capec: CapecPattern[];
  /** 관련 CVE(CWE 역방향 매핑 포함) — 미검출이면 빈 배열 */
  cve: CveRecord[];
  /** 이벤트 관련 STIX 2.1 개체 부분 집합(attack-pattern/weakness/vulnerability/relationship) */
  stix: {
    specVersion: '2.1';
    objects: Array<Record<string, unknown>>;
  };
}

// ---------------------------------------------------------------------------
// [통합 파이프라인] DevSecOps 위협 모델링 게이트 — POST /api/v1/threat-modeling/gate
// 기술 스택 + CWE 목록 → Sigma/SAST 규칙 파생 → PASS/FAIL 결정론 판정.
// ---------------------------------------------------------------------------

/** 게이트가 파생한 탐지/보안 규칙 1건 */
export interface ThreatModelingGateRule {
  ruleId: string;
  kind: 'sigma' | 'sast';
  /** 출처 카탈로그 ID(Sigma 규칙 ID 또는 CWE ID) */
  sourceId: string;
  title: string;
  /** Sigma level — SAST 규칙에는 없음 */
  level?: string;
  descriptionKo: string;
  /** SAST: CWE 카탈로그의 remediationKo */
  remediationKo?: string;
  /** SAST: CWE 카탈로그의 코드 수정 예시 */
  codeExampleFix?: string;
  /** Sigma: 규칙 YAML 스니펫 */
  yamlSnippet?: string;
}

/** 게이트 FAIL 사유 — 미등록 CWE 또는 파생 통제 부재 */
export interface ThreatModelingGateGap {
  cweId: string;
  reasonKo: string;
}

/** POST /api/v1/threat-modeling/gate 본문 */
export interface ThreatModelingGateRequest {
  /** 평가 대상 기술 스택(예: ['Node.js', 'PostgreSQL']) — 1~20개, 각 1~64자 */
  techStack: string[];
  /** 평가할 CWE ID(예: ['CWE-89']) — 1~50개, 'CWE-<숫자>' 형식 */
  cweIds: string[];
}

/** 게이트 응답 — PASS(전체 CWE가 Sigma+SAST 통제로 커버) 또는 FAIL(gaps 참조) */
export interface ThreatModelingGateResponse {
  result: 'PASS' | 'FAIL';
  evaluatedAt: string;
  techStack: string[];
  cweIds: string[];
  /** CWE에서 파생된 Sigma + SAST 규칙 */
  rules: ThreatModelingGateRule[];
  /** FAIL을 유발한 공백(미등록 CWE / Sigma·SAST 파생 실패) */
  gaps: ThreatModelingGateGap[];
  summaryKo: string;
}

// ---------------------------------------------------------------------------
// [Ingest Pipeline] 인제스트 버퍼/포맷 통계 (GET /api/v1/ingest/status)
// ---------------------------------------------------------------------------

/** 큐 버퍼 진단 — server/ingestion/queueAdapter.ts QueueDiagnostics의 HTTP 응답 미러 */
export interface IngestQueueStatus {
  backend: 'memory' | 'redis';
  /** 현재 미처리 메시지 수(큐 깊이) */
  depth: number;
  enqueued: number;
  consumed: number;
  dropped: number;
  errors: number;
  /** 최근 60초 소비율 (events/sec) */
  eps: number;
  redisConnected: boolean;
}

/** 포맷별 감지/파싱 통계 (테넌트 스코프) */
export interface IngestFormatStat {
  format: LogFormat;
  total: number;
  full: number;
  partial: number;
}

/** GET /api/v1/ingest/status 응답 — 큐 진단은 전역 값, 포맷 통계는 세션 테넌트 스코프 */
export interface IngestStatusResponse {
  queue: IngestQueueStatus;
  formats: IngestFormatStat[];
}
