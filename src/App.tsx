import React, { lazy, Suspense, useEffect, useMemo, useRef, useState } from 'react';
import {
  Activity,
  BookOpen,
  BrainCircuit,
  Database,
  FileText,
  FlaskConical,
  GitBranch,
  Grid,
  KeyRound,
  LayoutDashboard,
  Loader2,
  Menu,
  MessageSquare,
  Moon,
  ScanSearch,
  Settings,
  Shield,
  ShieldAlert,
  Sun,
  UploadCloud,
  CheckCircle2,
  AlertTriangle,
  X,
  LogOut,
  UserRound,
} from 'lucide-react';
import LoginView from './components/LoginView';
import type { AuthClientSession } from './lib/authClient';
import { ChangePasswordModal } from './components/ChangePasswordModal';
import { secopsFetch } from './lib/api-client';
import {
  ATTACK_TECHNIQUES,
  DEFAULT_LOG_COLLECTORS,
  MONITORED_ASSETS,
  computeKillChains,
  getDemoSeedData,
} from './data/knowledgeBase';
// [F10] 버전 핀이 걸린 공식 ATT&CK 카탈로그 메타데이터 — 화면 버전 표기와
// 데이터 버전(attackCatalogMeta.ts)의 일치를 보장하는 단일 진실 공급원.
import { ATTACK_CATALOG_META } from './data/generated/attackCatalogMeta';
import type {
  AnalyzedEvent,
  ApiKeyRecord,
  AppUser,
  AssetConfig,
  AttackTechnique,
  AuditLogEntry,
  CustomKnowledgeRecord,
  DetectionOverride,
  IngestStatusResponse,
  LabelStatus,
  LogCollectionBatch,
  LogCollectorConfig,
  NotificationConfig,
  PipelineStatusResponse,
  RiskEngineConfig,
  SoarExecutionRecord,
  SoarRequestRecord,
  ThreatModelResult,
  TriageAlert,
  TriageAlertsResponse,
  TriageEvidencePack,
  UserRole,
} from './types/security';
import { DEFAULT_RISK_ENGINE_CONFIG } from './types/security';
// [P4/F10 선행 완화] 무거운 화면 뷰들을 라우트(섹션) 단위로 코드 스플리팅한다.
// Vite가 뷰별 별도 청크로 분리해 초기 번들이 500KB 경고를 넘지 않도록 한다.
// (기본으로 로드되는 대시보드·상세 페이지·드로어만 정적 임포트 유지)
const AttackNavigator = lazy(() =>
  import('./components/AttackNavigator').then((m) => ({ default: m.AttackNavigator }))
);
const OntologyExplorer = lazy(() =>
  import('./components/OntologyExplorer').then((m) => ({ default: m.OntologyExplorer }))
);
const ThreatModelingView = lazy(() =>
  import('./components/ThreatModelingView').then((m) => ({ default: m.ThreatModelingView }))
);
const DetectionKillChainView = lazy(() =>
  import('./components/DetectionKillChainView').then((m) => ({ default: m.DetectionKillChainView }))
);
const LogCollectionView = lazy(() =>
  import('./components/LogCollectionView').then((m) => ({ default: m.LogCollectionView }))
);
const LogAnalysisView = lazy(() =>
  import('./components/LogAnalysisView').then((m) => ({ default: m.LogAnalysisView }))
);
const DataLabelingKBView = lazy(() =>
  import('./components/DataLabelingKBView').then((m) => ({ default: m.DataLabelingKBView }))
);
import { ContactInquiryModal } from './components/ContactInquiryModal';
import { ServiceGuideModal } from './components/ServiceGuideModal';
// [Phase 1] 6단계 데이터 흐름 가시화 — 파이프라인 상태 바 + AI Copilot 패널 + SOAR 승인 모달.
import { PipelineStatusBar } from './components/PipelineStatusBar';
import { CopilotPanel } from './components/CopilotPanel';
import { SoarApprovalModal } from './components/SoarApprovalModal';
import { synthesizePipelineStatus, type CopilotRecommendation } from './lib/copilot';
import {
  approveSoarRequestL1,
  approveSoarRequestL2,
  createSoarRequest,
  fetchSoarExecutions,
  fetchSoarRequests,
  rejectSoarRequest,
  soarActionLabel,
} from './lib/soar';
import { maskSensitive, planGoldBatchPromotion, sha256Hex, buildStixBundle, type GoldBatchCandidate } from './lib/kbEngine';
import { generateSampleCampaign } from './lib/sampleSeeder';
import { DEMO_MODE } from './lib/runtimeMode';
import { canUseSimulation } from './lib/simulationMode';
import { SAMPLE_LOG_SETS, interleaveSampleEvents } from './lib/sampleLogLibrary';
import { SecOpsDashboard } from './components/SecOpsDashboard';
const IngestionStatusView = lazy(() =>
  import('./components/IngestionStatusView').then((m) => ({ default: m.IngestionStatusView }))
);
const ThreatAnalysisView = lazy(() =>
  import('./components/ThreatAnalysisView').then((m) => ({ default: m.ThreatAnalysisView }))
);
const XaiListView = lazy(() =>
  import('./components/XaiListView').then((m) => ({ default: m.XaiListView }))
);
const ReportsView = lazy(() =>
  import('./components/ReportsView').then((m) => ({ default: m.ReportsView }))
);
const SettingsView = lazy(() =>
  import('./components/SettingsView').then((m) => ({ default: m.SettingsView }))
);
import { DetectionDetailPage } from './components/DetectionDetailPage';
import { XaiEvidenceDrawer } from './components/XaiEvidenceDrawer';
import { enrichEvents } from './lib/eventEnrichment';
import { buildRiskExplanation } from './lib/riskExplainer';
import { applyOverrides, specOrgRiskScore } from './lib/risk-engine';
import { RISK_LEVEL_META } from './lib/riskScore';
import { MOCK_API_KEYS, MOCK_ASSETS, MOCK_AUDIT_LOGS, MOCK_USERS } from './lib/mock-data';
import {
  ASSET_CRITICALITY_MAX,
  ASSET_CRITICALITY_MIN,
  parseAssetCriticality,
  parseSaturationK,
} from './lib/validation';
import { SecOpsProvider, type GoldLabel, type SecOpsContextFilter, type SecOpsState } from './lib/secops-context';

type ActiveSection =
  | 'dashboard'
  | 'ingestion'
  | 'analysis'
  | 'xai'
  | 'reports'
  | 'settings'
  | 'navigator'
  | 'log-collection'
  | 'log-analysis'
  | 'data-labeling'
  | 'detection'
  | 'threat-model'
  | 'ontology';

type NavItem = { id: ActiveSection; label: string; sub: string; icon: React.FC<{ className?: string }> };

// [Section 4] 메뉴를 ①수집 / ②분석 / ③대응 / ④지식&설정 4개 그룹으로 재편한다.
// - 수집: 수집 현황·로그 수집(포맷/업로드/파이프라인) 설정
// - 분석: 통합 대시보드·로그 분석 & 공격 흐름·위협 상세/XAI 분석·ATT&CK 히트맵
// - 대응: 킬체인 탐지 관제·위협 모델링·리포트
// - 지식&설정: 데이터 라벨링 & 지식 DB·온톨로지 & STIX·설정 및 관리
const NAV_GROUPS: Array<{ title: string; items: NavItem[] }> = [
  {
    title: '수집',
    items: [
      { id: 'ingestion', label: '수집 현황', sub: 'HTTP/SMTP/WAF/FW · EPS', icon: UploadCloud },
      { id: 'log-collection', label: '로그 수집 설정', sub: '포맷 · 업로드 · 파이프라인', icon: Database },
    ],
  },
  {
    title: '분석',
    items: [
      { id: 'dashboard', label: '통합 대시보드', sub: 'Risk Score · 경로 · 상위 IP', icon: LayoutDashboard },
      { id: 'log-analysis', label: '로그 분석 & 공격 흐름', sub: '시계열 · 포트 · 킬체인', icon: Activity },
      { id: 'analysis', label: '위협 상세 분석', sub: '유형별 탐지 · XAI 근거', icon: ScanSearch },
      { id: 'xai', label: 'XAI 상세 분석', sub: '기여점수 목록 · 근거 드로어', icon: BrainCircuit },
      { id: 'navigator', label: 'ATT&CK 히트맵', sub: 'Navigator 매트릭스', icon: Grid },
    ],
  },
  {
    title: '대응',
    items: [
      { id: 'detection', label: '킬체인 탐지 관제', sub: 'Sigma · LLM · 오탐억제', icon: Activity },
      { id: 'threat-model', label: '위협 모델링', sub: 'DevSecOps 게이트', icon: Shield },
      { id: 'reports', label: '리포트', sub: '일/주간 요약 · CSV · PDF', icon: FileText },
    ],
  },
  {
    title: '지식&설정',
    items: [
      { id: 'data-labeling', label: '데이터 라벨링 & 지식 DB', sub: 'Gold · RAG · Sigma/STIX', icon: ShieldAlert },
      { id: 'ontology', label: '온톨로지 & STIX', sub: 'CAPEC · CWE · CVE', icon: GitBranch },
      { id: 'settings', label: '설정 및 관리', sub: '엔진 · 연동 · RBAC · 감사', icon: Settings },
    ],
  },
];

const NAV_ITEMS: NavItem[] = NAV_GROUPS.flatMap((g) => g.items);

/** 메뉴 → 해시 경로 (지시서의 라우트 명칭을 SPA 해시 라우팅으로 매핑) */
const SECTION_PATH: Record<ActiveSection, string> = {
  dashboard: 'dashboard',
  ingestion: 'ingestion',
  analysis: 'analysis',
  xai: 'xai',
  reports: 'reports',
  settings: 'settings',
  navigator: 'attack-heatmap',
  'log-collection': 'log-config',
  'log-analysis': 'log-flow',
  'data-labeling': 'labeling',
  detection: 'killchain',
  'threat-model': 'threat-modeling',
  ontology: 'ontology-stix',
};

const PATH_SECTION: Record<string, ActiveSection> = Object.fromEntries(
  Object.entries(SECTION_PATH).map(([section, path]) => [path, section as ActiveSection])
);

interface ParsedRoute {
  section: ActiveSection;
  analysisType: string;
  detailId: string | null;
}

/** History API 경로 파싱 — 구 해시 라우트(#/...)로 진입하면 정식 경로로 교체 리다이렉트 */
function parseRoute(): ParsedRoute {
  if (window.location.hash.startsWith('#/')) {
    const legacyPath = window.location.hash.slice(1);
    window.history.replaceState(null, '', legacyPath + window.location.search);
  }
  const parts = window.location.pathname.split('/').filter(Boolean).map((p) => decodeURIComponent(p));
  if (parts[0] === 'detections' && parts[1]) {
    return { section: 'analysis', analysisType: 'ALL', detailId: parts[1] };
  }
  if (parts[0] === 'analysis') {
    return { section: 'analysis', analysisType: parts[1] ?? 'ALL', detailId: null };
  }
  const section = parts[0] ? PATH_SECTION[parts[0]] : undefined;
  return { section: section ?? 'dashboard', analysisType: 'ALL', detailId: null };
}

function routePath(section: ActiveSection, param?: string): string {
  return param ? `/${SECTION_PATH[section]}/${encodeURIComponent(param)}` : `/${SECTION_PATH[section]}`;
}

// [G1] 글로벌 기간 선택기 — 상단 바 세그먼트(24h/7d/전체)와 URL ?range=가
// 단일 상태를 공유한다. 조직 Risk Score/KPI/대시보드 카드가 모두 이 값을 참조한다.
type GlobalRange = '24h' | '7d' | 'all';

const RANGE_OPTIONS: ReadonlyArray<{ id: GlobalRange; label: string; hours: number | null }> = [
  { id: '24h', label: '24h', hours: 24 },
  { id: '7d', label: '7d', hours: 168 },
  { id: 'all', label: '전체', hours: null },
];

const RANGE_HOURS: Record<GlobalRange, number | null> = { '24h': 24, '7d': 168, all: null };

const RANGE_LABEL: Record<GlobalRange, string> = { '24h': '최근 24시간', '7d': '최근 7일', all: '전체 기간' };

/** URL ?range= 파싱 — 허용값이 아니거나 없으면 기본값 '7d'로 정규화한다. */
function parseRangeFromUrl(): GlobalRange {
  const value = new URLSearchParams(window.location.search).get('range');
  return value === '24h' || value === '7d' || value === 'all' ? value : '7d';
}

// [P0] 전역 상수(0.8~1.5) 기반 클램프 — M_asset 단일 소스 원칙.
const clampAssetWeight = (weight: number): number =>
  Math.max(
    ASSET_CRITICALITY_MIN,
    Math.min(ASSET_CRITICALITY_MAX, Number(weight.toFixed(2)))
  );

function inferAssetTier(port: number): AssetConfig['tier'] {
  if ([1433, 3306, 5432, 27017].includes(port)) return 'Crown Jewel';
  if ([22, 389, 636, 8443].includes(port)) return 'Production Edge';
  if ([80, 443, 8080, 6443].includes(port)) return 'Production Edge';
  return 'Internal Service';
}

// 데모 모드에서만 기존 샘플 자산 가중치를 시드한다. 운영에서는 로그에서 자산을 도출한다.
const INITIAL_ASSET_WEIGHTS: Record<string, number> = DEMO_MODE
  ? Object.fromEntries(
      MONITORED_ASSETS.map((asset) => [asset.id, clampAssetWeight(asset.criticalityWeight)])
    )
  : {};

const INITIAL_LABEL_OVERRIDES: Record<string, LabelStatus> = {
  'EVT-9011': 'GOLD',
};

// 데모 모드에서만 시드 시각을 "지금" 기준으로 이주시킨다(상대 시간 관계는 유지).
// 시간 감쇠·조회 기간 기반 지표(위험도 지수 등)가 데모에서도 동작하기 위함이다.
const DEMO_SEED = DEMO_MODE ? getDemoSeedData() : null;

export default function App() {
  const [activeSection, setActiveSection] = useState<ActiveSection>(() => parseRoute().section);
  const [analysisType, setAnalysisType] = useState<string>(() => parseRoute().analysisType);
  const [detailId, setDetailId] = useState<string | null>(() => parseRoute().detailId);
  const [isDark, setIsDark] = useState(false);
  const [riskConfig, setRiskConfig] = useState<RiskEngineConfig>(DEFAULT_RISK_ENGINE_CONFIG);
  const [detectionOverrides, setDetectionOverrides] = useState<Record<string, DetectionOverride>>({});
  const [globalXaiId, setGlobalXaiId] = useState<string | null>(null);
  // [F01 수정] 프로덕션 번들에서는 목업(가짜) 데이터로 초기화하지 않는다.
  // DEMO_MODE(Vite DEV 시 정적 치환)에서만 샘플 관리자/감사/키 데이터를 시드한다.
  const [auditLogs, setAuditLogs] = useState<AuditLogEntry[]>(DEMO_MODE ? MOCK_AUDIT_LOGS : []);
  const [apiKeys, setApiKeys] = useState<ApiKeyRecord[]>(DEMO_MODE ? MOCK_API_KEYS : []);
  const [appUsers, setAppUsers] = useState<AppUser[]>(DEMO_MODE ? MOCK_USERS : []);
  // [사용자 관리] 서버(better-auth) 사용자 목록 로딩 상태 + 비밀번호 변경 모달 상태.
  const [usersLoading, setUsersLoading] = useState(false);
  const [usersError, setUsersError] = useState<string | null>(null);
  const [changePwdOpen, setChangePwdOpen] = useState(false);
  const [mustChangePwd, setMustChangePwd] = useState(false);
  const [notification, setNotification] = useState<NotificationConfig>({
    email: '', telegramBotToken: '', telegramChatId: '', llmEndpoint: 'http://localhost:1235/v1',
  });
  const [assetCriticality, setAssetCriticality] = useState<Record<string, number>>(() =>
    // [F01 수정] 프로덕션에서는 목업 자산의 중요도를 시드하지 않는다.
    DEMO_MODE
      ? Object.fromEntries(
          MOCK_ASSETS.map((a) => [a.assetId, parseAssetCriticality(a.criticalityWeight)])
        )
      : {}
  );
  const [activeFilter, setActiveFilter] = useState<SecOpsContextFilter>({});
  // [G1] 글로벌 기간 상태 — URL ?range=에서 초기화되며 setGlobalRange가 역방향 동기화.
  const [globalRange, setGlobalRangeState] = useState<GlobalRange>(() => parseRangeFromUrl());

  const notify = (message: string) => setToast({ type: 'success', message });
  const addAudit = (action: string, target: string, beforeValue: string, afterValue: string) => {
    setAuditLogs((prev) => [{
      auditId: `a-${Date.now()}-${prev.length}`,
      actor: 'admin@certlab.work',
      action, target, beforeValue, afterValue,
      createdAt: new Date().toISOString(),
    }, ...prev]);
  };

  /**
   * [사용자 관리] 자기 테넌트 사용자 목록을 서버에서 불러온다(better-auth 모드, admin 전용).
   * DEMO_MODE/시뮬레이션에서는 목업 데이터를 유지하므로 호출하지 않는다.
   */
  const loadAppUsers = async () => {
    if (DEMO_MODE) return;
    setUsersLoading(true);
    setUsersError(null);
    try {
      const data = await secopsFetch<{ users: AppUser[] }>('/api/v1/users');
      setAppUsers(Array.isArray(data.users) ? data.users : []);
    } catch (err) {
      setUsersError(err instanceof Error ? err.message : '사용자 목록을 불러오지 못했습니다.');
    } finally {
      setUsersLoading(false);
    }
  };

  const applyRoute = () => {
    const route = parseRoute();
    setActiveSection(route.section);
    setAnalysisType(route.analysisType);
    setDetailId(route.detailId);
    // [G1] 브라우저 뒤로가기/앞으로가기 시 ?range=도 상태에 동기화한다.
    setGlobalRangeState(parseRangeFromUrl());
  };

  /** [G1] 글로벌 기간 변경 — 상태 갱신 + URL ?range= 동기화(다른 쿼리 파라미터는 보존). */
  const setGlobalRange = (range: GlobalRange) => {
    setGlobalRangeState(range);
    const url = new URL(window.location.href);
    url.searchParams.set('range', range);
    window.history.replaceState(null, '', `${url.pathname}${url.search}`);
  };

  /** [G1] 이동 URL에 현재 ?range=를 보존한다 — 메뉴 전환 시 기간 필터가 초기화되지 않도록. */
  const withRangeParam = (path: string): string =>
    globalRange === 'all' ? path : `${path}${path.includes('?') ? '&' : '?'}range=${globalRange}`;

  const navigateTo = (section: ActiveSection, param?: string) => {
    window.history.pushState(null, '', withRangeParam(routePath(section, param)));
    applyRoute();
  };

  const openDetection = (id: string) => {
    window.history.pushState(null, '', withRangeParam(`/detections/${encodeURIComponent(id)}`));
    applyRoute();
  };

  useEffect(() => {
    window.addEventListener('popstate', applyRoute);
    return () => window.removeEventListener('popstate', applyRoute);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  const [techniques, setTechniques] = useState<AttackTechnique[]>(ATTACK_TECHNIQUES);
  // 프로덕션에서는 테스트 시드 데이터를 절대 노출하지 않는다.
  const [collectors, setCollectors] = useState<LogCollectorConfig[]>(
    DEMO_MODE ? DEFAULT_LOG_COLLECTORS : []
  );
  const [events, setEvents] = useState<AnalyzedEvent[]>(DEMO_SEED?.events ?? []);
  const [batches, setBatches] = useState<LogCollectionBatch[]>(DEMO_SEED?.batches ?? []);
  const [threatModel, setThreatModel] = useState<ThreatModelResult | null>(null);
  const [inferringId, setInferringId] = useState<string | null>(null);
  const [toast, setToast] = useState<{ type: 'success' | 'error'; message: string } | null>(null);
  const [assetWeights, setAssetWeights] = useState<Record<string, number>>(INITIAL_ASSET_WEIGHTS);
  const [labelOverrides, setLabelOverrides] = useState<Record<string, LabelStatus>>(
    DEMO_MODE ? INITIAL_LABEL_OVERRIDES : {}
  );
  const [kbRecords, setKbRecords] = useState<CustomKnowledgeRecord[]>([]);
  const [isAnalyzingLogs, setIsAnalyzingLogs] = useState(false);
  const [isContactOpen, setIsContactOpen] = useState(false);
  const [isGuideOpen, setIsGuideOpen] = useState(false);
  // [Phase 1] 6단계 파이프라인 상태 + SOAR 실행 이력 + 승인 모달 상태.
  const [pipelineStatus, setPipelineStatus] = useState<PipelineStatusResponse | null>(null);
  // [Ingest Pipeline] 웹훅 인제스트 버퍼/포맷 통계 — 조회 실패 시 위젯이 페일 세이프(null).
  const [ingestStatus, setIngestStatus] = useState<IngestStatusResponse | null>(null);
  const [soarExecutions, setSoarExecutions] = useState<SoarExecutionRecord[]>([]);
  // [통합 파이프라인] SOAR 이중 승인(4-eyes) 대기열 — 요청 생성/승인/반려 상태 표시.
  const [soarRequests, setSoarRequests] = useState<SoarRequestRecord[]>([]);
  // [P0 트리아지 에이전트] 읽기 전용 자동 트리아지 이력 — 실패해도 대시보드를 막지 않는다.
  const [triageAlerts, setTriageAlerts] = useState<TriageAlert[]>([]);
  const [soarDataLoading, setSoarDataLoading] = useState(false);
  const [soarApproval, setSoarApproval] = useState<CopilotRecommendation | null>(null);
  // [P1] 승인 대기 중인 추천의 트리아지 증거 팩 — Recommended Actions 출처면 null(모달 섹션 미표시).
  const [soarApprovalEvidence, setSoarApprovalEvidence] = useState<TriageEvidencePack | null>(null);
  const [soarSubmitting, setSoarSubmitting] = useState(false);
  // [F11] 모바일 햄버거 메뉴(서랍) 열림 상태 — lg 미만 화면에서만 사용한다.
  const [isMobileNavOpen, setIsMobileNavOpen] = useState(false);

  // [P0] 데모 모드: GOLD 시드 이벤트(EVT-9011)를 지식 DB 레코드와 연결한다.
  // 지식 DB 탭이 빈 상태로 시작하지 않고, 검수 큐 → Gold → 지식 DB 적재
  // 파이프라인의 시드 일관성을 유지한다. payloadHash는 sha256Hex(Web Crypto,
  // 비동기)이므로 마운트 후 effect에서 생성한다.
  useEffect(() => {
    if (!DEMO_MODE) return;
    let cancelled = false;
    (async () => {
      try {
        const seedEvent = (DEMO_SEED?.events ?? []).find((item) => item.id === 'EVT-9011');
        if (!seedEvent) return;
        const masked = maskSensitive(seedEvent.rawLog);
        const payloadHash = await sha256Hex(masked);
        if (cancelled) return;
        setKbRecords((prev) => {
          if (prev.some((record) => record.recordId === seedEvent.id)) return prev;
          return [
            {
              recordId: seedEvent.id,
              tenantId: 'default',
              payloadHash,
              rawMasked: masked,
              labelStatus: 'GOLD',
              attackId: seedEvent.attackId,
              capecId: seedEvent.capecId,
              cweId: seedEvent.cweId,
              confidence: Math.max(seedEvent.confidence, 80),
              ingestedAt: seedEvent.timestamp,
            },
            ...prev,
          ];
        });
      } catch {
        // Web Crypto 미지원 환경(비 insecure context)에서는 지식 DB 시드를 건너뛴다.
      }
    })();
    return () => {
      cancelled = true;
    };
  }, []);

  // [F07] 인증 상태 — 세션은 서버 HttpOnly 쿠키로만 관리되고, 프론트는 표시용
  // 사용자 정보(이메일/역할/테넌트)만 보관한다. DEMO_MODE에서는 게이트를 건너뛴다.
  const [session, setSession] = useState<AuthClientSession | null>(null);
  const [sessionChecked, setSessionChecked] = useState(DEMO_MODE);
  const [isHydrating, setIsHydrating] = useState(!DEMO_MODE);
  const [authEpoch, setAuthEpoch] = useState(0);
  // [Phase 1] SOAR 실행 권한 — DEMO_MODE는 시뮬레이션 관리자, 프로덕션은 세션 역할로 판정.
  // 서버의 requireRole('admin')이 1차 방어선이고, 이 프론트엔드 판정은 UI 게이트(2차) 전용이다.
  const sessionRole = session?.user.role?.toLowerCase() ?? '';
  const isAdmin = DEMO_MODE || sessionRole === 'admin';
  // SOAR 승인 실행 게이트 — 관리자 + 전담 대응자(responder). 서버의
  // requireRole('admin', 'responder')와 동일한 허용 목록을 유지한다.
  const canApproveSoar = isAdmin || sessionRole === 'responder';
  // [통합 파이프라인] 이중 승인 L1(1차) 게이트 — analyst/admin/responder(서버 requireRole과 동일 목록).
  const canApproveSoarL1 = canApproveSoar || sessionRole === 'analyst';

  // [운영 시뮬레이션] 프로덕션에서 admin이 로컬 데모와 같은 시드 데이터로 전 메뉴를
  // 확인하는 일회성 모드. 클라이언트 상태에만 적용하며 서버에 영속화하지 않는다
  // (아래 이벤트/라벨 지속성 효과의 simulationActive 가드 참조). 종료 시 실제
  // 저장 데이터로 재수화한다. 데모 모드는 상시 시드라 토글 자체가 없다.
  const [simulationActive, setSimulationActive] = useState(false);
  // 포맷별 샘플 스트림 공개 현황 (sourceType → 수신/전체 건수) + 공개 대기 큐.
  const [sampleStats, setSampleStats] = useState<Record<string, { received: number; total: number }>>({});
  const sampleQueueRef = useRef<Array<{ event: AnalyzedEvent; batchSummary: LogCollectionBatch | null }>>([]);
  const canSimulate = canUseSimulation(DEMO_MODE, isAdmin);

  // [운영 시뮬레이션] 포맷별 샘플 로그를 실제 분석 API로 분석해 공개 큐에 적재한다.
  // 포맷 1개 실패가 전체 주입을 막지 않으며, 큐가 비면 시드 이벤트만으로 동작한다.
  const injectSimulationSamples = async (): Promise<void> => {
    const perSetEvents: AnalyzedEvent[][] = [];
    const perSetBatches: Array<LogCollectionBatch | null> = [];
    for (const set of SAMPLE_LOG_SETS) {
      let events: AnalyzedEvent[] = [];
      let batch: LogCollectionBatch | null = null;
      try {
        const resp = await fetch('/api/analyze-logs', {
          method: 'POST',
          headers: { 'content-type': 'application/json' },
          body: JSON.stringify({
            rawLogs: set.lines.map((line) => line.text).join('\n'),
            sourceType: set.sourceType,
            collectionMode: 'batch-upload',
            fileFormat: set.format,
            batchName: `시뮬레이션 샘플 · ${set.labelKo}`,
          }),
        });
        if (resp.ok) {
          const data = (await resp.json()) as {
            events?: AnalyzedEvent[];
            batchSummary?: LogCollectionBatch;
          };
          events = Array.isArray(data.events) ? data.events : [];
          batch = data.batchSummary ?? null;
        }
      } catch {
        // 개별 포맷 실패는 무시한다 — 나머지 포맷 주입은 계속 진행한다.
      }
      perSetEvents.push(events);
      perSetBatches.push(batch);
    }
    const queue = interleaveSampleEvents(perSetEvents, perSetBatches);
    sampleQueueRef.current = queue;
    const totals: Record<string, { received: number; total: number }> = {};
    for (const item of queue) {
      const key = item.event.sourceType || 'unknown';
      const cur = totals[key] ?? { received: 0, total: 0 };
      cur.total += 1;
      totals[key] = cur;
    }
    setSampleStats(totals);
    if (queue.length === 0) {
      notify('샘플 로그 분석 결과가 없습니다. 서버 연결을 확인하세요.');
    }
  };
  const handleToggleSimulation = () => {
    if (simulationActive) {
      setSimulationActive(false);
      sampleQueueRef.current = [];
      setSampleStats({});
      setEvents([]);
      setBatches([]);
      setCollectors([]);
      setAuditLogs([]);
      setApiKeys([]);
      setAppUsers([]);
      // 빈 상태가 영속화되지 않도록 하이드레이션 중으로 표시한 뒤 실제 데이터를 다시 읽는다.
      setIsHydrating(true);
      setAuthEpoch((epoch) => epoch + 1);
      notify('시뮬레이션을 종료하고 저장된 실제 데이터로 돌아갑니다.');
      return;
    }
    const seed = getDemoSeedData();
    setEvents(seed.events);
    setBatches(seed.batches);
    setCollectors(DEFAULT_LOG_COLLECTORS);
    setAuditLogs(MOCK_AUDIT_LOGS);
    setApiKeys(MOCK_API_KEYS);
    setAppUsers(MOCK_USERS);
    setSimulationActive(true);
    notify('시뮬레이션 데이터를 불러왔습니다. 실제 운영 데이터가 아닙니다.');
    // 포맷별 샘플 로그를 실제 파이프라인으로 분석해 실시간 스트림으로 공개한다.
    void injectSimulationSamples();
  };

  // [운영 시뮬레이션] 분석 완료된 샘플 이벤트를 1.1초 간격으로 공개한다(실시간 흐름 연출).
  useEffect(() => {
    if (!simulationActive) return;
    const timer = setInterval(() => {
      const item = sampleQueueRef.current.shift();
      if (!item) return;
      setEvents((prev) =>
        prev.some((e) => e.id === item.event.id) ? prev : [...prev, item.event]
      );
      if (item.batchSummary) {
        const batch = item.batchSummary;
        setBatches((prev) => (prev.some((b) => b.id === batch.id) ? prev : [batch, ...prev]));
      }
      const key = item.event.sourceType || 'unknown';
      setSampleStats((prev) => {
        const cur = prev[key] ?? { received: 0, total: 0 };
        return { ...prev, [key]: { received: cur.received + 1, total: cur.total } };
      });
    }, 1100);
    return () => clearInterval(timer);
  }, [simulationActive]);

  // [F07+F08] 세션 복원 + 테넌트 스코프 데이터 하이드레이션.
  // 로그인 후 새로고침하면 서버에 저장된 이벤트/라벨을 다시 불러온다("새로고침
  // 후 유지" 완료 조건). 실패 시 빈 상태로 진입한다(페일 세이프 — 데이터 없음).
  useEffect(() => {
    if (DEMO_MODE) return;
    let cancelled = false;
    (async () => {
      try {
        const { fetchSession, loadPersistedEvents, loadPersistedLabels } = await import(
          './lib/authClient'
        );
        const restored = await fetchSession();
        if (cancelled) return;
        if (!restored) {
          setSession(null);
          setSessionChecked(true);
          setIsHydrating(false);
          return;
        }
        setSession(restored);
        // [사용자 관리] 관리자면 사용자 목록을, 초대 초기 비밀번호 상태면 변경 안내를 띄운다.
        setMustChangePwd(restored.user.passwordChangeRequired === true);
        if (restored.user.role?.toLowerCase() === 'admin') void loadAppUsers();
        try {
          const [storedEvents, storedLabels] = await Promise.all([
            loadPersistedEvents(),
            loadPersistedLabels(),
          ]);
          if (cancelled) return;
          if (storedEvents.length > 0) {
            const restoredEvents = storedEvents
              .map((entry) => entry.payload as AnalyzedEvent)
              .filter(
                (e) =>
                  e &&
                  typeof e === 'object' &&
                  typeof e.id === 'string' &&
                  e.id.length > 0
              );
            setEvents((prev) => {
              const known = new Set(prev.map((e) => e.id));
              return [...restoredEvents.filter((e) => !known.has(e.id)), ...prev];
            });
          }
          const validStatuses = new Set(['GOLD', 'AI_PRELABELED', 'BENIGN', 'PENDING', 'UNKNOWN']);
          const restoredLabels: Record<string, LabelStatus> = {};
          for (const [eventId, status] of Object.entries(storedLabels)) {
            if (validStatuses.has(status)) restoredLabels[eventId] = status as LabelStatus;
          }
          setLabelOverrides((prev) => ({ ...restoredLabels, ...prev }));
        } catch (err) {
          // 지속성 조회 실패는 로그인 자체를 막지 않는다 — 빈 상태로 진입.
          console.error('[F08] 테넌트 데이터 복원 실패:', err);
        }
        setSessionChecked(true);
        setIsHydrating(false);
      } catch (err) {
        console.error('[F07] 세션 복원 실패:', err);
        setSession(null);
        setSessionChecked(true);
        setIsHydrating(false);
      }
    })();
    return () => {
      cancelled = true;
    };
  }, [authEpoch]);

  // [F08] 이벤트 지속성 저장 — 디바운스(1.5s), 최신 1000건만 전송(서버 한도와 동일).
  useEffect(() => {
    // simulationActive: 시뮬레이션 시드는 서버에 절대 저장하지 않는다(운영 테넌트 오염 방지).
    if (DEMO_MODE || !session || isHydrating || simulationActive) return;
    const timer = setTimeout(() => {
      void import('./lib/authClient')
        .then(({ persistEvents }) =>
          persistEvents(
            events.slice(0, 1000).map((e) => ({ id: e.id, payload: e }))
          )
        )
        .catch((err) => console.error('[F08] 이벤트 저장 실패:', err));
    }, 1500);
    return () => clearTimeout(timer);
  }, [events, session, isHydrating, simulationActive]);

  // [F08] 라벨 지속성 저장 — 디바운스(1.5s).
  useEffect(() => {
    if (DEMO_MODE || !session || isHydrating || simulationActive) return;
    const timer = setTimeout(() => {
      void import('./lib/authClient')
        .then(({ persistLabels }) => persistLabels(labelOverrides))
        .catch((err) => console.error('[F08] 라벨 저장 실패:', err));
    }, 1500);
    return () => clearTimeout(timer);
  }, [labelOverrides, session, isHydrating, simulationActive]);

  /** [F07] 로그아웃 — 서버 세션을 무효화하고 클라이언트 상태를 초기화한다. */
  const handleSignOut = async () => {
    try {
      const { signOut } = await import('./lib/authClient');
      await signOut();
    } catch (err) {
      console.error('[F07] 로그아웃 호출 실패:', err);
    }
    setSession(null);
    setSessionChecked(true);
    setIsHydrating(false);
    setEvents([]);
    setBatches([]);
    setLabelOverrides({});
    setThreatModel(null);
    setDetectionOverrides({});
    setActiveSection('dashboard');
    window.history.pushState(null, '', '/');
  };

  const openGuideModal = () => {
    setIsContactOpen(false);
    setIsGuideOpen(true);
  };
  const openContactModal = () => {
    setIsGuideOpen(false);
    setIsContactOpen(true);
  };

  // ── [Phase 1] 6단계 파이프라인 상태 + SOAR 승인 실행 ──────────────────────
  // 데이터 흐름 가시화: 파이프라인 상태 바(대시보드 상단) + AI Copilot 패널(우측).
  // 프로덕션: GET /api/v1/pipeline/status + GET /api/v1/soar/executions.
  // DEMO_MODE: 로컬 이벤트/실행 이력으로 synthesizePipelineStatus 합성(API 호출 없음).

  /** 파이프라인 상태 + SOAR 실행 이력 조회 — 실패해도 대시보드를 막지 않는다(페일 세이프). */
  const refreshPipelineData = async () => {
    if (DEMO_MODE) return;
    setSoarDataLoading(true);
    try {
      const [status, executions, ingest, triage, requests] = await Promise.all([
        secopsFetch<PipelineStatusResponse>('/api/v1/pipeline/status', {}, { timeoutMs: 10_000 }),
        fetchSoarExecutions(20),
        // [Ingest Pipeline] 인제스트 상태는 병렬 조회 — 실패해도 인제스트 위젯만
        // 페일 세이프(null)로 degrade되고 파이프라인 상태 표시는 막지 않는다.
        secopsFetch<IngestStatusResponse>('/api/v1/ingest/status', {}, { timeoutMs: 10_000 }).catch(
          (err: unknown) => {
            console.error('[Ingest Pipeline] 인제스트 상태 조회 실패:', err);
            return null;
          }
        ),
        // [P0 트리아지 에이전트] 자동 트리아지 이력 — 실패해도 패널 섹션만 빈 상태 유지.
        secopsFetch<TriageAlertsResponse>('/api/v1/triage/alerts?limit=5', {}, { timeoutMs: 10_000 }).catch(
          (err: unknown) => {
            console.error('[Triage Agent] 자동 트리아지 이력 조회 실패:', err);
            return { alerts: [] as TriageAlert[] };
          }
        ),
        // [통합 파이프라인] SOAR 이중 승인 대기열 — 실패해도 대기열 섹션만 빈 상태 유지.
        fetchSoarRequests().catch((err: unknown) => {
          console.error('[SOAR Requests] 이중 승인 대기열 조회 실패:', err);
          return [] as SoarRequestRecord[];
        }),
      ]);
      setPipelineStatus(status);
      setSoarExecutions(executions);
      setIngestStatus(ingest);
      setTriageAlerts(triage.alerts);
      setSoarRequests(requests);
    } catch (err) {
      console.error('[Phase 1] 파이프라인 상태 조회 실패:', err);
    } finally {
      setSoarDataLoading(false);
    }
  };

  useEffect(() => {
    if (DEMO_MODE || !session) return;
    void refreshPipelineData();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [session, authEpoch]);

  // DEMO_MODE 파이프라인 상태 — 로컬 이벤트/실행 이력으로 합성(서버와 동일 스테이지 규칙).
  const demoPipelineStatus = useMemo(() => {
    if (!DEMO_MODE) return null;
    return synthesizePipelineStatus({ events, executions: soarExecutions });
  }, [events, soarExecutions]);

  // [운영 시뮬레이션] 시드 이벤트 기준으로 파이프라인 상태를 합성한다(서버 상태는
  // 실제 영속 데이터 기준이라 시드를 반영하지 못하므로 데모와 동일한 규칙을 쓴다).
  const effectivePipelineStatus = useMemo(() => {
    if (simulationActive) {
      return synthesizePipelineStatus({ events, executions: soarExecutions });
    }
    return DEMO_MODE ? demoPipelineStatus : pipelineStatus;
  }, [simulationActive, events, soarExecutions, demoPipelineStatus, pipelineStatus]);

  /**
   * SOAR 실행 승인 요청 확인 — [통합 파이프라인] 이중 승인(4-eyes) semantics.
   * 프로덕션: POST /api/v1/soar/requests → PENDING_L1 대기열 편입(실제 실행은
   * L1+L2 승인 이후). 데모: 클라이언트 시뮬레이션으로 대기열에 합성 기록.
   */
  const handleSoarConfirm = async (note: string) => {
    const rec = soarApproval;
    if (!rec) return;
    setSoarSubmitting(true);
    try {
      if (DEMO_MODE) {
        // 데모 모드: 클라이언트 시뮬레이션 — 외부 전송 없이 로컬 대기열 상태에만 기록.
        const nowIso = new Date().toISOString();
        const request: SoarRequestRecord = {
          requestId: `soar-demo-req-${Date.now()}-${soarRequests.length}`,
          action: rec.action,
          target: rec.target,
          detectionId: rec.evidenceEventIds[0] ?? '',
          note,
          status: 'PENDING_L1',
          createdBy: 'admin@certlab.work',
          createdAt: nowIso,
          version: 1,
          firstApproverId: '',
          firstApproverEmail: '',
          l1ApprovedAt: '',
          l2ApprovedAt: '',
          execution: null,
          updatedAt: nowIso,
        };
        setSoarRequests((prev) => [request, ...prev].slice(0, 50));
        addAudit('SOAR_REQUEST', `${rec.action} → ${rec.target}`, '제출됨', '이중 승인 대기열 편입(데모 시뮬레이션)');
        notify(`SOAR 액션 "${soarActionLabel(rec.action)}" 승인 요청이 이중 승인(4-eyes) 대기열에 편입되었습니다(데모 시뮬레이션).`);
      } else {
        const request = await createSoarRequest({
          action: rec.action,
          target: rec.target,
          detectionId: rec.evidenceEventIds[0] ?? '',
          note,
        });
        setSoarRequests((prev) =>
          [request, ...prev.filter((item) => item.requestId !== request.requestId)].slice(0, 50)
        );
        notify(
          `SOAR 액션 "${soarActionLabel(request.action)}" 승인 요청이 생성되었습니다 — 1차(L1) 승인 후 다른 인원의 2차(L2) 승인(4-eyes)이 필요합니다.`
        );
        void refreshPipelineData();
      }
      setSoarApproval(null);
      setSoarApprovalEvidence(null);
    } catch (err) {
      setToast({ type: 'error', message: (err as Error).message || 'SOAR 승인 요청에 실패했습니다.' });
    } finally {
      setSoarSubmitting(false);
    }
  };

  // ── [통합 파이프라인] 이중 승인(4-eyes) 대기열 액션 ────────────────────────
  /** 대기열을 서버에서 재동기화 — 실패해도 화면을 막지 않는다(페일 세이프). */
  const refreshSoarRequests = async () => {
    if (DEMO_MODE) return;
    try {
      setSoarRequests(await fetchSoarRequests());
    } catch (err) {
      console.error('[SOAR Requests] 대기열 재조회 실패:', err);
    }
  };

  /** L1(1차) 승인 — analyst/admin/responder. 실패 시 서버 메시지를 토스트로 노출. */
  const handleApproveSoarL1 = async (request: SoarRequestRecord) => {
    if (DEMO_MODE) {
      // 데모 모드: 로컬 상태 전이 시뮬레이션(PENDING_L1 → PENDING_L2).
      const nowIso = new Date().toISOString();
      const updated: SoarRequestRecord = {
        ...request,
        status: 'PENDING_L2',
        firstApproverId: session?.user.id ?? 'demo-user',
        firstApproverEmail: session?.user.email ?? 'demo@certlab.work',
        l1ApprovedAt: nowIso,
        version: request.version + 1,
        updatedAt: nowIso,
      };
      setSoarRequests((prev) =>
        [updated, ...prev.filter((item) => item.requestId !== updated.requestId)].slice(0, 50)
      );
      notify(`"${soarActionLabel(updated.action)}" 요청이 1차 승인되었습니다(데모 시뮬레이션) — 다른 인원의 2차 승인이 필요합니다.`);
      return;
    }
    try {
      const updated = await approveSoarRequestL1(request.requestId);
      setSoarRequests((prev) =>
        [updated, ...prev.filter((item) => item.requestId !== updated.requestId)].slice(0, 50)
      );
      notify(`"${soarActionLabel(updated.action)}" 요청이 1차 승인되었습니다 — 이제 다른 인원의 2차(L2) 승인이 필요합니다.`);
      void refreshPipelineData();
    } catch (err) {
      setToast({ type: 'error', message: (err as Error).message || 'L1 승인에 실패했습니다.' });
    }
  };

  /** L2(2차) 승인 — admin/responder + 서버 4-eyes 검증(동일인 403). */
  const handleApproveSoarL2 = async (request: SoarRequestRecord) => {
    if (DEMO_MODE) {
      // 데모 모드: 로컬 상태 전이 시뮬레이션(PENDING_L2 → EXECUTED, 실행 이력 합성).
      const nowIso = new Date().toISOString();
      const updated: SoarRequestRecord = {
        ...request,
        status: 'EXECUTED',
        l2ApprovedAt: nowIso,
        execution: {
          executionId: `soar-demo-exec-${Date.now()}`,
          action: request.action,
          target: request.target,
          detectionId: request.detectionId,
          note: request.note,
          status: 'executed',
          connectorStatus: request.action === 'notify_telegram' ? 'sent' : 'pending',
          approvedBy: session?.user.email ?? 'demo@certlab.work',
          executedAt: nowIso,
        },
        version: request.version + 1,
        updatedAt: nowIso,
      };
      setSoarRequests((prev) =>
        [updated, ...prev.filter((item) => item.requestId !== updated.requestId)].slice(0, 50)
      );
      notify(`"${soarActionLabel(updated.action)}" 요청이 2차 승인되어 실행되었습니다(데모 시뮬레이션).`);
      return;
    }
    try {
      const updated = await approveSoarRequestL2(request.requestId);
      setSoarRequests((prev) =>
        [updated, ...prev.filter((item) => item.requestId !== updated.requestId)].slice(0, 50)
      );
      notify(`"${soarActionLabel(updated.action)}" 요청이 2차 승인되어 실행되었습니다(감사 로그 기록).`);
      void refreshPipelineData();
    } catch (err) {
      setToast({ type: 'error', message: (err as Error).message || 'L2 승인에 실패했습니다.' });
    }
  };

  /** 반려 — PENDING_L1/PENDING_L2에서만 가능(서버 상태 재검증). */
  const handleRejectSoarRequest = async (request: SoarRequestRecord) => {
    const reason = window.prompt('반려 사유를 입력하세요(선택, 최대 500자):', '');
    if (reason === null) return; // 취소
    if (DEMO_MODE) {
      // 데모 모드: 로컬 상태 전이 시뮬레이션(→ REJECTED).
      const nowIso = new Date().toISOString();
      const updated: SoarRequestRecord = {
        ...request,
        status: 'REJECTED',
        rejectedBy: session?.user.email ?? 'demo@certlab.work',
        rejectReason: reason.slice(0, 500),
        rejectedAt: nowIso,
        version: request.version + 1,
        updatedAt: nowIso,
      };
      setSoarRequests((prev) =>
        [updated, ...prev.filter((item) => item.requestId !== updated.requestId)].slice(0, 50)
      );
      notify(`"${soarActionLabel(updated.action)}" 요청이 반려되었습니다(데모 시뮬레이션).`);
      return;
    }
    try {
      const updated = await rejectSoarRequest(request.requestId, reason.slice(0, 500));
      setSoarRequests((prev) =>
        [updated, ...prev.filter((item) => item.requestId !== updated.requestId)].slice(0, 50)
      );
      notify(`"${soarActionLabel(updated.action)}" 요청이 반려되었습니다.`);
      void refreshPipelineData();
    } catch (err) {
      setToast({ type: 'error', message: (err as Error).message || '반려에 실패했습니다.' });
    }
  };

  useEffect(() => {
    const root = document.documentElement;
    if (isDark) {
      root.classList.add('dark');
    } else {
      root.classList.remove('dark');
    }
  }, [isDark]);

  // [F11] 모바일 서랍 메뉴가 열려 있을 때:
  //  - Escape 키로 닫기 (키보드 접근성)
  //  - 배경 스크롤 잠금 (서랍이/modal 동작을 하므로)
  useEffect(() => {
    if (!isMobileNavOpen) return;
    const onKeyDown = (event: KeyboardEvent) => {
      if (event.key === 'Escape') setIsMobileNavOpen(false);
    };
    window.addEventListener('keydown', onKeyDown);
    const previousOverflow = document.body.style.overflow;
    document.body.style.overflow = 'hidden';
    return () => {
      window.removeEventListener('keydown', onKeyDown);
      document.body.style.overflow = previousOverflow;
    };
  }, [isMobileNavOpen]);

  // [F06] 킬체인은 (테넌트+공격자 IP+대상 자산) 키와 설정 가능한 시간 창으로
  // 결정론적으로 묶인다. 창 값은 설정 탭(기본 30분)에서 조정 가능하다.
  const killChains = useMemo(
    () => computeKillChains(events, { windowMinutes: riskConfig.killChainWindowMinutes }),
    [events, riskConfig.killChainWindowMinutes]
  );

  // 업로드/분석된 이벤트의 출발지·목적지 정보에서 자산을 도출한다.
  const visibleAssets = useMemo(() => {
    const byId = new Map<string, AssetConfig>();
    for (const event of events) {
      if (!event.assetId || event.assetId === 'asset-unknown') continue;
      const existing = byId.get(event.assetId);
      const demoAsset = DEMO_MODE
        ? MONITORED_ASSETS.find((asset) => asset.id === event.assetId)
        : undefined;
      const port = event.dstPort ?? existing?.ports[0] ?? 0;
      const ports = new Set<number>(existing?.ports ?? []);
      if (port) ports.add(port);
      byId.set(event.assetId, {
        assetId: event.assetId,
        name:
          event.targetAssetName ||
          existing?.name ||
          demoAsset?.name ||
          event.dstIp ||
          event.assetId,
        tier: existing?.tier ?? demoAsset?.tier ?? inferAssetTier(port),
        criticalityWeight: clampAssetWeight(
          assetWeights[event.assetId] ?? existing?.criticalityWeight ?? 1
        ),
        ports: Array.from(ports).sort((a, b) => a - b),
        techStack: existing?.techStack ?? demoAsset?.techStack ?? [],
        ownerTeam: existing?.ownerTeam ?? (demoAsset?.ownerTeam || '로그에서 도출'),
      });
    }
    return Array.from(byId.values()).sort(
      (a, b) =>
        b.criticalityWeight - a.criticalityWeight || a.name.localeCompare(b.name)
    );
  }, [events, assetWeights]);

  const metrics = useMemo(() => {
    const activeEvents = events.filter((e) => !e.suppressedAsNoise);
    const suppressedEvents = events.filter((e) => e.suppressedAsNoise);
    const maxChainScore = killChains[0]?.compositeScore ?? 0;

    const mappedCount = techniques.filter((t) => t.capecIds.length > 0).length;
    const mappingCoveragePct = Math.round((mappedCount / techniques.length) * 100);

    const officialCount = techniques.filter((t) => t.mappingStatus === 'official').length;
    const llmCount = techniques.filter((t) => t.mappingStatus === 'llm-inferred').length;

    return {
      activeEventsCount: activeEvents.length,
      suppressedCount: suppressedEvents.length,
      killChainCount: killChains.length,
      maxChainScore,
      mappingCoveragePct,
      // [F10] 커버리지 분자/분모 — 백분율 외에 "몇 기법 중 몇 기법"을 함께 표시한다.
      mappedCount,
      totalTechniques: techniques.length,
      officialCount,
      llmCount,
      monitoredAssetsCount: visibleAssets.length,
    };
  }, [events, killChains, techniques, visibleAssets.length]);

  const handleInferMapping = async (techniqueId: string) => {
    setInferringId(techniqueId);
    setToast(null);
    try {
      const resp = await fetch('/api/infer-mapping', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ techniqueId }),
      });
      const data = (await resp.json()) as {
        error?: string;
        bridgeSummaryKo?: string;
        candidates?: Array<{
          capecId: string;
          confidence: number;
          rationaleKo: string;
        }>;
      };
      if (!resp.ok) {
        throw new Error(data.error || 'CAPEC 추론 보완에 실패했습니다.');
      }

      const candidates = data.candidates ?? [];
      const inferredIds = candidates.map((c) => c.capecId);
      const topConfidence = candidates[0]?.confidence ?? 87;

      setTechniques((prev) =>
        prev.map((t) =>
          t.id === techniqueId
            ? {
                ...t,
                mappingStatus: 'llm-inferred',
                capecIds: Array.from(new Set([...t.capecIds, ...inferredIds])),
                inferredConfidence: topConfidence,
                mappingNoteKo: data.bridgeSummaryKo || candidates[0]?.rationaleKo,
              }
            : t
        )
      );

      setToast({
        type: 'success',
        message: `${techniqueId} → ${inferredIds.join(', ')} (${topConfidence}%): ${
          data.bridgeSummaryKo ?? 'CAPEC 유사도 추론을 완료했습니다.'
        }`,
      });
    } catch (err) {
      setToast({
        type: 'error',
        message: (err as Error).message,
      });
    } finally {
      setInferringId(null);
    }
  };

  const handleAddAnalyzedBatch = (newEvents: AnalyzedEvent[], batch: LogCollectionBatch) => {
    setEvents((prev) => [...newEvents, ...prev]);
    setBatches((prev) => [batch, ...prev]);
    const activeAdded = newEvents.filter((e) => !e.suppressedAsNoise).length;
    const suppressedAdded = newEvents.filter((e) => e.suppressedAsNoise).length;
    setToast({
      type: 'success',
      message: `[${batch.name}] ${newEvents.length}건 정규화 완료 (활성 경보 ${activeAdded}건 · 노이즈 억제 ${suppressedAdded}건 · 장비군: ${batch.deviceCategories.join(', ')})`,
    });
  };

  // 데모 전용: 다단계 킬체인·집중 공격을 포함한 샘플 이벤트 24건을 생성한다.
  const handleSeedSampleEvents = () => {
    const generated = generateSampleCampaign({ count: 24 });
    setEvents((prev) => [...generated, ...prev]);
    setToast({
      type: 'success',
      message: `샘플 공격 이벤트 ${generated.length}건을 생성했습니다 (다단계 킬체인·동일 IP 집중 공격 포함).`,
    });
  };

  /**
   * [P0] 자산 중요도(M_asset) 변경의 단일 진입점.
   * assetWeights(이벤트 강화 경로)와 assetCriticality(위험도 엔진 경로) 두 스토어를
   * 동시에 갱신해 하나의 슬라이더 변경이 사이드바·위험도 점수 양쪽에 즉시 반영된다.
   */
  const applyAssetCriticality = (assetId: string, value: number) => {
    const clamped = parseAssetCriticality(value);
    const before = assetCriticality[assetId] ?? assetWeights[assetId];
    setAssetWeights((p) => ({ ...p, [assetId]: clampAssetWeight(clamped) }));
    setAssetCriticality((p) => ({ ...p, [assetId]: clamped }));
    if (before !== undefined && Math.abs(before - clamped) > 0.001) {
      addAudit('ASSET_CRITICALITY_UPDATE', assetId, before.toFixed(2), clamped.toFixed(2));
    }
  };

  const handleUpdateAssetWeight = (assetId: string, weight: number) => {
    applyAssetCriticality(assetId, weight);
  };

  const handleSetLabel = (eventId: string, status: LabelStatus) => {
    const before = labelOverrides[eventId] ?? '미분류';
    setLabelOverrides((prev) => ({ ...prev, [eventId]: status }));
    if (before !== status) {
      addAudit(
        status === 'GOLD' ? 'GOLD_LABEL' : status === 'BENIGN' ? 'BENIGN_LABEL' : 'LABEL_CHANGE',
        eventId,
        before,
        status
      );
    }
  };

  const handlePromoteGold = async (eventId: string) => {
    const event = events.find((item) => item.id === eventId);
    if (!event) return;
    const assetName = event.targetAssetName || event.dstIp || event.assetId;
    const masked = maskSensitive(event.rawLog);
    let payloadHash: string;
    try {
      payloadHash = await sha256Hex(masked);
    } catch (err) {
      setToast({ type: 'error', message: (err as Error).message });
      return;
    }
    if (kbRecords.some((record) => record.payloadHash === payloadHash)) {
      setToast({ type: 'error', message: '이미 지식 DB에 존재하는 페이로드입니다.' });
      return;
    }
    const record: CustomKnowledgeRecord = {
      recordId: event.id,
      tenantId: 'default',
      payloadHash,
      rawMasked: masked,
      labelStatus: 'GOLD',
      attackId: event.attackId,
      capecId: event.capecId,
      cweId: event.cweId,
      confidence: Math.max(event.confidence, 80),
      ingestedAt: new Date().toISOString(),
    };
    setKbRecords((prev) => [record, ...prev]);
    setLabelOverrides((prev) => ({ ...prev, [eventId]: 'GOLD' }));
    addAudit(
      'GOLD_LABEL',
      eventId,
      labelOverrides[eventId] ?? '미분류',
      'GOLD'
    );
    addAudit('KNOWLEDGE_DB_INGEST', eventId, `지식 DB ${kbRecords.length}건`, `${assetName} 페이로드 적재`);
    setToast({
      type: 'success',
      message: `${eventId}을 Gold로 확정하고 지식 DB에 적재했습니다. (${assetName})`,
    });
  };

  /**
   * 검수 큐에서 선택한 이벤트들을 GOLD로 일괄 확정한다.
   * planGoldBatchPromotion이 PII 마스킹 → 정규화 중복 키(기존 레코드 + 배치 내) 판별 →
   * 신규 적재 레코드 생성까지 담당하고, App은 상태 반영·감사 로그·토스트만 담당한다.
   */
  const handlePromoteGoldBatch = async (eventIds: string[]) => {
    if (eventIds.length === 0) return;
    const candidates: GoldBatchCandidate[] = [];
    for (const id of eventIds) {
      const event = events.find((item) => item.id === id);
      if (!event) continue;
      candidates.push({
        eventId: event.id,
        rawLog: event.rawLog,
        attackId: event.attackId,
        capecId: event.capecId,
        cweId: event.cweId,
        confidence: event.confidence,
      });
    }
    if (candidates.length === 0) {
      setToast({ type: 'error', message: '선택한 이벤트를 찾을 수 없습니다.' });
      return;
    }
    try {
      const plan = await planGoldBatchPromotion(kbRecords, candidates);
      if (plan.records.length > 0) {
        setKbRecords((prev) => [...plan.records, ...prev]);
      }
      setLabelOverrides((prev) => {
        const next = { ...prev };
        for (const record of plan.records) {
          next[record.recordId] = 'GOLD';
        }
        return next;
      });
      addAudit(
        'GOLD_BATCH_PROMOTE',
        `${candidates.length}건 선택`,
        `지식 DB ${kbRecords.length}건`,
        `신규 ${plan.newCount}건 적재 · 중복 ${plan.duplicateCount}건 제거`
      );
      setToast({
        type: 'success',
        message: `Gold 확정: 신규 ${plan.newCount}건 적재 · 중복 ${plan.duplicateCount}건 제거`,
      });
    } catch (err) {
      setToast({ type: 'error', message: (err as Error).message });
    }
  };

  // 신규 6개 메뉴용 플랫폼 이벤트: 실제 업로드 데이터 우선, 없으면 목업 시드(18건)
  const platformEvents = useMemo(() => {
    // [F01 수정] 이벤트가 없으면 빈 배열 — 프로덕션에서 목업 공격 이벤트를
    // 절대 노출하지 않는다(데모 시드는 DEMO_SEED 경로에서만 생성된다).
    const base = events.length > 0 ? enrichEvents(events, visibleAssets, labelOverrides) : [];
    return applyOverrides(base, detectionOverrides);
  }, [events, visibleAssets, labelOverrides, detectionOverrides]);

  const riskCtx = useMemo(
    () => ({ config: riskConfig, assetCriticality, overrides: detectionOverrides }),
    [riskConfig, assetCriticality, detectionOverrides]
  );

  const globalExplanation = useMemo(() => {
    if (!globalXaiId) return null;
    const target = platformEvents.find((e) => e.id === globalXaiId);
    return target
      ? buildRiskExplanation(target, new Date(), {
          halfLifeHours: riskConfig.halfLifeHours,
          baseScores: riskConfig.baseScores,
          assetClampMin: ASSET_CRITICALITY_MIN,
          assetClampMax: ASSET_CRITICALITY_MAX,
          assetCriticality,
        })
      : null;
  }, [globalXaiId, platformEvents, riskConfig, assetCriticality]);

  const handleDetectionOverride = (id: string, patch: DetectionOverride) => {
    const prev = detectionOverrides[id] ?? {};
    if (patch.labelStatus && patch.labelStatus !== prev.labelStatus) {
      addAudit(patch.labelStatus === 'GOLD' ? 'GOLD_LABEL' : 'LABEL_CHANGE', id, prev.labelStatus ?? '미분류', patch.labelStatus);
    }
    if (patch.status && patch.status !== prev.status) {
      addAudit('STATUS_CHANGE', id, prev.status ?? 'OPEN', patch.status);
    }
    if (patch.suppressed !== undefined && patch.suppressed !== prev.suppressed) {
      addAudit('SUPPRESS_TOGGLE', id, String(Boolean(prev.suppressed)), String(patch.suppressed));
    }
    setDetectionOverrides((p) => ({ ...p, [id]: { ...p[id], ...patch } }));
  };

  // [G2] 조직 Risk Score는 글로벌 기간 필터(24h/7d/전체)를 반영한다.
  const platformOrg = useMemo(
    () => specOrgRiskScore(platformEvents, { ...riskCtx, windowHours: RANGE_HOURS[globalRange] }),
    [platformEvents, riskCtx, globalRange]
  );
  const platformLevelMeta = RISK_LEVEL_META[platformOrg.level];

  const handleSaveRiskConfig = (cfg: RiskEngineConfig) => {
    addAudit('RISK_CONFIG_UPDATE', 'risk-engine', `K=${riskConfig.saturationK},반감기=${riskConfig.halfLifeHours}h`, `K=${cfg.saturationK},반감기=${cfg.halfLifeHours}h`);
    setRiskConfig(cfg);
    notify('위험도 엔진 설정을 저장했습니다. 대시보드 점수가 즉시 재계산됩니다.');
  };

  // ── 전역 스토어 액션 (단일 소스 오브 트루스: App 상태 → SecOpsProvider 배포) ──
  const navigateWithFilter = (route: string, filter: SecOpsContextFilter) => {
    setActiveFilter(filter);
    if (filter.detectionId) {
      openDetection(filter.detectionId);
      return;
    }
    const section = (PATH_SECTION[route] ?? (route as ActiveSection)) as ActiveSection;
    const basePath =
      section === 'analysis' ? `/analysis/${encodeURIComponent(filter.attackType ?? 'ALL')}` : routePath(section);
    const params = new URLSearchParams();
    if (filter.techniqueId) params.set('technique', filter.techniqueId);
    if (filter.cweId) params.set('cwe', filter.cweId);
    if (filter.capecId) params.set('capec', filter.capecId);
    if (filter.srcIp) params.set('src', filter.srcIp);
    // [G1] 기간 필터 보존 — 딥링크 이동 시에도 글로벌 ?range=가 유지된다.
    if (globalRange !== 'all') params.set('range', globalRange);
    const query = params.toString();
    window.history.pushState(null, '', query ? `${basePath}?${query}` : basePath);
    applyRoute();
  };

  const setGoldLabel = (id: string, label: GoldLabel) => {
    const mapped: LabelStatus = label === 'TRUE_POSITIVE' ? 'GOLD' : label === 'FALSE_POSITIVE' ? 'BENIGN' : 'PENDING';
    handleDetectionOverride(id, { labelStatus: mapped });
    if (events.some((e) => e.id === id)) {
      setLabelOverrides((p) => ({ ...p, [id]: mapped }));
    }
  };

  const toggleSuppress = (id: string) => {
    const real = events.find((e) => e.id === id);
    const current = detectionOverrides[id]?.suppressed ?? real?.suppressedAsNoise ?? false;
    handleDetectionOverride(id, { suppressed: !current });
    if (real) {
      setEvents((prev) =>
        prev.map((e) => (e.id === id ? { ...e, suppressedAsNoise: !e.suppressedAsNoise, suppressionReason: !e.suppressedAsNoise ? '운영자 수동 억제 (킬체인 관제)' : undefined } : e))
      );
    }
  };

  /**
   * 클립보드 쓰기 — navigator.clipboard.writeText가 권한 프롬프트에서 무한
   * 대기하거나 거부하는 환경(임베디드 웹뷰·비보안 컨텍스트 등)을 대비한다.
   * 1.5초 내 미확정 시 레거시 textarea.execCommand('copy')로 폴백하고,
   * 폴백까지 실패하면 예외를 던져 호출부가 에러 토스트를 띄운다(침묵 실패 금지).
   */
  const writeClipboardText = async (text: string): Promise<void> => {
    try {
      await Promise.race([
        navigator.clipboard.writeText(text),
        new Promise<never>((_, reject) =>
          setTimeout(() => reject(new Error('clipboard-timeout')), 1500)
        ),
      ]);
      return;
    } catch {
      const textarea = document.createElement('textarea');
      textarea.value = text;
      textarea.setAttribute('readonly', '');
      textarea.style.position = 'fixed';
      textarea.style.top = '-100px';
      textarea.style.opacity = '0';
      document.body.appendChild(textarea);
      try {
        textarea.select();
        if (!document.execCommand('copy')) throw new Error('클립보드 복사가 브라우저에서 차단되었습니다.');
      } finally {
        document.body.removeChild(textarea);
      }
    }
  };

  /**
   * [G5] STIX 번들 클립보드 복사 — kbEngine.buildStixBundle(결정론적 UUID)을
   * 재사용한다. 지식 DB에 없는 이벤트는 페이로드 해시를 즉시 계산해 레코드를
   * 합성한 뒤 번들을 만든다. BENIGN(오탐) 이벤트는 indicator를 생성하지 않는다.
   */
  const handleCopyStix = async (eventId: string) => {
    try {
      let record = kbRecords.find((item) => item.recordId === eventId);
      if (!record) {
        const event = platformEvents.find((item) => item.id === eventId);
        if (!event) throw new Error('이벤트를 찾을 수 없습니다.');
        record = {
          recordId: event.id,
          tenantId: 'default',
          payloadHash: await sha256Hex(event.rawLogMasked),
          rawMasked: event.rawLogMasked,
          labelStatus: event.labelStatus === 'BENIGN' ? 'BENIGN' : 'GOLD',
          attackId: event.attackId,
          capecId: event.capecId,
          cweId: event.cweId,
          confidence: event.confidence,
          ingestedAt: new Date().toISOString(),
        };
      }
      const bundle = buildStixBundle([record], record.tenantId);
      await writeClipboardText(JSON.stringify(bundle, null, 2));
      notify(`${eventId}의 STIX 번들을 클립보드에 복사했습니다.`);
    } catch (err) {
      setToast({ type: 'error', message: (err as Error).message || 'STIX 복사에 실패했습니다.' });
    }
  };

  const updateAssetCriticality = (assetId: string, value: number) => {
    // [P0] applyAssetCriticality로 위임 — assetWeights/assetCriticality 스토어 동기화 유지.
    applyAssetCriticality(assetId, value);
  };

  const secopsValue: SecOpsState = useMemo(
    () => ({
      events: platformEvents,
      saturationK: riskConfig.saturationK,
      assetCriticalityMap: assetCriticality,
      activeFilter,
      selectedDetectionId: detailId ?? globalXaiId,
      riskSummary: platformOrg,
      setSaturationK: (k) => handleSaveRiskConfig({ ...riskConfig, saturationK: parseSaturationK(k) }),
      updateAssetCriticality,
      setGoldLabel,
      toggleSuppress,
      openXaiDrawer: setGlobalXaiId,
      closeXaiDrawer: () => setGlobalXaiId(null),
      navigateWithFilter,
      clearFilter: () => setActiveFilter({}),
    }),
    // eslint-disable-next-line react-hooks/exhaustive-deps
    [platformEvents, riskConfig, assetCriticality, activeFilter, detailId, globalXaiId, platformOrg, events, detectionOverrides]
  );

  const navigatorEvents = useMemo<AnalyzedEvent[]>(() => {
    if (events.length > 0) {
      return events.map((e) => {
        const o = detectionOverrides[e.id];
        if (!o?.suppressed && !o?.labelStatus) return e;
        return {
          ...e,
          suppressedAsNoise: o.suppressed ?? e.suppressedAsNoise,
        };
      });
    }
    return platformEvents.map((e) => ({
      id: e.id,
      timestamp: e.timestamp,
      sourceType: e.sourceType,
      deviceCategory: '단일 보안장비',
      assetId: e.dstAsset.assetId,
      targetAssetName: e.dstAsset.name,
      dstIp: e.dstAsset.assetId,
      dstPort: e.dstPort,
      sourceIp: e.srcIp,
      rawLog: e.rawLogMasked,
      attackId: e.attackId,
      tacticId: e.tacticId,
      capecId: e.capecId,
      cweId: e.cweId,
      matchedBy: 'Local Heuristic',
      confidence: e.confidence,
      baseSeverityScore: e.baseSeverity,
      assetRiskScore: e.riskScore,
      suppressedAsNoise: e.labelStatus === 'BENIGN' || Boolean(detectionOverrides[e.id]?.suppressed),
      suppressionReason: e.labelStatus === 'BENIGN' ? '오탐(BENIGN) 판정' : undefined,
      reasoningKo: e.reasoningKo,
    }));
  }, [events, platformEvents, detectionOverrides]);

  // 킬체인 인시던트도 플랫폼 스토어 기준으로 산출해 목업 폴백에서도 표시
  // [F06] 시간 창은 전역 엔진 설정과 동일하게 유지한다.
  const platformKillChains = useMemo(
    () => computeKillChains(navigatorEvents, { windowMinutes: riskConfig.killChainWindowMinutes }),
    [navigatorEvents, riskConfig.killChainWindowMinutes]
  );

  const currentNav = NAV_ITEMS.find((n) => n.id === activeSection) ?? NAV_ITEMS[0];

  // [F07] 세션 게이트 — DEMO_MODE(로컬 개발)를 제외하면 미인증 사용자에게는
  // 대시보드 대신 로그인 화면(또는 복원 중 스플래시)만 노출한다.
  if (!DEMO_MODE && !sessionChecked) {
    return (
      <div className="min-h-screen flex items-center justify-center bg-slate-50 dark:bg-slate-950">
        <div className="flex items-center gap-2 text-sm font-medium text-slate-500 dark:text-slate-400">
          <Loader2 className="h-4 w-4 animate-spin" />
          세션을 확인하는 중...
        </div>
      </div>
    );
  }
  if (!DEMO_MODE && !session) {
    return (
      <LoginView
        onSignedIn={() => {
          // 로그인 성공 → 세션 쿠키가 설정된 상태이므로 복원 로직을 다시 실행한다.
          setSessionChecked(false);
          setIsHydrating(true);
          setAuthEpoch((v) => v + 1);
        }}
      />
    );
  }

  return (
    <div className="min-h-screen flex bg-slate-50 dark:bg-slate-950 text-slate-900 dark:text-slate-100">
      {/* Sidebar */}
      <aside className="hidden lg:flex lg:w-[248px] lg:flex-col lg:fixed lg:inset-y-0 border-r border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900">
        <div className="h-14 px-5 flex items-center border-b border-slate-200 dark:border-slate-800">
          <div className="flex items-center gap-2.5">
            <ShieldAlert className="w-5 h-5 text-blue-600 shrink-0" />
            <span className="font-semibold text-sm tracking-tight text-slate-900 dark:text-slate-100 whitespace-nowrap">
              ThreatGraph SecOps
            </span>
          </div>
        </div>

        <nav className="flex-1 overflow-y-auto p-3 space-y-4">
          {NAV_GROUPS.map((group) => (
            <div key={group.title} className="space-y-1">
              <div className="px-2 pb-1 text-xs font-semibold uppercase tracking-wider text-slate-400 dark:text-slate-500">
                {group.title}
              </div>
              {group.items.map((item) => {
                const Icon = item.icon;
                const isActive = activeSection === item.id && !detailId;
                return (
                  <button
                    key={item.id}
                    type="button"
                    onClick={() => navigateTo(item.id, item.id === 'analysis' ? analysisType : undefined)}
                    className={`w-full text-left px-3 py-2.5 rounded-lg flex items-start gap-3 transition-colors ${
                      isActive
                        ? 'bg-blue-50 dark:bg-blue-950/50 text-blue-700 dark:text-blue-300'
                        : 'text-slate-600 dark:text-slate-400 hover:bg-slate-100 dark:hover:bg-slate-800/60 hover:text-slate-900 dark:hover:text-slate-200'
                    }`}
                  >
                    <Icon className="w-4 h-4 mt-0.5 shrink-0" />
                    <div className="min-w-0">
                      <div className="text-xs font-semibold whitespace-nowrap">{item.label}</div>
                      <div className="text-xs opacity-80 truncate">{item.sub}</div>
                    </div>
                  </button>
                );
              })}
            </div>
          ))}
        </nav>

        {/* Analyzed Assets Summary */}
        <div className="p-4 border-t border-slate-200 dark:border-slate-800 space-y-2">
          <div className="flex items-center justify-between text-xs font-semibold text-slate-500 dark:text-slate-400">
            <span>관제 자산 중요도 가중치</span>
            <span className="font-mono tabular-nums">{visibleAssets.length}</span>
          </div>
          {isAnalyzingLogs && (
            <div className="flex items-center gap-1.5 text-xs font-medium text-blue-600 dark:text-blue-400">
              <Loader2 className="h-3 w-3 animate-spin" />
              로그 분석 중...
            </div>
          )}
          {visibleAssets.length > 0 ? (
            <div className="max-h-40 space-y-1.5 overflow-y-auto pr-1">
              {visibleAssets.map((asset) => (
                <div
                  key={asset.assetId}
                  className="flex items-center justify-between text-xs text-slate-700 dark:text-slate-300"
                >
                  <span className="truncate font-mono">{asset.name}</span>
                  <span className="shrink-0 font-mono tabular-nums text-slate-500 dark:text-slate-400">
                    {asset.criticalityWeight.toFixed(2)}x
                  </span>
                </div>
              ))}
            </div>
          ) : (
            !isAnalyzingLogs && (
              <div className="text-xs leading-relaxed text-slate-500 dark:text-slate-400">
                로그 파일을 업로드하면 분석에 사용된 자산이 표시됩니다.
              </div>
            )
          )}
        </div>
      </aside>

      {/* Main Content Area */}
      <div className="flex-1 lg:pl-[248px] flex flex-col min-w-0">
        {/* Top Bar Contract */}
        <header className="h-14 sticky top-0 z-20 px-4 lg:px-6 flex items-center justify-between gap-4 border-b border-slate-200 dark:border-slate-800 bg-white/95 dark:bg-slate-900/95 backdrop-blur-sm">
          <div className="flex items-center gap-3 min-w-0">
            {/* [F11] 모바일 햄버거 메뉴 버튼 — lg 미만 화면에서만 노출, 서랍 드로어를 연다 */}
            <button
              type="button"
              onClick={() => setIsMobileNavOpen(true)}
              className="lg:hidden p-2 -ml-1 rounded-lg border border-slate-200 dark:border-slate-700 text-slate-600 dark:text-slate-300 hover:bg-slate-100 dark:hover:bg-slate-800 transition-colors"
              aria-label="메뉴 열기"
              aria-expanded={isMobileNavOpen}
              aria-controls="mobile-nav-drawer"
            >
              <Menu className="w-4 h-4" />
            </button>
            {/* [F12] 390px 모바일: 우측 그룹(뱃지+아이콘+CTA)이 약 310px을 점유해
                좌측에 남는 폭이 32px에 못 미친다. brand를 그대로 두면 nowrap
                텍스트가 우측 요소 아래로 겹쳐 렌더된다(가로 스크롤바는 없으나
                시인성 파손). sm 미만에서는 brand를 숨기고(서랍 드로어 헤더에
                brand가 재노출됨), 섹션 라벨(truncate)만 남긴다. */}
            <span className="hidden sm:inline lg:hidden font-semibold text-sm whitespace-nowrap">
              ThreatGraph SecOps
            </span>
            <span className="text-xs text-slate-400 hidden lg:inline">/</span>
            {/* [F12] 390px: 좌측 할당 폭이 32px 수준이라 라벨이 몇 px만 남으면
                글자 조각(슬리버)가 렌더된다. sm 미만에서는 라벨도 숨기고
                (각 뷰 카드 제명이 문맥을 담당), sm 이상에서 노출한다. */}
            <span className="hidden sm:inline text-xs font-medium text-slate-700 dark:text-slate-200 truncate">
              {detailId ? `탐지 상세 · ${detailId}` : currentNav.label}
            </span>
            <span className="text-xs text-slate-400 hidden sm:inline">·</span>
            <span className="text-xs text-slate-500 dark:text-slate-400 hidden sm:inline truncate">
              {/* [F10] 버전 표기는 변환 산출물 메타데이터에서 파생 — 데이터 버전과 항상 일치 */}
              {`ATT&CK v${ATTACK_CATALOG_META.catalogVersion} × CAPEC v3.9 × STIX ${ATTACK_CATALOG_META.specVersion}`}
            </span>
          </div>

          <div className="flex items-center gap-2 shrink-0">
            {/* [G1] 글로벌 기간 선택기(24h/7d/전체) — URL ?range=와 동기화.
                모바일(sm 미만)에서는 숨기고, 대시보드 OrgRiskScoreCard의 기간
                버튼이 동일 글로벌 상태를 제어한다. */}
            <div
              className="hidden sm:flex items-center rounded-lg border border-slate-200 p-0.5 dark:border-slate-700"
              role="group"
              aria-label="조회 기간"
            >
              {RANGE_OPTIONS.map((option) => (
                <button
                  key={option.id}
                  type="button"
                  onClick={() => setGlobalRange(option.id)}
                  aria-pressed={globalRange === option.id}
                  className={`rounded-md px-2 py-1 text-xs font-semibold transition-colors ${
                    globalRange === option.id
                      ? 'bg-blue-600 text-white'
                      : 'text-slate-500 hover:bg-slate-100 dark:text-slate-400 dark:hover:bg-slate-800'
                  }`}
                >
                  {option.label}
                </button>
              ))}
            </div>
            {/* [G1] 조직 Risk Score 칩 — 점수 + 등급 라벨(예: 68.4 (경계)).
                클릭 시 대시보드(산출 근거 카드)로 이동한다. */}
            <button
              type="button"
              onClick={() => navigateTo('dashboard')}
              title={`조직 Risk Score (${RANGE_LABEL[globalRange]}) · 이벤트 ${platformOrg.eventCount}건 반영 · burst ×${platformOrg.burstMultiplier.toFixed(2)}`}
              className={`hidden md:inline-flex items-center rounded-lg border px-2 py-1.5 text-xs font-semibold font-mono tabular-nums transition-colors ${platformLevelMeta.badgeClass}`}
            >
              {platformOrg.score.toFixed(1)} ({platformLevelMeta.labelKo})
            </button>
            {DEMO_MODE && (
              <span
                className="rounded border border-amber-200 bg-amber-50 px-1.5 py-0.5 text-xs font-semibold text-amber-700 dark:border-amber-800 dark:bg-amber-950/40 dark:text-amber-300"
                title="로컬 개발용 시드 데이터가 표시됩니다. 프로덕션 빌드에서는 표시되지 않습니다."
              >
                DEMO DATA
              </span>
            )}
            <button
              type="button"
              onClick={openGuideModal}
              className="inline-flex items-center gap-1.5 rounded-lg border border-slate-200 px-2.5 py-2 text-xs font-medium text-slate-600 transition-colors hover:bg-slate-100 dark:border-slate-700 dark:text-slate-300 dark:hover:bg-slate-800"
            >
              <BookOpen className="h-4 w-4" />
              <span className="hidden sm:inline">사용법</span>
            </button>

            <button
              type="button"
              onClick={openContactModal}
              className="inline-flex items-center gap-1.5 rounded-lg border border-slate-200 px-2.5 py-2 text-xs font-medium text-slate-600 transition-colors hover:bg-slate-100 dark:border-slate-700 dark:text-slate-300 dark:hover:bg-slate-800"
            >
              <MessageSquare className="h-4 w-4" />
              <span className="hidden sm:inline">문의하기</span>
            </button>

            <button
              type="button"
              onClick={() => setIsDark((d) => !d)}
              className="p-2 rounded-lg border border-slate-200 dark:border-slate-700 text-slate-600 dark:text-slate-300 hover:bg-slate-100 dark:hover:bg-slate-800 transition-colors"
              aria-label="테마 전환"
            >
              {isDark ? <Sun className="w-4 h-4" /> : <Moon className="w-4 h-4" />}
            </button>

            <button
              type="button"
              onClick={() => navigateTo('threat-model')}
              className="px-3.5 py-1.5 text-xs font-semibold rounded-lg bg-blue-600 text-white hover:bg-blue-700 transition-colors whitespace-nowrap shrink-0"
            >
              새 위협 모델링
            </button>

            {/* [F07] 로그인 사용자 표시 + 로그아웃 — DEMO_MODE(게이트 미적용)에서만 노출. */}
            {!DEMO_MODE && session && (
              <div className="flex items-center gap-1.5">
                <span
                  className="hidden sm:inline-flex items-center gap-1 rounded-lg border border-slate-200 dark:border-slate-700 px-2 py-1.5 text-xs font-medium text-slate-600 dark:text-slate-300 max-w-[180px]"
                  title={`${session.user.email} (테넌트: ${session.user.tenantId ?? 'default'})`}
                >
                  <UserRound className="h-3.5 w-3.5 shrink-0" />
                  <span className="truncate">{session.user.email}</span>
                </span>
                <button
                  type="button"
                  onClick={() => setChangePwdOpen(true)}
                  className="inline-flex items-center gap-1 rounded-lg border border-slate-200 dark:border-slate-700 px-2 py-1.5 text-xs font-medium text-slate-600 dark:text-slate-300 hover:bg-slate-100 dark:hover:bg-slate-800 transition-colors"
                  aria-label="비밀번호 변경"
                  title="비밀번호 변경"
                >
                  <KeyRound className="h-3.5 w-3.5" />
                  <span className="hidden sm:inline">비밀번호 변경</span>
                </button>
                <button
                  type="button"
                  onClick={() => void handleSignOut()}
                  className="inline-flex items-center gap-1 rounded-lg border border-slate-200 dark:border-slate-700 px-2 py-1.5 text-xs font-medium text-slate-600 dark:text-slate-300 hover:bg-slate-100 dark:hover:bg-slate-800 transition-colors"
                  aria-label="로그아웃"
                >
                  <LogOut className="h-3.5 w-3.5" />
                  <span className="hidden sm:inline">로그아웃</span>
                </button>
              </div>
            )}
          </div>
        </header>

        {/* [F11] 모바일 햄버거 서랍 드로어 — 관제/분석/지식/설정 4개 그룹 메뉴.
            기존 가로 스크롤 스트립(overflow-x-auto)을 대체해 390px 화면에서
            페이지 가로 스크롤 발생 원인을 제거한다. 배경 클릭·Escape·닫기 버튼으로 종료. */}
        {isMobileNavOpen && (
          <div
            className="lg:hidden fixed inset-0 z-50"
            role="dialog"
            aria-modal="true"
            aria-label="주요 메뉴"
          >
            {/* 배경(Backdrop) — 클릭 시 서랍 닫기 */}
            <button
              type="button"
              aria-label="메뉴 닫기"
              className="absolute inset-0 bg-slate-900/50 backdrop-blur-sm"
              onClick={() => setIsMobileNavOpen(false)}
            />
            {/* 우측 슬라이드 패널 */}
            <div
              id="mobile-nav-drawer"
              className="absolute inset-y-0 right-0 flex w-[300px] max-w-[85vw] flex-col bg-white dark:bg-slate-900 border-l border-slate-200 dark:border-slate-800 shadow-2xl"
            >
              <div className="h-14 px-4 flex items-center justify-between border-b border-slate-200 dark:border-slate-800 shrink-0">
                <span className="flex items-center gap-2 font-semibold text-sm text-slate-900 dark:text-slate-100">
                  <ShieldAlert className="w-4 h-4 text-blue-600 shrink-0" />
                  ThreatGraph SecOps
                </span>
                <button
                  type="button"
                  onClick={() => setIsMobileNavOpen(false)}
                  className="p-2 rounded-lg text-slate-500 dark:text-slate-400 hover:bg-slate-100 dark:hover:bg-slate-800 transition-colors"
                  aria-label="메뉴 닫기"
                >
                  <X className="w-4 h-4" />
                </button>
              </div>

              <nav className="flex-1 overflow-y-auto p-3 space-y-4" aria-label="그룹별 메뉴">
                {NAV_GROUPS.map((group) => (
                  <div key={group.title} className="space-y-1">
                    <div className="px-2 pb-1 text-xs font-semibold uppercase tracking-wider text-slate-400 dark:text-slate-500">
                      {group.title}
                    </div>
                    {group.items.map((item) => {
                      const Icon = item.icon;
                      const isActive = activeSection === item.id && !detailId;
                      return (
                        <button
                          key={item.id}
                          type="button"
                          onClick={() => {
                            navigateTo(item.id, item.id === 'analysis' ? analysisType : undefined);
                            setIsMobileNavOpen(false);
                          }}
                          aria-current={isActive ? 'page' : undefined}
                          className={`w-full text-left px-3 py-2.5 rounded-lg flex items-start gap-3 transition-colors ${
                            isActive
                              ? 'bg-blue-50 dark:bg-blue-950/50 text-blue-700 dark:text-blue-300'
                              : 'text-slate-600 dark:text-slate-400 hover:bg-slate-100 dark:hover:bg-slate-800/60'
                          }`}
                        >
                          <Icon className="w-4 h-4 mt-0.5 shrink-0" />
                          <div className="min-w-0">
                            <div className="text-xs font-semibold whitespace-nowrap">{item.label}</div>
                            <div className="text-xs opacity-80 truncate">{item.sub}</div>
                          </div>
                        </button>
                      );
                    })}
                  </div>
                ))}
              </nav>
            </div>
          </div>
        )}

        {/* Main Viewport */}
        <main className="flex-1 p-4 lg:p-6 max-w-[1440px] w-full mx-auto space-y-5">
          {/* Feedback Notification */}
          {toast && (
            <div
              className={`px-4 py-2.5 rounded-lg border text-xs flex items-center justify-between gap-3 ${
                toast.type === 'success'
                  ? 'bg-emerald-50 dark:bg-emerald-950/40 border-emerald-200 dark:border-emerald-800 text-emerald-800 dark:text-emerald-300'
                  : 'bg-red-50 dark:bg-red-950/40 border-red-200 dark:border-red-800 text-red-800 dark:text-red-300'
              }`}
            >
              <div className="flex items-center gap-2">
                {toast.type === 'success' ? (
                  <CheckCircle2 className="w-4 h-4 shrink-0" />
                ) : (
                  <AlertTriangle className="w-4 h-4 shrink-0" />
                )}
                <span>{toast.message}</span>
              </div>
              <button type="button" onClick={() => setToast(null)} className="opacity-70 hover:opacity-100">
                <X className="w-3.5 h-3.5" />
              </button>
            </div>
          )}

          {/* CRITICAL 임계치 초과 시 전역 액션 배너 (대시보드 외 화면) */}
          {!detailId && activeSection !== 'dashboard' && platformOrg.score >= 80 && (
            <button
              type="button"
              onClick={() => navigateTo('dashboard')}
              className="flex w-full flex-wrap items-center gap-2 rounded-lg border border-red-300 bg-red-50 px-4 py-2.5 text-left text-sm text-red-800 hover:bg-red-100 dark:border-red-800 dark:bg-red-950/40 dark:text-red-200 dark:hover:bg-red-950/70"
            >
              <AlertTriangle className="h-4 w-4 shrink-0" />
              <span><strong>액션 필요:</strong> 조직 Risk Score {platformOrg.score.toFixed(1)}점 (CRITICAL). 대시보드에서 상위 이벤트를 확인하세요.</span>
              <span className="ml-auto text-xs font-semibold">대시보드로 이동 →</span>
            </button>
          )}

          {/* 확장 분석 메뉴 맥락 배너: 딥링크 필터가 살아 있으면 수집·분석 맥락을 유지해 표시 */}
          {!detailId &&
            ['navigator', 'log-collection', 'log-analysis', 'data-labeling', 'detection', 'threat-model', 'ontology'].includes(activeSection) &&
            (activeFilter.techniqueId || activeFilter.cweId || activeFilter.capecId || activeFilter.srcIp) && (
              <div className="flex flex-wrap items-center gap-2 rounded-lg border border-blue-200 bg-blue-50 px-4 py-2.5 text-sm text-blue-800 dark:border-blue-900 dark:bg-blue-950/30 dark:text-blue-200">
                <span className="font-semibold">연동 맥락:</span>
                {activeFilter.techniqueId && <span className="rounded bg-blue-600 px-2 py-0.5 font-mono text-xs text-white">{activeFilter.techniqueId}</span>}
                {activeFilter.cweId && <span className="rounded bg-blue-600 px-2 py-0.5 font-mono text-xs text-white">{activeFilter.cweId}</span>}
                {activeFilter.capecId && <span className="rounded bg-blue-600 px-2 py-0.5 font-mono text-xs text-white">{activeFilter.capecId}</span>}
                {activeFilter.srcIp && <span className="rounded bg-slate-700 px-2 py-0.5 font-mono text-xs text-white">src={activeFilter.srcIp}</span>}
                <span className="text-xs">
                  수집·분석 이벤트 {platformEvents.filter((e) =>
                    (!activeFilter.techniqueId || e.attackId === activeFilter.techniqueId) &&
                    (!activeFilter.cweId || e.cweId === activeFilter.cweId) &&
                    (!activeFilter.capecId || e.capecId === activeFilter.capecId) &&
                    (!activeFilter.srcIp || e.srcIp === activeFilter.srcIp)
                  ).length}건이 이 맥락과 연관됩니다.
                </span>
                <span className="ml-auto flex gap-1.5">
                  <button type="button" onClick={() => navigateWithFilter('analysis', activeFilter)} className="rounded-lg bg-blue-600 px-2.5 py-1 text-xs font-semibold text-white hover:bg-blue-700">
                    위협 분석에서 보기
                  </button>
                  <button type="button" onClick={() => setActiveFilter({})} className="rounded-lg border border-blue-300 px-2.5 py-1 text-xs font-semibold hover:bg-blue-100 dark:border-blue-800 dark:hover:bg-blue-950/60">
                    맥락 초기화
                  </button>
                </span>
              </div>
            )}

          {/* Top 4-Column KPI Strip (single elevation, hairline grid, tabular numerals) */}
          <div className="grid grid-cols-2 lg:grid-cols-4 bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-lg divide-y lg:divide-y-0 lg:divide-x divide-slate-200 dark:divide-slate-800">
            {/* [G3] KPI ① 조직 Risk Score — 선택 기간 전체 이벤트의 포화 집계(100×(1-e^-R/K)).
                글로벌 기간 필터(?range=)와 동기화되며 등급 라벨을 함께 표시한다. */}
            <div className="p-4 space-y-1">
              <div
                className="cursor-help text-xs text-slate-500 dark:text-slate-400"
                title="조직 Risk Score(포화 집계): R=Σ(이벤트 기여도×burst 배율) 후 100×(1-e^-R/K) 정규화. 상단 글로벌 기간 필터(?range=)와 동기화됩니다."
              >
                조직 Risk Score (포화 집계) ⓘ
              </div>
              <div className="flex items-baseline gap-2">
                <span className={`text-2xl font-semibold font-mono tabular-nums ${platformLevelMeta.textClass}`}>
                  {platformOrg.score.toFixed(1)}
                </span>
                <span className="text-xs text-slate-500 dark:text-slate-400">/ 100</span>
                <span className={`rounded border px-1.5 py-0.5 text-xs font-semibold ${platformLevelMeta.badgeClass}`}>
                  {platformLevelMeta.labelKo}
                </span>
              </div>
              <div className="text-xs text-slate-500 dark:text-slate-400 tabular-nums">
                {RANGE_LABEL[globalRange]} · {platformOrg.eventCount}건 반영 · burst ×{platformOrg.burstMultiplier.toFixed(2)}
              </div>
            </div>

            <div className="p-4 space-y-1">
              <div
                className="cursor-help text-xs text-slate-500 dark:text-slate-400"
                title="Kill Chain 분석 화면 기준: 현재 조회 기간 내 최대 compositeScore를 가진 위협 이벤트 점수입니다. Organizations Risk Score(0~100)와 독립적이며, 자산 가중·공격 빈도·시간 감쇠가 반영된 조직 전체 지수와는 다른 값입니다."
              >
                실시간 최고 킬체인 위협 점수 ⓘ
              </div>
              <div className="flex items-baseline gap-2">
                <span className="text-2xl font-semibold font-mono tabular-nums text-slate-900 dark:text-slate-100">
                  {metrics.maxChainScore}
                </span>
                <span className="text-xs font-mono text-slate-500 dark:text-slate-400">/ 100</span>
              </div>
              <div className="text-xs text-slate-500 dark:text-slate-400">
                활성 킬체인 {metrics.killChainCount}건 · 억제 노이즈 {metrics.suppressedCount}건 ·{' '}
                <span
                  className="cursor-help"
                  title="Kill Chain 화면의 위협 최대 compositeScore. Organizations Risk Score(0~100)와 독립입니다."
                >
                  킬체인 최대 compositeScore
                </span>
              </div>
            </div>

            <div className="p-4 space-y-1">
              <div className="text-xs text-slate-500 dark:text-slate-400">ATT&amp;CK ↔ CAPEC 매핑 커버리지</div>
              <div className="flex items-baseline gap-2">
                <span className="text-2xl font-semibold font-mono tabular-nums text-blue-700 dark:text-blue-400">
                  {metrics.mappingCoveragePct}%
                </span>
                {/* [F10] 분자/분모 표시 — "29기법 중 27기법 매핑" 형태 */}
                <span className="text-xs text-slate-500 dark:text-slate-400 tabular-nums">
                  {metrics.mappedCount}/{metrics.totalTechniques} 기법 매핑
                </span>
              </div>
              <div className="text-xs text-slate-500 dark:text-slate-400">
                {/* [F10] 공식 카탈로그 버전(데이터 버전)을 함께 표기 — 화면/데이터 일치 보장 */}
                공식 {metrics.officialCount} · AI보완 {metrics.llmCount} · 공식 카탈로그 v
                {ATTACK_CATALOG_META.catalogVersion}
              </div>
            </div>

            <div className="p-4 space-y-1">
              <div className="text-xs text-slate-500 dark:text-slate-400">위협 모델링 &amp; DevSecOps 상태</div>
              <div className="flex items-baseline gap-2">
                <span className="text-2xl font-semibold font-mono tabular-nums text-slate-900 dark:text-slate-100">
                  {threatModel ? `${threatModel.threats.length}건` : '대기'}
                </span>
                <span className="text-xs text-slate-500 dark:text-slate-400 tabular-nums">
                  {threatModel ? `위험도 ${threatModel.overallRiskScore}점` : `자산 ${metrics.monitoredAssetsCount}개 관제`}
                </span>
              </div>
              <div className="text-xs text-slate-500 dark:text-slate-400">
                설계 단계 CWE 차단 및 CI/CD 게이트 연계
              </div>
            </div>
          </div>

          {/* Active Workspace View — 전역 스토어 컨텍스트로 감싸 13개 메뉴가 단일 상태 참조 */}
          <SecOpsProvider value={secopsValue}>
          {/* [P4/F10 선행 완화] 지연 로드 뷰의 청크 로딩 중 폴백. */}
          <Suspense
            fallback={
              <div className="space-y-4 py-6" aria-busy="true" role="status" aria-label="화면을 불러오는 중">
                <div className="h-10 w-64 animate-pulse rounded bg-slate-200 dark:bg-slate-800" />
                <div className="h-44 animate-pulse rounded bg-slate-200 dark:bg-slate-800" />
                <div className="grid gap-4 lg:grid-cols-2">
                  <div className="h-40 animate-pulse rounded bg-slate-200 dark:bg-slate-800" />
                  <div className="h-40 animate-pulse rounded bg-slate-200 dark:bg-slate-800" />
                </div>
              </div>
            }
          >
          {simulationActive && (
            <div
              className="mb-4 flex flex-wrap items-center gap-2 rounded-lg border border-amber-300 bg-amber-50 px-3 py-2 text-xs text-amber-800 dark:border-amber-800 dark:bg-amber-950/40 dark:text-amber-200"
              role="status"
            >
              <FlaskConical className="h-3.5 w-3.5 shrink-0" />
              <span>
                <strong>시뮬레이션 데이터 표시 중</strong> — 실제 운영 데이터가 아닙니다. 서버에
                저장되지 않으며, SOAR 실행을 승인하면 감사 기록은 실제로 남습니다.
              </span>
              <button
                type="button"
                onClick={handleToggleSimulation}
                className="ml-auto shrink-0 rounded-md border border-amber-400 bg-white px-2 py-1 font-semibold text-amber-800 hover:bg-amber-100 dark:border-amber-700 dark:bg-slate-900 dark:text-amber-200 dark:hover:bg-slate-800"
              >
                시뮬레이션 종료
              </button>
            </div>
          )}
          {detailId ? (
            <DetectionDetailPage
              event={platformEvents.find((e) => e.id === detailId) ?? null}
              override={detectionOverrides[detailId] ?? {}}
              riskCtx={riskCtx}
              onBack={() => navigateTo(activeSection === 'analysis' ? 'analysis' : 'dashboard', activeSection === 'analysis' ? analysisType : undefined)}
              onChange={(patch) => handleDetectionOverride(detailId, patch)}
              notify={notify}
            />
          ) : activeSection === 'dashboard' ? (
            <div className="space-y-4">
              {/* [Phase 1] 6단계 데이터 흐름 파이프라인 상태 바 — 스테이지 클릭 → 해당 메뉴 이동 */}
              <PipelineStatusBar
                status={effectivePipelineStatus}
                onRefresh={() => {
                  void refreshPipelineData();
                }}
                onNavigateStage={navigateTo}
              />
              {/* [Phase 1] 대시보드 좌 + AI Copilot 우 — 단일 상태(이벤트/ORG 점수) 공유 */}
              <div className="grid items-start gap-4 xl:grid-cols-[minmax(0,1fr)_360px]">
                <SecOpsDashboard
                  events={platformEvents}
                  collectors={collectors}
                  riskCtx={riskCtx}
                  riskConfig={riskConfig}
                  onOpenAnalysis={(t) => navigateTo('analysis', t)}
                  onOpenXai={setGlobalXaiId}
                  onOpenDetection={openDetection}
                  onOpenAnalysisIp={(srcIp) => navigateWithFilter('analysis', { srcIp })}
                  globalWindowHours={RANGE_HOURS[globalRange]}
                  onGlobalWindowHoursChange={(hours) =>
                    setGlobalRange(hours === 24 ? '24h' : hours === 168 ? '7d' : 'all')
                  }
                />
                <div className="xl:sticky xl:top-4">
                  <CopilotPanel
                    events={platformEvents}
                    org={platformOrg}
                    executions={soarExecutions}
                    loading={!DEMO_MODE && Boolean(session) && soarDataLoading}
                    // SOAR 승인 실행 게이트 — 관리자 + responder(서버 requireRole과 동일 목록).
                    isAdmin={canApproveSoar}
                    triageAlerts={triageAlerts}
                    // [통합 파이프라인] 이중 승인(4-eyes) 대기열 — L1 승인자는 본인 L2 버튼 비활성.
                    soarRequests={soarRequests}
                    currentUserId={session?.user.id ?? ''}
                    canApproveL1={canApproveSoarL1}
                    canApproveL2={canApproveSoar}
                    onApproveL1={(request) => void handleApproveSoarL1(request)}
                    onApproveL2={(request) => void handleApproveSoarL2(request)}
                    onReject={(request) => void handleRejectSoarRequest(request)}
                    // [P1] 트리아지 출처 추천은 증거 팩을 함께 전달 — 승인 모달에 동봉된다.
                    onExecuteRecommendation={(rec, evidence) => {
                      setSoarApproval(rec);
                      setSoarApprovalEvidence(evidence ?? null);
                    }}
                    onRefresh={() => {
                      void refreshPipelineData();
                    }}
                    onNavigate={(section) => navigateTo(section)}
                  />
                </div>
              </div>
            </div>
          ) : activeSection === 'ingestion' ? (
            <IngestionStatusView
              events={platformEvents}
              collectors={collectors}
              range={globalRange}
              rangeLabel={RANGE_LABEL[globalRange]}
              pipelineStatus={effectivePipelineStatus}
              ingestStatus={ingestStatus}
              simulationActive={simulationActive}
              sampleStats={sampleStats}
              onToggleCollector={(id, enabled) => { setCollectors((prev) => prev.map((c) => (c.id === id ? { ...c, enabled } : c))); notify(enabled ? '수집기를 재개했습니다.' : '수집기를 일시정지했습니다.'); }}
              onNavigateToConfig={() => navigateTo('log-collection')}
              notify={notify}
              onUpdateCollectorConfig={(cfg) => {
                const prev = collectors.find((c) => c.id === cfg.id);
                setCollectors((p) => {
                  const exists = p.some((c) => c.id === cfg.id);
                  return exists ? p.map((c) => (c.id === cfg.id ? cfg : c)) : [...p, cfg];
                });
                addAudit('INGESTION_PARSE_CONFIG', cfg.name, prev ? `${prev.fileFormat}` : '-', `${cfg.fileFormat} · ${cfg.parserPattern ?? ''}`);
              }}
            />
          ) : activeSection === 'analysis' ? (
            <ThreatAnalysisView
              events={platformEvents}
              attackType={analysisType}
              riskCtx={riskCtx}
              riskConfig={riskConfig}
              onOpenXai={setGlobalXaiId}
              onOpenDetection={openDetection}
            />
          ) : activeSection === 'xai' ? (
            <XaiListView
              events={platformEvents}
              riskCtx={riskCtx}
              onOpenXai={setGlobalXaiId}
              onOpenDetection={openDetection}
            />
          ) : activeSection === 'reports' ? (
            <ReportsView enriched={platformEvents} rawEvents={events} riskCtx={riskCtx} riskConfig={riskConfig} />
          ) : activeSection === 'settings' ? (
            <SettingsView
              events={platformEvents}
              riskConfig={riskConfig}
              onSaveRiskConfig={handleSaveRiskConfig}
              apiKeys={apiKeys}
              onAddKey={(key) => { setApiKeys((p) => [key, ...p]); addAudit('API_KEY_ISSUE', key.name, '-', key.maskedKey); }}
              onRevokeKey={(keyId) => { const k = apiKeys.find((x) => x.keyId === keyId); setApiKeys((p) => p.map((x) => (x.keyId === keyId ? { ...x, status: 'REVOKED' as const } : x))); if (k) addAudit('API_KEY_REVOKE', k.name, k.maskedKey, 'REVOKED'); notify('API 키를 폐기했습니다.'); }}
              users={appUsers}
              usersLoading={usersLoading}
              usersError={usersError}
              onInviteUser={async (input) => {
                if (DEMO_MODE || simulationActive) {
                  const u: AppUser = { userId: `u-${Date.now()}`, name: input.name, email: input.email, role: input.role, status: 'ACTIVE', failedLogins: 0, lastLoginAt: null, mustChangePassword: true };
                  setAppUsers((p) => [u, ...p]);
                  addAudit('USER_INVITE', u.email, '-', u.role);
                  notify(`${u.email} 님을 초대했습니다.`);
                  return;
                }
                const created = await secopsFetch<{ user: AppUser }>('/api/v1/users', { method: 'POST', body: JSON.stringify(input) });
                addAudit('USER_INVITE', created.user.email, '-', created.user.role);
                notify(`${created.user.email} 님을 초대했습니다. 초기 비밀번호를 본인에게 전달하세요 — 첫 로그인 시 본인 비밀번호 변경을 안내합니다.`);
                await loadAppUsers();
              }}
              onRoleChange={async (userId, role) => {
                const u = appUsers.find((x) => x.userId === userId);
                if (DEMO_MODE || simulationActive) {
                  setAppUsers((p) => p.map((x) => (x.userId === userId ? { ...x, role } : x)));
                  if (u) addAudit('ROLE_CHANGE', u.email, u.role, role);
                  return;
                }
                await secopsFetch(`/api/v1/users/${encodeURIComponent(userId)}/role`, { method: 'PATCH', body: JSON.stringify({ role }) });
                if (u) addAudit('ROLE_CHANGE', u.email, u.role, role);
                notify('역할을 변경했습니다. 다음 요청부터 즉시 반영됩니다.');
                await loadAppUsers();
              }}
              onResetPassword={async (userId, password) => {
                const u = appUsers.find((x) => x.userId === userId);
                if (DEMO_MODE || simulationActive) {
                  notify('데모/시뮬레이션 모드에서는 비밀번호 초기화를 지원하지 않습니다.');
                  return {};
                }
                const data = await secopsFetch<{ ok: boolean; generatedPassword?: string }>(
                  `/api/v1/users/${encodeURIComponent(userId)}/password`,
                  { method: 'POST', body: JSON.stringify(password ? { password } : {}) }
                );
                if (u) addAudit('USER_PASSWORD_RESET', u.email, '-', data.generatedPassword ? '서버 생성' : '관리자 지정');
                notify('비밀번호를 초기화했습니다. 모든 세션이 무효화되어 새 비밀번호로 재로그인해야 합니다.');
                await loadAppUsers();
                return data.generatedPassword ? { generatedPassword: data.generatedPassword } : {};
              }}
              onDeleteUser={async (userId) => {
                const u = appUsers.find((x) => x.userId === userId);
                if (DEMO_MODE || simulationActive) {
                  setAppUsers((p) => p.filter((x) => x.userId !== userId));
                  if (u) addAudit('USER_DELETE', u.email, u.role, '-');
                  notify('사용자를 삭제했습니다.');
                  return;
                }
                await secopsFetch(`/api/v1/users/${encodeURIComponent(userId)}`, { method: 'DELETE' });
                if (u) addAudit('USER_DELETE', u.email, u.role, '-');
                notify('사용자를 삭제했습니다. 계정과 세션이 함께 정리됩니다.');
                await loadAppUsers();
              }}
              onUnlockUser={(userId) => { const u = appUsers.find((x) => x.userId === userId); setAppUsers((p) => p.map((x) => (x.userId === userId ? { ...x, status: 'ACTIVE' as const, failedLogins: 0 } : x))); if (u) addAudit('USER_UNLOCK', u.email, 'LOCKED', 'ACTIVE'); notify('사용자 잠금을 해제했습니다.'); }}
              notification={notification}
              onSaveNotification={(cfg) => { setNotification(cfg); addAudit('NOTIFICATION_UPDATE', 'notification', '-', '저장됨(시크릿 마스킹)'); }}
              assets={visibleAssets}
              assetCriticality={assetCriticality}
              onSaveAssetCriticality={(map) => { addAudit('ASSET_CRITICALITY_UPDATE', 'asset_criticality', JSON.stringify(assetCriticality), JSON.stringify(map)); setAssetCriticality(map); notify('자산 중요도를 저장했습니다. Risk Score가 재계산됩니다.'); }}
              auditLogs={auditLogs}
              simulationAvailable={canSimulate}
              simulationActive={simulationActive}
              onToggleSimulation={handleToggleSimulation}
              notify={notify}
              notifyError={(msg) => setToast({ type: 'error', message: msg })}
            />
          ) : activeSection === 'navigator' && (
            <AttackNavigator
              techniques={techniques}
              events={navigatorEvents}
              batches={batches}
              threatModel={threatModel}
              onInferMapping={handleInferMapping}
              inferringId={inferringId}
              onNavigateToLogCollector={() => navigateTo('log-collection')}
              onNavigateToKnowledgeDb={() => navigateTo('data-labeling')}
              onOpenTechniqueAnalysis={(techniqueId) => navigateWithFilter('analysis', { techniqueId })}
              onOpenTechniqueKillchain={(techniqueId) => navigateWithFilter('killchain', { techniqueId })}
            />
          )}

          {activeSection === 'log-collection' && (
            <LogCollectionView
              collectors={collectors}
              batches={batches}
              events={events}
              onUpdateCollectors={setCollectors}
              onAddAnalyzedBatch={handleAddAnalyzedBatch}
              onNavigateToNavigator={() => navigateTo('navigator')}
              onNavigateToKillChain={() => navigateTo('detection')}
              onAnalysisStateChange={setIsAnalyzingLogs}
            />
          )}

          {activeSection === 'log-analysis' && (
            <LogAnalysisView
              events={navigatorEvents}
              assets={visibleAssets}
              labelOverrides={labelOverrides}
              onPromoteGold={handlePromoteGold}
              onNavigateToLabeling={() => navigateTo('data-labeling')}
              onOpenHeatmap={(techniqueId) => {
                // AttackNavigator는 sessionStorage의 highlightTechnique를 소비한다(XAI 드로어와 동일 패턴).
                sessionStorage.setItem('highlightTechnique', techniqueId);
                navigateTo('navigator');
              }}
              onSeedSampleEvents={DEMO_MODE ? handleSeedSampleEvents : undefined}
              engine={{
                saturationK: riskConfig.saturationK,
                halfLifeHours: riskConfig.halfLifeHours,
                baseScores: riskConfig.baseScores,
                assetCriticality,
              }}
            />
          )}

          {activeSection === 'data-labeling' && (
            <DataLabelingKBView
              events={navigatorEvents}
              assets={visibleAssets}
              labelOverrides={labelOverrides}
              kbRecords={kbRecords}
              onUpdateAssetWeight={handleUpdateAssetWeight}
              onSetLabel={handleSetLabel}
              onPromoteGold={handlePromoteGold}
              onPromoteGoldBatch={handlePromoteGoldBatch}
            />
          )}

          {activeSection === 'threat-model' && (
            <ThreatModelingView
              threatModel={threatModel}
              onModelGenerated={(result) => setThreatModel(result)}
              onNavigateToNavigator={() => navigateTo('navigator')}
              assets={visibleAssets}
              assetCriticality={assetCriticality}
              onUpdateAssetCriticality={updateAssetCriticality}
            />
          )}

          {activeSection === 'detection' && (
            <DetectionKillChainView
              events={navigatorEvents}
              batches={batches}
              killChains={platformKillChains}
              onAddAnalyzedBatch={handleAddAnalyzedBatch}
              onNavigateToNavigator={() => navigateTo('navigator')}
              onNavigateToLogConfig={() => navigateTo('log-collection')}
              onToggleSuppress={toggleSuppress}
            />
          )}

          {activeSection === 'ontology' && (
            <OntologyExplorer
              techniques={techniques}
              onInferMapping={handleInferMapping}
              inferringId={inferringId}
              onOpenDetectionFilter={(filter) => navigateWithFilter('analysis', filter)}
            />
          )}
          </Suspense>
          </SecOpsProvider>
        </main>

        <footer className="border-t border-slate-200 px-4 py-4 dark:border-slate-800 lg:px-6">
          <div className="mx-auto flex w-full max-w-[1440px] flex-wrap items-center justify-between gap-2 text-xs text-slate-500 dark:text-slate-400">
            <div className="space-y-0.5">
              <div className="font-medium text-slate-600 dark:text-slate-300">
                ThreatGraph SecOps — 공격자의 목표(ATT&amp;CK)와 약점(CAPEC·CWE)을 하나의 그래프로 연결합니다.
              </div>
              <div>© {new Date().getFullYear()} ThreatGraph SecOps. All rights reserved.</div>
            </div>
            <div className="flex items-center gap-3">
              <button
                type="button"
                onClick={openGuideModal}
                className="text-xs font-medium text-blue-600 hover:underline dark:text-blue-400"
              >
                사용법
              </button>
              <button
                type="button"
                onClick={openContactModal}
                className="text-xs font-medium text-blue-600 hover:underline dark:text-blue-400"
              >
                문의하기
              </button>
              <span className="font-mono text-xs text-slate-400 dark:text-slate-500">
                {/* [F10] 버전 표기는 데이터 메타데이터에서 파생 — 화면 버전과 데이터 버전 일치 */}
                {`ATT&CK v${ATTACK_CATALOG_META.catalogVersion} · CAPEC v3.9 · CWE · STIX ${ATTACK_CATALOG_META.specVersion}`}
              </span>
            </div>
          </div>
        </footer>
      </div>

      <ServiceGuideModal
        open={isGuideOpen}
        onClose={() => setIsGuideOpen(false)}
        onOpenContact={openContactModal}
      />

      <ContactInquiryModal
        open={isContactOpen}
        onClose={() => setIsContactOpen(false)}
      />

      {/* [Phase 1] SOAR 실행 승인 모달 — CopilotPanel Recommended Actions → 실행 게이트 */}
      <SoarApprovalModal
        recommendation={soarApproval}
        submitting={soarSubmitting}
        evidence={soarApprovalEvidence}
        onClose={() => {
          if (!soarSubmitting) {
            setSoarApproval(null);
            setSoarApprovalEvidence(null);
          }
        }}
        onConfirm={(note) => {
          void handleSoarConfirm(note);
        }}
      />

      <XaiEvidenceDrawer
        open={Boolean(globalXaiId && globalExplanation)}
        explanation={globalExplanation}
        onClose={() => setGlobalXaiId(null)}
        onOpenFullDetail={(id) => { setGlobalXaiId(null); openDetection(id); }}
        onLabelEvent={(id, label) => {
          handleDetectionOverride(id, { labelStatus: label });
          notify(label === 'GOLD' ? `${id}을 정탐(GOLD)으로 확정했습니다. Risk Score가 재계산됩니다.` : `${id}을 오탐(BENIGN)으로 처리했습니다. Risk Score에서 제외됩니다.`);
        }}
        onOpenHeatmap={(techniqueId) => {
          sessionStorage.setItem('highlightTechnique', techniqueId);
          setGlobalXaiId(null);
          navigateTo('navigator');
        }}
        onToggleSuppress={toggleSuppress}
        suppressed={Boolean(globalXaiId && detectionOverrides[globalXaiId]?.suppressed)}
        onCopyStix={handleCopyStix}
      />

      {/* [사용자 관리] 본인 비밀번호 변경 — 헤더 버튼 또는 초대 초기 비밀번호 안내(forced). */}
      <ChangePasswordModal
        open={changePwdOpen || mustChangePwd}
        forced={mustChangePwd}
        onClose={() => { setChangePwdOpen(false); setMustChangePwd(false); }}
        onDone={() => {
          setChangePwdOpen(false);
          setMustChangePwd(false);
          // 서버 훅이 플래그를 해제했으므로 세션을 다시 읽어 로컬 상태도 최신화한다.
          void import('./lib/authClient').then(({ fetchSession }) => fetchSession()).then((s) => { if (s) setSession(s); });
        }}
        notify={notify}
      />
    </div>
  );
}
