// [G7] 서버(server/app.ts v1 API)에서도 reachable하다 — Vercel 서버리스 ESM
// 해석 요건상 상대 import는 .ts 확장을 명시해야 한다(P6 감사 테스트 참조).
import { ATTACK_TECHNIQUES, CAPEC_PATTERNS } from '../data/knowledgeBase.ts';
import type {
  AnalyzedEvent,
  AssetConfig,
  EnrichedSecurityEvent,
  LabelStatus,
} from '../types/security.ts';
import { maskSensitive } from './kbEngine.ts';
import { ASSET_CRITICALITY_MAX, ASSET_CRITICALITY_MIN } from './validation.ts';

const KNOWN_PORTS = new Set([22, 53, 80, 389, 443, 445, 3000, 5432, 6443, 8080, 8443, 10250]);

/**
 * [Flake 수정·강화] ISO-8601 타임스탬프 패턴(소수초·타임존 포함) — 포트 추론 전에 rawLog에서
 * 제거한다. 기존 `:(\d{2,5})\b`는 `T12:22:35`의 분 값을 `:22` 포트(KNOWN_PORTS 오탐)로
 * 캡처해 v1-detections 계약 테스트가 벽시계 시각(:03/:32)에 따라 실패했다(2026-12-30 CI).
 */
const ISO_TIMESTAMP_RE = /\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?/gi;

/**
 * host:port 패턴 — 캡처 값이 `:`+숫자로 이어지면(HH:MM:SS 시간 3요소, RFC3164
 * 'Dec 30 12:22:35' 등) 숫자 6자리 이상이면 포트로 보지 않는다. 시간이 포트 오인식
 * 되는 경로를 구조적으로 차단한다(진짜 `10.0.0.5:443` 패턴은 공백/줄끝에서 계속 매칭).
 */
const HOST_PORT_RE = /:(\d{2,5})(?!\d|:\d)\b/;

const FALLBACK_ASSET: AssetConfig = {
  assetId: 'asset-unknown',
  name: '미등록 자산',
  tier: 'Internal Service',
  criticalityWeight: 1,
  ports: [443],
  techStack: [],
  ownerTeam: 'Unassigned',
};

/** [P0] 출발지 IP가 비어 있는 이벤트의 표시 문자열 — 전 화면 srcIp 렌더링 통일. */
export const UNKNOWN_SRC_IP_LABEL = 'Unknown (미식별)';

/** 빈/공백 srcIp를 `Unknown (미식별)`로 정규화한다. */
export function displaySrcIp(value: string | null | undefined): string {
  const trimmed = value?.trim();
  return trimmed ? trimmed : UNKNOWN_SRC_IP_LABEL;
}

export function deriveLabelStatus(event: AnalyzedEvent): LabelStatus {
  if (event.suppressedAsNoise) return 'BENIGN';
  // [F04 수정] 분류 근거가 없는 이벤트(attackId/tacticId가 UNKNOWN)는
  // PENDING/AI_PRELABELED로 승격하지 않고 UNKNOWN 검토 큐로 보낸다.
  // UNKNOWN은 위험도 점수·킬체인에서 제외되지만 검토 목록에는 노출된다.
  if (event.attackId === 'UNKNOWN' || event.tacticId === 'UNKNOWN' || !event.tacticId) {
    return 'UNKNOWN';
  }
  if (event.confidence >= 95) return 'AI_PRELABELED';
  return 'PENDING';
}

export function attackTypeOf(event: AnalyzedEvent): string {
  const capec = CAPEC_PATTERNS.find((pattern) => pattern.id === event.capecId);
  if (capec) return capec.nameKo;
  const technique = ATTACK_TECHNIQUES.find((item) => item.id === event.attackId);
  return technique?.nameKo ?? '미분류';
}

export function inferDstPort(event: AnalyzedEvent, asset: AssetConfig): number {
  // ISO 타임스탬프를 먼저 제거한 뒤 포트 추론 — 시간 성분이 포트에 오인식되는 것을 차단한다.
  const logForPort = event.rawLog.replace(ISO_TIMESTAMP_RE, ' ');
  const explicit = logForPort.match(HOST_PORT_RE);
  if (explicit) {
    const port = Number(explicit[1]);
    if (KNOWN_PORTS.has(port)) return port;
  }
  if (/ssh|auditd|failed password/i.test(event.rawLog)) return 22;
  if (/postgres|pgaudit|getsecretvalue|rds/i.test(event.rawLog)) return 5432;
  if (/k8s|kubernetes|pod|nsenter/i.test(event.rawLog)) return 6443;
  if (/http:\/\//i.test(event.rawLog)) return 8080;
  if (/https|waf|nginx|webhook/i.test(event.rawLog)) return 443;
  return asset.ports[0] ?? 443;
}

export function toEnrichedEvent(
  event: AnalyzedEvent,
  assets: AssetConfig[],
  labelOverrides: Record<string, LabelStatus>
): EnrichedSecurityEvent {
  const asset = assets.find((item) => item.assetId === event.assetId) ?? assets[0] ?? FALLBACK_ASSET;
  // [P0] 전역 상수(0.8~1.5)로 클램프 — 기존 1~2 클램프는 0.8 시드 가중치를
  // 1로 밀어 올려 데이터 무결성을 훼손하던 버그를 수정한다.
  const assetWeight = Math.max(
    ASSET_CRITICALITY_MIN,
    Math.min(ASSET_CRITICALITY_MAX, asset.criticalityWeight)
  );
  return {
    id: event.id,
    timestamp: event.timestamp,
    sourceType: event.sourceType,
    srcIp: displaySrcIp(event.sourceIp),
    dstAsset: asset,
    dstPort: inferDstPort(event, asset),
    attackType: attackTypeOf(event),
    attackId: event.attackId,
    tacticId: event.tacticId,
    capecId: event.capecId,
    cweId: event.cweId,
    // [통합 파이프라인] user.name passthrough — 5단계 공격 체인의 userName 노드.
    userName: event.userName,
    labelStatus: labelOverrides[event.id] ?? deriveLabelStatus(event),
    confidence: event.confidence,
    baseSeverity: event.baseSeverityScore,
    assetWeight,
    riskScore: Number((event.baseSeverityScore * assetWeight).toFixed(1)),
    rawLogMasked: maskSensitive(event.rawLog),
    reasoningKo: event.reasoningKo,
    // [Ingest Pipeline] 하이브리드 탐지 메타데이터 passthrough(웹훅 인제스트 이벤트 전용).
    // 시드/기존 수집 이벤트는 서버가 이 필드를 주입하지 않으므로 undefined로 남는다.
    format: event.format,
    parseStatus: event.parseStatus,
    templateId: event.templateId,
    templatePattern: event.templatePattern,
    ruleScore: event.ruleScore,
    anomalyScore: event.anomalyScore,
    combinedScore: event.combinedScore,
    threatLevel: event.threatLevel,
    matchedRules: event.matchedRules,
    anomalyReasons: event.anomalyReasons,
    llmReview: event.llmReview,
  };
}

export function enrichEvents(
  events: AnalyzedEvent[],
  assets: AssetConfig[],
  labelOverrides: Record<string, LabelStatus>
): EnrichedSecurityEvent[] {
  return events.map((event) => toEnrichedEvent(event, assets, labelOverrides));
}

export function severityLabel(risk: number): { label: string; className: string } {
  if (risk >= 12) {
    return {
      label: 'CRITICAL',
      className: 'bg-red-50 text-red-700 border-red-200 dark:bg-red-950/40 dark:text-red-300 dark:border-red-800',
    };
  }
  if (risk >= 8) {
    return {
      label: 'HIGH',
      className: 'bg-orange-50 text-orange-700 border-orange-200 dark:bg-orange-950/40 dark:text-orange-300 dark:border-orange-800',
    };
  }
  if (risk >= 5) {
    return {
      label: 'MEDIUM',
      className: 'bg-amber-50 text-amber-700 border-amber-200 dark:bg-amber-950/40 dark:text-amber-300 dark:border-amber-800',
    };
  }
  return {
    label: 'LOW',
    className: 'bg-slate-100 text-slate-600 border-slate-200 dark:bg-slate-800 dark:text-slate-300 dark:border-slate-700',
  };
}

export function labelBadgeClass(status: LabelStatus): string {
  switch (status) {
    case 'GOLD':
      return 'bg-emerald-50 text-emerald-700 border-emerald-200 dark:bg-emerald-950/40 dark:text-emerald-300 dark:border-emerald-800';
    case 'AI_PRELABELED':
      return 'bg-blue-50 text-blue-700 border-blue-200 dark:bg-blue-950/40 dark:text-blue-300 dark:border-blue-800';
    case 'BENIGN':
      return 'bg-slate-100 text-slate-600 border-slate-200 dark:bg-slate-800 dark:text-slate-300 dark:border-slate-700';
    // [F04] UNKNOWN(근거 없음) — 주황 계열로 "검토 필요"를 시각적으로 구분한다.
    case 'UNKNOWN':
      return 'bg-purple-50 text-purple-700 border-purple-200 dark:bg-purple-950/40 dark:text-purple-300 dark:border-purple-800';
    default:
      return 'bg-amber-50 text-amber-700 border-amber-200 dark:bg-amber-950/40 dark:text-amber-300 dark:border-amber-800';
  }
}

export function formatTimestamp(value: string): string {
  const date = new Date(value);
  if (Number.isNaN(date.getTime())) return value;
  return date.toISOString().slice(5, 16).replace('T', ' ');
}
