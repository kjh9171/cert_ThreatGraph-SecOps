import React, { useMemo, useState } from 'react';
import {
  Ban,
  BrainCircuit,
  History,
  KeyRound,
  Network,
  RefreshCw,
  Send,
  ShieldCheck,
  Ticket,
} from 'lucide-react';
import type {
  EnrichedSecurityEvent,
  SoarAction,
  SoarExecutionRecord,
  SoarRequestRecord,
  TriageAlert,
  TriageEvidencePack,
} from '../types/security';
import type { OrgRiskScoreResult } from '../lib/riskScore';
import { RISK_LEVEL_META } from '../lib/riskScore';
import {
  answerCopilotQuestion,
  askCopilotRemote,
  deriveCopilotRecommendations,
  isActiveThreatEvent,
  type CopilotAnswer,
  type CopilotRecommendation,
} from '../lib/copilot';
import { SOAR_REQUEST_STATUS_LABEL, isSoarAction, soarActionLabel } from '../lib/soar';
import { Card } from './SecOpsShared';

/**
 * [Phase 1] AI Copilot 패널 (베타) — 대시보드 우측 사이드패널.
 *
 * 구성:
 * 1. 위협 요약 — 조직 Risk Score/활성 위협 수(현재 대시보드와 단일 소스 공유)
 * 2. Recommended Actions — 결정론적 규칙으로 파생된 SOAR 추천 체크리스트
 *    (admin/responder만 실행 가능 → 승인 모달 → POST /api/v1/soar/execute)
 * 3. 자동 트리아지 에이전트 — [P0] 인제스트 시 서버가 생성한 읽기 전용 요약/추천
 *    표시(GET /api/v1/triage/alerts). [P1] 추천 조치별 원클릭 승인 버튼 + 증거 팩
 *    (ATT&CK 매핑·유사 이벤트·판정 근거) 펼침 표시. 실행 권한은 여전히 없고,
 *    승인은 기존 승인 모달(서버 approved+requireRole 게이트)을 통과해야 한다.
 * 4. Q&A — [Phase 2] 서버 LLM 대화형(/api/v1/copilot/ask, 루프백 전용·근거 인용
 *    가드)을 먼저 시도하고, 도달 불가/가드 폐기 시 결정론적 규칙 Q&A로 폴백한다
 *    (데이터 외 추측 금지 원칙 유지). 답변 출처(source)를 함께 표기한다.
 * 5. 최근 SOAR 실행 이력 — 감사 로그 재사용 기록의 표시 계층
 *
 * SOAR 실커넥터(방화벽/클라우드 반영)는 자격증명 확보 후 후속 확장이다.
 */

const ACTION_ICON: Record<SoarAction, React.FC<{ className?: string }>> = {
  block_ip: Ban,
  isolate_subnet: Network,
  revoke_credentials: KeyRound,
  notify_telegram: Send,
  create_ticket: Ticket,
};

const SEVERITY_DOT_CLASS: Record<CopilotRecommendation['severity'], string> = {
  high: 'bg-rose-500',
  medium: 'bg-amber-500',
  low: 'bg-slate-400',
};

const EXAMPLE_QUESTIONS = [
  '현재 위험도는?',
  '가장 위험한 IP는?',
  '공격 유형 TOP은?',
  '먼저 무엇을 해야 하나?',
  'SOAR 실행 이력 알려줘',
];

/** ISO 시각 → 상대 시간 ("방금 전" / "5분 전" / "3시간 전" / "2일 전") */
function formatRelativeTime(iso: string): string {
  const ts = Date.parse(iso);
  if (!Number.isFinite(ts)) return iso;
  const diffMin = Math.floor((Date.now() - ts) / 60_000);
  if (diffMin < 1) return '방금 전';
  if (diffMin < 60) return `${diffMin}분 전`;
  const diffHour = Math.floor(diffMin / 60);
  if (diffHour < 24) return `${diffHour}시간 전`;
  return `${Math.floor(diffHour / 24)}일 전`;
}

/**
 * [P1] 트리아지 추천 조치 → SOAR 승인 모달 입력(CopilotRecommendation) 변환.
 * action이 서버 허용목록(SOAR_ACTIONS)에 없으면 null — 승인 버튼도 함께 비활성된다.
 * 서버가 다시 검증하지만, 클라이언트에서도 계약 위반 값을 모달로 보내지 않는다.
 */
function toTriageRecommendation(
  alert: TriageAlert,
  rec: { action: string; target: string; rationale: string },
  index: number
): CopilotRecommendation | null {
  if (!isSoarAction(rec.action)) return null;
  return {
    id: `triage:${alert.id}:${index}`,
    action: rec.action,
    target: rec.target,
    rationaleKo: rec.rationale,
    evidenceEventIds: alert.eventIds.slice(0, 5),
    severity: alert.criticalCount > 0 ? 'high' : 'medium',
  };
}

interface Props {
  /** 플랫폼 이벤트(강화됨) — 대시보드와 동일 소스 */
  events: EnrichedSecurityEvent[];
  /** 조직 Risk Score — 대시보드/글로벌 기간 필터와 동일 소스 */
  org: OrgRiskScoreResult;
  /** 최근 SOAR 실행 이력(감사 로그 파생) */
  executions: SoarExecutionRecord[];
  /** [P0 트리아지 에이전트] 읽기 전용 자동 트리아지 이력(최신순) */
  triageAlerts: TriageAlert[];
  /** [통합 파이프라인] 이중 승인(4-eyes) 대기열 — App이 fetchSoarRequests로 주입 */
  soarRequests?: SoarRequestRecord[];
  /** 현재 세션 사용자 ID — 4-eyes 프론트 게이트(L1 승인자는 L2 버튼 비활성) */
  currentUserId?: string;
  /** L1(1차) 승인 권한 — analyst/admin/responder */
  canApproveL1?: boolean;
  /** L2(2차) 승인 권한 — admin/responder */
  canApproveL2?: boolean;
  /** 이중 승인 대기열 작업 — App이 API 호출 + 대기열 갱신을 처리 */
  onApproveL1?: (request: SoarRequestRecord) => void;
  onApproveL2?: (request: SoarRequestRecord) => void;
  onReject?: (request: SoarRequestRecord) => void;
  /** 이력 로딩 중 — 스켈레톤 표시 */
  loading: boolean;
  /** 관리자 여부 — false면 실행 버튼 비활성(서버 requireRole('admin') 1차 방어선) */
  isAdmin: boolean;
  /** [P1] evidence: 트리아지 추천 출처일 때만 증거 팩 — 승인 모달에 동봉된다 */
  onExecuteRecommendation: (recommendation: CopilotRecommendation, evidence?: TriageEvidencePack | null) => void;
  onRefresh: () => void;
  /** 메뉴 간 organic 이동 — 킬체인 관제/위협 상세 분석 */
  onNavigate: (section: 'detection' | 'analysis') => void;
}

export const CopilotPanel: React.FC<Props> = ({
  events,
  org,
  executions,
  triageAlerts,
  soarRequests = [],
  currentUserId = '',
  canApproveL1 = false,
  canApproveL2 = false,
  onApproveL1,
  onApproveL2,
  onReject,
  loading,
  isAdmin,
  onExecuteRecommendation,
  onRefresh,
  onNavigate,
}) => {
  const [question, setQuestion] = useState('');
  const [answer, setAnswer] = useState<CopilotAnswer | null>(null);
  const [askedAt, setAskedAt] = useState(0);
  const [asking, setAsking] = useState(false);
  // [P1] 트리아지 알림별 증거 팩 펼침 상태(alert.id 키)
  const [evidenceOpenIds, setEvidenceOpenIds] = useState<Record<string, boolean>>({});

  const activeEvents = useMemo(() => events.filter(isActiveThreatEvent), [events]);
  const recommendations = useMemo(
    () => deriveCopilotRecommendations({ events, org, recentExecutions: executions }),
    [events, org, executions]
  );
  const levelMeta = RISK_LEVEL_META[org.level];
  const last24hCount = useMemo(() => {
    const dayAgo = Date.now() - 24 * 3_600_000;
    return activeEvents.filter((event) => {
      const ts = Date.parse(event.timestamp);
      return Number.isFinite(ts) && ts >= dayAgo;
    }).length;
  }, [activeEvents]);

  // [Phase 2] LLM 대화형 우선 시도 → 실패/가드 폐기 시 결정론적 규칙 엔진 폴백.
  const handleAsk = async (raw: string) => {
    const trimmed = raw.trim();
    if (trimmed.length === 0 || asking) return;
    setAsking(true);
    try {
      const remote = await askCopilotRemote(trimmed, {
        events,
        org,
        recentExecutions: executions,
      });
      if (remote !== null) {
        setAnswer({
          question: trimmed,
          answerKo: remote.answer,
          eventIds: remote.citations,
          source: 'llm',
        });
      } else {
        const result = answerCopilotQuestion(trimmed, {
          events,
          org,
          recentExecutions: executions,
        });
        setAnswer(result ? { ...result, source: 'deterministic' } : null);
      }
    } finally {
      setAskedAt(Date.now());
      setAsking(false);
    }
  };

  return (
    <Card
      title="AI Copilot"
      desc="베타 · LLM 대화형(로컬) + 결정론 폴백"
      right={
        <button
          type="button"
          onClick={onRefresh}
          aria-label="Copilot 데이터 새로고침"
          className="rounded p-1 text-slate-400 hover:bg-slate-100 hover:text-slate-700 dark:hover:bg-slate-800 dark:hover:text-slate-200"
        >
          <RefreshCw className="h-3.5 w-3.5" />
        </button>
      }
    >
      <div className="space-y-4">
        {/* 1) 위협 요약 — 대시보드와 단일 소스(OrgRiskScoreResult) 공유 */}
        <section aria-label="위협 요약" className="rounded-lg border border-slate-200 bg-slate-50/60 p-3 dark:border-slate-800 dark:bg-slate-950/40">
          <div className="flex items-center gap-2">
            <BrainCircuit className="h-4 w-4 shrink-0 text-blue-600 dark:text-blue-400" />
            <h3 className="text-xs font-semibold text-slate-900 dark:text-slate-100">위협 요약</h3>
          </div>
          <div className="mt-2 grid grid-cols-2 gap-2">
            <div>
              <div className="text-[10px] uppercase tracking-wide text-slate-400 dark:text-slate-500">조직 Risk Score</div>
              <div className="mt-0.5 flex items-baseline gap-1.5">
                <span className="font-mono text-lg font-semibold tabular-nums text-slate-900 dark:text-slate-100">
                  {org.score}
                </span>
                <span className={`rounded-full border px-1.5 py-px text-[10px] font-semibold ${levelMeta.badgeClass}`}>
                  {levelMeta.labelKo}
                </span>
              </div>
            </div>
            <div>
              <div className="text-[10px] uppercase tracking-wide text-slate-400 dark:text-slate-500">활성 위협</div>
              <div className="mt-0.5 font-mono text-lg font-semibold tabular-nums text-slate-900 dark:text-slate-100">
                {activeEvents.length}
                <span className="ml-1 text-[10px] font-normal text-slate-400 dark:text-slate-500">
                  24h {last24hCount}건
                </span>
              </div>
            </div>
          </div>
          {org.topAttackType && (
            <p className="mt-2 text-[11px] text-slate-500 dark:text-slate-400">
              최다 공격 유형: <span className="font-semibold text-slate-700 dark:text-slate-300">{org.topAttackType}</span>
              {org.topAttackScore > 0 && ` · ${Math.round(org.topAttackScore)}점`}
            </p>
          )}
        </section>

        {/* 2) Recommended Actions — 결정론적 파생 + 승인 실행 게이트 */}
        <section aria-label="권장 대응 조치">
          <div className="mb-1.5 flex items-center justify-between">
            <h3 className="text-xs font-semibold text-slate-900 dark:text-slate-100">
              Recommended Actions
              <span className="ml-1.5 rounded-full bg-blue-50 px-1.5 py-px text-[10px] font-semibold text-blue-700 dark:bg-blue-950/50 dark:text-blue-300">
                {recommendations.length}
              </span>
            </h3>
            {!isAdmin && (
              <span className="text-[10px] text-slate-400 dark:text-slate-500">관리자/responder 승인 필요</span>
            )}
          </div>
          {recommendations.length === 0 ? (
            <p className="rounded-lg border border-dashed border-slate-300 px-3 py-4 text-center text-[11px] text-slate-400 dark:border-slate-700 dark:text-slate-500">
              현재 조건에서 즉시 실행할 추천 조치가 없습니다.
            </p>
          ) : (
            <ul className="space-y-1.5">
              {recommendations.map((rec) => {
                const Icon = ACTION_ICON[rec.action];
                return (
                  <li
                    key={rec.id}
                    className="rounded-lg border border-slate-200 p-2.5 dark:border-slate-800"
                  >
                    <div className="flex items-start justify-between gap-2">
                      <div className="flex min-w-0 items-start gap-2">
                        <span
                          className={`mt-1 h-1.5 w-1.5 shrink-0 rounded-full ${SEVERITY_DOT_CLASS[rec.severity]}`}
                          aria-hidden="true"
                        />
                        <div className="min-w-0">
                          <div className="flex items-center gap-1.5">
                            <Icon className="h-3 w-3 shrink-0 text-slate-500 dark:text-slate-400" />
                            <span className="text-[11px] font-semibold text-slate-900 dark:text-slate-100">
                              {soarActionLabel(rec.action)}
                            </span>
                          </div>
                          <div className="mt-0.5 break-all font-mono text-[10px] text-slate-500 dark:text-slate-400">
                            {rec.target}
                          </div>
                          <p className="mt-1 text-[10px] leading-relaxed text-slate-400 dark:text-slate-500">
                            {rec.rationaleKo}
                          </p>
                        </div>
                      </div>
                      <button
                        type="button"
                        onClick={() => onExecuteRecommendation(rec)}
                        disabled={!isAdmin}
                        title={isAdmin ? '실행 승인 모달 열기' : 'SOAR 실행에는 관리자 또는 responder 권한이 필요합니다'}
                        className="shrink-0 rounded-md bg-blue-600 px-2 py-1 text-[10px] font-semibold text-white hover:bg-blue-700 disabled:cursor-not-allowed disabled:bg-slate-200 disabled:text-slate-400 dark:disabled:bg-slate-800 dark:disabled:text-slate-600"
                      >
                        실행
                      </button>
                    </div>
                  </li>
                );
              })}
            </ul>
          )}
        </section>

        {/* [통합 파이프라인] 2b) SOAR 이중 승인(4-eyes) 대기열 — 요청 생성 후 대기 상태 표시 */}
        {soarRequests.length > 0 && (
          <section aria-label="SOAR 이중 승인 대기열">
            <div className="mb-1.5 flex items-center gap-2">
              <ShieldCheck className="h-4 w-4 shrink-0 text-emerald-600 dark:text-emerald-400" />
              <h3 className="text-xs font-semibold text-slate-900 dark:text-slate-100">SOAR 이중 승인 대기열</h3>
              <span className="rounded-full border border-emerald-200 bg-emerald-50 px-1.5 py-px text-[9px] font-semibold text-emerald-700 dark:border-emerald-900/60 dark:bg-emerald-950/40 dark:text-emerald-300">
                4-eyes
              </span>
            </div>
            <ul className="space-y-1.5">
              {soarRequests.map((request) => {
                const isPendingL1 = request.status === 'PENDING_L1';
                const isPendingL2 = request.status === 'PENDING_L2';
                // [보안·4-eyes] 프론트 게이트 — L1 승인자 본인은 L2 버튼 비활성(서버가 재강제).
                const isSelfL1Approver =
                  isPendingL2 && Boolean(currentUserId) && request.firstApproverId === currentUserId;
                return (
                  <li
                    key={request.requestId}
                    className="rounded-lg border border-slate-200 bg-white p-2.5 dark:border-slate-800 dark:bg-slate-950"
                  >
                    <div className="flex items-center gap-1.5">
                      <span
                        className={`rounded-full border px-1.5 py-px text-[9px] font-semibold ${
                          request.status === 'PENDING_L1'
                            ? 'border-amber-200 bg-amber-50 text-amber-700 dark:border-amber-900/60 dark:bg-amber-950/40 dark:text-amber-300'
                            : request.status === 'PENDING_L2'
                              ? 'border-blue-200 bg-blue-50 text-blue-700 dark:border-blue-900/60 dark:bg-blue-950/40 dark:text-blue-300'
                              : request.status === 'EXECUTED'
                                ? 'border-emerald-200 bg-emerald-50 text-emerald-700 dark:border-emerald-900/60 dark:bg-emerald-950/40 dark:text-emerald-300'
                                : 'border-slate-200 bg-slate-50 text-slate-500 dark:border-slate-700 dark:bg-slate-900 dark:text-slate-400'
                        }`}
                      >
                        {SOAR_REQUEST_STATUS_LABEL[request.status]}
                      </span>
                      <span className="text-[9px] text-slate-400 dark:text-slate-500">
                        {formatRelativeTime(request.updatedAt)} · v{request.version}
                      </span>
                    </div>
                    <div className="mt-1 flex items-center gap-1.5 text-[10px]">
                      <span className="rounded bg-slate-100 px-1 py-px font-semibold text-slate-700 dark:bg-slate-800 dark:text-slate-300">
                        {soarActionLabel(request.action)}
                      </span>
                      <span className="truncate font-mono text-slate-500 dark:text-slate-400" title={request.target}>
                        → {request.target}
                      </span>
                    </div>
                    <p className="mt-0.5 text-[9px] text-slate-400 dark:text-slate-500">
                      요청 {request.createdBy} · {request.detectionId ? `탐지 ${request.detectionId}` : '수동 제안'}
                      {isPendingL2 && request.firstApproverEmail
                        ? ` · L1: ${request.firstApproverEmail}`
                        : ''}
                    </p>
                    {(isPendingL1 || isPendingL2) && (onApproveL1 || onApproveL2 || onReject) && (
                      <div className="mt-1.5 flex flex-wrap items-center gap-1">
                        {isPendingL1 && canApproveL1 && onApproveL1 && (
                          <button
                            type="button"
                            onClick={() => onApproveL1(request)}
                            className="rounded-md bg-blue-600 px-2 py-1 text-[10px] font-semibold text-white hover:bg-blue-700"
                          >
                            1차 승인
                          </button>
                        )}
                        {isPendingL2 && canApproveL2 && onApproveL2 && (
                          <button
                            type="button"
                            onClick={() => onApproveL2(request)}
                            disabled={isSelfL1Approver}
                            title={
                              isSelfL1Approver
                                ? '이중 승인(4-eyes): 2차 승인자는 1차 승인자와 동일인일 수 없습니다'
                                : undefined
                            }
                            className="rounded-md bg-emerald-600 px-2 py-1 text-[10px] font-semibold text-white hover:bg-emerald-700 disabled:cursor-not-allowed disabled:bg-slate-200 disabled:text-slate-400 dark:disabled:bg-slate-800 dark:disabled:text-slate-600"
                          >
                            2차 승인
                          </button>
                        )}
                        {isPendingL2 && canApproveL2 && isSelfL1Approver && (
                          <span className="text-[9px] text-amber-600 dark:text-amber-400">
                            L1 승인자 본인 — 4-eyes 위반으로 L2 승인 불가
                          </span>
                        )}
                        {canApproveL1 && onReject && (
                          <button
                            type="button"
                            onClick={() => onReject(request)}
                            className="rounded-md border border-slate-300 px-2 py-1 text-[10px] font-semibold text-slate-600 hover:bg-slate-50 dark:border-slate-700 dark:text-slate-400 dark:hover:bg-slate-900"
                          >
                            반려
                          </button>
                        )}
                      </div>
                    )}
                  </li>
                );
              })}
            </ul>
          </section>
        )}

        {/* 3) 자동 트리아지 에이전트 — [P0] 읽기 전용 요약/추천 + [P1] 원클릭 승인·증거 팩 */}
        <section aria-label="자동 트리아지">
          <div className="mb-1.5 flex items-center justify-between">
            <h3 className="text-xs font-semibold text-slate-900 dark:text-slate-100">자동 트리아지 에이전트</h3>
            <span className="rounded-full border border-slate-200 px-1.5 py-px text-[9px] text-slate-400 dark:border-slate-700 dark:text-slate-500">
              휴먼 승인
            </span>
          </div>
          {triageAlerts.length === 0 ? (
            <p className="rounded-lg border border-dashed border-slate-200 p-2.5 text-[10px] leading-relaxed text-slate-400 dark:border-slate-700 dark:text-slate-500">
              자동 트리아지 이력이 없습니다. CRITICAL/WARNING 이벤트가 인제스트되면 에이전트가 요약을 생성합니다.
            </p>
          ) : (
            <ul className="space-y-1.5">
              {triageAlerts.map((alert) => {
                const evidenceOpen = evidenceOpenIds[alert.id] === true;
                return (
                  <li
                    key={alert.id}
                    className="rounded-lg border border-slate-200 bg-white p-2.5 dark:border-slate-800 dark:bg-slate-950"
                  >
                    <div className="flex items-center gap-1.5">
                      <span
                        className={`rounded-full border px-1.5 py-px text-[9px] font-semibold ${
                          alert.source === 'llm'
                            ? 'border-blue-200 bg-blue-50 text-blue-700 dark:border-blue-900/60 dark:bg-blue-950/40 dark:text-blue-300'
                            : 'border-slate-200 bg-slate-50 text-slate-500 dark:border-slate-700 dark:bg-slate-900 dark:text-slate-400'
                        }`}
                      >
                        {alert.source === 'llm' ? 'LLM 요약' : '결정론적 요약'}
                      </span>
                      <span className="text-[9px] text-slate-400 dark:text-slate-500">
                        {formatRelativeTime(alert.createdAt)} · CRITICAL {alert.criticalCount} / WARNING {alert.warningCount}
                      </span>
                    </div>
                    <p className="mt-1 whitespace-pre-wrap text-[11px] leading-relaxed text-slate-700 dark:text-slate-300">
                      {alert.summary}
                    </p>

                    {/* [P1] 추천 조치별 원클릭 승인 — 승인 모달(서버 게이트)을 경유한다 */}
                    {alert.recommendedActions.length > 0 && (
                      <div className="mt-1.5 space-y-1">
                        {alert.recommendedActions.map((rec, index) => {
                          const recommendation = toTriageRecommendation(alert, rec, index);
                          return (
                            <div key={`${alert.id}-${index}`} className="flex items-center justify-between gap-1.5">
                              <span
                                title={rec.rationale}
                                className="min-w-0 truncate rounded-full border border-amber-200 bg-amber-50 px-1.5 py-px font-mono text-[9px] text-amber-700 dark:border-amber-900/60 dark:bg-amber-950/40 dark:text-amber-400"
                              >
                                {rec.action} → {rec.target}
                              </span>
                              <button
                                type="button"
                                onClick={() => {
                                  if (recommendation) onExecuteRecommendation(recommendation, alert.evidence ?? null);
                                }}
                                disabled={!isAdmin || recommendation === null}
                                title={
                                  !isAdmin
                                    ? 'SOAR 실행 승인에는 관리자 또는 responder 권한이 필요합니다'
                                    : recommendation === null
                                      ? '허용목록에 없는 액션은 승인할 수 없습니다'
                                      : '증거 팩과 함께 승인 모달 열기'
                                }
                                className="shrink-0 rounded-md bg-blue-600 px-2 py-1 text-[10px] font-semibold text-white hover:bg-blue-700 disabled:cursor-not-allowed disabled:bg-slate-200 disabled:text-slate-400 dark:disabled:bg-slate-800 dark:disabled:text-slate-600"
                              >
                                승인
                              </button>
                            </div>
                          );
                        })}
                      </div>
                    )}

                    {/* [P1] 증거 팩 펼침 — ATT&CK 매핑·유사 이벤트·판정 근거 */}
                    {alert.evidence && (
                      <div className="mt-1.5">
                        <button
                          type="button"
                          onClick={() =>
                            setEvidenceOpenIds((prev) => ({ ...prev, [alert.id]: !evidenceOpen }))
                          }
                          aria-expanded={evidenceOpen}
                          className="text-[10px] font-semibold text-blue-600 hover:text-blue-700 dark:text-blue-400"
                        >
                          {evidenceOpen ? '증거 팩 접기 ▴' : '증거 팩 펼치기 ▾'}
                          <span className="ml-1 font-normal text-slate-400 dark:text-slate-500">
                            (ATT&amp;CK {alert.evidence.attackMapping.length} · 유사 {alert.evidence.similarEventCount}건)
                          </span>
                        </button>
                        {evidenceOpen && (
                          <div className="mt-1 space-y-1.5 rounded-lg border border-slate-200 bg-slate-50/60 p-2 dark:border-slate-800 dark:bg-slate-950/40">
                            {alert.evidence.attackMapping.length > 0 && (
                              <div>
                                <p className="text-[9px] font-semibold uppercase tracking-wide text-slate-400 dark:text-slate-500">
                                  ATT&amp;CK 매핑
                                </p>
                                {alert.evidence.attackMapping.map((mapping) => (
                                  <p
                                    key={mapping.attackId}
                                    className="mt-0.5 text-[10px] leading-relaxed text-slate-600 dark:text-slate-400"
                                  >
                                    <span className="font-mono font-semibold">{mapping.attackId}</span>
                                    {mapping.techniqueName ? ` · ${mapping.techniqueName}` : ' · (카탈로그 미등록)'}
                                    {mapping.tacticNames.length > 0 && ` · ${mapping.tacticNames.join(', ')}`}
                                    {mapping.deprecatedOrRevoked && (
                                      <span className="ml-1 font-semibold text-rose-600 dark:text-rose-400">
                                        (폐기/취소 — 수동 확인 필요)
                                      </span>
                                    )}
                                    <span className="ml-1 text-slate-400 dark:text-slate-500">· {mapping.eventCount}회</span>
                                  </p>
                                ))}
                              </div>
                            )}
                            <div>
                              <p className="text-[9px] font-semibold uppercase tracking-wide text-slate-400 dark:text-slate-500">
                                유사 이벤트 {alert.evidence.similarEventCount}건
                                {alert.evidence.similarEvents.length < alert.evidence.similarEventCount &&
                                  ` (최근 ${alert.evidence.similarEvents.length}건 표시)`}
                              </p>
                              {alert.evidence.similarEvents.map((similar) => (
                                <p
                                  key={similar.eventId}
                                  className="mt-0.5 truncate font-mono text-[9px] text-slate-500 dark:text-slate-400"
                                >
                                  {similar.eventId} · {similar.sourceIp || 'IP 미상'} · {similar.attackId}
                                </p>
                              ))}
                            </div>
                            {alert.evidence.reasoning.map((item, index) => (
                              <div key={`${item.action}:${item.target}-${index}`}>
                                <p className="text-[9px] font-semibold uppercase tracking-wide text-slate-400 dark:text-slate-500">
                                  판정 근거 — {item.action} → {item.target}
                                </p>
                                <ol className="mt-0.5 list-decimal space-y-0.5 pl-4">
                                  {item.steps.map((step, stepIndex) => (
                                    <li
                                      key={`${item.action}-${stepIndex}`}
                                      className="text-[9px] leading-relaxed text-slate-500 dark:text-slate-400"
                                    >
                                      {step}
                                    </li>
                                  ))}
                                </ol>
                              </div>
                            ))}
                          </div>
                        )}
                      </div>
                    )}

                    <p className="mt-1 text-[9px] text-slate-400 dark:text-slate-500">
                      승인 시에도 실행 기록은 감사 로그에 영구 보존되며, 서버 승인 게이트(approved + 역할 검증)를 통과해야 합니다.
                    </p>
                  </li>
                );
              })}
            </ul>
          )}
        </section>

        {/* 4) 결정론적 Q&A — 키워드 규칙, 데이터 외 추측 금지 */}
        <section aria-label="Copilot 질문">
          <h3 className="mb-1.5 text-xs font-semibold text-slate-900 dark:text-slate-100">질문하기</h3>
          <div className="mb-1.5 flex flex-wrap gap-1">
            {EXAMPLE_QUESTIONS.map((example) => (
              <button
                key={example}
                type="button"
                onClick={() => {
                  setQuestion(example);
                  handleAsk(example);
                }}
                className="rounded-full border border-slate-200 px-2 py-0.5 text-[10px] text-slate-500 hover:border-blue-300 hover:text-blue-700 dark:border-slate-700 dark:text-slate-400 dark:hover:border-blue-700 dark:hover:text-blue-300"
              >
                {example}
              </button>
            ))}
          </div>
          <form
            className="flex items-center gap-1.5"
            onSubmit={(event) => {
              event.preventDefault();
              handleAsk(question);
            }}
          >
            <input
              type="text"
              value={question}
              onChange={(event) => setQuestion(event.target.value)}
              placeholder="예: 현재 위험도는?"
              aria-label="Copilot에게 질문"
              className="min-w-0 flex-1 rounded-lg border border-slate-300 bg-white px-2.5 py-1.5 text-xs text-slate-900 placeholder:text-slate-400 focus:border-blue-500 focus:outline-none focus:ring-1 focus:ring-blue-500 dark:border-slate-700 dark:bg-slate-950 dark:text-slate-100"
            />
            <button
              type="submit"
              disabled={question.trim().length === 0 || asking}
              aria-label="질문 전송"
              className="shrink-0 rounded-lg bg-blue-600 p-1.5 text-white hover:bg-blue-700 disabled:cursor-not-allowed disabled:opacity-50"
            >
              <Send className="h-3.5 w-3.5" />
            </button>
          </form>
          {asking && (
            <p className="mt-1.5 text-[10px] text-slate-400 dark:text-slate-500" aria-busy="true">
              답변 생성 중… (로컬 LLM에 연결하는 중입니다)
            </p>
          )}
          {answer && (
            <div className="mt-2 rounded-lg border border-blue-200 bg-blue-50/60 p-2.5 dark:border-blue-900/60 dark:bg-blue-950/30">
              <p className="text-[10px] font-semibold text-blue-700 dark:text-blue-300">Q. {answer.question}</p>
              <p className="mt-0.5 text-[9px] text-slate-400 dark:text-slate-500">
                출처:{' '}
                {answer.source === 'llm'
                  ? 'LLM 대화형 (근거 인용 가드 통과)'
                  : '결정론적 규칙 엔진 (LLM 폴백)'}
              </p>
              {answer.answerKo.split('\n').map((line, index) => (
                <p key={`${askedAt}-${index}`} className="mt-1 whitespace-pre-wrap text-[11px] leading-relaxed text-slate-700 dark:text-slate-300">
                  {line}
                </p>
              ))}
              {answer.eventIds.length > 0 && (
                <p className="mt-1.5 font-mono text-[9px] text-slate-400 dark:text-slate-500">
                  근거: {answer.eventIds.join(', ')}
                </p>
              )}
            </div>
          )}
          {answer === null && question.trim().length > 0 && (
            <p className="mt-1.5 text-[10px] text-slate-400 dark:text-slate-500">질문을 전송하면 답변이 여기에 표시됩니다.</p>
          )}
        </section>

        {/* 5) 최근 SOAR 실행 이력 — 감사 로그 재사용 기록의 표시 계층 */}
        <section aria-label="최근 SOAR 실행 이력">
          <div className="mb-1.5 flex items-center justify-between">
            <h3 className="flex items-center gap-1.5 text-xs font-semibold text-slate-900 dark:text-slate-100">
              <History className="h-3.5 w-3.5 text-slate-400" />
              최근 실행 이력
            </h3>
            <button
              type="button"
              onClick={() => onNavigate('detection')}
              className="text-[10px] font-semibold text-blue-600 hover:text-blue-700 dark:text-blue-400"
            >
              킬체인 관제 →
            </button>
          </div>
          {loading ? (
            <div className="space-y-1.5" aria-busy="true">
              <div className="h-9 animate-pulse rounded-lg bg-slate-200/70 dark:bg-slate-800" />
              <div className="h-9 animate-pulse rounded-lg bg-slate-200/70 dark:bg-slate-800" />
            </div>
          ) : executions.length === 0 ? (
            <p className="rounded-lg border border-dashed border-slate-300 px-3 py-3 text-center text-[11px] text-slate-400 dark:border-slate-700 dark:text-slate-500">
              실행 이력이 없습니다. Recommended Actions에서 승인 실행해 보세요.
            </p>
          ) : (
            <ul className="space-y-1.5">
              {executions.slice(0, 5).map((record) => (
                <li key={record.executionId} className="rounded-lg border border-slate-200 p-2 dark:border-slate-800">
                  <div className="flex items-center justify-between gap-2">
                    <span className="truncate text-[11px] font-semibold text-slate-900 dark:text-slate-100">
                      {soarActionLabel(record.action)}
                    </span>
                    <span className="flex shrink-0 items-center gap-1">
                      <span
                        className={`rounded-full px-1.5 py-px text-[9px] font-semibold ${
                          record.status === 'executed'
                            ? 'bg-emerald-50 text-emerald-700 dark:bg-emerald-950/40 dark:text-emerald-300'
                            : 'bg-rose-50 text-rose-700 dark:bg-rose-950/40 dark:text-rose-300'
                        }`}
                      >
                        {record.status === 'executed' ? '실행 완료' : '실패'}
                      </span>
                      <span
                        className={`rounded-full px-1.5 py-px text-[9px] font-semibold ${
                          record.connectorStatus === 'sent'
                            ? 'bg-emerald-50 text-emerald-700 dark:bg-emerald-950/40 dark:text-emerald-300'
                            : record.connectorStatus === 'failed'
                              ? 'bg-rose-50 text-rose-700 dark:bg-rose-950/40 dark:text-rose-300'
                              : 'bg-slate-100 text-slate-500 dark:bg-slate-800 dark:text-slate-400'
                        }`}
                        title={
                          record.connectorStatus === 'pending'
                            ? '외부 커넥터 연동 대기(Phase 2)'
                            : undefined
                        }
                      >
                        {record.connectorStatus === 'sent'
                          ? '전송됨'
                          : record.connectorStatus === 'failed'
                            ? '전송 실패'
                            : '연동 대기'}
                      </span>
                    </span>
                  </div>
                  <div className="mt-0.5 truncate font-mono text-[10px] text-slate-500 dark:text-slate-400">
                    {record.target}
                  </div>
                  <div className="mt-0.5 flex items-center justify-between text-[9px] text-slate-400 dark:text-slate-500">
                    <span className="truncate">{record.approvedBy}</span>
                    <span className="shrink-0">{formatRelativeTime(record.executedAt)}</span>
                  </div>
                </li>
              ))}
            </ul>
          )}
        </section>

        {/* 5) 메뉴 간 유기적 연결 — 인사이트/대응 메뉴로 즉시 이동 */}
        <div className="flex items-center gap-1.5 border-t border-slate-200 pt-3 dark:border-slate-800">
          <button
            type="button"
            onClick={() => onNavigate('analysis')}
            className="flex-1 rounded-lg border border-slate-200 px-2 py-1.5 text-[10px] font-semibold text-slate-600 hover:border-blue-300 hover:text-blue-700 dark:border-slate-700 dark:text-slate-300"
          >
            위협 인사이트 분석 →
          </button>
          <button
            type="button"
            onClick={() => onNavigate('detection')}
            className="flex-1 rounded-lg border border-slate-200 px-2 py-1.5 text-[10px] font-semibold text-slate-600 hover:border-blue-300 hover:text-blue-700 dark:border-slate-700 dark:text-slate-300"
          >
            킬체인 탐지 관제 →
          </button>
        </div>
      </div>
    </Card>
  );
};