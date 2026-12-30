import React from 'react';
import { ArrowRight, Database, LayoutDashboard, RefreshCw, ScanSearch, ShieldAlert, UploadCloud, Activity } from 'lucide-react';
import type { PipelineStageId, PipelineStatusResponse } from '../types/security';
import { Skeleton } from './SecOpsShared';

/**
 * [Phase 1] 6단계 데이터 흐름 파이프라인 상태 바.
 *
 * [SIEM/EDR 로그] → [API] → [저장] → [Dashboard ↔ AI Copilot] → [위협 인사이트] → [SOAR 승인 실행]
 *
 * - 각 스테이지는 해당 메뉴로 이동하는 버튼이다(클릭 → 유기적 연동 네비게이션).
 * - 상태 데이터는 GET /api/v1/pipeline/status(데모 모드에서는 로컬 합성)에서 온다.
 * - ok(활동 중)/idle(관찰 대기)/degraded(저하) 3단계 상태 표시등으로 표기한다.
 */

/** 파이프라인 스테이지 → 메뉴 섹션 매핑(해시 라우팅의 ActiveSection 부분집합) */
export type PipelineStageSection =
  | 'ingestion' // SIEM/EDR 로그 → 수집 현황
  | 'log-collection' // API → 로그 수집 설정
  | 'settings' // 저장 → 설정 및 관리(보존정책/스토어)
  | 'dashboard' // Dashboard ↔ AI Copilot → 통합 대시보드
  | 'analysis' // 위협 인사이트 → 위협 상세 분석
  | 'detection'; // SOAR 플레이북 승인 실행 → 킬체인 탐지 관제

const STAGE_ORDER: readonly PipelineStageId[] = [
  'ingest',
  'api',
  'storage',
  'visualize',
  'insight',
  'response',
];

interface StageMeta {
  label: string;
  step: string;
  icon: React.FC<{ className?: string }>;
  section: PipelineStageSection;
}

const STAGE_META: Record<PipelineStageId, StageMeta> = {
  ingest: { label: 'SIEM/EDR 로그', step: '01', icon: UploadCloud, section: 'ingestion' },
  api: { label: 'API', step: '02', icon: Activity, section: 'log-collection' },
  storage: { label: '저장', step: '03', icon: Database, section: 'settings' },
  visualize: { label: '대시보드 ↔ Copilot', step: '04', icon: LayoutDashboard, section: 'dashboard' },
  insight: { label: '위협 인사이트', step: '05', icon: ScanSearch, section: 'analysis' },
  response: { label: 'SOAR 승인 실행', step: '06', icon: ShieldAlert, section: 'detection' },
};

const HEALTH_DOT_CLASS: Record<'ok' | 'idle' | 'degraded', string> = {
  ok: 'bg-emerald-500',
  idle: 'bg-slate-300 dark:bg-slate-600',
  degraded: 'bg-amber-500',
};

const HEALTH_LABEL: Record<'ok' | 'idle' | 'degraded', string> = {
  ok: '활동 중',
  idle: '관찰 대기',
  degraded: '저하',
};

interface Props {
  /** 서버 파이프라인 상태 — null이면 로딩 스켈레톤을 표시 */
  status: PipelineStatusResponse | null;
  onRefresh: () => void;
  onNavigateStage: (section: PipelineStageSection) => void;
}

export const PipelineStatusBar: React.FC<Props> = ({ status, onRefresh, onNavigateStage }) => {
  const stageMap = new Map(
    (status?.stages ?? []).map((stage) => [stage.id, stage] as const)
  );

  const renderCard = (id: PipelineStageId) => {
    const meta = STAGE_META[id];
    const stage = stageMap.get(id);
    const health = stage?.health ?? 'idle';
    const Icon = meta.icon;
    return (
      <button
        type="button"
        onClick={() => onNavigateStage(meta.section)}
        aria-label={`${meta.step} ${meta.label} — ${HEALTH_LABEL[health]}. ${meta.section} 메뉴로 이동`}
        className="group min-w-[164px] flex-1 rounded-lg border border-slate-200 bg-white p-2.5 text-left transition-colors hover:border-blue-300 hover:bg-blue-50/40 focus:outline-none focus-visible:ring-2 focus-visible:ring-blue-500 dark:border-slate-800 dark:bg-slate-900 dark:hover:border-blue-700 dark:hover:bg-blue-950/30"
      >
        <div className="flex items-center justify-between gap-1">
          <span className="font-mono text-[10px] font-semibold text-slate-400 dark:text-slate-500">
            {meta.step}
          </span>
          <span
            className={`h-2 w-2 shrink-0 rounded-full ${HEALTH_DOT_CLASS[health]}`}
            aria-hidden="true"
          />
        </div>
        <div className="mt-1.5 flex items-center gap-1.5">
          <Icon className="h-3.5 w-3.5 shrink-0 text-slate-500 dark:text-slate-400" />
          <span className="truncate text-xs font-semibold text-slate-900 dark:text-slate-100">
            {meta.label}
          </span>
        </div>
        <p className="mt-1 line-clamp-2 min-h-[2rem] text-[11px] leading-tight text-slate-500 dark:text-slate-400">
          {stage?.detail ?? '상태 조회 중…'}
        </p>
        {stage?.metric !== undefined && (
          <div className="mt-1 font-mono text-[11px] font-semibold tabular-nums text-blue-700 dark:text-blue-400">
            {stage.metric.toLocaleString('ko-KR')}
          </div>
        )}
        {/* [통합 파이프라인] 라이브 카운트 뱃지 — 인시던트(05 위협 인사이트)·이중 승인 대기(06 SOAR) */}
        {id === 'insight' && status?.incidents && status.incidents.total > 0 && (
          <div className="mt-1 flex flex-wrap items-center gap-1">
            <span
              className="rounded-full border border-rose-200 bg-rose-50 px-1.5 py-px text-[9px] font-semibold text-rose-700 dark:border-rose-900/60 dark:bg-rose-950/40 dark:text-rose-300"
              title={`킬체인 승격 인시던트 ${status.incidents.total}건(24h ${status.incidents.last24h}건)`}
            >
              인시던트 {status.incidents.total}
            </span>
          </div>
        )}
        {id === 'response' && status?.soarApprovals && (status.soarApprovals.pendingL1 > 0 || status.soarApprovals.pendingL2 > 0) && (
          <div className="mt-1 flex flex-wrap items-center gap-1">
            {status.soarApprovals.pendingL1 > 0 && (
              <span
                className="rounded-full border border-amber-200 bg-amber-50 px-1.5 py-px text-[9px] font-semibold text-amber-700 dark:border-amber-900/60 dark:bg-amber-950/40 dark:text-amber-300"
                title="1차(L1) 승인 대기"
              >
                L1 대기 {status.soarApprovals.pendingL1}
              </span>
            )}
            {status.soarApprovals.pendingL2 > 0 && (
              <span
                className="rounded-full border border-blue-200 bg-blue-50 px-1.5 py-px text-[9px] font-semibold text-blue-700 dark:border-blue-900/60 dark:bg-blue-950/40 dark:text-blue-300"
                title="2차(L2) 승인 대기 — 4-eyes"
              >
                L2 대기 {status.soarApprovals.pendingL2}
              </span>
            )}
          </div>
        )}
      </button>
    );
  };

  return (
    <section
      aria-label="6단계 데이터 흐름 파이프라인 상태"
      className="rounded-lg border border-slate-200 bg-white p-3 dark:border-slate-800 dark:bg-slate-900"
    >
      <div className="mb-2 flex items-center justify-between gap-2">
        <div className="flex min-w-0 items-center gap-2">
          <h2 className="shrink-0 text-xs font-semibold text-slate-900 dark:text-slate-100">
            데이터 흐름 파이프라인
          </h2>
          <span className="hidden truncate text-[11px] text-slate-400 dark:text-slate-500 md:inline">
            로그 → API → 저장 → 대시보드 ↔ Copilot → 인사이트 → SOAR
          </span>
        </div>
        <button
          type="button"
          onClick={onRefresh}
          aria-label="파이프라인 상태 새로고침"
          className="shrink-0 rounded p-1 text-slate-400 hover:bg-slate-100 hover:text-slate-700 dark:hover:bg-slate-800 dark:hover:text-slate-200"
        >
          <RefreshCw className="h-3.5 w-3.5" />
        </button>
      </div>
      {status === null ? (
        <div className="flex items-stretch gap-1 overflow-x-auto pb-1" aria-busy="true">
          {STAGE_ORDER.map((id, index) => (
            <React.Fragment key={id}>
              <Skeleton className="h-[104px] min-w-[164px] flex-1" />
              {index < STAGE_ORDER.length - 1 && (
                <div className="flex items-center text-slate-300 dark:text-slate-600" aria-hidden="true">
                  <ArrowRight className="h-4 w-4 shrink-0" />
                </div>
              )}
            </React.Fragment>
          ))}
        </div>
      ) : (
        <ol className="flex items-stretch gap-1 overflow-x-auto pb-1">
          {STAGE_ORDER.map((id, index) => (
            <li key={id} className="flex items-stretch gap-1">
              {renderCard(id)}
              {index < STAGE_ORDER.length - 1 && (
                <div
                  className="flex items-center text-slate-300 dark:text-slate-600"
                  aria-hidden="true"
                >
                  <ArrowRight className="h-4 w-4 shrink-0" />
                </div>
              )}
            </li>
          ))}
        </ol>
      )}
    </section>
  );
};