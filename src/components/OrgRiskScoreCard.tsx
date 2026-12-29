/**
 * 조직 위험도 지수(Risk Score) 카드.
 *
 * 위협 심각도 × AI 신뢰도 × 시간 감쇠 × 공격 집중도(Burst)를 반영한
 * 0~100점 정규화 지수와 등급(SAFE/CAUTION/WARNING/CRITICAL)을 표시한다.
 * 조회 기간(24시간/7일/전체) 전환 시 즉시 재계산되며, 새로고침 버튼으로
 * 현재 시각 기준 시간 감쇠를 다시 반영할 수 있다.
 */
import React, { useMemo, useState } from 'react';
import { RefreshCw } from 'lucide-react';
import type { EnrichedSecurityEvent } from '../types/security';
import {
  DEFAULT_SATURATION_K,
  RISK_LEVEL_META,
  computeOrgRiskScore,
  type OrgRiskScoreResult,
} from '../lib/riskScore';

interface OrgRiskScoreCardProps {
  events: EnrichedSecurityEvent[];
  /** 설정 탭에서 저장된 포화 상수 K (미지정 시 기본 120) */
  saturationK?: number;
  /** 명세 엔진 옵션 (S_attack·반감기·자산 클램프) — 지정 시 배지와 동일 엔진으로 산출 */
  engine?: {
    halfLifeHours?: number;
    baseScores?: Record<string, number>;
    assetClampMin?: number;
    assetClampMax?: number;
    assetCriticality?: Record<string, number>;
    excludedIds?: ReadonlySet<string>;
  };
  /** 산출 근거 드로어 열기 (지정 시에만 버튼 노출) */
  onExplain?: () => void;
  /**
   * [G2] 글로벌 기간 제어 — 지정 시 내부 상태를 무시하고 이 값을 사용한다.
   * App의 글로벌 바(24h/7d/전체, URL ?range= 동기화)가 단일 진실 공급원이 된다.
   */
  windowHours?: number | null;
  /** [G2] 기간 버튼/CTA 클릭 시 상위(글로벌 바)로 변경을 알린다. 미지정 시 내부 상태 사용. */
  onWindowHoursChange?: (hours: number | null) => void;
}

const WINDOWS: Array<{ label: string; hours: number | null }> = [
  { label: '24시간', hours: 24 },
  { label: '7일', hours: 168 },
  { label: '전체', hours: null },
];

function formatWindowLabel(result: OrgRiskScoreResult): string {
  if (result.windowHours === null) return '전체 기간';
  return result.windowHours >= 24 ? `최근 ${result.windowHours / 24}일` : `최근 ${result.windowHours}시간`;
}

export const OrgRiskScoreCard: React.FC<OrgRiskScoreCardProps> = ({
  events,
  saturationK,
  engine,
  onExplain,
  windowHours: controlledWindowHours,
  onWindowHoursChange,
}) => {
  const [internalWindowHours, setInternalWindowHours] = useState<number | null>(168);
  const [nowMs, setNowMs] = useState<number>(() => Date.now());

  // [G2] 글로벌 제어가 우선 — windowHours prop이 지정되면 내부 상태를 무시한다.
  const windowHours = controlledWindowHours !== undefined ? controlledWindowHours : internalWindowHours;
  const setWindowHours = (hours: number | null) => {
    if (onWindowHoursChange) {
      onWindowHoursChange(hours);
      return;
    }
    setInternalWindowHours(hours);
  };

  const result = useMemo(
    () =>
      computeOrgRiskScore(events, {
        now: new Date(nowMs),
        windowHours,
        saturationK: saturationK ?? DEFAULT_SATURATION_K,
        halfLifeHours: engine?.halfLifeHours,
        baseScores: engine?.baseScores,
        assetClampMin: engine?.assetClampMin,
        assetClampMax: engine?.assetClampMax,
        assetCriticality: engine?.assetCriticality,
        excludedIds: engine?.excludedIds,
      }),
    [events, windowHours, nowMs, saturationK, engine]
  );

  const levelMeta = RISK_LEVEL_META[result.level];

  return (
    <section className="rounded-lg border border-slate-200 bg-white p-4 dark:border-slate-800 dark:bg-slate-900">
      <div className="mb-3 flex flex-col gap-2 sm:flex-row sm:items-center sm:justify-between">
        <div>
          <h3 className="text-xs font-semibold text-slate-900 dark:text-slate-100">
            조직 위험도 지수 (Risk Score)
          </h3>
          <p className="text-xs text-slate-500 dark:text-slate-400">
            위협 심각도 × AI 신뢰도 × 시간 감쇠(반감기 6h) × 공격 집중도 · 0~100 정규화
          </p>
        </div>
        <div className="flex items-center gap-1.5">
          <div className="flex items-center rounded-lg border border-slate-200 p-0.5 dark:border-slate-700">
            {WINDOWS.map((window) => {
              const active = window.hours === windowHours;
              return (
                <button
                  key={window.label}
                  type="button"
                  onClick={() => setWindowHours(window.hours)}
                  className={`rounded-md px-2 py-1 text-xs font-semibold transition-colors ${
                    active
                      ? 'bg-blue-600 text-white'
                      : 'text-slate-500 hover:bg-slate-100 dark:text-slate-400 dark:hover:bg-slate-800'
                  }`}
                >
                  {window.label}
                </button>
              );
            })}
          </div>
          {onExplain && (
            <button
              type="button"
              onClick={onExplain}
              className="rounded-lg border border-blue-200 bg-blue-50 px-2.5 py-1 text-xs font-semibold text-blue-700 transition-colors hover:bg-blue-100 dark:border-blue-900 dark:bg-blue-950/40 dark:text-blue-300 dark:hover:bg-blue-950/70"
            >
              산출 근거 보기
            </button>
          )}
          <button
            type="button"
            onClick={() => setNowMs(Date.now())}
            aria-label="위험도 재계산"
            title="현재 시각 기준 재계산"
            className="rounded-lg border border-slate-200 p-1.5 text-slate-500 transition-colors hover:bg-slate-100 dark:border-slate-700 dark:text-slate-400 dark:hover:bg-slate-800"
          >
            <RefreshCw className="h-3.5 w-3.5" />
          </button>
        </div>
      </div>

      <div className="grid grid-cols-1 gap-4 lg:grid-cols-3">
        {/* 게이지 */}
        <div className="space-y-2 lg:col-span-2">
          <div className="flex items-end justify-between gap-3">
            <div className="flex items-baseline gap-2">
              <span
                className={`font-mono text-4xl font-semibold tabular-nums ${levelMeta.textClass}`}
              >
                {result.score.toFixed(1)}
              </span>
              <span className="text-xs text-slate-400 dark:text-slate-500">/ 100</span>
              <span
                className={`rounded border px-1.5 py-0.5 text-xs font-semibold ${levelMeta.badgeClass}`}
              >
                {levelMeta.labelKo} · {result.level}
              </span>
            </div>
            <span className="text-xs text-slate-500 dark:text-slate-400">
              {formatWindowLabel(result)} · {result.eventCount}건 반영
            </span>
          </div>

          <div className="relative h-2.5 overflow-hidden rounded-full bg-slate-100 dark:bg-slate-800">
            <div
              className={`h-full rounded-full transition-all ${levelMeta.barClass}`}
              style={{ width: `${Math.max(1, result.score)}%` }}
            />
            {[30, 60, 80].map((threshold) => (
              <div
                key={threshold}
                className="absolute top-0 h-full w-px bg-slate-300/80 dark:bg-slate-600"
                style={{ left: `${threshold}%` }}
                title={`${threshold}점 기준선`}
              />
            ))}
          </div>
          <div className="flex justify-between text-xs tabular-nums text-slate-400 dark:text-slate-500">
            <span>0 안전</span>
            <span>30 주의</span>
            <span>60 경계</span>
            <span>80 위험</span>
            <span>100</span>
          </div>

          <p className="text-xs text-slate-500 dark:text-slate-400">
            권장 대응: <span className="font-medium text-slate-700 dark:text-slate-300">{levelMeta.actionKo}</span>
          </p>
        </div>

        {/* 보조 지표 */}
        <div className="grid grid-cols-2 gap-2 lg:grid-cols-1">
          <div className="rounded-lg border border-slate-200 p-2.5 dark:border-slate-800">
            <div className="text-xs text-slate-500 dark:text-slate-400">공격 집중도 (Burst)</div>
            <div
              className="font-mono text-sm font-semibold tabular-nums text-slate-900 dark:text-slate-100"
              title={result.burstReasons.join('\n') || '집중도 보너스 없음'}
            >
              ×{result.burstMultiplier.toFixed(2)}
            </div>
            <div className="truncate text-xs text-slate-400 dark:text-slate-500">
              {result.burstReasons[0] ?? '보너스 없음'}
            </div>
          </div>
          <div className="rounded-lg border border-slate-200 p-2.5 dark:border-slate-800">
            <div className="text-xs text-slate-500 dark:text-slate-400">최다 공격 유형</div>
            <div className="truncate text-sm font-semibold text-slate-900 dark:text-slate-100">
              {result.topAttackType ?? '-'}
            </div>
            <div className="truncate text-xs text-slate-400 dark:text-slate-500">
              기여 합계 {result.topAttackScore.toFixed(1)}점
            </div>
          </div>
          <div className="rounded-lg border border-slate-200 p-2.5 dark:border-slate-800">
            <div className="text-xs text-slate-500 dark:text-slate-400">Raw Score (K={result.saturationK})</div>
            <div className="font-mono text-sm font-semibold tabular-nums text-slate-900 dark:text-slate-100">
              {result.adjustedRawScore.toFixed(1)}
            </div>
            <div className="truncate text-xs text-slate-400 dark:text-slate-500">
              포화 함수 100×(1-e^-R/K) 적용 전
            </div>
          </div>
        </div>
      </div>

      {result.eventCount === 0 && (
        <div className="mt-3 rounded-lg border border-slate-200 bg-slate-50 px-3 py-2 text-xs text-slate-500 dark:border-slate-800 dark:bg-slate-800/40 dark:text-slate-400">
          {result.totalEventCount > 0
            ? `${formatWindowLabel(result)}에 탐지된 이벤트가 없습니다. 전체 ${result.totalEventCount}건은 기간 필터 또는 시간 감쇠(반감기 6시간)로 반영에서 제외되었습니다.`
            : '선택한 기간에 탐지된 이벤트가 없습니다. 로그를 업로드하면 위험도가 자동 산출됩니다.'}
          {result.totalEventCount > 0 && (
            <button
              type="button"
              onClick={() => setWindowHours(null)}
              className="ml-2 rounded-md border border-blue-300 px-2 py-0.5 text-xs font-semibold text-blue-700 transition-colors hover:bg-blue-100 dark:border-blue-800 dark:text-blue-300 dark:hover:bg-blue-950/60"
            >
              전체 기간으로 보기
            </button>
          )}
        </div>
      )}
    </section>
  );
};
