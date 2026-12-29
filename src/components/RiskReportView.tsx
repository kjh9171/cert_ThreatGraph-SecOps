/**
 * 조직 보안 위험 평가 리포트 (PDF 출력).
 *
 * 의존성 없는 인쇄 기반 방식: 리포트 전체를 `#secops-risk-report` 컨테이너에
 * 렌더링하고, `index.css`의 `@media print` 규칙으로 해당 영역만 인쇄되게 한
 * 뒤 브라우저 인쇄 대화상자의 "PDF로 저장"을 안내한다.
 *
 * 리포트 내부는 다크 모드와 무관하게 항상 라이트 테마로 고정하여
 * PDF 산출물 가독성을 보장한다.
 */
import React, { useMemo } from 'react';
import { createPortal } from 'react-dom';
import { Printer, X } from 'lucide-react';
import type { AnalyzedEvent, EnrichedSecurityEvent } from '../types/security';
import {
  DEFAULT_SATURATION_K,
  RISK_LEVEL_META,
  computeEventRisk,
  computeOrgRiskScore,
  type RiskLevel,
} from '../lib/riskScore';
import { buildRiskExplanation } from '../lib/riskExplainer';
import { computeKillChains, SIGMA_RULES } from '../data/knowledgeBase';
import { formatTimestamp } from '../lib/eventEnrichment';

const REPORT_WINDOW_HOURS = 168; // 최근 7일

/** 인쇄(라이트 고정) 전용 등급 스타일 — dark: variant를 쓰지 않는다. */
const LEVEL_PRINT_STYLE: Record<RiskLevel, { text: string; bar: string; badge: string }> = {
  SAFE: {
    text: 'text-emerald-700',
    bar: 'bg-emerald-500',
    badge: 'border-emerald-300 bg-emerald-50 text-emerald-700',
  },
  CAUTION: {
    text: 'text-amber-700',
    bar: 'bg-amber-500',
    badge: 'border-amber-300 bg-amber-50 text-amber-700',
  },
  WARNING: {
    text: 'text-orange-700',
    bar: 'bg-orange-500',
    badge: 'border-orange-300 bg-orange-50 text-orange-700',
  },
  CRITICAL: {
    text: 'text-red-700',
    bar: 'bg-red-500',
    badge: 'border-red-300 bg-red-50 text-red-700',
  },
};

export interface ReportEngineOption {
  saturationK?: number;
  halfLifeHours?: number;
  baseScores?: Record<string, number>;
  assetCriticality?: Record<string, number>;
}

interface RiskReportViewProps {
  open: boolean;
  enriched: EnrichedSecurityEvent[];
  rawEvents: AnalyzedEvent[];
  onClose: () => void;
  /** 명세 엔진 설정 — 지정 시 리포트 페이지·대시보드와 동일한 산출 */
  engine?: ReportEngineOption;
}

export const RiskReportView: React.FC<RiskReportViewProps> = ({
  open,
  enriched,
  rawEvents,
  onClose,
  engine,
}) => {
  // [F10] 리포트 기간에 실제 매칭된 Sigma 규칙 목록 — 규칙 출처(저작자·라이선스·
  // 원본 저장소)를 보고서에 표시하기 위해 이벤트의 sigmaRuleId로 역조회한다.
  const usedSigmaRules = useMemo(() => {
    const usedIds = new Set(
      rawEvents.map((event) => event.sigmaRuleId).filter((id): id is string => Boolean(id))
    );
    return SIGMA_RULES.filter((rule) => usedIds.has(rule.id));
  }, [rawEvents]);

  const report = useMemo(() => {
    if (!open) return null;
    const now = new Date();
    const specOptions = engine
      ? {
          halfLifeHours: engine.halfLifeHours,
          baseScores: engine.baseScores,
          // assetClampMin/Max는 riskScore.ts 전역 상수(0.8~1.5)가 기본값으로 적용된다.
          assetCriticality: engine.assetCriticality,
        }
      : undefined;
    const risk = computeOrgRiskScore(enriched, {
      now,
      windowHours: REPORT_WINDOW_HOURS,
      saturationK: engine?.saturationK ?? DEFAULT_SATURATION_K,
      halfLifeHours: engine?.halfLifeHours,
      baseScores: engine?.baseScores,
      assetCriticality: engine?.assetCriticality,
    });

    const inWindow = enriched.filter((event) => {
      const time = new Date(event.timestamp).getTime();
      if (Number.isNaN(time)) return false;
      return now.getTime() - time <= REPORT_WINDOW_HOURS * 3_600_000;
    });

    const typeAgg = new Map<string, { count: number; score: number }>();
    const ipAgg = new Map<string, { count: number; score: number; asset: string }>();
    const assetAgg = new Map<
      string,
      { name: string; tier: string; weight: number; count: number; score: number }
    >();
    const scored: Array<{ event: EnrichedSecurityEvent; score: number }> = [];

    for (const event of inWindow) {
      const score = computeEventRisk(event, now, specOptions).eventScore;
      scored.push({ event, score });

      const type = event.attackType || '미분류';
      const typeBucket = typeAgg.get(type) ?? { count: 0, score: 0 };
      typeBucket.count += 1;
      typeBucket.score += score;
      typeAgg.set(type, typeBucket);

      const ipBucket = ipAgg.get(event.srcIp) ?? { count: 0, score: 0, asset: event.dstAsset.name };
      ipBucket.count += 1;
      ipBucket.score += score;
      ipAgg.set(event.srcIp, ipBucket);

      const assetKey = event.dstAsset.assetId;
      const assetBucket = assetAgg.get(assetKey) ?? {
        name: event.dstAsset.name,
        tier: event.dstAsset.tier,
        weight: event.assetWeight,
        count: 0,
        score: 0,
      };
      assetBucket.count += 1;
      assetBucket.score += score;
      assetAgg.set(assetKey, assetBucket);
    }

    const topEvents = scored
      .sort((a, b) => b.score - a.score)
      .slice(0, 5)
      .map(({ event, score }) => ({ event, score, explanation: buildRiskExplanation(event, now, specOptions) }));

    return {
      now,
      risk,
      types: Array.from(typeAgg.entries())
        .map(([type, bucket]) => ({ type, ...bucket }))
        .sort((a, b) => b.score - a.score)
        .slice(0, 6),
      ips: Array.from(ipAgg.entries())
        .map(([ip, bucket]) => ({ ip, ...bucket }))
        .sort((a, b) => b.score - a.score)
        .slice(0, 5),
      assets: Array.from(assetAgg.values())
        .sort((a, b) => b.score - a.score)
        .slice(0, 5),
      topEvents,
      killChains: computeKillChains(rawEvents).slice(0, 3),
    };
  }, [open, enriched, rawEvents, engine]);

  if (!open || !report) return null;

  const { risk, now } = report;
  const levelMeta = RISK_LEVEL_META[risk.level];
  const printStyle = LEVEL_PRINT_STYLE[risk.level];
  const maxTypeScore = Math.max(0.01, ...report.types.map((row) => row.score));
  const generatedLabel = `${now.toISOString().slice(0, 10)} ${now.toISOString().slice(11, 16)} UTC`;

  // body 포털로 렌더링: 인쇄 시 index.css가 `body > *:not(.report-overlay)`를
  // display:none 처리하여 리포트 외 영역(빈 페이지 포함)을 완전히 제거한다.
  return createPortal(
    <div className="report-overlay fixed inset-0 z-50 overflow-y-auto bg-slate-200/80 p-4 dark:bg-slate-950/80 print:overflow-visible print:bg-white print:p-0">
      {/* 인쇄 툴바 — 인쇄 시에는 index.css의 가시성 규칙으로 자동 제외 */}
      <div className="sticky top-0 z-10 mx-auto mb-3 flex max-w-3xl items-center justify-between gap-2 print:hidden">
        <span className="text-xs font-semibold text-slate-600 dark:text-slate-300">
          리포트 미리보기 — 인쇄 대화상자에서 &quot;PDF로 저장&quot;을 선택하세요
        </span>
        <div className="flex items-center gap-2">
          <button
            type="button"
            onClick={() => window.print()}
            className="inline-flex items-center gap-1.5 rounded-lg bg-blue-600 px-3 py-1.5 text-xs font-semibold text-white hover:bg-blue-700"
          >
            <Printer className="h-3.5 w-3.5" />
            인쇄 / PDF 저장
          </button>
          <button
            type="button"
            onClick={onClose}
            aria-label="리포트 닫기"
            className="rounded-lg border border-slate-300 bg-white p-1.5 text-slate-600 hover:bg-slate-50 dark:border-slate-700 dark:bg-slate-900 dark:text-slate-300"
          >
            <X className="h-4 w-4" />
          </button>
        </div>
      </div>

      <article
        id="secops-risk-report"
        className="mx-auto max-w-3xl rounded-lg bg-white p-8 text-slate-900 shadow-xl print:max-w-none print:rounded-none print:p-0 print:shadow-none"
      >
        {/* 헤더 */}
        <header className="mb-6 border-b-2 border-slate-900 pb-4">
          <div className="flex items-start justify-between gap-4">
            <div>
              <h1 className="text-xl font-bold tracking-tight">조직 보안 위험 평가 리포트</h1>
              <p className="mt-1 text-xs text-slate-600">
                ThreatGraph SecOps · Risk Score Engine (심각도 × AI 신뢰도 × 시간 감쇠 × 공격 집중도)
              </p>
            </div>
            <div className="shrink-0 text-right text-xs leading-relaxed text-slate-600">
              <div> generated: {generatedLabel}</div>
              <div>분석 기간: 최근 7일 (반감기 6h 감쇠 적용)</div>
              <div className="font-semibold text-slate-800">대분류: 사내 기밀</div>
            </div>
          </div>
        </header>

        {/* executive summary */}
        <section className="mb-6 break-inside-avoid">
          <h2 className="mb-2 text-sm font-bold">1. Executive Summary</h2>
          <div className="flex items-center gap-5 rounded-lg border border-slate-300 p-4">
            <div>
              <div className={`font-mono text-5xl font-bold tabular-nums ${printStyle.text}`}>
                {risk.score.toFixed(1)}
              </div>
              <div className="text-xs text-slate-500">/ 100</div>
            </div>
            <div className="flex-1 space-y-1.5">
              <span
                className={`inline-block rounded border px-2 py-0.5 text-xs font-bold ${printStyle.badge}`}
              >
                {levelMeta.labelKo} · {risk.level}
              </span>
              <div className="h-2 overflow-hidden rounded-full bg-slate-200">
                <div
                  className={`h-full rounded-full ${printStyle.bar}`}
                  style={{ width: `${Math.max(1, risk.score)}%` }}
                />
              </div>
              <p className="text-xs leading-relaxed text-slate-700">
                권장 대응: <span className="font-semibold">{levelMeta.actionKo}</span>
                {risk.burstReasons.length > 0 && (
                  <> · 집중 공격 감지: {risk.burstReasons.join('; ')}</>
                )}
              </p>
            </div>
          </div>
          <div className="mt-3 grid grid-cols-4 gap-2 text-center">
            {[
              { label: '기간 내 이벤트', value: `${risk.eventCount}건` },
              { label: '전체 수집 이벤트', value: `${risk.totalEventCount}건` },
              { label: '공격 집중도', value: `×${risk.burstMultiplier.toFixed(2)}` },
              { label: 'Raw Score', value: risk.adjustedRawScore.toFixed(1) },
            ].map((metric) => (
              <div key={metric.label} className="rounded border border-slate-300 p-2">
                <div className="font-mono text-sm font-bold tabular-nums">{metric.value}</div>
                <div className="text-xs text-slate-500">{metric.label}</div>
              </div>
            ))}
          </div>
        </section>

        {/* 공격 유형 분포 */}
        <section className="mb-6 break-inside-avoid">
          <h2 className="mb-2 text-sm font-bold">2. 공격 유형 분포 (기여도 기준 상위)</h2>
          {report.types.length === 0 ? (
            <p className="text-xs text-slate-500">기간 내 탐지된 공격 유형이 없습니다.</p>
          ) : (
            <table className="w-full text-left text-xs">
              <thead>
                <tr className="border-b border-slate-300 text-slate-500">
                  <th className="py-1 pr-2 font-semibold">공격 유형</th>
                  <th className="py-1 pr-2 text-right font-semibold">건수</th>
                  <th className="py-1 pr-2 text-right font-semibold">기여 합계</th>
                  <th className="w-2/5 py-1 font-semibold">비중</th>
                </tr>
              </thead>
              <tbody>
                {report.types.map((row) => (
                  <tr key={row.type} className="border-b border-slate-200">
                    <td className="py-1.5 pr-2 font-medium">{row.type}</td>
                    <td className="py-1.5 pr-2 text-right font-mono tabular-nums">{row.count}</td>
                    <td className="py-1.5 pr-2 text-right font-mono tabular-nums">
                      {row.score.toFixed(1)}
                    </td>
                    <td className="py-1.5">
                      <div className="h-1.5 overflow-hidden rounded-full bg-slate-200">
                        <div
                          className="h-full rounded-full bg-slate-700"
                          style={{ width: `${(row.score / maxTypeScore) * 100}%` }}
                        />
                      </div>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}
        </section>

        {/* 주요 공격원 / 영향 자산 */}
        <section className="mb-6 grid grid-cols-2 gap-4 break-inside-avoid">
          <div>
            <h2 className="mb-2 text-sm font-bold">3. 주요 공격원 (Top 5)</h2>
            <table className="w-full text-left text-xs">
              <thead>
                <tr className="border-b border-slate-300 text-slate-500">
                  <th className="py-1 pr-2 font-semibold">출발지 IP</th>
                  <th className="py-1 pr-2 text-right font-semibold">건수</th>
                  <th className="py-1 text-right font-semibold">기여</th>
                </tr>
              </thead>
              <tbody>
                {report.ips.map((row) => (
                  <tr key={row.ip} className="border-b border-slate-200">
                    <td className="py-1.5 pr-2 font-mono">{row.ip}</td>
                    <td className="py-1.5 pr-2 text-right font-mono tabular-nums">{row.count}</td>
                    <td className="py-1.5 text-right font-mono tabular-nums">
                      {row.score.toFixed(1)}
                    </td>
                  </tr>
                ))}
                {report.ips.length === 0 && (
                  <tr>
                    <td colSpan={3} className="py-2 text-slate-500">
                      데이터 없음
                    </td>
                  </tr>
                )}
              </tbody>
            </table>
          </div>
          <div>
            <h2 className="mb-2 text-sm font-bold">4. 영향 자산 (Top 5)</h2>
            <table className="w-full text-left text-xs">
              <thead>
                <tr className="border-b border-slate-300 text-slate-500">
                  <th className="py-1 pr-2 font-semibold">자산</th>
                  <th className="py-1 pr-2 text-right font-semibold">건수</th>
                  <th className="py-1 text-right font-semibold">기여</th>
                </tr>
              </thead>
              <tbody>
                {report.assets.map((row) => (
                  <tr key={row.name} className="border-b border-slate-200">
                    <td className="py-1.5 pr-2">
                      <span className="font-medium">{row.name}</span>
                      <span className="ml-1 text-slate-500">({row.tier})</span>
                    </td>
                    <td className="py-1.5 pr-2 text-right font-mono tabular-nums">{row.count}</td>
                    <td className="py-1.5 text-right font-mono tabular-nums">
                      {row.score.toFixed(1)}
                    </td>
                  </tr>
                ))}
                {report.assets.length === 0 && (
                  <tr>
                    <td colSpan={3} className="py-2 text-slate-500">
                      데이터 없음
                    </td>
                  </tr>
                )}
              </tbody>
            </table>
          </div>
        </section>

        {/* 주요 이벤트 + XAI 요약 */}
        <section className="mb-6 break-inside-avoid">
          <h2 className="mb-2 text-sm font-bold">5. 주요 이벤트 상세 (위험도 기여도 Top 5, XAI 요약)</h2>
          {report.topEvents.length === 0 ? (
            <p className="text-xs text-slate-500">주요 이벤트가 없습니다.</p>
          ) : (
            <ol className="space-y-2">
              {report.topEvents.map(({ event, score, explanation }, index) => (
                <li key={event.id} className="rounded border border-slate-300 p-3">
                  <div className="flex items-baseline justify-between gap-2">
                    <span className="text-xs font-bold">
                      #{index + 1} {event.attackType}{' '}
                      <span className="font-mono font-normal text-slate-500">
                        ({event.attackId} · {event.capecId} · {event.cweId})
                      </span>
                    </span>
                    <span className="font-mono text-xs font-bold tabular-nums">
                      {score.toFixed(1)}점
                    </span>
                  </div>
                  <div className="mt-0.5 font-mono text-xs text-slate-500">
                    {event.id} · {event.srcIp} → {event.dstAsset.name}:{event.dstPort} ·{' '}
                    {formatTimestamp(event.timestamp)}
                  </div>
                  <p className="mt-1.5 text-xs leading-relaxed text-slate-700">
                    {explanation.summaryText}
                  </p>
                  {explanation.highlights.length > 0 && (
                    <p className="mt-1 text-xs text-slate-500">
                      탐지 키워드:{' '}
                      {explanation.highlights
                        .slice(0, 5)
                        .map((keyword) => `'${keyword.token}'`)
                        .join(', ')}
                    </p>
                  )}
                </li>
              ))}
            </ol>
          )}
        </section>

        {/* 킬체인 */}
        <section className="mb-6 break-inside-avoid">
          <h2 className="mb-2 text-sm font-bold">6. 킬체인 인시던트 요약 (Top 3)</h2>
          {report.killChains.length === 0 ? (
            <p className="text-xs text-slate-500">
              2개 이상 전술이 연쇄된 킬체인이 감지되지 않았습니다.
            </p>
          ) : (
            <ul className="space-y-2">
              {report.killChains.map((chain) => (
                <li key={chain.id} className="rounded border border-slate-300 p-3">
                  <div className="flex items-baseline justify-between gap-2">
                    <span className="text-xs font-bold">{chain.titleKo}</span>
                    <span className="font-mono text-xs font-bold tabular-nums">
                      composite {chain.compositeScore} · {chain.severity.toUpperCase()}
                    </span>
                  </div>
                  <div className="mt-0.5 font-mono text-xs text-slate-500">
                    {chain.sourceIp} → {chain.assetName ?? chain.assetId} ·{' '}
                    {chain.stages.map((stage) => stage.tacticNameKo).join(' → ')}
                  </div>
                  <p className="mt-1 text-xs leading-relaxed text-slate-700">
                    {chain.recommendedActionKo}
                  </p>
                </li>
              ))}
            </ul>
          )}
        </section>

        {/* [F10] 탐지 규칙 출처 — Sigma 규칙의 저작자·라이선스·원본 저장소를 보고서에 표시 */}
        <section className="mb-6 break-inside-avoid">
          <h2 className="mb-2 text-sm font-bold">7. 탐지 규칙 출처 (Sigma)</h2>
          {usedSigmaRules.length === 0 ? (
            <p className="text-xs text-slate-500">
              리포트 기간 내 Sigma 규칙 매칭 이벤트가 없습니다.
            </p>
          ) : (
            <table className="w-full border-collapse text-xs">
              <thead>
                <tr className="border-b-2 border-slate-900 text-left">
                  <th className="whitespace-nowrap py-1 pr-2 font-bold">규칙</th>
                  <th className="py-1 pr-2 font-bold">제목</th>
                  <th className="whitespace-nowrap py-1 pr-2 font-bold">저작자</th>
                  <th className="whitespace-nowrap py-1 pr-2 font-bold">라이선스</th>
                  <th className="whitespace-nowrap py-1 font-bold">출처</th>
                </tr>
              </thead>
              <tbody>
                {usedSigmaRules.map((rule) => {
                  // [P1] 출처 URL에서 저장소명을 추출해 배지 라벨로 사용(전체 URL break-all 대체).
                  const repoName = rule.source.split('/').filter(Boolean).pop() ?? rule.source;
                  return (
                    <tr key={rule.id} className="border-b border-slate-300 align-top">
                      <td className="whitespace-nowrap py-1 pr-2 font-mono">{rule.id}</td>
                      <td className="py-1 pr-2">{rule.title}</td>
                      <td className="whitespace-nowrap py-1 pr-2">{rule.author}</td>
                      <td className="whitespace-nowrap py-1 pr-2 font-mono">{rule.license}</td>
                      <td className="py-1">
                        <a
                          href={rule.source}
                          target="_blank"
                          rel="noreferrer"
                          className="inline-flex items-center gap-1 rounded border border-slate-300 bg-slate-100 px-1.5 py-0.5 font-mono text-[10px] font-semibold text-slate-800 no-underline hover:bg-slate-200"
                        >
                          GitHub · {repoName} ↗
                        </a>
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          )}
        </section>

        {/* 푸터 */}
        <footer className="border-t border-slate-300 pt-3 text-xs leading-relaxed text-slate-500">
          <p>
            본 리포트는 클라이언트 사이드 Risk Score 엔진(TS 포트)과 휴리스틱 서명 기반 XAI 설명으로
            산출되었습니다. 공식 평가(침투 테스트 · 포렌식) 결과를 대체하지 않으며, 오탐 가능성은
            라벨링 피드백으로 보정됩니다.
          </p>
          <p className="mt-1">
            생성 엔진: riskScore.ts (반감기 6h, 포화 K={risk.saturationK}) · riskExplainer.ts ·
            ThreatGraph SecOps
          </p>
        </footer>
      </article>
    </div>,
    document.body
  );
};