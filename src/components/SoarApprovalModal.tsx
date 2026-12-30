import React, { useEffect, useRef, useState } from 'react';
import { AlertTriangle, Loader2, ShieldAlert, X } from 'lucide-react';
import type { CopilotRecommendation } from '../lib/copilot';
import { isSoarAction, soarActionLabel, validateSoarTarget } from '../lib/soar';
import type { TriageEvidencePack } from '../types/security';

/**
 * [Phase 1] SOAR 실행 승인 모달 — CopilotPanel Recommended Actions의 실행 전 확인 단계.
 *
 * - 승인 체크박스 + 메모 입력 후 [승인 요청 제출] → App.handleSoarConfirm →
 *   POST /api/v1/soar/requests (이중 승인 대기열 PENDING_L1 편입).
 * - [통합 파이프라인] 실제 실행은 1차(L1)+2차(L2) 이중 승인(4-eyes) 이후에만 일어난다 —
 *   L2 승인자는 L1 승인자와 동일인일 수 없으며 서버에서 강제된다.
 * - 서버가 approved:true를 재검증하지만, UI에서도 명시적 승인을 요구한다(이중 게이트).
 * - [P1] evidence(트리아지 증거 팩)가 있으면 승인 전에 ATT&CK 매핑·유사 이벤트·
 *   판정 근거를 함께 표시한다 — 원클릭 승인도 사람이 근거를 검증한 뒤 누르는 것이 원칙.
 * - 요청/실행 모두 감사 로그(보존정책 1~2년)에 기록됨을 사용자에게 고지한다.
 * - ContactInquiryModal과 동일한 접근성 패턴: role="dialog" aria-modal, Escape/백드롭 닫기,
 *   포커스 이동, 배경 스크롤 잠금.
 */

const NOTE_MAX_LENGTH = 500;

interface Props {
  /** 실행할 추천 — null이면 모달을 표시하지 않는다 */
  recommendation: CopilotRecommendation | null;
  submitting: boolean;
  /** [P1] 트리아지 증거 팩 — 추천 출처가 트리아지 에이전트일 때만 전달(없으면 섹션 미표시) */
  evidence?: TriageEvidencePack | null;
  onClose: () => void;
  onConfirm: (note: string) => void;
}

export const SoarApprovalModal: React.FC<Props> = ({ recommendation, submitting, evidence, onClose, onConfirm }) => {
  const [note, setNote] = useState('');
  const [approved, setApproved] = useState(false);
  const panelRef = useRef<HTMLDivElement | null>(null);

  useEffect(() => {
    if (!recommendation) return;
    // 모달이 열릴 때마다 입력 상태를 초기화한다(이전 승인 잔상 방지).
    setNote('');
    setApproved(false);
    const focusTimer = setTimeout(() => panelRef.current?.focus(), 60);
    const handleKey = (event: KeyboardEvent) => {
      if (event.key === 'Escape' && !submitting) onClose();
    };
    document.addEventListener('keydown', handleKey);
    const previousOverflow = document.body.style.overflow;
    document.body.style.overflow = 'hidden';
    return () => {
      clearTimeout(focusTimer);
      document.removeEventListener('keydown', handleKey);
      document.body.style.overflow = previousOverflow;
    };
  }, [recommendation, submitting, onClose]);

  if (!recommendation) return null;

  const targetError = validateSoarTarget(recommendation.action, recommendation.target);
  const canConfirm = approved && !targetError && !submitting;

  return (
    <div
      className="fixed inset-0 z-50 flex items-start justify-center overflow-y-auto bg-slate-950/60 p-4 backdrop-blur-sm sm:items-center"
      role="presentation"
      onMouseDown={(event) => {
        if (event.target === event.currentTarget && !submitting) onClose();
      }}
    >
      <div
        ref={panelRef}
        role="dialog"
        aria-modal="true"
        aria-labelledby="soar-approval-title"
        tabIndex={-1}
        className="my-4 w-full max-w-lg rounded-xl border border-slate-200 bg-white shadow-2xl outline-none dark:border-slate-800 dark:bg-slate-900"
      >
        <div className="flex items-start justify-between gap-3 border-b border-slate-200 p-5 dark:border-slate-800">
          <div className="flex items-start gap-2.5">
            <div className="rounded-lg bg-amber-50 p-2 text-amber-600 dark:bg-amber-950/50 dark:text-amber-400">
              <ShieldAlert className="h-4 w-4" />
            </div>
            <div>
              <h2 id="soar-approval-title" className="text-sm font-semibold text-slate-900 dark:text-slate-100">
                SOAR 실행 승인 요청
              </h2>
              <p className="mt-0.5 text-xs text-slate-500 dark:text-slate-400">
                제출 후 이중 승인(4-eyes) 대기열에 편입되며, 2차 승인 완료 시 실행됩니다.
              </p>
            </div>
          </div>
          <button
            type="button"
            onClick={onClose}
            disabled={submitting}
            className="rounded p-1 text-slate-400 hover:bg-slate-100 hover:text-slate-700 disabled:opacity-50 dark:hover:bg-slate-800 dark:hover:text-slate-200"
            aria-label="승인 창 닫기"
          >
            <X className="h-4 w-4" />
          </button>
        </div>

        <div className="space-y-4 p-5">
          <div className="rounded-lg border border-slate-200 bg-slate-50 p-3 dark:border-slate-800 dark:bg-slate-950/40">
            <div className="flex items-center justify-between gap-2">
              <span className="text-xs font-semibold text-slate-900 dark:text-slate-100">
                {soarActionLabel(recommendation.action)}
              </span>
              <span
                className={`rounded-full px-2 py-0.5 text-[10px] font-semibold ${
                  recommendation.severity === 'high'
                    ? 'bg-rose-50 text-rose-700 dark:bg-rose-950/40 dark:text-rose-300'
                    : 'bg-amber-50 text-amber-700 dark:bg-amber-950/40 dark:text-amber-300'
                }`}
              >
                위험도 {recommendation.severity === 'high' ? '높음' : '중간'}
              </span>
            </div>
            <div className="mt-1.5 break-all font-mono text-xs text-slate-700 dark:text-slate-300">
              {recommendation.target}
            </div>
            <p className="mt-2 text-xs leading-relaxed text-slate-500 dark:text-slate-400">
              {recommendation.rationaleKo}
            </p>
            {recommendation.evidenceEventIds.length > 0 && (
              <p className="mt-1.5 font-mono text-[10px] text-slate-400 dark:text-slate-500">
                근거 이벤트: {recommendation.evidenceEventIds.join(', ')}
              </p>
            )}
          </div>

          {/* [P1] 트리아지 증거 팩 — 승인 전 검증용(ATT&CK 매핑·유사 이벤트·판정 근거) */}
          {evidence && (
            <div className="rounded-lg border border-slate-200 bg-slate-50 p-3 dark:border-slate-800 dark:bg-slate-950/40">
              <p className="text-xs font-semibold text-slate-900 dark:text-slate-100">
                증거 팩 <span className="font-normal text-slate-400 dark:text-slate-500">(트리아지 에이전트 산출)</span>
              </p>

              {evidence.attackMapping.length > 0 && (
                <div className="mt-2">
                  <p className="text-[10px] font-semibold uppercase tracking-wide text-slate-400 dark:text-slate-500">
                    ATT&amp;CK 매핑
                  </p>
                  <ul className="mt-1 space-y-0.5">
                    {evidence.attackMapping.map((mapping) => (
                      <li key={mapping.attackId} className="text-[11px] text-slate-700 dark:text-slate-300">
                        <span className="font-mono font-semibold">{mapping.attackId}</span>
                        {mapping.techniqueName ? ` · ${mapping.techniqueName}` : ' · (카탈로그 미등록)'}
                        {mapping.tacticNames.length > 0 && ` · ${mapping.tacticNames.join(', ')}`}
                        {mapping.deprecatedOrRevoked && (
                          <span className="ml-1 font-semibold text-rose-600 dark:text-rose-400">
                            (폐기/취소 기법 — 수동 확인 필요)
                          </span>
                        )}
                        <span className="ml-1 text-slate-400 dark:text-slate-500">· {mapping.eventCount}회</span>
                      </li>
                    ))}
                  </ul>
                </div>
              )}

              <div className="mt-2">
                <p className="text-[10px] font-semibold uppercase tracking-wide text-slate-400 dark:text-slate-500">
                  유사 이벤트 {evidence.similarEventCount}건
                  {evidence.similarEvents.length < evidence.similarEventCount &&
                    ` (최근 ${evidence.similarEvents.length}건 표시)`}
                </p>
                {evidence.similarEvents.length > 0 && (
                  <ul className="mt-1 space-y-0.5">
                    {evidence.similarEvents.map((similar) => (
                      <li
                        key={similar.eventId}
                        className="truncate font-mono text-[10px] text-slate-500 dark:text-slate-400"
                      >
                        {similar.eventId} · {similar.sourceIp || 'IP 미상'} · {similar.attackId} ·{' '}
                        {similar.threatLevel || '등급 미상'}
                      </li>
                    ))}
                  </ul>
                )}
              </div>

              {evidence.reasoning.length > 0 && (
                <div className="mt-2">
                  <p className="text-[10px] font-semibold uppercase tracking-wide text-slate-400 dark:text-slate-500">
                    판정 근거
                  </p>
                  {evidence.reasoning.map((item) => (
                    <div key={`${item.action}:${item.target}`} className="mt-1">
                      <p className="text-[11px] font-semibold text-slate-700 dark:text-slate-300">
                        {isSoarAction(item.action) ? soarActionLabel(item.action) : item.action} →{' '}
                        <span className="font-mono">{item.target}</span>
                      </p>
                      <ol className="mt-0.5 list-decimal space-y-0.5 pl-4">
                        {item.steps.map((step, index) => (
                          <li
                            key={`${item.action}-${index}`}
                            className="text-[10px] leading-relaxed text-slate-500 dark:text-slate-400"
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

          {targetError && (
            <p className="text-xs font-medium text-rose-600 dark:text-rose-400" role="alert">
              타깃 검증 실패: {targetError}
            </p>
          )}

          <div className="flex items-start gap-2 rounded-lg border border-amber-200 bg-amber-50 p-3 text-xs leading-relaxed text-amber-800 dark:border-amber-900/60 dark:bg-amber-950/40 dark:text-amber-300">
            <AlertTriangle className="mt-0.5 h-3.5 w-3.5 shrink-0" />
            <span>
              [이중 승인] 이 요청은 1차(L1) 승인 후 반드시 다른 인원의 2차(L2) 승인(4-eyes)을 받아야 실행됩니다.
              notify_telegram은 최종 승인 시 즉시 외부 전송되며, 나머지 액션은 커넥터 연동(Phase 2) 전까지
              실제 enforcement가 pending 상태로 표기됩니다. 요청과 실행 모두 감사 로그에 기록됩니다.
            </span>
          </div>

          <div>
            <label htmlFor="soar-note" className="mb-1 block text-xs font-medium text-slate-700 dark:text-slate-300">
              실행 메모 (선택, 최대 {NOTE_MAX_LENGTH}자)
            </label>
            <textarea
              id="soar-note"
              value={note}
              onChange={(event) => setNote(event.target.value.slice(0, NOTE_MAX_LENGTH))}
              disabled={submitting}
              rows={3}
              placeholder="예: 야간 교대 근무자 승인, SOC 티켓 #1234 연계"
              className="w-full rounded-lg border border-slate-300 bg-white px-3 py-2 text-xs text-slate-900 placeholder:text-slate-400 focus:border-blue-500 focus:outline-none focus:ring-1 focus:ring-blue-500 disabled:opacity-60 dark:border-slate-700 dark:bg-slate-950 dark:text-slate-100"
            />
          </div>

          <label className="flex items-start gap-2 text-xs text-slate-700 dark:text-slate-300">
            <input
              type="checkbox"
              checked={approved}
              onChange={(event) => setApproved(event.target.checked)}
              disabled={submitting}
              className="mt-0.5 h-3.5 w-3.5 rounded border-slate-300 text-blue-600 focus:ring-blue-500 dark:border-slate-600 dark:bg-slate-950"
            />
            <span>위 내용을 확인했으며, 이 SOAR 액션의 이중 승인 실행 요청을 제출합니다.</span>
          </label>
        </div>

        <div className="flex items-center justify-end gap-2 border-t border-slate-200 p-4 dark:border-slate-800">
          <button
            type="button"
            onClick={onClose}
            disabled={submitting}
            className="rounded-lg border border-slate-300 px-3 py-1.5 text-xs font-semibold text-slate-700 hover:bg-slate-50 disabled:opacity-50 dark:border-slate-700 dark:text-slate-300 dark:hover:bg-slate-800"
          >
            취소
          </button>
          <button
            type="button"
            onClick={() => {
              if (canConfirm) onConfirm(note.trim());
            }}
            disabled={!canConfirm}
            className="inline-flex items-center gap-1.5 rounded-lg bg-blue-600 px-3 py-1.5 text-xs font-semibold text-white hover:bg-blue-700 disabled:cursor-not-allowed disabled:opacity-50"
          >
            {submitting && <Loader2 className="h-3.5 w-3.5 animate-spin" />}
            승인 요청 제출
          </button>
        </div>
      </div>
    </div>
  );
};