import React, { useEffect, useState } from 'react';
import { AlertTriangle, KeyRound, Loader2, X } from 'lucide-react';
import { changePassword } from '../lib/authClient';

/**
 * [사용자 관리] 본인 비밀번호 변경 모달.
 *
 * - better-auth `/api/auth/change-password`(현재 비밀번호 검증)를 호출한다.
 * - 관리자 초대/비밀번호 초기화 이후 로그인한 사용자에게 "본인 비밀번호로
 *   변경"을 유도한다(forced=true: 상단 경고 노출 + 세션 새로고침 후 종료).
 * - 새 비밀번호는 10~128자(서버 emailAndPassword 옵션과 동일 제약).
 */
interface Props {
  open: boolean;
  /** 초대 초기 비밀번호 안내(강제 변경 유도) 모드 여부. */
  forced?: boolean;
  onClose: () => void;
  /** 변경 성공 시 호출 — newPassword는 재로그인 안내 문구에 사용. */
  onDone: () => void;
  notify: (msg: string) => void;
}

const inputCls =
  'w-full rounded-lg border border-slate-300 bg-white px-2.5 py-1.5 text-sm dark:border-slate-700 dark:bg-slate-900';

export const ChangePasswordModal: React.FC<Props> = ({ open, forced = false, onClose, onDone, notify }) => {
  const [current, setCurrent] = useState('');
  const [next, setNext] = useState('');
  const [confirm, setConfirm] = useState('');
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState<string | null>(null);

  // 모달을 다시 열 때 이전 입력 잔상 제거.
  useEffect(() => {
    if (open) {
      setCurrent('');
      setNext('');
      setConfirm('');
      setSubmitting(false);
      setError(null);
    }
  }, [open]);

  if (!open) return null;

  const mismatch = confirm.length > 0 && next !== confirm;
  const tooShort = next.length > 0 && next.length < 10;
  const canSubmit =
    !submitting && current.length > 0 && next.length >= 10 && next.length <= 128 && next === confirm;

  const submit = async () => {
    if (!canSubmit) return;
    setSubmitting(true);
    setError(null);
    try {
      await changePassword(current, next);
      notify('비밀번호가 변경되었습니다. 다음 로그인부터 새 비밀번호를 사용하세요.');
      onDone();
    } catch (err) {
      setError(err instanceof Error ? err.message : '비밀번호 변경에 실패했습니다.');
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <div
      className="fixed inset-0 z-50 flex items-center justify-center bg-slate-950/50 p-4"
      role="dialog"
      aria-modal="true"
      aria-label="비밀번호 변경"
    >
      <div className="w-full max-w-md space-y-3 rounded-xl bg-white p-5 shadow-2xl dark:bg-slate-900">
        <div className="flex items-center justify-between">
          <span className="inline-flex items-center gap-1.5 text-sm font-semibold">
            <KeyRound className="h-4 w-4 text-blue-600" />
            {forced ? '본인 비밀번호로 변경하세요' : '비밀번호 변경'}
          </span>
          <button type="button" onClick={onClose} aria-label="닫기" className="text-slate-400 hover:text-slate-600 dark:hover:text-slate-200">
            <X className="h-4 w-4" />
          </button>
        </div>

        {forced && (
          <div className="flex items-start gap-2 rounded-lg border border-amber-200 bg-amber-50 p-2.5 text-xs leading-relaxed text-amber-800 dark:border-amber-800 dark:bg-amber-950/40 dark:text-amber-200">
            <AlertTriangle className="mt-0.5 h-3.5 w-3.5 shrink-0" />
            <span>
              관리자에게 초기 비밀번호로 초대되었습니다. 보안을 위해 지금 본인 비밀번호로 변경하세요.
              (변경 전에도 하단 <strong>나중에</strong>로 건너뛸 수 있습니다.)
            </span>
          </div>
        )}

        <label className="block space-y-1">
          <span className="text-xs font-medium text-slate-500 dark:text-slate-400">현재 비밀번호</span>
          <input
            type="password"
            value={current}
            onChange={(e) => setCurrent(e.target.value)}
            autoComplete="current-password"
            className={inputCls}
          />
        </label>
        <label className="block space-y-1">
          <span className="text-xs font-medium text-slate-500 dark:text-slate-400">새 비밀번호 (10~128자)</span>
          <input
            type="password"
            value={next}
            onChange={(e) => setNext(e.target.value)}
            autoComplete="new-password"
            className={inputCls}
          />
          {tooShort && <span className="text-xs text-red-600 dark:text-red-400">10자 이상이어야 합니다.</span>}
        </label>
        <label className="block space-y-1">
          <span className="text-xs font-medium text-slate-500 dark:text-slate-400">새 비밀번호 확인</span>
          <input
            type="password"
            value={confirm}
            onChange={(e) => setConfirm(e.target.value)}
            autoComplete="new-password"
            className={inputCls}
          />
          {mismatch && <span className="text-xs text-red-600 dark:text-red-400">비밀번호가 일치하지 않습니다.</span>}
        </label>

        {error && (
          <p className="rounded-lg border border-red-200 bg-red-50 p-2 text-xs text-red-700 dark:border-red-800 dark:bg-red-950/40 dark:text-red-300">
            {error}
          </p>
        )}

        <div className="flex gap-2">
          <button
            type="button"
            onClick={onClose}
            className="flex-1 rounded-lg border border-slate-200 py-2 text-sm font-medium hover:bg-slate-100 dark:border-slate-700 dark:hover:bg-slate-800"
          >
            {forced ? '나중에' : '취소'}
          </button>
          <button
            type="button"
            onClick={() => void submit()}
            disabled={!canSubmit}
            className="inline-flex flex-1 items-center justify-center gap-1.5 rounded-lg bg-blue-600 py-2 text-sm font-semibold text-white hover:bg-blue-700 disabled:opacity-40"
          >
            {submitting && <Loader2 className="h-3.5 w-3.5 animate-spin" />}
            비밀번호 변경
          </button>
        </div>
      </div>
    </div>
  );
};