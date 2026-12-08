import React, { useEffect, useRef, useState } from 'react';
import {
  AlertTriangle,
  CheckCircle2,
  Loader2,
  Mail,
  MessageSquare,
  Send,
  ShieldCheck,
  X,
} from 'lucide-react';
import type {
  ContactInquiry,
  ContactInquiryResponse,
  InquiryType,
} from '../types/security';

interface ContactInquiryModalProps {
  open: boolean;
  onClose: () => void;
}

const INQUIRY_TYPES: InquiryType[] = ['서비스 오류', '일반 문의', '사업 제휴', '보안 신고'];

const EMPTY_FORM: ContactInquiry = {
  inquiryType: '일반 문의',
  name: '',
  email: '',
  title: '',
  content: '',
};

type SubmitStatus = 'idle' | 'submitting' | 'success' | 'error';

export const ContactInquiryModal: React.FC<ContactInquiryModalProps> = ({ open, onClose }) => {
  const [form, setForm] = useState<ContactInquiry>(EMPTY_FORM);
  const [honeypot, setHoneypot] = useState('');
  const [status, setStatus] = useState<SubmitStatus>('idle');
  const [error, setError] = useState<string | null>(null);
  const [inquiryId, setInquiryId] = useState('');
  const firstFieldRef = useRef<HTMLSelectElement | null>(null);

  useEffect(() => {
    if (!open) return;
    const focusTimer = setTimeout(() => firstFieldRef.current?.focus(), 60);
    const handleKey = (event: KeyboardEvent) => {
      if (event.key === 'Escape') onClose();
    };
    document.addEventListener('keydown', handleKey);
    const previousOverflow = document.body.style.overflow;
    document.body.style.overflow = 'hidden';
    return () => {
      clearTimeout(focusTimer);
      document.removeEventListener('keydown', handleKey);
      document.body.style.overflow = previousOverflow;
    };
  }, [open, onClose]);

  if (!open) return null;

  const update = <K extends keyof ContactInquiry>(key: K, value: ContactInquiry[K]) => {
    setForm((prev) => ({ ...prev, [key]: value }));
  };

  const handleSubmit = async (event: React.FormEvent) => {
    event.preventDefault();
    setError(null);

    if (!form.name.trim()) {
      setError('이름을 입력하세요.');
      setStatus('error');
      return;
    }
    if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(form.email.trim())) {
      setError('회신받을 이메일 주소를 확인하세요.');
      setStatus('error');
      return;
    }
    if (form.title.trim().length < 2) {
      setError('문의 제목을 2자 이상 입력하세요.');
      setStatus('error');
      return;
    }
    if (form.content.trim().length < 10) {
      setError('문의 내용을 10자 이상 입력하세요.');
      setStatus('error');
      return;
    }

    setStatus('submitting');
    try {
      const response = await fetch('/api/contact', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ ...form, website: honeypot }),
      });
      const data = (await response.json()) as ContactInquiryResponse;
      if (!response.ok || !data.ok) {
        throw new Error(data.error || '문의 전송에 실패했습니다.');
      }
      setInquiryId(data.inquiryId ?? '');
      setStatus('success');
      setForm(EMPTY_FORM);
      setHoneypot('');
    } catch (err) {
      setError((err as Error).message);
      setStatus('error');
    }
  };

  return (
    <div
      className="fixed inset-0 z-50 flex items-start justify-center overflow-y-auto bg-slate-950/60 p-4 backdrop-blur-sm sm:items-center"
      role="presentation"
      onMouseDown={(event) => {
        if (event.target === event.currentTarget) onClose();
      }}
    >
      <div
        role="dialog"
        aria-modal="true"
        aria-labelledby="contact-inquiry-title"
        className="my-4 w-full max-w-2xl rounded-xl border border-slate-200 bg-white shadow-2xl dark:border-slate-800 dark:bg-slate-900"
      >
        <div className="flex items-start justify-between gap-3 border-b border-slate-200 p-5 dark:border-slate-800">
          <div className="flex items-start gap-2.5">
            <div className="rounded-lg bg-blue-50 p-2 text-blue-600 dark:bg-blue-950/50 dark:text-blue-400">
              <MessageSquare className="h-4 w-4" />
            </div>
            <div>
              <h2 id="contact-inquiry-title" className="text-sm font-semibold text-slate-900 dark:text-slate-100">
                문의 / 지원
              </h2>
              <p className="mt-0.5 text-xs text-slate-500 dark:text-slate-400">
                서비스 오류, 일반 문의, 사업 제휴, 보안 신고를 접수합니다. 관리자에게 Telegram으로 전달됩니다.
              </p>
            </div>
          </div>
          <button
            type="button"
            onClick={onClose}
            className="rounded p-1 text-slate-400 hover:bg-slate-100 hover:text-slate-700 dark:hover:bg-slate-800 dark:hover:text-slate-200"
            aria-label="문의 창 닫기"
          >
            <X className="h-4 w-4" />
          </button>
        </div>

        {status === 'success' ? (
          <div className="space-y-4 p-6 text-center">
            <div className="mx-auto flex h-12 w-12 items-center justify-center rounded-full bg-emerald-50 text-emerald-600 dark:bg-emerald-950/40 dark:text-emerald-400">
              <CheckCircle2 className="h-6 w-6" />
            </div>
            <div className="space-y-1">
              <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
                문의가 접수되었습니다.
              </h3>
              <p className="text-xs text-slate-500 dark:text-slate-400">
                회신 이메일로 답변드리겠습니다. 접수 번호를 확인해 주세요.
              </p>
              {inquiryId && (
                <p className="pt-1 font-mono text-xs font-semibold text-blue-700 dark:text-blue-400">
                  {inquiryId}
                </p>
              )}
            </div>
            <button
              type="button"
              onClick={() => {
                setStatus('idle');
                onClose();
              }}
              className="rounded-lg bg-blue-600 px-4 py-2 text-xs font-semibold text-white hover:bg-blue-700"
            >
              확인
            </button>
          </div>
        ) : (
          <form onSubmit={handleSubmit} className="space-y-4 p-5">
            <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
              <div className="space-y-1">
                <label htmlFor="inquiry-type" className="block text-[11px] font-medium text-slate-600 dark:text-slate-400">
                  문의 유형
                </label>
                <select
                  id="inquiry-type"
                  ref={firstFieldRef}
                  value={form.inquiryType}
                  onChange={(event) => update('inquiryType', event.target.value as InquiryType)}
                  className="w-full rounded-lg border border-slate-200 bg-white px-2.5 py-1.5 text-xs text-slate-900 dark:border-slate-700 dark:bg-slate-950 dark:text-slate-100"
                >
                  {INQUIRY_TYPES.map((type) => (
                    <option key={type} value={type}>
                      {type}
                    </option>
                  ))}
                </select>
              </div>

              <div className="space-y-1">
                <label htmlFor="inquiry-name" className="block text-[11px] font-medium text-slate-600 dark:text-slate-400">
                  이름
                </label>
                <input
                  id="inquiry-name"
                  value={form.name}
                  onChange={(event) => update('name', event.target.value)}
                  maxLength={100}
                  placeholder="홍길동"
                  className="w-full rounded-lg border border-slate-200 bg-white px-2.5 py-1.5 text-xs text-slate-900 placeholder:text-slate-400 dark:border-slate-700 dark:bg-slate-950 dark:text-slate-100"
                />
              </div>

              <div className="space-y-1 sm:col-span-2">
                <label htmlFor="inquiry-email" className="flex items-center gap-1 text-[11px] font-medium text-slate-600 dark:text-slate-400">
                  <Mail className="h-3 w-3" />
                  회신받을 이메일
                </label>
                <input
                  id="inquiry-email"
                  type="email"
                  value={form.email}
                  onChange={(event) => update('email', event.target.value)}
                  maxLength={200}
                  placeholder="analyst@example.com"
                  className="w-full rounded-lg border border-slate-200 bg-white px-2.5 py-1.5 text-xs text-slate-900 placeholder:text-slate-400 dark:border-slate-700 dark:bg-slate-950 dark:text-slate-100"
                />
              </div>

              <div className="space-y-1 sm:col-span-2">
                <label htmlFor="inquiry-title" className="block text-[11px] font-medium text-slate-600 dark:text-slate-400">
                  문의 제목
                </label>
                <input
                  id="inquiry-title"
                  value={form.title}
                  onChange={(event) => update('title', event.target.value)}
                  maxLength={200}
                  placeholder="예: 로그 업로드 분석 중 오류가 발생합니다"
                  className="w-full rounded-lg border border-slate-200 bg-white px-2.5 py-1.5 text-xs text-slate-900 placeholder:text-slate-400 dark:border-slate-700 dark:bg-slate-950 dark:text-slate-100"
                />
              </div>

              <div className="space-y-1 sm:col-span-2">
                <div className="flex items-center justify-between">
                  <label htmlFor="inquiry-content" className="block text-[11px] font-medium text-slate-600 dark:text-slate-400">
                    문의 내용
                  </label>
                  <span className="font-mono text-[10px] tabular-nums text-slate-400">
                    {form.content.length} / 5000
                  </span>
                </div>
                <textarea
                  id="inquiry-content"
                  value={form.content}
                  onChange={(event) => update('content', event.target.value)}
                  maxLength={5000}
                  rows={6}
                  placeholder="오류 상황, 재현 절차, 사용 중인 로그 포맷 등을 가능한 자세히 적어주세요."
                  className="w-full rounded-lg border border-slate-200 bg-white px-2.5 py-2 text-xs text-slate-900 placeholder:text-slate-400 dark:border-slate-700 dark:bg-slate-950 dark:text-slate-100"
                />
              </div>
            </div>

            {/* 봇 방지 허니팟: 사용자에게는 보이지 않는다. */}
            <input
              type="text"
              name="website"
              value={honeypot}
              onChange={(event) => setHoneypot(event.target.value)}
              tabIndex={-1}
              autoComplete="off"
              aria-hidden="true"
              className="hidden"
            />

            {error && (
              <div className="flex items-center gap-2 rounded-lg border border-red-200 bg-red-50 px-3 py-2 text-xs text-red-700 dark:border-red-800 dark:bg-red-950/40 dark:text-red-300">
                <AlertTriangle className="h-4 w-4 shrink-0" />
                <span>{error}</span>
              </div>
            )}

            <div className="flex items-start gap-2 rounded-lg border border-slate-200 bg-slate-50 px-3 py-2 text-[11px] text-slate-500 dark:border-slate-800 dark:bg-slate-800/40 dark:text-slate-400">
              <ShieldCheck className="mt-0.5 h-3.5 w-3.5 shrink-0" />
              <span>
                입력한 이름과 이메일은 문의 회신 목적으로만 사용되며, 문의 내용은 관리자 Telegram 알림으로 전달됩니다.
              </span>
            </div>

            <div className="flex items-center justify-end gap-2">
              <button
                type="button"
                onClick={onClose}
                className="rounded-lg border border-slate-200 px-3 py-1.5 text-xs font-medium text-slate-700 hover:bg-slate-50 dark:border-slate-700 dark:text-slate-300 dark:hover:bg-slate-800"
              >
                취소
              </button>
              <button
                type="submit"
                disabled={status === 'submitting'}
                className="inline-flex items-center gap-1.5 rounded-lg bg-blue-600 px-4 py-1.5 text-xs font-semibold text-white hover:bg-blue-700 disabled:opacity-60"
              >
                {status === 'submitting' ? (
                  <Loader2 className="h-3.5 w-3.5 animate-spin" />
                ) : (
                  <Send className="h-3.5 w-3.5" />
                )}
                {status === 'submitting' ? '전송 중...' : '문의 보내기'}
              </button>
            </div>
          </form>
        )}
      </div>
    </div>
  );
};
