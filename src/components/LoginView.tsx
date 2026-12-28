import React, { useState } from 'react';
import { Loader2, Lock, LogIn } from 'lucide-react';
import { DEMO_MODE } from '../lib/runtimeMode';

/**
 * [F07] 로그인 화면.
 *
 * - 세션이 없는 사용자가 접근할 때 App이 이 뷰를 게이트로 표시한다.
 * - 로그인 성공 시 onSignedIn(session)을 호출해 App이 대시보드로 전환한다.
 * - 실패 시 서버 메시지를 그대로 노출한다(401: 자격 증명 불일치, 429: 시도 제한).
 *
 * local-dev 모드(로컬 개발)에서는 데모 계정 안내를 표시한다:
 *   이메일 {admin|analyst|viewer}@{테넌트명}.local / 비밀번호 LOCAL_DEV_PASSWORD
 */
interface LoginViewProps {
  onSignedIn: (userEmail: string, userRole: string, tenantId: string) => void;
}

export default function LoginView({ onSignedIn }: LoginViewProps) {
  const [email, setEmail] = useState('');
  const [password, setPassword] = useState('');
  const [isSubmitting, setIsSubmitting] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (isSubmitting) return;
    setIsSubmitting(true);
    setError(null);
    try {
      // 동적 import: 로그인 화면에서만 인증 클라이언트를 로드한다.
      const { signIn } = await import('../lib/authClient');
      const session = await signIn(email.trim(), password);
      onSignedIn(session.user.email, session.user.role ?? 'viewer', session.user.tenantId ?? 'default');
    } catch (err) {
      setError(err instanceof Error ? err.message : '로그인에 실패했습니다.');
    } finally {
      setIsSubmitting(false);
    }
  };

  return (
    <div className="min-h-screen flex items-center justify-center bg-slate-50 dark:bg-slate-950 px-4">
      <div className="w-full max-w-sm rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 shadow-sm p-6 space-y-5">
        <div className="space-y-1.5 text-center">
          <div className="mx-auto h-10 w-10 rounded-lg bg-blue-600 flex items-center justify-center">
            <Lock className="h-5 w-5 text-white" />
          </div>
          <h1 className="text-lg font-bold text-slate-900 dark:text-slate-100">
            ThreatGraph SecOps
          </h1>
          <p className="text-xs text-slate-500 dark:text-slate-400">
            테넌트 계정으로 로그인하면 분석 콘솔에 접근할 수 있습니다.
          </p>
        </div>

        <form onSubmit={handleSubmit} className="space-y-3">
          <label className="block space-y-1">
            <span className="text-[11px] font-semibold text-slate-600 dark:text-slate-300">이메일</span>
            <input
              type="email"
              value={email}
              onChange={(e) => setEmail(e.target.value)}
              required
              autoComplete="username"
              autoFocus
              placeholder="admin@acme.local"
              className="w-full rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-800 px-3 py-2 text-sm text-slate-900 dark:text-slate-100 focus:outline-none focus:ring-2 focus:ring-blue-500"
            />
          </label>
          <label className="block space-y-1">
            <span className="text-[11px] font-semibold text-slate-600 dark:text-slate-300">비밀번호</span>
            <input
              type="password"
              value={password}
              onChange={(e) => setPassword(e.target.value)}
              required
              autoComplete="current-password"
              placeholder="••••••••••"
              className="w-full rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-800 px-3 py-2 text-sm text-slate-900 dark:text-slate-100 focus:outline-none focus:ring-2 focus:ring-blue-500"
            />
          </label>

          {error && (
            <p
              role="alert"
              className="rounded-lg border border-red-200 dark:border-red-900 bg-red-50 dark:bg-red-950/40 px-3 py-2 text-xs font-medium text-red-700 dark:text-red-300"
            >
              {error}
            </p>
          )}

          <button
            type="submit"
            disabled={isSubmitting}
            className="w-full inline-flex items-center justify-center gap-1.5 rounded-lg bg-blue-600 px-4 py-2 text-sm font-semibold text-white hover:bg-blue-700 disabled:opacity-60 transition-colors"
          >
            {isSubmitting ? (
              <Loader2 className="h-4 w-4 animate-spin" />
            ) : (
              <LogIn className="h-4 w-4" />
            )}
            {isSubmitting ? '로그인 중...' : '로그인'}
          </button>
        </form>

        {DEMO_MODE && (
          <div className="rounded-lg border border-amber-200 dark:border-amber-800 bg-amber-50 dark:bg-amber-950/40 px-3 py-2 text-[11px] leading-relaxed text-amber-800 dark:text-amber-200">
            <p className="font-semibold">로컬 개발 데모 계정</p>
            <p>
              이메일 <code className="font-mono">{'{admin|analyst|viewer}@{테넌트}.local'}</code>,
              비밀번호 <code className="font-mono">LOCAL_DEV_PASSWORD</code> (기본값{' '}
              <code className="font-mono">ThreatGraph!Dev</code>)
            </p>
          </div>
        )}
      </div>
    </div>
  );
}