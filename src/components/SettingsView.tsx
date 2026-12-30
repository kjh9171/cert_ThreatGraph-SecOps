import React, { useMemo, useState } from 'react';
import { Copy, KeyRound, RotateCcw, Save, Send, Trash2, UserPlus, X } from 'lucide-react';
import type {
  ApiKeyRecord,
  AppUser,
  AssetConfig,
  AuditLogEntry,
  EnrichedSecurityEvent,
  NotificationConfig,
  RiskEngineConfig,
  UserRole,
} from '../types/security';
import { DEFAULT_RISK_ENGINE_CONFIG } from '../types/security';
import { specOrgRiskScore } from '../lib/risk-engine';
import { resolveRiskLevel, RISK_LEVEL_META } from '../lib/riskScore';
import { downloadCsv } from '../lib/secops-api';
import { ASSET_CRITICALITY_MAX, ASSET_CRITICALITY_MIN, ASSET_CRITICALITY_STEP, parseAssetCriticality, parseBaseScore, parseHalfLifeHours, parseKillChainWindowMinutes, parseSaturationK } from '../lib/validation';
import { secopsFetch, SecOpsApiError } from '../lib/api-client';
import { Card, EmptyState } from './SecOpsShared';

type TabId = 'risk' | 'integration' | 'users' | 'assets' | 'audit';

interface Props {
  events: EnrichedSecurityEvent[];
  riskConfig: RiskEngineConfig;
  onSaveRiskConfig: (cfg: RiskEngineConfig) => void;
  apiKeys: ApiKeyRecord[];
  onAddKey: (key: ApiKeyRecord) => void;
  onRevokeKey: (keyId: string) => void;
  users: AppUser[];
  /** [사용자 관리] 서버(better-auth) 목록 로딩 상태/오류. */
  usersLoading?: boolean;
  usersError?: string | null;
  /** 사용자 초대 — 이름/이메일/역할/초기 비밀번호를 한 번에 설정. 실패 시 reject. */
  onInviteUser: (input: { name: string; email: string; role: UserRole; password: string }) => Promise<void> | void;
  onRoleChange: (userId: string, role: UserRole) => Promise<void> | void;
  /** 관리자 비밀번호 초기화 — password 생략 시 서버가 무작위 생성해 1회 반환. */
  onResetPassword: (userId: string, password?: string) => Promise<{ generatedPassword?: string } | void> | void;
  onDeleteUser: (userId: string) => Promise<void> | void;
  onUnlockUser: (userId: string) => void;
  notification: NotificationConfig;
  onSaveNotification: (cfg: NotificationConfig) => void;
  assets: AssetConfig[];
  assetCriticality: Record<string, number>;
  onSaveAssetCriticality: (map: Record<string, number>) => void;
  auditLogs: AuditLogEntry[];
  /** [운영 시뮬레이션] 프로덕션 admin 전용 토글 노출 여부(데모 모드에선 false) */
  simulationAvailable?: boolean;
  simulationActive?: boolean;
  onToggleSimulation?: () => void;
  notify: (msg: string) => void;
  notifyError?: (msg: string) => void;
}

const TABS: Array<{ id: TabId; label: string; desc: string }> = [
  { id: 'risk', label: '위험도 엔진', desc: '포화 상수 K·공격 기본점수·반감기를 조정하면 대시보드 Risk Score와 모든 등급이 즉시 재계산됩니다.' },
  { id: 'integration', label: '연동 & 알림', desc: '수집 API 키 발급/폐기, 로컬 LLM 연결, Telegram·이메일 알림 채널을 관리합니다. 시크릿은 마스킹되어 저장됩니다.' },
  { id: 'users', label: '사용자 및 권한', desc: '초대(이름·이메일·역할·초기 비밀번호)·역할 변경·비밀번호 초기화·삭제를 관리합니다. 모든 변경은 감사 로그에 기록됩니다.' },
  { id: 'assets', label: '자산 중요도', desc: '자산별 M_asset(0.8~1.5)을 조정하면 해당 자산 이벤트의 기여 점수와 Risk Score가 즉시 재계산됩니다.' },
  { id: 'audit', label: '감사 로그', desc: '설정 변경·키 발급·라벨링·억제·권한 변경 이력을 최신순으로 조회하고 CSV로 내려받습니다.' },
];

function randomHex(len: number): string {
  const bytes = new Uint8Array(len);
  crypto.getRandomValues(bytes);
  return Array.from(bytes).map((b) => b.toString(16).padStart(2, '0')).join('');
}

/** [사용자 관리] 무작위 초기 비밀번호 생성(16자, 대/소/숫자/기호 각 클래스 1자 이상 보장). */
function generateStrongPassword(len = 16): string {
  const classes = ['ABCDEFGHJKLMNPQRSTUVWXYZ', 'abcdefghijkmnopqrstuvwxyz', '23456789', '!@#$%^&*()-_=+'];
  const bytes = new Uint8Array(len + classes.length);
  crypto.getRandomValues(bytes);
  const chars: string[] = classes.map((set, i) => set[bytes[i] % set.length]);
  const all = classes.join('');
  for (let i = classes.length; i < chars.length; i += 1) chars.push(all[bytes[i] % all.length]);
  // 위치 섞기 — 앞 글자가 클래스별로 고정되는 패턴을 제거한다.
  for (let i = chars.length - 1; i > 0; i -= 1) {
    const j = bytes[i] % (i + 1);
    [chars[i], chars[j]] = [chars[j], chars[i]];
  }
  return chars.join('');
}

export const SettingsView: React.FC<Props> = (props) => {
  const [tab, setTab] = useState<TabId>('risk');
  const [draftK, setDraftK] = useState(props.riskConfig.saturationK);
  const [draftHalfLife, setDraftHalfLife] = useState(props.riskConfig.halfLifeHours);
  // [F06] 킬체인 시간 창(분) — 구버전 저장 설정에 값이 없으면 기본 30분으로 대체
  const [draftKillChainWindow, setDraftKillChainWindow] = useState(
    parseKillChainWindowMinutes(props.riskConfig.killChainWindowMinutes)
  );
  const [draftScores, setDraftScores] = useState<Record<string, number>>({ ...props.riskConfig.baseScores });
  const [plainKey, setPlainKey] = useState<string | null>(null);
  const [newKeyName, setNewKeyName] = useState('');
  const [notif, setNotif] = useState<NotificationConfig>({ ...props.notification });
  const [llmStatus, setLlmStatus] = useState<string>('');
  const [inviteOpen, setInviteOpen] = useState(false);
  const [inviteName, setInviteName] = useState('');
  const [inviteEmail, setInviteEmail] = useState('');
  const [inviteRole, setInviteRole] = useState<UserRole>('ANALYST');
  // [사용자 관리] 초대 초기 비밀번호 / 초대·역할·삭제 오류 / 비밀번호 초기화 모달 / 1회 표기 / 삭제 확인.
  const [invitePassword, setInvitePassword] = useState('');
  const [inviteSubmitting, setInviteSubmitting] = useState(false);
  const [inviteError, setInviteError] = useState<string | null>(null);
  const [usersActionError, setUsersActionError] = useState<string | null>(null);
  const [resetTarget, setResetTarget] = useState<AppUser | null>(null);
  const [resetPassword, setResetPassword] = useState('');
  const [resetSubmitting, setResetSubmitting] = useState(false);
  const [resetError, setResetError] = useState<string | null>(null);
  const [resetPlain, setResetPlain] = useState<{ email: string; password: string } | null>(null);
  const [confirmDeleteId, setConfirmDeleteId] = useState<string | null>(null);
  const [assetDraft, setAssetDraft] = useState<Record<string, number>>({ ...props.assetCriticality });

  /** [사용자 관리] 사용자 삭제(2단계 확인 후 호출) — 실패 시 인라인 오류로 수렴. */
  const deleteUser = (u: AppUser) => {
    setUsersActionError(null);
    Promise.resolve(props.onDeleteUser(u.userId))
      .then(() => setConfirmDeleteId(null))
      .catch((err: unknown) => setUsersActionError(err instanceof Error ? err.message : '사용자 삭제에 실패했습니다.'));
  };

  const previewLevel = useMemo(() => {
    const k = parseSaturationK(draftK, props.riskConfig.saturationK);
    const preview = specOrgRiskScore(props.events, {
      config: { ...props.riskConfig, saturationK: k, halfLifeHours: parseHalfLifeHours(draftHalfLife), baseScores: draftScores },
      assetCriticality: props.assetCriticality, windowHours: 168,
    });
    return { score: preview.score, level: resolveRiskLevel(preview.score) };
  }, [draftK, draftHalfLife, draftScores, props.events, props.riskConfig, props.assetCriticality]);

  const saveRisk = () => {
    const cfg: RiskEngineConfig = {
      saturationK: parseSaturationK(draftK),
      halfLifeHours: parseHalfLifeHours(draftHalfLife),
      baseScores: Object.fromEntries(Object.entries(draftScores).map(([k, v]) => [k, parseBaseScore(v, DEFAULT_RISK_ENGINE_CONFIG.baseScores[k] ?? 10)])),
      killChainWindowMinutes: parseKillChainWindowMinutes(draftKillChainWindow),
    };
    props.onSaveRiskConfig(cfg);
  };

  const resetRisk = () => {
    setDraftK(DEFAULT_RISK_ENGINE_CONFIG.saturationK);
    setDraftHalfLife(DEFAULT_RISK_ENGINE_CONFIG.halfLifeHours);
    setDraftScores({ ...DEFAULT_RISK_ENGINE_CONFIG.baseScores });
    setDraftKillChainWindow(DEFAULT_RISK_ENGINE_CONFIG.killChainWindowMinutes);
    props.notify('기본값으로 복원했습니다. [설정 저장]을 눌러 적용하세요.');
  };

  const issueKey = () => {
    const name = newKeyName.trim() || '신규 수집 키';
    const plain = `ctk_live_${randomHex(16)}`;
    const last4 = plain.slice(-4);
    const record: ApiKeyRecord = {
      keyId: `key-${Date.now()}`, name, maskedKey: `ctk_live_****${last4}`,
      keyHashPrefix: `sha256:${last4}…`, tenantId: 'default', status: 'ACTIVE',
      createdAt: new Date().toISOString(), lastUsedAt: null,
    };
    props.onAddKey(record);
    setPlainKey(plain);
    setNewKeyName('');
  };

  const testLlm = async () => {
    const endpoint = notif.llmEndpoint.trim().replace(/\/$/, '');
    if (!endpoint) { setLlmStatus('엔드포인트를 입력하세요.'); return; }
    setLlmStatus('연결 테스트 중…');
    const ctrl = new AbortController();
    const timer = setTimeout(() => ctrl.abort(), 5000);
    try {
      const resp = await fetch(`${endpoint}/models`, { signal: ctrl.signal });
      setLlmStatus(resp.ok ? `연결 성공 (HTTP ${resp.status})` : `응답 HTTP ${resp.status} — 엔드포인트/모델 로드 상태를 확인하세요.`);
    } catch {
      setLlmStatus('연결 실패 — 로컬 LLM이 실행 중인지 확인하세요. (예: LM Studio http://localhost:1235/v1)');
    } finally {
      clearTimeout(timer);
    }
  };

  // 서버 엔드포인트 경유 전송 — 봇 토큰은 서버 환경변수(TELEGRAM_BOT_TOKEN)가 정본이며
  // 클라이언트 입력값은 전송하지 않는다. 환경변수 미설정 시 서버가 503을 반환한다.
  const testTelegram = async () => {
    try {
      const res = await secopsFetch<{ ok: boolean; messageId?: number }>('/api/notify/telegram', {
        method: 'POST',
        body: JSON.stringify({ text: `[ThreatGraph SecOps] 테스트 알림입니다. (Risk Score 임계치 연동 확인, ${new Date().toLocaleString('ko-KR')})` }),
      });
      props.notify(`테스트 알림을 발송했습니다. (message_id: ${res.messageId ?? '-'})`);
    } catch (err) {
      const msg = err instanceof SecOpsApiError ? err.message : '알림 전송에 실패했습니다.';
      (props.notifyError ?? props.notify)(msg);
    }
  };

  const inputCls = 'rounded-lg border border-slate-300 bg-white px-2.5 py-1.5 text-sm dark:border-slate-700 dark:bg-slate-900';

  const riskDirty =
    parseSaturationK(draftK) !== props.riskConfig.saturationK ||
    parseHalfLifeHours(draftHalfLife) !== props.riskConfig.halfLifeHours ||
    parseKillChainWindowMinutes(draftKillChainWindow) !==
      parseKillChainWindowMinutes(props.riskConfig.killChainWindowMinutes) ||
    JSON.stringify(draftScores) !== JSON.stringify(props.riskConfig.baseScores);

  const currentOrg = useMemo(
    () => specOrgRiskScore(props.events, { config: props.riskConfig, assetCriticality: props.assetCriticality, windowHours: 168 }),
    [props.events, props.riskConfig, props.assetCriticality]
  );

  return (
    <div className="space-y-5 text-[15px]">
      {/* [운영 시뮬레이션] 프로덕션 admin이 로컬 데모 시드로 전 메뉴를 확인하는 토글 */}
      {props.simulationAvailable ? (
        <section className="rounded-lg border border-amber-300 bg-amber-50 p-4 dark:border-amber-800 dark:bg-amber-950/30">
          <div className="flex flex-wrap items-center gap-3">
            <div className="min-w-0">
              <h3 className="text-sm font-semibold text-amber-900 dark:text-amber-100">
                운영 시뮬레이션 (관리자 전용)
              </h3>
              <p className="mt-1 max-w-2xl text-xs leading-relaxed text-amber-800 dark:text-amber-200/80">
                로컬 데모와 같은 수집 로그·수집기·사용자/감사 샘플 데이터를 이 브라우저에만
                불러와 수집·분석·대응·지식·설정 전 메뉴를 확인할 수 있습니다. 서버에 저장되지
                않으며, 종료하면 저장된 실제 데이터로 돌아갑니다.
              </p>
            </div>
            <button
              type="button"
              onClick={() => props.onToggleSimulation?.()}
              className="ml-auto shrink-0 rounded-lg bg-amber-600 px-3.5 py-2 text-sm font-semibold text-white hover:bg-amber-700"
            >
              {props.simulationActive ? '시뮬레이션 종료' : '시뮬레이션 데이터 불러오기'}
            </button>
          </div>
        </section>
      ) : null}
      {/* 현재 설정 요약 헤더 */}
      <section className="rounded-lg border border-slate-200 bg-white p-4 dark:border-slate-800 dark:bg-slate-900">
        <div className="flex flex-wrap items-center gap-x-5 gap-y-2 text-sm">
          <span className="font-semibold text-slate-900 dark:text-slate-100">현재 엔진 상태</span>
          <span className="font-mono text-xs tabular-nums text-slate-500 dark:text-slate-400">K={props.riskConfig.saturationK.toFixed(1)}</span>
          <span className="font-mono text-xs tabular-nums text-slate-500 dark:text-slate-400">반감기 {props.riskConfig.halfLifeHours}h</span>
          <span className={`rounded border px-1.5 py-0.5 text-xs font-semibold ${RISK_LEVEL_META[currentOrg.level].badgeClass}`}>
            Risk {currentOrg.score.toFixed(1)} · {currentOrg.level}
          </span>
          <span className="text-xs text-slate-500 dark:text-slate-400">분석 이벤트 {currentOrg.eventCount}건 반영</span>
          <span className="text-xs text-slate-500 dark:text-slate-400">API 키 활성 {props.apiKeys.filter((k) => k.status === 'ACTIVE').length}개 · 사용자 {props.users.length}명</span>
        </div>
      </section>

      <div className="flex flex-wrap gap-1" role="tablist" aria-label="설정 탭">
        {TABS.map((t) => (
          <button key={t.id} type="button" role="tab" aria-selected={tab === t.id} onClick={() => setTab(t.id)}
            className={`inline-flex items-center gap-1.5 rounded-lg px-3.5 py-2 text-sm font-semibold ${tab === t.id ? 'bg-blue-600 text-white' : 'border border-slate-200 text-slate-600 hover:bg-slate-100 dark:border-slate-700 dark:text-slate-300 dark:hover:bg-slate-800'}`}>
            {t.label}
            {t.id === 'risk' && riskDirty && <span className="h-2 w-2 rounded-full bg-red-500" title="저장되지 않은 변경" />}
          </button>
        ))}
      </div>
      <p className="-mt-3 text-xs text-slate-500 dark:text-slate-400">{TABS.find((t) => t.id === tab)?.desc}</p>

      {tab === 'risk' && (
        <Card title="위험도 엔진 설정" desc="저장 즉시 대시보드 Risk Score에 반영됩니다.">
          <div className="space-y-5">
            <div>
              <label className="flex items-center justify-between text-sm font-medium text-slate-700 dark:text-slate-200">
                포화 상수 K <span className="font-mono tabular-nums">{parseSaturationK(draftK).toFixed(1)} (30~500)</span>
              </label>
              <input type="range" min={30} max={500} step={5} value={draftK} onChange={(e) => setDraftK(Number(e.target.value))} className="mt-2 w-full accent-blue-600" />
              <p className="mt-1 text-xs text-slate-500 dark:text-slate-400">
                예상 등급 프리뷰: <span className={`rounded border px-1.5 py-0.5 text-xs font-semibold ${RISK_LEVEL_META[previewLevel.level].badgeClass}`}>{previewLevel.score.toFixed(1)}점 · {previewLevel.level} ({RISK_LEVEL_META[previewLevel.level].labelKo})</span>
                <span className="ml-2">K가 작을수록 점수가 빠르게 포화됩니다.</span>
              </p>
            </div>

            <div className="grid gap-3 sm:grid-cols-2">
              <label className="space-y-1 text-sm text-slate-600 dark:text-slate-300">시간 감쇠 반감기 (시간)
                <input type="number" min={0.5} max={72} step={0.5} value={draftHalfLife} onChange={(e) => setDraftHalfLife(Number(e.target.value))} className={inputCls + ' w-full'} />
              </label>
              {/* [F06] 킬체인 상관분석 시간 창: 같은 공격자 IP·자산 이벤트의 인접 간격
                  이 이 값을 초과하면 새로운 공격 흐름으로 분리되어 별칭 killChainId를 받는다. */}
              <label className="space-y-1 text-sm text-slate-600 dark:text-slate-300">킬체인 시간 창 (분, 1~240)
                <input type="number" min={1} max={240} step={5} value={draftKillChainWindow} onChange={(e) => setDraftKillChainWindow(Number(e.target.value))} className={inputCls + ' w-full'} />
              </label>
            </div>

            <div>
              <div className="mb-2 text-sm font-medium text-slate-700 dark:text-slate-200">공격 유형별 기본 점수 S_attack</div>
              <div className="overflow-x-auto">
                <table className="w-full min-w-[420px] text-left text-sm">
                  <thead><tr className="border-b border-slate-200 text-xs text-slate-500 dark:border-slate-800"><th className="py-2 pr-3 font-medium">공격 유형</th><th className="py-2 font-medium">S_attack (0~25)</th></tr></thead>
                  <tbody>
                    {Object.keys(draftScores).map((k) => (
                      <tr key={k} className="border-b border-slate-100 dark:border-slate-800/60">
                        <td className="py-2 pr-3 font-mono text-xs">{k}</td>
                        <td className="py-2"><input type="number" min={0} max={25} step={0.5} value={draftScores[k]} onChange={(e) => setDraftScores((s) => ({ ...s, [k]: Number(e.target.value) }))} className={inputCls + ' w-28'} /></td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </div>

            <div className="sticky bottom-0 -mx-4 flex items-center gap-2 border-t border-slate-200 bg-white/95 px-4 py-3 backdrop-blur dark:border-slate-800 dark:bg-slate-900/95">
              <span className="text-xs text-slate-500 dark:text-slate-400">
                {riskDirty ? '저장되지 않은 변경이 있습니다.' : '현재 설정이 저장된 상태입니다.'}
              </span>
              <span className="ml-auto flex gap-2">
                <button type="button" onClick={resetRisk} className="inline-flex items-center gap-1.5 rounded-lg border border-slate-200 px-3 py-1.5 text-sm font-medium hover:bg-slate-100 dark:border-slate-700 dark:hover:bg-slate-800"><RotateCcw className="h-4 w-4" /> 기본값 복원</button>
                <button type="button" onClick={saveRisk} className="inline-flex items-center gap-1.5 rounded-lg bg-blue-600 px-3.5 py-1.5 text-sm font-semibold text-white hover:bg-blue-700"><Save className="h-4 w-4" /> 설정 저장</button>
              </span>
            </div>
          </div>
        </Card>
      )}

      {tab === 'integration' && (
        <div className="space-y-5">
          <Card title="로그 수집 API Key" desc="원문은 발급 시 1회만 표시됩니다. 이후 마스킹+해시만 보관합니다.">
            <div className="mb-3 flex flex-wrap gap-2">
              <input value={newKeyName} onChange={(e) => setNewKeyName(e.target.value)} placeholder="키 이름 (예: WAF 수집 에이전트)" className={inputCls + ' flex-1 min-w-[200px]'} />
              <button type="button" onClick={issueKey} className="inline-flex items-center gap-1.5 rounded-lg bg-blue-600 px-3 py-1.5 text-sm font-semibold text-white hover:bg-blue-700"><KeyRound className="h-4 w-4" /> 신규 발급</button>
            </div>
            {props.apiKeys.length === 0 ? <EmptyState message="발급된 API 키가 없습니다." /> : (
              <div className="space-y-2">
                {props.apiKeys.map((k) => (
                  <div key={k.keyId} className="flex flex-wrap items-center gap-3 rounded-lg border border-slate-200 px-3 py-2.5 text-sm dark:border-slate-800">
                    <span className="font-medium">{k.name}</span>
                    <span className="font-mono text-xs text-slate-500 dark:text-slate-400">{k.maskedKey}</span>
                    <span className="font-mono text-xs text-slate-400">{k.keyHashPrefix} · {k.tenantId}</span>
                    <span className={`rounded border px-1.5 py-0.5 text-xs font-semibold ${k.status === 'ACTIVE' ? 'border-emerald-200 bg-emerald-50 text-emerald-700 dark:border-emerald-800 dark:bg-emerald-950/40 dark:text-emerald-300' : 'border-slate-200 bg-slate-100 text-slate-500 dark:border-slate-700 dark:bg-slate-800'}`}>{k.status}</span>
                    <span className="text-xs text-slate-400">최근 사용 {k.lastUsedAt ? k.lastUsedAt.slice(0, 16).replace('T', ' ') : '없음'}</span>
                    {k.status === 'ACTIVE' && (
                      <button type="button" onClick={() => props.onRevokeKey(k.keyId)} className="ml-auto inline-flex items-center gap-1 rounded-lg border border-red-200 px-2.5 py-1 text-xs font-medium text-red-600 hover:bg-red-50 dark:border-red-800 dark:hover:bg-red-950/30"><Trash2 className="h-3.5 w-3.5" /> 폐기</button>
                    )}
                  </div>
                ))}
              </div>
            )}
          </Card>

          <Card title="AI/LLM 엔드포인트" desc="로컬 LM Studio 등 OpenAI 호환 엔드포인트 연결 테스트">
            <div className="flex flex-wrap gap-2">
              <input value={notif.llmEndpoint} onChange={(e) => setNotif((n) => ({ ...n, llmEndpoint: e.target.value }))} placeholder="http://localhost:1235/v1" className={inputCls + ' flex-1 min-w-[240px] font-mono'} />
              <button type="button" onClick={testLlm} className="rounded-lg border border-slate-200 px-3 py-1.5 text-sm font-medium hover:bg-slate-100 dark:border-slate-700 dark:hover:bg-slate-800">연결 테스트</button>
              <button type="button" onClick={() => { props.onSaveNotification(notif); props.notify('연동 설정을 저장했습니다.'); }} className="rounded-lg bg-blue-600 px-3 py-1.5 text-sm font-semibold text-white hover:bg-blue-700">저장</button>
            </div>
            {llmStatus && <p className="mt-2 text-xs text-slate-500 dark:text-slate-400">{llmStatus}</p>}
          </Card>

          <Card title="알림 채널">
            <div className="grid gap-3 sm:grid-cols-3">
              <label className="space-y-1 text-xs font-medium text-slate-500 dark:text-slate-400">개인 이메일<input value={notif.email} onChange={(e) => setNotif((n) => ({ ...n, email: e.target.value }))} className={inputCls + ' w-full'} placeholder="analyst@certlab.work" /></label>
              <label className="space-y-1 text-xs font-medium text-slate-500 dark:text-slate-400">Telegram Bot Token<input value={notif.telegramBotToken} onChange={(e) => setNotif((n) => ({ ...n, telegramBotToken: e.target.value }))} className={inputCls + ' w-full font-mono'} placeholder="토큰 (마스킹 보관 대상)" /></label>
              <label className="space-y-1 text-xs font-medium text-slate-500 dark:text-slate-400">Telegram Chat ID<input value={notif.telegramChatId} onChange={(e) => setNotif((n) => ({ ...n, telegramChatId: e.target.value }))} className={inputCls + ' w-full font-mono'} placeholder="chat_id" /></label>
            </div>
            <div className="mt-3 flex gap-2">
              <button type="button" onClick={() => { props.onSaveNotification(notif); props.notify('알림 채널을 저장했습니다.'); }} className="rounded-lg bg-blue-600 px-3 py-1.5 text-sm font-semibold text-white hover:bg-blue-700">저장</button>
              <button type="button" onClick={() => { void testTelegram(); }} className="inline-flex items-center gap-1.5 rounded-lg border border-slate-200 px-3 py-1.5 text-sm font-medium hover:bg-slate-100 dark:border-slate-700 dark:hover:bg-slate-800"><Send className="h-4 w-4" /> 테스트 알림 발송</button>
            </div>
          </Card>
        </div>
      )}

      {tab === 'users' && (
        <Card title="사용자 및 권한 (RBAC)" desc="초대(이름·이메일·역할·초기 비밀번호)·역할 변경·비밀번호 초기화·삭제 작업은 감사 로그에 기록됩니다. 초대된 사용자는 첫 로그인 시 본인 비밀번호로 변경하도록 안내됩니다." right={
          <button type="button" onClick={() => { setInviteOpen(true); setInviteError(null); }} className="inline-flex items-center gap-1.5 rounded-lg bg-blue-600 px-3 py-1.5 text-xs font-semibold text-white hover:bg-blue-700"><UserPlus className="h-3.5 w-3.5" /> 사용자 초대</button>
        }>
          {props.usersError && (
            <p className="mb-3 rounded-lg border border-red-200 bg-red-50 p-2.5 text-xs text-red-700 dark:border-red-800 dark:bg-red-950/40 dark:text-red-300">{props.usersError}</p>
          )}
          {props.users.length === 0 ? <EmptyState message={props.usersLoading ? '사용자를 불러오는 중…' : '등록된 사용자가 없습니다.'} /> : (
            <div className="overflow-x-auto">
              <table className="w-full min-w-[720px] text-left text-sm">
                <thead><tr className="border-b border-slate-200 text-xs text-slate-500 dark:border-slate-800"><th className="py-2 pr-3 font-medium">이름</th><th className="py-2 pr-3 font-medium">이메일</th><th className="py-2 pr-3 font-medium">역할</th><th className="py-2 pr-3 font-medium">상태</th><th className="py-2 pr-3 font-medium">실패 횟수</th><th className="py-2 pr-3 font-medium">마지막 로그인</th><th className="py-2 font-medium">액션</th></tr></thead>
                <tbody>
                  {props.users.map((u) => (
                    <tr key={u.userId} className="border-b border-slate-100 dark:border-slate-800/60">
                      <td className="py-2.5 pr-3 font-medium">
                        {u.name}
                        {u.mustChangePassword && (
                          <span className="ml-1.5 whitespace-nowrap rounded border border-amber-200 bg-amber-50 px-1.5 py-0.5 text-[10px] font-semibold text-amber-700 dark:border-amber-800 dark:bg-amber-950/40 dark:text-amber-300" title="관리자가 설정한 초기 비밀번호 — 로그인 후 본인 비밀번호로 변경해야 합니다">변경 필요</span>
                        )}
                      </td>
                      <td className="py-2.5 pr-3 font-mono text-xs">{u.email}</td>
                      <td className="py-2.5 pr-3">
                        <select
                          value={u.role}
                          onChange={(e) => {
                            const next = e.target.value as UserRole;
                            setUsersActionError(null);
                            Promise.resolve(props.onRoleChange(u.userId, next))
                              .catch((err: unknown) => setUsersActionError(err instanceof Error ? err.message : '역할 변경에 실패했습니다.'));
                          }}
                          className={inputCls} aria-label="역할"
                        >
                          {(['ADMIN', 'ANALYST', 'VIEWER', 'RESPONDER'] as UserRole[]).map((r) => <option key={r} value={r}>{r}</option>)}
                        </select>
                      </td>
                      <td className="py-2.5 pr-3"><span className={`rounded border px-1.5 py-0.5 text-xs font-semibold ${u.status === 'ACTIVE' ? 'border-emerald-200 bg-emerald-50 text-emerald-700 dark:border-emerald-800 dark:bg-emerald-950/40 dark:text-emerald-300' : 'border-red-200 bg-red-50 text-red-700 dark:border-red-800 dark:bg-red-950/40 dark:text-red-300'}`}>{u.status}</span></td>
                      <td className="py-2.5 pr-3 tabular-nums">{u.failedLogins}</td>
                      <td className="py-2.5 pr-3 font-mono text-xs tabular-nums">{u.lastLoginAt ? u.lastLoginAt.slice(0, 16).replace('T', ' ') : '-'}</td>
                      <td className="py-2.5">
                        <div className="flex flex-wrap items-center gap-1.5">
                          {u.status === 'LOCKED' && <button type="button" onClick={() => props.onUnlockUser(u.userId)} className="rounded-lg border border-slate-200 px-2.5 py-1 text-xs font-medium hover:bg-slate-100 dark:border-slate-700 dark:hover:bg-slate-800">잠금 해제</button>}
                          <button type="button" onClick={() => { setResetTarget(u); setResetPassword(generateStrongPassword(16)); setResetError(null); }} className="inline-flex items-center gap-1 rounded-lg border border-slate-200 px-2.5 py-1 text-xs font-medium hover:bg-slate-100 dark:border-slate-700 dark:hover:bg-slate-800"><KeyRound className="h-3.5 w-3.5" /> 비밀번호 초기화</button>
                          {confirmDeleteId === u.userId ? (
                            <>
                              <button type="button" onClick={() => deleteUser(u)} className="rounded-lg border border-red-300 bg-red-600 px-2.5 py-1 text-xs font-semibold text-white hover:bg-red-700">삭제 확인</button>
                              <button type="button" onClick={() => setConfirmDeleteId(null)} className="rounded-lg border border-slate-200 px-2.5 py-1 text-xs font-medium hover:bg-slate-100 dark:border-slate-700 dark:hover:bg-slate-800">취소</button>
                            </>
                          ) : (
                            <button type="button" onClick={() => { setUsersActionError(null); setConfirmDeleteId(u.userId); }} className="inline-flex items-center gap-1 rounded-lg border border-red-200 px-2.5 py-1 text-xs font-medium text-red-600 hover:bg-red-50 dark:border-red-800 dark:hover:bg-red-950/30"><Trash2 className="h-3.5 w-3.5" /> 삭제</button>
                          )}
                        </div>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
          {usersActionError && (
            <p className="mt-3 rounded-lg border border-red-200 bg-red-50 p-2.5 text-xs text-red-700 dark:border-red-800 dark:bg-red-950/40 dark:text-red-300">{usersActionError}</p>
          )}
          {inviteOpen && (
            <div className="mt-4 space-y-3 rounded-lg border border-slate-200 p-3 dark:border-slate-800">
              <div className="flex items-center justify-between"><span className="text-sm font-semibold">사용자 초대</span>
                <button type="button" onClick={() => { setInviteOpen(false); setInviteError(null); }} aria-label="닫기"><X className="h-4 w-4" /></button></div>
              <p className="text-xs leading-relaxed text-slate-500 dark:text-slate-400">이름·이메일·역할·접속 비밀번호를 한 번에 설정합니다. 초기 비밀번호는 사용자에게 직접 전달하고, 첫 로그인 시 본인이 비밀번호를 변경하도록 안내합니다.</p>
              <div className="grid gap-2 sm:grid-cols-4">
                <input value={inviteName} onChange={(e) => setInviteName(e.target.value)} placeholder="이름" className={inputCls} autoComplete="off" />
                <input value={inviteEmail} onChange={(e) => setInviteEmail(e.target.value)} placeholder="이메일" type="email" className={inputCls} autoComplete="off" />
                <select value={inviteRole} onChange={(e) => setInviteRole(e.target.value as UserRole)} className={inputCls} aria-label="초대 역할">
                  {(['ADMIN', 'ANALYST', 'VIEWER', 'RESPONDER'] as UserRole[]).map((r) => <option key={r} value={r}>{r}</option>)}
                </select>
                <div className="flex gap-1.5">
                  <input value={invitePassword} onChange={(e) => setInvitePassword(e.target.value)} placeholder="초기 비밀번호 (10자 이상)" className={inputCls + ' flex-1 font-mono'} autoComplete="off" />
                  <button type="button" onClick={() => setInvitePassword(generateStrongPassword(16))} className="shrink-0 rounded-lg border border-slate-200 px-2 py-1.5 text-xs font-medium hover:bg-slate-100 dark:border-slate-700 dark:hover:bg-slate-800" title="무작위 비밀번호 생성">생성</button>
                </div>
              </div>
              {inviteError && <p className="rounded-lg border border-red-200 bg-red-50 p-2 text-xs text-red-700 dark:border-red-800 dark:bg-red-950/40 dark:text-red-300">{inviteError}</p>}
              <div className="flex justify-end">
                <button type="button" disabled={inviteSubmitting || !inviteName.trim() || !inviteEmail.trim() || invitePassword.trim().length < 10}
                  onClick={() => {
                    setInviteSubmitting(true); setInviteError(null);
                    Promise.resolve(props.onInviteUser({ name: inviteName.trim(), email: inviteEmail.trim(), role: inviteRole, password: invitePassword }))
                      .then(() => { setInviteOpen(false); setInviteName(''); setInviteEmail(''); setInvitePassword(''); })
                      .catch((err: unknown) => setInviteError(err instanceof Error ? err.message : '초대에 실패했습니다.'))
                      .finally(() => setInviteSubmitting(false));
                  }}
                  className="rounded-lg bg-blue-600 px-3 py-1.5 text-sm font-semibold text-white hover:bg-blue-700 disabled:opacity-40">
                  {inviteSubmitting ? '초대 중…' : '초대 발송'}
                </button>
              </div>
            </div>
          )}
        </Card>
      )}

      {tab === 'assets' && (
        <Card title="자산 중요도 관리" desc="asset_criticality 0.8~1.5 · 저장 시 Risk Score 즉시 재계산">
          {props.assets.length === 0 ? <EmptyState message="자산이 없습니다. 로그 분석 후 자산이 도출됩니다." /> : (
            <>
              <div className="space-y-2">
                {props.assets.map((a) => {
                  const val = assetDraft[a.assetId] ?? parseAssetCriticality(a.criticalityWeight);
                  return (
                    <div key={a.assetId} className="flex flex-wrap items-center gap-3 rounded-lg border border-slate-200 px-3 py-2.5 dark:border-slate-800">
                      <span className="min-w-[180px] flex-1 text-sm font-medium">{a.name}</span>
                      <span className="font-mono text-xs text-slate-400">{a.ports.join(', ')}</span>
                      <input type="range" min={ASSET_CRITICALITY_MIN} max={ASSET_CRITICALITY_MAX} step={ASSET_CRITICALITY_STEP} value={val}
                        onChange={(e) => setAssetDraft((d) => ({ ...d, [a.assetId]: parseAssetCriticality(Number(e.target.value)) }))}
                        className="w-40 accent-blue-600" aria-label={`${a.name} 중요도`} />
                      <input type="number" min={ASSET_CRITICALITY_MIN} max={ASSET_CRITICALITY_MAX} step={ASSET_CRITICALITY_STEP} value={val}
                        onChange={(e) => setAssetDraft((d) => ({ ...d, [a.assetId]: parseAssetCriticality(Number(e.target.value)) }))}
                        className={inputCls + ' w-20 tabular-nums'} aria-label={`${a.name} 중요도 수치`} />
                    </div>
                  );
                })}
              </div>
              <button type="button" onClick={() => props.onSaveAssetCriticality(assetDraft)} className="mt-3 inline-flex items-center gap-1.5 rounded-lg bg-blue-600 px-3.5 py-1.5 text-sm font-semibold text-white hover:bg-blue-700"><Save className="h-4 w-4" /> 저장 및 재계산</button>
            </>
          )}
        </Card>
      )}

      {tab === 'audit' && (
        <Card title="감사 로그 (Audit Log)" desc="설정 변경 · API 키 · 라벨링 · 억제 · 권한 변경 이력" right={
          <button type="button" onClick={() => downloadCsv('audit-logs.csv', [['audit_id', 'actor', 'action', 'target', 'before', 'after', 'timestamp'], ...props.auditLogs.map((a) => [a.auditId, a.actor, a.action, a.target, a.beforeValue, a.afterValue, a.createdAt])])}
            className="rounded-lg border border-slate-200 px-3 py-1.5 text-xs font-medium hover:bg-slate-100 dark:border-slate-700 dark:hover:bg-slate-800">CSV 다운로드</button>
        }>
          {props.auditLogs.length === 0 ? <EmptyState message="감사 로그가 없습니다." /> : (
            <div className="overflow-x-auto">
              <table className="w-full min-w-[760px] text-left text-sm">
                <thead><tr className="border-b border-slate-200 text-xs text-slate-500 dark:border-slate-800"><th className="py-2 pr-3 font-medium">시각</th><th className="py-2 pr-3 font-medium">행위자</th><th className="py-2 pr-3 font-medium">동작</th><th className="py-2 pr-3 font-medium">대상</th><th className="py-2 font-medium">이전 → 이후</th></tr></thead>
                <tbody>
                  {props.auditLogs.map((a) => (
                    <tr key={a.auditId} className="border-b border-slate-100 dark:border-slate-800/60">
                      <td className="whitespace-nowrap py-2.5 pr-3 font-mono text-xs tabular-nums">{a.createdAt.slice(0, 16).replace('T', ' ')}</td>
                      <td className="py-2.5 pr-3 font-mono text-xs">{a.actor}</td>
                      <td className="py-2.5 pr-3 font-mono text-xs font-semibold">{a.action}</td>
                      <td className="py-2.5 pr-3">{a.target}</td>
                      <td className="py-2.5 font-mono text-xs text-slate-500 dark:text-slate-400">{a.beforeValue} → {a.afterValue}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </Card>
      )}

      {/* API 키 발급 1회 원문 모달 */}
      {plainKey && (
        <div className="fixed inset-0 z-50 flex items-center justify-center bg-slate-950/50 p-4" role="dialog" aria-modal="true" aria-label="API 키 발급 완료">
          <div className="w-full max-w-md space-y-3 rounded-xl bg-white p-5 shadow-2xl dark:bg-slate-900">
            <div className="text-sm font-semibold">API 키가 발급되었습니다</div>
            <p className="text-xs leading-relaxed text-slate-500 dark:text-slate-400">이 원문은 지금 한 번만 표시됩니다. 이후에는 마스킹된 값만 조회할 수 있습니다.</p>
            <div className="flex items-center gap-2 rounded-lg bg-slate-50 p-2.5 font-mono text-xs break-all dark:bg-slate-950">{plainKey}
              <button type="button" onClick={() => { void navigator.clipboard?.writeText(plainKey); props.notify('API 키를 복사했습니다.'); }} className="ml-auto shrink-0 rounded border border-slate-200 p-1.5 hover:bg-slate-100 dark:border-slate-700 dark:hover:bg-slate-800" aria-label="복사"><Copy className="h-3.5 w-3.5" /></button>
            </div>
            <button type="button" onClick={() => setPlainKey(null)} className="w-full rounded-lg bg-blue-600 py-2 text-sm font-semibold text-white hover:bg-blue-700">확인</button>
          </div>
        </div>
      )}

      {/* [사용자 관리] 비밀번호 초기화 모달 */}
      {resetTarget && (
        <div className="fixed inset-0 z-50 flex items-center justify-center bg-slate-950/50 p-4" role="dialog" aria-modal="true" aria-label="비밀번호 초기화">
          <div className="w-full max-w-md space-y-3 rounded-xl bg-white p-5 shadow-2xl dark:bg-slate-900">
            <div className="text-sm font-semibold">비밀번호 초기화 — {resetTarget.name} ({resetTarget.email})</div>
            <p className="text-xs leading-relaxed text-slate-500 dark:text-slate-400">
              초기화하면 해당 사용자의 모든 세션이 무효화됩니다. 직접 지정하거나 생성 버튼을 눌러 무작위 비밀번호(16자)를 사용할 수 있습니다. 10~128자, 대/소문자·숫자·기호를 포함해야 합니다.
            </p>
            <div className="flex gap-1.5">
              <input value={resetPassword} onChange={(e) => setResetPassword(e.target.value)} placeholder="새 비밀번호" className={inputCls + ' flex-1 font-mono'} autoComplete="off" />
              <button type="button" onClick={() => setResetPassword(generateStrongPassword(16))} className="shrink-0 rounded-lg border border-slate-200 px-2 py-1.5 text-xs font-medium hover:bg-slate-100 dark:border-slate-700 dark:hover:bg-slate-800">생성</button>
            </div>
            {resetError && <p className="rounded-lg border border-red-200 bg-red-50 p-2 text-xs text-red-700 dark:border-red-800 dark:bg-red-950/40 dark:text-red-300">{resetError}</p>}
            <div className="flex justify-end gap-1.5">
              <button type="button" onClick={() => { setResetTarget(null); setResetError(null); setResetPlain(null); }} className="rounded-lg border border-slate-200 px-3 py-1.5 text-sm font-medium hover:bg-slate-100 dark:border-slate-700 dark:hover:bg-slate-800">취소</button>
              <button type="button" disabled={resetSubmitting || resetPassword.length < 10 || resetPassword.length > 128}
                onClick={() => {
                  setResetSubmitting(true); setResetError(null);
                  Promise.resolve(props.onResetPassword(resetTarget.userId, resetPassword))
                    .then((data) => { setResetTarget(null); setResetPassword(''); if (data && 'generatedPassword' in data && data.generatedPassword) setResetPlain({ email: resetTarget.email, password: data.generatedPassword }); else props.notify('비밀번호를 초기화했습니다. 새 비밀번호를 사용자 본인에게 전달하세요.'); })
                    .catch((err: unknown) => setResetError(err instanceof Error ? err.message : '비밀번호 초기화에 실패했습니다.'))
                    .finally(() => setResetSubmitting(false));
                }}
                className="rounded-lg bg-blue-600 px-3 py-1.5 text-sm font-semibold text-white hover:bg-blue-700 disabled:opacity-40">
                {resetSubmitting ? '초기화 중…' : '초기화'}
              </button>
            </div>
          </div>
        </div>
      )}

      {/* [사용자 관리] 서버 생성 비밀번호 1회 표기 모달 */}
      {resetPlain && (
        <div className="fixed inset-0 z-50 flex items-center justify-center bg-slate-950/50 p-4" role="dialog" aria-modal="true" aria-label="비밀번호 초기화 완료">
          <div className="w-full max-w-md space-y-3 rounded-xl bg-white p-5 shadow-2xl dark:bg-slate-900">
            <div className="text-sm font-semibold">비밀번호가 초기화되었습니다</div>
            <p className="text-xs leading-relaxed text-slate-500 dark:text-slate-400">
              아래 비밀번호는 지금 한 번만 표시됩니다. {resetPlain.email} 사용자에게 직접 전달하고, 첫 로그인 후 본인이 변경하도록 안내하세요.
            </p>
            <div className="flex items-center gap-2 rounded-lg bg-slate-50 p-2.5 font-mono text-xs break-all dark:bg-slate-950">{resetPlain.password}
              <button type="button" onClick={() => { void navigator.clipboard?.writeText(resetPlain.password); props.notify('비밀번호를 복사했습니다.'); }} className="ml-auto shrink-0 rounded border border-slate-200 p-1.5 hover:bg-slate-100 dark:border-slate-700 dark:hover:bg-slate-800" aria-label="복사"><Copy className="h-3.5 w-3.5" /></button>
            </div>
            <button type="button" onClick={() => setResetPlain(null)} className="w-full rounded-lg bg-blue-600 py-2 text-sm font-semibold text-white hover:bg-blue-700">확인</button>
          </div>
        </div>
      )}
    </div>
  );
};
