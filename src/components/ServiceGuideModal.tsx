import React, { useEffect } from 'react';
// [F10] 버전 핀이 걸린 공식 카탈로그 메타데이터 — 화면 버전 표기와 데이터 버전 일치.
import { ATTACK_CATALOG_META } from '../data/generated/attackCatalogMeta';
import {
  Activity,
  ArrowRight,
  BookOpen,
  CheckCircle2,
  Database,
  GitBranch,
  MessageSquare,
  Search,
  ShieldCheck,
  SlidersHorizontal,
  Upload,
  X,
} from 'lucide-react';

interface ServiceGuideModalProps {
  open: boolean;
  onClose: () => void;
  onOpenContact?: () => void;
}

const SCREEN_GUIDE = [
  {
    title: 'ATT&CK 히트맵',
    description: 'ATT&CK 전술 × 기법 매트릭스에서 탐지 이력을 확인하고, CAPEC 매핑 공백을 AI 추론으로 보완합니다.',
  },
  {
    title: '로그 수집 설정',
    description: '보안장비·서버·DB 로그 포맷을 등록하거나 로그 파일을 업로드하고 대상 자산을 지정합니다.',
  },
  {
    title: '로그 분석 & 공격 흐름',
    description: '시계열 추이, 목적지 포트 분포, 5단계 공격 흐름(Src IP → Asset:Port → ATT&CK → CAPEC → CWE)을 봅니다.',
  },
  {
    title: '데이터 라벨링 & 지식 DB',
    description: 'AI 사전 라벨을 검수해 Gold로 확정하고, 로컬 RAG 검색·Sigma 초안·STIX 번들을 생성합니다.',
  },
  {
    title: '킬체인 탐지 관제',
    description: '이기종 로그를 정규화·분석하고 동일 출발지의 다단계 전술을 킬체인 인시던트로 승격합니다.',
  },
  {
    title: '위협 모델링',
    description: '서비스 아키텍처와 기술 스택을 입력하면 ATT&CK/CAPEC/CWE 기반 위협과 DevSecOps 게이트를 도출합니다.',
  },
  {
    title: '온톨로지 & STIX',
    description: 'ATT&CK ↔ CAPEC ↔ CWE ↔ CVE 관계를 탐색하고 STIX 2.1 Bundle을 가져오거나 내보냅니다.',
  },
];

const USAGE_STEPS = [
  {
    title: '로그 준비',
    description: 'WAF·NGFW·SIEM·서버·DB에서 로그를 내보냅니다. CEF, LEEF, JSON/NDJSON, Syslog, CSV, CLF, WELF, GELF, Key=Value를 지원합니다.',
    icon: Upload,
  },
  {
    title: '로그 업로드 또는 로그 소스 등록',
    description: '로그 수집 설정에서 파일을 업로드하면 포맷을 자동 감지합니다. 반복 수집은 제조사·포맷·대상 자산을 등록해 두세요.',
    icon: Database,
  },
  {
    title: '분석 결과 확인',
    description: '로그 분석 & 공격 흐름에서 시계열·포트·공격 흐름·라벨 상태를 확인하고, 필요하면 ATT&CK 히트맵으로 이동합니다.',
    icon: Activity,
  },
  {
    title: '라벨 검수 → Gold 확정',
    description: '데이터 라벨링 & 지식 DB에서 AI_PRELABELED/PENDING 건을 검토합니다. Gold 확정 시 중복을 제거하고 지식 DB에 적재합니다.',
    icon: ShieldCheck,
  },
  {
    title: '지식 재활용',
    description: '축적된 Gold로 로컬 RAG 유사도 검색, Sigma YAML 초안 합성, STIX 2.1 번들 내보내기를 수행합니다.',
    icon: GitBranch,
  },
  {
    title: '문의 / 지원',
    description: '헤더 또는 푸터의 문의하기에서 서비스 오류·일반 문의·사업 제휴·보안 신고를 접수하면 관리자 Telegram으로 전달됩니다.',
    icon: MessageSquare,
  },
];

export const ServiceGuideModal: React.FC<ServiceGuideModalProps> = ({
  open,
  onClose,
  onOpenContact,
}) => {
  useEffect(() => {
    if (!open) return;
    const handleKey = (event: KeyboardEvent) => {
      if (event.key === 'Escape') onClose();
    };
    document.addEventListener('keydown', handleKey);
    const previousOverflow = document.body.style.overflow;
    document.body.style.overflow = 'hidden';
    return () => {
      document.removeEventListener('keydown', handleKey);
      document.body.style.overflow = previousOverflow;
    };
  }, [open, onClose]);

  if (!open) return null;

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
        aria-labelledby="service-guide-title"
        className="my-4 w-full max-w-4xl rounded-xl border border-slate-200 bg-white shadow-2xl dark:border-slate-800 dark:bg-slate-900"
      >
        <div className="flex items-start justify-between gap-3 border-b border-slate-200 p-5 dark:border-slate-800">
          <div className="flex items-start gap-2.5">
            <div className="rounded-lg bg-blue-50 p-2 text-blue-600 dark:bg-blue-950/50 dark:text-blue-400">
              <BookOpen className="h-4 w-4" />
            </div>
            <div>
              <h2 id="service-guide-title" className="text-sm font-semibold text-slate-900 dark:text-slate-100">
                서비스 개요 &amp; 사용법
              </h2>
              <p className="mt-0.5 text-xs text-slate-500 dark:text-slate-400">
                ThreatGraph SecOps의 목적, 화면별 사용법, 데이터·보안 원칙을 한 번에 확인하세요.
              </p>
            </div>
          </div>
          <button
            type="button"
            onClick={onClose}
            className="rounded p-1 text-slate-400 hover:bg-slate-100 hover:text-slate-700 dark:hover:bg-slate-800 dark:hover:text-slate-200"
            aria-label="사용 안내 닫기"
          >
            <X className="h-4 w-4" />
          </button>
        </div>

        <div className="max-h-[70vh] space-y-6 overflow-y-auto p-5">
          {/* 서비스 개요 */}
          <section className="space-y-3">
            <div className="flex items-center gap-2">
              <Search className="h-4 w-4 text-blue-600 dark:text-blue-400" />
              <h3 className="text-xs font-semibold text-slate-900 dark:text-slate-100">서비스 개요</h3>
            </div>
            <p className="text-xs leading-relaxed text-slate-600 dark:text-slate-400">
              ThreatGraph SecOps는 공격자의 <strong className="text-slate-800 dark:text-slate-200">목표(ATT&amp;CK)</strong>와
              <strong className="text-slate-800 dark:text-slate-200"> 구체적 약점(CAPEC → CWE → CVE)</strong>을 하나의 그래프 온톨로지로
              연결하고, 위협 모델링부터 로그 수집·분석·라벨링·킬체인 탐지까지 이어주는 보안 관제 콘솔입니다.
            </p>
            <div className="grid grid-cols-1 gap-2 sm:grid-cols-3">
              {[
                {
                  title: 'L1 공개 온톨로지',
                  // [F10] 버전은 데이터 메타데이터에서 파생 — 화면/데이터 버전 일치 보장
                  description: `ATT&CK v${ATTACK_CATALOG_META.catalogVersion} · CAPEC v3.9 · CWE · CVE · STIX ${ATTACK_CATALOG_META.specVersion}`,
                  icon: Database,
                },
                {
                  title: 'L2 독점 지식 DB',
                  description: 'Gold/Benign 라벨 · 자산 가중치 · 로컬 RAG · 테넌트 격리',
                  icon: ShieldCheck,
                },
                {
                  title: 'L3 파생 탐지 룰',
                  description: 'Sigma YAML 초안 · STIX 2.1 Bundle · 스냅샷/롤백',
                  icon: GitBranch,
                },
              ].map((card) => {
                const Icon = card.icon;
                return (
                  <div
                    key={card.title}
                    className="rounded-lg border border-slate-200 bg-slate-50/60 p-3 dark:border-slate-800 dark:bg-slate-800/40"
                  >
                    <div className="flex items-center gap-1.5 text-xs font-semibold text-slate-800 dark:text-slate-200">
                      <Icon className="h-3.5 w-3.5 text-blue-600 dark:text-blue-400" />
                      {card.title}
                    </div>
                    <p className="mt-1 text-xs leading-relaxed text-slate-500 dark:text-slate-400">
                      {card.description}
                    </p>
                  </div>
                );
              })}
            </div>
          </section>

          {/* 화면 안내 */}
          <section className="space-y-2">
            <div className="flex items-center gap-2">
              <Activity className="h-4 w-4 text-blue-600 dark:text-blue-400" />
              <h3 className="text-xs font-semibold text-slate-900 dark:text-slate-100">주요 화면</h3>
            </div>
            <div className="grid grid-cols-1 gap-2 sm:grid-cols-2">
              {SCREEN_GUIDE.map((screen, index) => (
                <div
                  key={screen.title}
                  className="rounded-lg border border-slate-200 p-3 dark:border-slate-800"
                >
                  <div className="flex items-center gap-1.5 text-xs font-semibold text-slate-800 dark:text-slate-200">
                    <span className="flex h-4 w-4 items-center justify-center rounded bg-blue-100 font-mono text-xs text-blue-700 dark:bg-blue-950/60 dark:text-blue-300">
                      {index + 1}
                    </span>
                    {screen.title}
                  </div>
                  <p className="mt-1 text-xs leading-relaxed text-slate-500 dark:text-slate-400">
                    {screen.description}
                  </p>
                </div>
              ))}
            </div>
          </section>

          {/* 사용법 */}
          <section className="space-y-2">
            <div className="flex items-center gap-2">
              <CheckCircle2 className="h-4 w-4 text-blue-600 dark:text-blue-400" />
              <h3 className="text-xs font-semibold text-slate-900 dark:text-slate-100">빠른 사용법</h3>
            </div>
            <ol className="space-y-2">
              {USAGE_STEPS.map((step, index) => {
                const Icon = step.icon;
                return (
                  <li
                    key={step.title}
                    className="flex items-start gap-2.5 rounded-lg border border-slate-200 p-3 dark:border-slate-800"
                  >
                    <div className="flex h-6 w-6 shrink-0 items-center justify-center rounded-full bg-blue-50 text-blue-600 dark:bg-blue-950/50 dark:text-blue-400">
                      <Icon className="h-3.5 w-3.5" />
                    </div>
                    <div className="min-w-0">
                      <div className="flex items-center gap-1.5 text-xs font-semibold text-slate-800 dark:text-slate-200">
                        <span className="font-mono text-xs text-slate-400">{index + 1}.</span>
                        {step.title}
                      </div>
                      <p className="mt-0.5 text-xs leading-relaxed text-slate-500 dark:text-slate-400">
                        {step.description}
                      </p>
                    </div>
                  </li>
                );
              })}
            </ol>
          </section>

          {/* 데이터·보안 원칙 */}
          <section className="space-y-2">
            <div className="flex items-center gap-2">
              <SlidersHorizontal className="h-4 w-4 text-blue-600 dark:text-blue-400" />
              <h3 className="text-xs font-semibold text-slate-900 dark:text-slate-100">데이터 &amp; 보안 원칙</h3>
            </div>
            <div className="grid grid-cols-1 gap-2 sm:grid-cols-2">
              {[
                '자산 중요도 1.00x~2.00x를 위험 점수에 반영합니다.',
                '라벨 상태는 GOLD / AI_PRELABELED / BENIGN / PENDING으로 관리합니다.',
                '로그와 프롬프트는 외부 LLM 호출 전에 PII(이메일·전화번호·주민번호·JWT)를 마스킹합니다.',
                '개발 모드에서만 시드 데이터를 표시하고, 운영 배포에서는 업로드·분석된 로그만 표시합니다.',
                'Telegram 봇 토큰 등 시크릿은 서버 환경 변수로만 관리하고 브라우저 번들에 포함하지 않습니다.',
                '문의 내용은 관리자 Telegram 알림으로만 전달하며 서버에 저장하지 않습니다.',
              ].map((item) => (
                <div
                  key={item}
                  className="flex items-start gap-1.5 rounded-lg bg-slate-50 px-2.5 py-2 text-xs leading-relaxed text-slate-600 dark:bg-slate-800/40 dark:text-slate-400"
                >
                  <CheckCircle2 className="mt-0.5 h-3 w-3 shrink-0 text-emerald-600 dark:text-emerald-400" />
                  <span>{item}</span>
                </div>
              ))}
            </div>
          </section>
        </div>

        <div className="flex flex-wrap items-center justify-between gap-2 border-t border-slate-200 p-4 dark:border-slate-800">
          <div className="text-xs text-slate-400 dark:text-slate-500">
            {/* [F10] 버전 표기는 데이터 메타데이터에서 파생 — 화면 버전과 데이터 버전 일치 */}
            {`ATT&CK v${ATTACK_CATALOG_META.catalogVersion} · CAPEC v3.9 · STIX ${ATTACK_CATALOG_META.specVersion}`}
          </div>
          <div className="flex items-center gap-2">
            {onOpenContact && (
              <button
                type="button"
                onClick={() => {
                  onClose();
                  onOpenContact();
                }}
                className="inline-flex items-center gap-1.5 rounded-lg border border-slate-200 px-3 py-1.5 text-xs font-medium text-slate-700 hover:bg-slate-50 dark:border-slate-700 dark:text-slate-300 dark:hover:bg-slate-800"
              >
                <MessageSquare className="h-3.5 w-3.5" />
                문의하기
              </button>
            )}
            <button
              type="button"
              onClick={onClose}
              className="inline-flex items-center gap-1.5 rounded-lg bg-blue-600 px-4 py-1.5 text-xs font-semibold text-white hover:bg-blue-700"
            >
              확인
              <ArrowRight className="h-3.5 w-3.5" />
            </button>
          </div>
        </div>
      </div>
    </div>
  );
};
