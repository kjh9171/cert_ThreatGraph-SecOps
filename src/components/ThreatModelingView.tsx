import React, { useState } from 'react';
import {
  CheckSquare,
  Download,
  Loader2,
  Play,
  ShieldCheck,
  AlertTriangle,
  Layers,
  Code2,
} from 'lucide-react';
import type { AssetConfig, ThreatModelResult } from '../types/security';
import { ASSET_CRITICALITY_MAX, ASSET_CRITICALITY_MIN, ASSET_CRITICALITY_STEP, parseAssetCriticality } from '../lib/validation';

interface ThreatModelingViewProps {
  threatModel: ThreatModelResult | null;
  onModelGenerated: (result: ThreatModelResult) => void;
  onNavigateToNavigator: () => void;
  /** 전역 자산 중요도(M_asset 0.8~1.5) — 변경 시 Risk Score·XAI 분해에 즉시 전파 */
  assets?: AssetConfig[];
  assetCriticality?: Record<string, number>;
  onUpdateAssetCriticality?: (assetId: string, value: number) => void;
}

const ARCHITECTURE_PRESETS = [
  {
    id: 'fintech-eks',
    label: '핀테크 결제 마이크로서비스 (EKS + Spring Boot + RDS)',
    serviceName: 'PayCore Settlement Platform',
    complianceTarget: '전자금융감독규정 / OWASP ASVS Level 2',
    techStack: ['AWS EKS', 'Spring Boot 3', 'PostgreSQL RDS', 'Redis', 'OAuth2/JWT', 'GitHub Actions', 'Terraform'],
    architectureText:
      '외부 사용자가 Cloudflare WAF와 Nginx Ingress를 거쳐 Spring Boot 기반 결제 API에 JWT 토큰으로 인증합니다. 결제 워커는 AWS EKS 클러스터 내부 Pod로 구동되며 AWS Secrets Manager에서 RDS PostgreSQL 마스터 키를 조회합니다. 외부 웹훅 URL 콜백 기능과 관리자 파일 업로드 기능이 포함되어 있으며, GitHub Actions OIDC를 통해 Terraform 및 컨테이너 이미지를 배포합니다.',
  },
  {
    id: 'saas-ai',
    label: '멀티테넌트 B2B SaaS (React + Node.js + S3 + GCS)',
    serviceName: 'Workspace Analytics SaaS',
    complianceTarget: 'SOC2 Type II / ISO 27001',
    techStack: ['React SPA', 'Node.js Express', 'PostgreSQL', 'AWS S3', 'SSO/SAML', 'Docker'],
    architectureText:
      'React 프론트엔드가 Node.js REST API와 통신하며 기업 고객별 테넌트 데이터를 PostgreSQL에 저장합니다. 대용량 리포트 내보내기 및 PDF 변환 기능은 서버 측 Headless 브라우저와 S3 Presigned URL을 사용합니다. 기업 관리자 로그인은 SAML/OIDC SSO를 지원합니다.',
  },
  {
    id: 'cicd-gitops',
    label: '내부 DevOps CI/CD & GitOps 플랫폼',
    serviceName: 'Internal Platform Engineering Pipeline',
    complianceTarget: 'SLSA Level 3 / NIST SSDF',
    techStack: ['GitHub Actions', 'ArgoCD', 'Kubernetes', 'Harbor Registry', 'Vault'],
    architectureText:
      '개발자가 PR을 병합하면 Self-hosted GitHub Actions Runner가 Docker 이미지를 빌드해 Harbor 레지스트리에 푸시하고 ArgoCD가 프로덕션 Kubernetes 클러스터에 자동 동기화합니다. Runner는 내부 VPC에 위치하며 AWS IAM Role과 Vault 토큰에 접근할 수 있습니다.',
  },
];

const AVAILABLE_STACK_TAGS = [
  'AWS EKS',
  'Kubernetes',
  'Spring Boot 3',
  'Node.js Express',
  'PostgreSQL RDS',
  'Redis',
  'React SPA',
  'OAuth2/JWT',
  'Terraform',
  'GitHub Actions',
  'AWS S3',
  'Nginx Ingress',
];

export const ThreatModelingView: React.FC<ThreatModelingViewProps> = ({
  threatModel,
  onModelGenerated,
  onNavigateToNavigator,
  assets,
  assetCriticality,
  onUpdateAssetCriticality,
}) => {
  const [serviceName, setServiceName] = useState(ARCHITECTURE_PRESETS[0].serviceName);
  const [complianceTarget, setComplianceTarget] = useState(ARCHITECTURE_PRESETS[0].complianceTarget);
  const [techStack, setTechStack] = useState<string[]>(ARCHITECTURE_PRESETS[0].techStack);
  const [architectureText, setArchitectureText] = useState(ARCHITECTURE_PRESETS[0].architectureText);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const applyPreset = (presetId: string) => {
    const preset = ARCHITECTURE_PRESETS.find((p) => p.id === presetId);
    if (!preset) return;
    setServiceName(preset.serviceName);
    setComplianceTarget(preset.complianceTarget);
    setTechStack(preset.techStack);
    setArchitectureText(preset.architectureText);
    setError(null);
  };

  const toggleStack = (tag: string) => {
    setTechStack((prev) => (prev.includes(tag) ? prev.filter((t) => t !== tag) : [...prev, tag]));
  };

  const runThreatModel = async (e: React.FormEvent) => {
    e.preventDefault();
    setLoading(true);
    setError(null);
    try {
      const resp = await fetch('/api/threat-model', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          serviceName,
          architectureText,
          techStack,
          complianceTarget,
        }),
      });
      const data = await resp.json();
      if (!resp.ok) {
        throw new Error(data.error || '위협 모델링 분석에 실패했습니다.');
      }
      onModelGenerated(data as ThreatModelResult);
    } catch (err) {
      setError((err as Error).message);
    } finally {
      setLoading(false);
    }
  };

  const exportMarkdownReport = () => {
    if (!threatModel) return;
    const lines = [
      `# Threat Modeling & DevSecOps Report: ${threatModel.serviceName}`,
      `- 생성 시각: ${threatModel.analyzedAt}`,
      `- 종합 위험 점수: ${threatModel.overallRiskScore} / 100`,
      ``,
      `## 아키텍처 위협 요약`,
      threatModel.architectureSummaryKo,
      ``,
      `## ATT&CK × CAPEC × CWE 위협 매트릭스`,
      `| 전술 | ATT&CK 기법 | CAPEC 패턴 | CWE 약점 | 대상 컴포넌트 | DevSecOps 통제 |`,
      `|---|---|---|---|---|---|`,
      ...threatModel.threats.map(
        (t) =>
          `| ${t.tacticNameKo} (${t.tacticId}) | ${t.attackId} ${t.attackName} | ${t.capecId} ${t.capecName} | ${t.cweId} | ${t.targetComponent} | ${t.devsecopsControlKo} |`
      ),
      ``,
      `## DevSecOps 파이프라인 보안 게이트`,
      ...threatModel.devsecopsChecklist.map(
        (c) => `- [${c.priority.toUpperCase()}] **${c.stage}** (${c.toolRecommendation}): ${c.actionKo}`
      ),
    ];

    const blob = new Blob([lines.join('\n')], { type: 'text/markdown;charset=utf-8' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `threat-model-${threatModel.serviceName.toLowerCase().replace(/\s+/g, '-')}.md`;
    a.click();
    URL.revokeObjectURL(url);
  };

  return (
    <div className="space-y-6">
      {assets && assets.length > 0 && onUpdateAssetCriticality && (
        <section className="rounded-lg border border-slate-200 bg-white p-5 dark:border-slate-800 dark:bg-slate-900" aria-label="자산 중요도">
          <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100">자산 중요도 M_asset (0.8~1.5)</h3>
          <p className="mt-0.5 text-xs text-slate-500 dark:text-slate-400">
            변경 즉시 해당 자산을 노린 모든 이벤트의 E_i와 대시보드 Risk Score, XAI 점수 분해에 반영됩니다.
          </p>
          <div className="mt-3 space-y-2">
            {assets.map((asset) => {
              const value = parseAssetCriticality(assetCriticality?.[asset.assetId] ?? asset.criticalityWeight);
              return (
                <div key={asset.assetId} className="flex flex-wrap items-center gap-3 rounded-lg border border-slate-200 px-3 py-2 dark:border-slate-800">
                  <span className="min-w-[180px] flex-1 text-sm font-medium">{asset.name}</span>
                  <input
                    type="range" min={ASSET_CRITICALITY_MIN} max={ASSET_CRITICALITY_MAX} step={ASSET_CRITICALITY_STEP} value={value}
                    onChange={(e) => onUpdateAssetCriticality(asset.assetId, Number(e.target.value))}
                    className="w-40 accent-blue-600"
                    aria-label={`${asset.name} 중요도`}
                  />
                  <span className="w-12 font-mono text-sm tabular-nums">{value.toFixed(2)}x</span>
                </div>
              );
            })}
          </div>
        </section>
      )}

      {/* Architecture Input & Tech Stack Builder */}
      <form
        onSubmit={runThreatModel}
        className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-lg p-5 space-y-4"
      >
        <div className="flex flex-wrap items-center justify-between gap-4 pb-3 border-b border-slate-200 dark:border-slate-800">
          <div>
            <h2 className="text-base font-semibold text-slate-900 dark:text-slate-100">
              아키텍처 기반 통합 위협 모델링 (ATT&amp;CK + CAPEC + CWE)
            </h2>
            <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5">
              서비스 구조와 기술 스택을 입력하면 공격 목표(ATT&amp;CK)별 악용 가능한 CAPEC 패턴과 개발 단계 CWE 방어 게이트를 도출합니다.
            </p>
          </div>

          <div className="flex flex-wrap items-center gap-2">
            {ARCHITECTURE_PRESETS.map((preset) => (
              <button
                key={preset.id}
                type="button"
                onClick={() => applyPreset(preset.id)}
                className="px-2.5 py-1.5 text-xs font-medium rounded-md border border-slate-200 dark:border-slate-700 bg-slate-50 dark:bg-slate-800 text-slate-700 dark:text-slate-300 hover:bg-slate-100 dark:hover:bg-slate-700 transition-colors whitespace-nowrap"
              >
                {preset.label.split(' (')[0]}
              </button>
            ))}
          </div>
        </div>

        <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
          <div className="space-y-1.5">
            <label className="block text-xs font-medium text-slate-700 dark:text-slate-300">
              대상 서비스명
            </label>
            <input
              type="text"
              value={serviceName}
              onChange={(e) => setServiceName(e.target.value)}
              className="w-full px-3 py-2 text-xs rounded-lg border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-950 text-slate-900 dark:text-slate-100 focus:outline-none focus:ring-2 focus:ring-blue-600"
              required
            />
          </div>
          <div className="space-y-1.5">
            <label className="block text-xs font-medium text-slate-700 dark:text-slate-300">
              보안 컴플라이언스 / 기준
            </label>
            <input
              type="text"
              value={complianceTarget}
              onChange={(e) => setComplianceTarget(e.target.value)}
              className="w-full px-3 py-2 text-xs rounded-lg border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-950 text-slate-900 dark:text-slate-100 focus:outline-none focus:ring-2 focus:ring-blue-600"
            />
          </div>
        </div>

        <div className="space-y-1.5">
          <label className="block text-xs font-medium text-slate-700 dark:text-slate-300">
            사용 기술 스택 선택
          </label>
          <div className="flex flex-wrap gap-1.5">
            {AVAILABLE_STACK_TAGS.map((tag) => {
              const active = techStack.includes(tag);
              return (
                <button
                  key={tag}
                  type="button"
                  onClick={() => toggleStack(tag)}
                  className={`px-2.5 py-1 text-xs font-medium rounded-md border transition-colors whitespace-nowrap ${
                    active
                      ? 'bg-blue-600 border-blue-600 text-white'
                      : 'bg-slate-50 dark:bg-slate-800 border-slate-200 dark:border-slate-700 text-slate-700 dark:text-slate-300 hover:border-slate-400'
                  }`}
                >
                  {tag}
                </button>
              );
            })}
          </div>
        </div>

        <div className="space-y-1.5">
          <label className="block text-xs font-medium text-slate-700 dark:text-slate-300">
            시스템 아키텍처, 데이터 흐름 및 인증 구조 설명
          </label>
          <textarea
            value={architectureText}
            onChange={(e) => setArchitectureText(e.target.value)}
            rows={4}
            className="w-full p-3 text-xs leading-relaxed rounded-lg border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-950 text-slate-900 dark:text-slate-100 focus:outline-none focus:ring-2 focus:ring-blue-600"
            placeholder="예: 외부 API 게이트웨이, 인증 방식(JWT/OIDC), DB 저장소, 클라우드 IAM, CI/CD 배포 구조를 입력하세요."
            required
          />
        </div>

        {error && (
          <div className="p-3 rounded-lg bg-red-50 dark:bg-red-950/40 border border-red-200 dark:border-red-800 text-xs text-red-700 dark:text-red-300 flex items-center gap-2">
            <AlertTriangle className="w-4 h-4 shrink-0" />
            <span>{error}</span>
          </div>
        )}

        <div className="flex flex-wrap items-center justify-between gap-3 pt-1">
          <span className="text-xs text-slate-500 dark:text-slate-400">
            선택된 스택: {techStack.join(' · ') || '없음'}
          </span>
          <button
            type="submit"
            disabled={loading}
            className="inline-flex items-center gap-2 px-4 py-2 text-xs font-semibold rounded-lg bg-blue-600 text-white hover:bg-blue-700 disabled:opacity-60 transition-colors"
          >
            {loading ? <Loader2 className="w-3.5 h-3.5 animate-spin" /> : <Play className="w-3.5 h-3.5" />}
            <span>{loading ? 'Sigma + 로컬 LLM 위협 모델링 분석 중...' : '위협 모델링 실행'}</span>
          </button>
        </div>
      </form>

      {/* Output Section */}
      {!threatModel && !loading && (
        <div className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-lg p-8 text-center space-y-2">
          <ShieldCheck className="w-8 h-8 text-slate-400 mx-auto" />
          <div className="text-sm font-medium text-slate-800 dark:text-slate-200">
            위협 모델링 결과가 아직 생성되지 않았습니다
          </div>
          <p className="text-xs text-slate-500 dark:text-slate-400 max-w-lg mx-auto">
            상단에서 프리셋을 선택하거나 아키텍처를 입력한 뒤 &lsquo;위협 모델링 실행&rsquo;을 클릭하면 ATT&amp;CK 전술별 CAPEC/CWE 분석과 DevSecOps 보안 게이트가 생성됩니다.
          </p>
        </div>
      )}

      {threatModel && (
        <div className="space-y-4">
          {/* Summary Header */}
          <div className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-lg p-5 flex flex-wrap items-center justify-between gap-4">
            <div className="space-y-1 max-w-3xl">
              <div className="flex items-center gap-2 text-xs text-slate-500 dark:text-slate-400 font-mono">
                <span>{threatModel.serviceName}</span>
                <span aria-hidden="true">·</span>
                <span>도출 위협 {threatModel.threats.length}건</span>
                <span aria-hidden="true">·</span>
                <span>종합 위험도 {threatModel.overallRiskScore}/100</span>
              </div>
              <p className="text-xs leading-relaxed text-slate-700 dark:text-slate-300">
                {threatModel.architectureSummaryKo}
              </p>
            </div>

            <div className="flex items-center gap-2 shrink-0">
              <button
                type="button"
                onClick={onNavigateToNavigator}
                className="inline-flex items-center gap-1.5 px-3 py-2 text-xs font-medium rounded-lg border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-800 text-slate-700 dark:text-slate-200 hover:bg-slate-50 dark:hover:bg-slate-700"
              >
                <Layers className="w-3.5 h-3.5" />
                <span>Navigator 히트맵 보기</span>
              </button>
              <button
                type="button"
                onClick={exportMarkdownReport}
                className="inline-flex items-center gap-1.5 px-3 py-2 text-xs font-medium rounded-lg bg-slate-900 dark:bg-slate-100 text-white dark:text-slate-900 hover:bg-slate-800 dark:hover:bg-slate-200"
              >
                <Download className="w-3.5 h-3.5" />
                <span>DevSecOps 리포트 (.md)</span>
              </button>
            </div>
          </div>

          {/* Threat Matrix Table */}
          <div className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-lg overflow-hidden">
            <div className="px-4 py-3 border-b border-slate-200 dark:border-slate-800 flex items-center justify-between">
              <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
                전술별 공격 목표(ATT&amp;CK) · 약점 패턴(CAPEC/CWE) · 개발 통제 매트릭스
              </h3>
            </div>
            <div className="overflow-x-auto">
              <table className="w-full text-left border-collapse">
                <thead>
                  <tr className="bg-slate-50 dark:bg-slate-800/60 border-b border-slate-200 dark:border-slate-800 text-xs font-semibold text-slate-600 dark:text-slate-300">
                    <th className="py-2.5 px-3 whitespace-nowrap">전술 / ATT&amp;CK</th>
                    <th className="py-2.5 px-3 whitespace-nowrap">CAPEC · CWE</th>
                    <th className="py-2.5 px-3 whitespace-nowrap">대상 컴포넌트</th>
                    <th className="py-2.5 px-3 min-w-[260px]">공격 목표 및 약점 악용 경로</th>
                    <th className="py-2.5 px-3 min-w-[240px]">DevSecOps 방어 통제 &amp; 검증 룰</th>
                    <th className="py-2.5 px-3 text-right whitespace-nowrap">가능성</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-200 dark:divide-slate-800 text-xs">
                  {threatModel.threats.map((item, idx) => (
                    <tr key={item.id || idx} className="hover:bg-slate-50/80 dark:hover:bg-slate-800/30 align-top">
                      <td className="py-3 px-3 whitespace-nowrap">
                        <div className="text-xs text-slate-500 dark:text-slate-400">
                          {item.tacticNameKo} · {item.tacticId}
                        </div>
                        <div className="font-mono font-semibold text-slate-900 dark:text-slate-100 mt-0.5">
                          {item.attackId}
                        </div>
                        <div className="text-xs text-slate-600 dark:text-slate-400 max-w-[160px] truncate">
                          {item.attackName}
                        </div>
                      </td>
                      <td className="py-3 px-3 whitespace-nowrap">
                        <div className="font-mono font-semibold text-blue-700 dark:text-blue-400">
                          {item.capecId}
                        </div>
                        <div className="text-xs text-slate-700 dark:text-slate-300 max-w-[150px] truncate">
                          {item.capecName}
                        </div>
                        <div className="font-mono text-xs text-slate-500 dark:text-slate-400 mt-0.5">
                          {item.cweId}
                        </div>
                      </td>
                      <td className="py-3 px-3">
                        <div className="font-medium text-slate-900 dark:text-slate-100">
                          {item.targetComponent}
                        </div>
                        <div className="text-xs text-slate-500 dark:text-slate-400 mt-0.5">
                          {item.pipelineStage}
                        </div>
                      </td>
                      <td className="py-3 px-3 text-slate-700 dark:text-slate-300 leading-relaxed">
                        {item.attackPathKo}
                      </td>
                      <td className="py-3 px-3 space-y-1">
                        <div className="text-slate-800 dark:text-slate-200 leading-relaxed">
                          {item.devsecopsControlKo}
                        </div>
                        <div className="font-mono text-xs text-emerald-700 dark:text-emerald-400 bg-emerald-50 dark:bg-emerald-950/30 px-2 py-1 rounded flex items-center gap-1">
                          <Code2 className="w-3 h-3 shrink-0" />
                          <span className="truncate">{item.verificationRule}</span>
                        </div>
                      </td>
                      <td className="py-3 px-3 text-right whitespace-nowrap font-mono tabular-nums">
                        <div
                          className={`font-semibold ${
                            item.severity === 'critical' || item.likelihoodScore >= 80
                              ? 'text-red-700 dark:text-red-400'
                              : item.severity === 'high' || item.likelihoodScore >= 60
                              ? 'text-amber-700 dark:text-amber-400'
                              : 'text-slate-700 dark:text-slate-300'
                          }`}
                        >
                          {item.likelihoodScore}%
                        </div>
                        <div className="text-xs text-slate-500 dark:text-slate-400 uppercase">
                          {item.severity}
                        </div>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>

          {/* DevSecOps Pipeline Checklist */}
          <div className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-lg p-5 space-y-3">
            <div className="flex items-center gap-2 text-sm font-semibold text-slate-900 dark:text-slate-100">
              <CheckSquare className="w-4 h-4 text-blue-600" />
              <span>DevSecOps 파이프라인 단계별 보안 내재화 게이트</span>
            </div>
            <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
              {threatModel.devsecopsChecklist.map((chk, idx) => (
                <div
                  key={idx}
                  className="p-3 rounded-lg border border-slate-200 dark:border-slate-800 bg-slate-50/60 dark:bg-slate-800/40 space-y-1"
                >
                  <div className="flex items-center justify-between text-xs">
                    <span className="font-semibold text-slate-900 dark:text-slate-100">
                      {chk.stage}
                    </span>
                    <span className="font-mono text-xs text-blue-700 dark:text-blue-400">
                      {chk.toolRecommendation}
                    </span>
                  </div>
                  <p className="text-xs text-slate-600 dark:text-slate-300 leading-relaxed">
                    {chk.actionKo}
                  </p>
                </div>
              ))}
            </div>
          </div>
        </div>
      )}
    </div>
  );
};
