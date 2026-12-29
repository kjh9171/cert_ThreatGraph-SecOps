import React, { useMemo, useState } from 'react';
import { ArrowRight, Database, FileJson, GitBranch, Search, Sparkles, CheckCircle2, AlertCircle, Copy } from 'lucide-react';
import {
  ATTACK_TACTICS,
  CAPEC_PATTERNS,
  CVE_RECORDS,
  CWE_WEAKNESSES,
  generateSampleStixBundle,
  parseStixBundle,
} from '../data/knowledgeBase';
import type { AttackTechnique, ParsedStixSummary } from '../types/security';

interface OntologyExplorerProps {
  techniques: AttackTechnique[];
  onInferMapping: (techniqueId: string) => Promise<void>;
  inferringId: string | null;
  /** CAPEC/CWE 노드에서 연관 탐지 목록으로 딥링크 */
  onOpenDetectionFilter?: (filter: { capecId?: string; cweId?: string; techniqueId?: string }) => void;
}

export const OntologyExplorer: React.FC<OntologyExplorerProps> = ({
  techniques,
  onInferMapping,
  inferringId,
  onOpenDetectionFilter,
}) => {
  const [searchQuery, setSearchQuery] = useState('');
  const [mappingFilter, setMappingFilter] = useState<'all' | 'official' | 'llm-inferred' | 'unmapped'>('all');
  const [selectedTechId, setSelectedTechId] = useState<string>('T1190');

  // STIX 2.1 Parser Workspace state
  const defaultStixString = useMemo(() => JSON.stringify(generateSampleStixBundle(), null, 2), []);
  const [stixInput, setStixInput] = useState<string>(defaultStixString);
  const [parsedStix, setParsedStix] = useState<ParsedStixSummary>(() => parseStixBundle(defaultStixString));
  // [P1] 시큐어 코드 예시 클립보드 복사 피드백 상태
  const [codeCopied, setCodeCopied] = useState(false);

  const filteredTechniques = useMemo(() => {
    return techniques.filter((t) => {
      if (mappingFilter !== 'all' && t.mappingStatus !== mappingFilter) return false;
      if (!searchQuery.trim()) return true;
      const q = searchQuery.toLowerCase();
      return (
        t.id.toLowerCase().includes(q) ||
        t.name.toLowerCase().includes(q) ||
        t.nameKo.toLowerCase().includes(q) ||
        t.capecIds.some((c) => c.toLowerCase().includes(q))
      );
    });
  }, [techniques, mappingFilter, searchQuery]);

  const selectedTech = useMemo(
    () => techniques.find((t) => t.id === selectedTechId) ?? techniques[0],
    [techniques, selectedTechId]
  );

  const selectedTactic = ATTACK_TACTICS.find((tac) => tac.id === selectedTech?.tacticId);
  const linkedCapecs = CAPEC_PATTERNS.filter((c) => selectedTech?.capecIds.includes(c.id));
  const linkedCwes = CWE_WEAKNESSES.filter((w) =>
    linkedCapecs.some((c) => c.cweIds.includes(w.id))
  );
  const linkedCves = CVE_RECORDS.filter((v) => linkedCwes.some((w) => w.id === v.cweId));

  const handleParseStix = () => {
    setParsedStix(parseStixBundle(stixInput));
  };

  const handleResetStix = () => {
    setStixInput(defaultStixString);
    setParsedStix(parseStixBundle(defaultStixString));
  };

  // [P1] 권장 보안 구현 예시(시큐어 코드)를 클립보드에 복사한다.
  const handleCopySecureCode = async () => {
    const code = linkedCwes[0]?.codeExampleFix;
    if (!code) return;
    try {
      await navigator.clipboard.writeText(code);
      setCodeCopied(true);
      setTimeout(() => setCodeCopied(false), 1600);
    } catch {
      // 클립보드 권한이 없는 환경에서는 복사 피드백만 생략한다.
    }
  };

  return (
    <div className="space-y-6">
      {/* Section 1: Interactive 5-Layer End-to-End Ontology Trace */}
      <div className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-lg p-5 space-y-4">
        <div className="flex flex-wrap items-center justify-between gap-4">
          <div>
            <h2 className="text-base font-semibold text-slate-900 dark:text-slate-100">
              End-to-End 온톨로지 그래프 추적 (ATT&amp;CK → CAPEC → CWE → CVE)
            </h2>
            <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5">
              공격자의 전술·기법 목표에서 실제 코드 약점(CWE)과 취약점(CVE), DevSecOps 방어 게이트까지의 연결 고리를 추적합니다.
            </p>
          </div>

          <div className="flex flex-wrap items-center gap-2">
            <div className="relative">
              <Search className="w-3.5 h-3.5 text-slate-400 absolute left-3 top-1/2 -translate-y-1/2" />
              <input
                type="text"
                value={searchQuery}
                onChange={(e) => setSearchQuery(e.target.value)}
                placeholder="T1190, CAPEC-66, SQL..."
                className="pl-8 pr-3 py-1.5 text-xs rounded-lg border border-slate-200 dark:border-slate-700 bg-slate-50 dark:bg-slate-800 text-slate-900 dark:text-slate-100 focus:outline-none focus:ring-2 focus:ring-blue-600"
              />
            </div>

            <div className="flex items-center gap-1 p-1 bg-slate-100 dark:bg-slate-800 rounded-lg border border-slate-200 dark:border-slate-700">
              {(
                [
                  { id: 'all', label: '전체' },
                  { id: 'official', label: '공식 매핑' },
                  { id: 'llm-inferred', label: 'AI 보완' },
                  { id: 'unmapped', label: '매핑 공백' },
                ] as const
              ).map((tab) => (
                <button
                  key={tab.id}
                  type="button"
                  onClick={() => setMappingFilter(tab.id)}
                  className={`px-2.5 py-1 text-xs font-medium rounded transition-colors whitespace-nowrap shrink-0 ${
                    mappingFilter === tab.id
                      ? 'bg-white dark:bg-slate-900 text-slate-900 dark:text-slate-100 shadow-sm'
                      : 'text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-200'
                  }`}
                >
                  {tab.label}
                </button>
              ))}
            </div>
          </div>
        </div>

        <div className="grid grid-cols-1 lg:grid-cols-12 gap-4 items-stretch">
          {/* Technique Selector List */}
          <div className="lg:col-span-4 border border-slate-200 dark:border-slate-800 rounded-lg divide-y divide-slate-200 dark:divide-slate-800 max-h-[420px] overflow-y-auto">
            {filteredTechniques.map((tech) => {
              const isSelected = tech.id === selectedTech?.id;
              return (
                <button
                  key={tech.id}
                  type="button"
                  onClick={() => setSelectedTechId(tech.id)}
                  className={`w-full text-left px-3.5 py-2.5 transition-colors flex items-center justify-between gap-2 ${
                    isSelected
                      ? 'bg-blue-50 dark:bg-blue-950/40'
                      : 'hover:bg-slate-50 dark:hover:bg-slate-800/50'
                  }`}
                >
                  <div className="min-w-0">
                    <div className="flex items-center gap-2 text-xs">
                      <span className="font-mono font-semibold text-slate-900 dark:text-slate-100">
                        {tech.id}
                      </span>
                      <span className="text-slate-400">·</span>
                      <span
                        className={`text-xs font-medium ${
                          tech.mappingStatus === 'official'
                            ? 'text-emerald-700 dark:text-emerald-400'
                            : tech.mappingStatus === 'llm-inferred'
                            ? 'text-blue-700 dark:text-blue-400'
                            : 'text-amber-700 dark:text-amber-400'
                        }`}
                      >
                        {tech.mappingStatus === 'official'
                          ? '공식'
                          : tech.mappingStatus === 'llm-inferred'
                          ? 'LLM 보완'
                          : '공백'}
                      </span>
                    </div>
                    <div className="text-xs font-medium text-slate-800 dark:text-slate-200 truncate mt-0.5">
                      {tech.nameKo}
                    </div>
                  </div>
                  <span className="font-mono text-xs text-slate-500 dark:text-slate-400 shrink-0 tabular-nums">
                    {tech.capecIds.length} CAPEC
                  </span>
                </button>
              );
            })}
          </div>

          {/* 5-Column Ontology Graph Flow */}
          <div className="lg:col-span-8 border border-slate-200 dark:border-slate-800 rounded-lg p-4 bg-slate-50/70 dark:bg-slate-950/50 flex flex-col justify-between gap-4">
            <div className="grid grid-cols-1 md:grid-cols-4 gap-3">
              {/* Node 1: ATT&CK Tactic + Technique */}
              <div className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-lg p-3 space-y-2">
                <div className="text-xs font-medium text-slate-500 dark:text-slate-400">
                  1. 공격 목표 (ATT&amp;CK)
                </div>
                <div className="font-mono text-xs text-blue-700 dark:text-blue-400 font-semibold">
                  {selectedTactic?.id} · {selectedTactic?.nameKo}
                </div>
                <div className="pt-2 border-t border-slate-100 dark:border-slate-800">
                  <div className="font-mono text-xs font-semibold text-slate-900 dark:text-slate-100">
                    {selectedTech?.id}
                  </div>
                  <div className="text-xs font-medium text-slate-800 dark:text-slate-200 mt-0.5">
                    {selectedTech?.nameKo}
                  </div>
                  <div className="text-xs text-slate-500 dark:text-slate-400 mt-1">
                    {selectedTech?.platforms.join(' / ')}
                  </div>
                </div>
              </div>

              {/* Node 2: CAPEC Patterns */}
              <div className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-lg p-3 space-y-2">
                <div className="flex items-center justify-between text-xs font-medium text-slate-500 dark:text-slate-400">
                  <span>2. 공격 패턴 (CAPEC)</span>
                  <ArrowRight className="w-3 h-3" />
                </div>
                {linkedCapecs.length === 0 ? (
                  <div className="space-y-2 pt-1">
                    <div className="text-xs text-amber-700 dark:text-amber-400 font-medium">
                      공식 1:1 매핑 없음
                    </div>
                    <p className="text-xs text-slate-500 dark:text-slate-400">
                      사회공학/클라우드 IAM 기법 등 공식 매핑 공백입니다.
                    </p>
                    <button
                      type="button"
                      disabled={inferringId === selectedTech.id}
                      onClick={() => onInferMapping(selectedTech.id)}
                      className="w-full inline-flex items-center justify-center gap-1 px-2.5 py-1.5 text-xs font-medium rounded bg-blue-600 text-white hover:bg-blue-700 disabled:opacity-60"
                    >
                      <Sparkles className="w-3 h-3" />
                      <span>{inferringId === selectedTech.id ? '추론 중...' : '로컬 LLM 추론 보완'}</span>
                    </button>
                  </div>
                ) : (
                  <div className="space-y-2">
                    {linkedCapecs.map((capec) => (
                      <div
                        key={capec.id}
                        className="pt-2 first:pt-0 border-t first:border-t-0 border-slate-100 dark:border-slate-800"
                      >
                        <div className="font-mono text-xs font-semibold text-slate-900 dark:text-slate-100">
                          {capec.id}
                        </div>
                        <div className="text-xs text-slate-700 dark:text-slate-300">
                          {capec.nameKo}
                        </div>
                        {onOpenDetectionFilter && (
                          <button
                            type="button"
                            onClick={() => onOpenDetectionFilter({ capecId: capec.id })}
                            className="mt-1 text-xs font-semibold text-blue-600 hover:underline dark:text-blue-400"
                          >
                            연관 탐지 보기 →
                          </button>
                        )}
                      </div>
                    ))}
                  </div>
                )}
              </div>

              {/* Node 3: CWE Weaknesses */}
              <div className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-lg p-3 space-y-2">
                <div className="flex items-center justify-between text-xs font-medium text-slate-500 dark:text-slate-400">
                  <span>3. 코드 약점 (CWE)</span>
                  <ArrowRight className="w-3 h-3" />
                </div>
                {linkedCwes.length === 0 ? (
                  <div className="text-xs text-slate-400 pt-1">연결된 CWE 없음</div>
                ) : (
                  <div className="space-y-2">
                    {linkedCwes.map((cwe) => (
                      <div
                        key={cwe.id}
                        className="pt-2 first:pt-0 border-t first:border-t-0 border-slate-100 dark:border-slate-800"
                      >
                        <div className="font-mono text-xs font-semibold text-slate-900 dark:text-slate-100">
                          {cwe.id}
                        </div>
                        <div className="text-xs text-slate-700 dark:text-slate-300">
                          {cwe.nameKo}
                        </div>
                        <div className="text-xs text-emerald-700 dark:text-emerald-400 mt-0.5">
                          {cwe.devsecopsGate}
                        </div>
                        {onOpenDetectionFilter && (
                          <button
                            type="button"
                            onClick={() => onOpenDetectionFilter({ cweId: cwe.id })}
                            className="mt-1 text-xs font-semibold text-blue-600 hover:underline dark:text-blue-400"
                          >
                            연관 탐지 보기 →
                          </button>
                        )}
                      </div>
                    ))}
                  </div>
                )}
              </div>

              {/* Node 4: Real-world CVE & Fix */}
              <div className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-lg p-3 space-y-2">
                <div className="text-xs font-medium text-slate-500 dark:text-slate-400">
                  4. 실전 CVE &amp; 시큐어 코드
                </div>
                {linkedCves.length > 0 ? (
                  <div className="space-y-2">
                    {linkedCves.map((cve) => (
                      <div
                        key={cve.id}
                        className="pt-2 first:pt-0 border-t first:border-t-0 border-slate-100 dark:border-slate-800"
                      >
                        <div className="flex items-center justify-between font-mono text-xs">
                          <span className="font-semibold text-red-700 dark:text-red-400">{cve.id}</span>
                          <span className="tabular-nums text-slate-600 dark:text-slate-300">
                            CVSS {cve.cvss}
                          </span>
                        </div>
                        <div className="text-xs text-slate-600 dark:text-slate-400 mt-0.5">
                          {cve.title}
                        </div>
                      </div>
                    ))}
                  </div>
                ) : (
                  <div className="text-xs text-slate-500 dark:text-slate-400">
                    관련 표준 CVE 카탈로그 매칭 없음
                  </div>
                )}
                {linkedCwes[0] && (
                  <div className="pt-2 border-t border-slate-100 dark:border-slate-800">
                    <div className="mb-1 flex items-center justify-between gap-2">
                      <span className="text-xs font-medium text-slate-500 dark:text-slate-400">
                        권장 보안 구현 예시
                      </span>
                      <button
                        type="button"
                        onClick={handleCopySecureCode}
                        className="inline-flex items-center gap-1 rounded border border-slate-200 px-1.5 py-0.5 text-xs font-medium text-slate-600 hover:bg-slate-100 dark:border-slate-700 dark:text-slate-300 dark:hover:bg-slate-800"
                        aria-label="시큐어 코드 예시 복사"
                      >
                        {codeCopied ? <CheckCircle2 className="h-3 w-3 text-emerald-600" /> : <Copy className="h-3 w-3" />}
                        {codeCopied ? '복사됨' : '복사'}
                      </button>
                    </div>
                    <pre className="max-h-64 text-xs font-mono bg-slate-900 text-slate-100 p-2 rounded overflow-auto">
                      {linkedCwes[0].codeExampleFix}
                    </pre>
                  </div>
                )}
              </div>
            </div>

            <div className="flex flex-wrap items-center justify-between gap-2 pt-2 border-t border-slate-200 dark:border-slate-800 text-xs text-slate-600 dark:text-slate-400">
              <div className="flex items-center gap-2">
                <GitBranch className="w-3.5 h-3.5 text-blue-600" />
                <span>
                  온톨로지 경로: {selectedTactic?.id} → {selectedTech?.id} →{' '}
                  {linkedCapecs.map((c) => c.id).join(', ') || '추론 대기'} →{' '}
                  {linkedCwes.map((w) => w.id).join(', ') || '-'}
                </span>
              </div>
              {selectedTech?.mappingNoteKo && (
                <span className="text-xs text-blue-700 dark:text-blue-400">
                  {selectedTech.mappingNoteKo}
                </span>
              )}
            </div>
          </div>
        </div>
      </div>

      {/* Section 2: STIX 2.1 / TAXII Ingestion & Graph Normalizer */}
      <div className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-lg p-5 space-y-4">
        <div className="flex flex-wrap items-center justify-between gap-4">
          <div className="flex items-center gap-2.5">
            <Database className="w-4 h-4 text-blue-600" />
            <div>
              <h3 className="text-base font-semibold text-slate-900 dark:text-slate-100">
                STIX 2.1 / TAXII 데이터 수집 및 그래프 DB(Neo4j 호환) 정규화 파이프라인
              </h3>
              <p className="text-xs text-slate-500 dark:text-slate-400">
                MITRE 공식 STIX 2.1 JSON 번들을 파싱하여 attack-pattern, weakness, relationship 엣지로 정규화합니다.
              </p>
            </div>
          </div>

          <div className="flex items-center gap-2">
            <button
              type="button"
              onClick={handleResetStix}
              className="px-3 py-1.5 text-xs font-medium rounded-lg border border-slate-200 dark:border-slate-700 text-slate-700 dark:text-slate-300 hover:bg-slate-50 dark:hover:bg-slate-800"
            >
              공식 STIX 2.1 샘플 로드
            </button>
            <button
              type="button"
              onClick={handleParseStix}
              className="inline-flex items-center gap-1.5 px-3.5 py-1.5 text-xs font-medium rounded-lg bg-slate-900 dark:bg-blue-600 text-white hover:bg-slate-800 dark:hover:bg-blue-700"
            >
              <FileJson className="w-3.5 h-3.5" />
              <span>STIX 2.1 파싱 및 적재</span>
            </button>
          </div>
        </div>

        <div className="grid grid-cols-1 lg:grid-cols-12 gap-4">
          <div className="lg:col-span-6 space-y-2">
            <label className="block text-xs font-medium text-slate-700 dark:text-slate-300">
              STIX 2.1 JSON Bundle 입력 (편집 및 커스텀 번들 검증 가능)
            </label>
            <textarea
              value={stixInput}
              onChange={(e) => setStixInput(e.target.value)}
              rows={12}
              spellCheck={false}
              className="w-full font-mono text-xs leading-relaxed p-3 rounded-lg border border-slate-200 dark:border-slate-700 bg-slate-950 text-slate-100 focus:outline-none focus:ring-2 focus:ring-blue-600"
            />
          </div>

          <div className="lg:col-span-6 space-y-3">
            <div className="flex items-center justify-between">
              <span className="text-xs font-medium text-slate-700 dark:text-slate-300">
                정규화된 그래프 노드 &amp; 관계(Relationship) 요약
              </span>
              {parsedStix.validationErrors.length === 0 ? (
                <span className="inline-flex items-center gap-1 text-xs font-medium text-emerald-700 dark:text-emerald-400">
                  <CheckCircle2 className="w-3.5 h-3.5" /> STIX {parsedStix.specVersion} 유효성 통과
                </span>
              ) : (
                <span className="inline-flex items-center gap-1 text-xs font-medium text-red-700 dark:text-red-400">
                  <AlertCircle className="w-3.5 h-3.5" /> {parsedStix.validationErrors[0]}
                </span>
              )}
            </div>

            <div className="grid grid-cols-3 gap-2">
              <div className="p-3 rounded-lg border border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-slate-800/50">
                <div className="text-xs text-slate-500 dark:text-slate-400">전체 STIX 객체</div>
                <div className="text-lg font-semibold font-mono tabular-nums text-slate-900 dark:text-slate-100 mt-0.5">
                  {parsedStix.totalObjects}
                </div>
              </div>
              <div className="p-3 rounded-lg border border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-slate-800/50">
                <div className="text-xs text-slate-500 dark:text-slate-400">정규화 노드</div>
                <div className="text-lg font-semibold font-mono tabular-nums text-slate-900 dark:text-slate-100 mt-0.5">
                  {parsedStix.nodes.length}
                </div>
              </div>
              <div className="p-3 rounded-lg border border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-slate-800/50">
                <div className="text-xs text-slate-500 dark:text-slate-400">온톨로지 엣지</div>
                <div className="text-lg font-semibold font-mono tabular-nums text-slate-900 dark:text-slate-100 mt-0.5">
                  {parsedStix.edges.length}
                </div>
              </div>
            </div>

            <div className="border border-slate-200 dark:border-slate-800 rounded-lg overflow-hidden">
              <div className="px-3 py-2 bg-slate-50 dark:bg-slate-800/70 border-b border-slate-200 dark:border-slate-800 text-xs font-semibold text-slate-700 dark:text-slate-300">
                추출된 Neo4j 그래프 관계 샘플 (Cypher 적재 대상)
              </div>
              <div className="max-h-[195px] overflow-y-auto divide-y divide-slate-200 dark:divide-slate-800 text-xs">
                {parsedStix.edges.slice(0, 12).map((edge) => (
                  <div key={edge.id} className="px-3 py-2 flex items-center justify-between gap-2 font-mono text-xs">
                    <span className="truncate text-slate-700 dark:text-slate-300">
                      {edge.source.replace('attack-pattern--', '').replace('vulnerability--', '')}
                    </span>
                    <span
                      className={`shrink-0 px-1.5 py-0.5 rounded text-xs ${
                        edge.isLlmInferred
                          ? 'bg-blue-50 dark:bg-blue-950/60 text-blue-700 dark:text-blue-300'
                          : 'bg-slate-100 dark:bg-slate-800 text-slate-600 dark:text-slate-300'
                      }`}
                    >
                      -[:{edge.relationshipType}]-&gt;
                    </span>
                    <span className="truncate text-slate-700 dark:text-slate-300 text-right">
                      {edge.target.replace('attack-pattern--', '').replace('weakness--', '')}
                    </span>
                  </div>
                ))}
              </div>
            </div>
          </div>
        </div>
      </div>
    </div>
  );
};
