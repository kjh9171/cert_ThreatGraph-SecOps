import express, { type Express } from 'express';
import { GoogleGenAI, Type, ThinkingLevel } from '@google/genai';
import {
  ATTACK_TACTICS,
  ATTACK_TECHNIQUES,
  CAPEC_PATTERNS,
  CWE_WEAKNESSES,
  MONITORED_ASSETS,
  SIGMA_RULES,
  inferHeterogeneousSource,
} from '../src/data/knowledgeBase.ts';
import type {
  AnalyzedEvent,
  DeviceCategory,
  LogCollectionBatch,
  LogFormat,
  LogSourceType,
} from '../src/types/security.ts';
import { maskPII } from './utils/piiMasker.ts';

const GEMINI_MODEL = process.env.GEMINI_MODEL || 'gemini-4-hydrogen';

function getGeminiClient(): GoogleGenAI {
  const apiKey = process.env.GEMINI_API_KEY;
  if (!apiKey) {
    throw new Error('GEMINI_API_KEY 환경 변수가 설정되어 있지 않습니다. .env 또는 배포 환경 변수를 확인하세요.');
  }
  return new GoogleGenAI({
    apiKey,
    httpOptions: {
      headers: {
        'User-Agent': 'threatgraph-secops',
      },
    },
  });
}

function formatGeminiError(err: unknown): { status: number; message: string } {
  const msg = err instanceof Error ? err.message : String(err);
  if (msg.includes('GEMINI_API_KEY')) {
    return { status: 400, message: msg };
  }
  if (msg.includes('403') || msg.includes('PERMISSION_DENIED') || msg.includes('API_KEY_INVALID')) {
    return { status: 403, message: 'Gemini API 키 인증에 실패했습니다. GEMINI_API_KEY 값을 확인하세요.' };
  }
  if (msg.includes('429') || msg.includes('RESOURCE_EXHAUSTED')) {
    return { status: 429, message: 'Gemini API 요청 한도를 초과했습니다. 잠시 후 다시 시도하세요.' };
  }
  return { status: 500, message: `분석 엔진 오류: ${msg}` };
}

interface LineClassification {
  lineIndex: number;
  attackId: string;
  tacticId: string;
  capecId: string;
  cweId: string;
  confidence: number;
  baseSeverityScore: number;
  isBlockedOrSingleScan: boolean;
  reasoningKo: string;
}

/**
 * GEMINI_API_KEY가 없거나 Gemini 호출이 실패할 때 사용하는 결정론적 폴백.
 * Sigma 사전매칭이 없는 라인에 대해서만 최소 시그니처로 분류한다.
 */
function heuristicClassify(line: string, lineIndex: number): LineClassification {
  const rules: Array<Omit<LineClassification, 'lineIndex' | 'isBlockedOrSingleScan'> & { pattern: RegExp }> = [
    {
      pattern: /union\s+select|or\s+['"]?1['"]?\s*=\s*['"]?1|sleep\s*\(|benchmark\s*\(/i,
      attackId: 'T1190',
      tacticId: 'TA0001',
      capecId: 'CAPEC-66',
      cweId: 'CWE-89',
      confidence: 88,
      baseSeverityScore: 8.5,
      reasoningKo: 'SQL 삽입 시그니처(UNION SELECT/OR 1=1/시간 지연)가 탐지되어 공개 웹 취약점 악용으로 분류됨.',
    },
    {
      pattern: /<script|onerror\s*=|onload\s*=|javascript:/i,
      attackId: 'T1059.007',
      tacticId: 'TA0002',
      capecId: 'CAPEC-63',
      cweId: 'CWE-79',
      confidence: 82,
      baseSeverityScore: 6.5,
      reasoningKo: '스크립트/이벤트 핸들러 페이로드가 탐지되어 교차 사이트 스크립팅으로 분류됨.',
    },
    {
      pattern: /(?:\.\.\/){2,}|etc\/passwd|etc\/shadow/i,
      attackId: 'T1083',
      tacticId: 'TA0007',
      capecId: 'CAPEC-126',
      cweId: 'CWE-22',
      confidence: 85,
      baseSeverityScore: 7.0,
      reasoningKo: '상위 디렉터리 탈출/민감 파일 경로가 탐지되어 경로 순회로 분류됨.',
    },
    {
      pattern: /169\.254\.169\.254|localhost|127\.0\.0\.1|gopher:\/\//i,
      attackId: 'T1190',
      tacticId: 'TA0001',
      capecId: 'CAPEC-664',
      cweId: 'CWE-918',
      confidence: 88,
      baseSeverityScore: 8.0,
      reasoningKo: '내부/메타데이터 엔드포인트 접근이 탐지되어 서버측 요청 위조(SSRF)로 분류됨.',
    },
    {
      pattern: /;\s*(curl|wget|sh|bash)|\|\s*sh\b|\$\(/i,
      attackId: 'T1059',
      tacticId: 'TA0002',
      capecId: 'CAPEC-88',
      cweId: 'CWE-78',
      confidence: 90,
      baseSeverityScore: 9.0,
      reasoningKo: '셸 파이프/명령 치환 패턴이 탐지되어 OS 명령 주입으로 분류됨.',
    },
    {
      pattern: /failed password|authentication failure|invalid user/i,
      attackId: 'T1110',
      tacticId: 'TA0006',
      capecId: 'CAPEC-49',
      cweId: 'CWE-307',
      confidence: 80,
      baseSeverityScore: 6.5,
      reasoningKo: '반복 인증 실패 로그가 탐지되어 무차별 대입 공격으로 분류됨.',
    },
    {
      pattern: /nmap|masscan|port\s*scan|connection refused/i,
      attackId: 'T1046',
      tacticId: 'TA0007',
      capecId: 'CAPEC-300',
      cweId: 'CWE-200',
      confidence: 70,
      baseSeverityScore: 5.0,
      reasoningKo: '스캐너/연결 거부 패턴이 탐지되어 네트워크 서비스 탐색으로 분류됨.',
    },
  ];
  for (const rule of rules) {
    if (rule.pattern.test(line)) {
      const { pattern: _pattern, ...classification } = rule;
      return {
        ...classification,
        lineIndex,
        isBlockedOrSingleScan: /403|404|blocked|denied/i.test(line),
      };
    }
  }
  return {
    lineIndex,
    attackId: 'T1595',
    tacticId: 'TA0043',
    capecId: 'CAPEC-300',
    cweId: 'CWE-200',
    confidence: 35,
    baseSeverityScore: 3.0,
    isBlockedOrSingleScan: true,
    reasoningKo: '시그니처 미매칭: 정찰/스캐닝 기본 매핑으로 표시하며 분석가 검토가 필요함.',
  };
}

/**
 * API 전용 Express 앱을 생성합니다.
 * - 로컬 실행: server.ts 에서 Vite(개발) 또는 dist 정적 서빙(프로덕션)과 결합
 * - Vercel: api/index.ts 가 이 앱을 Serverless Function 으로 그대로 내보냄
 */
export function createApiApp(): Express {
  const app = express();

  app.use(express.json({ limit: '2mb' }));

  app.get('/api/health', (_req, res) => {
    res.json({ status: 'ok', timestamp: new Date().toISOString() });
  });

  // 1. Integrated Threat Modeling Engine (ATT&CK + CAPEC + CWE + DevSecOps Gates)
  app.post('/api/threat-model', async (req, res) => {
    try {
      const { serviceName, architectureText, techStack, complianceTarget } = req.body as {
        serviceName?: string;
        architectureText?: string;
        techStack?: string[];
        complianceTarget?: string;
      };

      if (!architectureText || !architectureText.trim()) {
        res.status(400).json({ error: '서비스 아키텍처 설명 또는 기술 스택을 입력하세요.' });
        return;
      }

      const ai = getGeminiClient();

      const validTactics = ATTACK_TACTICS.map((t) => `${t.id}(${t.nameKo})`).join(', ');
      const validTechniques = ATTACK_TECHNIQUES.map((t) => `${t.id}:${t.name}`).join(', ');
      const validCapecs = CAPEC_PATTERNS.map((c) => `${c.id}:${c.name}`).join(', ');
      const validCwes = CWE_WEAKNESSES.map((w) => `${w.id}:${w.nameKo}`).join(', ');

      // 외부 LLM 전송 전 PII 마스킹 (원문은 프롬프트에 포함하지 않는다)
      const safeServiceName = maskPII(serviceName || 'Target Cloud Service');
      const safeTechStack = (techStack || []).map((item) => maskPII(item)).join(', ') || '미지정';
      const safeComplianceTarget = maskPII(
        complianceTarget || 'OWASP ASVS / DevSecOps Standard'
      );
      const safeArchitectureText = maskPII(architectureText);

      const prompt = `
당신은 MITRE ATT&CK, CAPEC, CWE 및 DevSecOps 아키텍처 보안 전문가입니다.
다음 서비스 아키텍처와 기술 스택을 분석하여 "공격자가 어떤 목표(ATT&CK)를 위해 어떤 구체적인 약점(CAPEC/CWE)을 파고드는가"에 대한 End-to-End 위협 모델링 결과를 JSON으로 생성하세요.

[서비스명]: ${safeServiceName}
[기술 스택]: ${safeTechStack}
[규제/보안 기준]: ${safeComplianceTarget}
[아키텍처 설명]:
${safeArchitectureText}

[참조 온톨로지 카탈로그 (가능하면 아래 공식 ID를 우선 사용하고, 실제 공격 체인에 맞게 매핑하세요)]:
- Tactics: ${validTactics}
- Techniques: ${validTechniques}
- CAPEC: ${validCapecs}
- CWE: ${validCwes}

요구사항:
1. 위협 항목(threats)은 서로 다른 ATT&CK 전술 단계에 걸쳐 6~8개를 도출하세요.
2. 각 위협마다 attackPathKo에는 공격자 목표(ATT&CK)와 구체적 약점 공략(CAPEC)의 인과관계를 명확한 한국어로 서술하세요.
3. devsecopsControlKo와 verificationRule에는 개발/CI/CD 파이프라인에서 즉시 적용 가능한 구체적 방어 규칙(예: Semgrep, OPA/Kyverno, Terraform Checkov, Sigma 룰 등)을 제시하세요.
4. overallRiskScore는 0~100 정수로 산출하세요.
`;

      const response = await ai.models.generateContent({
        model: GEMINI_MODEL,
        contents: prompt,
        config: {
          thinkingConfig: { thinkingLevel: ThinkingLevel.LOW },
          responseMimeType: 'application/json',
          responseSchema: {
            type: Type.OBJECT,
            properties: {
              serviceName: { type: Type.STRING },
              architectureSummaryKo: { type: Type.STRING },
              overallRiskScore: { type: Type.INTEGER },
              threats: {
                type: Type.ARRAY,
                items: {
                  type: Type.OBJECT,
                  properties: {
                    id: { type: Type.STRING },
                    tacticId: { type: Type.STRING },
                    tacticNameKo: { type: Type.STRING },
                    attackId: { type: Type.STRING },
                    attackName: { type: Type.STRING },
                    capecId: { type: Type.STRING },
                    capecName: { type: Type.STRING },
                    cweId: { type: Type.STRING },
                    cweName: { type: Type.STRING },
                    targetComponent: { type: Type.STRING },
                    severity: { type: Type.STRING },
                    likelihoodScore: { type: Type.INTEGER },
                    attackPathKo: { type: Type.STRING },
                    devsecopsControlKo: { type: Type.STRING },
                    pipelineStage: { type: Type.STRING },
                    verificationRule: { type: Type.STRING },
                  },
                },
              },
              devsecopsChecklist: {
                type: Type.ARRAY,
                items: {
                  type: Type.OBJECT,
                  properties: {
                    stage: { type: Type.STRING },
                    actionKo: { type: Type.STRING },
                    toolRecommendation: { type: Type.STRING },
                    priority: { type: Type.STRING },
                  },
                },
              },
            },
          },
        },
      });

      const parsed = JSON.parse((response.text ?? '{}').trim());
      res.json({
        ...parsed,
        analyzedAt: new Date().toISOString(),
      });
    } catch (err) {
      const { status, message } = formatGeminiError(err);
      res.status(status).json({ error: message });
    }
  });

  // 2. Hybrid Sigma + Gemini LLM Heterogeneous Log Collector & Scoring Engine
  app.post('/api/analyze-logs', async (req, res) => {
    try {
      const {
        rawLogs,
        sourceType = 'auto-heterogeneous',
        assetId,
        sourceIp,
        collectionMode = 'batch-upload',
        fileFormat = 'auto',
        periodStart,
        periodEnd,
        batchName,
        existingFrequency = 1,
        connectorEntries,
      } = req.body as {
        rawLogs?: string;
        sourceType?: LogSourceType | 'auto-heterogeneous';
        assetId?: string;
        sourceIp?: string;
        collectionMode?: 'realtime' | 'batch-upload' | 'period-pull';
        fileFormat?: LogFormat;
        periodStart?: string;
        periodEnd?: string;
        batchName?: string;
        existingFrequency?: number;
        connectorEntries?: Array<{
          connectorId: string;
          vendor?: string;
          sourceType: LogSourceType;
          deviceCategory: DeviceCategory;
          targetAssetId: string;
          fileFormat: LogFormat;
          rawLogs: string;
        }>;
      };

      const flattenJsonRecord = (item: Record<string, unknown>): string =>
        [
          item.timestamp || item.time || item['@timestamp'],
          item.device || item.host || item.logger,
          item.src_ip || item.sourceIp || item.src,
          item.dst_ip || item.destinationIp || item.dst,
          item.dst_port || item.destinationPort || item.port,
          item.message || item.msg || item.short_message || JSON.stringify(item),
        ]
          .filter(Boolean)
          .join(' ');

      const parseFormatLines = (text: string, fmt: string): string[] => {
        const trimmed = text.trim();
        if (!trimmed) return [];
        const jsonLike =
          fmt === 'json' ||
          fmt === 'gelf' ||
          (fmt === 'auto' && (trimmed.startsWith('[') || trimmed.startsWith('{')));
        if (jsonLike && trimmed.startsWith('[')) {
          try {
            const arr = JSON.parse(trimmed) as Array<Record<string, unknown> | string>;
            if (Array.isArray(arr)) {
              return arr.map((item) =>
                typeof item === 'string' ? item : flattenJsonRecord(item)
              );
            }
          } catch {
            // 배열 파싱 실패 시 라인 단위로 폴백한다.
          }
        }
        if (jsonLike) {
          return trimmed
            .split('\n')
            .map((line) => line.trim())
            .filter(Boolean)
            .map((line) => {
              if (!line.startsWith('{')) return line;
              try {
                return flattenJsonRecord(JSON.parse(line) as Record<string, unknown>);
              } catch {
                return line;
              }
            });
        }
        if (fmt === 'csv' || (fmt === 'auto' && /^timestamp[,;]/i.test(trimmed))) {
          const csvLines = trimmed.split('\n').map((l) => l.trim()).filter(Boolean);
          const startIdx = /^timestamp|^time|^date/i.test(csvLines[0] || '') ? 1 : 0;
          return csvLines.slice(startIdx).map((row) => row.replace(/,/g, ' '));
        }
        // syslog / cef / leef / clf / welf / kv 는 라인 단위로 LLM 정규화에 전달한다.
        return trimmed.split('\n').map((l) => l.trim()).filter(Boolean);
      };

      interface RawItemWithConfig {
        line: string;
        connectorId?: string;
        vendor?: string;
        forcedSourceType?: LogSourceType | 'auto-heterogeneous';
        forcedDeviceCategory?: DeviceCategory;
        forcedAssetId?: string;
      }

      let rawItems: RawItemWithConfig[] = [];

      if (Array.isArray(connectorEntries) && connectorEntries.length > 0) {
        for (const entry of connectorEntries) {
          const extracted = parseFormatLines(entry.rawLogs, entry.fileFormat);
          for (const line of extracted) {
            rawItems.push({
              line,
              connectorId: entry.connectorId,
              vendor: entry.vendor,
              forcedSourceType: entry.sourceType,
              forcedDeviceCategory: entry.deviceCategory,
              forcedAssetId: entry.targetAssetId,
            });
          }
        }
      } else {
        if (!rawLogs || !rawLogs.trim()) {
          res.status(400).json({ error: '수집 및 분석할 로그 데이터를 입력하거나 파일을 업로드하세요.' });
          return;
        }
        rawItems = parseFormatLines(rawLogs, fileFormat).map((line) => ({
          line,
          forcedSourceType: sourceType,
          forcedAssetId: assetId,
        }));
      }

      rawItems = rawItems.slice(0, 25);
      if (rawItems.length === 0) {
        res.status(400).json({ error: '유효한 로그 라인이 추출되지 않았습니다.' });
        return;
      }

      // 외부 LLM 및 UI로 전달되는 모든 로그 라인의 PII를 먼저 마스킹한다.
      rawItems = rawItems.map((item) => ({ ...item, line: maskPII(item.line) }));

      // Line-level heterogeneous routing + deterministic Sigma match
      const preparedLines = rawItems.map((rawItem) => {
        const inferred = inferHeterogeneousSource(rawItem.line, rawItem.forcedSourceType ?? sourceType);
        const resolvedAssetId = rawItem.forcedAssetId && rawItem.forcedAssetId !== 'auto'
          ? rawItem.forcedAssetId
          : inferred.suggestedAssetId;
        const lineAsset = MONITORED_ASSETS.find((a) => a.id === resolvedAssetId) ?? MONITORED_ASSETS[1];

        let matchedRule = null;
        for (const rule of SIGMA_RULES) {
          for (const pat of rule.patterns) {
            if (new RegExp(pat, 'i').test(rawItem.line)) {
              matchedRule = rule;
              break;
            }
          }
          if (matchedRule) break;
        }

        return {
          line: rawItem.line,
          connectorId: rawItem.connectorId,
          vendor: rawItem.vendor,
          inferred: {
            ...inferred,
            deviceCategory: rawItem.forcedDeviceCategory ?? inferred.deviceCategory,
          },
          asset: lineAsset,
          sigmaRule: matchedRule,
        };
      });

      let ai: GoogleGenAI | null = null;
      try {
        ai = getGeminiClient();
      } catch {
        ai = null;
      }
      const catalogRef = ATTACK_TECHNIQUES.map((t) => `${t.id}(${t.tacticId}): ${t.name}`).join('; ');
      const capecRef = CAPEC_PATTERNS.map((c) => `${c.id}(${c.cweIds.join(',')}): ${c.name}`).join('; ');

      const prompt = `
당신은 이기종 보안장비(WAF/NGFW/IPS), SIEM(CEF), 네트워크 장비(NetFlow/DNS), 서버(Linux/Windows/K8s/CloudTrail), 데이터베이스(pgaudit/MySQL) 로그를 정규화하여 MITRE ATT&CK 및 CAPEC/CWE로 태깅하는 보안 분석 LLM 분류기입니다.
아래 수집된 이기종 로그 라인들(총 ${preparedLines.length}건)을 분석하여 각각의 ATT&CK 전술/기법, CAPEC 패턴, CWE, 심각도(1.0~10.0), 신뢰도(0~100), 오탐/단일노이즈 억제 가능 여부(isBlockedOrSingleScan), 한국어 분석 근거를 JSON 배열로 반환하세요.

[수집 모드]: ${collectionMode} ${periodStart && periodEnd ? `(조회 기간: ${periodStart} ~ ${periodEnd})` : ''}
[참조 ATT&CK]: ${catalogRef}
[참조 CAPEC/CWE]: ${capecRef}

[입력 이기종 로그 목록]:
${preparedLines
  .map(
    (item, i) =>
      `${i + 1}. [장비분류: ${item.inferred.deviceCategory} / ${item.inferred.deviceVendor}]${
        item.vendor ? ` [제조사/장비: ${item.vendor}]` : ''
      } [자산: ${item.asset.name}(${item.asset.criticalityWeight}x)] [Sigma 사전매칭: ${
        item.sigmaRule ? `${item.sigmaRule.id} -> ${item.sigmaRule.attackId}/${item.sigmaRule.capecId}` : '없음(LLM 시맨틱 분류 필요)'
      }] ${item.line}`
  )
  .join('\n')}
`;

      let llmResults: LineClassification[] = [];
      let usedFallback = false;
      if (ai) {
        try {
          const response = await ai.models.generateContent({
            model: GEMINI_MODEL,
            contents: prompt,
            config: {
              thinkingConfig: { thinkingLevel: ThinkingLevel.LOW },
              responseMimeType: 'application/json',
              responseSchema: {
                type: Type.ARRAY,
                items: {
                  type: Type.OBJECT,
                  properties: {
                    lineIndex: { type: Type.INTEGER },
                    attackId: { type: Type.STRING },
                    tacticId: { type: Type.STRING },
                    capecId: { type: Type.STRING },
                    cweId: { type: Type.STRING },
                    confidence: { type: Type.INTEGER },
                    baseSeverityScore: { type: Type.NUMBER },
                    isBlockedOrSingleScan: { type: Type.BOOLEAN },
                    reasoningKo: { type: Type.STRING },
                  },
                },
              },
            },
          });
          llmResults = JSON.parse((response.text ?? '[]').trim()) as LineClassification[];
        } catch (err) {
          console.error('[analyze-logs] Gemini 분석 실패, Sigma/로컬 폴백으로 전환:', err);
        }
      }

      if (llmResults.length === 0) {
        usedFallback = true;
        llmResults = preparedLines.map((item, idx) => {
          const sigma = item.sigmaRule;
          if (sigma) {
            const tacticId =
              ATTACK_TECHNIQUES.find((technique) => technique.id === sigma.attackId)?.tacticId ??
              'TA0001';
            return {
              lineIndex: idx + 1,
              attackId: sigma.attackId,
              tacticId,
              capecId: sigma.capecId,
              cweId: sigma.cweId,
              confidence: 92,
              baseSeverityScore: 7.5,
              isBlockedOrSingleScan: /403|404|blocked|denied/i.test(item.line),
              reasoningKo: `Sigma 시그니처(${sigma.title}) 단독 매칭: Gemini 없이 로컬 룰로 분류함.`,
            };
          }
          return heuristicClassify(item.line, idx + 1);
        });
      }

      const batchId = `BATCH-${Date.now().toString().slice(-5)}`;
      const uniqueTacticsInBatch = new Set(llmResults.map((r) => r.tacticId));
      const isBatchKillChain = uniqueTacticsInBatch.size >= 2;

      const startMs = periodStart ? Date.parse(periodStart) : NaN;
      const endMs = periodEnd ? Date.parse(periodEnd) : NaN;
      const hasValidPeriod = !Number.isNaN(startMs) && !Number.isNaN(endMs) && endMs >= startMs;

      const events: AnalyzedEvent[] = preparedLines.map((item, idx) => {
        const sigma = item.sigmaRule;
        const llm = llmResults.find((r) => r.lineIndex === idx + 1) ?? llmResults[idx];

        const baseSeverity = Math.max(1, Math.min(10, Number(llm?.baseSeverityScore || (sigma ? 7.5 : 5.5))));
        const freqFactor = 1 + Math.min(existingFrequency + idx, 5) * 0.06;
        const assetRiskScore = Number((baseSeverity * item.asset.criticalityWeight * freqFactor).toFixed(1));

        const suppressedAsNoise =
          !isBatchKillChain &&
          preparedLines.length === 1 &&
          (Boolean(llm?.isBlockedOrSingleScan) || /404|403|WAF-BLOCKED/i.test(item.line));

        const matchedBy: AnalyzedEvent['matchedBy'] = sigma ? 'Sigma + LLM' : 'Gemini LLM Classifier';

        let resolvedTimestamp = item.inferred.extractedTimestamp;
        if (!resolvedTimestamp) {
          if (hasValidPeriod && collectionMode !== 'realtime') {
            const ratio = preparedLines.length > 1 ? idx / (preparedLines.length - 1) : 0.5;
            resolvedTimestamp = new Date(startMs + Math.round((endMs - startMs) * ratio)).toISOString();
          } else {
            resolvedTimestamp = new Date(Date.now() + idx * 14000).toISOString();
          }
        }

        const resolvedIp = item.inferred.extractedIp || sourceIp?.trim() || '198.51.100.77';

        return {
          id: `EVT-${Date.now().toString().slice(-4)}-${idx + 1}`,
          timestamp: resolvedTimestamp,
          sourceType: item.inferred.sourceType,
          deviceCategory: item.inferred.deviceCategory,
          deviceVendor: item.inferred.deviceVendor,
          collectionMode,
          ingestBatchId: batchId,
          connectorId: item.connectorId,
          assetId: item.asset.id,
          sourceIp: resolvedIp,
          rawLog: item.line,
          attackId: llm?.attackId || sigma?.attackId || 'T1190',
          tacticId: llm?.tacticId || 'TA0001',
          capecId: llm?.capecId || sigma?.capecId || 'CAPEC-66',
          cweId: llm?.cweId || sigma?.cweId || 'CWE-89',
          matchedBy,
          sigmaRuleId: sigma?.id,
          confidence: llm?.confidence ?? (sigma ? 95 : 82),
          baseSeverityScore: baseSeverity,
          assetRiskScore,
          suppressedAsNoise,
          suppressionReason: suppressedAsNoise
            ? '단일 저신호/차단 이벤트이며 연쇄 킬체인이 형성되지 않아 알림 피로도 방지 정책으로 억제됨'
            : undefined,
          killChainId: isBatchKillChain ? `KC-${Date.now().toString().slice(-4)}` : undefined,
          reasoningKo: llm?.reasoningKo || sigma?.descriptionKo || '이기종 로그 시맨틱 분류 완료',
        };
      });

      const deviceCategories = Array.from(new Set(events.map((e) => e.deviceCategory))) as DeviceCategory[];
      const sortedTs = events.map((e) => e.timestamp).sort();
      const connectorIds = Array.from(new Set(events.map((e) => e.connectorId).filter(Boolean)));

      const batchSummary: LogCollectionBatch = {
        id: batchId,
        name:
          batchName?.trim() ||
          (collectionMode === 'realtime'
            ? '실시간 이기종 스트림 수집'
            : `기간 지정 배치 수집 (${deviceCategories.join(', ')})`),
        collectionMode,
        fileFormat,
        periodStart: periodStart || sortedTs[0] || new Date().toISOString(),
        periodEnd: periodEnd || sortedTs[sortedTs.length - 1] || new Date().toISOString(),
        ingestedAt: new Date().toISOString(),
        totalLines: events.length,
        activeCount: events.filter((e) => !e.suppressedAsNoise).length,
        suppressedCount: events.filter((e) => e.suppressedAsNoise).length,
        deviceCategories,
        connectorSummary: connectorIds.length > 0 ? connectorIds.join(', ') : undefined,
      };

      res.json({ events, batchSummary, isBatchKillChain, usedFallback });
    } catch (err) {
      const { status, message } = formatGeminiError(err);
      res.status(status).json({ error: message });
    }
  });

  // 3. LLM Semantic Similarity Inference for Incomplete ATT&CK <-> CAPEC Mappings
  app.post('/api/infer-mapping', async (req, res) => {
    try {
      const { techniqueId } = req.body as { techniqueId?: string };
      const technique = ATTACK_TECHNIQUES.find((t) => t.id === techniqueId);
      if (!technique) {
        res.status(404).json({ error: `ATT&CK Technique(${techniqueId})를 찾을 수 없습니다.` });
        return;
      }

      const ai = getGeminiClient();
      const capecCatalog = CAPEC_PATTERNS.map(
        (c) => `${c.id} | ${c.name} (${c.nameKo}) | CWE: ${c.cweIds.join(',')} | ${c.descriptionKo}`
      ).join('\n');

      const prompt = `
MITRE ATT&CK과 CAPEC 간의 공식 매핑 테이블에는 1:1 매핑이 누락된 공백이 존재합니다(예: 클라우드 IAM, 물리/사회공학, 방어 무력화 등).
다음 ATT&CK 기법의 공격 목표와 행위를 분석하여 아래 CAPEC 카탈로그 중 가장 의미적으로 유사하고 실행 약점을 설명할 수 있는 상위 2개의 CAPEC 패턴을 추론하고 신뢰도와 근거를 반환하세요.

[대상 ATT&CK Technique]: ${technique.id} - ${technique.name} (${technique.nameKo})
[설명]: ${technique.descriptionKo}
[플랫폼]: ${technique.platforms.join(', ')}

[후보 CAPEC 카탈로그]:
${capecCatalog}
`;

      const response = await ai.models.generateContent({
        model: GEMINI_MODEL,
        contents: prompt,
        config: {
          thinkingConfig: { thinkingLevel: ThinkingLevel.LOW },
          responseMimeType: 'application/json',
          responseSchema: {
            type: Type.OBJECT,
            properties: {
              techniqueId: { type: Type.STRING },
              bridgeSummaryKo: { type: Type.STRING },
              candidates: {
                type: Type.ARRAY,
                items: {
                  type: Type.OBJECT,
                  properties: {
                    capecId: { type: Type.STRING },
                    capecName: { type: Type.STRING },
                    confidence: { type: Type.INTEGER },
                    relatedCweIds: { type: Type.ARRAY, items: { type: Type.STRING } },
                    rationaleKo: { type: Type.STRING },
                  },
                },
              },
            },
          },
        },
      });

      const result = JSON.parse((response.text ?? '{}').trim());
      res.json(result);
    } catch (err) {
      const { status, message } = formatGeminiError(err);
      res.status(status).json({ error: message });
    }
  });

  // API 미매칭 경로 및 예외 처리
  app.use('/api', (_req, res) => {
    res.status(404).json({ error: '존재하지 않는 API 경로입니다.' });
  });

  app.use((err: unknown, _req: express.Request, res: express.Response, _next: express.NextFunction) => {
    console.error('[ThreatGraph SecOps] unhandled error:', err);
    if (res.headersSent) return;
    res.status(500).json({ error: 'Internal Server Error' });
  });

  return app;
}
