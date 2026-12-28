/**
 * [F06] 결정론적 킬체인 상관분석 엔진 (프론트엔드 · 서버 공용).
 *
 * 설계 목표(개선계획 P2):
 * 1. 킬체인 묶음 키 = 테넌트 + 공격자 IP + 대상 자산
 *    → 서로 다른 IP/자산의 이벤트는 절대 하나의 체인으로 연결되지 않는다.
 * 2. 설정 가능한 시간 창(기본 30분) 안에서만 전술 순서를 확인한다.
 *    인접 이벤트 간격이 창을 초과하면 새로운 흐름으로 분리한다.
 * 3. 하나의 공격 흐름에는 하나의 killChainId만 부여한다.
 * 4. ID는 입력 내용(테넌트·IP·자산·첫/끝 시각·전술 시그니처)에서 결정적으로
 *    생성한다. 재분석·입력 순서 셔플에도 동일한 ID가 나온다.
 *
 * 환경 제약:
 * - 이 모듈은 브라우저(React)와 Node(Express 서버) 양쪽에서 실행되므로
 *   node:crypto 같은 환경 의존 모듈을 쓰지 않는다. 대신 FNV-1a(32bit) 2개를
 *   이어 붙인 64bit급 해시를 사용한다 — 모든 엔진에서 동일 입력 → 동일 해시.
 */

/** 킬체인 시간 창 기본값(분). 개선계획 P2 명세: 기본 30분. */
export const DEFAULT_KILL_CHAIN_WINDOW_MINUTES = 30;

/** 테넌트 식별자가 없는 단일 테넌트 배포의 기본 스코프. */
export const DEFAULT_KILL_CHAIN_TENANT_ID = 'default';

export interface KillChainGroupOptions {
  /** 테넌트 스코프. 지정하지 않으면 'default'. */
  tenantId?: string;
  /** 시간 창(분). 인접 이벤트 간격이 이 값을 초과하면 흐름을 분리한다. 기본 30. */
  windowMinutes?: number;
}

/** 킬체인 형성에 필요한 이벤트 최소 필드(서버/클라이언트 이벤트 타입 공용). */
export interface KillChainFlowEvent {
  id: string;
  timestamp: string;
  sourceIp: string;
  assetId: string;
  dstIp?: string;
  tacticId: string;
  attackId: string;
  suppressedAsNoise: boolean;
}

export interface KillChainGroupKey {
  tenantId: string;
  sourceIp: string;
  targetAssetId: string;
}

/** 결정론적 킬체인 흐름(하나의 공격 체인). */
export interface KillChainFlow<T extends KillChainFlowEvent = KillChainFlowEvent> {
  /** 흐름 단위 결정론적 killChainId (하나의 공격 흐름 = ID 1개) */
  killChainId: string;
  key: KillChainGroupKey;
  /** 시간 오름차순(동률 시 id 오름차순)으로 정렬된 이벤트 */
  events: T[];
  firstTimestamp: string;
  lastTimestamp: string;
  /** 흐름 내 고유 전술 수 (2 이상이어야 킬체인 성립) */
  uniqueTacticCount: number;
}

/**
 * FNV-1a(32bit) 해시. 환경 무관·의존성 없음으로 동일 입력 → 동일 출력을 보장한다.
 */
export function fnv1a32(input: string): number {
  let hash = 0x811c9dc5;
  for (let i = 0; i < input.length; i += 1) {
    hash ^= input.charCodeAt(i);
    // 32bit 부호 없음 승산 (0x01000193 = FNV prime)
    hash = Math.imul(hash, 0x01000193) >>> 0;
  }
  return hash >>> 0;
}

/**
 * 32bit FNV-1a 해시를 두 번(솔트 다름) 이어 붙여 16자 hex 결정론적 해시를 만든다.
 * 충돌 확률은 64bit 공간 기준이며, 킬체인 ID 용도로 충분하다.
 */
export function stableHashHex(input: string): string {
  const a = fnv1a32(input);
  const b = fnv1a32(`fnv-1a-salt:${input}`);
  return a.toString(16).padStart(8, '0') + b.toString(16).padStart(8, '0');
}

/**
 * 이벤트의 "대상 자산" 식별자를 해석한다.
 * assetId가 없거나 미상(asset-unknown)이면 목적지 IP를 자산 대체 키로 쓴다.
 */
export function resolveTargetAssetId(event: KillChainFlowEvent): string {
  if (event.assetId && event.assetId !== 'asset-unknown') return event.assetId;
  if (event.dstIp) return `ip:${event.dstIp}`;
  return 'asset-unknown';
}

/** 이벤트가 킬체인 집계 대상인지 판정한다 (F04 UNKNOWN 제외 정책 유지). */
export function isKillChainCandidate(event: KillChainFlowEvent): boolean {
  if (event.suppressedAsNoise) return false;
  if (!event.sourceIp) return false;
  if (!event.tacticId || event.tacticId === 'UNKNOWN') return false;
  if (event.attackId === 'UNKNOWN' || !event.attackId) return false;
  return true;
}

/**
 * 이벤트를 (테넌트, 공격자 IP, 대상 자산) 키로 묶고 시간 창으로 흐름을 나눈다.
 *
 * 결정론 보장:
 * - 입력 순서와 무관하게 (timestamp, id) 정렬 후 처리한다.
 * - 시간 창 분리는 "인접 이벤트 간격 > windowMs" 규칙으로만 수행한다.
 * - 같은 이벤트 집합이면 어떤 순서로 넣어도 동일한 흐름·ID가 생성된다.
 */
export function groupKillChainFlows<T extends KillChainFlowEvent>(
  events: readonly T[],
  options: KillChainGroupOptions = {}
): KillChainFlow<T>[] {
  const tenantId = options.tenantId || DEFAULT_KILL_CHAIN_TENANT_ID;
  const windowMinutes =
    Number.isFinite(options.windowMinutes) && (options.windowMinutes as number) > 0
      ? (options.windowMinutes as number)
      : DEFAULT_KILL_CHAIN_WINDOW_MINUTES;
  const windowMs = windowMinutes * 60_000;

  // 1) 집계 대상 필터 + 결정론적 정렬(시각 → id)
  const candidates = events
    .filter(isKillChainCandidate)
    .map((event) => ({ event, time: new Date(event.timestamp).getTime() }))
    .filter((entry) => Number.isFinite(entry.time))
    .sort((a, b) => a.time - b.time || a.event.id.localeCompare(b.event.id));

  // 2) 그룹 키별 버킷팅
  const buckets = new Map<string, Array<{ event: T; time: number }>>();
  for (const entry of candidates) {
    const key: KillChainGroupKey = {
      tenantId,
      sourceIp: entry.event.sourceIp,
      targetAssetId: resolveTargetAssetId(entry.event),
    };
    const bucketKey = `${key.tenantId}|${key.sourceIp}|${key.targetAssetId}`;
    const bucket = buckets.get(bucketKey) ?? [];
    bucket.push(entry);
    buckets.set(bucketKey, bucket);
  }

  // 3) 버킷 내부에서 시간 창 초과 지점을 흐름 분리 경계로 사용
  const flows: KillChainFlow<T>[] = [];
  for (const [bucketKey, entries] of buckets) {
    let segment: Array<{ event: T; time: number }> = [];
    const flushSegment = () => {
      if (segment.length === 0) return;
      flows.push(buildFlow(segment.map((entry) => entry.event), bucketKey));
      segment = [];
    };
    let previousTime: number | null = null;
    for (const entry of entries) {
      if (previousTime !== null && entry.time - previousTime > windowMs) {
        // 시간 창을 넘는 이벤트는 새 흐름으로 분리
        flushSegment();
      }
      segment.push(entry);
      previousTime = entry.time;
    }
    flushSegment();
  }

  // 4) 흐름 목록도 결정론적 순서(시각 → ID)로 정렬한다.
  return flows.sort(
    (a, b) =>
      a.firstTimestamp.localeCompare(b.firstTimestamp) ||
      a.killChainId.localeCompare(b.killChainId)
  );
}

/** 그룹 키 문자열 → 키 객체 복원(내부 전용 헬퍼). */
function parseBucketKey(bucketKey: string): KillChainGroupKey {
  const [tenantId, sourceIp, targetAssetId] = bucketKey.split('|');
  return {
    tenantId: tenantId || DEFAULT_KILL_CHAIN_TENANT_ID,
    sourceIp: sourceIp || '',
    targetAssetId: targetAssetId || 'asset-unknown',
  };
}

/**
 * 이벤트 세그먼트 1개가 결정론적 killChainId를 가진 흐름으로 조립된다.
 * ID 재료: 테넌트 | 공격자 IP | 대상 자산 | 첫 시각 | 끝 시각 | 전술 시그니처.
 * → 같은 입력(순서 무관)이면 항상 같은 ID, 시간 창이 다르면 다른 ID.
 */
function buildFlow<T extends KillChainFlowEvent>(
  segmentEvents: T[],
  bucketKey: string
): KillChainFlow<T> {
  const sorted = [...segmentEvents].sort(
    (a, b) =>
      new Date(a.timestamp).getTime() - new Date(b.timestamp).getTime() ||
      a.id.localeCompare(b.id)
  );
  const key = parseBucketKey(bucketKey);
  const uniqueTactics = Array.from(new Set(sorted.map((event) => event.tacticId))).sort();
  const firstTimestamp = sorted[0].timestamp;
  const lastTimestamp = sorted[sorted.length - 1].timestamp;
  const tacticSignature = uniqueTactics.join(',');
  const payload = [
    key.tenantId,
    key.sourceIp,
    key.targetAssetId,
    firstTimestamp,
    lastTimestamp,
    tacticSignature,
  ].join('|');
  return {
    killChainId: buildKillChainId(payload),
    key,
    events: sorted,
    firstTimestamp,
    lastTimestamp,
    uniqueTacticCount: uniqueTactics.length,
  };
}

/**
 * 결정론적 killChainId 생성. `KC-` + 해시 12자(대문자).
 * 입력(payload)은 buildFlow에서 구성한 흐름 내용 서명이다.
 */
export function buildKillChainId(payload: string): string {
  return `KC-${stableHashHex(payload).slice(0, 12).toUpperCase()}`;
}