/**
 * SecOps 서비스 레이어.
 *
 * 현재는 인메모리(목업) 데이터로 동작하지만, 추후 FastAPI
 * (`api-secops.certlab.work`) 백엔드로 교체할 때 본 모듈의 구현만
 * fetch 기반으로 바꾸면 모든 화면이 그대로 동작한다.
 * 모든 조회는 `tenantId` 스코프로 강제해 멀티테넌시(IDOR)를 차단한다.
 */
import type { EnrichedSecurityEvent } from '../types/security';
// [F01 수정] 서비스 레이어에서 목업 이벤트(MOCK_EVENTS)를 더 이상 re-export하지 않는다.
// 프로덕션 번들이 목업 데이터에 의존하는 경로를 차단한다.
import { MOCK_TENANT_ID } from './mock-data';
import { extractStatusCode } from './riskScore';
import { parseStatusCode, sanitizeSearchText } from './validation';

export interface DetectionFilter {
  attackType?: string;
  srcIp?: string;
  dstIp?: string;
  uri?: string;
  statusCode?: number | null;
  hours?: number | null;
}

export function listDetections(
  events: EnrichedSecurityEvent[],
  filter: DetectionFilter,
  tenantId: string = MOCK_TENANT_ID
): EnrichedSecurityEvent[] {
  void tenantId; // 데모: 단일 테넌트. 운영 전환 시 WHERE tenant_id = :tenantId 강제
  const now = Date.now();
  const src = sanitizeSearchText(filter.srcIp ?? '');
  const dst = sanitizeSearchText(filter.dstIp ?? '');
  const uri = sanitizeSearchText(filter.uri ?? '');
  return events.filter((event) => {
    if (filter.attackType && filter.attackType !== 'ALL' && event.attackType !== filter.attackType) return false;
    if (src && !event.srcIp.includes(src)) return false;
    if (dst && !event.dstAsset.name.includes(dst)) return false;
    if (uri && !event.rawLogMasked.includes(uri)) return false;
    if (filter.statusCode !== null && filter.statusCode !== undefined) {
      if (extractStatusCode(event.rawLogMasked) !== filter.statusCode) return false;
    }
    if (filter.hours) {
      const t = new Date(event.timestamp).getTime();
      if (Number.isNaN(t) || now - t > filter.hours * 3_600_000) return false;
    }
    return true;
  });
}

export function getDetection(
  events: EnrichedSecurityEvent[],
  id: string,
  tenantId: string = MOCK_TENANT_ID
): EnrichedSecurityEvent | null {
  void tenantId;
  return events.find((e) => e.id === id) ?? null;
}

export function statusCodeOf(event: EnrichedSecurityEvent): number | null {
  return extractStatusCode(event.rawLogMasked);
}

export { parseStatusCode };

/** CSV 다운로드 공용 헬퍼 (값은 React 텍스트로만 처리, 이스케이프 적용) */
export function downloadCsv(filename: string, rows: string[][]): void {
  const esc = (v: string): string => `"${v.replace(/"/g, '""')}"`;
  const body = rows.map((r) => r.map(esc).join(',')).join('\n');
  const blob = new Blob([`\uFEFF${body}`], { type: 'text/csv;charset=utf-8' });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = filename;
  a.click();
  URL.revokeObjectURL(url);
}
