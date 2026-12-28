/**
 * 전역 SecOps 스토어 컨텍스트 (단일 소스 오브 트루스 배포 지점).
 *
 * 실제 상태의 소유자는 App(상위)이지만, 13개 메뉴는 본 컨텍스트를 통해
 * 동일한 `detection_id`·Risk Summary·활성 필터를 참조한다.
 * 어느 화면에서 라벨/억제/자산 중요도/K를 변경해도 모든 화면이 즉시 재계산된다.
 */
import React, { createContext, useContext } from 'react';
import type { EnrichedSecurityEvent } from '../types/security';
import type { OrgRiskScoreResult } from './riskScore';

export type GoldLabel = 'UNLABELED' | 'TRUE_POSITIVE' | 'FALSE_POSITIVE';

export interface SecOpsContextFilter {
  attackType?: string;
  techniqueId?: string;
  cweId?: string;
  capecId?: string;
  srcIp?: string;
  detectionId?: string;
}

export interface SecOpsState {
  events: EnrichedSecurityEvent[];
  saturationK: number;
  assetCriticalityMap: Record<string, number>;
  activeFilter: SecOpsContextFilter;
  selectedDetectionId: string | null;
  riskSummary: OrgRiskScoreResult;

  setSaturationK: (k: number) => void;
  updateAssetCriticality: (assetId: string, value: number) => void;
  setGoldLabel: (id: string, label: GoldLabel) => void;
  toggleSuppress: (id: string) => void;
  openXaiDrawer: (id: string) => void;
  closeXaiDrawer: () => void;
  navigateWithFilter: (route: string, filter: SecOpsContextFilter) => void;
  clearFilter: () => void;
}

const SecOpsContext = createContext<SecOpsState | null>(null);

export const SecOpsProvider: React.FC<{ value: SecOpsState; children: React.ReactNode }> = ({
  value,
  children,
}) => <SecOpsContext.Provider value={value}>{children}</SecOpsContext.Provider>;

export function useSecOps(): SecOpsState {
  const ctx = useContext(SecOpsContext);
  if (!ctx) throw new Error('useSecOps는 SecOpsProvider 내부에서 사용해야 합니다.');
  return ctx;
}
