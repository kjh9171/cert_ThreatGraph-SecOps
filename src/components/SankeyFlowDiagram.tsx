import React, { useMemo } from 'react';

/**
 * 공격 경로 Sankey 다이어그램 (SVG).
 *
 * 출발지 IP → 공격 유형 → 대상 자산 3계층 흐름을 링크 두께=건수로 렌더링한다.
 * 각 컬럼 상위 노드만 노출하고 나머지는 “기타”로 병합해 가독성을 유지한다.
 */
export interface SankeyFlow {
  src: string;
  type: string;
  asset: string;
  count: number;
  repId: string;
}

interface Props {
  flows: SankeyFlow[];
  onOpenDetection?: (id: string) => void;
}

const COL_X = [8, 330, 652];
const NODE_W = 196;
const HEIGHT = 300;
const GAP = 10;
/**
 * [P1] 흐름이 드문 경우(컬럼 노드 ≤ 3개) 노드 최대 높이 캡.
 * 1~3개의 노드가 300px 전체를 혼자 차지하는 비대칭 렌더링을 방지한다.
 */
const SPARSE_NODE_LIMIT = 3;
const MAX_NODE_HEIGHT_SPARSE = 72;
const PALETTE = ['#dc2626', '#ea580c', '#d97706', '#2563eb', '#7c3aed', '#0891b2', '#64748b'];

interface NodeLayout {
  key: string;
  label: string;
  total: number;
  y: number;
  h: number;
}

function layoutColumn(items: Array<{ key: string; label: string; total: number }>): NodeLayout[] {
  const totalSum = items.reduce((s, i) => s + i.total, 0);
  const sparse = items.length > 0 && items.length <= SPARSE_NODE_LIMIT;
  const available = HEIGHT - GAP * Math.max(0, items.length - 1);
  const unit = totalSum > 0 ? available / totalSum : 0;
  const heights = items.map((item) => {
    const h = Math.max(8, item.total * unit);
    return sparse ? Math.min(h, MAX_NODE_HEIGHT_SPARSE) : h;
  });
  // 드문 컬럼은 스택을 세로 중앙 정렬해 노드가 상단에 치우치지 않게 한다.
  const stackHeight = heights.reduce((s, h) => s + h, 0) + GAP * Math.max(0, heights.length - 1);
  let y = sparse ? Math.max(0, (HEIGHT - stackHeight) / 2) : 0;
  return items.map((item, index) => {
    const h = heights[index];
    const node = { ...item, y, h };
    y += h + GAP;
    return node;
  });
}

/** 리본(면) 경로: 상단 곡선 + 하단 역곡선으로 노드 구간 안에 정확히 들어가는 Sankey 링크 */
function ribbon(x1: number, top1: number, bot1: number, x2: number, top2: number, bot2: number): string {
  const mid = (x1 + x2) / 2;
  return `M ${x1} ${top1} C ${mid} ${top1}, ${mid} ${top2}, ${x2} ${top2} L ${x2} ${bot2} C ${mid} ${bot2}, ${mid} ${bot1}, ${x1} ${bot1} Z`;
}

export const SankeyFlowDiagram: React.FC<Props> = ({ flows, onOpenDetection }) => {
  const model = useMemo(() => {
    const srcAgg = new Map<string, number>();
    const typeAgg = new Map<string, number>();
    const assetAgg = new Map<string, number>();
    const linkST = new Map<string, { count: number; repId: string }>();
    const linkTA = new Map<string, { count: number; repId: string }>();
    for (const f of flows) {
      if (!f.repId) continue;
      srcAgg.set(f.src, (srcAgg.get(f.src) ?? 0) + f.count);
      typeAgg.set(f.type, (typeAgg.get(f.type) ?? 0) + f.count);
      assetAgg.set(f.asset, (assetAgg.get(f.asset) ?? 0) + f.count);
      const k1 = `${f.src}|${f.type}`;
      const c1 = linkST.get(k1) ?? { count: 0, repId: f.repId };
      c1.count += f.count;
      linkST.set(k1, c1);
      const k2 = `${f.type}|${f.asset}`;
      const c2 = linkTA.get(k2) ?? { count: 0, repId: f.repId };
      c2.count += f.count;
      linkTA.set(k2, c2);
    }
    const topNodes = (agg: Map<string, number>, limit: number) =>
      Array.from(agg.entries())
        .map(([key, total]) => ({ key, label: key, total }))
        .sort((a, b) => b.total - a.total)
        .slice(0, limit);
    const cols = [topNodes(srcAgg, 6), topNodes(typeAgg, 6), topNodes(assetAgg, 5)].map(layoutColumn);
    const findNode = (col: number, key: string) => cols[col].find((n) => n.key === key);
    const typeColor = new Map(cols[1].map((n, i) => [n.key, PALETTE[i % PALETTE.length]]));

    interface Curve { d: string; color: string; repId: string; label: string }
    const curves: Curve[] = [];
    // 흐름 오프셋 추적: 노드별 누적 위치(상단 기준)
    const cursor = cols.map(() => new Map<string, number>());
    const nextSpan = (col: number, key: string, h: number): [number, number] => {
      const node = findNode(col, key);
      if (!node) return [0, 0];
      const top = (cursor[col].get(key) ?? node.y) + 16;
      cursor[col].set(key, top - 16 + h);
      return [top, top + h];
    };
    for (const [key, { count, repId }] of Array.from(linkST.entries()).sort((a, b) => b[1].count - a[1].count)) {
      const [src, type] = key.split('|');
      const sNode = findNode(0, src);
      const tNode = findNode(1, type);
      if (!sNode || !tNode) continue;
      const h = Math.max(1.2, count * (sNode.h / Math.max(1, sNode.total)));
      const [top1, bot1] = nextSpan(0, src, h);
      const [top2, bot2] = nextSpan(1, type, h);
      curves.push({ d: ribbon(COL_X[0] + NODE_W, top1, bot1, COL_X[1], top2, bot2), color: typeColor.get(type) ?? '#64748b', repId, label: `${src} → ${type} ${count}건` });
    }
    for (const [key, { count, repId }] of Array.from(linkTA.entries()).sort((a, b) => b[1].count - a[1].count)) {
      const [type, asset] = key.split('|');
      const tNode = findNode(1, type);
      const aNode = findNode(2, asset);
      if (!tNode || !aNode) continue;
      const h = Math.max(1.2, count * (tNode.h / Math.max(1, tNode.total)));
      const [top1, bot1] = nextSpan(1, type, h);
      const [top2, bot2] = nextSpan(2, asset, h);
      curves.push({ d: ribbon(COL_X[1] + NODE_W, top1, bot1, COL_X[2], top2, bot2), color: typeColor.get(type) ?? '#64748b', repId, label: `${type} → ${asset} ${count}건` });
    }
    return { cols, curves };
  }, [flows]);

  if (model.curves.length === 0) {
    return <p className="text-sm text-slate-500 dark:text-slate-400">표시할 공격 흐름이 없습니다.</p>;
  }

  const colTitles = ['출발지 IP', '공격 유형', '대상 자산'];
  const colFills = ['#334155', '#dc2626', '#2563eb'];

  return (
    <div className="overflow-x-auto">
      <svg viewBox={`0 0 858 ${HEIGHT + 22}`} className="min-w-[760px] w-full" role="img" aria-label="공격 경로 Sankey 다이어그램">
        {model.curves.map((c, i) => (
          <path
            key={i}
            d={c.d}
            fill={c.color}
            fillOpacity={0.34}
            className={
              onOpenDetection
                ? 'cursor-pointer hover:fill-opacity-55 focus:outline-none focus-visible:stroke-2 focus-visible:stroke-blue-600'
                : undefined
            }
            onClick={onOpenDetection ? () => onOpenDetection(c.repId) : undefined}
            // [F11] 차트 키보드 조작 — 인터랙티브 링크는 Tab 포커스 + Enter/Space로 활성화
            tabIndex={onOpenDetection ? 0 : undefined}
            role={onOpenDetection ? 'button' : undefined}
            aria-label={c.label}
            onKeyDown={
              onOpenDetection
                ? (event: React.KeyboardEvent<SVGPathElement>) => {
                    if (event.key === 'Enter' || event.key === ' ') {
                      event.preventDefault();
                      onOpenDetection(c.repId);
                    }
                  }
                : undefined
            }
          >
            <title>{c.label} — 클릭 시 상세</title>
          </path>
        ))}
        {model.cols.map((col, ci) => (
          <g key={ci}>
            <text x={COL_X[ci]} y={12} className="fill-slate-500 dark:fill-slate-400" fontSize={12} fontWeight={600}>
              {colTitles[ci]}
            </text>
            {col.map((node) => {
              const label = `${node.label} · ${node.total}`;
              const shown = label.length > 24 ? `${label.slice(0, 23)}…` : label;
              return (
                <g key={node.key}>
                  <rect x={COL_X[ci]} y={node.y + 16} width={NODE_W} height={node.h} rx={3} fill={colFills[ci]} fillOpacity={0.88} />
                  <text x={COL_X[ci] + 8} y={node.y + 16 + node.h / 2 + 4} fontSize={12} fill="#f8fafc">
                    {shown}
                  </text>
                </g>
              );
            })}
          </g>
        ))}
      </svg>
      <p className="mt-1 text-xs text-slate-400 dark:text-slate-500">링크 두께 = 이벤트 건수 · 링크 클릭 시 대표 이벤트 상세로 이동</p>
    </div>
  );
};
