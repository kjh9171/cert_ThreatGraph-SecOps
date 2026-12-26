/**
 * XSS 안전 원본 페이로드 뷰어.
 *
 * 공격 로그(`rawLogMasked`)는 `<script>` 등 악성 코드를 포함할 수 있으므로
 * `dangerouslySetInnerHTML`을 절대 사용하지 않고, 하이라이트 구간만
 * React 텍스트 노드/`<mark>`으로 조각내 렌더링한다.
 */
import React from 'react';
import type { KeywordAttribution } from '../lib/riskExplainer';

interface SafePayloadViewerProps {
  payload: string;
  highlights: KeywordAttribution[];
}

export const SafePayloadViewer: React.FC<SafePayloadViewerProps> = ({ payload, highlights }) => {
  const text = payload ?? '';
  const sorted = highlights
    .filter(
      (highlight) =>
        Number.isInteger(highlight.start) &&
        Number.isInteger(highlight.end) &&
        highlight.start >= 0 &&
        highlight.end <= text.length &&
        highlight.start < highlight.end
    )
    .sort((a, b) => a.start - b.start);

  const segments: React.ReactNode[] = [];
  let cursor = 0;

  for (const [index, highlight] of sorted.entries()) {
    if (highlight.start < cursor) continue; // 겹치는 구간은 스킵
    if (highlight.start > cursor) {
      segments.push(
        <React.Fragment key={`t-${cursor}`}>{text.slice(cursor, highlight.start)}</React.Fragment>
      );
    }
    segments.push(
      <mark
        key={`h-${highlight.start}-${index}`}
        title={`기여도 ${highlight.score.toFixed(1)}점 · 서명 가중치 ${highlight.weight}`}
        className="rounded-sm bg-red-500/20 px-0.5 font-semibold text-red-700 dark:bg-red-400/25 dark:text-red-300"
      >
        {text.slice(highlight.start, highlight.end)}
      </mark>
    );
    cursor = highlight.end;
  }

  if (cursor < text.length) {
    segments.push(<React.Fragment key="t-end">{text.slice(cursor)}</React.Fragment>);
  }

  return (
    <pre className="max-h-56 overflow-auto whitespace-pre-wrap break-all rounded-md border border-slate-200 bg-slate-50 p-3 font-mono text-[11px] leading-relaxed text-slate-800 dark:border-slate-700 dark:bg-slate-950 dark:text-slate-200">
      {segments.length > 0 ? segments : text || '(빈 페이로드)'}
    </pre>
  );
};
