/**
 * P6 서버 import 그래프 감사 테스트.
 *
 * 배경(프로덕션 사고 재현 방지):
 *   과거 Vercel 서버리스 빌드는 TypeScript를 파일 단위로 JS로 컴파일하면서 import
 *   specifier의 확장자를 재작성하지 않는다. 따라서 서버 reachable 그래프에
 *   "확장자 없는 상대 import"가 하나라도 있으면 프로덕션 콜드 스타트에서
 *   ERR_MODULE_NOT_FOUND → 서버 전체 종료 → 모든 API가 500을 반환한다.
 *   (실제 사고: src/data/knowledgeBase.ts의 `from '../lib/killChain'` —
 *    P4 배포 후 /api/health 500으로 관측, P6에서 .ts 확장자 추가로 수정)
 *
 *   현재 배포는 로컬 Docker Compose(진입점 `server.ts`, tsx 실행)다. tsx는
 *   확장자 없는 import도 해석해주기 때문에 런타임 테스트만으로는 이 버그를
 *   잡을 수 없다. 대신 server.ts부터 정적 import 그래프를 순회하며, 모든 상대
 *   specifier가 명시적 확장자(.ts/.js/.json/.mjs/.cjs)를 갖고 대상 파일이
 *   실제로 존재하는지 검사한다. 이 규칙은 Node 네이티브 type stripping 및
 *   tsx/node 빌드 환경 전반에서 동일하게 성립한다.
 *
 * 실행: `npm test` (node --import tsx --test tests/*.test.ts)
 */
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync, existsSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..');

/** 프로덕션 서버 진입점 (server.ts → createApiApp, Docker ENTRYPOINT에서 tsx로 실행). */
const SERVER_ENTRY = resolve(REPO_ROOT, 'server.ts');

/** 허용 상대 specifier 확장자 — 컴파일 후에도 디스크에서 해석 가능해야 한다. */
const ALLOWED_EXTENSIONS = ['.ts', '.js', '.json', '.mjs', '.cjs'];

/**
 * 파일에서 모든 import/export/dynamic-import specifier를 추출한다.
 * 이 코드베이스의 import 스타일(정적 import, `import type`, 여러 줄 중괄호
 * 블록, side-effect import, dynamic import)을 모두 커버한다.
 */
function extractSpecifiers(file: string): string[] {
  const source = readFileSync(file, 'utf-8');
  const specifiers: string[] = [];
  // 1) from 절이 있는 정적 import/export — `import type` 및 여러 줄 중괄호
  //    블록(\s+가 개행 매칭) 포함.
  const fromPattern = /(?:import|export)\s+(?:type\s+)?[^'"]*?from\s*['"]([^'"]+)['"]/gs;
  // 2) side-effect import ('X'만 나란히)
  const sideEffectPattern = /^\s*import\s*['"]([^'"]+)['"]/gm;
  // 3) dynamic import('X')
  const dynamicPattern = /import\(\s*['"]([^'"]+)['"]\s*\)/g;
  for (const pattern of [fromPattern, sideEffectPattern, dynamicPattern]) {
    let match: RegExpExecArray | null;
    pattern.lastIndex = 0;
    while ((match = pattern.exec(source)) !== null) {
      if (!specifiers.includes(match[1])) specifiers.push(match[1]);
    }
  }
  return specifiers;
}

interface Violation {
  file: string;
  specifier: string;
  reason: string;
}

/**
 * 서버 reachable import 그래프를 BFS로 순회하며 위반(확장자 없음/파일 없음)을 수집한다.
 * @param entry 시작 파일 (Vercel 진입점)
 */
function auditGraph(entry: string): { visited: Set<string>; violations: Violation[] } {
  const visited = new Set<string>();
  const violations: Violation[] = [];
  const queue: string[] = [entry];

  while (queue.length > 0) {
    const file = queue.shift()!;
    if (visited.has(file)) continue;
    visited.add(file);

    for (const spec of extractSpecifiers(file)) {
      // bare specifier(node_modules/내장 모듈)는 서버리스 빌드가 해석하므로 대상 외
      if (!spec.startsWith('.')) continue;

      const relFile = resolve(dirname(file), spec);

      // 규칙 1: 상대 specifier는 명시적 허용 확장자를 가져야 한다.
      const hasAllowedExtension = ALLOWED_EXTENSIONS.some((ext) => spec.endsWith(ext));
      if (!hasAllowedExtension) {
        violations.push({
          file,
          specifier: spec,
          reason:
            '상대 import에 명시적 확장자(.ts/.js/.json/.mjs/.cjs)가 없습니다 — Vercel 서버리스에서 ERR_MODULE_NOT_FOUND 발생',
        });
        continue;
      }

      // 규칙 2: 대상 파일이 실제로 존재해야 한다 (오타/이동 잔재 방지).
      // .ts specifier는 컴파일러가 .js로 매핑하므로 원본 .ts 존재를 검사한다.
      if (!existsSync(relFile)) {
        violations.push({ file, specifier: spec, reason: '대상 파일을 찾을 수 없습니다' });
        continue;
      }

      queue.push(relFile);
    }
  }

  return { visited, violations };
}

test('P6: 서버 진입점(server.ts) import 그래프 — 모든 상대 specifier가 명시적 확장자를 가진다', () => {
  const { visited, violations } = auditGraph(SERVER_ENTRY);

  // 그래프가 실제로 순회됐는지 sanity check (진입점이 비어있으면 테스트가 무의미해짐)
  assert.ok(
    visited.size >= 10,
    `import 그래프가 너무 작습니다(visited=${visited.size}) — 추출 로직 확인 필요`
  );
  assert.ok(
    visited.has(resolve(REPO_ROOT, 'server/app.ts')),
    'server.ts → server/app.ts 경로가 그래프에 포함되지 않음'
  );

  if (violations.length > 0) {
    const detail = violations
      .map((v) => `  - ${v.file.replace(REPO_ROOT + '/', '')}: '${v.specifier}' (${v.reason})`)
      .join('\n');
    assert.fail(`서버 reachable 그래프에서 해석 불가 import 발견:\n${detail}`);
  }
});

test('P6: 회귀 고정 — knowledgeBase.ts → killChain import는 .ts 확장자를 갖는다 (P4 배포 시 500 사고 재현 방지)', () => {
  const knowledgeBase = readFileSync(resolve(REPO_ROOT, 'src/data/knowledgeBase.ts'), 'utf-8');
  // 사고 발생 시의 specifier: `from '../lib/killChain'` (확장자 없음)
  assert.match(
    knowledgeBase,
    /from '\.\.\/lib\/killChain\.ts'/,
    "knowledgeBase.ts의 killChain import에 '.ts' 확장자가 없습니다 — 서버 기동 시 ERR_MODULE_NOT_FOUND를 유발합니다"
  );
  assert.doesNotMatch(
    knowledgeBase,
    /from '\.\.\/lib\/killChain'(?!\.)/,
    'knowledgeBase.ts에 확장자 없는 killChain import가 잔존합니다'
  );
});
