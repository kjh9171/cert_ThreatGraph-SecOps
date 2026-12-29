/**
 * 운영(prod) DB 상태 진단 — 세션 로그인 후 persist 관련 엔드포인트의 실제 응답을 확인한다.
 * 실행: PROD_ADMIN_EMAIL=... PROD_ADMIN_PASSWORD=... npx tsx scripts/diagnose_prod_persist.ts
 */
const BASE_URL = (process.env.PROD_BASE_URL ?? 'https://certthreatgraph-secops.vercel.app').replace(/\/+$/, '');
const EMAIL = process.env.PROD_ADMIN_EMAIL ?? '';
const PASSWORD = process.env.PROD_ADMIN_PASSWORD ?? '';

const signInRes = await fetch(`${BASE_URL}/api/auth/sign-in/email`, {
  method: 'POST',
  headers: { 'Content-Type': 'application/json', Origin: BASE_URL },
  body: JSON.stringify({ email: EMAIL, password: PASSWORD }),
});
const cookies = signInRes.headers
  .getSetCookie()
  .map((raw) => raw.split(';')[0])
  .filter((pair) => pair.toLowerCase().includes('session_token'));
if (!signInRes.ok) {
  console.error(`login failed: ${signInRes.status} ${await signInRes.text()}`);
  process.exit(1);
}
const cookieHeader = cookies.join('; ');
console.log(`login ok (${cookies.length} cookies)`);

const probe = async (label: string, path: string, init: RequestInit = {}) => {
  const res = await fetch(`${BASE_URL}${path}`, {
    ...init,
    headers: { Cookie: cookieHeader, ...(init.headers as Record<string, string> | undefined) },
  });
  const text = await res.text();
  console.log(`${label}: HTTP ${res.status} — ${text.slice(0, 300)}`);
};

await probe('GET  /api/persist/events', '/api/persist/events');
await probe('GET  /api/persist/labels', '/api/persist/labels');
await probe('GET  /api/health', '/api/health');