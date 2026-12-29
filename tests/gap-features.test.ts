/**
 * [갭 구현 회귀 테스트] 유기적 연동 설계 반영분.
 *
 * 검증 범위(서버 불필요 순수 단위 테스트):
 * 1. detectLogFormat — 9종 콘텐츠 시그니처 감지 + 확장자 폴백 + auto.
 * 2. parseLogSample — 업로드 미리보기용 포맷별 필드 추출(타임스탬프/IP/포트/메시지).
 * 3. normalizeForDedup — 중복 판별 정규화(BOM/CRLF/공백/빈 줄/대소문자).
 * 4. planGoldBatchPromotion — 일괄 Gold 승격 플랜(신규/중복 카운트, PII 마스킹, 테넌트 격리).
 */
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { detectLogFormat, parseLogSample } from '../src/lib/logFormats.ts';
import {
  maskSensitive,
  normalizeForDedup,
  planGoldBatchPromotion,
  sha256Hex,
  type GoldBatchCandidate,
} from '../src/lib/kbEngine.ts';
import type { CustomKnowledgeRecord } from '../src/types/security.ts';

// ---------------------------------------------------------------------------
// 픽스처 (sample_logs/ 실제 콘텐츠와 동일한 형태)
// ---------------------------------------------------------------------------

const CEF_LINE =
  'CEF:0|ThreatGraph|WAF|1.0|SQLI-1001|SQL Injection Attempt|8|src=203.0.113.10 dst=10.0.0.10 dpt=443 request=GET /search?q=1 UNION SELECT username,password FROM users--';
const LEEF_LINE =
  'LEEF:2.0|QRadar|Flow|Denial of Service|40350001|7|src=198.51.100.20 dst=10.0.0.11 dpt=443 proto=tcp msg=SYN flood detected';
const GELF_LINE = JSON.stringify({
  version: '1.1',
  host: 'graylog-01',
  short_message: 'SSH brute force attempt',
  full_message: 'SSH brute force attempt from 203.0.113.77',
  timestamp: 1796601600,
  level: 5,
});
const JSONL_LINE =
  '{"timestamp":"2026-12-08T01:22:00Z","host":"api-gw-01","src_ip":"203.0.113.10","dst_port":8080,"message":"POST /login body=admin\' OR \'1\'=\'1"}';
const SYSLOG_5424_LINE =
  '<165>2026-12-08T05:11:00Z db-prod-01 pgaudit[4321]: AUDIT: SESSION,14,1,READ,SELECT * FROM audit';
const SYSLOG_3164_LINE =
  '<34>Oct 11 22:14:15 web-01 sshd[2231]: Failed password for root from 203.0.113.99 port 51222 ssh2';
const WELF_LINE =
  'EventID=4688 src=10.0.0.9 dst=10.0.0.10 dpt=443 msg=Process created cmd=powershell.exe -enc';
const KV_LINE =
  '2026-12-08T01:00:00Z edge-waf src=203.0.113.50 dst=10.0.0.10 dpt=443 msg="nikto scan detected"';
const CLF_LINE =
  '203.0.113.10 - - [08/Dec/2026:01:05:00 +0000] "GET /search?q=1%20UNION%20SELECT%20password%20FROM%20users-- HTTP/1.1" 403 512';
const CSV_HEADER = 'timestamp,device,src_ip,message';
const CSV_ROW =
  '2026-12-08T05:00:00Z,db-prod-01,10.0.0.15,"AUDIT: SESSION,14,1,READ,SELECT * FROM audit WHERE query LIKE \'%union select%\'"';

const makeRecord = (overrides: Partial<CustomKnowledgeRecord> = {}): CustomKnowledgeRecord => ({
  recordId: 'EVT-OLD',
  tenantId: 'default',
  payloadHash: 'oldhash',
  rawMasked: 'old payload',
  labelStatus: 'GOLD',
  attackId: 'T1190',
  capecId: 'CAPEC-66',
  cweId: 'CWE-89',
  confidence: 85,
  ingestedAt: '2026-01-01T00:00:00.000Z',
  ...overrides,
});

const makeCandidate = (overrides: Partial<GoldBatchCandidate> = {}): GoldBatchCandidate => ({
  eventId: 'EVT-NEW',
  rawLog: 'src=203.0.113.50 dst=10.0.0.10 msg=union select',
  attackId: 'T1190',
  capecId: 'CAPEC-66',
  cweId: 'CWE-89',
  confidence: 65,
  ...overrides,
});

// ---------------------------------------------------------------------------
// 1. detectLogFormat
// ---------------------------------------------------------------------------

test('detectLogFormat: CEF 콘텐츠 — 확장자 없어도 cef 감지', () => {
  assert.equal(detectLogFormat('waf.log', CEF_LINE), 'cef');
});

test('detectLogFormat: LEEF 콘텐츠 → leef', () => {
  assert.equal(detectLogFormat('qradar.txt', LEEF_LINE), 'leef');
});

test('detectLogFormat: GELF(version+short_message JSON) → gelf, 일반 JSON과 구분', () => {
  assert.equal(detectLogFormat('graylog.log', GELF_LINE), 'gelf');
  assert.equal(detectLogFormat('api.log', JSONL_LINE), 'json');
});

test('detectLogFormat: Syslog RFC5424/RFC3164 → syslog', () => {
  assert.equal(detectLogFormat('s.log', SYSLOG_5424_LINE), 'syslog');
  assert.equal(detectLogFormat('s2.log', SYSLOG_3164_LINE), 'syslog');
});

test('detectLogFormat: WELF는 Key=Value보다 먼저 검사(KV 토큰 3개 이상이어도 welf)', () => {
  assert.equal(detectLogFormat('win.evt', WELF_LINE), 'welf');
  assert.equal(detectLogFormat('win.txt', WELF_LINE), 'welf');
});

test('detectLogFormat: Key=Value(3개 이상 토큰) → kv', () => {
  assert.equal(detectLogFormat('mixed.txt', KV_LINE), 'kv');
  assert.equal(detectLogFormat('mixed.txt', 'a=1 b=2 c=3 d=4'), 'kv');
});

test('detectLogFormat: CLF(웹서버 access) → clf', () => {
  assert.equal(detectLogFormat('access.log', CLF_LINE), 'clf');
});

test('detectLogFormat: CSV 헤더(쉼표 2개 이상 + KV 토큰 2개 미만) → csv', () => {
  assert.equal(detectLogFormat('audit.csv', `${CSV_HEADER}\n${CSV_ROW}`), 'csv');
});

test('detectLogFormat: 쉼표가 있는 KV 라인은 csv로 오검출하지 않는다', () => {
  const line = 'src=1.2.3.4 dst=5.6.7.8 dpt=80 msg="a,b,c"';
  assert.equal(detectLogFormat('x.log', line), 'kv');
});

test('detectLogFormat: 확장자 폴백 — 콘텐츠가 모호하면 확장자를 따른다', () => {
  assert.equal(detectLogFormat('data.leef', 'hello world'), 'leef');
  assert.equal(detectLogFormat('data.gelf', 'hello world'), 'gelf');
  assert.equal(detectLogFormat('data.csv', 'hello world'), 'csv');
});

test('detectLogFormat: 콘텐츠 시그니처가 확장자보다 우선한다', () => {
  // .txt 확장자여도 CEF 시그니처가 있으면 cef
  assert.equal(detectLogFormat('capture.txt', CEF_LINE), 'cef');
});

test('detectLogFormat: 아무 신호 없으면 auto', () => {
  assert.equal(detectLogFormat('random.txt', 'just some words without structure'), 'auto');
  assert.equal(detectLogFormat('', ''), 'auto');
});

// ---------------------------------------------------------------------------
// 2. parseLogSample (업로드 미리보기 필드 추출)
// ---------------------------------------------------------------------------

const fieldOf = (
  preview: ReturnType<typeof parseLogSample>,
  key: string
): string | undefined => preview?.fields.find((field) => field.key === key)?.value;

test('parseLogSample: CEF — src/dst/dpt/request 추출', () => {
  const preview = parseLogSample('waf.log', CEF_LINE);
  assert.ok(preview);
  assert.equal(preview.format, 'cef');
  assert.equal(fieldOf(preview, 'srcIp'), '203.0.113.10');
  assert.equal(fieldOf(preview, 'dstIp'), '10.0.0.10');
  assert.equal(fieldOf(preview, 'dstPort'), '443');
  assert.match(fieldOf(preview, 'message') ?? '', /UNION SELECT username,password/);
});

test('parseLogSample: JSONL — timestamp/src_ip/dst_port/message 추출', () => {
  const preview = parseLogSample('api.jsonl', `${JSONL_LINE}\n${JSONL_LINE}`);
  assert.ok(preview);
  assert.equal(preview.format, 'json');
  assert.equal(fieldOf(preview, 'timestamp'), '2026-12-08T01:22:00Z');
  assert.equal(fieldOf(preview, 'srcIp'), '203.0.113.10');
  assert.equal(fieldOf(preview, 'dstPort'), '8080');
  assert.match(fieldOf(preview, 'message') ?? '', /OR '1'='1/);
});

test('parseLogSample: GELF — short_message를 message로, epoch timestamp를 ISO로 변환', () => {
  const preview = parseLogSample('graylog.log', GELF_LINE);
  assert.ok(preview);
  assert.equal(fieldOf(preview, 'message'), 'SSH brute force attempt');
  assert.equal(fieldOf(preview, 'timestamp'), new Date(1796601600 * 1000).toISOString());
});

test('parseLogSample: CSV — 헤더 매핑으로 timestamp/src_ip/message 추출', () => {
  const preview = parseLogSample('audit.csv', `${CSV_HEADER}\n${CSV_ROW}`);
  assert.ok(preview);
  assert.equal(preview.format, 'csv');
  assert.equal(fieldOf(preview, 'timestamp'), '2026-12-08T05:00:00Z');
  assert.equal(fieldOf(preview, 'srcIp'), '10.0.0.15');
  assert.match(fieldOf(preview, 'message') ?? '', /AUDIT: SESSION/);
});

test('parseLogSample: CLF — IP/타임스탬프/요청/프로토콜 추출', () => {
  const preview = parseLogSample('access.log', CLF_LINE);
  assert.ok(preview);
  assert.equal(fieldOf(preview, 'srcIp'), '203.0.113.10');
  assert.match(fieldOf(preview, 'timestamp') ?? '', /08\/Dec\/2026:01:05:00/);
  assert.match(fieldOf(preview, 'message') ?? '', /UNION%20SELECT/);
  assert.equal(fieldOf(preview, 'protocol'), 'HTTP/1.1');
});

test('parseLogSample: KV — 따옴표 메시지를 포함해 src/dst/dpt/msg 추출', () => {
  const preview = parseLogSample('mixed.txt', KV_LINE);
  assert.ok(preview);
  assert.equal(fieldOf(preview, 'srcIp'), '203.0.113.50');
  assert.equal(fieldOf(preview, 'dstIp'), '10.0.0.10');
  assert.equal(fieldOf(preview, 'dstPort'), '443');
  assert.equal(fieldOf(preview, 'message'), 'nikto scan detected');
});

test('parseLogSample: WELF — EventID 라인에서 src/dst 추출', () => {
  const preview = parseLogSample('win.txt', WELF_LINE);
  assert.ok(preview);
  assert.equal(preview.format, 'welf');
  assert.equal(fieldOf(preview, 'srcIp'), '10.0.0.9');
  assert.equal(fieldOf(preview, 'dstIp'), '10.0.0.10');
});

test('parseLogSample: Syslog RFC3164 — 타임스탬프와 메시지 내 IP 추출', () => {
  const preview = parseLogSample('s.log', SYSLOG_3164_LINE);
  assert.ok(preview);
  assert.equal(fieldOf(preview, 'timestamp'), 'Oct 11 22:14:15');
  assert.equal(fieldOf(preview, 'srcIp'), '203.0.113.99');
  assert.match(fieldOf(preview, 'message') ?? '', /sshd/);
});

test('parseLogSample: 빈 텍스트는 null', () => {
  assert.equal(parseLogSample('empty.log', '   \n  \n'), null);
});

// ---------------------------------------------------------------------------
// 3. normalizeForDedup
// ---------------------------------------------------------------------------

test('normalizeForDedup: CRLF/CR은 LF로 통일되어 동일 키', () => {
  assert.equal(normalizeForDedup('a\r\nb'), normalizeForDedup('a\nb'));
  assert.equal(normalizeForDedup('a\rb'), normalizeForDedup('a\nb'));
});

test('normalizeForDedup: 대소문자·공백 차이는 무시, 내용이 다르면 다른 키', () => {
  assert.equal(normalizeForDedup('UNION   SELECT'), normalizeForDedup('union select'));
  assert.notEqual(normalizeForDedup('union select'), normalizeForDedup('union drop'));
});

test('normalizeForDedup: 줄 단위 trim + 빈 줄 제거 + BOM 제거', () => {
  assert.equal(normalizeForDedup('\uFEFF  a  \n\n  b  '), 'a\nb');
  assert.equal(normalizeForDedup('a\n\n\nb'), 'a\nb');
});

// ---------------------------------------------------------------------------
// 4. planGoldBatchPromotion
// ---------------------------------------------------------------------------

test('planGoldBatchPromotion: 신규 후보 1건 → newCount=1, GOLD 레코드 생성', async () => {
  const candidate = makeCandidate({ confidence: 65 });
  const plan = await planGoldBatchPromotion([], [candidate]);
  assert.equal(plan.newCount, 1);
  assert.equal(plan.duplicateCount, 0);
  assert.equal(plan.records.length, 1);
  const record = plan.records[0];
  assert.equal(record.recordId, 'EVT-NEW');
  assert.equal(record.tenantId, 'default');
  assert.equal(record.labelStatus, 'GOLD');
  // confidence는 80 하한을 적용받는다(65 → 80).
  assert.equal(record.confidence, 80);
  // payloadHash는 기존 STIX indicator와 일관되게 sha256Hex(masked)를 유지한다.
  assert.equal(record.payloadHash, await sha256Hex(maskSensitive(candidate.rawLog)));
});

test('planGoldBatchPromotion: confidence 90은 유지(하한 적용 없음)', async () => {
  const plan = await planGoldBatchPromotion([], [makeCandidate({ confidence: 90 })]);
  assert.equal(plan.records[0].confidence, 90);
});

test('planGoldBatchPromotion: 배치 내 중복(정규화 키 동일)은 두 번째부터 제거', async () => {
  const plan = await planGoldBatchPromotion([], [
    makeCandidate({ eventId: 'EVT-A', rawLog: 'src=1.1.1.1 msg=union select' }),
    makeCandidate({ eventId: 'EVT-B', rawLog: 'src=1.1.1.1   MSG=UNION SELECT' }),
  ]);
  assert.equal(plan.newCount, 1);
  assert.equal(plan.duplicateCount, 1);
  assert.equal(plan.records[0].recordId, 'EVT-A');
});

test('planGoldBatchPromotion: 기존 지식 DB 레코드와 정규화 중복이면 제거', async () => {
  const existing = [makeRecord({ rawMasked: 'src=9.9.9.9 msg=select password' })];
  const plan = await planGoldBatchPromotion(existing, [
    makeCandidate({ rawLog: 'SRC=9.9.9.9   MSG=Select Password' }),
  ]);
  assert.equal(plan.newCount, 0);
  assert.equal(plan.duplicateCount, 1);
  assert.equal(plan.records.length, 0);
});

test('planGoldBatchPromotion: 테넌트 격리 — 타 테넌트 레코드는 중복 비교 제외', async () => {
  const existing = [makeRecord({ tenantId: 'tenant-b', rawMasked: 'src=9.9.9.9 msg=union select' })];
  const plan = await planGoldBatchPromotion(existing, [
    makeCandidate({ rawLog: 'src=9.9.9.9 msg=union select' }),
  ]);
  assert.equal(plan.newCount, 1);
  assert.equal(plan.duplicateCount, 0);
});

test('planGoldBatchPromotion: PII는 적재 전에 마스킹된다(이메일/전화번호/JWT/주민번호)', async () => {
  const rawLog =
    'login user=alice@corp.example.com phone=010-1234-5678 token=eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0In0.abc123def456 src=1.2.3.4 msg=attack';
  const plan = await planGoldBatchPromotion([], [makeCandidate({ rawLog })]);
  assert.equal(plan.newCount, 1);
  const masked = plan.records[0].rawMasked;
  assert.match(masked, /\[EMAIL_MASKED\]/);
  assert.match(masked, /\[PHONE_MASKED\]/);
  assert.match(masked, /\[JWT_MASKED\]/);
  assert.doesNotMatch(masked, /alice@corp\.example\.com/);
  assert.doesNotMatch(masked, /010-1234-5678/);
  // 해시는 마스킹된 원문 기준이다.
  assert.equal(plan.records[0].payloadHash, await sha256Hex(masked));
});

test('planGoldBatchPromotion: 빈 rawLog는 신규 적재하지 않는다(duplicate로 분류)', async () => {
  const plan = await planGoldBatchPromotion([], [makeCandidate({ rawLog: '   \n  ' })]);
  assert.equal(plan.newCount, 0);
  assert.equal(plan.duplicateCount, 1);
});

test('planGoldBatchPromotion: 혼합 배치 — 신규/중복 카운트 합과 순서 보존', async () => {
  const existing = [makeRecord({ rawMasked: 'src=8.8.8.8 msg=already gold' })];
  const plan = await planGoldBatchPromotion(existing, [
    makeCandidate({ eventId: 'EVT-1', rawLog: 'src=8.8.8.8 msg=ALREADY GOLD' }), // 기존과 중복
    makeCandidate({ eventId: 'EVT-2', rawLog: 'src=1.1.1.1 msg=fresh one' }), // 신규
    makeCandidate({ eventId: 'EVT-3', rawLog: 'src=1.1.1.1 msg=fresh one' }), // 배치 내 중복
    makeCandidate({ eventId: 'EVT-4', rawLog: 'src=2.2.2.2 msg=fresh two' }), // 신규
  ]);
  assert.equal(plan.newCount, 2);
  assert.equal(plan.duplicateCount, 2);
  assert.deepEqual(plan.records.map((record) => record.recordId), ['EVT-2', 'EVT-4']);
});