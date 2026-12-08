"""ATT&CK v16 × CAPEC v3.9 × CWE 로컬 매핑 카탈로그(큐레이션 서브셋).

전체 L1 온톨로지는 ``src/data/knowledgeBase.ts``(UI)와 운영 Neo4j가 보유한다.
이 모듈은 Python 엔진이 오프라인/에어갭 환경에서도 라벨링·분석을 수행할 수
있도록 공격 유형별 최소 매핑과 시그니처만 제공한다.

주의: 여기 수록된 CAPEC/CWE 연결은 로컬 데모용 큐레이션이다. 운영 배포 전에는
MITRE 공식 매핑 테이블과 대조해 ``mapping_status``를 승격해야 한다.
"""

from __future__ import annotations

from dataclasses import dataclass
import re
from typing import Dict, List, Optional, Sequence, Tuple

ATTACK_CATALOG_VERSION = "ATT&CK v16"
CAPEC_CATALOG_VERSION = "CAPEC v3.9"


@dataclass(frozen=True)
class AttackTactic:
    tactic_id: str
    name: str
    name_ko: str
    order: int

    def to_dict(self) -> Dict[str, str]:
        return {
            "tactic_id": self.tactic_id,
            "name": self.name,
            "name_ko": self.name_ko,
        }


TACTICS: Tuple[AttackTactic, ...] = (
    AttackTactic("TA0043", "Reconnaissance", "정찰", 1),
    AttackTactic("TA0001", "Initial Access", "초기 침투", 2),
    AttackTactic("TA0002", "Execution", "실행", 3),
    AttackTactic("TA0003", "Persistence", "지속성", 4),
    AttackTactic("TA0004", "Privilege Escalation", "권한 상승", 5),
    AttackTactic("TA0005", "Defense Evasion", "방어 우회", 6),
    AttackTactic("TA0006", "Credential Access", "자격 증명 접근", 7),
    AttackTactic("TA0007", "Discovery", "탐색", 8),
    AttackTactic("TA0008", "Lateral Movement", "측면 이동", 9),
    AttackTactic("TA0009", "Collection", "수집", 10),
    AttackTactic("TA0011", "Command and Control", "명령 제어", 11),
    AttackTactic("TA0010", "Exfiltration", "유출", 12),
    AttackTactic("TA0040", "Impact", "영향", 13),
)

_TACTIC_BY_ID: Dict[str, AttackTactic] = {tactic.tactic_id: tactic for tactic in TACTICS}


@dataclass(frozen=True)
class TechniqueMapping:
    """하나의 공격 시그니처에 대한 ATT&CK/CAPEC/CWE 교차 매핑."""

    attack_id: str
    attack_name: str
    attack_name_ko: str
    tactic_id: str
    capec_id: str
    capec_name: str
    cwe_id: str
    cwe_name: str
    attack_type: str
    base_severity: float
    patterns: Tuple[str, ...] = ()
    mapping_status: str = "curated"

    @property
    def tactic(self) -> AttackTactic:
        return _TACTIC_BY_ID.get(
            self.tactic_id,
            AttackTactic(self.tactic_id, "Unknown", "미분류", 99),
        )

    def to_dict(self) -> Dict[str, object]:
        return {
            "attack_id": self.attack_id,
            "attack_name": self.attack_name,
            "attack_name_ko": self.attack_name_ko,
            "tactic_id": self.tactic_id,
            "tactic_name": self.tactic.name,
            "tactic_name_ko": self.tactic.name_ko,
            "capec_id": self.capec_id,
            "capec_name": self.capec_name,
            "cwe_id": self.cwe_id,
            "cwe_name": self.cwe_name,
            "attack_type": self.attack_type,
            "base_severity": self.base_severity,
            "mapping_status": self.mapping_status,
        }


TECHNIQUE_MAPPINGS: Tuple[TechniqueMapping, ...] = (
    TechniqueMapping(
        attack_id="T1190",
        attack_name="Exploit Public-Facing Application",
        attack_name_ko="공개 웹 애플리케이션 취약점 공격",
        tactic_id="TA0001",
        capec_id="CAPEC-66",
        capec_name="SQL Injection",
        cwe_id="CWE-89",
        cwe_name="SQL Injection",
        attack_type="SQL Injection",
        base_severity=8.5,
        patterns=(
            r"(?i)\bunion\b[\s\S]{0,80}\bselect\b",
            r"(?i)\bor\b\s+['\"]?1['\"]?\s*=\s*['\"]?1",
            r"(?i)\b(sleep|benchmark|pg_sleep)\s*\(",
            r"(?i)\bselect\b[\s\S]{0,80}\bfrom\b",
        ),
        mapping_status="official",
    ),
    TechniqueMapping(
        attack_id="T1059",
        attack_name="Command and Scripting Interpreter",
        attack_name_ko="명령 및 스크립트 실행",
        tactic_id="TA0002",
        capec_id="CAPEC-88",
        capec_name="OS Command Injection",
        cwe_id="CWE-78",
        cwe_name="OS Command Injection",
        attack_type="Command Injection",
        base_severity=9.0,
        patterns=(
            r"(?i)(;|\||&&)\s*(sh|bash|curl|wget|nc|python)\b",
            r"\$\([^)]{1,200}\)",
            r"`[^`]{1,200}`",
            r"(?i)\b(eval|exec|system)\s*\(",
        ),
        mapping_status="official",
    ),
    TechniqueMapping(
        attack_id="T1059.007",
        attack_name="JavaScript/JScript",
        attack_name_ko="자바스크립트 실행",
        tactic_id="TA0002",
        capec_id="CAPEC-63",
        capec_name="Cross-Site Scripting (XSS)",
        cwe_id="CWE-79",
        cwe_name="Improper Neutralization of Input During Web Page Generation",
        attack_type="Cross-Site Scripting",
        base_severity=6.5,
        patterns=(
            r"(?i)<script",
            r"(?i)on(error|load|click|mouseover)\s*=",
            r"(?i)javascript:",
            r"(?i)<svg[^>]*onload",
        ),
        mapping_status="official",
    ),
    TechniqueMapping(
        attack_id="T1083",
        attack_name="File and Directory Discovery",
        attack_name_ko="파일 및 디렉터리 탐색",
        tactic_id="TA0007",
        capec_id="CAPEC-126",
        capec_name="Path Traversal",
        cwe_id="CWE-22",
        cwe_name="Path Traversal",
        attack_type="Path Traversal",
        base_severity=7.0,
        patterns=(
            r"(?:\.\./){2,}",
            r"(?i)/etc/passwd",
            r"(?i)%2e%2e(?:%2f|/)",
            r"\.\.[\\/]",
        ),
        mapping_status="official",
    ),
    TechniqueMapping(
        attack_id="T1190",
        attack_name="Exploit Public-Facing Application",
        attack_name_ko="공개 웹 애플리케이션 취약점 공격",
        tactic_id="TA0001",
        capec_id="CAPEC-664",
        capec_name="Server Side Request Forgery",
        cwe_id="CWE-918",
        cwe_name="Server-Side Request Forgery (SSRF)",
        attack_type="SSRF",
        base_severity=8.0,
        patterns=(
            r"169\.254\.169\.254",
            r"(?i)(localhost|127\.0\.0\.1)[:/]",
            r"(?i)(file|gopher|dict)://",
            r"(?i)[?&]url=https?://",
        ),
        mapping_status="official",
    ),
    TechniqueMapping(
        attack_id="T1110",
        attack_name="Brute Force",
        attack_name_ko="무차별 대입 공격",
        tactic_id="TA0006",
        capec_id="CAPEC-49",
        capec_name="Password Brute Forcing",
        cwe_id="CWE-307",
        cwe_name="Improper Restriction of Excessive Authentication Attempts",
        attack_type="Brute Force",
        base_severity=6.5,
        patterns=(
            r"(?i)failed password",
            r"(?i)authentication failure",
            r"(?i)invalid user",
            r"(?i)login failed",
        ),
        mapping_status="official",
    ),
    TechniqueMapping(
        attack_id="T1046",
        attack_name="Network Service Discovery",
        attack_name_ko="네트워크 서비스 탐색",
        tactic_id="TA0007",
        capec_id="CAPEC-300",
        capec_name="Port Scanning",
        cwe_id="CWE-200",
        cwe_name="Exposure of Sensitive Information",
        attack_type="Port Scan",
        base_severity=5.0,
        patterns=(
            r"(?i)\b(nmap|masscan|zmap)\b",
            r"(?i)port\s*scan",
            r"(?i)connection refused",
        ),
        mapping_status="official",
    ),
    TechniqueMapping(
        attack_id="T1595",
        attack_name="Active Scanning",
        attack_name_ko="능동 스캐닝",
        tactic_id="TA0043",
        capec_id="CAPEC-300",
        capec_name="Port Scanning",
        cwe_id="CWE-200",
        cwe_name="Exposure of Sensitive Information",
        attack_type="Reconnaissance",
        base_severity=4.0,
        patterns=(
            r"(?i)\b(nikto|dirbuster|gobuster|feroxbuster|sqlmap)\b",
            r"(?i)user-agent:\s*(curl|python-requests|nmap)",
        ),
        mapping_status="official",
    ),
    TechniqueMapping(
        attack_id="T1552.001",
        attack_name="Credentials In Files",
        attack_name_ko="파일 내 자격 증명",
        tactic_id="TA0006",
        capec_id="CAPEC-37",
        capec_name="Retrieve Embedded Sensitive Data",
        cwe_id="CWE-522",
        cwe_name="Insufficiently Protected Credentials",
        attack_type="Credential Leak",
        base_severity=6.0,
        patterns=(
            r"(?i)(password|passwd|secret|api[_-]?key)\s*[=:]",
            r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b",
            r"(?i)authorization\s*[=:]\s*bearer",
            r"\[JWT_MASKED\]",
        ),
        mapping_status="curated",
    ),
    TechniqueMapping(
        attack_id="T1071",
        attack_name="Application Layer Protocol",
        attack_name_ko="애플리케이션 계층 프로토콜",
        tactic_id="TA0011",
        capec_id="CAPEC-563",
        capec_name="Command Line Execution through SQL Injection",
        cwe_id="CWE-319",
        cwe_name="Cleartext Transmission of Sensitive Information",
        attack_type="Command and Control",
        base_severity=5.5,
        patterns=(
            r"(?i)(powershell|bash)\s+-[ce]\s+.*https?://",
            r"(?i)dns\s+tunnel",
            r"(?i)beacon",
        ),
        mapping_status="curated",
    ),
    TechniqueMapping(
        attack_id="T1499",
        attack_name="Endpoint Denial of Service",
        attack_name_ko="엔드포인트 서비스 거부",
        tactic_id="TA0040",
        capec_id="CAPEC-125",
        capec_name="Flooding",
        cwe_id="CWE-400",
        cwe_name="Uncontrolled Resource Consumption",
        attack_type="Denial of Service",
        base_severity=7.0,
        patterns=(
            r"(?i)(slowloris|syn flood|ddos)",
            r"(?i)request timeout",
            r"(?i)too many requests",
        ),
        mapping_status="official",
    ),
)


def _compile(mappings: Sequence[TechniqueMapping]) -> List[Tuple[TechniqueMapping, Tuple["re.Pattern[str]", ...]]]:
    compiled: List[Tuple[TechniqueMapping, Tuple["re.Pattern[str]", ...]]] = []
    for mapping in mappings:
        patterns = tuple(re.compile(pattern) for pattern in mapping.patterns)
        compiled.append((mapping, patterns))
    return compiled


_COMPILED = _compile(TECHNIQUE_MAPPINGS)


def match_text(text: str) -> List[TechniqueMapping]:
    """로그 텍스트에 매칭되는 매핑을 심각도 내림차순으로 반환한다(중복 제거)."""

    matched: Dict[Tuple[str, str, str], TechniqueMapping] = {}
    for mapping, patterns in _COMPILED:
        if any(pattern.search(text) for pattern in patterns):
            matched[(mapping.attack_id, mapping.capec_id, mapping.cwe_id)] = mapping
    return sorted(
        matched.values(),
        key=lambda item: (-item.base_severity, item.attack_id, item.capec_id),
    )


def find_mapping(
    *,
    attack_id: Optional[str] = None,
    capec_id: Optional[str] = None,
    cwe_id: Optional[str] = None,
) -> Optional[TechniqueMapping]:
    """주어진 식별자와 가장 많이 일치하는 카탈로그 항목을 찾는다."""

    wanted = {
        "attack": (attack_id or "").upper(),
        "capec": (capec_id or "").upper(),
        "cwe": (cwe_id or "").upper(),
    }
    best: Optional[TechniqueMapping] = None
    best_score = 0
    for mapping in TECHNIQUE_MAPPINGS:
        score = 0
        if wanted["attack"] and mapping.attack_id.upper() == wanted["attack"]:
            score += 3
        if wanted["capec"] and mapping.capec_id.upper() == wanted["capec"]:
            score += 2
        if wanted["cwe"] and mapping.cwe_id.upper() == wanted["cwe"]:
            score += 2
        if score > best_score:
            best, best_score = mapping, score
    return best


def tactic_for(tactic_id: str) -> AttackTactic:
    return _TACTIC_BY_ID.get(
        tactic_id, AttackTactic(tactic_id or "TA0000", "Unknown", "미분류", 99)
    )


def catalog_stats() -> Dict[str, object]:
    return {
        "attack_version": ATTACK_CATALOG_VERSION,
        "capec_version": CAPEC_CATALOG_VERSION,
        "tactics": len(TACTICS),
        "mappings": len(TECHNIQUE_MAPPINGS),
        "unique_attack_ids": len({m.attack_id for m in TECHNIQUE_MAPPINGS}),
        "unique_capec_ids": len({m.capec_id for m in TECHNIQUE_MAPPINGS}),
        "unique_cwe_ids": len({m.cwe_id for m in TECHNIQUE_MAPPINGS}),
        "mapping_status": {
            status: sum(1 for m in TECHNIQUE_MAPPINGS if m.mapping_status == status)
            for status in sorted({m.mapping_status for m in TECHNIQUE_MAPPINGS})
        },
    }


__all__ = [
    "ATTACK_CATALOG_VERSION",
    "CAPEC_CATALOG_VERSION",
    "AttackTactic",
    "TACTICS",
    "TECHNIQUE_MAPPINGS",
    "TechniqueMapping",
    "catalog_stats",
    "find_mapping",
    "match_text",
    "tactic_for",
]
