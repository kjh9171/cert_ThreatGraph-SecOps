"""Custom Security Knowledge Base (L2) engine.

ThreatGraph SecOps 데이터 라벨링 워크벤치에서 확정된 Gold/Benign 라벨을
로컬 지식 DB로 적재하고, 외부 LLM 호출 없이 유사도 RAG 검색, Sigma 룰 초안
합성, STIX 2.1 번들 내보내기를 수행한다. 표준 라이브러리만 사용한다.

핵심 설계 원칙
--------------
1. 오염 방지(Poisoning Defense): GOLD 확정 + 신뢰도 기준을 통과한 라벨만 적재한다.
2. 개인정보 최소화: 적재 전 이메일/전화번호/주민등록번호/JWT 마스킹 게이트를 통과한다.
3. 멱등성: 마스킹된 페이로드의 SHA-256(payload_hash)으로 중복 인입을 제거한다.
4. 결정성: 동일한 지식 DB는 동일한 Sigma 룰 ID와 STIX 객체 ID를 생성한다.
5. 멀티테넌시: 레코드는 tenant_id로 격리되며 검색/내보내기 시 필터링할 수 있다.

호환성
------
기�� ``CustomSecurityKB`` 공개 API(``ingest_gold_jsonl``, ``search_similar``,
``generate_sigma_drafts``, ``export_stix_bundle``)의 시그니처를 유지한다.
"""

from __future__ import annotations

from collections import Counter, defaultdict
from dataclasses import dataclass, field
from datetime import date, datetime, timezone
import hashlib
import json
import math
from pathlib import Path
import re
from typing import Any, Dict, Iterable, List, Mapping, Optional, Sequence, Tuple
import uuid

ENGINE_VERSION = "2.0.0"
STORE_SCHEMA_VERSION = "1.0"
DEFAULT_TENANT = "default"

STIX_NAMESPACE = uuid.uuid5(uuid.NAMESPACE_DNS, "stix.custom-security-kb.threatgraph.local")
SIGMA_NAMESPACE = uuid.uuid5(uuid.NAMESPACE_DNS, "sigma.custom-security-kb.threatgraph.local")

TOKEN_RE = re.compile(r"[a-zA-Z0-9_./:-]+")
ATTACK_ID_RE = re.compile(r"^T\d{4}(?:\.\d{3})?$")
CAPEC_ID_RE = re.compile(r"^CAPEC-\d+$")
CWE_ID_RE = re.compile(r"^CWE-\d+$")
SNAPSHOT_TAG_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")

GOLD_STATUSES = frozenset({"GOLD", "CONFIRMED", "GOLD_CONFIRMED", "VERIFIED", "APPROVED"})
BENIGN_LABELS = frozenset({"BENIGN", "FALSE_POSITIVE", "FP", "NORMAL", "NOISE"})

SIGMA_STOPWORDS = frozenset(
    {
        "get",
        "post",
        "put",
        "delete",
        "head",
        "options",
        "http",
        "https",
        "http/1.0",
        "http/1.1",
        "true",
        "false",
        "null",
        "none",
        "ok",
        "id",
        "the",
        "and",
    }
)


# ---------------------------------------------------------------------------
# PII detection / masking gate
# ---------------------------------------------------------------------------

_PII_PATTERNS: Tuple[Tuple[str, "re.Pattern[str]", str], ...] = (
    # JWT must run before generic e-mail/phone patterns.
    (
        "jwt",
        re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b"),
        "[JWT_MASKED]",
    ),
    (
        "rrn",
        re.compile(r"(?<!\d)\d{6}[- ]?[1-4]\d{6}(?!\d)"),
        "[RRN_MASKED]",
    ),
    (
        "email",
        re.compile(r"\b[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}\b"),
        "[EMAIL_MASKED]",
    ),
    (
        "phone",
        re.compile(
            r"(?<!\d)(?:\+?\d{1,3}[- ]?)?(?:01[016789]|0\d{1,2})[- ]?\d{3,4}[- ]?\d{4}(?!\d)"
        ),
        "[PHONE_MASKED]",
    ),
)


class PIIDetectedError(ValueError):
    """마스킹되지 않은 개인정보가 발견되었을 때 발생한다."""

    def __init__(self, kinds: Sequence[str]) -> None:
        self.kinds = tuple(sorted(set(kinds)))
        super().__init__(
            "마스킹되지 않은 개인정보가 발견되었습니다: " + ", ".join(self.kinds)
        )


def detect_pii(text: str) -> Dict[str, int]:
    """탐지된 PII 종류별 건수를 반환한다(원문 값은 반환하지 않는다)."""

    found: Dict[str, int] = {}
    for kind, pattern, _mask in _PII_PATTERNS:
        matches = pattern.findall(text)
        if matches:
            found[kind] = len(matches)
    return found


def mask_pii(text: str) -> str:
    """이메일/전화번호/주민등록번호/JWT를 고정 마스킹 토큰으로 치환한다."""

    masked = text
    for _kind, pattern, token in _PII_PATTERNS:
        masked = pattern.sub(token, masked)
    return masked


def pii_gate(text: str, action: str = "reject") -> str:
    """적재 전 PII 게이트.

    ``action='reject'`` 이면 PII 발견 시 :class:`PIIDetectedError` 를 발생시키고,
    ``action='mask'`` 이면 마스킹 후 다시 검증한 텍스트를 반환한다.
    """

    if action not in {"reject", "mask"}:
        raise ValueError("action은 'reject' 또는 'mask'여야 합니다.")
    detected = detect_pii(text)
    if not detected:
        return text
    if action == "reject":
        raise PIIDetectedError(tuple(detected))
    masked = mask_pii(text)
    remaining = detect_pii(masked)
    if remaining:
        raise PIIDetectedError(tuple(remaining))
    return masked


# ---------------------------------------------------------------------------
# Small helpers
# ---------------------------------------------------------------------------


def _utc_now() -> str:
    return (
        datetime.now(timezone.utc)
        .replace(microsecond=0)
        .isoformat()
        .replace("+00:00", "Z")
    )


def _sha256(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _normalize_payload(text: str) -> str:
    return text.replace("\r\n", "\n").replace("\r", "\n").strip()


def _tokenize(text: str) -> Counter:
    return Counter(TOKEN_RE.findall(text.lower()))


def _has_alpha(token: str) -> bool:
    return any(ch.isalpha() for ch in token)


def _numeric_suffix(identifier: str) -> str:
    match = re.search(r"(\d+)$", identifier)
    return match.group(1) if match else identifier


def _first_value(mapping: Mapping[str, Any], keys: Sequence[str]) -> Any:
    for key in keys:
        if key in mapping:
            value = mapping[key]
            if value is not None and value != "":
                return value
    return None


def _coerce_mapping_id(value: Any, kind: str) -> Optional[str]:
    """ATT&CK/CAPEC/CWE 식별자를 정규화한다. 형식이 아니면 ValueError."""

    if value is None:
        return None
    if isinstance(value, Mapping):
        value = (
            value.get("id")
            or value.get("external_id")
            or value.get("externalId")
            or value.get("value")
        )
    text = str(value).strip().upper()
    if not text:
        return None

    if kind == "attack":
        match = re.search(r"T\d{4}(?:\.\d{3})?", text)
        if match:
            return match.group(0)
        if re.fullmatch(r"\d{4}(?:\.\d{3})?", text):
            return "T" + text
        raise ValueError("invalid_attack_id")

    if kind == "capec":
        number = re.search(r"\d+", text)
        if not number:
            raise ValueError("invalid_capec_id")
        return "CAPEC-" + number.group(0)

    if kind == "cwe":
        number = re.search(r"\d+", text)
        if not number:
            raise ValueError("invalid_cwe_id")
        return "CWE-" + number.group(0)

    raise ValueError("unknown_id_kind")


def _coerce_confidence(value: Any) -> Optional[int]:
    if value is None or value == "":
        return None
    try:
        number = int(float(value))
    except (TypeError, ValueError) as exc:
        raise ValueError("invalid_confidence") from exc
    return max(0, min(100, number))


def _coerce_labeler_count(value: Any) -> int:
    if value is None:
        return 0
    if isinstance(value, Mapping):
        return len(value)
    if isinstance(value, (list, tuple, set, frozenset)):
        return len({str(item) for item in value})
    if isinstance(value, int):
        return value
    parts = [part for part in re.split(r"[,;|]", str(value)) if part.strip()]
    return len(parts) or 1


def _normalize_status(value: Any) -> str:
    return re.sub(r"[\s-]+", "_", str(value).strip().upper())


def _extract_text(obj: Mapping[str, Any]) -> Optional[str]:
    for key in ("text", "payload", "raw_log", "rawLog", "raw", "message", "log"):
        value = obj.get(key)
        if isinstance(value, str) and value.strip():
            return value
    return None


# ---------------------------------------------------------------------------
# Data model
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class KnowledgeRecord:
    """L2 독점 지식 DB의 단일 레코드 (마스킹된 Gold/Benign 이벤트)."""

    record_id: str
    payload_hash: str
    raw_masked: str
    is_benign: bool
    attack_id: Optional[str]
    capec_id: Optional[str]
    cwe_id: Optional[str]
    confidence: int = 100
    status: str = "GOLD"
    tenant_id: str = DEFAULT_TENANT
    source: str = "threatgraph-datalabeling"
    ingested_at: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return {
            "record_id": self.record_id,
            "payload_hash": self.payload_hash,
            "raw_masked": self.raw_masked,
            "is_benign": self.is_benign,
            "attack_id": self.attack_id,
            "capec_id": self.capec_id,
            "cwe_id": self.cwe_id,
            "confidence": self.confidence,
            "status": self.status,
            "tenant_id": self.tenant_id,
            "source": self.source,
            "ingested_at": self.ingested_at,
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> "KnowledgeRecord":
        raw = data.get("raw_masked", data.get("text", ""))
        if not isinstance(raw, str) or not raw.strip():
            raise ValueError("레코드에 raw_masked/text 필드가 없습니다.")
        payload_hash = str(data.get("payload_hash") or _sha256(_normalize_payload(raw)))
        return cls(
            record_id=str(data.get("record_id") or data.get("id") or f"KB-{payload_hash[:12]}"),
            payload_hash=payload_hash,
            raw_masked=raw,
            is_benign=bool(data.get("is_benign", False)),
            attack_id=data.get("attack_id"),
            capec_id=data.get("capec_id"),
            cwe_id=data.get("cwe_id"),
            confidence=int(data.get("confidence", 100)),
            status=str(data.get("status", "GOLD")),
            tenant_id=str(data.get("tenant_id") or DEFAULT_TENANT),
            source=str(data.get("source", "threatgraph-datalabeling")),
            ingested_at=str(data.get("ingested_at") or ""),
        )


@dataclass(frozen=True)
class IngestPolicy:
    """오염 방지/개인정보 게이트 정책."""

    require_explicit_gold: bool = False
    min_confidence: int = 70
    require_multi_labeler: bool = False
    accept_benign: bool = True
    pii_action: str = "reject"  # reject | mask

    def __post_init__(self) -> None:
        if self.pii_action not in {"reject", "mask"}:
            raise ValueError("pii_action은 'reject' 또는 'mask'여야 합니다.")
        if not 0 <= self.min_confidence <= 100:
            raise ValueError("min_confidence는 0~100 범위여야 합니다.")


@dataclass
class IngestReport:
    """JSONL 인입 결과 리포트."""

    lines_total: int = 0
    added: int = 0
    duplicates: int = 0
    malformed: int = 0
    rejected: int = 0
    masked: int = 0
    assumed_gold: int = 0
    rejected_reasons: Dict[str, int] = field(default_factory=dict)
    errors: List[str] = field(default_factory=list)

    def reject(self, reason: str) -> None:
        self.rejected += 1
        self.rejected_reasons[reason] = self.rejected_reasons.get(reason, 0) + 1

    @property
    def rejected_pii(self) -> int:
        return self.rejected_reasons.get("pii", 0)

    def as_dict(self) -> Dict[str, Any]:
        return {
            "lines_total": self.lines_total,
            "added": self.added,
            "duplicates": self.duplicates,
            "malformed": self.malformed,
            "rejected": self.rejected,
            "masked": self.masked,
            "assumed_gold": self.assumed_gold,
            "rejected_reasons": dict(sorted(self.rejected_reasons.items())),
            "errors": list(self.errors),
        }


@dataclass
class SigmaDraft:
    """자동 합성된 Sigma 룰 초안."""

    rule_id: str
    tenant_id: str
    attack_id: str
    capec_id: str
    cwe_id: Optional[str]
    sample_count: int
    keywords: List[str]
    yaml: str
    filename: str

    def to_dict(self) -> Dict[str, Any]:
        return {
            "rule_id": self.rule_id,
            "tenant_id": self.tenant_id,
            "attack_id": self.attack_id,
            "capec_id": self.capec_id,
            "cwe_id": self.cwe_id,
            "sample_count": self.sample_count,
            "keywords": list(self.keywords),
            "filename": self.filename,
        }


@dataclass
class _LabelInfo:
    is_benign: bool = False
    attack_id: Optional[str] = None
    capec_id: Optional[str] = None
    cwe_id: Optional[str] = None
    status: Optional[str] = None
    confidence: Optional[int] = None
    labeler_count: int = 0
    error: Optional[str] = None


def _parse_label(obj: Mapping[str, Any]) -> _LabelInfo:
    info = _LabelInfo()
    label = obj.get("label")
    label_map: Mapping[str, Any] = label if isinstance(label, Mapping) else {}

    if isinstance(label, str):
        verdict = label.strip().upper()
        if verdict in BENIGN_LABELS:
            info.is_benign = True
        elif verdict:
            try:
                info.attack_id = _coerce_mapping_id(verdict, "attack")
            except ValueError:
                # 라벨 문자열은 자유 형식일 수 있으므로 매핑 필드에서 다시 시도한다.
                pass
    elif isinstance(label, Mapping):
        verdict = str(
            _first_value(label, ("verdict", "class", "type", "label")) or ""
        ).strip().upper()
        if verdict in BENIGN_LABELS or bool(label.get("is_benign")):
            info.is_benign = True
        info.status = _first_value(label, ("status", "label_status", "state"))
        info.labeler_count = _coerce_labeler_count(
            _first_value(label, ("labelers", "labeled_by", "reviewers", "annotators"))
        )
        try:
            info.confidence = _coerce_confidence(
                _first_value(label, ("confidence", "score", "trust"))
            )
        except ValueError:
            info.error = "invalid_confidence"
            return info
    elif label is not None:
        info.error = "invalid_label"
        return info

    if bool(obj.get("is_benign")) or bool(obj.get("benign")):
        info.is_benign = True

    info.status = (
        obj.get("status") or obj.get("label_status") or info.status
    )
    try:
        top_confidence = _coerce_confidence(obj.get("confidence"))
    except ValueError:
        info.error = "invalid_confidence"
        return info
    if top_confidence is not None:
        info.confidence = top_confidence

    top_labelers = _first_value(obj, ("labelers", "labeled_by", "reviewers", "annotators"))
    if top_labelers is not None:
        info.labeler_count = _coerce_labeler_count(top_labelers)

    if info.is_benign:
        return info

    attack_raw = _first_value(
        label_map, ("attack", "attack_id", "attackId", "technique", "technique_id")
    ) or _first_value(obj, ("attack_id", "attackId", "attack", "technique_id", "technique"))
    capec_raw = _first_value(
        label_map, ("capec", "capec_id", "capecId", "pattern", "pattern_id")
    ) or _first_value(obj, ("capec_id", "capecId", "capec", "pattern_id"))
    cwe_raw = _first_value(
        label_map, ("cwe", "cwe_id", "cweId", "weakness", "weakness_id")
    ) or _first_value(obj, ("cwe_id", "cweId", "cwe", "weakness_id"))

    try:
        if attack_raw is not None:
            info.attack_id = _coerce_mapping_id(attack_raw, "attack")
        if capec_raw is not None:
            info.capec_id = _coerce_mapping_id(capec_raw, "capec")
        if cwe_raw is not None:
            info.cwe_id = _coerce_mapping_id(cwe_raw, "cwe")
    except ValueError as exc:
        info.error = str(exc)
    return info


def _yaml_quote(value: str) -> str:
    return "'" + value.replace("'", "''") + "'"


# ---------------------------------------------------------------------------
# Knowledge base
# ---------------------------------------------------------------------------


class CustomSecurityKB:
    """In-memory / JSONL-backed proprietary Security Knowledge Base (L2)."""

    def __init__(self, *, tenant_id: str = DEFAULT_TENANT) -> None:
        self.tenant_id = tenant_id
        self.records: Dict[str, KnowledgeRecord] = {}
        self._vectors: Dict[str, Counter] = {}
        self._df: Counter = Counter()
        self._doc_count = 0
        self._record_ids: Dict[str, str] = {}
        self._norm_cache: Dict[str, float] = {}
        self.last_ingest_report = IngestReport()

    # -- 기본 프로토콜 ------------------------------------------------------

    def __len__(self) -> int:
        return len(self.records)

    def __repr__(self) -> str:  # pragma: no cover - 디버깅용
        return f"CustomSecurityKB(records={len(self.records)}, tenants={len(self._tenants())})"

    def _tenants(self) -> List[str]:
        return sorted({record.tenant_id for record in self.records.values()})

    @staticmethod
    def _storage_key(tenant_id: str, payload_hash: str) -> str:
        return payload_hash if tenant_id == DEFAULT_TENANT else f"{tenant_id}:{payload_hash}"

    # -- 인덱스 -------------------------------------------------------------

    def _index_record(self, key: str, record: KnowledgeRecord) -> None:
        vector = _tokenize(record.raw_masked)
        self._vectors[key] = vector
        for term in vector:
            self._df[term] += 1
        self._doc_count += 1
        self._norm_cache.clear()

    def _idf(self, term: str) -> float:
        return math.log((1 + self._doc_count) / (1 + self._df.get(term, 0))) + 1.0

    def _doc_norm(self, key: str) -> float:
        cached = self._norm_cache.get(key)
        if cached is not None:
            return cached
        norm = math.sqrt(
            sum((count * self._idf(term)) ** 2 for term, count in self._vectors[key].items())
        )
        self._norm_cache[key] = norm
        return norm

    # -- 적재 ---------------------------------------------------------------

    def ingest_gold_jsonl(
        self,
        jsonl_text: str,
        *,
        policy: Optional[IngestPolicy] = None,
    ) -> int:
        """DataLabelingView에서 내보낸 Gold/Benign JSONL을 적재한다.

        중복(payload_hash), CONFLICT/저신뢰 라벨, 미마스킹 PII는 거부되며,
        거부 상세는 :attr:`last_ingest_report` 에 기록된다. 추가된 건수를 반환한다.
        """

        policy = policy or IngestPolicy()
        report = IngestReport()
        for line_no, line in enumerate(jsonl_text.splitlines(), start=1):
            if not line.strip():
                continue
            report.lines_total += 1
            try:
                obj = json.loads(line)
            except json.JSONDecodeError:
                report.malformed += 1
                report.errors.append(f"line {line_no}: JSON 파싱 실패")
                continue
            self._ingest_object(obj, policy, report, source_ref=f"line {line_no}")
        self.last_ingest_report = report
        return report.added

    def ingest_records(
        self,
        records: Iterable[Mapping[str, Any]],
        *,
        policy: Optional[IngestPolicy] = None,
    ) -> int:
        """파이썬 dict 레코드를 직접 적재한다(JSONL 파싱 없이)."""

        policy = policy or IngestPolicy()
        report = IngestReport()
        for index, obj in enumerate(records, start=1):
            report.lines_total += 1
            self._ingest_object(obj, policy, report, source_ref=f"record {index}")
        self.last_ingest_report = report
        return report.added

    def ingest_file(
        self,
        path: "str | Path",
        *,
        policy: Optional[IngestPolicy] = None,
    ) -> int:
        text = Path(path).read_text(encoding="utf-8")
        return self.ingest_gold_jsonl(text, policy=policy)

    def _ingest_object(
        self,
        obj: Any,
        policy: IngestPolicy,
        report: IngestReport,
        *,
        source_ref: str,
    ) -> None:
        if not isinstance(obj, Mapping):
            report.malformed += 1
            report.errors.append(f"{source_ref}: JSON object가 아닙니다.")
            return

        text = _extract_text(obj)
        if text is None:
            report.malformed += 1
            report.errors.append(f"{source_ref}: text/payload 필드가 없습니다.")
            return

        tenant_id = str(
            obj.get("tenant_id") or obj.get("tenantId") or self.tenant_id
        ).strip() or DEFAULT_TENANT

        info = _parse_label(obj)
        if info.error:
            report.reject(info.error)
            report.errors.append(f"{source_ref}: 라벨 형식 오류({info.error})")
            return

        if info.is_benign:
            if not policy.accept_benign:
                report.reject("benign_disabled")
                return
            attack_id = capec_id = cwe_id = None
        else:
            if not info.attack_id:
                report.reject("missing_attack_mapping")
                report.errors.append(f"{source_ref}: ATT&CK 매핑이 없습니다.")
                return
            attack_id, capec_id, cwe_id = info.attack_id, info.capec_id, info.cwe_id

        # -- 오염 방지 게이트 -------------------------------------------------
        if info.status is None:
            if policy.require_explicit_gold:
                report.reject("missing_gold_status")
                return
            status = "GOLD"
            report.assumed_gold += 1
        else:
            status = _normalize_status(info.status)
            if status not in GOLD_STATUSES:
                report.reject("label_status")
                return

        confidence = 100 if info.confidence is None else info.confidence
        if confidence < policy.min_confidence:
            report.reject("low_confidence")
            return

        if policy.require_multi_labeler and info.labeler_count < 2:
            report.reject("single_labeler")
            return

        # -- PII 게이트 -------------------------------------------------------
        detected = detect_pii(text)
        if detected:
            if policy.pii_action == "reject":
                report.reject("pii")
                report.errors.append(
                    f"{source_ref}: PII 미마스킹({', '.join(sorted(detected))})으로 적재 거부"
                )
                return
            text = mask_pii(text)
            report.masked += 1
            if detect_pii(text):
                report.reject("pii")
                report.errors.append(f"{source_ref}: 마스킹 후에도 PII가 남아 적재 거부")
                return

        text = _normalize_payload(text)
        if not text:
            report.malformed += 1
            report.errors.append(f"{source_ref}: 마스킹 후 페이로드가 비었습니다.")
            return

        payload_hash = _sha256(text)
        key = self._storage_key(tenant_id, payload_hash)
        if key in self.records:
            report.duplicates += 1
            return

        record_id = str(
            obj.get("id")
            or obj.get("record_id")
            or obj.get("label_id")
            or f"KB-{payload_hash[:12]}"
        )
        id_key = f"{tenant_id}:{record_id}"
        if id_key in self._record_ids:
            report.reject("duplicate_id")
            report.errors.append(f"{source_ref}: record_id 중복({record_id})")
            return

        record = KnowledgeRecord(
            record_id=record_id,
            payload_hash=payload_hash,
            raw_masked=text,
            is_benign=info.is_benign,
            attack_id=attack_id,
            capec_id=capec_id,
            cwe_id=cwe_id,
            confidence=confidence,
            status=status,
            tenant_id=tenant_id,
            source=str(obj.get("source") or "threatgraph-datalabeling"),
            ingested_at=str(
                obj.get("labeled_at") or obj.get("ingested_at") or _utc_now()
            ),
        )
        self.records[key] = record
        self._record_ids[id_key] = key
        self._index_record(key, record)
        report.added += 1

    # -- 로컬 RAG 검색 -------------------------------------------------------

    def search_similar(
        self,
        query_log: str,
        top_k: int = 3,
        *,
        include_benign: bool = True,
        tenant_id: Optional[str] = None,
        min_score: float = 0.0,
    ) -> List[Tuple[KnowledgeRecord, float]]:
        """외부 LLM 없이 TF-IDF 코사인 유사도로 Top-K 과거 사례를 조회한다."""

        if top_k <= 0 or not self.records:
            return []
        query_vector = _tokenize(query_log)
        if not query_vector:
            return []

        query_weights = {
            term: count * self._idf(term) for term, count in query_vector.items()
        }
        query_norm = math.sqrt(sum(weight * weight for weight in query_weights.values()))
        if query_norm == 0.0:
            return []

        scored: List[Tuple[KnowledgeRecord, float]] = []
        for key, record in self.records.items():
            if tenant_id is not None and record.tenant_id != tenant_id:
                continue
            if not include_benign and record.is_benign:
                continue
            vector = self._vectors[key]
            dot = sum(
                query_weights[term] * count * self._idf(term)
                for term, count in vector.items()
                if term in query_weights
            )
            if dot <= 0.0:
                continue
            doc_norm = self._doc_norm(key)
            if doc_norm == 0.0:
                continue
            score = dot / (query_norm * doc_norm)
            if score > min_score:
                scored.append((record, round(score, 4)))

        scored.sort(key=lambda item: (-item[1], item[0].record_id))
        return scored[:top_k]

    def classify_event(
        self,
        query_log: str,
        *,
        top_k: int = 3,
        benign_threshold: float = 0.55,
        attack_threshold: float = 0.30,
        tenant_id: Optional[str] = None,
    ) -> Dict[str, Any]:
        """L2 지식 DB 유사도만으로 신규 이벤트를 자동 태깅한다.

        반환 verdict: ``KNOWN_ATTACK`` | ``LIKELY_BENIGN`` | ``NOVEL``.
        """

        hits = self.search_similar(
            query_log, top_k=top_k, tenant_id=tenant_id, include_benign=True
        )
        query_counts = _tokenize(query_log)
        query_terms = set(query_counts)
        matches: List[Dict[str, Any]] = []
        for record, score in hits:
            record_terms = self._vectors[
                self._storage_key(record.tenant_id, record.payload_hash)
            ]
            shared = sorted(
                query_terms & set(record_terms),
                key=lambda term: (
                    -min(query_counts[term], record_terms[term]),
                    term,
                ),
            )[:5]
            matches.append(
                {
                    "record_id": record.record_id,
                    "score": score,
                    "is_benign": record.is_benign,
                    "attack_id": record.attack_id,
                    "capec_id": record.capec_id,
                    "cwe_id": record.cwe_id,
                    "matched_terms": shared,
                }
            )

        if not hits:
            return {"verdict": "NOVEL", "confidence": 0, "suggested_label": None, "matches": []}

        top_record, top_score = hits[0]
        if top_record.is_benign and top_score >= benign_threshold:
            verdict = "LIKELY_BENIGN"
            suggested_label: Any = "BENIGN"
        elif not top_record.is_benign and top_score >= attack_threshold:
            verdict = "KNOWN_ATTACK"
            suggested_label = {
                "attack": top_record.attack_id,
                "capec": top_record.capec_id,
                "cwe": top_record.cwe_id,
            }
        else:
            verdict = "NOVEL"
            suggested_label = None

        return {
            "verdict": verdict,
            "confidence": round(top_score * 100, 1),
            "suggested_label": suggested_label,
            "matches": matches,
        }

    # -- Sigma 룰 합성 -------------------------------------------------------

    def generate_sigma_drafts(
        self,
        min_samples: int = 2,
        *,
        tenant_id: Optional[str] = None,
    ) -> List[str]:
        """누적 Gold 패턴에서 Sigma 룰 YAML 초안 목록을 합성한다(기존 API)."""

        return [
            draft.yaml
            for draft in self.generate_sigma_draft_objects(
                min_samples=min_samples, tenant_id=tenant_id
            )
        ]

    def generate_sigma_draft_objects(
        self,
        min_samples: int = 2,
        *,
        tenant_id: Optional[str] = None,
        max_keywords: int = 8,
    ) -> List[SigmaDraft]:
        """Sigma 초안을 메타데이터(:class:`SigmaDraft`)와 함께 합성한다."""

        if min_samples < 1:
            raise ValueError("min_samples는 1 이상이어야 합니다.")

        groups: Dict[Tuple[str, str, str], List[KnowledgeRecord]] = defaultdict(list)
        for record in self.records.values():
            if record.is_benign or not record.attack_id or not record.capec_id:
                continue
            if tenant_id is not None and record.tenant_id != tenant_id:
                continue
            groups[(record.tenant_id, record.attack_id, record.capec_id)].append(record)

        drafts: List[SigmaDraft] = []
        for (record_tenant, attack_id, capec_id), records in sorted(groups.items()):
            if len(records) < min_samples:
                continue

            cwe_counts = Counter(record.cwe_id for record in records if record.cwe_id)
            cwe_id = cwe_counts.most_common(1)[0][0] if cwe_counts else None

            doc_counts: Counter = Counter()
            total_counts: Counter = Counter()
            for record in records:
                tokens = _tokenize(record.raw_masked)
                total_counts.update(tokens)
                doc_counts.update(tokens.keys())

            required = max(2, math.ceil(min_samples * 0.6))
            candidates = [
                token
                for token, count in doc_counts.items()
                if count >= required
                and len(token) > 2
                and _has_alpha(token)
                and token not in SIGMA_STOPWORDS
            ]
            candidates.sort(key=lambda token: (-doc_counts[token], -total_counts[token], token))
            keywords = candidates[:max_keywords]
            if not keywords:
                continue

            rule_id = str(
                uuid.uuid5(
                    SIGMA_NAMESPACE,
                    f"{record_tenant}|{attack_id}|{capec_id}",
                )
            )
            cwe_tag = f"cwe.{_numeric_suffix(cwe_id)}" if cwe_id else None
            title = f"ThreatGraph KB - {attack_id} / {capec_id} 공격 페이로드 패턴"
            description = (
                f"ThreatGraph SecOps Gold 라벨 {len(records)}건에서 자동 합성된 "
                f"Sigma 룰 초안입니다. ATT&CK {attack_id} / CAPEC {capec_id}"
                + (f" / CWE {cwe_id}" if cwe_id else "")
                + ". 수동 검토 후 status를 test로 승격하세요."
            )
            tags = [
                f"attack.{attack_id.lower()}",
                f"capec.{_numeric_suffix(capec_id)}",
            ]
            if cwe_tag:
                tags.append(cwe_tag)

            yaml_lines = [
                f"title: {_yaml_quote(title)}",
                f"id: {rule_id}",
                "status: experimental",
                f"description: {_yaml_quote(description)}",
                "references:",
                f"  - {_yaml_quote('https://attack.mitre.org/techniques/' + attack_id.replace('.', '/') + '/')}",
                f"  - {_yaml_quote('https://capec.mitre.org/data/definitions/' + _numeric_suffix(capec_id) + '.html')}",
                "author: ThreatGraph SecOps Custom Security KB",
                f"date: {date.today().strftime('%Y/%m/%d')}",
                "tags:",
                *[f"  - {_yaml_quote(tag)}" for tag in tags],
                "logsource:",
                "  category: webserver",
                "  product: threatgraph",
                "detection:",
                "  keywords:",
                *[f"    - {_yaml_quote(keyword)}" for keyword in keywords],
                "  condition: keywords",
                "falsepositives:",
                f"  - {_yaml_quote('정상 업무 애플리케이션 입력에 포함된 동일 키워드')}",
                "level: high",
            ]
            yaml_text = "\n".join(yaml_lines) + "\n"
            safe_attack = re.sub(r"[^A-Za-z0-9]+", "-", attack_id)
            safe_capec = re.sub(r"[^A-Za-z0-9]+", "-", capec_id)
            filename = f"sigma_{safe_attack}_{safe_capec}_{rule_id[:8]}.yml"

            drafts.append(
                SigmaDraft(
                    rule_id=rule_id,
                    tenant_id=record_tenant,
                    attack_id=attack_id,
                    capec_id=capec_id,
                    cwe_id=cwe_id,
                    sample_count=len(records),
                    keywords=keywords,
                    yaml=yaml_text,
                    filename=filename,
                )
            )
        return drafts

    def generate_sigma_files(
        self,
        directory: "str | Path",
        min_samples: int = 2,
        *,
        tenant_id: Optional[str] = None,
    ) -> List[Path]:
        """합성된 Sigma 초안을 디렉터리에 YAML 파일로 저장한다."""

        out_dir = Path(directory)
        out_dir.mkdir(parents=True, exist_ok=True)
        paths: List[Path] = []
        for draft in self.generate_sigma_draft_objects(
            min_samples=min_samples, tenant_id=tenant_id
        ):
            path = out_dir / draft.filename
            path.write_text(draft.yaml, encoding="utf-8")
            paths.append(path)
        return paths

    # -- STIX 2.1 내보내기 ---------------------------------------------------

    def _stix_timestamp(self, record: KnowledgeRecord) -> str:
        return record.ingested_at or _utc_now()

    @staticmethod
    def _stix_id(stix_type: str, key: str) -> str:
        return f"{stix_type}--{uuid.uuid5(STIX_NAMESPACE, key)}"

    def export_stix_bundle(
        self,
        *,
        tenant_id: Optional[str] = None,
    ) -> Dict[str, Any]:
        """L2 Gold 패턴을 ThreatGraph SecOps 임포트용 STIX 2.1 번들로 내보낸다.

        indicator(SCO hash) + attack-pattern(ATT&CK/CAPEC) + weakness(CWE) +
        relationship(``indicates``/``related-to``/``targets``)을 포함한다.
        BENIGN 예외 레코드는 온톨로지 오염을 막기 위해 항상 제외된다.
        """

        records = [
            record
            for record in self.records.values()
            if (tenant_id is None or record.tenant_id == tenant_id)
            and not record.is_benign
        ]
        if not records:
            return {"type": "bundle", "id": f"bundle--{uuid.uuid5(STIX_NAMESPACE, 'empty')}", "objects": []}

        objects: Dict[str, Dict[str, Any]] = {}

        attack_nodes: Dict[str, str] = {}
        capec_nodes: Dict[str, str] = {}
        cwe_nodes: Dict[str, str] = {}

        for record in sorted(records, key=lambda item: (item.tenant_id, item.payload_hash)):
            timestamp = self._stix_timestamp(record)
            if record.is_benign or not record.attack_id:
                continue

            if record.attack_id not in attack_nodes:
                node_id = self._stix_id("attack-pattern", f"attack|{record.attack_id}")
                attack_nodes[record.attack_id] = node_id
                objects[node_id] = {
                    "type": "attack-pattern",
                    "spec_version": "2.1",
                    "id": node_id,
                    "created": timestamp,
                    "modified": timestamp,
                    "name": f"ATT&CK {record.attack_id}",
                    "description": "ThreatGraph SecOps L2 지식 DB에서 참조된 MITRE ATT&CK 기법입니다.",
                    "external_references": [
                        {
                            "source_name": "mitre-attack",
                            "external_id": record.attack_id,
                            "url": "https://attack.mitre.org/techniques/"
                            + record.attack_id.replace(".", "/")
                            + "/",
                        }
                    ],
                    "x_threatgraph_layer": "L2-proprietary",
                }

            if record.capec_id and record.capec_id not in capec_nodes:
                node_id = self._stix_id("attack-pattern", f"capec|{record.capec_id}")
                capec_nodes[record.capec_id] = node_id
                objects[node_id] = {
                    "type": "attack-pattern",
                    "spec_version": "2.1",
                    "id": node_id,
                    "created": timestamp,
                    "modified": timestamp,
                    "name": record.capec_id,
                    "description": "ThreatGraph SecOps L2 지식 DB에서 참조된 CAPEC 공격 패턴입니다.",
                    "external_references": [
                        {
                            "source_name": "capec",
                            "external_id": record.capec_id,
                            "url": "https://capec.mitre.org/data/definitions/"
                            + _numeric_suffix(record.capec_id)
                            + ".html",
                        }
                    ],
                    "x_threatgraph_layer": "L2-proprietary",
                }

            if record.cwe_id and record.cwe_id not in cwe_nodes:
                node_id = self._stix_id("weakness", f"cwe|{record.cwe_id}")
                cwe_nodes[record.cwe_id] = node_id
                objects[node_id] = {
                    "type": "weakness",
                    "spec_version": "2.1",
                    "id": node_id,
                    "created": timestamp,
                    "modified": timestamp,
                    "name": record.cwe_id,
                    "description": "ThreatGraph SecOps L2 지식 DB에서 참조된 CWE 약점입니다.",
                    "external_references": [
                        {
                            "source_name": "cwe",
                            "external_id": record.cwe_id,
                            "url": "https://cwe.mitre.org/data/definitions/"
                            + _numeric_suffix(record.cwe_id)
                            + ".html",
                        }
                    ],
                    "x_threatgraph_layer": "L2-proprietary",
                }

            indicator_id = self._stix_id(
                "indicator", f"indicator|{record.tenant_id}|{record.payload_hash}"
            )
            external_refs: List[Dict[str, Any]] = [
                {"source_name": "mitre-attack", "external_id": record.attack_id}
            ]
            if record.capec_id:
                external_refs.append({"source_name": "capec", "external_id": record.capec_id})
            if record.cwe_id:
                external_refs.append({"source_name": "cwe", "external_id": record.cwe_id})

            objects[indicator_id] = {
                "type": "indicator",
                "spec_version": "2.1",
                "id": indicator_id,
                "created": timestamp,
                "modified": timestamp,
                "name": f"{record.attack_id} / {record.capec_id or 'UNMAPPED'} Gold payload {record.record_id}",
                "description": (
                    "ThreatGraph SecOps 데이터 라벨링 워크벤치에서 GOLD로 확정된 "
                    "마스킹 페이로드 지표입니다."
                ),
                "indicator_types": ["malicious-activity"],
                "pattern": f"[artifact:hashes.'SHA-256' = '{record.payload_hash}']",
                "pattern_type": "stix",
                "pattern_version": "2.1",
                "valid_from": timestamp,
                "external_references": external_refs,
                "x_threatgraph_payload_hash": record.payload_hash,
                "x_threatgraph_record_id": record.record_id,
                "x_threatgraph_confidence": record.confidence,
                "x_threatgraph_tenant_id": record.tenant_id,
            }

            relationships: List[Tuple[str, str, str]] = []
            if record.attack_id in attack_nodes:
                relationships.append(("indicates", indicator_id, attack_nodes[record.attack_id]))
            if record.capec_id in capec_nodes:
                relationships.append(("indicates", indicator_id, capec_nodes[record.capec_id]))
            if record.attack_id in attack_nodes and record.capec_id in capec_nodes:
                relationships.append(
                    (
                        "related-to",
                        attack_nodes[record.attack_id],
                        capec_nodes[record.capec_id],
                    )
                )
            if record.capec_id in capec_nodes and record.cwe_id in cwe_nodes:
                relationships.append(
                    ("targets", capec_nodes[record.capec_id], cwe_nodes[record.cwe_id])
                )

            for relationship_type, source_ref, target_ref in relationships:
                relationship_id = self._stix_id(
                    "relationship",
                    f"{relationship_type}|{source_ref}|{target_ref}",
                )
                objects.setdefault(
                    relationship_id,
                    {
                        "type": "relationship",
                        "spec_version": "2.1",
                        "id": relationship_id,
                        "created": timestamp,
                        "modified": timestamp,
                        "relationship_type": relationship_type,
                        "source_ref": source_ref,
                        "target_ref": target_ref,
                    },
                )

        ordered = [objects[key] for key in sorted(objects)]
        bundle_key = "bundle|" + "|".join(obj["id"] for obj in ordered)
        return {
            "type": "bundle",
            "id": f"bundle--{uuid.uuid5(STIX_NAMESPACE, bundle_key)}",
            "objects": ordered,
        }

    def export_stix_bundle_json(
        self,
        *,
        tenant_id: Optional[str] = None,
        indent: int = 2,
    ) -> str:
        return json.dumps(
            self.export_stix_bundle(tenant_id=tenant_id),
            ensure_ascii=False,
            indent=indent,
            sort_keys=False,
        )

    def export_stix_file(
        self,
        path: "str | Path",
        *,
        tenant_id: Optional[str] = None,
    ) -> Path:
        target = Path(path)
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(
            self.export_stix_bundle_json(tenant_id=tenant_id) + "\n",
            encoding="utf-8",
        )
        return target

    # -- 영속화 / 스냅샷 / 롤백 ---------------------------------------------

    def to_jsonl(self) -> str:
        lines = [
            json.dumps(record.to_dict(), ensure_ascii=False, sort_keys=True)
            for record in sorted(
                self.records.values(), key=lambda item: (item.tenant_id, item.payload_hash)
            )
        ]
        return "\n".join(lines) + ("\n" if lines else "")

    def save(self, path: "str | Path") -> Path:
        target = Path(path)
        target.parent.mkdir(parents=True, exist_ok=True)
        _atomic_write_text(target, self.to_jsonl())
        return target

    @classmethod
    def load(cls, path: "str | Path", *, verify_pii: bool = True) -> "CustomSecurityKB":
        kb = cls()
        text = Path(path).read_text(encoding="utf-8")
        for line_no, line in enumerate(text.splitlines(), start=1):
            if not line.strip():
                continue
            data = json.loads(line)
            record = KnowledgeRecord.from_dict(data)
            normalized = _normalize_payload(record.raw_masked)
            if record.payload_hash != _sha256(normalized):
                raise ValueError(f"line {line_no}: payload_hash 무결성 검증 실패")
            if verify_pii and detect_pii(normalized):
                raise ValueError(f"line {line_no}: 저장소에 미마스킹 PII가 존재합니다.")
            key = kb._storage_key(record.tenant_id, record.payload_hash)
            if key in kb.records:
                continue
            id_key = f"{record.tenant_id}:{record.record_id}"
            if id_key in kb._record_ids:
                raise ValueError(f"line {line_no}: record_id 중복({record.record_id})")
            kb.records[key] = record
            kb._record_ids[id_key] = key
            kb._index_record(key, record)
        return kb

    def create_snapshot(
        self,
        directory: "str | Path",
        tag: Optional[str] = None,
        *,
        overwrite: bool = False,
    ) -> Path:
        """L2 지식 DB를 ``vYYYY.MM.DD`` 태그로 스냅샷 저장한다."""

        snapshot_tag = tag or f"v{date.today().strftime('%Y.%m.%d')}"
        if not SNAPSHOT_TAG_RE.fullmatch(snapshot_tag):
            raise ValueError("스냅샷 태그는 영문/숫자/./_/- 조합 64자 이하여야 합니다.")
        out_dir = Path(directory)
        out_dir.mkdir(parents=True, exist_ok=True)
        target = out_dir / f"{snapshot_tag}.jsonl"
        if target.exists() and not overwrite:
            raise FileExistsError(f"스냅샷이 이미 존재합니다: {target}")
        content = self.to_jsonl()
        _atomic_write_text(target, content)
        manifest = {
            "tag": snapshot_tag,
            "created_at": _utc_now(),
            "engine_version": ENGINE_VERSION,
            "store_schema_version": STORE_SCHEMA_VERSION,
            "records": len(self.records),
            "sha256": _sha256(content),
            "stats": self.stats(),
        }
        _atomic_write_text(
            target.with_suffix(".manifest.json"),
            json.dumps(manifest, ensure_ascii=False, indent=2, sort_keys=True) + "\n",
        )
        return target

    @staticmethod
    def list_snapshots(directory: "str | Path") -> List[str]:
        out_dir = Path(directory)
        if not out_dir.exists():
            return []
        return sorted(
            path.stem
            for path in out_dir.glob("*.jsonl")
            if path.name.endswith(".jsonl") and SNAPSHOT_TAG_RE.fullmatch(path.stem)
        )

    def rollback(self, snapshot_path: "str | Path") -> int:
        """스냅샷으로 L2 지식 DB를 롤백한다(무결성 검증 포함)."""

        path = Path(snapshot_path)
        content = path.read_text(encoding="utf-8")
        manifest_path = path.with_suffix(".manifest.json")
        if manifest_path.exists():
            manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
            expected = manifest.get("sha256")
            if expected and expected != _sha256(content):
                raise ValueError("스냅샷 무결성 검증 실패: manifest sha256 불일치")
        restored = type(self).load(path)
        self.records = restored.records
        self._vectors = restored._vectors
        self._df = restored._df
        self._doc_count = restored._doc_count
        self._record_ids = restored._record_ids
        self._norm_cache = restored._norm_cache
        return len(self.records)

    # -- 운영 지표 ----------------------------------------------------------

    def stats(self) -> Dict[str, Any]:
        attack_records = [r for r in self.records.values() if not r.is_benign]
        benign_records = [r for r in self.records.values() if r.is_benign]
        groups = {
            (r.tenant_id, r.attack_id, r.capec_id)
            for r in attack_records
            if r.attack_id and r.capec_id
        }
        return {
            "engine_version": ENGINE_VERSION,
            "store_schema_version": STORE_SCHEMA_VERSION,
            "records": len(self.records),
            "attack_records": len(attack_records),
            "benign_records": len(benign_records),
            "attack_pattern_groups": len(groups),
            "unique_attack_ids": len({r.attack_id for r in attack_records if r.attack_id}),
            "unique_capec_ids": len({r.capec_id for r in attack_records if r.capec_id}),
            "unique_cwe_ids": len({r.cwe_id for r in attack_records if r.cwe_id}),
            "tenants": self._tenants(),
            "vocabulary_terms": len(self._df),
        }


def _atomic_write_text(path: Path, content: str) -> None:
    temp = path.with_name(path.name + ".tmp")
    temp.write_text(content, encoding="utf-8")
    temp.replace(path)


__all__ = [
    "ENGINE_VERSION",
    "STORE_SCHEMA_VERSION",
    "CustomSecurityKB",
    "IngestPolicy",
    "IngestReport",
    "KnowledgeRecord",
    "PIIDetectedError",
    "SigmaDraft",
    "detect_pii",
    "mask_pii",
    "pii_gate",
]
