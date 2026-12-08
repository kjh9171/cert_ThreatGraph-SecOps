"""이벤트 단위 데이터 라벨링(GOLD / AI_PRELABELED / BENIGN / PENDING).

수집 로그 1건을 정규화·비식별화한 뒤 ATT&CK/CAPEC/CWE로 보강하고,
자산 중요도 가중치를 적용해 위험 점수를 계산한다. 분석가가 Gold로 승격하면
:class:`~custom_security_kb.kb_engine.CustomSecurityKB` 에 멱등 적재된다.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
import hashlib
import json
import re
from typing import Any, Dict, Iterable, List, Mapping, Optional, Sequence, Tuple

from .catalog import TechniqueMapping, find_mapping, match_text, tactic_for
from .config import AssetConfig, AssetRegistry, DEFAULT_ASSET_WEIGHT
from .kb_engine import CustomSecurityKB, IngestPolicy, detect_pii, mask_pii, pii_gate

LABEL_GOLD = "GOLD"
LABEL_AI_PRELABELED = "AI_PRELABELED"
LABEL_BENIGN = "BENIGN"
LABEL_PENDING = "PENDING"
VALID_LABEL_STATUSES = frozenset(
    {LABEL_GOLD, LABEL_AI_PRELABELED, LABEL_BENIGN, LABEL_PENDING}
)

_LABEL_ALIASES = {
    "GOLD": LABEL_GOLD,
    "CONFIRMED": LABEL_GOLD,
    "GOLD_CONFIRMED": LABEL_GOLD,
    "VERIFIED": LABEL_GOLD,
    "APPROVED": LABEL_GOLD,
    "AI": LABEL_AI_PRELABELED,
    "AI_PRELABELED": LABEL_AI_PRELABELED,
    "PRELABELED": LABEL_AI_PRELABELED,
    "LLM_PRELABELED": LABEL_AI_PRELABELED,
    "BENIGN": LABEL_BENIGN,
    "FALSE_POSITIVE": LABEL_BENIGN,
    "FP": LABEL_BENIGN,
    "NORMAL": LABEL_BENIGN,
    "PENDING": LABEL_PENDING,
    "UNLABELED": LABEL_PENDING,
}

_ATTACK_ID_RE = re.compile(r"T\d{4}(?:\.\d{3})?")
_CAPEC_ID_RE = re.compile(r"\d+")
_CWE_ID_RE = re.compile(r"\d+")

_BENIGN_PATTERNS: Tuple["re.Pattern[str]", ...] = (
    re.compile(
        r"(?i)\bGET\s+/(healthz|health|readyz|livez|metrics|static/|favicon\.ico|robots\.txt)\b"
    ),
    re.compile(r"(?i)\b(kubernetes|liveness|readiness)\s+probe\b"),
    re.compile(r"(?i)\b(200|204)\s+OK\b\s*$"),
)


def _first(mapping: Mapping[str, Any], keys: Sequence[str]) -> Any:
    for key in keys:
        if key in mapping and mapping[key] not in (None, ""):
            return mapping[key]
    return None


def _normalize_attack_id(value: Any) -> Optional[str]:
    if value is None:
        return None
    if isinstance(value, Mapping):
        value = value.get("id") or value.get("external_id") or value.get("externalId")
    text = str(value).strip().upper()
    if not text:
        return None
    match = _ATTACK_ID_RE.search(text)
    if match:
        return match.group(0)
    if re.fullmatch(r"\d{4}(?:\.\d{3})?", text):
        return "T" + text
    return None


def _normalize_numbered_id(value: Any, prefix: str) -> Optional[str]:
    if value is None:
        return None
    if isinstance(value, Mapping):
        value = value.get("id") or value.get("external_id") or value.get("externalId")
    text = str(value).strip().upper()
    if not text:
        return None
    match = _CAPEC_ID_RE.search(text) if prefix == "CAPEC-" else _CWE_ID_RE.search(text)
    return f"{prefix}{match.group(0)}" if match else None


def _normalize_label_status(value: Any) -> Optional[str]:
    if value is None:
        return None
    key = re.sub(r"[\s-]+", "_", str(value).strip().upper())
    return _LABEL_ALIASES.get(key)


def _parse_port(value: Any) -> int:
    if value is None or value == "":
        return 0
    try:
        port = int(str(value).strip())
    except (TypeError, ValueError):
        return 0
    return port if 1 <= port <= 65535 else 0


def _parse_timestamp(value: Any) -> str:
    if value is None or value == "":
        return ""
    if isinstance(value, (int, float)):
        return (
            datetime.fromtimestamp(float(value), tz=timezone.utc)
            .replace(microsecond=0)
            .isoformat()
            .replace("+00:00", "Z")
        )
    text = str(value).strip()
    if re.fullmatch(r"\d{10,13}", text):
        number = int(text)
        if len(text) == 13:
            number //= 1000
        return (
            datetime.fromtimestamp(number, tz=timezone.utc)
            .replace(microsecond=0)
            .isoformat()
            .replace("+00:00", "Z")
        )
    return text


def _sha256(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _normalize_payload(text: str) -> str:
    return text.replace("\r\n", "\n").replace("\r", "\n").strip()


def _clamp(value: Any, low: float, high: float, default: float) -> float:
    try:
        number = float(value)
    except (TypeError, ValueError):
        return default
    return max(low, min(high, number))


def _is_benign_text(text: str) -> bool:
    return any(pattern.search(text) for pattern in _BENIGN_PATTERNS)


def _severity_band(score: float) -> str:
    if score >= 8.0:
        return "critical"
    if score >= 6.0:
        return "high"
    if score >= 4.0:
        return "medium"
    return "low"


@dataclass
class EnrichedSecurityEvent:
    """라벨링·자산 가중·공격 매핑이 적용된 단일 이벤트."""

    event_id: str
    timestamp: str
    source_type: str = "Unknown"
    src_ip: str = ""
    dst_ip: str = ""
    dst_asset_id: str = "unknown"
    dst_asset_name: str = "미등록 자산"
    dst_port: int = 0
    protocol: str = ""
    raw_log_masked: str = ""
    payload_hash: str = ""
    attack_type: str = "Unclassified"
    attack_id: str = ""
    attack_name: str = ""
    tactic_id: str = ""
    tactic_name: str = ""
    kill_chain_stage: int = 0
    capec_id: str = ""
    cwe_id: str = ""
    label_status: str = LABEL_PENDING
    confidence: int = 0
    base_severity: float = 0.0
    asset_weight: float = DEFAULT_ASSET_WEIGHT
    risk_score: float = 0.0
    severity: str = "low"
    matched_by: str = "None"
    pii_masked: bool = False
    reasoning: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return {
            "event_id": self.event_id,
            "timestamp": self.timestamp,
            "source_type": self.source_type,
            "src_ip": self.src_ip,
            "dst_ip": self.dst_ip,
            "dst_asset_id": self.dst_asset_id,
            "dst_asset_name": self.dst_asset_name,
            "dst_port": self.dst_port,
            "protocol": self.protocol,
            "raw_log_masked": self.raw_log_masked,
            "payload_hash": self.payload_hash,
            "attack_type": self.attack_type,
            "attack_id": self.attack_id,
            "attack_name": self.attack_name,
            "tactic_id": self.tactic_id,
            "tactic_name": self.tactic_name,
            "kill_chain_stage": self.kill_chain_stage,
            "capec_id": self.capec_id,
            "cwe_id": self.cwe_id,
            "label_status": self.label_status,
            "confidence": self.confidence,
            "base_severity": self.base_severity,
            "asset_weight": self.asset_weight,
            "risk_score": self.risk_score,
            "severity": self.severity,
            "matched_by": self.matched_by,
            "pii_masked": self.pii_masked,
            "reasoning": self.reasoning,
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> "EnrichedSecurityEvent":
        known = set(cls.__dataclass_fields__)  # type: ignore[attr-defined]
        return cls(**{key: value for key, value in data.items() if key in known})


class EventLabeler:
    """로그 1건 → :class:`EnrichedSecurityEvent` 변환기."""

    def __init__(
        self,
        *,
        assets: Optional[AssetRegistry] = None,
        kb: Optional[CustomSecurityKB] = None,
        tenant_id: str = "default",
    ) -> None:
        self.assets = assets or AssetRegistry()
        self.kb = kb
        self.tenant_id = tenant_id

    def label_event(self, raw: Mapping[str, Any]) -> EnrichedSecurityEvent:
        if not isinstance(raw, Mapping):
            raise ValueError("이벤트는 JSON object여야 합니다.")

        text = _first(raw, ("raw_log", "rawLog", "message", "log", "text", "payload"))
        if text is None:
            text = json.dumps(raw, ensure_ascii=False, sort_keys=True)
        text = str(text)
        pii_found = detect_pii(text)
        text = pii_gate(text, "mask") if pii_found else text
        text = _normalize_payload(text)

        timestamp = _parse_timestamp(
            _first(raw, ("timestamp", "time", "@timestamp", "event_time", "eventTime"))
        )
        event_id = str(
            _first(raw, ("event_id", "eventId", "id", "log_id", "logId"))
            or f"EVT-{_sha256(text)[:10]}"
        )
        src_ip = str(_first(raw, ("src_ip", "srcIp", "source_ip", "sourceIp", "src")) or "")
        dst_ip = str(
            _first(raw, ("dst_ip", "dstIp", "destination_ip", "destinationIp", "dst")) or ""
        )
        dst_port = _parse_port(
            _first(raw, ("dst_port", "dstPort", "destination_port", "destinationPort", "port"))
        )
        source_type = str(
            _first(raw, ("source_type", "sourceType", "device", "collector")) or "Unknown"
        )
        protocol = str(_first(raw, ("protocol", "proto", "l4_protocol")) or "")

        asset_id = str(
            _first(
                raw,
                ("dst_asset_id", "dstAssetId", "asset_id", "assetId", "target_asset_id"),
            )
            or ""
        )
        asset = self._resolve_asset(asset_id, dst_port)

        explicit_attack = _normalize_attack_id(
            _first(raw, ("attack_id", "attackId", "technique_id", "technique"))
        )
        explicit_capec = _normalize_numbered_id(
            _first(raw, ("capec_id", "capecId", "capec")), "CAPEC-"
        )
        explicit_cwe = _normalize_numbered_id(
            _first(raw, ("cwe_id", "cweId", "cwe")), "CWE-"
        )

        mapping = find_mapping(
            attack_id=explicit_attack, capec_id=explicit_capec, cwe_id=explicit_cwe
        )
        rule_matches = match_text(text)
        rule_mapping = rule_matches[0] if rule_matches else None
        if mapping is None:
            mapping = rule_mapping

        kb_result: Dict[str, Any] = {}
        if self.kb is not None and len(self.kb) > 0:
            kb_result = self.kb.classify_event(text, tenant_id=self.tenant_id)

        benign_heuristic = _is_benign_text(text)
        kb_benign = kb_result.get("verdict") == "LIKELY_BENIGN"

        explicit_status = _normalize_label_status(
            _first(raw, ("label_status", "labelStatus", "status"))
        )
        if explicit_status == LABEL_GOLD:
            label_status = LABEL_GOLD
        elif explicit_status == LABEL_BENIGN:
            label_status = LABEL_BENIGN
        elif explicit_status == LABEL_AI_PRELABELED:
            label_status = LABEL_AI_PRELABELED
        elif mapping is not None:
            label_status = LABEL_AI_PRELABELED
        elif benign_heuristic or kb_benign:
            label_status = LABEL_BENIGN
        else:
            label_status = LABEL_PENDING

        if label_status == LABEL_BENIGN:
            mapping = None

        attack_id = explicit_attack or (mapping.attack_id if mapping else "")
        capec_id = explicit_capec or (mapping.capec_id if mapping else "")
        cwe_id = explicit_cwe or (mapping.cwe_id if mapping else "")
        attack_type = mapping.attack_type if mapping else (
            "Benign" if label_status == LABEL_BENIGN else "Unclassified"
        )
        tactic_id = mapping.tactic_id if mapping else ""
        tactic = tactic_for(tactic_id) if tactic_id else tactic_for("")
        attack_name = mapping.attack_name_ko if mapping else ""
        base_severity = float(mapping.base_severity) if mapping else (
            1.0 if label_status == LABEL_BENIGN else 3.0
        )

        explicit_confidence = _first(raw, ("confidence", "score", "trust"))
        if explicit_confidence is not None:
            confidence = int(_clamp(explicit_confidence, 0, 100, 0))
        elif label_status == LABEL_GOLD:
            confidence = 100
        elif mapping:
            confidence = 92 if mapping.mapping_status == "official" else 80
        elif label_status == LABEL_BENIGN:
            confidence = 85
        elif kb_result.get("confidence"):
            confidence = int(_clamp(kb_result.get("confidence"), 0, 100, 0))
        else:
            confidence = 0

        if explicit_attack and label_status == LABEL_GOLD:
            confidence = max(confidence, 90)

        weight = float(asset.criticality_weight) if asset else DEFAULT_ASSET_WEIGHT
        risk_score = round(base_severity * weight, 1)

        if label_status == LABEL_GOLD:
            matched_by = "Analyst Label"
        elif mapping:
            matched_by = "Sigma/Rule"
        elif label_status == LABEL_BENIGN:
            matched_by = "Benign Heuristic"
        elif kb_result.get("verdict") == "KNOWN_ATTACK":
            matched_by = "Knowledge DB RAG"
        else:
            matched_by = "None"

        return EnrichedSecurityEvent(
            event_id=event_id,
            timestamp=timestamp,
            source_type=source_type,
            src_ip=src_ip,
            dst_ip=dst_ip,
            dst_asset_id=asset.asset_id if asset else "unknown",
            dst_asset_name=asset.name if asset else "미등록 자산",
            dst_port=dst_port,
            protocol=protocol,
            raw_log_masked=text,
            payload_hash=_sha256(text),
            attack_type=attack_type,
            attack_id=attack_id,
            attack_name=attack_name,
            tactic_id=tactic_id,
            tactic_name=tactic.name_ko if tactic_id else "",
            kill_chain_stage=tactic.order if tactic_id else 0,
            capec_id=capec_id,
            cwe_id=cwe_id,
            label_status=label_status,
            confidence=confidence,
            base_severity=round(base_severity, 1),
            asset_weight=round(weight, 2),
            risk_score=risk_score,
            severity=_severity_band(risk_score),
            matched_by=matched_by,
            pii_masked=bool(pii_found),
            reasoning=self._reasoning(
                mapping=mapping,
                label_status=label_status,
                kb_result=kb_result,
                benign_heuristic=benign_heuristic,
                weight=weight,
            ),
        )

    def label_events(self, records: Iterable[Mapping[str, Any]]) -> List[EnrichedSecurityEvent]:
        return [self.label_event(record) for record in records]

    def _resolve_asset(self, asset_id: str, dst_port: int) -> Optional[AssetConfig]:
        if asset_id:
            return self.assets.get(asset_id)
        if dst_port:
            candidates = [asset for asset in self.assets if dst_port in asset.ports]
            if len(candidates) == 1:
                return candidates[0]
        return None

    @staticmethod
    def _reasoning(
        *,
        mapping: Optional[TechniqueMapping],
        label_status: str,
        kb_result: Mapping[str, Any],
        benign_heuristic: bool,
        weight: float,
    ) -> str:
        parts: List[str] = []
        if mapping:
            parts.append(
                f"{mapping.attack_id}({mapping.attack_name_ko}) ↔ {mapping.capec_id} ↔ {mapping.cwe_id} 매핑"
            )
        if kb_result.get("verdict"):
            parts.append(
                f"지식 DB 판정 {kb_result['verdict']}(유사도 {kb_result.get('confidence', 0)}%)"
            )
        if benign_heuristic:
            parts.append("정상 헬스체크/정적 리소스 패턴")
        parts.append(f"자산 중요도 {weight:.2f}x 적용 → 위험 점수 재계산")
        if label_status == LABEL_PENDING:
            parts.append("자동 판정 근거 부족: 분석가 검토 필요")
        return " · ".join(parts)


def promote_to_gold(
    event: EnrichedSecurityEvent,
    kb: CustomSecurityKB,
    *,
    tenant_id: str = "default",
    min_confidence: int = 0,
) -> bool:
    """분석 이벤트를 Gold 라벨로 지식 DB에 적재한다.

    동일 ``payload_hash`` 가 이미 존재하면 1건만 유지되며 ``False`` 를 반환한다.
    """

    if event.label_status == LABEL_BENIGN or not event.attack_id:
        return False
    record = {
        "id": event.event_id,
        "tenant_id": tenant_id,
        "status": "GOLD",
        "confidence": max(event.confidence, 80),
        "label": {
            "attack": event.attack_id,
            "capec": event.capec_id or None,
            "cwe": event.cwe_id or None,
        },
        "text": event.raw_log_masked,
        "source": "threatgraph-log-analysis",
        "labeled_at": event.timestamp or None,
    }
    added = kb.ingest_records(
        [record],
        policy=IngestPolicy(min_confidence=min_confidence, pii_action="reject"),
    )
    if added:
        event.label_status = LABEL_GOLD
        event.confidence = max(event.confidence, 80)
        event.reasoning = (event.reasoning + " · Gold 확정 → 지식 DB 적재").strip(" ·")
        return True
    return False


def events_to_jsonl(events: Iterable[EnrichedSecurityEvent]) -> str:
    lines = [json.dumps(event.to_dict(), ensure_ascii=False, sort_keys=True) for event in events]
    return "\n".join(lines) + ("\n" if lines else "")


def parse_events_jsonl(text: str) -> List[Dict[str, Any]]:
    records: List[Dict[str, Any]] = []
    for line_no, line in enumerate(text.splitlines(), start=1):
        if not line.strip():
            continue
        try:
            value = json.loads(line)
        except json.JSONDecodeError as exc:
            raise ValueError(f"line {line_no}: 이벤트 JSON 파싱 실패 ({exc})") from exc
        if not isinstance(value, Mapping):
            raise ValueError(f"line {line_no}: 이벤트는 JSON object여야 합니다.")
        records.append(dict(value))
    return records


__all__ = [
    "EnrichedSecurityEvent",
    "EventLabeler",
    "LABEL_AI_PRELABELED",
    "LABEL_BENIGN",
    "LABEL_GOLD",
    "LABEL_PENDING",
    "VALID_LABEL_STATUSES",
    "events_to_jsonl",
    "parse_events_jsonl",
    "promote_to_gold",
]
