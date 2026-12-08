"""로그 수집/자산 설정 로더.

ThreatGraph SecOps의 수집 파이프라인과 지식 DB가 공유하는 최소 설정 계약이다.
외부 의존성을 피하기 위해 JSON을 기본 포맷으로 사용하며, YAML 파일은
``json`` 모듈로 읽지 않고 명시적으로 거부한다(PyYAML 의존성 없음).

설정 파일 위치(기본):
- ``custom_security_kb/config/assets.json``
- ``custom_security_kb/config/log_sources.json``
"""

from __future__ import annotations

from dataclasses import dataclass
import json
from pathlib import Path
from typing import Any, Dict, Iterable, Iterator, List, Mapping, Optional, Sequence, Tuple

DEFAULT_ASSET_WEIGHT = 1.0
MIN_ASSET_WEIGHT = 1.0
MAX_ASSET_WEIGHT = 2.0

PACKAGE_ROOT = Path(__file__).resolve().parent
DEFAULT_ASSETS_PATH = PACKAGE_ROOT / "config" / "assets.json"
DEFAULT_LOG_SOURCES_PATH = PACKAGE_ROOT / "config" / "log_sources.json"

_VALID_TIERS = frozenset(
    {"Crown Jewel", "Production Edge", "Internal Service", "Dev/Staging"}
)
_VALID_FORMATS = frozenset(
    {"auto", "syslog", "cef", "json", "csv", "leef", "clf", "welf", "gelf", "kv"}
)


class ConfigError(ValueError):
    """설정 파일 스키마/값 오류."""


@dataclass(frozen=True)
class AssetConfig:
    """관제 자산과 중요도 가중치(1.00x~2.00x)."""

    asset_id: str
    name: str
    tier: str = "Internal Service"
    criticality_weight: float = DEFAULT_ASSET_WEIGHT
    ports: Tuple[int, ...] = ()
    tech_stack: Tuple[str, ...] = ()
    owner_team: str = ""

    def __post_init__(self) -> None:
        if not self.asset_id.strip():
            raise ConfigError("asset_id는 비어 있을 수 없습니다.")
        if not self.name.strip():
            raise ConfigError(f"{self.asset_id}: name은 비어 있을 수 없습니다.")
        if self.tier not in _VALID_TIERS:
            raise ConfigError(
                f"{self.asset_id}: tier는 {sorted(_VALID_TIERS)} 중 하나여야 합니다."
            )
        if not MIN_ASSET_WEIGHT <= float(self.criticality_weight) <= MAX_ASSET_WEIGHT:
            raise ConfigError(
                f"{self.asset_id}: criticality_weight는 "
                f"{MIN_ASSET_WEIGHT:.2f}~{MAX_ASSET_WEIGHT:.2f} 범위여야 합니다."
            )
        for port in self.ports:
            if not 1 <= int(port) <= 65535:
                raise ConfigError(f"{self.asset_id}: 잘못된 포트 {port}")

    def to_dict(self) -> Dict[str, Any]:
        return {
            "asset_id": self.asset_id,
            "name": self.name,
            "tier": self.tier,
            "criticality_weight": round(float(self.criticality_weight), 2),
            "ports": list(self.ports),
            "tech_stack": list(self.tech_stack),
            "owner_team": self.owner_team,
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> "AssetConfig":
        ports_raw = data.get("ports") or ()
        tech_raw = data.get("tech_stack") or data.get("techStack") or ()
        try:
            return cls(
                asset_id=str(data.get("asset_id") or data.get("assetId") or data.get("id") or ""),
                name=str(data.get("name") or ""),
                tier=str(data.get("tier") or "Internal Service"),
                criticality_weight=float(
                    data.get(
                        "criticality_weight",
                        data.get("criticalityWeight", DEFAULT_ASSET_WEIGHT),
                    )
                ),
                ports=tuple(int(port) for port in ports_raw),
                tech_stack=tuple(str(item) for item in tech_raw),
                owner_team=str(data.get("owner_team") or data.get("ownerTeam") or ""),
            )
        except (TypeError, ValueError) as exc:
            raise ConfigError(f"자산 설정 형식 오류: {exc}") from exc


@dataclass(frozen=True)
class LogSourceConfig:
    """보안장비/서버/DB 로그 소스 1개의 포맷 프로필(에이전트 개념 없음)."""

    source_id: str
    name: str
    source_type: str
    enabled: bool = True
    vendor: str = ""
    file_format: str = "auto"
    target_asset_id: str = ""
    parser_note: str = ""
    sample_payload: str = ""

    def __post_init__(self) -> None:
        if not self.source_id.strip():
            raise ConfigError("source_id는 비어 있을 수 없습니다.")
        if self.file_format not in _VALID_FORMATS:
            raise ConfigError(
                f"{self.source_id}: file_format은 {sorted(_VALID_FORMATS)} 중 하나여야 합니다."
            )

    def to_dict(self) -> Dict[str, Any]:
        return {
            "source_id": self.source_id,
            "name": self.name,
            "source_type": self.source_type,
            "enabled": self.enabled,
            "vendor": self.vendor,
            "file_format": self.file_format,
            "target_asset_id": self.target_asset_id,
            "parser_note": self.parser_note,
            "sample_payload": self.sample_payload,
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> "LogSourceConfig":
        return cls(
            source_id=str(data.get("source_id") or data.get("sourceId") or data.get("id") or ""),
            name=str(data.get("name") or ""),
            source_type=str(data.get("source_type") or data.get("sourceType") or "Unknown"),
            enabled=bool(data.get("enabled", True)),
            vendor=str(data.get("vendor") or ""),
            file_format=str(data.get("file_format") or data.get("fileFormat") or "auto"),
            target_asset_id=str(
                data.get("target_asset_id") or data.get("targetAssetId") or ""
            ),
            parser_note=str(data.get("parser_note") or data.get("parserNote") or ""),
            sample_payload=str(data.get("sample_payload") or data.get("samplePayload") or ""),
        )


class AssetRegistry:
    """asset_id → AssetConfig 조회 및 가중치 계산."""

    def __init__(self, assets: Iterable[AssetConfig] = ()) -> None:
        self._assets: Dict[str, AssetConfig] = {}
        for asset in assets:
            if asset.asset_id in self._assets:
                raise ConfigError(f"asset_id 중복: {asset.asset_id}")
            self._assets[asset.asset_id] = asset

    def __len__(self) -> int:
        return len(self._assets)

    def __iter__(self) -> Iterator[AssetConfig]:
        return iter(sorted(self._assets.values(), key=lambda item: item.asset_id))

    def __contains__(self, asset_id: str) -> bool:
        return asset_id in self._assets

    @property
    def ids(self) -> List[str]:
        return [asset.asset_id for asset in self]

    def get(self, asset_id: str) -> Optional[AssetConfig]:
        return self._assets.get(asset_id)

    def require(self, asset_id: str) -> AssetConfig:
        asset = self.get(asset_id)
        if asset is None:
            raise ConfigError(f"등록되지 않은 자산입니다: {asset_id}")
        return asset

    def weight(self, asset_id: str) -> float:
        asset = self.get(asset_id)
        return float(asset.criticality_weight) if asset else DEFAULT_ASSET_WEIGHT

    def to_dicts(self) -> List[Dict[str, Any]]:
        return [asset.to_dict() for asset in self]

    @classmethod
    def from_list(cls, items: Iterable[Mapping[str, Any]]) -> "AssetRegistry":
        return cls(AssetConfig.from_dict(item) for item in items)

    @classmethod
    def load(cls, path: "str | Path" = DEFAULT_ASSETS_PATH) -> "AssetRegistry":
        data = _read_json(path)
        items = data.get("assets") if isinstance(data, Mapping) else data
        if not isinstance(items, list):
            raise ConfigError(f"{path}: assets 배열이 필요합니다.")
        return cls.from_list(items)


def load_log_sources(
    path: "str | Path" = DEFAULT_LOG_SOURCES_PATH,
) -> List[LogSourceConfig]:
    data = _read_json(path)
    items = data.get("log_sources") if isinstance(data, Mapping) else data
    if not isinstance(items, list):
        raise ConfigError(f"{path}: log_sources 배열이 필요합니다.")
    sources = [LogSourceConfig.from_dict(item) for item in items]
    ids = [source.source_id for source in sources]
    if len(ids) != len(set(ids)):
        raise ConfigError("source_id 중복이 존재합니다.")
    return sources


def validate_config(
    assets: AssetRegistry,
    log_sources: Sequence[LogSourceConfig],
) -> List[str]:
    """교차 검증 결과를 경고 목록으로 반환한다(빈 목록이면 정상)."""

    warnings: List[str] = []
    for source in log_sources:
        if source.target_asset_id and source.target_asset_id not in assets:
            warnings.append(
                f"{source.source_id}: target_asset_id({source.target_asset_id})가 자산 목록에 없습니다."
            )
        if not source.enabled:
            warnings.append(f"{source.source_id}: 수집기가 비활성화되어 있습니다.")
    if not any(asset.criticality_weight > 1.0 for asset in assets):
        warnings.append("모든 자산의 중요도 가중치가 1.00x입니다. 위험도 재계산 효과가 없습니다.")
    return warnings


def _read_json(path: "str | Path") -> Any:
    target = Path(path)
    if not target.exists():
        raise ConfigError(f"설정 파일이 없습니다: {target}")
    if target.suffix.lower() in {".yaml", ".yml"}:
        raise ConfigError(
            "YAML 설정은 지원하지 않습니다. JSON으로 변환하거나 운영 환경에서 PyYAML 어댑터를 사용하세요."
        )
    try:
        return json.loads(target.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        raise ConfigError(f"{target}: JSON 파싱 실패 ({exc})") from exc


__all__ = [
    "AssetConfig",
    "AssetRegistry",
    "ConfigError",
    "DEFAULT_ASSETS_PATH",
    "DEFAULT_LOG_SOURCES_PATH",
    "LogSourceConfig",
    "load_log_sources",
    "validate_config",
]
