"""수집 로그 → 라벨링 → 분석 → 지식 DB 적재를 잇는 파이프라인."""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import Any, Dict, Iterable, List, Mapping, Optional, Sequence, Tuple

from .analysis import analyze_events, render_markdown
from .config import (
    DEFAULT_ASSETS_PATH,
    DEFAULT_LOG_SOURCES_PATH,
    AssetRegistry,
    ConfigError,
    LogSourceConfig,
    load_log_sources,
    validate_config,
)
from .kb_engine import CustomSecurityKB
from .labeling import (
    EnrichedSecurityEvent,
    EventLabeler,
    LABEL_GOLD,
    events_to_jsonl,
    parse_events_jsonl,
    promote_to_gold,
)


@dataclass
class PipelineResult:
    events: List[EnrichedSecurityEvent]
    report: Dict[str, Any]
    ingest_added: int = 0
    ingest_report: Optional[Dict[str, Any]] = None

    def to_dict(self) -> Dict[str, Any]:
        return {
            "events": [event.to_dict() for event in self.events],
            "report": self.report,
            "ingest_added": self.ingest_added,
            "ingest_report": self.ingest_report,
        }

    def events_jsonl(self) -> str:
        return events_to_jsonl(self.events)

    def report_markdown(self) -> str:
        return render_markdown(self.report)


class SecurityKnowledgePipeline:
    """로그 수집 설정/자산 가중치/지식 DB를 하나로 묶은 실행 파이프라인."""

    def __init__(
        self,
        *,
        assets: Optional[AssetRegistry] = None,
        kb: Optional[CustomSecurityKB] = None,
        log_sources: Optional[Sequence[LogSourceConfig]] = None,
        tenant_id: str = "default",
    ) -> None:
        self.assets = assets if assets is not None else AssetRegistry.load()
        self.kb = kb
        self.log_sources = list(log_sources or [])
        self.tenant_id = tenant_id
        self.labeler = EventLabeler(assets=self.assets, kb=kb, tenant_id=tenant_id)

    @classmethod
    def from_config(
        cls,
        *,
        assets_path: "str | Path" = DEFAULT_ASSETS_PATH,
        log_sources_path: "str | Path" = DEFAULT_LOG_SOURCES_PATH,
        kb_path: Optional["str | Path"] = None,
        tenant_id: str = "default",
    ) -> "SecurityKnowledgePipeline":
        kb = CustomSecurityKB(tenant_id=tenant_id)
        if kb_path is not None and Path(kb_path).exists():
            kb = CustomSecurityKB.load(kb_path)
        return cls(
            assets=AssetRegistry.load(assets_path),
            kb=kb,
            log_sources=load_log_sources(log_sources_path),
            tenant_id=tenant_id,
        )

    def settings_warnings(self) -> List[str]:
        return validate_config(self.assets, self.log_sources)

    def process_objects(self, records: Iterable[Mapping[str, Any]]) -> List[EnrichedSecurityEvent]:
        return self.labeler.label_events(records)

    def process_jsonl(self, text: str) -> List[EnrichedSecurityEvent]:
        return self.process_objects(parse_events_jsonl(text))

    def process_file(self, path: "str | Path") -> List[EnrichedSecurityEvent]:
        return self.process_jsonl(Path(path).read_text(encoding="utf-8"))

    def analyze(self, events: Sequence[EnrichedSecurityEvent]) -> Dict[str, Any]:
        return analyze_events(events)

    def promote_gold(self, event: EnrichedSecurityEvent) -> bool:
        if self.kb is None:
            raise ConfigError("Gold 승격에는 지식 DB(CustomSecurityKB)가 필요합니다.")
        return promote_to_gold(event, self.kb, tenant_id=self.tenant_id)

    def run(
        self,
        events_text: str,
        *,
        promote_gold: bool = False,
        promote_statuses: Tuple[str, ...] = (LABEL_GOLD,),
    ) -> PipelineResult:
        events = self.process_jsonl(events_text)
        report = self.analyze(events)

        added = 0
        ingest_report: Optional[Dict[str, Any]] = None
        if promote_gold:
            if self.kb is None:
                raise ConfigError("Gold 승격에는 지식 DB(CustomSecurityKB)가 필요합니다.")
            for event in events:
                if event.label_status in promote_statuses and self.promote_gold(event):
                    added += 1
            ingest_report = self.kb.last_ingest_report.as_dict()
        return PipelineResult(
            events=events,
            report=report,
            ingest_added=added,
            ingest_report=ingest_report,
        )


def run_pipeline(
    events_text: str,
    *,
    assets_path: "str | Path" = DEFAULT_ASSETS_PATH,
    log_sources_path: "str | Path" = DEFAULT_LOG_SOURCES_PATH,
    kb_path: Optional["str | Path"] = None,
    promote_gold: bool = False,
    tenant_id: str = "default",
) -> PipelineResult:
    pipeline = SecurityKnowledgePipeline.from_config(
        assets_path=assets_path,
        log_sources_path=log_sources_path,
        kb_path=kb_path,
        tenant_id=tenant_id,
    )
    return pipeline.run(events_text, promote_gold=promote_gold)


__all__ = [
    "PipelineResult",
    "SecurityKnowledgePipeline",
    "run_pipeline",
]
