"""Custom Security Knowledge Base package for ThreatGraph SecOps."""

from .kb_engine import (
    ENGINE_VERSION,
    STORE_SCHEMA_VERSION,
    CustomSecurityKB,
    IngestPolicy,
    IngestReport,
    KnowledgeRecord,
    PIIDetectedError,
    SigmaDraft,
    detect_pii,
    mask_pii,
    pii_gate,
)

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

__version__ = ENGINE_VERSION
