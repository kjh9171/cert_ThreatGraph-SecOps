"""Custom Security Knowledge Base 엔진 단위 테스트 (표준 라이브러리만 사용)."""

from __future__ import annotations

from collections import Counter
import contextlib
import hashlib
import io
import json
from pathlib import Path
import tempfile
import unittest

try:  # 패키지로 실행 (repo 루트가 sys.path에 있는 경우)
    from custom_security_kb.kb_engine import (
        CustomSecurityKB,
        IngestPolicy,
        detect_pii,
    )
    from custom_security_kb import cli
except ImportError:  # 패키지 디렉터리에서 직접 실행
    from kb_engine import CustomSecurityKB, IngestPolicy, detect_pii  # type: ignore
    import cli  # type: ignore

ROOT = Path(__file__).resolve().parents[1]
LEGACY_SAMPLE = ROOT / "sample_gold_labels.jsonl"
RICH_SAMPLE = ROOT / "sample_data" / "threatgraph_gold_labels.jsonl"

SQLI_LABEL = {"attack": "T1190", "capec": "CAPEC-66", "cwe": "CWE-89"}
JWT = (
    "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0."
    "dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U"
)


def _jsonl(*records: dict) -> str:
    return "\n".join(json.dumps(record, ensure_ascii=False) for record in records)


class TestIngestSearchSynthesis(unittest.TestCase):
    def test_legacy_sample_ingest_search_sigma_stix(self) -> None:
        kb = CustomSecurityKB()
        jsonl = LEGACY_SAMPLE.read_text(encoding="utf-8")

        self.assertEqual(kb.ingest_gold_jsonl(jsonl), 3)
        # 멱등 재인입
        self.assertEqual(kb.ingest_gold_jsonl(jsonl), 0)

        # 외부 LLM 없는 로컬 RAG 유사도 검색
        matches = kb.search_similar("GET /api/orders?id=99 UNION SELECT email FROM users")
        self.assertTrue(matches)
        self.assertEqual(matches[0][0].capec_id, "CAPEC-66")

        # Gold 2건 이상 그룹에서 Sigma 룰 합성
        rules = kb.generate_sigma_drafts(min_samples=2)
        self.assertEqual(len(rules), 1)
        self.assertIn("T1190", rules[0])
        self.assertIn("union", rules[0])

        # STIX 2.1 번들: BENIGN 제외, 온톨로지 노드/관계 포함
        bundle = kb.export_stix_bundle()
        self.assertEqual(bundle["type"], "bundle")
        counts = Counter(obj["type"] for obj in bundle["objects"])
        self.assertEqual(counts["indicator"], 2)
        self.assertEqual(counts["attack-pattern"], 2)  # T1190 + CAPEC-66
        self.assertEqual(counts["weakness"], 1)  # CWE-89
        self.assertGreaterEqual(counts["relationship"], 4)

    def test_payload_hash_dedup_ignores_record_id(self) -> None:
        kb = CustomSecurityKB()
        base = {
            "id": "LBL-001",
            "status": "GOLD",
            "label": SQLI_LABEL,
            "text": "GET /a?id=1 UNION SELECT 1--",
        }
        self.assertEqual(kb.ingest_records([base]), 1)
        duplicate = dict(base, id="LBL-999")
        self.assertEqual(kb.ingest_records([duplicate]), 0)
        self.assertEqual(kb.last_ingest_report.duplicates, 1)
        self.assertEqual(len(kb), 1)

    def test_duplicate_record_id_with_different_payload_rejected(self) -> None:
        kb = CustomSecurityKB()
        first = {"id": "DUP", "status": "GOLD", "label": SQLI_LABEL, "text": "alpha union"}
        second = {"id": "DUP", "status": "GOLD", "label": SQLI_LABEL, "text": "beta union"}
        self.assertEqual(kb.ingest_records([first, second]), 1)
        self.assertEqual(kb.last_ingest_report.rejected_reasons["duplicate_id"], 1)

    def test_malformed_lines_do_not_abort_ingest(self) -> None:
        kb = CustomSecurityKB()
        good = {"id": "OK-1", "status": "GOLD", "label": SQLI_LABEL, "text": "union select 1"}
        text = "{not-json\n" + json.dumps(good) + "\n" + json.dumps({"id": "NO-TEXT"})
        self.assertEqual(kb.ingest_gold_jsonl(text), 1)
        self.assertEqual(kb.last_ingest_report.malformed, 2)

    def test_label_string_shorthand_and_defaults(self) -> None:
        kb = CustomSecurityKB()
        record = {"id": "S-1", "label": "T1190", "text": "union select 1"}
        self.assertEqual(kb.ingest_records([record]), 1)
        stored = next(iter(kb.records.values()))
        self.assertEqual(stored.attack_id, "T1190")
        self.assertEqual(stored.status, "GOLD")
        self.assertEqual(stored.tenant_id, "default")
        self.assertEqual(kb.last_ingest_report.assumed_gold, 1)

    def test_sigma_drafts_are_deterministic_and_structured(self) -> None:
        kb = CustomSecurityKB()
        kb.ingest_gold_jsonl(LEGACY_SAMPLE.read_text(encoding="utf-8"))
        first = kb.generate_sigma_draft_objects(min_samples=2)
        second = kb.generate_sigma_draft_objects(min_samples=2)
        self.assertEqual([d.rule_id for d in first], [d.rule_id for d in second])
        self.assertEqual([d.yaml for d in first], [d.yaml for d in second])

        draft = first[0]
        self.assertIn(f"id: {draft.rule_id}", draft.yaml)
        self.assertIn("status: experimental", draft.yaml)
        self.assertIn("attack.t1190", draft.yaml)
        self.assertIn("capec.66", draft.yaml)
        self.assertIn("detection:", draft.yaml)
        self.assertIn("condition: keywords", draft.yaml)
        self.assertTrue(draft.keywords)

    def test_sigma_files_written_to_directory(self) -> None:
        kb = CustomSecurityKB()
        kb.ingest_gold_jsonl(LEGACY_SAMPLE.read_text(encoding="utf-8"))
        with tempfile.TemporaryDirectory() as tmp:
            paths = kb.generate_sigma_files(tmp, min_samples=2)
            self.assertEqual(len(paths), 1)
            self.assertTrue(paths[0].exists())
            self.assertEqual(
                paths[0].read_text(encoding="utf-8"),
                kb.generate_sigma_drafts(min_samples=2)[0],
            )

    def test_stix_bundle_is_deterministic_and_resolvable(self) -> None:
        kb = CustomSecurityKB()
        kb.ingest_gold_jsonl(LEGACY_SAMPLE.read_text(encoding="utf-8"))
        bundle = kb.export_stix_bundle()
        self.assertEqual(bundle["id"], kb.export_stix_bundle()["id"])

        ids = {obj["id"] for obj in bundle["objects"]}
        for obj in bundle["objects"]:
            self.assertIn("id", obj)
            self.assertIn("type", obj)
            self.assertEqual(obj.get("spec_version"), "2.1")
            if obj["type"] == "relationship":
                self.assertIn(obj["source_ref"], ids)
                self.assertIn(obj["target_ref"], ids)
            if obj["type"] in {"attack-pattern", "weakness"}:
                self.assertTrue(obj["external_references"])
                self.assertTrue(obj["external_references"][0]["external_id"])

        # BENIGN 레코드는 indicator로 내보내지 않는다.
        indicator_names = [
            obj["name"] for obj in bundle["objects"] if obj["type"] == "indicator"
        ]
        self.assertTrue(indicator_names)
        self.assertFalse(any("LBL-003" in name for name in indicator_names))

    def test_empty_knowledge_base_outputs(self) -> None:
        kb = CustomSecurityKB()
        self.assertEqual(kb.search_similar("anything"), [])
        self.assertEqual(kb.generate_sigma_drafts(), [])
        bundle = kb.export_stix_bundle()
        self.assertEqual(bundle["type"], "bundle")
        self.assertEqual(bundle["objects"], [])


class TestQualityAndPrivacyGates(unittest.TestCase):
    def test_conflict_and_low_confidence_rejected(self) -> None:
        kb = CustomSecurityKB()
        records = [
            {
                "id": "C-1",
                "status": "CONFLICT",
                "label": SQLI_LABEL,
                "text": "union select 1",
            },
            {
                "id": "C-2",
                "status": "GOLD",
                "confidence": 10,
                "label": SQLI_LABEL,
                "text": "union select 2",
            },
        ]
        self.assertEqual(kb.ingest_records(records), 0)
        self.assertEqual(kb.last_ingest_report.rejected_reasons["label_status"], 1)
        self.assertEqual(kb.last_ingest_report.rejected_reasons["low_confidence"], 1)

    def test_unknown_status_fails_closed(self) -> None:
        kb = CustomSecurityKB()
        record = {"id": "U-1", "status": "PENDING", "label": SQLI_LABEL, "text": "union"}
        self.assertEqual(kb.ingest_records([record]), 0)
        self.assertEqual(kb.last_ingest_report.rejected_reasons["label_status"], 1)

    def test_strict_gold_requires_explicit_status(self) -> None:
        kb = CustomSecurityKB()
        record = {"id": "G-1", "label": SQLI_LABEL, "text": "union"}
        self.assertEqual(
            kb.ingest_records([record], policy=IngestPolicy(require_explicit_gold=True)),
            0,
        )
        self.assertEqual(
            kb.last_ingest_report.rejected_reasons["missing_gold_status"], 1
        )

    def test_multi_labeler_policy(self) -> None:
        single = {
            "id": "M-1",
            "status": "GOLD",
            "labelers": ["analyst-1"],
            "label": SQLI_LABEL,
            "text": "union one",
        }
        double = dict(single, id="M-2", labelers=["analyst-1", "analyst-2"], text="union two")
        policy = IngestPolicy(require_multi_labeler=True)
        kb = CustomSecurityKB()
        self.assertEqual(kb.ingest_records([single, double], policy=policy), 1)
        self.assertEqual(kb.last_ingest_report.rejected_reasons["single_labeler"], 1)

    def test_pii_reject_then_mask_for_each_kind(self) -> None:
        cases = {
            "email": "contact=hong@example.com",
            "phone": "call 010-1234-5678",
            "rrn": "rrn=900101-1234567",
            "jwt": f"authorization=Bearer {JWT}",
        }
        for kind, text in cases.items():
            with self.subTest(kind=kind):
                record = {"id": kind, "status": "GOLD", "label": "BENIGN", "text": text}
                kb = CustomSecurityKB()
                self.assertEqual(kb.ingest_records([record]), 0)
                self.assertEqual(kb.last_ingest_report.rejected_pii, 1)
                self.assertEqual(len(kb), 0)

                kb = CustomSecurityKB()
                self.assertEqual(
                    kb.ingest_records([record], policy=IngestPolicy(pii_action="mask")),
                    1,
                )
                stored = next(iter(kb.records.values()))
                self.assertEqual(detect_pii(stored.raw_masked), {})
                self.assertIn("_MASKED]", stored.raw_masked)
                self.assertNotIn(text.split("=", 1)[-1], stored.raw_masked)

    def test_missing_attack_mapping_rejected(self) -> None:
        kb = CustomSecurityKB()
        record = {"id": "N-1", "status": "GOLD", "label": {"capec": "CAPEC-66"}, "text": "x"}
        self.assertEqual(kb.ingest_records([record]), 0)
        self.assertEqual(kb.last_ingest_report.rejected_reasons["missing_attack_mapping"], 1)

    def test_invalid_confidence_rejected(self) -> None:
        kb = CustomSecurityKB()
        record = {"id": "I-1", "status": "GOLD", "confidence": "high", "label": SQLI_LABEL, "text": "union"}
        self.assertEqual(kb.ingest_records([record]), 0)
        self.assertEqual(kb.last_ingest_report.rejected_reasons["invalid_confidence"], 1)


class TestRagPersistenceAndTenancy(unittest.TestCase):
    def test_classify_known_attack_and_benign_exception(self) -> None:
        kb = CustomSecurityKB()
        kb.ingest_gold_jsonl(LEGACY_SAMPLE.read_text(encoding="utf-8"))

        benign = kb.classify_event("GET /healthz HTTP/1.1 200 OK")
        self.assertEqual(benign["verdict"], "LIKELY_BENIGN")
        self.assertEqual(benign["suggested_label"], "BENIGN")

        attack = kb.classify_event("UNION SELECT password FROM users")
        self.assertEqual(attack["verdict"], "KNOWN_ATTACK")
        self.assertEqual(attack["suggested_label"]["capec"], "CAPEC-66")

        novel = kb.classify_event("kubernetes node drain event")
        self.assertEqual(novel["verdict"], "NOVEL")

    def test_tenant_isolation(self) -> None:
        text = "GET /api/orders?id=1 UNION SELECT username,password FROM users--"
        records = [
            {"id": "A-1", "tenant_id": "acme", "status": "GOLD", "label": SQLI_LABEL, "text": text},
            {"id": "B-1", "tenant_id": "beta", "status": "GOLD", "label": SQLI_LABEL, "text": text},
        ]
        kb = CustomSecurityKB()
        self.assertEqual(kb.ingest_records(records), 2)
        self.assertEqual(len(kb), 2)

        acme_hits = kb.search_similar(text, tenant_id="acme")
        self.assertEqual(len(acme_hits), 1)
        self.assertEqual(acme_hits[0][0].tenant_id, "acme")

        bundle = kb.export_stix_bundle(tenant_id="acme")
        indicators = [obj for obj in bundle["objects"] if obj["type"] == "indicator"]
        self.assertEqual(len(indicators), 1)
        self.assertEqual(indicators[0]["x_threatgraph_tenant_id"], "acme")

    def test_persistence_roundtrip(self) -> None:
        kb = CustomSecurityKB()
        kb.ingest_gold_jsonl(LEGACY_SAMPLE.read_text(encoding="utf-8"))
        with tempfile.TemporaryDirectory() as tmp:
            path = kb.save(Path(tmp) / "kb.jsonl")
            loaded = CustomSecurityKB.load(path)
            self.assertEqual(len(kb), len(loaded))
            self.assertEqual(
                sorted(kb.records.values(), key=lambda r: r.record_id),
                sorted(loaded.records.values(), key=lambda r: r.record_id),
            )
            self.assertEqual(
                kb.search_similar("UNION SELECT password FROM users")[0][1],
                loaded.search_similar("UNION SELECT password FROM users")[0][1],
            )

    def test_snapshot_and_rollback(self) -> None:
        kb = CustomSecurityKB()
        kb.ingest_records(
            [{"id": "S-1", "status": "GOLD", "label": SQLI_LABEL, "text": "union one"}]
        )
        with tempfile.TemporaryDirectory() as tmp:
            snapshot = kb.create_snapshot(tmp, tag="v2026.12.08")
            self.assertIn("v2026.12.08", kb.list_snapshots(tmp))

            kb.ingest_records(
                [{"id": "S-2", "status": "GOLD", "label": SQLI_LABEL, "text": "union two"}]
            )
            self.assertEqual(len(kb), 2)
            self.assertEqual(kb.rollback(snapshot), 1)
            self.assertEqual(len(kb), 1)
            self.assertEqual(next(iter(kb.records.values())).record_id, "S-1")

    def test_snapshot_tamper_detected(self) -> None:
        kb = CustomSecurityKB()
        kb.ingest_records(
            [{"id": "T-1", "status": "GOLD", "label": SQLI_LABEL, "text": "union one"}]
        )
        with tempfile.TemporaryDirectory() as tmp:
            snapshot = kb.create_snapshot(tmp, tag="v2026.12.09")
            snapshot.write_text(snapshot.read_text(encoding="utf-8") + "\n", encoding="utf-8")
            with self.assertRaises(ValueError):
                kb.rollback(snapshot)

    def test_store_with_unmasked_pii_fails_to_load(self) -> None:
        record = {
            "record_id": "P-1",
            "payload_hash": "",
            "raw_masked": "contact=hong@example.com",
            "is_benign": True,
        }
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "bad.jsonl"
            record["payload_hash"] = hashlib.sha256(
                record["raw_masked"].encode("utf-8")
            ).hexdigest()
            path.write_text(json.dumps(record) + "\n", encoding="utf-8")
            with self.assertRaises(ValueError):
                CustomSecurityKB.load(path)

    def test_rich_sample_data_gates(self) -> None:
        kb = CustomSecurityKB()
        self.assertEqual(kb.ingest_file(RICH_SAMPLE), 8)
        report = kb.last_ingest_report
        self.assertEqual(report.duplicates, 1)
        self.assertEqual(report.rejected_reasons["label_status"], 1)
        self.assertEqual(report.rejected_reasons["low_confidence"], 1)
        self.assertEqual(report.rejected_pii, 1)
        self.assertEqual(report.assumed_gold, 1)
        self.assertEqual(len(kb), 8)


class TestCli(unittest.TestCase):
    def test_cli_ingest_search_stats(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            db = str(Path(tmp) / "kb.jsonl")
            with contextlib.redirect_stdout(io.StringIO()) as out:
                self.assertEqual(
                    cli.main(
                        [
                            "ingest",
                            "--input",
                            str(LEGACY_SAMPLE),
                            "--db",
                            db,
                            "--json",
                        ]
                    ),
                    0,
                )
            report = json.loads(out.getvalue())
            self.assertEqual(report["added"], 3)

            with contextlib.redirect_stdout(io.StringIO()) as out:
                self.assertEqual(cli.main(["stats", "--db", db, "--json"]), 0)
            stats = json.loads(out.getvalue())
            self.assertEqual(stats["records"], 3)
            self.assertEqual(stats["attack_pattern_groups"], 1)

            with contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(
                    cli.main(
                        [
                            "sigma",
                            "--db",
                            db,
                            "--min-samples",
                            "2",
                            "--out",
                            str(Path(tmp) / "sigma"),
                        ]
                    ),
                    0,
                )
            self.assertEqual(len(list((Path(tmp) / "sigma").glob("*.yml"))), 1)

            with contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(
                    cli.main(
                        [
                            "stix",
                            "--db",
                            db,
                            "--out",
                            str(Path(tmp) / "bundle.json"),
                        ]
                    ),
                    0,
                )
            bundle = json.loads((Path(tmp) / "bundle.json").read_text(encoding="utf-8"))
            self.assertEqual(bundle["type"], "bundle")


if __name__ == "__main__":
    unittest.main()
