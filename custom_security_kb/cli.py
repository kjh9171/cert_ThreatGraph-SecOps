"""Command line interface for the Custom Security Knowledge Base.

Examples
--------
    python -m custom_security_kb ingest --input threatgraph_gold_labels.jsonl --db kb.jsonl
    python -m custom_security_kb search --db kb.jsonl "UNION SELECT password FROM users" --top-k 3
    python -m custom_security_kb classify --db kb.jsonl "GET /healthz HTTP/1.1 200 OK"
    python -m custom_security_kb sigma --db kb.jsonl --out sigma_rules --min-samples 5
    python -m custom_security_kb stix  --db kb.jsonl --out stix_bundle.json
    python -m custom_security_kb snapshot --db kb.jsonl --dir snapshots
    python -m custom_security_kb rollback --db kb.jsonl --snapshot snapshots/v2026.12.08.jsonl
    python -m custom_security_kb prelabel --events events.jsonl --assets config/assets.json
    python -m custom_security_kb analyze  --events events.jsonl --format markdown
    python -m custom_security_kb pipeline --events events.jsonl --db kb.jsonl --promote-gold
"""

from __future__ import annotations

import argparse
import json
from pathlib import Path
import sys
from typing import Any, List, Optional

try:  # package import
    from .kb_engine import ENGINE_VERSION, CustomSecurityKB, IngestPolicy
    from .config import DEFAULT_ASSETS_PATH, DEFAULT_LOG_SOURCES_PATH
except ImportError:  # direct execution: python cli.py
    from kb_engine import ENGINE_VERSION, CustomSecurityKB, IngestPolicy  # type: ignore
    from config import DEFAULT_ASSETS_PATH, DEFAULT_LOG_SOURCES_PATH  # type: ignore


def _print_json(data: Any) -> None:
    print(json.dumps(data, ensure_ascii=False, indent=2, sort_keys=True))


def _load_db(path: str, *, must_exist: bool = True) -> CustomSecurityKB:
    target = Path(path)
    if target.exists():
        return CustomSecurityKB.load(target)
    if must_exist:
        raise FileNotFoundError(f"지식 DB 파일이 없습니다: {target}")
    return CustomSecurityKB()


def _resolve_snapshot(value: str, directory: Optional[str]) -> Path:
    path = Path(value)
    if path.exists():
        return path
    if directory:
        candidate = Path(directory) / f"{value}.jsonl"
        if candidate.exists():
            return candidate
    raise FileNotFoundError(f"스냅샷을 찾을 수 없습니다: {value}")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="custom-security-kb",
        description="ThreatGraph SecOps 독점 보안 지식 DB(L2) 엔진",
    )
    parser.add_argument(
        "--version", action="version", version=f"%(prog)s {ENGINE_VERSION}"
    )
    sub = parser.add_subparsers(dest="command", required=True)

    ingest = sub.add_parser("ingest", help="Gold/Benign JSONL을 지식 DB에 적재")
    ingest.add_argument("--input", required=True, help="JSONL 경로 또는 '-' (stdin)")
    ingest.add_argument("--db", required=True, help="지식 DB JSONL 경로")
    ingest.add_argument(
        "--strict-gold",
        action="store_true",
        help="status(GOLD)가 명시된 레코드만 적재",
    )
    ingest.add_argument("--min-confidence", type=int, default=70)
    ingest.add_argument("--require-multi-labeler", action="store_true")
    ingest.add_argument("--pii-action", choices=("reject", "mask"), default="reject")
    ingest.add_argument("--json", action="store_true")
    ingest.set_defaults(func=_cmd_ingest)

    search = sub.add_parser("search", help="외부 LLM 없이 유사 과거 사례 검색")
    search.add_argument("query")
    search.add_argument("--db", required=True)
    search.add_argument("--top-k", type=int, default=3)
    search.add_argument("--tenant")
    search.add_argument("--exclude-benign", action="store_true")
    search.add_argument("--json", action="store_true")
    search.set_defaults(func=_cmd_search)

    classify = sub.add_parser("classify", help="유사도 기반 자동 태깅")
    classify.add_argument("query")
    classify.add_argument("--db", required=True)
    classify.add_argument("--top-k", type=int, default=3)
    classify.add_argument("--tenant")
    classify.add_argument("--json", action="store_true")
    classify.set_defaults(func=_cmd_classify)

    sigma = sub.add_parser("sigma", help="누적 패턴에서 Sigma 룰 초안 합성")
    sigma.add_argument("--db", required=True)
    sigma.add_argument("--out", help="YAML 파일을 저장할 디렉터리")
    sigma.add_argument("--min-samples", type=int, default=5)
    sigma.add_argument("--tenant")
    sigma.add_argument("--json", action="store_true")
    sigma.set_defaults(func=_cmd_sigma)

    stix = sub.add_parser("stix", help="STIX 2.1 번들 내보내기")
    stix.add_argument("--db", required=True)
    stix.add_argument("--out", help="STIX Bundle JSON 경로 (미지정 시 stdout)")
    stix.add_argument("--tenant")
    stix.add_argument("--json", action="store_true")
    stix.set_defaults(func=_cmd_stix)

    snapshot = sub.add_parser("snapshot", help="L2 지식 DB 스냅샷 생성")
    snapshot.add_argument("--db", required=True)
    snapshot.add_argument("--dir", required=True)
    snapshot.add_argument("--tag", help="기본값: vYYYY.MM.DD")
    snapshot.add_argument("--force", action="store_true", help="동일 태그 덮어쓰기")
    snapshot.set_defaults(func=_cmd_snapshot)

    rollback = sub.add_parser("rollback", help="스냅샷으로 L2 지식 DB 롤백")
    rollback.add_argument("--db", required=True)
    rollback.add_argument("--snapshot", required=True, help="스냅샷 경로 또는 태그")
    rollback.add_argument("--dir", help="태그로 지정할 때 스냅샷 디렉터리")
    rollback.add_argument("--dry-run", action="store_true")
    rollback.set_defaults(func=_cmd_rollback)

    stats = sub.add_parser("stats", help="지식 DB 통계")
    stats.add_argument("--db", required=True)
    stats.add_argument("--json", action="store_true")
    stats.set_defaults(func=_cmd_stats)

    analyze = sub.add_parser("analyze", help="수집 로그 시계열/포트/공격흐름/킬체인 분석")
    analyze.add_argument("--events", required=True, help="이벤트 JSONL 경로")
    analyze.add_argument("--assets", default=str(DEFAULT_ASSETS_PATH))
    analyze.add_argument("--sources", default=str(DEFAULT_LOG_SOURCES_PATH))
    analyze.add_argument("--tenant", default="default")
    analyze.add_argument("--format", choices=("json", "markdown"), default="json")
    analyze.add_argument("--out", help="리포트 저장 경로 (미지정 시 stdout)")
    analyze.set_defaults(func=_cmd_analyze)

    prelabel = sub.add_parser("prelabel", help="이벤트별 라벨링/자산 가중/공격 매핑")
    prelabel.add_argument("--events", required=True, help="이벤트 JSONL 경로")
    prelabel.add_argument("--assets", default=str(DEFAULT_ASSETS_PATH))
    prelabel.add_argument("--sources", default=str(DEFAULT_LOG_SOURCES_PATH))
    prelabel.add_argument("--db", help="RAG 보강에 사용할 지식 DB JSONL")
    prelabel.add_argument("--tenant", default="default")
    prelabel.add_argument("--promote-gold", action="store_true", help="GOLD 이벤트를 지식 DB에 적재")
    prelabel.add_argument("--out", help="라벨링 결과 JSONL 저장 경로 (미지정 시 stdout)")
    prelabel.set_defaults(func=_cmd_prelabel)

    pipeline = sub.add_parser("pipeline", help="라벨링 → 분석 → Gold 적재 일괄 실행")
    pipeline.add_argument("--events", required=True)
    pipeline.add_argument("--assets", default=str(DEFAULT_ASSETS_PATH))
    pipeline.add_argument("--sources", default=str(DEFAULT_LOG_SOURCES_PATH))
    pipeline.add_argument("--db", help="지식 DB JSONL (없으면 새로 생성)")
    pipeline.add_argument("--tenant", default="default")
    pipeline.add_argument("--promote-gold", action="store_true")
    pipeline.add_argument("--out", help="분석 리포트 JSON 저장 경로")
    pipeline.add_argument("--events-out", help="라벨링 이벤트 JSONL 저장 경로")
    pipeline.add_argument("--markdown", action="store_true", help="Markdown 리포트도 출력")
    pipeline.set_defaults(func=_cmd_pipeline)

    return parser


def _cmd_ingest(args: argparse.Namespace) -> int:
    kb = _load_db(args.db, must_exist=False)
    policy = IngestPolicy(
        require_explicit_gold=args.strict_gold,
        min_confidence=args.min_confidence,
        require_multi_labeler=args.require_multi_labeler,
        pii_action=args.pii_action,
    )
    if args.input == "-":
        added = kb.ingest_gold_jsonl(sys.stdin.read(), policy=policy)
    else:
        added = kb.ingest_file(args.input, policy=policy)
    kb.save(args.db)

    report = kb.last_ingest_report
    if args.json:
        _print_json(report.as_dict())
        return 0
    print(f"적재 완료: {added}건 추가 (전체 {len(kb)}건)")
    print(
        f"- 입력 {report.lines_total} / 중복 {report.duplicates} / 거부 {report.rejected} "
        f"/ 마스킹 {report.masked} / 형식 오류 {report.malformed}"
    )
    if report.rejected_reasons:
        reasons = ", ".join(
            f"{reason}={count}"
            for reason, count in sorted(report.rejected_reasons.items())
        )
        print(f"- 거부 사유: {reasons}")
    return 0


def _cmd_search(args: argparse.Namespace) -> int:
    kb = _load_db(args.db)
    hits = kb.search_similar(
        args.query,
        top_k=args.top_k,
        include_benign=not args.exclude_benign,
        tenant_id=args.tenant,
    )
    if args.json:
        _print_json(
            [{"score": score, **record.to_dict()} for record, score in hits]
        )
        return 0
    if not hits:
        print("유사 사례가 없습니다.")
        return 0
    for rank, (record, score) in enumerate(hits, start=1):
        mapping = (
            "BENIGN"
            if record.is_benign
            else f"{record.attack_id} / {record.capec_id or '-'} / {record.cwe_id or '-'}"
        )
        preview = record.raw_masked.replace("\n", " ")[:120]
        print(f"{rank}. {score:.4f}  {mapping}  [{record.record_id}] {preview}")
    return 0


def _cmd_classify(args: argparse.Namespace) -> int:
    kb = _load_db(args.db)
    result = kb.classify_event(
        args.query, top_k=args.top_k, tenant_id=args.tenant
    )
    if args.json:
        _print_json(result)
        return 0
    print(f"판정: {result['verdict']} (신뢰도 {result['confidence']}%)")
    if result["suggested_label"]:
        print(f"- 제안 라벨: {result['suggested_label']}")
    for match in result["matches"]:
        print(
            f"  · {match['score']:.4f} [{match['record_id']}] "
            f"{'BENIGN' if match['is_benign'] else match['attack_id']} "
            f"공통 토큰={', '.join(match['matched_terms']) or '-'}"
        )
    return 0


def _cmd_sigma(args: argparse.Namespace) -> int:
    kb = _load_db(args.db)
    drafts = kb.generate_sigma_draft_objects(
        min_samples=args.min_samples, tenant_id=args.tenant
    )
    if args.out:
        out_dir = Path(args.out)
        out_dir.mkdir(parents=True, exist_ok=True)
        written = []
        for draft in drafts:
            path = out_dir / draft.filename
            path.write_text(draft.yaml, encoding="utf-8")
            written.append(str(path))
        if args.json:
            _print_json(
                {"written": written, "drafts": [draft.to_dict() for draft in drafts]}
            )
        else:
            print(f"Sigma 초안 {len(written)}건 저장: {out_dir}")
            for path in written:
                print(f"- {path}")
        return 0
    if args.json:
        _print_json([draft.to_dict() for draft in drafts])
        return 0
    if not drafts:
        print(f"임계치(min_samples={args.min_samples})를 충족한 패턴이 없습니다.")
        return 0
    print("\n---\n".join(draft.yaml for draft in drafts))
    return 0


def _cmd_stix(args: argparse.Namespace) -> int:
    kb = _load_db(args.db)
    bundle = kb.export_stix_bundle(tenant_id=args.tenant)
    if args.out:
        kb.export_stix_file(args.out, tenant_id=args.tenant)
        counts: dict[str, int] = {}
        for obj in bundle["objects"]:
            counts[obj["type"]] = counts.get(obj["type"], 0) + 1
        if args.json:
            _print_json({"out": args.out, "bundle_id": bundle["id"], "counts": counts})
        else:
            summary = ", ".join(f"{key}={value}" for key, value in sorted(counts.items()))
            print(f"STIX 2.1 번들 저장: {args.out} ({summary or '객체 없음'})")
        return 0
    print(json.dumps(bundle, ensure_ascii=False, indent=2))
    return 0


def _cmd_snapshot(args: argparse.Namespace) -> int:
    kb = _load_db(args.db)
    path = kb.create_snapshot(args.dir, tag=args.tag, overwrite=args.force)
    print(path)
    return 0


def _cmd_rollback(args: argparse.Namespace) -> int:
    kb = _load_db(args.db)
    snapshot = _resolve_snapshot(args.snapshot, args.dir)
    count = kb.rollback(snapshot)
    if not args.dry_run:
        kb.save(args.db)
    print(f"롤백 {'검증' if args.dry_run else '완료'}: {count}건 ({snapshot})")
    return 0


def _cmd_stats(args: argparse.Namespace) -> int:
    kb = _load_db(args.db)
    stats = kb.stats()
    if args.json:
        _print_json(stats)
        return 0
    print(f"지식 DB 레코드: {stats['records']}건")
    print(f"- 공격 패턴: {stats['attack_records']} / BENIGN 예외: {stats['benign_records']}")
    print(f"- ATT&CK/CAPEC 그룹: {stats['attack_pattern_groups']}")
    print(
        f"- 고유 ATT&CK {stats['unique_attack_ids']} / CAPEC {stats['unique_capec_ids']} "
        f"/ CWE {stats['unique_cwe_ids']}"
    )
    print(f"- 테넌트: {', '.join(stats['tenants']) or '-'}")
    print(f"- 어휘 수: {stats['vocabulary_terms']}")
    return 0


def _pipeline_from_args(args: argparse.Namespace):
    """CLI 인자에서 수집/자산/지식 DB 설정을 조립한다."""

    from .config import AssetRegistry, load_log_sources
    from .pipeline import SecurityKnowledgePipeline

    kb: Optional[CustomSecurityKB] = None
    db_path = getattr(args, "db", None)
    if db_path:
        kb = CustomSecurityKB.load(db_path) if Path(db_path).exists() else CustomSecurityKB(
            tenant_id=args.tenant
        )
    return SecurityKnowledgePipeline(
        assets=AssetRegistry.load(args.assets),
        kb=kb,
        log_sources=load_log_sources(args.sources),
        tenant_id=args.tenant,
    )


def _cmd_analyze(args: argparse.Namespace) -> int:
    from .analysis import render_markdown

    pipeline = _pipeline_from_args(args)
    events = pipeline.process_file(args.events)
    report = pipeline.analyze(events)
    text = (
        render_markdown(report)
        if args.format == "markdown"
        else json.dumps(report, ensure_ascii=False, indent=2, sort_keys=True)
    )
    if args.out:
        target = Path(args.out)
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(text + "\n", encoding="utf-8")
        print(target)
    else:
        print(text)
    return 0


def _cmd_prelabel(args: argparse.Namespace) -> int:
    from .labeling import events_to_jsonl

    pipeline = _pipeline_from_args(args)
    events = pipeline.process_file(args.events)
    added = 0
    if args.promote_gold and pipeline.kb is not None:
        for event in events:
            if event.label_status == "GOLD" and pipeline.promote_gold(event):
                added += 1
        if args.db:
            pipeline.kb.save(args.db)

    text = events_to_jsonl(events)
    if args.out:
        target = Path(args.out)
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(text, encoding="utf-8")
        print(target)
    else:
        print(text, end="")

    counts: dict[str, int] = {}
    for event in events:
        counts[event.label_status] = counts.get(event.label_status, 0) + 1
    summary = ", ".join(f"{key}={value}" for key, value in sorted(counts.items()))
    print(
        f"[prelabel] {len(events)}건 ({summary})"
        + (f" · Gold 적재 {added}건" if args.promote_gold else ""),
        file=sys.stderr,
    )
    return 0


def _cmd_pipeline(args: argparse.Namespace) -> int:
    pipeline = _pipeline_from_args(args)
    result = pipeline.run(
        Path(args.events).read_text(encoding="utf-8"),
        promote_gold=args.promote_gold,
    )
    if args.out:
        target = Path(args.out)
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(
            json.dumps(result.report, ensure_ascii=False, indent=2, sort_keys=True) + "\n",
            encoding="utf-8",
        )
        print(f"리포트 저장: {target}")
    if args.events_out:
        target = Path(args.events_out)
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(result.events_jsonl(), encoding="utf-8")
        print(f"라벨링 이벤트 저장: {target}")
    if args.promote_gold and args.db and pipeline.kb is not None:
        pipeline.kb.save(args.db)
        print(f"지식 DB 저장: {args.db} (+{result.ingest_added}건)")

    summary = result.report["summary"]
    print(
        f"분석 완료: {summary['total_events']}건 · "
        f"GOLD {summary['gold']} / AI {summary['ai_prelabeled']} / "
        f"BENIGN {summary['benign']} / PENDING {summary['pending']} · "
        f"최고 위험 {summary['max_risk']}"
    )
    print(
        f"킬체인 {len(result.report['kill_chains'])}건 · "
        f"공격 흐름 {len(result.report['attack_flows'])}건 · "
        f"종합 위협도 {result.report['threat_model']['overall_risk_score']}/100"
    )
    if args.markdown:
        print(result.report_markdown())
    return 0


def main(argv: Optional[List[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return int(args.func(args))
    except (ValueError, FileNotFoundError, FileExistsError, json.JSONDecodeError) as exc:
        print(f"오류: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
