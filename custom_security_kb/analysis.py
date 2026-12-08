"""수집 로그 분석 엔진.

- 시간대별 시계열 추이
- 출발지 IP / 목적지 자산·포트 분포
- 공격 유형 분포
- 5단계 공격 흐름 도식화 (Src IP → Dst Asset:Port → ATT&CK → CAPEC → CWE)
- 자산 × 전술 어택 히트맵
- 출발지 IP 기준 킬체인 상관분석
- 위협 모델링 요약 및 권고 통제

모든 함수는 JSON 직렬화 가능한 dict/list만 반환한다.
"""

from __future__ import annotations

from collections import Counter, defaultdict
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Mapping, Optional, Sequence, Tuple

from .catalog import TACTICS, tactic_for
from .labeling import (
    EnrichedSecurityEvent,
    LABEL_AI_PRELABELED,
    LABEL_BENIGN,
    LABEL_GOLD,
    LABEL_PENDING,
)

_GRANULARITIES = {"minute": 60, "15m": 900, "hour": 3600, "day": 86400}
_STATUS_RANK = {
    LABEL_GOLD: 4,
    LABEL_AI_PRELABELED: 3,
    LABEL_PENDING: 2,
    LABEL_BENIGN: 1,
}

_CONTROL_RECOMMENDATIONS: Dict[str, str] = {
    "SQL Injection": "Prepared Statement 적용, WAF SQLi 시그니처, DB 최소 권한 계정 분리",
    "Command Injection": "셸 호출 제거(execve 배열 인자), 화이트리스트 명령, 컨테이너 seccomp",
    "Cross-Site Scripting": "출력 컨텍스트 인코딩, CSP(script-src) 적용, HttpOnly 쿠키",
    "Path Traversal": "경로 정규화 후 허용 디렉터리 검증, chroot/컨테이너 파일시스템 격리",
    "SSRF": "아웃바운드 egress allowlist, 169.254.169.254 차단, URL 스킴 제한",
    "Brute Force": "MFA, 로그인 rate limit, 계정 잠금, credential stuffing 탐지",
    "Port Scan": "불필요 포트 폐쇄, 보안그룹 최소 허용, 스캔 출발지 자동 차단",
    "Reconnaissance": "봇/스캐너 UA 차단, 디렉터리 리스팅 비활성화, 허니팟 배치",
    "Credential Leak": "시크릿 스캐닝(gitleaks), 로그 내 토큰 마스킹, 단기 자격 증명 사용",
    "Command and Control": "egress DNS/도메인 allowlist, TLS 검사, 비정상 비콘 주기 탐지",
    "Denial of Service": "CDN/WAF rate limit, 커넥션 타임아웃, 오토스케일 상한 설정",
    "Benign": "오탐 예외(BENIGN)로 지식 DB에 축적해 경보 피로도 감소",
    "Unclassified": "분석가 검토 후 Gold 라벨 확정 또는 노이즈 억제 정책 수립",
}


def _parse_ts(value: str) -> Optional[datetime]:
    if not value:
        return None
    text = str(value).strip()
    if not text:
        return None
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    try:
        parsed = datetime.fromisoformat(text)
    except ValueError:
        for fmt in ("%Y-%m-%d %H:%M:%S", "%Y/%m/%d %H:%M:%S", "%d/%b/%Y:%H:%M:%S %z"):
            try:
                parsed = datetime.strptime(text, fmt)
                break
            except ValueError:
                continue
        else:
            return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc)


def _floor(dt: datetime, granularity: str) -> datetime:
    if granularity == "minute":
        return dt.replace(second=0, microsecond=0)
    if granularity == "15m":
        return dt.replace(minute=(dt.minute // 15) * 15, second=0, microsecond=0)
    if granularity == "day":
        return dt.replace(hour=0, minute=0, second=0, microsecond=0)
    return dt.replace(minute=0, second=0, microsecond=0)


def _bucket_label(dt: datetime, granularity: str) -> str:
    if granularity == "day":
        return dt.strftime("%Y-%m-%d")
    return dt.strftime("%Y-%m-%dT%H:%MZ")


def _empty_bucket(label: str) -> Dict[str, Any]:
    return {
        "bucket": label,
        "total": 0,
        "gold": 0,
        "ai_prelabeled": 0,
        "benign": 0,
        "pending": 0,
        "risk_sum": 0.0,
        "attack_types": Counter(),
    }


def time_series(
    events: Sequence[EnrichedSecurityEvent],
    granularity: str = "hour",
    *,
    fill_gaps: bool = True,
) -> List[Dict[str, Any]]:
    """시간 버킷별 이벤트 수·라벨 분포·평균 위험도 추이."""

    if granularity not in _GRANULARITIES:
        raise ValueError(f"granularity는 {sorted(_GRANULARITIES)} 중 하나여야 합니다.")

    buckets: Dict[str, Dict[str, Any]] = {}
    unknown = 0
    for event in events:
        parsed = _parse_ts(event.timestamp)
        if parsed is None:
            unknown += 1
            continue
        label = _bucket_label(_floor(parsed, granularity), granularity)
        bucket = buckets.setdefault(label, _empty_bucket(label))
        bucket["total"] += 1
        bucket["risk_sum"] += float(event.risk_score)
        if event.label_status == LABEL_GOLD:
            bucket["gold"] += 1
        elif event.label_status == LABEL_AI_PRELABELED:
            bucket["ai_prelabeled"] += 1
        elif event.label_status == LABEL_BENIGN:
            bucket["benign"] += 1
        else:
            bucket["pending"] += 1
        bucket["attack_types"][event.attack_type] += 1

    if fill_gaps and buckets:
        keys = sorted(buckets)
        start = datetime.strptime(keys[0], "%Y-%m-%d" if granularity == "day" else "%Y-%m-%dT%H:%MZ")
        end = datetime.strptime(keys[-1], "%Y-%m-%d" if granularity == "day" else "%Y-%m-%dT%H:%MZ")
        step = timedelta(seconds=_GRANULARITIES[granularity])
        guard = 0
        cursor = start
        while cursor <= end and guard < 500:
            label = _bucket_label(cursor, granularity)
            buckets.setdefault(label, _empty_bucket(label))
            cursor += step
            guard += 1

    series: List[Dict[str, Any]] = []
    for label in sorted(buckets):
        bucket = buckets[label]
        total = bucket["total"]
        series.append(
            {
                "bucket": label,
                "total": total,
                "gold": bucket["gold"],
                "ai_prelabeled": bucket["ai_prelabeled"],
                "benign": bucket["benign"],
                "pending": bucket["pending"],
                "avg_risk": round(bucket["risk_sum"] / total, 1) if total else 0.0,
                "attack_types": dict(
                    sorted(bucket["attack_types"].items(), key=lambda item: (-item[1], item[0]))
                ),
            }
        )
    if unknown:
        series.append(
            {
                "bucket": "unknown",
                "total": unknown,
                "gold": 0,
                "ai_prelabeled": 0,
                "benign": 0,
                "pending": unknown,
                "avg_risk": 0.0,
                "attack_types": {},
            }
        )
    return series


def port_distribution(events: Sequence[EnrichedSecurityEvent]) -> List[Dict[str, Any]]:
    """목적지 포트 분포(공격/정상/평균 위험도 포함)."""

    buckets: Dict[int, Dict[str, Any]] = {}
    for event in events:
        port = event.dst_port or 0
        bucket = buckets.setdefault(
            port,
            {"port": port, "count": 0, "attack_count": 0, "benign_count": 0, "risk_sum": 0.0, "assets": set()},
        )
        bucket["count"] += 1
        bucket["risk_sum"] += float(event.risk_score)
        if event.label_status == LABEL_BENIGN:
            bucket["benign_count"] += 1
        elif event.attack_id:
            bucket["attack_count"] += 1
        bucket["assets"].add(event.dst_asset_name)
    result = []
    for port in sorted(buckets, key=lambda item: (-buckets[item]["count"], item)):
        bucket = buckets[port]
        result.append(
            {
                "port": port,
                "label": str(port) if port else "unknown",
                "count": bucket["count"],
                "attack_count": bucket["attack_count"],
                "benign_count": bucket["benign_count"],
                "avg_risk": round(bucket["risk_sum"] / bucket["count"], 1) if bucket["count"] else 0.0,
                "assets": sorted(bucket["assets"]),
            }
        )
    return result


def ip_distribution(
    events: Sequence[EnrichedSecurityEvent], direction: str = "source"
) -> List[Dict[str, Any]]:
    if direction not in {"source", "destination"}:
        raise ValueError("direction은 'source' 또는 'destination'이어야 합니다.")
    buckets: Dict[str, Dict[str, Any]] = {}
    for event in events:
        ip = event.src_ip if direction == "source" else event.dst_ip
        ip = ip or "unknown"
        bucket = buckets.setdefault(
            ip, {"ip": ip, "count": 0, "attack_count": 0, "risk_sum": 0.0, "attack_types": Counter()}
        )
        bucket["count"] += 1
        bucket["risk_sum"] += float(event.risk_score)
        if event.attack_id:
            bucket["attack_count"] += 1
            bucket["attack_types"][event.attack_type] += 1
    return [
        {
            "ip": ip,
            "count": buckets[ip]["count"],
            "attack_count": buckets[ip]["attack_count"],
            "max_risk": round(buckets[ip]["risk_sum"] / buckets[ip]["count"], 1)
            if buckets[ip]["count"]
            else 0.0,
            "attack_types": [
                name for name, _ in buckets[ip]["attack_types"].most_common(3)
            ],
        }
        for ip in sorted(buckets, key=lambda item: (-buckets[item]["attack_count"], -buckets[item]["count"], item))
    ]


def attack_type_distribution(events: Sequence[EnrichedSecurityEvent]) -> List[Dict[str, Any]]:
    buckets: Dict[str, Dict[str, Any]] = {}
    for event in events:
        name = event.attack_type or "Unclassified"
        bucket = buckets.setdefault(
            name,
            {
                "attack_type": name,
                "count": 0,
                "risk_sum": 0.0,
                "max_risk": 0.0,
                "attack_id": event.attack_id,
                "capec_id": event.capec_id,
                "cwe_id": event.cwe_id,
                "labels": Counter(),
            },
        )
        bucket["count"] += 1
        bucket["risk_sum"] += float(event.risk_score)
        bucket["max_risk"] = max(bucket["max_risk"], float(event.risk_score))
        bucket["labels"][event.label_status] += 1
        if not bucket["attack_id"] and event.attack_id:
            bucket["attack_id"] = event.attack_id
            bucket["capec_id"] = event.capec_id
            bucket["cwe_id"] = event.cwe_id
    return [
        {
            "attack_type": buckets[name]["attack_type"],
            "count": buckets[name]["count"],
            "avg_risk": round(buckets[name]["risk_sum"] / buckets[name]["count"], 1),
            "max_risk": round(buckets[name]["max_risk"], 1),
            "attack_id": buckets[name]["attack_id"],
            "capec_id": buckets[name]["capec_id"],
            "cwe_id": buckets[name]["cwe_id"],
            "labels": dict(buckets[name]["labels"]),
        }
        for name in sorted(
            buckets,
            key=lambda item: (-buckets[item]["max_risk"], -buckets[item]["count"], item),
        )
    ]


def build_attack_flows(
    events: Sequence[EnrichedSecurityEvent], *, max_flows: int = 10
) -> List[Dict[str, Any]]:
    """5단계 공격 흐름: Src IP → Dst Asset:Port → ATT&CK → CAPEC → CWE."""

    groups: Dict[Tuple[str, str, int, str, str, str], List[EnrichedSecurityEvent]] = defaultdict(list)
    for event in events:
        if not event.attack_id or event.label_status == LABEL_BENIGN:
            continue
        key = (
            event.src_ip or "unknown",
            event.dst_asset_id or "unknown",
            event.dst_port,
            event.attack_id,
            event.capec_id or "-",
            event.cwe_id or "-",
        )
        groups[key].append(event)

    flows: List[Dict[str, Any]] = []
    for (src_ip, asset_id, port, attack_id, capec_id, cwe_id), grouped in groups.items():
        primary = max(grouped, key=lambda item: (item.risk_score, item.confidence))
        timestamps = sorted(item.timestamp for item in grouped if item.timestamp)
        label = max((item.label_status for item in grouped), key=lambda status: _STATUS_RANK.get(status, 0))
        flows.append(
            {
                "flow_id": f"FLOW-{src_ip}-{asset_id}-{port}-{attack_id}".replace(" ", "_"),
                "src_ip": src_ip,
                "dst_asset_id": asset_id,
                "dst_asset_name": primary.dst_asset_name,
                "dst_port": port,
                "attack_type": primary.attack_type,
                "attack_id": attack_id,
                "attack_name": primary.attack_name,
                "capec_id": capec_id,
                "cwe_id": cwe_id,
                "label_status": label,
                "event_count": len(grouped),
                "max_risk": max(item.risk_score for item in grouped),
                "event_ids": [item.event_id for item in grouped],
                "first_seen": timestamps[0] if timestamps else "",
                "last_seen": timestamps[-1] if timestamps else "",
                "steps": [
                    {"stage": "출발지 IP", "value": src_ip, "kind": "source"},
                    {
                        "stage": "목적지 자산:포트",
                        "value": f"{primary.dst_asset_name}:{port or 'unknown'}",
                        "kind": "destination",
                    },
                    {
                        "stage": "ATT&CK",
                        "value": f"{attack_id} {primary.attack_name}".strip(),
                        "kind": "attack",
                    },
                    {"stage": "CAPEC", "value": capec_id, "kind": "capec"},
                    {"stage": "CWE", "value": cwe_id, "kind": "cwe"},
                ],
            }
        )
    flows.sort(key=lambda item: (-item["max_risk"], -item["event_count"], item["flow_id"]))
    return flows[:max_flows]


def attack_heatmap(events: Sequence[EnrichedSecurityEvent]) -> Dict[str, Any]:
    """자산(행) × ATT&CK 전술(열) 히트맵."""

    assets: Dict[str, Dict[str, Any]] = {}
    cells: Dict[Tuple[str, str], Dict[str, Any]] = defaultdict(
        lambda: {"count": 0, "risk_sum": 0.0}
    )
    used_tactics: Counter = Counter()
    for event in events:
        asset_key = event.dst_asset_id or "unknown"
        asset = assets.setdefault(
            asset_key,
            {
                "asset_id": asset_key,
                "asset_name": event.dst_asset_name,
                "asset_weight": event.asset_weight,
            },
        )
        if not event.tactic_id:
            continue
        cells[(asset_key, event.tactic_id)]["count"] += 1
        cells[(asset_key, event.tactic_id)]["risk_sum"] += float(event.risk_score)
        used_tactics[event.tactic_id] += 1

    columns = [
        {"tactic_id": tactic.tactic_id, "name": tactic.name, "name_ko": tactic.name_ko}
        for tactic in TACTICS
        if used_tactics.get(tactic.tactic_id)
    ]
    cell_list = []
    max_risk = 0.0
    for (asset_id, tactic_id), value in sorted(cells.items()):
        risk = round(value["risk_sum"], 1)
        max_risk = max(max_risk, risk)
        cell_list.append(
            {
                "asset_id": asset_id,
                "asset_name": assets[asset_id]["asset_name"],
                "tactic_id": tactic_id,
                "tactic_name_ko": tactic_for(tactic_id).name_ko,
                "count": value["count"],
                "risk": risk,
            }
        )
    return {
        "rows": [assets[key] for key in sorted(assets)],
        "columns": columns,
        "cells": cell_list,
        "max_risk": round(max_risk, 1),
    }


def kill_chains(events: Sequence[EnrichedSecurityEvent]) -> List[Dict[str, Any]]:
    """출발지 IP 기준으로 2개 이상 전술이 이어지면 킬체인 인시던트로 승격."""

    by_ip: Dict[str, List[EnrichedSecurityEvent]] = defaultdict(list)
    for event in events:
        if event.src_ip and event.tactic_id and event.label_status != LABEL_BENIGN:
            by_ip[event.src_ip].append(event)

    incidents: List[Dict[str, Any]] = []
    for src_ip, grouped in by_ip.items():
        ordered = sorted(grouped, key=lambda item: (_parse_ts(item.timestamp) or datetime.min.replace(tzinfo=timezone.utc), item.event_id))
        stage_map: Dict[str, EnrichedSecurityEvent] = {}
        for event in ordered:
            current = stage_map.get(event.tactic_id)
            if current is None or event.risk_score > current.risk_score:
                stage_map[event.tactic_id] = event
        if len(stage_map) < 2:
            continue
        stages = sorted(stage_map.values(), key=lambda item: item.kill_chain_stage)
        max_risk = max(item.risk_score for item in stages)
        composite = min(100, round(max_risk * (1 + 0.12 * (len(stages) - 1)), 1))
        severity = "critical" if composite >= 85 else "high" if composite >= 65 else "medium"
        last = stages[-1]
        incidents.append(
            {
                "chain_id": f"KC-{src_ip}".replace(".", "-"),
                "src_ip": src_ip,
                "asset_id": last.dst_asset_id,
                "asset_name": last.dst_asset_name,
                "composite_score": composite,
                "severity": severity,
                "status": "Active",
                "stage_count": len(stages),
                "stages": [
                    {
                        "tactic_id": item.tactic_id,
                        "tactic_name_ko": item.tactic_name,
                        "attack_id": item.attack_id,
                        "capec_id": item.capec_id,
                        "cwe_id": item.cwe_id,
                        "event_id": item.event_id,
                        "timestamp": item.timestamp,
                        "risk_score": item.risk_score,
                    }
                    for item in stages
                ],
                "recommended_action_ko": _CONTROL_RECOMMENDATIONS.get(
                    last.attack_type, _CONTROL_RECOMMENDATIONS["Unclassified"]
                ),
            }
        )
    incidents.sort(key=lambda item: (-item["composite_score"], item["src_ip"]))
    return incidents


def threat_model_summary(events: Sequence[EnrichedSecurityEvent]) -> Dict[str, Any]:
    distributions = attack_type_distribution(events)
    weakness_counts: Counter = Counter(event.cwe_id for event in events if event.cwe_id)
    assets: Dict[str, Dict[str, Any]] = {}
    for event in events:
        asset = assets.setdefault(
            event.dst_asset_id or "unknown",
            {
                "asset_id": event.dst_asset_id or "unknown",
                "asset_name": event.dst_asset_name,
                "asset_weight": event.asset_weight,
                "event_count": 0,
                "max_risk": 0.0,
                "attack_types": Counter(),
            },
        )
        asset["event_count"] += 1
        asset["max_risk"] = max(asset["max_risk"], float(event.risk_score))
        if event.attack_type:
            asset["attack_types"][event.attack_type] += 1

    exposed_assets = [
        {
            "asset_id": value["asset_id"],
            "asset_name": value["asset_name"],
            "asset_weight": value["asset_weight"],
            "event_count": value["event_count"],
            "max_risk": round(value["max_risk"], 1),
            "attack_types": [name for name, _ in value["attack_types"].most_common(4)],
        }
        for value in sorted(
            assets.values(), key=lambda item: (-item["max_risk"], -item["event_count"])
        )
    ]
    max_risk = max((event.risk_score for event in events), default=0.0)
    coverage = len({event.attack_type for event in events if event.attack_id})
    overall = min(100, round(max_risk * 0.6 + min(100, coverage * 8) * 0.4, 1))
    recommendations = []
    for item in distributions[:5]:
        if item["attack_type"] in _CONTROL_RECOMMENDATIONS:
            recommendations.append(
                {
                    "attack_type": item["attack_type"],
                    "priority": "P0" if item["max_risk"] >= 8 else "P1" if item["max_risk"] >= 6 else "P2",
                    "control_ko": _CONTROL_RECOMMENDATIONS[item["attack_type"]],
                }
            )
    if not recommendations:
        recommendations.append(
            {
                "attack_type": "Unclassified",
                "priority": "P2",
                "control_ko": _CONTROL_RECOMMENDATIONS["Unclassified"],
            }
        )
    return {
        "overall_risk_score": overall,
        "max_event_risk": round(max_risk, 1),
        "attack_type_coverage": coverage,
        "exposed_assets": exposed_assets,
        "top_attack_types": distributions[:5],
        "weaknesses": [
            {"cwe_id": cwe_id, "count": count}
            for cwe_id, count in sorted(weakness_counts.items(), key=lambda item: (-item[1], item[0]))
        ],
        "recommendations": recommendations,
    }


def analyze_events(events: Sequence[EnrichedSecurityEvent]) -> Dict[str, Any]:
    """전체 분석 리포트(JSON 직렬화 가능)."""

    labels = Counter(event.label_status for event in events)
    summary = {
        "total_events": len(events),
        "gold": labels.get(LABEL_GOLD, 0),
        "ai_prelabeled": labels.get(LABEL_AI_PRELABELED, 0),
        "benign": labels.get(LABEL_BENIGN, 0),
        "pending": labels.get(LABEL_PENDING, 0),
        "unique_src_ips": len({event.src_ip for event in events if event.src_ip}),
        "unique_assets": len({event.dst_asset_id for event in events if event.dst_asset_id}),
        "unique_attack_types": len(
            {event.attack_type for event in events if event.attack_id}
        ),
        "max_risk": round(max((event.risk_score for event in events), default=0.0), 1),
    }
    return {
        "generated_at": datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z"),
        "summary": summary,
        "time_series": time_series(events),
        "port_distribution": port_distribution(events),
        "source_ip_distribution": ip_distribution(events, "source"),
        "destination_ip_distribution": ip_distribution(events, "destination"),
        "attack_type_distribution": attack_type_distribution(events),
        "attack_flows": build_attack_flows(events),
        "heatmap": attack_heatmap(events),
        "kill_chains": kill_chains(events),
        "threat_model": threat_model_summary(events),
    }


def render_markdown(report: Mapping[str, Any]) -> str:
    """분석 리포트를 사람이 읽는 Markdown으로 렌더링한다."""

    summary = report.get("summary", {})
    lines = [
        "# ThreatGraph SecOps 로그 분석 리포트",
        "",
        f"- 생성 시각: {report.get('generated_at', '-')}",
        f"- 총 이벤트: {summary.get('total_events', 0)}건 "
        f"(GOLD {summary.get('gold', 0)} / AI {summary.get('ai_prelabeled', 0)} "
        f"/ BENIGN {summary.get('benign', 0)} / PENDING {summary.get('pending', 0)})",
        f"- 최고 위험 점수: {summary.get('max_risk', 0)}",
        "",
        "## 1. 시간대별 추이",
        "",
        "| 버킷 | 전체 | GOLD | AI | BENIGN | PENDING | 평균 위험 |",
        "| --- | ---: | ---: | ---: | ---: | ---: | ---: |",
    ]
    for bucket in report.get("time_series", []):
        lines.append(
            f"| {bucket['bucket']} | {bucket['total']} | {bucket['gold']} | "
            f"{bucket['ai_prelabeled']} | {bucket['benign']} | {bucket['pending']} | {bucket['avg_risk']} |"
        )
    lines += ["", "## 2. 목적지 포트 분포", "", "| 포트 | 건수 | 공격 | 정상 | 평균 위험 |", "| ---: | ---: | ---: | ---: | ---: |"]
    for item in report.get("port_distribution", []):
        lines.append(
            f"| {item['label']} | {item['count']} | {item['attack_count']} | "
            f"{item['benign_count']} | {item['avg_risk']} |"
        )
    lines += ["", "## 3. 공격 흐름 (5단계)", ""]
    for flow in report.get("attack_flows", []):
        steps = " → ".join(step["value"] for step in flow["steps"])
        lines.append(f"- **{flow['flow_id']}** ({flow['label_status']}, 위험 {flow['max_risk']}): {steps}")
    if not report.get("attack_flows"):
        lines.append("- 매핑된 공격 흐름이 없습니다.")
    lines += ["", "## 4. 킬체인 인시던트", ""]
    for chain in report.get("kill_chains", []):
        stages = " → ".join(stage["tactic_name_ko"] for stage in chain["stages"])
        lines.append(
            f"- **{chain['chain_id']}** (점수 {chain['composite_score']}, {chain['severity']}): {stages}"
        )
        lines.append(f"  - 권고: {chain['recommended_action_ko']}")
    if not report.get("kill_chains"):
        lines.append("- 2개 이상 전술이 연결된 킬체인이 없습니다.")
    threat = report.get("threat_model", {})
    lines += [
        "",
        "## 5. 위협 모델링 요약",
        "",
        f"- 종합 위험도: **{threat.get('overall_risk_score', 0)}/100**",
        f"- 최고 이벤트 위험도: {threat.get('max_event_risk', 0)}",
        "",
        "| 자산 | 가중치 | 이벤트 | 최고 위험 | 공격 유형 |",
        "| --- | ---: | ---: | ---: | --- |",
    ]
    for asset in threat.get("exposed_assets", []):
        lines.append(
            f"| {asset['asset_name']} | {asset['asset_weight']:.2f}x | {asset['event_count']} | "
            f"{asset['max_risk']} | {', '.join(asset['attack_types']) or '-'} |"
        )
    lines += ["", "### 권고 통제", "", "| 우선순위 | 공격 유형 | 통제 |", "| --- | --- | --- |"]
    for item in threat.get("recommendations", []):
        lines.append(f"| {item['priority']} | {item['attack_type']} | {item['control_ko']} |")
    lines.append("")
    return "\n".join(lines)


__all__ = [
    "analyze_events",
    "attack_heatmap",
    "attack_type_distribution",
    "build_attack_flows",
    "ip_distribution",
    "kill_chains",
    "port_distribution",
    "render_markdown",
    "threat_model_summary",
    "time_series",
]
