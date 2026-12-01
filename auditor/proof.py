"""分段证明产物的构建与人类可读渲染。

证明文档是自包含 JSON：内嵌规则参数、被审表格、每个原子段的
“小脚本 + 期望轨迹 + 断言”。``auditor.replay`` 是不导入审计器模型的
独立小解释器，只凭标准库即可逐条复算。
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Dict, List, Optional

from .audit import AuditResult, MISS_LOCK, FALSE_LOCK
from .spec import LOCK, ALLOW

PROOF_FORMAT = "cabin-piecewise-proof/v1"


def build_script(rule, probe: int) -> List[Dict[str, Any]]:
    """生成小解释器可执行的分段脚本（四段流水线 + 阈值判定）。"""
    return [
        {"op": "input", "x": probe},
        {"op": "round_away", "R": rule.round_R, "tie": rule.round_tie},
        {"op": "trunc_zero", "D": rule.trunc_D, "mode": rule.trunc_mode},
        {"op": "sat", "lo": rule.sat_lo, "hi": rule.sat_hi},
        {"op": "cmp_outside", "thr_lo": rule.thr_lo, "thr_hi": rule.thr_hi, "policy": rule.policy},
    ]


def build_proof_doc(
    result: AuditResult,
    *,
    rule_source: str = "",
    table_source: str = "",
    crosscheck: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    rule = result.rule
    domain = [rule.domain_lo, rule.domain_hi]

    seg_entries: List[Dict[str, Any]] = []
    for seg in result.segments:
        entry: Dict[str, Any] = {
            "id": seg.seg_id,
            "interval": [seg.interval.lo, seg.interval.hi],
            "point_count": len(seg.interval),
            "probe": seg.probe,
            "status": seg.status,
            "spec_decision": seg.spec_decision,
            "table_decision": seg.table_decision,
            "script": build_script(rule, seg.probe),
            "expected_trace": seg.trace.as_dict(),
            "assertions": [
                {
                    "kind": "trace_matches",
                    "at": "probe",
                    "expected": seg.trace.as_dict(),
                },
                {
                    "kind": "decision_at_endpoints",
                    "points": [seg.interval.lo, seg.interval.hi],
                    "spec_expected": seg.spec_decision,
                    "table_expected": seg.table_decision,
                },
                {
                    "kind": "table_at_probe",
                    "x": seg.probe,
                    "expected": seg.table_decision,
                },
            ],
        }
        if seg.status in (MISS_LOCK, FALSE_LOCK):
            aff = next(a for a in result.affected if seg.seg_id in a.segment_ids)
            w = aff.witness_min_abs
            entry["witness"] = {
                "x": w,
                "order": "min_abs_then_smaller_x",
                "lower_anchor": aff.anchor_lower,
                "in_interval": [aff.interval.lo, aff.interval.hi],
                "kind": aff.kind,
                "minimality_basis": aff.minimality_basis,
            }
            entry["assertions"].append(
                {
                    "kind": "witness_recompute",
                    "x": w,
                    "interval": [aff.interval.lo, aff.interval.hi],
                    "spec_expected": aff.spec_decision,
                    "table_expected": aff.table_decision,
                }
            )
        seg_entries.append(entry)

    coverage = {
        "domain": domain,
        "segment_intervals": [[s.interval.lo, s.interval.hi] for s in result.segments],
        "tiles_domain": True,
        "disjoint": True,
        "note": "切点集由规格射线断点与表格边界合并去重得到；解释器会独立校验首尾相接、无缝无叠。",
    }

    doc: Dict[str, Any] = {
        "proof_format": PROOF_FORMAT,
        "generated_by": "auditor.proof.build_proof_doc",
        "rule_source": rule_source,
        "table_source": table_source,
        "domain": domain,
        "rule": rule.to_dict(),
        "table": result.table.to_dict(),
        "coverage": coverage,
        "segments": seg_entries,
        "affected": [a.as_dict() for a in result.affected],
        "summary": result.summary(),
        "replay": {
            "command": "python -m auditor.replay <proof.json>",
            "interpreter": "auditor/replay.py（仅标准库，独立实现阶段算子）",
        },
    }
    if crosscheck is not None:
        doc["crosscheck"] = crosscheck
    return doc


def write_proof_json(doc: Dict[str, Any], path: str | Path) -> Path:
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(doc, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    return path


def render_proof_markdown(doc: Dict[str, Any]) -> str:
    """把证明文档渲染成中文分段证明（控制台/报告直接可读）。"""
    lines: List[str] = []
    s = doc["summary"]
    lines.append("# 虚拟舱隔离规则 · 分段验真证明")
    lines.append("")
    lines.append(f"- 证明格式：`{doc['proof_format']}`")
    lines.append(f"- 位宽：{s['width']} 位有符号，域 `[{s['domain'][0]}, {s['domain'][1]}]`")
    lines.append(f"- 被审表格：{s['table']}")
    if doc.get("rule_source"):
        lines.append(f"- 规则来源：`{doc['rule_source']}`")
    if doc.get("table_source"):
        lines.append(f"- 表格来源：`{doc['table_source']}`")
    lines.append(
        f"- 切点 {s['cut_count']} 个 → 原子段 {s['segment_count']} 段；"
        f"受影响区间 {s['affected_interval_count']} 个"
        f"（漏锁 {s['miss_lock_intervals']} / 假锁 {s['false_lock_intervals']}）"
    )
    lines.append("")
    lines.append("## 规则阶段（权威语义）")
    r = doc["rule"]
    lines.append(
        f"1. 取整：到 {r['round_R']} 的最近倍数，等距 tie 远离零（`{r['round_tie']}`）；"
    )
    lines.append(
        f"2. 截断：向零除以 {r['trunc_D']}（`{r['trunc_mode']}`）；"
    )
    lines.append(f"3. 饱和：钳位到 `[{r['sat_lo']}, {r['sat_hi']}]`；")
    lines.append(
        f"4. 阈值：`s <= {r['thr_lo']}` 或 `s >= {r['thr_hi']}` 时 **LOCK**（端点闭包含），否则 ALLOW。"
    )
    lines.append("")
    lines.append("## 分段证明表")
    lines.append("")
    lines.append("| 段 | 输入区间 | 探针 x | 轨迹 (取整→截断→饱和) | 规格 | 表格 | 判定 |")
    lines.append("|---|---|---:|---|---|---|---|")
    for seg in doc["segments"]:
        t = seg["expected_trace"]
        trace = f"{t['rounded']} → {t['truncated']} → {t['saturated']}"
        mark = {"MATCH": "✅一致", "MISS_LOCK": "🚨漏锁", "FALSE_LOCK": "⚠️假锁", "OTHER": "?"}[seg["status"]]
        iv = f"[{seg['interval'][0]}, {seg['interval'][1]}]"
        lines.append(
            f"| {seg['id']} | {iv}（{seg['point_count']}点） | {seg['probe']} | "
            f"{trace} | {seg['spec_decision']} | {seg['table_decision']} | {mark} |"
        )
    lines.append("")
    lines.append("## 受影响输入区间与最小见证")
    if not doc["affected"]:
        lines.append("未发现分歧：表格在整个域上与规格一致。")
    for a in doc["affected"]:
        w = a["minimal_witness"]
        t = w["trace"]
        lines.append("")
        lines.append(
            f"### {a['kind']}：区间 `[{a['interval'][0]}, {a['interval'][1]}]`"
            f"（{a['point_count']} 个输入）"
        )
        lines.append(
            f"- 规格判定 **{a['spec_decision']}**，表格判定 **{a['table_decision']}**；"
            f"覆盖原子段 {', '.join(a['segment_ids'])}。"
        )
        lines.append(
            f"- 最小见证（`|x|` 最小，并列取较小 x）：**x = {w['x']}**；"
            f"区间下界锚点 x = {w['lower_anchor']}；最小性依据：`{w['basis']}`。"
        )
        lines.append(
            f"- 复算轨迹：x={t['x']} → 取整 {t['rounded']} → 截断 {t['truncated']} "
            f"→ 饱和 {t['saturated']} → low_hit={t['low_hit']}, high_hit={t['high_hit']} "
            f"→ 规格 **{t['decision']}**。"
        )
        lines.append(f"- 表格在该点查询结果为 **{a['table_decision']}**，与规格冲突。")
    cc = doc.get("crosscheck")
    if cc:
        lines.append("")
        lines.append("## 交叉验证")
        lines.append(f"- 方式：`{cc.get('mode', 'n/a')}`")
        if "widths_exhausted" in cc:
            lines.append(f"- 完整穷举位宽：`{cc['widths_exhausted']}`；"
                         f"逐值枚举输入总数（含链靶标）：`{cc.get('exhaustive_values_total')}`")
        if "enumerated_value_by_value" in cc:
            lines.append(f"- 是否逐值枚举：`{cc['enumerated_value_by_value']}`")
        if "samples_evaluated" in cc:
            lines.append(f"- 32 位样本数：`{cc['samples_evaluated']}`"
                         f"（域大小 `{cc.get('domain_size')}`，不逐值枚举）；"
                         f"分区一致性：`{cc.get('all_samples_consistent_with_partition')}`")
        w8cc = cc.get("w8_cross_validation")
        if w8cc:
            lines.append(
                f"- w=8 区间推导 vs 穷举对账：区间一致=`{w8cc.get('intervals_match_enumeration')}`、"
                f"见证一致=`{w8cc.get('witnesses_match_enumeration')}`、"
                f"点数一致=`{w8cc.get('counts_match_enumeration')}`"
            )
        if cc.get("chain_mismatch_points") is not None:
            lines.append(f"- 比较链穷举分歧点：`{cc['chain_mismatch_points']}`，"
                         f"最小见证 x=`{cc.get('chain_min_witness')}`")
        cases = cc.get("coverage_cases")
        if cases:
            lines.append("- 规定边界/对照用例（轨迹与双方判定）：")
            for name, info in cases.items():
                t = info.get("trace", {})
                lines.append(
                    f"  - **{name}**：x={info.get('x')}，轨迹 "
                    f"{t.get('rounded')}→{t.get('truncated')}→{t.get('saturated')}；"
                    f"规格 `{info.get('spec_decision')}` / 表格 `{info.get('table_decision')}`"
                    f" → `{info.get('relation')}`。{info.get('note', '')}"
                )
    lines.append("")
    lines.append("## 独立复算")
    lines.append("")
    lines.append("```bash")
    lines.append("python -m auditor.replay <proof.json>")
    lines.append("```")
    lines.append("解释器只使用标准库，独立实现取整/截断/饱和/比较与表格查询，")
    lines.append("逐条执行每段脚本并校验断言、见证与全域覆盖拼接。")
    lines.append("")
    return "\n".join(lines)
