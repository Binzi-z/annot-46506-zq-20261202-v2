"""单条规则变更后的断点处理记录。

演示闭环：固定被审的编译靶标表不动，只把规则的**一个语义参数**
``thr_hi`` 从 4 改为 5（``rules/rule_v1.json`` → ``rules/rule_v2.json``），
在 8 位与 32 位域上分别：

- run A：旧规则 × 旧编译表，审计并记录实际处理的断点；
- run B：新规则 × **同一张旧表**（规则已变、表尚未重编译的真实场景），
  审计并记录变更后实际处理的断点与分歧变化；
- run C：用新规则重新精确编译对照表并审计（重编译基线）。

输出 ``recordings/rule_change_breakpoints.json`` 与同名 ``.md``，
包含语义 diff、每轮断点事件、坐标集合增删、按来源配对的移动断点、
以及受影响区间的消长。
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Dict, List, Optional

from .audit import BreakpointRecorder, audit_table
from .spec import RuleSpec
from .tables import build_fixture_files, compile_correct_table, load_table

ROOT = Path(__file__).resolve().parent.parent
RECORD_DIR = ROOT / "recordings"


def semantic_diff(old: RuleSpec, new: RuleSpec, ignore=("rule_id",)) -> List[Dict[str, Any]]:
    """逐叶子比较规则参数；忽略 ``rule_id`` 这类版本元数据。"""
    a, b = old.to_dict(), new.to_dict()
    changes: List[Dict[str, Any]] = []
    for key in sorted(set(a) | set(b)):
        if key in ignore:
            continue
        if a.get(key) != b.get(key):
            changes.append({"field": key, "old": a.get(key), "new": b.get(key)})
    return changes


def _snapshot(result) -> Dict[str, Any]:
    return {
        "target": result.target_name,
        "table": result.table.describe(),
        "ray_edges": {"a_low": result.a_low, "b_high": result.b_high},
        "cuts": result.cuts,
        "processed_breakpoint_coordinates": result.recorder.coordinates(),
        "breakpoint_events": [e.as_dict() for e in result.recorder.events],
        "segments": [
            {
                "id": s.seg_id,
                "interval": [s.interval.lo, s.interval.hi],
                "spec": s.spec_decision,
                "table": s.table_decision,
                "status": s.status,
            }
            for s in result.segments
        ],
        "affected": [a.as_dict() for a in result.affected],
        "affected_summary": {
            "miss_lock": len(result.miss_lock),
            "false_lock": len(result.false_lock),
            "miss_lock_points": result.affected_point_count("MISS_LOCK"),
            "false_lock_points": result.affected_point_count("FALSE_LOCK"),
        },
        "spec_evaluations": result.evaluations,
    }


def _coord_kind_map(rec: BreakpointRecorder) -> Dict[str, List[int]]:
    out: Dict[str, List[int]] = {}
    for e in rec.events:
        out.setdefault(e.kind, []).append(e.coordinate)
    return {k: sorted(set(v)) for k, v in out.items()}


def _breakpoint_diff(before_rec: BreakpointRecorder, after_rec: BreakpointRecorder) -> Dict[str, Any]:
    b = set(before_rec.coordinates())
    a = set(after_rec.coordinates())
    moved: List[Dict[str, Any]] = []
    bm, am = _coord_kind_map(before_rec), _coord_kind_map(after_rec)
    # 只对“权威边界角色”做移动配对：这些来源类每类坐标数少且语义固定；
    # 通用的 segment_processed 事件列表长度随分段数变化，不做位置配对，
    # 其变化已由坐标集合的 added/removed 完整反映。
    role_kinds = (
        "spec_low_ray_end",
        "spec_high_ray_start",
        "spec_cut",
        "table_cut",
        "domain_edge",
    )
    for kind in role_kinds:
        bc, ac = bm.get(kind, []), am.get(kind, [])
        if len(bc) == len(ac):
            for old_c, new_c in zip(bc, ac):
                if old_c != new_c:
                    moved.append({"kind": kind, "old_coordinate": old_c, "new_coordinate": new_c})
    return {
        "added": sorted(a - b),
        "removed": sorted(b - a),
        "unchanged": sorted(b & a),
        "moved_paired_by_kind": moved,
        "before_coordinates": sorted(b),
        "after_coordinates": sorted(a),
    }


def record_change(root: Path | str = ROOT) -> Dict[str, Any]:
    root = Path(root)
    tables_dir = root / "tables"
    rules_dir = root / "rules"
    if not (rules_dir / "rule_v2.json").exists() or not (tables_dir / "table_seeded_w32.json").exists():
        build_fixture_files(root)

    rule_v1 = RuleSpec.from_dict(json.loads((rules_dir / "rule_v1.json").read_text(encoding="utf-8")))
    rule_v2 = RuleSpec.from_dict(json.loads((rules_dir / "rule_v2.json").read_text(encoding="utf-8")))
    changes = semantic_diff(rule_v1, rule_v2)
    if len(changes) != 1:
        raise RuntimeError(f"change_log 要求恰好一条语义规则变更，实际 {changes}")
    change = changes[0]

    runs: Dict[str, Any] = {}
    for width in (8, 32):
        old = RuleSpec.from_dict({**rule_v1.to_dict(), "width": width})
        new = RuleSpec.from_dict({**rule_v2.to_dict(), "width": width})
        table = load_table(tables_dir / f"table_seeded_w{width}.json")

        rec_a = BreakpointRecorder()
        res_a = audit_table(old, table, target_name=f"seeded_w{width}_rule_v1", recorder=rec_a)

        rec_b = BreakpointRecorder()
        res_b = audit_table(new, table, target_name=f"seeded_w{width}_rule_v2_same_table", recorder=rec_b)

        correct_new = compile_correct_table(new)
        rec_c = BreakpointRecorder()
        res_c = audit_table(new, correct_new, target_name=f"correct_w{width}_rule_v2_recompiled", recorder=rec_c)

        runs[f"w{width}"] = {
            "domain": [old.domain_lo, old.domain_hi],
            "run_A_old_rule_old_table": _snapshot(res_a),
            "run_B_changed_rule_same_table": _snapshot(res_b),
            "run_C_changed_rule_recompiled_table": _snapshot(res_c),
            "breakpoint_diff_A_to_B": _breakpoint_diff(rec_a, rec_b),
            "breakpoint_diff_B_to_C": _breakpoint_diff(rec_b, rec_c),
            "finding_transition_A_to_B": {
                "A_affected": res_a.summary()["affected_interval_count"],
                "B_affected": res_b.summary()["affected_interval_count"],
                "A_miss_lock_witnesses": [a.witness_min_abs for a in res_a.miss_lock],
                "B_miss_lock_witnesses": [a.witness_min_abs for a in res_b.miss_lock],
                "A_false_lock_witnesses": [a.witness_min_abs for a in res_a.false_lock],
                "B_false_lock_witnesses": [a.witness_min_abs for a in res_b.false_lock],
            },
        }

    doc = {
        "record_format": "cabin-rule-change-breakpoints/v1",
        "recorded_at": "deterministic fixture run (no wall-clock stamp; reproducible)",
        "single_rule_change": change,
        "semantic_change_leaf_count": len(changes),
        "ignored_metadata_fields": ["rule_id"],
        "interpretation": (
            "run B 是‘规则已改、旧编译表未重编’的防御性审计场景；"
            "breakpoint_diff_A_to_B 即单条规则变更后审计器实际处理断点的增删/移动。"
        ),
        "runs": runs,
    }

    RECORD_DIR.mkdir(parents=True, exist_ok=True)
    json_path = RECORD_DIR / "rule_change_breakpoints.json"
    json_path.write_text(json.dumps(doc, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    md_path = RECORD_DIR / "rule_change_breakpoints.md"
    md_path.write_text(render_markdown(doc), encoding="utf-8")
    doc["_json_path"] = str(json_path)
    doc["_md_path"] = str(md_path)
    return doc


def render_markdown(doc: Dict[str, Any]) -> str:
    ch = doc["single_rule_change"]
    lines = [
        "# 单条规则变更后的断点处理记录",
        "",
        f"- 唯一语义变更：`{ch['field']}` {ch['old']} → {ch['new']}"
        f"（语义变更叶子数 = {doc['semantic_change_leaf_count']}；`rule_id` 版本元数据已忽略）",
        "- 场景：规则参数变更后，编译区间表保持旧产物不变，审计器用新规格重新推导。",
        "",
    ]
    for tag, run in doc["runs"].items():
        d = run["breakpoint_diff_A_to_B"]
        t = run["finding_transition_A_to_B"]
        lines += [
            f"## 位宽 {tag[1:]} 位（域 `[{run['domain'][0]}, {run['domain'][1]}]`）",
            "",
            "### 变更后实际处理的断点（run B：新规则 × 旧表）",
            "",
            f"- 处理断点坐标：`{d['after_coordinates']}`",
            f"- 相对变更前新增：`{d['added']}`",
            f"- 不再处理/移除：`{d['removed']}`",
            f"- 保持不变：`{d['unchanged']}`",
        ]
        if d["moved_paired_by_kind"]:
            lines.append("- 按来源配对的移动断点：")
            for m in d["moved_paired_by_kind"]:
                lines.append(
                    f"  - `{m['kind']}`：{m['old_coordinate']} → {m['new_coordinate']}"
                )
        lines += [
            "",
            "### 受影响区间消长（A 旧规则旧表 → B 新规则旧表）",
            "",
            f"- 受影响区间数：{t['A_affected']} → {t['B_affected']}",
            f"- 漏锁最小见证：{t['A_miss_lock_witnesses']} → {t['B_miss_lock_witnesses']}",
            f"- 假锁最小见证：{t['A_false_lock_witnesses']} → {t['B_false_lock_witnesses']}",
            "",
            "### run B 分段（新规则规格 vs 旧表）",
            "",
            "| 段 | 区间 | 规格 | 表格 | 状态 |",
            "|---|---|---|---|---|",
        ]
        for seg in run["run_B_changed_rule_same_table"]["segments"]:
            iv = f"[{seg['interval'][0]}, {seg['interval'][1]}]"
            lines.append(f"| {seg['id']} | {iv} | {seg['spec']} | {seg['table']} | {seg['status']} |")
        c = run["run_C_changed_rule_recompiled_table"]
        lines += [
            "",
            f"### 重编译基线（run C）",
            "",
            f"- 新规则精确重编译后射线边界：`a_low={c['ray_edges']['a_low']}`, "
            f"`b_high={c['ray_edges']['b_high']}`；审计受影响区间数 = "
            f"{c['affected_summary']['miss_lock'] + c['affected_summary']['false_lock']}（应为 0）。",
            f"- 重编译后切点：`{c['cuts']}`",
            "",
            "> 注：阈值 4→5 后，新的高侧分界 x=14 恰好与旧严格比较缺陷编译器的起点 "
            "14 重合，旧表的 [10,13] 漏锁在本次变更后不再显现——这是边界重合导致的"
            "“缺陷被规则变更掩盖”，并非旧表变正确；run C 证明重编译表才与新规格一致。",
            "",
        ]
    return "\n".join(lines)


def main() -> int:
    doc = record_change()
    print(render_markdown(doc))
    print(f"\n[written] {doc['_json_path']}")
    print(f"[written] {doc['_md_path']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
