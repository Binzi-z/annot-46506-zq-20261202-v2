"""端到端编排：生成夹具 → 审计三张靶标 → 穷举/采样交叉验证 →
产出分段证明与报告 → 用独立小解释器复算全部证明 → 写变更断点记录。

所有产物落在仓库根的 ``artifacts/`` 与 ``recordings/``（二者在
.gitignore 中，属于本任务的运行输出目录）；规则与表格夹具在
``rules/`` 与 ``tables/``，是可复现的输入材料。
"""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any, Dict, List

from .audit import audit_table
from .change_log import record_change
from .enumerate import run_small_width_suite
from .proof import build_proof_doc, render_proof_markdown, write_proof_json
from .replay import replay_document
from .sample32 import run_w32_sample_check
from .spec import RuleSpec
from .tables import build_fixture_files, load_table

ROOT = Path(__file__).resolve().parent.parent
ARTIFACTS = ROOT / "artifacts"
RECORDINGS = ROOT / "recordings"


def _write_json(path: Path, obj: Any) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(obj, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    return path


def run_all(root: Path | str = ROOT) -> Dict[str, Any]:
    root = Path(root)
    artifacts = root / "artifacts"
    recordings = root / "recordings"
    artifacts.mkdir(parents=True, exist_ok=True)
    recordings.mkdir(parents=True, exist_ok=True)

    outputs: List[str] = []
    checks: List[Dict[str, Any]] = []

    # 0) 确定性生成/刷新规则与表格夹具。
    fixture_paths = build_fixture_files(root)
    outputs.extend(str(p.relative_to(root)) for p in fixture_paths.values())

    rule_v1_data = json.loads((root / "rules" / "rule_v1.json").read_text(encoding="utf-8"))
    rule_w8 = RuleSpec.from_dict(rule_v1_data)
    rule_w32 = RuleSpec.from_dict({**rule_v1_data, "width": 32})

    seeded_w8 = load_table(root / "tables" / "table_seeded_w8.json")
    correct_w8 = load_table(root / "tables" / "table_correct_w8.json")
    seeded_w32 = load_table(root / "tables" / "table_seeded_w32.json")
    correct_w32 = load_table(root / "tables" / "table_correct_w32.json")
    chain_w8 = load_table(root / "tables" / "chain_order_cancel_w8.json")

    # 1) 审计主靶标（w8 植入双缺陷区间表）。
    res_w8 = audit_table(rule_w8, seeded_w8, target_name="tables/table_seeded_w8.json")
    # 对照：正确编译表必须干净。
    res_correct_w8 = audit_table(rule_w8, correct_w8, target_name="tables/table_correct_w8.json")
    # 32 位靶标（区间推导，不枚举）。
    res_w32 = audit_table(rule_w32, seeded_w32, target_name="tables/table_seeded_w32.json")
    res_correct_w32 = audit_table(rule_w32, correct_w32, target_name="tables/table_correct_w32.json")
    # 比较链顺序缺陷靶标。
    res_chain = audit_table(rule_w8, chain_w8, target_name="tables/chain_order_cancel_w8.json")

    checks.append({"check": "correct_table_w8_clean", "ok": res_correct_w8.is_clean()})
    checks.append({"check": "correct_table_w32_clean", "ok": res_correct_w32.is_clean()})
    checks.append({
        "check": "seeded_w8_finds_miss_lock_10_13",
        "ok": any(a.kind == "MISS_LOCK" and a.interval.as_pair() == (10, 13) for a in res_w8.affected),
    })
    checks.append({
        "check": "seeded_w8_finds_false_lock_-9_-6",
        "ok": any(a.kind == "FALSE_LOCK" and a.interval.as_pair() == (-9, -6) for a in res_w8.affected),
    })
    checks.append({
        "check": "chain_finds_order_cancel_-9_0_witness_0",
        "ok": any(a.kind == "FALSE_LOCK" and a.interval.as_pair() == (-9, 0)
                  and a.witness_min_abs == 0 for a in res_chain.affected),
    })
    checks.append({
        "check": "seeded_w32_same_inner_defects",
        "ok": any(a.kind == "MISS_LOCK" and a.interval.as_pair() == (10, 13) for a in res_w32.affected)
        and any(a.kind == "FALSE_LOCK" and a.interval.as_pair() == (-9, -6) for a in res_w32.affected),
    })

    # 2) 小位宽完整穷举 + 区间推导交叉验证。
    enum_suite = run_small_width_suite(rule_w8, seeded_w8, chain_w8, res_w8)
    _write_json(artifacts / "enumeration_small_widths.json", enum_suite)
    outputs.append("artifacts/enumeration_small_widths.json")
    w8_cross = enum_suite["per_width"]["8"]["crosscheck"]
    checks.append({"check": "exhaustive_w8_matches_interval_derivation",
                   "ok": w8_cross["fully_cross_validated"]})
    checks.append({"check": "required_coverage_cases_present",
                   "ok": enum_suite["required_coverage_present"]})
    for w, info in enum_suite["per_width"].items():
        if w.endswith("chain_order"):
            continue
        cc = info.get("crosscheck", {})
        checks.append({"check": f"exhaustive_w{w}_cross_validated",
                       "ok": cc.get("fully_cross_validated", False)})

    chain_enum = enum_suite["per_width"]["8_chain_order"]
    checks.append({
        "check": "chain_exhaustive_min_witness_is_0",
        "ok": chain_enum["min_witness"] == 0 and chain_enum["mismatch_points"] == 10,
    })

    # 3) 32 位样本测试（不逐值枚举）。
    sample32 = run_w32_sample_check(rule_w32, seeded_w32, res_w32)
    _write_json(artifacts / "sample_w32.json", sample32)
    outputs.append("artifacts/sample_w32.json")
    checks.append({"check": "w32_samples_consistent_with_partition",
                   "ok": sample32["all_samples_consistent_with_partition"]})

    # 4) 分段证明文档（内嵌交叉验证摘要）。
    proof_w8 = build_proof_doc(
        res_w8,
        rule_source="rules/rule_v1.json",
        table_source="tables/table_seeded_w8.json",
        crosscheck={
            "mode": enum_suite["mode"],
            "widths_exhausted": enum_suite["widths_exhausted"],
            "exhaustive_values_total": enum_suite["exhaustive_values_total"],
            "enumerated_value_by_value": True,
            "w8_cross_validation": {k: v for k, v in w8_cross.items() if k != "witness_details"},
            "required_coverage_present": enum_suite["required_coverage_present"],
            "coverage_cases": enum_suite["coverage_cases"],
        },
    )
    p_w8 = write_proof_json(proof_w8, artifacts / "proof_w8.json")
    (artifacts / "proof_w8.md").write_text(render_proof_markdown(proof_w8), encoding="utf-8")
    outputs.extend(["artifacts/proof_w8.json", "artifacts/proof_w8.md"])

    proof_chain = build_proof_doc(
        res_chain,
        rule_source="rules/rule_v1.json",
        table_source="tables/chain_order_cancel_w8.json",
        crosscheck={
            "mode": "full enumeration of w=8 chain table",
            "enumerated_value_by_value": True,
            "chain_mismatch_points": chain_enum["mismatch_points"],
            "chain_brute_intervals": chain_enum["brute_intervals"],
            "chain_min_witness": chain_enum["min_witness"],
        },
    )
    write_proof_json(proof_chain, artifacts / "proof_chain_w8.json")
    (artifacts / "proof_chain_w8.md").write_text(render_proof_markdown(proof_chain), encoding="utf-8")
    outputs.extend(["artifacts/proof_chain_w8.json", "artifacts/proof_chain_w8.md"])

    proof_w32 = build_proof_doc(
        res_w32,
        rule_source="rules/rule_v1.json (width=32)",
        table_source="tables/table_seeded_w32.json",
        crosscheck={
            "mode": sample32["mode"],
            "width": 32,
            "domain_size": sample32["domain_size"],
            "enumerated_value_by_value": False,
            "samples_evaluated": sample32["samples_evaluated"],
            "category_counts": sample32["category_counts"],
            "all_samples_consistent_with_partition": sample32["all_samples_consistent_with_partition"],
        },
    )
    write_proof_json(proof_w32, artifacts / "proof_w32.json")
    (artifacts / "proof_w32.md").write_text(render_proof_markdown(proof_w32), encoding="utf-8")
    outputs.extend(["artifacts/proof_w32.json", "artifacts/proof_w32.md"])

    # 5) 独立小解释器复算三份证明。
    replay_results: Dict[str, Any] = {}
    all_replay_ok = True
    for name, doc, path in (
        ("proof_w8", proof_w8, p_w8),
        ("proof_chain_w8", proof_chain, artifacts / "proof_chain_w8.json"),
        ("proof_w32", proof_w32, artifacts / "proof_w32.json"),
    ):
        rep = replay_document(doc, proof_path=str(path))
        replay_results[name] = {
            "path": str(path.relative_to(root)),
            "ok": rep.ok,
            "segments": rep.segments,
            "assertions": rep.assertions,
            "witness_checks": rep.witness_checks,
            "coverage_ok": rep.coverage_ok,
            "failures": rep.failures,
        }
        all_replay_ok = all_replay_ok and rep.ok
    checks.append({"check": "replay_all_proofs", "ok": all_replay_ok})

    # 6) 单条规则变更断点记录（写 recordings/）。
    change_doc = record_change(root)
    outputs.extend(["recordings/rule_change_breakpoints.json", "recordings/rule_change_breakpoints.md"])
    change_ok = (
        change_doc["semantic_change_leaf_count"] == 1
        and change_doc["runs"]["w32"]["breakpoint_diff_A_to_B"]["removed"] == [10]
        and any(m["old_coordinate"] == 10 and m["new_coordinate"] == 14
                for m in change_doc["runs"]["w32"]["breakpoint_diff_A_to_B"]["moved_paired_by_kind"])
    )
    checks.append({"check": "rule_change_breakpoint_record", "ok": change_ok})

    # 7) 汇总审计报告与清单。
    report = {
        "report_format": "cabin-audit-run-report/v1",
        "python": sys.version.split()[0],
        "platform": sys.platform,
        "root": str(root),
        "targets": {
            "seeded_w8": res_w8.as_dict(),
            "correct_w8": res_correct_w8.as_dict(),
            "seeded_w32": res_w32.as_dict(),
            "correct_w32": res_correct_w32.as_dict(),
            "chain_order_cancel_w8": res_chain.as_dict(),
        },
        "enumeration_summary": {
            k: v for k, v in enum_suite.items() if k != "coverage_cases"
        },
        "coverage_cases": enum_suite["coverage_cases"],
        "sample_w32": sample32,
        "replay": replay_results,
        "rule_change": {
            "json": "recordings/rule_change_breakpoints.json",
            "md": "recordings/rule_change_breakpoints.md",
            "single_change": change_doc["single_rule_change"],
        },
        "checks": checks,
        "all_checks_ok": all(c["ok"] for c in checks),
        "outputs": outputs,
    }
    _write_json(artifacts / "audit_report.json", report)
    outputs.append("artifacts/audit_report.json")

    manifest = {
        "all_checks_ok": report["all_checks_ok"],
        "checks": checks,
        "key_findings": {
            "seeded_w8_affected": [a.as_dict() for a in res_w8.affected],
            "chain_w8_affected": [a.as_dict() for a in res_chain.affected],
            "seeded_w32_affected_summary": res_w32.summary(),
        },
        "artifacts": sorted(set(outputs)),
        "replay": replay_results,
    }
    _write_json(artifacts / "run_manifest.json", manifest)
    outputs.append("artifacts/run_manifest.json")

    return report


def print_console_summary(report: Dict[str, Any]) -> None:
    s8 = report["targets"]["seeded_w8"]["summary"]
    sc = report["targets"]["chain_order_cancel_w8"]["summary"]
    s32 = report["targets"]["seeded_w32"]["summary"]
    print("=" * 72)
    print("虚拟舱隔离规则 · 防御性审计完成")
    print("=" * 72)
    print(f"[w8  区间表靶标] 段数={s8['segment_count']}  "
          f"漏锁区间={s8['miss_lock_intervals']}(点 {s8['miss_lock_points']})  "
          f"假锁区间={s8['false_lock_intervals']}(点 {s8['false_lock_points']})")
    for a in report["targets"]["seeded_w8"]["affected"]:
        w = a["minimal_witness"]
        print(f"    - {a['kind']} 区间[{a['interval'][0]}, {a['interval'][1]}] "
              f"最小见证 x={w['x']}  轨迹={w['trace']['rounded']}->{w['trace']['truncated']}->{w['trace']['saturated']}")
    print(f"[w8  比较链靶标] 假锁区间={sc['false_lock_intervals']}，"
          f"最小见证 x={report['targets']['chain_order_cancel_w8']['affected'][0]['minimal_witness']['x']}")
    print(f"[w32 区间表靶标] 切点={s32['cut_count']} 段数={s32['segment_count']} "
          f"漏锁点={s32['miss_lock_points']} 假锁点={s32['false_lock_points']}（未逐值枚举，"
          f"样本 {report['sample_w32']['samples_evaluated']} 个全部与分区一致）")
    print(f"[穷举] 小位宽 {report['enumeration_summary']['widths_exhausted']} 共 "
          f"{report['enumeration_summary']['exhaustive_values_total']} 个输入（含链），"
          f"区间推导与穷举完全对账: "
          f"{report['enumeration_summary']['per_width']['8']['crosscheck']['fully_cross_validated']}")
    print("[复算] 三份证明的小解释器结果：")
    for name, r in report["replay"].items():
        print(f"    - {name}: ok={r['ok']} segments={r['segments']} assertions={r['assertions']}")
    print("[变更] 单条规则变更 thr_hi 4->5 的断点记录: recordings/rule_change_breakpoints.md")
    print("[检查]")
    for c in report["checks"]:
        print(f"    [{'PASS' if c['ok'] else 'FAIL'}] {c['check']}")
    print("=" * 72)
    print(f"总体: {'ALL CHECKS PASSED' if report['all_checks_ok'] else 'CHECKS FAILED'}")
    print("产物目录: artifacts/ 与 recordings/")
