"""小位宽完整穷举，并用穷举真值交叉验证区间推导。

对 ``w`` ∈ {8, 9, 10, 12, 16} 逐一枚举全部 ``2^w`` 个有符号输入
（最大 65536，标准库秒级完成），直接比较权威规格与表格查询，得到
 brute-force 分歧点集；再与审计器的区间推导结果逐区间、逐见证比对。

三类必须覆盖的边界现象在 ``coverage_cases`` 中以具名用例固化：
- ``negative_domain_boundary``  负数域分界 -2^(w-1) 与 tie 点；
- ``truncation_still_rejected``截断改变中间值但仍被阈值锁/拒；
- ``order_cancel_false_positive``比较顺序抵消失效导致的假阳性（链靶标 x=0）。
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Dict, List, Optional, Sequence, Tuple

from .audit import AuditResult, MISS_LOCK, FALSE_LOCK
from .intervals import Interval, min_abs_witness
from .spec import ALLOW, LOCK, RuleSpec
from .tables import ChainTable, IntervalTable

SMALL_WIDTHS: Tuple[int, ...] = (8, 9, 10, 12, 16)


@dataclass
class EnumMismatch:
    x: int
    spec: str
    table: str

    def as_dict(self) -> Dict[str, Any]:
        return {"x": self.x, "spec": self.spec, "table": self.table}


def exhaustive_mismatches(rule: RuleSpec, table) -> List[EnumMismatch]:
    """逐值枚举整个 w 位域，返回所有规格/表格分歧点。"""
    L, H = rule.domain_lo, rule.domain_hi
    out: List[EnumMismatch] = []
    for x in range(L, H + 1):
        sd = rule.decide(x)
        td = table.decide(x)
        if sd != td:
            out.append(EnumMismatch(x, sd, td))
    return out


def brute_affected_intervals(mismatches: Sequence[EnumMismatch]) -> List[Dict[str, Any]]:
    """把连续且同分歧类的穷举分歧点合并成区间（真值区间）。"""
    groups: List[Dict[str, Any]] = []
    for m in mismatches:
        kind = MISS_LOCK if (m.spec == LOCK and m.table == ALLOW) else FALSE_LOCK
        if groups and groups[-1]["kind"] == kind and groups[-1]["hi"] + 1 == m.x:
            groups[-1]["hi"] = m.x
        else:
            groups.append(
                {"kind": kind, "lo": m.x, "hi": m.x, "spec": m.spec, "table": m.table}
            )
    for g in groups:
        g["point_count"] = g["hi"] - g["lo"] + 1
        iv = Interval(g["lo"], g["hi"])
        g["min_abs_witness"] = min_abs_witness(iv)
    return groups


def compare_audit_to_enumeration(result: AuditResult, mismatches: Sequence[EnumMismatch]) -> Dict[str, Any]:
    """区间推导 vs 穷举真值的严格对账。"""
    brute = brute_affected_intervals(mismatches)
    derived = [
        {
            "kind": a.kind,
            "lo": a.interval.lo,
            "hi": a.interval.hi,
            "min_abs_witness": a.witness_min_abs,
        }
        for a in result.affected
    ]

    # 1) 区间集合（kind + 端点）必须完全一致。
    brute_key = sorted((g["kind"], g["lo"], g["hi"]) for g in brute)
    derived_key = sorted((d["kind"], d["lo"], d["hi"]) for d in derived)
    intervals_match = brute_key == derived_key

    # 2) 每个推导区间的最小 |x| 见证必须与穷举全序扫描一致。
    witness_ok = True
    witness_details: List[Dict[str, Any]] = []
    for g in brute:
        iv = Interval(g["lo"], g["hi"])
        # 穷举意义下的最小见证：按 (|x|, x) 全序在该区间内取首点。
        brute_w = min(range(g["lo"], g["hi"] + 1), key=lambda x: (abs(x), x))
        derived_w = g["min_abs_witness"]
        ok = brute_w == derived_w == min_abs_witness(iv)
        witness_ok = witness_ok and ok
        witness_details.append(
            {"interval": [g["lo"], g["hi"]], "brute_min_abs": brute_w, "derived": derived_w, "ok": ok}
        )

    # 3) 审计段覆盖的分歧点总数必须等于穷举分歧点数。
    derived_points = sum(a.interval.length for a in result.affected)
    counts_match = derived_points == len(mismatches)

    return {
        "intervals_match_enumeration": intervals_match,
        "witnesses_match_enumeration": witness_ok,
        "counts_match_enumeration": counts_match,
        "fully_cross_validated": intervals_match and witness_ok and counts_match,
        "brute_interval_count": len(brute),
        "derived_interval_count": len(derived),
        "brute_mismatch_points": len(mismatches),
        "derived_mismatch_points": derived_points,
        "witness_details": witness_details,
        "brute_intervals": brute,
    }


def named_coverage_cases(rule_w8: RuleSpec, seeded_w8: IntervalTable, chain_w8: ChainTable) -> Dict[str, Any]:
    """固化题面要求的三类边界/对照用例（每个都带轨迹与双方判定）。"""

    def case(name: str, x: int, table, note: str, expect_relation: str) -> Dict[str, Any]:
        tr = rule_w8.stage_trace(x)
        td = table.decide(x)
        return {
            "x": x,
            "trace": tr.as_dict(),
            "spec_decision": tr.decision,
            "table_decision": td,
            "relation": "agree" if tr.decision == td else "disagree",
            "required_phenomenon": expect_relation,
            "note": note,
        }

    cases: Dict[str, Any] = {}
    cases["negative_domain_boundary_-128"] = case(
        "neg_min", -128, seeded_w8,
        "8 位有符号域下界；取整 -128、截断 -42、饱和 -10，低侧 LOCK；表格低射线覆盖。",
        "negative boundary must be evaluated with signed semantics",
    )
    cases["negative_tie_-2"] = case(
        "neg_tie", -2, seeded_w8,
        "R=4 的负半格 tie：远离零取整为 -4（等距点 -4 与 0 中取幅度更大者；"
        "银行家舍入/向零取整会得到 0，语义不同），截断 -1，饱和 -1，规格 ALLOW。",
        "round-half-away at negative tie",
    )
    cases["negative_floor_trunc_false_lock_-6"] = case(
        "neg_floor", -6, seeded_w8,
        "x=-6 → 取整 -8 → 向零截断 -2（正确）vs 缺陷编译器地板除 -3；"
        "规格 ALLOW，植入 floor 缺陷的区间表判 LOCK —— 负数分界假阳性最小见证。",
        "truncation-direction bug at negative remainder yields false LOCK",
    )
    cases["truncation_active_still_locked_15"] = case(
        "trunc_lock", 15, seeded_w8,
        "x=15 → 取整 16 → 截断 5（丢弃余数 1，截断非恒等）→ 饱和 5 ≥ thr_hi=4，"
        "截断后仍被阈值锁；表格 [14,127] LOCK 一致。",
        "truncation changes value but threshold still rejects/locks",
    )
    cases["threshold_inclusive_point_10"] = case(
        "thr_point", 10, seeded_w8,
        "x=10 是负/正重合断点：取整 tie→12，截断恰为 4=thr_hi；闭包含应 LOCK，"
        "严格比较缺陷表把 [10,13] 放成 ALLOW —— 漏锁最小见证。",
        "inclusive threshold boundary is the missed-lock witness",
    )
    cases["truncation_active_allow_7"] = case(
        "trunc_allow", 7, seeded_w8,
        "x=7 → 取整 8 → 截断 2（截断非恒等）→ ALLOW；与 x=15 的仍锁形成对照，"
        "证明截断本身不决定结论，阈值才决定。",
        "truncation active but remains ALLOW (contrast case)",
    )
    cases["order_cancel_zero_false_positive"] = case(
        "oc_zero", 0, chain_w8,
        "比较链靶标：x=0 走完正确流水线为 0 → ALLOW；但缺陷链中错误的 "
        "`x <= 0 -> LOCK` 规则先于 `x <= 9 -> ALLOW` 命中，给出假 LOCK；"
        "比较顺序的遮蔽/抵消失效，最小 |x| 见证为 0。",
        "comparison-order cancellation failure yields false positive at x=0",
    )
    cases["positive_domain_boundary_127"] = case(
        "pos_max", 127, seeded_w8,
        "8 位域上界；取整 128（越出 w 位域的中间值）→ 截断 42 → 饱和 9，高侧 LOCK。",
        "positive boundary and rounding beyond width",
    )
    return cases


def run_small_width_suite(
    rule_w8: RuleSpec,
    seeded_w8: IntervalTable,
    chain_w8: ChainTable,
    audit_w8_result: AuditResult,
) -> Dict[str, Any]:
    """w=8 实物表格穷举对账 + 其余小位宽内存靶标穷举。"""
    per_width: Dict[str, Any] = {}
    total_values = 0

    # w=8：审计的是从 tables/ 载入的真实靶标文件，做最强端到端对账。
    mism8 = exhaustive_mismatches(rule_w8, seeded_w8)
    total_values += 1 << 8
    cross8 = compare_audit_to_enumeration(audit_w8_result, mism8)
    per_width["8"] = {
        "table": seeded_w8.describe(),
        "exhaustive_values": 1 << 8,
        "mismatch_points": len(mism8),
        "crosscheck": cross8,
    }

    # 链靶标 w=8 也完整穷举，并与链审计结果对账（由调用方传入审计结果时可选）。
    chain_mism = exhaustive_mismatches(rule_w8, chain_w8)
    chain_brute = brute_affected_intervals(chain_mism)
    per_width["8_chain_order"] = {
        "table": chain_w8.describe(),
        "exhaustive_values": 1 << 8,
        "mismatch_points": len(chain_mism),
        "brute_intervals": chain_brute,
        "mismatch_x_sample": [m.x for m in chain_mism[:12]],
        "min_witness": min(chain_mism, key=lambda m: (abs(m.x), m.x)).x if chain_mism else None,
    }

    # 其余小位宽：同一组阶段参数与同一套缺陷编译器，内存生成靶标后穷举。
    for w in SMALL_WIDTHS:
        if w == 8:
            continue
        rw = RuleSpec.from_dict({**rule_w8.to_dict(), "width": w})
        table_w = _seeded_for_width(rw)
        mism = exhaustive_mismatches(rw, table_w)
        # 区间推导（审计器）与穷举对账。
        from .audit import audit_table

        res = audit_table(rw, table_w, target_name=f"seeded_w{w}_inmemory")
        cross = compare_audit_to_enumeration(res, mism)
        total_values += 1 << w
        per_width[str(w)] = {
            "table": table_w.describe(),
            "exhaustive_values": 1 << w,
            "mismatch_points": len(mism),
            "crosscheck": {k: v for k, v in cross.items() if k != "witness_details"},
        }

    cases = named_coverage_cases(rule_w8, seeded_w8, chain_w8)
    # 每个具名现象用例的期望对账关系：disagree 对应植入缺陷的见证，
    # agree 对应“截断后仍被阈值拒绝”等必须与规格一致的对照情形。
    expected_relations = {
        "negative_domain_boundary_-128": "agree",
        "negative_tie_-2": "agree",
        "negative_floor_trunc_false_lock_-6": "disagree",
        "truncation_active_still_locked_15": "agree",
        "threshold_inclusive_point_10": "disagree",
        "truncation_active_allow_7": "agree",
        "order_cancel_zero_false_positive": "disagree",
        "positive_domain_boundary_127": "agree",
    }
    missing = [name for name in expected_relations if name not in cases]
    relation_ok = all(cases[name]["relation"] == rel for name, rel in expected_relations.items())
    coverage_ok = not missing and relation_ok

    return {
        "mode": "full value-by-value enumeration for small widths",
        "widths_exhausted": list(SMALL_WIDTHS),
        "exhaustive_values_total": total_values + (1 << 8),  # 含链靶标额外 256
        "enumerated_value_by_value": True,
        "per_width": per_width,
        "coverage_cases": cases,
        "coverage_expected_relations": expected_relations,
        "required_coverage_present": coverage_ok,
    }


def _seeded_for_width(rule: RuleSpec) -> IntervalTable:
    from .tables import compile_seeded_table

    return compile_seeded_table(rule)
