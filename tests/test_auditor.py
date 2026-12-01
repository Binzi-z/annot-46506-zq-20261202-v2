"""防御性审计器的测试套件（Windows Python 标准库 + unittest）。

运行（仓库根目录）：
    python -m unittest discover -s tests -v

覆盖：
- 逐阶段精确语义（负数 tie、向零截断、饱和、闭包含阈值、8/32 位域边界）；
- 区间/二分/最小见证几何；
- 三张合成靶标的受影响区间与最小见证（w8 区间表、w32 区间表、比较链）；
- 小位宽 8/9/10/12/16 完整穷举与区间推导的严格对账，及三类规定现象；
- 32 位采样分区一致性；
- 分段证明 + 独立小解释器复算（含篡改证明必须被拒绝）；
- 单条规则变更断点记录；
- 审计器对任意表格的防御性（全 ALLOW 灾难表、畸形表、位宽不符）。
"""

from __future__ import annotations

import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from auditor.audit import audit_table, MISS_LOCK, FALSE_LOCK, BreakpointRecorder
from auditor.enumerate import (
    exhaustive_mismatches,
    run_small_width_suite,
)
from auditor.intervals import (
    Interval,
    find_first_true,
    find_last_true,
    min_abs_witness,
    merge_closed,
)
from auditor.proof import build_proof_doc
from auditor.replay import replay_document, replay_file
from auditor.sample32 import run_w32_sample_check
from auditor.spec import (
    ALLOW,
    LOCK,
    RuleSpec,
    domain_bounds,
    round_away_to_multiple,
    trunc_toward_zero,
)
from auditor.tables import (
    ChainRule,
    ChainTable,
    IntervalTable,
    TableRow,
    compile_correct_table,
    compile_order_cancel_chain,
    compile_seeded_table,
    load_table,
)


def rule_w8() -> RuleSpec:
    return RuleSpec(width=8)


def rule_w32() -> RuleSpec:
    return RuleSpec(width=32)


class TestStageSemantics(unittest.TestCase):
    def test_domain_bounds(self):
        self.assertEqual(domain_bounds(8), (-128, 127))
        self.assertEqual(domain_bounds(16), (-32768, 32767))
        self.assertEqual(domain_bounds(32), (-(1 << 31), (1 << 31) - 1))
        for bad in (7, 33, 0, -8):
            with self.assertRaises(ValueError):
                domain_bounds(bad)

    def test_round_away_negative_ties(self):
        # R=4：半格 tie 远离零 —— 题面要求的负数分界语义。
        self.assertEqual(round_away_to_multiple(2, 4), 4)
        self.assertEqual(round_away_to_multiple(-2, 4), -4)
        self.assertEqual(round_away_to_multiple(6, 4), 8)
        self.assertEqual(round_away_to_multiple(-6, 4), -8)
        self.assertEqual(round_away_to_multiple(-1, 4), 0)
        self.assertEqual(round_away_to_multiple(1, 4), 0)
        self.assertEqual(round_away_to_multiple(0, 4), 0)
        # 取整可越过 w 位域上界（127 -> 128），由后续阶段处理。
        self.assertEqual(round_away_to_multiple(127, 4), 128)
        self.assertEqual(round_away_to_multiple(-128, 4), -128)

    def test_trunc_toward_zero_differs_from_floor(self):
        self.assertEqual(trunc_toward_zero(12, 3), 4)
        self.assertEqual(trunc_toward_zero(16, 3), 5)   # 丢弃余数 1
        self.assertEqual(trunc_toward_zero(-8, 3), -2)  # 向零：-2，不是 floor -3
        self.assertEqual(trunc_toward_zero(-4, 3), -1)
        self.assertEqual(trunc_toward_zero(-12, 3), -4)
        self.assertEqual(trunc_toward_zero(-20, 3), -6)

    def test_spec_decisions_at_boundaries(self):
        r = rule_w8()
        # 高阈值闭包含：s=4 必须 LOCK（x=10..13 映射到 s=4）。
        for x in (10, 11, 12, 13):
            self.assertEqual(r.decide(x), LOCK, f"x={x} 应锁")
        self.assertEqual(r.decide(9), ALLOW)
        self.assertEqual(r.decide(14), LOCK)  # s=5
        # 低侧射线与负数分界。
        self.assertEqual(r.decide(-10), LOCK)   # s=-4
        self.assertEqual(r.decide(-128), LOCK)  # 饱和 -10
        self.assertEqual(r.decide(-127), LOCK)
        self.assertEqual(r.decide(-9), ALLOW)   # 正确截断 s=-2
        self.assertEqual(r.decide(-6), ALLOW)   # 正确截断 s=-2
        self.assertEqual(r.decide(-2), ALLOW)   # tie -> -4 -> trunc -1
        self.assertEqual(r.decide(0), ALLOW)
        self.assertEqual(r.decide(127), LOCK)

    def test_rule_validation(self):
        with self.assertRaises(ValueError):
            RuleSpec(width=8, thr_lo=100, thr_hi=4)  # 阈值顺序/越饱和域
        with self.assertRaises(ValueError):
            RuleSpec(width=8, round_tie="bankers")


class TestIntervalPrimitives(unittest.TestCase):
    def test_merge(self):
        self.assertEqual(merge_closed([(10, 13), (-9, -6), (-128, -6)]),
                         [(-128, -6), (10, 13)])  # 相邻/重叠合并
        self.assertEqual(merge_closed([(0, 0), (1, 2)]), [(0, 2)])  # 相邻

    def test_monotone_binary_search(self):
        pred = lambda x: x >= 10  # 真后缀
        self.assertEqual(find_first_true(-128, 127, pred), 10)
        self.assertIsNone(find_first_true(0, 5, pred))
        pred_low = lambda x: x <= -10  # 真前缀
        self.assertEqual(find_last_true(-128, 127, pred_low), -10)
        self.assertIsNone(find_last_true(0, 10, pred_low))
        self.assertEqual(find_last_true(-128, 127, lambda x: True), 127)

    def test_min_abs_witness(self):
        self.assertEqual(min_abs_witness(Interval(-9, -6)), -6)
        self.assertEqual(min_abs_witness(Interval(10, 13)), 10)
        self.assertEqual(min_abs_witness(Interval(-3, 5)), 0)
        self.assertEqual(min_abs_witness(Interval(-128, -10)), -10)


class TestSeededIntervalTableAudit(unittest.TestCase):
    def setUp(self):
        self.rule = rule_w8()
        self.table = compile_seeded_table(self.rule)
        self.result = audit_table(self.rule, self.table, "seeded_w8")

    def test_table_fixture_shape(self):
        pairs = [(r.lo, r.hi, r.decision) for r in self.table.rows]
        self.assertEqual(pairs, [(-128, -6, LOCK), (-5, 13, ALLOW), (14, 127, LOCK)])
        self.assertEqual(self.table.metadata["buggy_ray_edges"], {"a_low": -6, "b_high": 14})

    def test_exact_partition_segments(self):
        self.assertEqual(self.result.cuts, [-128, -9, -5, 10, 14, 128])
        self.assertEqual(len(self.result.segments), 5)
        statuses = [(s.interval.as_pair(), s.status) for s in self.result.segments]
        self.assertEqual(
            statuses,
            [
                ((-128, -10), "MATCH"),
                ((-9, -6), FALSE_LOCK),
                ((-5, 9), "MATCH"),
                ((10, 13), MISS_LOCK),
                ((14, 127), "MATCH"),
            ],
        )

    def test_affected_intervals_and_minimal_witnesses(self):
        self.assertEqual(len(self.result.affected), 2)
        by_kind = {a.kind: a for a in self.result.affected}
        miss = by_kind[MISS_LOCK]
        false = by_kind[FALSE_LOCK]
        self.assertEqual(miss.interval.as_pair(), (10, 13))
        self.assertEqual(miss.witness_min_abs, 10)
        self.assertEqual(miss.witness_trace.rounded, 12)
        self.assertEqual(miss.witness_trace.truncated, 4)
        self.assertEqual(miss.witness_trace.saturated, 4)
        self.assertEqual(miss.witness_trace.decision, LOCK)
        self.assertEqual(false.interval.as_pair(), (-9, -6))
        self.assertEqual(false.witness_min_abs, -6)
        self.assertEqual(false.witness_trace.rounded, -8)
        self.assertEqual(false.witness_trace.truncated, -2)  # 正确向零截断
        self.assertEqual(false.witness_trace.decision, ALLOW)
        # 安全关键：漏锁点总数 = 4，且审计器明确报告 not clean。
        self.assertFalse(self.result.is_clean())
        self.assertEqual(self.result.affected_point_count(MISS_LOCK), 4)
        self.assertEqual(self.result.affected_point_count(FALSE_LOCK), 4)

    def test_correct_table_is_clean(self):
        clean = compile_correct_table(self.rule)
        res = audit_table(self.rule, clean, "correct_w8")
        self.assertTrue(res.is_clean())
        self.assertEqual(res.a_low, -10)
        self.assertEqual(res.b_high, 10)
        # 正确表逐值穷举也应零分歧。
        self.assertEqual(exhaustive_mismatches(self.rule, clean), [])


class TestW32IntervalAudit(unittest.TestCase):
    def test_w32_partition_and_defects_without_enumeration(self):
        r32 = rule_w32()
        t32 = compile_seeded_table(r32)
        res = audit_table(r32, t32, "seeded_w32")
        L, H = r32.domain_lo, r32.domain_hi
        self.assertEqual((L, H), (-(1 << 31), (1 << 31) - 1))
        self.assertEqual(res.cuts, [L, -9, -5, 10, 14, H + 1])
        self.assertEqual(len(res.segments), 5)
        kinds = {(a.kind, a.interval.as_pair(), a.witness_min_abs) for a in res.affected}
        self.assertIn((MISS_LOCK, (10, 13), 10), kinds)
        self.assertIn((FALSE_LOCK, (-9, -6), -6), kinds)
        # 巨大外侧射线段的锚点求值正确（极端值不溢出、不枚举）。
        self.assertEqual(res.segments[0].probe, L)
        self.assertEqual(res.segments[-1].interval.hi, H)
        self.assertEqual(r32.decide(L), LOCK)
        self.assertEqual(r32.decide(H), LOCK)

    def test_w32_sample_check(self):
        r32 = rule_w32()
        t32 = compile_seeded_table(r32)
        res = audit_table(r32, t32, "seeded_w32")
        report = run_w32_sample_check(r32, t32, res, n_random=500)
        self.assertFalse(report["enumerated_value_by_value"])
        self.assertEqual(report["domain_size"], 1 << 32)
        self.assertTrue(report["all_samples_consistent_with_partition"])
        self.assertGreaterEqual(report["samples_evaluated"], 500 + 30)
        witnesses = {row["x"]: row for row in report["known_defect_witnesses"]}
        self.assertTrue(witnesses[10]["disagree"])
        self.assertTrue(witnesses[-6]["disagree"])


class TestComparisonChainOrderCancel(unittest.TestCase):
    def setUp(self):
        self.rule = rule_w8()
        self.chain = compile_order_cancel_chain(self.rule)
        self.result = audit_table(self.rule, self.chain, "chain_oc_w8")

    def test_chain_shape_and_query(self):
        self.assertIsInstance(self.chain, ChainTable)
        self.assertEqual(self.chain.decide(0), LOCK)   # 错误守卫先命中
        self.assertEqual(self.chain.decide(-1), LOCK)
        self.assertEqual(self.chain.decide(-9), LOCK)
        self.assertEqual(self.chain.decide(-10), LOCK)  # 正确低射线
        self.assertEqual(self.chain.decide(1), ALLOW)
        self.assertEqual(self.chain.decide(9), ALLOW)
        self.assertEqual(self.chain.decide(10), LOCK)

    def test_audit_finds_order_cancel_interval_with_zero_witness(self):
        self.assertEqual(len(self.result.affected), 1)
        a = self.result.affected[0]
        self.assertEqual(a.kind, FALSE_LOCK)
        self.assertEqual(a.interval.as_pair(), (-9, 0))
        self.assertEqual(a.witness_min_abs, 0)  # 最小见证就是 0
        self.assertEqual(self.rule.decide(0), ALLOW)

    def test_hand_written_chain_order_swap_matters(self):
        # 同一组规则、不同首匹配顺序：把 ALLOW 守卫放到错误 LOCK 守卫之前，
        # 错误守卫被遮蔽（顺序“抵消”），x=0 恢复为 ALLOW。
        good_order = ChainTable(8, [
            ChainRule("low", "<=", -10, LOCK),
            ChainRule("allow_mid", "<=", 9, ALLOW),
            ChainRule("high", ">=", 10, LOCK),
            ChainRule("bad_guard", "<=", 0, LOCK),  # 放在 ALLOW 之后 -> 不可达/被遮蔽
        ])
        self.assertEqual(good_order.decide(0), ALLOW)
        self.assertEqual(good_order.decide(-5), ALLOW)
        bad_order = self.chain
        self.assertEqual(bad_order.decide(0), LOCK)


class TestExhaustiveCrossValidation(unittest.TestCase):
    def test_small_width_suite_full(self):
        r8 = rule_w8()
        seeded = compile_seeded_table(r8)
        chain = compile_order_cancel_chain(r8)
        res8 = audit_table(r8, seeded, "seeded_w8")
        suite = run_small_width_suite(r8, seeded, chain, res8)

        self.assertTrue(suite["enumerated_value_by_value"])
        self.assertEqual(suite["widths_exhausted"], [8, 9, 10, 12, 16])
        # 71424 个区间表输入 + 256 个链输入。
        self.assertEqual(suite["exhaustive_values_total"], 71680)

        w8 = suite["per_width"]["8"]["crosscheck"]
        self.assertTrue(w8["intervals_match_enumeration"])
        self.assertTrue(w8["witnesses_match_enumeration"])
        self.assertTrue(w8["counts_match_enumeration"])
        self.assertTrue(w8["fully_cross_validated"])

        for w in (9, 10, 12, 16):
            cc = suite["per_width"][str(w)]["crosscheck"]
            self.assertTrue(cc["fully_cross_validated"], f"w={w} 对账失败")

        chain_info = suite["per_width"]["8_chain_order"]
        self.assertEqual(chain_info["mismatch_points"], 10)  # [-9,0] 共 10 点
        self.assertEqual(chain_info["min_witness"], 0)
        self.assertTrue(suite["required_coverage_present"])

        cases = suite["coverage_cases"]
        # 三类规定现象的具名断言。
        self.assertEqual(cases["negative_floor_trunc_false_lock_-6"]["relation"], "disagree")
        self.assertEqual(cases["negative_floor_trunc_false_lock_-6"]["trace"]["truncated"], -2)
        lock_case = cases["truncation_active_still_locked_15"]
        self.assertEqual(lock_case["trace"]["rounded"], 16)
        self.assertEqual(lock_case["trace"]["truncated"], 5)  # 截断非恒等
        self.assertEqual(lock_case["trace"]["decision"], LOCK)  # 截断后仍被阈值锁
        self.assertEqual(lock_case["relation"], "agree")
        oc = cases["order_cancel_zero_false_positive"]
        self.assertEqual(oc["x"], 0)
        self.assertEqual(oc["spec_decision"], ALLOW)
        self.assertEqual(oc["table_decision"], LOCK)
        self.assertEqual(oc["relation"], "disagree")
        # 负数域极端分界。
        self.assertEqual(cases["negative_domain_boundary_-128"]["trace"]["saturated"], -10)
        self.assertEqual(cases["positive_domain_boundary_127"]["trace"]["rounded"], 128)


class TestProofAndInterpreter(unittest.TestCase):
    def _proof(self, table=None, rule=None):
        rule = rule or rule_w8()
        table = table or compile_seeded_table(rule)
        res = audit_table(rule, table, "t")
        return build_proof_doc(res), res

    def test_proof_replays_ok_w8(self):
        doc, _ = self._proof()
        rep = replay_document(doc)
        self.assertTrue(rep.ok, msg="\n".join(rep.failures))
        self.assertEqual(rep.segments, 5)
        self.assertGreater(rep.assertions, 50)
        self.assertEqual(rep.witness_checks, 2)
        self.assertTrue(rep.coverage_ok)

    def test_chain_proof_replays_ok(self):
        doc, _ = self._proof(compile_order_cancel_chain(rule_w8()))
        rep = replay_document(doc)
        self.assertTrue(rep.ok, msg="\n".join(rep.failures))
        self.assertEqual(rep.segments, 8)

    def test_w32_proof_replays_ok(self):
        doc, _ = self._proof(compile_seeded_table(rule_w32()), rule=rule_w32())
        rep = replay_document(doc)
        self.assertTrue(rep.ok, msg="\n".join(rep.failures))
        self.assertEqual(rep.segments, 5)

    def test_tampered_proof_is_rejected(self):
        doc, _ = self._proof()
        # 篡改第一段的期望轨迹决策（探针 -128 实际必为 LOCK）。
        doc["segments"][0]["expected_trace"]["decision"] = ALLOW
        rep = replay_document(doc)
        self.assertFalse(rep.ok)
        self.assertTrue(any("轨迹字段 decision" in f for f in rep.failures))

    def test_tampered_coverage_is_rejected(self):
        doc, _ = self._proof()
        doc["coverage"]["segment_intervals"][1][0] += 1  # 制造缺口
        rep = replay_document(doc)
        self.assertFalse(rep.coverage_ok)

    def test_replay_generated_artifacts_if_present(self):
        for name in ("proof_w8.json", "proof_chain_w8.json", "proof_w32.json"):
            p = ROOT / "artifacts" / name
            if p.exists():
                rep = replay_file(p)
                self.assertTrue(rep.ok, msg=f"{name}: {rep.failures}")


class TestDefensiveAuditorGeneral(unittest.TestCase):
    def test_all_allow_catastrophe_table_yields_both_lock_rays(self):
        r = rule_w8()
        table = IntervalTable(8, [TableRow(-128, 127, ALLOW, "catastrophic")])
        res = audit_table(r, table, "all_allow")
        self.assertEqual(len(res.miss_lock), 2)
        pairs = sorted(a.interval.as_pair() for a in res.miss_lock)
        self.assertEqual(pairs, [(-128, -10), (10, 127)])
        # 全表 ALLOW 的穷举分歧点数 = 规格锁点数：
        # 低射线 [-128,-10] 119 点 + 高射线 [10,127] 118 点 = 237
        # （中间允许窗 [-9,9] 共 19 点，256-19=237）。
        mism = exhaustive_mismatches(r, table)
        self.assertEqual(len(mism), 119 + 118)

    def test_malformed_overlapping_table_rejected(self):
        with self.assertRaises(ValueError):
            IntervalTable(8, [TableRow(-128, 0, LOCK), TableRow(-1, 127, ALLOW)])

    def test_width_mismatch_rejected(self):
        r8 = rule_w8()
        t32 = compile_seeded_table(rule_w32())
        with self.assertRaises(ValueError):
            audit_table(r8, t32, "mismatch")

    def test_recorder_logs_processed_breakpoints(self):
        rec = BreakpointRecorder()
        r = rule_w8()
        audit_table(r, compile_seeded_table(r), "rec", recorder=rec)
        coords = rec.coordinates()
        for c in (-128, -10, -9, -5, 10, 14, 128):
            self.assertIn(c, coords)
        self.assertGreaterEqual(len(rec.events), 10)


class TestRuleChangeLog(unittest.TestCase):
    def test_single_semantic_change_record(self):
        from auditor.change_log import record_change, semantic_diff

        old = RuleSpec(width=8, rule_id="rule-v1")
        new = RuleSpec(width=8, rule_id="rule-v2", thr_hi=5)
        diff = semantic_diff(old, new)
        self.assertEqual(diff, [{"field": "thr_hi", "old": 4, "new": 5}])

        doc = record_change(ROOT)
        self.assertEqual(doc["semantic_change_leaf_count"], 1)
        w32 = doc["runs"]["w32"]
        d = w32["breakpoint_diff_A_to_B"]
        self.assertEqual(d["removed"], [10])
        self.assertIn(14, d["after_coordinates"])
        self.assertTrue(any(
            m["kind"] == "spec_high_ray_start" and m["old_coordinate"] == 10 and m["new_coordinate"] == 14
            for m in d["moved_paired_by_kind"]
        ))
        # 新规则重编译表必须干净。
        self.assertEqual(
            w32["run_C_changed_rule_recompiled_table"]["affected_summary"]["miss_lock"]
            + w32["run_C_changed_rule_recompiled_table"]["affected_summary"]["false_lock"],
            0,
        )
        # 旧表在规则变更后漏锁消失（边界重合被掩盖），假锁仍在。
        trans = w32["finding_transition_A_to_B"]
        self.assertEqual(trans["A_miss_lock_witnesses"], [10])
        self.assertEqual(trans["B_miss_lock_witnesses"], [])
        self.assertEqual(trans["B_false_lock_witnesses"], [-6])
        # 记录文件确实落盘。
        self.assertTrue((ROOT / "recordings" / "rule_change_breakpoints.json").exists())
        self.assertTrue((ROOT / "recordings" / "rule_change_breakpoints.md").exists())


class TestEndToEndRunAll(unittest.TestCase):
    def test_run_all_all_checks_pass(self):
        from auditor.run_all import run_all

        report = run_all(ROOT)
        failed = [c for c in report["checks"] if not c["ok"]]
        self.assertEqual(failed, [], msg=json.dumps(failed, ensure_ascii=False, indent=2))
        self.assertTrue(report["all_checks_ok"])
        # 关键产物齐全。
        for rel in (
            "artifacts/proof_w8.json",
            "artifacts/proof_chain_w8.json",
            "artifacts/proof_w32.json",
            "artifacts/enumeration_small_widths.json",
            "artifacts/sample_w32.json",
            "artifacts/audit_report.json",
            "artifacts/run_manifest.json",
            "recordings/rule_change_breakpoints.json",
            "rules/rule_v1.json",
            "rules/rule_v2.json",
            "tables/table_seeded_w8.json",
            "tables/table_seeded_w32.json",
        ):
            self.assertTrue((ROOT / rel).exists(), f"缺少产物 {rel}")
        # 落盘证明可被独立解释器复算。
        for name in ("proof_w8.json", "proof_chain_w8.json", "proof_w32.json"):
            self.assertTrue(replay_file(ROOT / "artifacts" / name).ok)


if __name__ == "__main__":
    unittest.main(verbosity=2)
