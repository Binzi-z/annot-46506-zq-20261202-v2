"""小解释器：独立复算 ``cabin-piecewise-proof/v1`` 分段证明。

设计目标是“小”和“独立”：本模块只依赖 Python 标准库，**不导入**
``auditor.spec`` / ``auditor.tables`` 等审计器代码；阶段算子在这里
重新实现一遍（写法刻意直白），因此证明不是“自己证明自己”。

用法：
    python -m auditor.replay artifacts/proof_w8.json
退出码 0 = 全部断言与覆盖校验通过；非 0 = 证明不成立。

复算内容：
1. 逐段执行 ``script`` 小指令（input/round_away/trunc_zero/sat/
   cmp_outside），比对 ``expected_trace``；
2. 用解释器自带的表格查询（区间二分 / 比较链首匹配）复算探针与
   段两端的表格决策；
3. 复算每个见证点的规格/表格决策，并检查见证落在声明区间内；
4. 校验所有段区间首尾相接、无缝无叠地铺满声明域。
"""

from __future__ import annotations

import json
import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional

LOCK = "LOCK"
ALLOW = "ALLOW"


# ---- 独立重写的阶段算子（与审计器参考实现相互独立的直白版本） -------------

def _round_away(x: int, r: int) -> int:
    """最近 r 倍数，半格远离零。用“先定符号再对幅度做半入”的直白写法。"""
    sign = -1 if x < 0 else 1
    m = abs(x)
    q, rem = divmod(m, r)
    if rem + rem >= r:  # 2*rem >= r
        q += 1
    return sign * q * r


def _trunc_zero(y: int, d: int) -> int:
    """向零截断：对幅度做整数除法再恢复符号。"""
    sign = -1 if y < 0 else 1
    return sign * (abs(y) // d)


def _sat(v: int, lo: int, hi: int) -> int:
    if v < lo:
        return lo
    if v > hi:
        return hi
    return v


def _lock_decision(s: int, thr_lo: int, thr_hi: int) -> str:
    return LOCK if (s <= thr_lo or s >= thr_hi) else ALLOW


# ---- 解释器状态与指令执行 -------------------------------------------------

@dataclass
class Machine:
    rule: Dict[str, Any]
    x: int = 0
    v: int = 0
    rounded: Optional[int] = None
    truncated: Optional[int] = None
    saturated: Optional[int] = None
    decision: Optional[str] = None
    log: List[str] = field(default_factory=list)

    def run(self, script: List[Dict[str, Any]]) -> "Machine":
        for step in script:
            op = step["op"]
            if op == "input":
                self.x = int(step["x"])
                self.v = self.x
            elif op == "round_away":
                self.v = _round_away(self.v, int(step["R"]))
                self.rounded = self.v
            elif op == "trunc_zero":
                self.v = _trunc_zero(self.v, int(step["D"]))
                self.truncated = self.v
            elif op == "sat":
                self.v = _sat(self.v, int(step["lo"]), int(step["hi"]))
                self.saturated = self.v
            elif op == "cmp_outside":
                self.decision = _lock_decision(
                    self.v, int(step["thr_lo"]), int(step["thr_hi"])
                )
            else:
                raise ValueError(f"未知证明指令 op={op!r}")
        return self

    def trace_dict(self) -> Dict[str, Any]:
        return {
            "x": self.x,
            "rounded": self.rounded,
            "truncated": self.truncated,
            "saturated": self.saturated,
            "low_hit": (self.saturated is not None and self.saturated <= int(self.rule["thr_lo"])),
            "high_hit": (self.saturated is not None and self.saturated >= int(self.rule["thr_hi"])),
            "decision": self.decision,
        }


# ---- 解释器自带的表格查询 -------------------------------------------------

def _table_decide(table: Dict[str, Any], x: int) -> str:
    fmt = table.get("format")
    if fmt == "cabin-interval-table/v1":
        rows = table["intervals"]
        for row in rows:  # 小表，线性扫描即可——解释器刻意保持小
            if int(row["lo"]) <= x <= int(row["hi"]):
                return row["decision"]
        raise KeyError(f"x={x} 不在区间表覆盖内")
    if fmt == "cabin-comparison-chain/v1":
        for rule in table["rules"]:
            op, b = rule["op"], int(rule["bound"])
            hit = {
                "<": x < b, "<=": x <= b, ">": x > b, ">=": x >= b,
                "==": x == b, "!=": x != b,
            }[op]
            if hit:
                return rule["decision"]
        return table.get("default", ALLOW)
    raise ValueError(f"未知表格格式 {fmt!r}")


def _spec_decide(rule: Dict[str, Any], x: int) -> str:
    y = _round_away(x, int(rule["round_R"]))
    z = _trunc_zero(y, int(rule["trunc_D"]))
    s = _sat(z, int(rule["sat_lo"]), int(rule["sat_hi"]))
    return _lock_decision(s, int(rule["thr_lo"]), int(rule["thr_hi"]))


# ---- 证明复算 -------------------------------------------------------------

@dataclass
class ReplayReport:
    proof_path: str
    segments: int = 0
    assertions: int = 0
    failures: List[str] = field(default_factory=list)
    witness_checks: int = 0
    coverage_ok: bool = False

    @property
    def ok(self) -> bool:
        return not self.failures and self.coverage_ok

    def add_failure(self, msg: str) -> None:
        self.failures.append(msg)

    def as_text(self) -> str:
        out = [
            f"REPLAY {self.proof_path}",
            f"  segments={self.segments} assertions={self.assertions} "
            f"witness_checks={self.witness_checks} coverage_ok={self.coverage_ok}",
        ]
        if self.failures:
            out.append(f"  FAILURES ({len(self.failures)}):")
            out.extend(f"    - {f}" for f in self.failures)
            out.append("  REPLAY RESULT: FAIL")
        else:
            out.append("  REPLAY RESULT: OK —— 全部分段证明可由小解释器复算")
        return "\n".join(out)


def replay_document(doc: Dict[str, Any], proof_path: str = "<document>") -> ReplayReport:
    rep = ReplayReport(proof_path=proof_path)
    rule = doc["rule"]
    table = doc["table"]

    # 1) 逐段脚本 + 断言。
    for seg in doc["segments"]:
        rep.segments += 1
        sid = seg["id"]
        machine = Machine(rule).run(seg["script"])
        got_trace = machine.trace_dict()
        exp_trace = seg["expected_trace"]
        for key in ("x", "rounded", "truncated", "saturated", "low_hit", "high_hit", "decision"):
            rep.assertions += 1
            if got_trace.get(key) != exp_trace.get(key):
                rep.add_failure(
                    f"{sid}: 轨迹字段 {key} 复算={got_trace.get(key)!r} "
                    f"与证明声明={exp_trace.get(key)!r} 不一致"
                )

        # 规格决策必须与段声明一致（探针与两端点）。
        endpoint_assert = next(
            (a for a in seg["assertions"] if a["kind"] == "decision_at_endpoints"), None
        )
        spec_points = [seg["probe"]]
        if endpoint_assert is not None:
            spec_points.extend(int(p) for p in endpoint_assert["points"])
        for x in spec_points:
            rep.assertions += 1
            if _spec_decide(rule, x) != seg["spec_decision"]:
                rep.add_failure(f"{sid}: 规格在 x={x} 的复算决策与段声明 {seg['spec_decision']} 不一致")

        # 表格决策：探针 + 两端点。
        table_points = [seg["probe"]]
        if endpoint_assert is not None:
            table_points.extend(int(p) for p in endpoint_assert["points"])
        for x in table_points:
            rep.assertions += 1
            try:
                got = _table_decide(table, x)
            except KeyError as exc:
                rep.add_failure(f"{sid}: 表格查询失败 x={x}: {exc}")
                continue
            if got != seg["table_decision"]:
                rep.add_failure(
                    f"{sid}: 表格在 x={x} 复算={got!r} 与段声明 {seg['table_decision']!r} 不一致"
                )

        # 见证复算。
        if "witness" in seg:
            w = seg["witness"]
            wx = int(w["x"])
            lo, hi = w["in_interval"]
            rep.witness_checks += 1
            if not (int(lo) <= wx <= int(hi)):
                rep.add_failure(f"{sid}: 见证 x={wx} 不在声明区间 [{lo},{hi}] 内")
            # 找到 witness_recompute 断言里的期望。
            wr = next((a for a in seg["assertions"] if a["kind"] == "witness_recompute"), None)
            if wr is not None:
                rep.assertions += 1
                if _spec_decide(rule, wx) != wr["spec_expected"]:
                    rep.add_failure(f"{sid}: 见证 x={wx} 规格复算与期望不符")
                if _table_decide(table, wx) != wr["table_expected"]:
                    rep.add_failure(f"{sid}: 见证 x={wx} 表格复算与期望不符")

    # 2) 全域覆盖拼接：段区间必须有序、首尾相接、无重叠、铺满 domain。
    dom_lo, dom_hi = doc["domain"]
    intervals = [(int(iv[0]), int(iv[1])) for iv in doc["coverage"]["segment_intervals"]]
    if not intervals:
        rep.add_failure("证明没有任何分段")
    else:
        if intervals[0][0] != dom_lo:
            rep.add_failure(f"首段起点 {intervals[0][0]} != 域下界 {dom_lo}")
        if intervals[-1][1] != dom_hi:
            rep.add_failure(f"末段终点 {intervals[-1][1]} != 域上界 {dom_hi}")
        for (a0, b0), (a1, b1) in zip(intervals, intervals[1:]):
            if b0 + 1 != a1:
                rep.add_failure(f"分段未首尾相接：[{a0},{b0}] 之后是 [{a1},{b1}]（缺口/重叠）")
        rep.coverage_ok = not any("分段未首尾相接" in f or "首段" in f or "末段" in f for f in rep.failures)

    # 3) 受影响区间清单与段状态自洽。
    for aff in doc.get("affected", []):
        iv = aff["interval"]
        wx = aff["minimal_witness"]["x"]
        if not (int(iv[0]) <= wx <= int(iv[1])):
            rep.add_failure(f"受影响区间 {iv} 的见证 {wx} 越界")
        if _spec_decide(rule, wx) != aff["spec_decision"]:
            rep.add_failure(f"受影响区间 {iv} 见证规格复算不符")
        if _table_decide(table, wx) != aff["table_decision"]:
            rep.add_failure(f"受影响区间 {iv} 见证表格复算不符")

    return rep


def replay_file(path: str | Path) -> ReplayReport:
    p = Path(path)
    doc = json.loads(p.read_text(encoding="utf-8"))
    return replay_document(doc, proof_path=str(p))


def main(argv: Optional[List[str]] = None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    if not argv:
        print("用法：python -m auditor.replay <proof.json>")
        return 2
    rep = replay_file(argv[0])
    print(rep.as_text())
    return 0 if rep.ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
