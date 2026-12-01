"""编译产物的两种表格后端，以及确定性的夹具编译器。

被审对象（compiled artifact）有两种序列化格式，审计器对二者一视同仁：

1. ``cabin-interval-table/v1``：有序、不交、覆盖全域的闭区间表
   ``[{lo, hi, decision}, ...]``，点查询用二分；
2. ``cabin-comparison-chain/v1``：编译后的比较链（有序决策表，首条命中
   生效，带 default），用于承载“比较顺序”类缺陷。

``compile_correct_table`` 是按权威规格精确编译的对照表；
``compile_seeded_table`` / ``compile_order_cancel_chain`` 是合成夹具中
故意植入的三类编译器缺陷，供审计器发现并给出见证：

- ``strict_high``        高阈值把闭包含 ``s >= T`` 错编成严格 ``s > T``
                          → 阈值点所在整段本应 LOCK 却 ALLOW（漏锁，安全关键）；
- ``floor_negative``     截断阶段在负数上误用 Python 地板除而非向零截断
                          → 负余数边界整体偏 -1，把 ALLOW 段误判 LOCK（假阳性）；
- ``order_cancel_chain`` 比较链 lowering 时把中央允许段的下界守卫以反向
                          比较插到 ALLOW 规则之前，首匹配顺序使遮蔽失效
                          → ``[-9, 0]`` 假 LOCK，最小见证 x=0。
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple

from .intervals import Interval, cuts_from_closed, segments_from_cuts
from .spec import ALLOW, LOCK, RuleSpec, domain_bounds

INTERVAL_FORMAT = "cabin-interval-table/v1"
CHAIN_FORMAT = "cabin-comparison-chain/v1"

OPS = ("<", "<=", ">", ">=", "==", "!=")


# ---------------------------------------------------------------------------
# 表格后端
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class TableRow:
    lo: int
    hi: int
    decision: str
    note: str = ""

    def to_dict(self) -> Dict[str, Any]:
        d: Dict[str, Any] = {"lo": self.lo, "hi": self.hi, "decision": self.decision}
        if self.note:
            d["note"] = self.note
        return d


class IntervalTable:
    """闭区间表：行有序、互不相交；``decide`` 为 O(log n) 点查询。"""

    kind = "interval"
    format = INTERVAL_FORMAT

    def __init__(
        self,
        width: int,
        rows: Sequence[TableRow],
        metadata: Optional[Dict[str, Any]] = None,
    ) -> None:
        lo_d, hi_d = domain_bounds(width)
        self.width = width
        self.domain_lo, self.domain_hi = lo_d, hi_d
        self.rows: List[TableRow] = list(rows)
        self.metadata = metadata or {}
        self._los = [r.lo for r in self.rows]
        self._validate_shape()

    def _validate_shape(self) -> None:
        if not self.rows:
            raise ValueError("区间表为空")
        for r in self.rows:
            if r.decision not in (LOCK, ALLOW):
                raise ValueError(f"非法决策 {r.decision!r}")
            if r.lo > r.hi:
                raise ValueError(f"区间端点倒置：{r}")
        if [r.lo for r in self.rows] != sorted(r.lo for r in self.rows):
            raise ValueError("区间表未按 lo 排序")
        for a, b in zip(self.rows, self.rows[1:]):
            if b.lo <= a.hi:
                raise ValueError(f"区间重叠：{a} 与 {b}")

    # -- 协议：审计器只依赖 decide / cut_points / describe ------------------
    def decide(self, x: int) -> str:
        import bisect

        i = bisect.bisect_right(self._los, x) - 1
        if i < 0:
            raise KeyError(f"x={x} 落在表域 {self.domain_lo} 之下")
        row = self.rows[i]
        if x > row.hi:
            raise KeyError(f"x={x} 落在区间表覆盖之外（row={row}）")
        return row.decision

    def cut_points(self) -> List[int]:
        """表格自身的半开切点（含域两端）。"""
        return cuts_from_closed([(r.lo, r.hi) for r in self.rows], self.domain_lo, self.domain_hi)

    def atomic_segments(self) -> List[Tuple[Interval, str]]:
        """按表边界切出的原子段及其表决策（表内决策恒定）。"""
        out: List[Tuple[Interval, str]] = []
        for row in self.rows:
            out.append((Interval(row.lo, row.hi), row.decision))
        return out

    def describe(self) -> str:
        defects = self.metadata.get("defects")
        tail = f" defects={defects}" if defects else ""
        return f"IntervalTable(w={self.width}, rows={len(self.rows)}{tail})"

    def to_dict(self) -> Dict[str, Any]:
        return {
            "format": self.format,
            "kind": self.kind,
            "width": self.width,
            "domain": [self.domain_lo, self.domain_hi],
            **self.metadata,
            "intervals": [r.to_dict() for r in self.rows],
        }

    def write(self, path: str | Path) -> Path:
        path = Path(path)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(
            json.dumps(self.to_dict(), ensure_ascii=False, indent=2) + "\n",
            encoding="utf-8",
        )
        return path

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "IntervalTable":
        width = int(data["width"])
        rows = [
            TableRow(int(r["lo"]), int(r["hi"]), str(r["decision"]), str(r.get("note", "")))
            for r in data["intervals"]
        ]
        meta = {k: v for k, v in data.items() if k not in ("format", "kind", "width", "domain", "intervals")}
        return cls(width, rows, meta)


@dataclass(frozen=True)
class ChainRule:
    id: str
    op: str
    bound: int
    decision: str

    def matches(self, x: int) -> bool:
        if self.op == "<":
            return x < self.bound
        if self.op == "<=":
            return x <= self.bound
        if self.op == ">":
            return x > self.bound
        if self.op == ">=":
            return x >= self.bound
        if self.op == "==":
            return x == self.bound
        if self.op == "!=":
            return x != self.bound
        raise ValueError(f"未知比较算子 {self.op!r}")

    def to_dict(self) -> Dict[str, Any]:
        return {"id": self.id, "op": self.op, "bound": self.bound, "decision": self.decision}


class ChainTable:
    """有序比较链：自上而下首条命中规则生效，否则取 ``default``。"""

    kind = "chain"
    format = CHAIN_FORMAT

    def __init__(
        self,
        width: int,
        rules: Sequence[ChainRule],
        default: str = ALLOW,
        metadata: Optional[Dict[str, Any]] = None,
    ) -> None:
        domain_bounds(width)
        self.width = width
        self.domain_lo, self.domain_hi = domain_bounds(width)
        self.rules = list(rules)
        self.default = default
        self.metadata = metadata or {}
        for r in self.rules:
            if r.op not in OPS:
                raise ValueError(f"非法算子 {r.op!r}")
            if r.decision not in (LOCK, ALLOW):
                raise ValueError(f"非法决策 {r.decision!r}")
        if default not in (LOCK, ALLOW):
            raise ValueError(f"非法 default {default!r}")

    def decide(self, x: int) -> str:
        for rule in self.rules:
            if rule.matches(x):
                return rule.decision
        return self.default

    def cut_points(self) -> List[int]:
        """所有规则边界的保守超集切点（bound 与 bound+1 都加入）。"""
        cuts = {self.domain_lo, self.domain_hi + 1}
        for r in self.rules:
            cuts.add(r.bound)
            cuts.add(r.bound + 1)
        return sorted(c for c in cuts if self.domain_lo <= c <= self.domain_hi + 1)

    def atomic_segments(self) -> List[Tuple[Interval, str]]:
        return [(seg, self.decide(seg.lo)) for seg in segments_from_cuts(self.cut_points())]

    def describe(self) -> str:
        defects = self.metadata.get("defects")
        tail = f" defects={defects}" if defects else ""
        return f"ChainTable(w={self.width}, rules={len(self.rules)}, default={self.default}{tail})"

    def to_dict(self) -> Dict[str, Any]:
        return {
            "format": self.format,
            "kind": self.kind,
            "width": self.width,
            "domain": [self.domain_lo, self.domain_hi],
            "default": self.default,
            **self.metadata,
            "rules": [r.to_dict() for r in self.rules],
        }

    def write(self, path: str | Path) -> Path:
        path = Path(path)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(
            json.dumps(self.to_dict(), ensure_ascii=False, indent=2) + "\n",
            encoding="utf-8",
        )
        return path

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "ChainTable":
        width = int(data["width"])
        rules = [
            ChainRule(str(r["id"]), str(r["op"]), int(r["bound"]), str(r["decision"]))
            for r in data["rules"]
        ]
        meta = {k: v for k, v in data.items() if k not in ("format", "kind", "width", "domain", "default", "rules")}
        return cls(width, rules, str(data.get("default", ALLOW)), meta)


def load_table(path: str | Path):
    """按 ``format`` 字段分发加载区间表或比较链表。"""
    data = json.loads(Path(path).read_text(encoding="utf-8"))
    fmt = data.get("format")
    if fmt == INTERVAL_FORMAT:
        return IntervalTable.from_dict(data)
    if fmt == CHAIN_FORMAT:
        return ChainTable.from_dict(data)
    raise ValueError(f"未知表格 format={fmt!r}（文件 {path}）")


# ---------------------------------------------------------------------------
# 规格边界推导（编译器侧；与审计器同一套精确整数语义，但独立调用二分）
# ---------------------------------------------------------------------------

def _final_sat(rule: RuleSpec, x: int, trunc_fn=None) -> int:
    y = rule.round_stage(x)
    z = trunc_fn(y, rule.trunc_D) if trunc_fn else rule.trunc_stage(y)
    return rule.sat_stage(z)


def spec_ray_edges(rule: RuleSpec, trunc_fn=None) -> Tuple[Optional[int], Optional[int]]:
    """返回正确（或指定截断语义下）的两条锁射线边界 ``(a_low, b_high)``。

    ``a_low``：低侧 LOCK 射线的最大输入 x（``F(x) <= thr_lo`` 的真前缀末端）；
    ``b_high``：高侧 LOCK 射线的最小输入 x（``F(x) >= thr_hi`` 的真后缀起点）。
    射线为空时对应值为 ``None``。
    """
    from .intervals import find_first_true, find_last_true

    L, H = rule.domain_lo, rule.domain_hi

    def low_pred(x: int) -> bool:
        return _final_sat(rule, x, trunc_fn) <= rule.thr_lo

    def high_pred(x: int) -> bool:
        return _final_sat(rule, x, trunc_fn) >= rule.thr_hi

    a_low = find_last_true(L, H, low_pred)
    b_high = find_first_true(L, H, high_pred)
    return a_low, b_high


def compile_correct_table(rule: RuleSpec, compiler: str = "auditor.tables.compile_correct_table") -> IntervalTable:
    """按权威规格精确编译三（或更少）段区间表，作为对照基线。"""
    a_low, b_high = spec_ray_edges(rule)
    L, H = rule.domain_lo, rule.domain_hi
    rows: List[TableRow] = []
    if a_low is not None:
        rows.append(TableRow(L, a_low, LOCK, "spec low ray: F(x)<=thr_lo"))
    mid_lo = (a_low + 1) if a_low is not None else L
    mid_hi = (b_high - 1) if b_high is not None else H
    if mid_lo <= mid_hi:
        rows.append(TableRow(mid_lo, mid_hi, ALLOW, "spec middle window"))
    if b_high is not None:
        rows.append(TableRow(b_high, H, LOCK, "spec high ray: F(x)>=thr_hi"))
    return IntervalTable(
        rule.width,
        rows,
        {
            "rule_id": rule.rule_id,
            "compiler": compiler,
            "defects": [],
            "ray_edges": {"a_low": a_low, "b_high": b_high},
        },
    )


# ---------------------------------------------------------------------------
# 植入缺陷的“旧编译器”夹具
# ---------------------------------------------------------------------------

DEFECT_STRICT_HIGH = "strict_high_inclusive"
DEFECT_FLOOR_NEGATIVE = "negative_floor_trunc"
DEFECT_ORDER_CANCEL = "comparison_order_cancel"


def _floor_trunc(y: int, D: int) -> int:
    """缺陷语义：截断阶段一律地板除（负数上与向零截断相差 -1（有余数时）。"""
    return y // D


def compile_seeded_table(
    rule: RuleSpec,
    defects: Sequence[str] = (DEFECT_STRICT_HIGH, DEFECT_FLOOR_NEGATIVE),
) -> IntervalTable:
    """生成带植入缺陷的编译区间表（审计目标）。

    缺陷通过改变编译器推导边界时使用的谓词/阶段语义实现，表格本身仍是
    合法、有序、全覆盖的区间表——即真实世界里“能编译、能加载、但语义错”
    的产物。
    """
    defects = tuple(defects)
    L, H = rule.domain_lo, rule.domain_hi

    # 低侧边界：若植入 floor 截断缺陷，编译器用错误的截断语义推导。
    low_rule = rule
    trunc_fn = None
    if DEFECT_FLOOR_NEGATIVE in defects:
        trunc_fn = _floor_trunc

    a_low_bad, _ = spec_ray_edges(low_rule, trunc_fn=trunc_fn)

    # 高侧边界：若植入严格比较缺陷，编译器把 s >= thr_hi 编成 s > thr_hi。
    if DEFECT_STRICT_HIGH in defects:
        from .intervals import find_first_true

        def strict_high_pred(x: int) -> bool:
            return _final_sat(rule, x) > rule.thr_hi

        b_high_bad = find_first_true(L, H, strict_high_pred)
    else:
        _, b_high_bad = spec_ray_edges(rule)

    rows: List[TableRow] = []
    if a_low_bad is not None:
        rows.append(TableRow(L, a_low_bad, LOCK, "buggy low ray"))
    mid_lo = (a_low_bad + 1) if a_low_bad is not None else L
    mid_hi = (b_high_bad - 1) if b_high_bad is not None else H
    if mid_lo <= mid_hi:
        rows.append(TableRow(mid_lo, mid_hi, ALLOW, "buggy middle window"))
    if b_high_bad is not None:
        rows.append(TableRow(b_high_bad, H, LOCK, "buggy high ray"))

    planted = []
    if DEFECT_STRICT_HIGH in defects:
        planted.append(
            {
                "defect": DEFECT_STRICT_HIGH,
                "mechanism": "高阈值闭包含比较 s >= T 被错编为严格 s > T；"
                "可达值 s=T 所在整段被下放为 ALLOW。",
                "expected_witness_x": 10 if rule.width == 8 else None,
            }
        )
    if DEFECT_FLOOR_NEGATIVE in defects:
        planted.append(
            {
                "defect": DEFECT_FLOOR_NEGATIVE,
                "mechanism": "截断在负数上误用地板除 y//D 而非向零截断；"
                "负余数使中间值多减 1，跨过 thr_lo 造成假 LOCK。",
                "expected_witness_x": -6 if rule.width == 8 else None,
            }
        )

    return IntervalTable(
        rule.width,
        rows,
        {
            "rule_id": rule.rule_id,
            "compiler": "auditor.tables.compile_seeded_table",
            "defects": list(defects),
            "buggy_ray_edges": {"a_low": a_low_bad, "b_high": b_high_bad},
            "planted": planted,
            "audit_note": "本文件是合成审计靶标，包含已知植入缺陷；由 build-fixtures 重新生成。",
        },
    )


def compile_order_cancel_chain(rule: RuleSpec) -> ChainTable:
    """生成“比较顺序抵消”缺陷的比较链靶标（w=8 夹具）。

    正确链（升序首匹配）应为：
        x <= a_low          -> LOCK
        x <= b_high - 1     -> ALLOW
        x >= b_high         -> LOCK

    缺陷的 lowering 过程把中央允许段的下界守卫错误地生成为
    ``x <= 0 -> LOCK``（0 恰为两个射线边界的中点），并把它插在
    ALLOW 守卫 ``x <= 9`` 之前。首匹配语义下，本应被 ALLOW 规则遮蔽/
    抵消的错误守卫在 ``[a_low+1, 0] = [-9, 0]`` 上先生效，产生假阳性；
    最小 |x| 见证为 x=0。
    """
    a_low, b_high = spec_ray_edges(rule)
    assert a_low is not None and b_high is not None
    mid_bound = b_high - 1
    oc_bound = (a_low + b_high) // 2  # 夹具参数下恰为 0

    rules = [
        ChainRule("r_low_ray", "<=", a_low, LOCK),
        ChainRule(
            "r_order_cancel_guard",
            "<=",
            oc_bound,
            LOCK,
        ),
        ChainRule("r_middle_allow", "<=", mid_bound, ALLOW),
        ChainRule("r_high_ray", ">=", b_high, LOCK),
    ]
    return ChainTable(
        rule.width,
        rules,
        default=ALLOW,
        metadata={
            "rule_id": rule.rule_id,
            "compiler": "auditor.tables.compile_order_cancel_chain",
            "defects": [DEFECT_ORDER_CANCEL],
            "planted": [
                {
                    "defect": DEFECT_ORDER_CANCEL,
                    "mechanism": "比较链按首条命中求值；错误的反向下界守卫 "
                    f"x <= {oc_bound} -> LOCK 被插到 x <= {mid_bound} -> ALLOW 之前，"
                    "顺序遮蔽（本应抵消错误守卫）失效，[-9, 0] 假 LOCK，最小见证 x=0。",
                    "expected_witness_x": 0,
                }
            ],
            "audit_note": "合成比较链靶标，用于覆盖“比较顺序抵消的假阳性”。",
        },
    )


def build_fixture_files(root: str | Path) -> Dict[str, Path]:
    """在 ``root`` 下生成 rules/ 与 tables/ 的全部确定性夹具文件。"""
    root = Path(root)
    rules_dir = root / "rules"
    tables_dir = root / "tables"
    rules_dir.mkdir(parents=True, exist_ok=True)
    tables_dir.mkdir(parents=True, exist_ok=True)

    rule_v1 = RuleSpec(width=8, rule_id="rule-v1")
    rule_v2 = RuleSpec(
        width=8,
        rule_id="rule-v2",
        thr_hi=5,  # 唯一的语义参数变更：高阈值 4 -> 5
    )

    paths: Dict[str, Path] = {}
    paths["rule_v1"] = _write_json(rules_dir / "rule_v1.json", rule_v1.to_dict())
    paths["rule_v2"] = _write_json(rules_dir / "rule_v2.json", rule_v2.to_dict())

    # 同一组阶段参数在 8 位与 32 位域上各出一份靶标/对照。
    for width, tag in ((8, "w8"), (32, "w32")):
        r = RuleSpec.from_dict({**rule_v1.to_dict(), "width": width})
        correct = compile_correct_table(r)
        seeded = compile_seeded_table(r)
        paths[f"correct_{tag}"] = correct.write(tables_dir / f"table_correct_{tag}.json")
        paths[f"seeded_{tag}"] = seeded.write(tables_dir / f"table_seeded_{tag}.json")

    chain = compile_order_cancel_chain(rule_v1)
    paths["chain_oc_w8"] = chain.write(tables_dir / "chain_order_cancel_w8.json")
    return paths


def _write_json(path: Path, obj: Dict[str, Any]) -> Path:
    path.write_text(json.dumps(obj, ensure_ascii=False, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return path
