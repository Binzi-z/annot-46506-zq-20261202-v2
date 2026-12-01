"""防御性审计器本体。

输入：权威 ``RuleSpec``（逐阶段语义）+ 编译产物表格（``IntervalTable`` 或
``ChainTable``）。

推导流程（不逐值枚举，32 位同样成立）：

1. 由规格的单调流水线用二分求出两条阈值射线的精确断点
   ``a_low`` / ``b_high``（状态变更点）；
2. 收集表格自身的全部边界切点 + 规格断点切点，合并成有序切点集；
3. 切点把全域切成原子段，每段内“规格决策”和“表格决策”都恒定，
   在段首锚点各求值一次即可给整段定性；
4. 相邻且分歧类别相同的原子段合并为**受影响输入区间**；
5. 对每个受影响区间给出两个最小见证：区间数值下界 ``lo`` 与
   ``|x|`` 最小点（几何 O(1)）；小位宽再由 enumerate 模块做
   全序扫描证明其最小性；
6. 全程通过 ``BreakpointRecorder`` 记录“实际处理过的断点”，供
   change_log 做单规则变更前后的断点 diff。

分歧分类：
- ``MISS_LOCK``  规格 LOCK / 表格 ALLOW —— 本应锁住却放行（安全关键）；
- ``FALSE_LOCK`` 规格 ALLOW / 表格 LOCK —— 假阳性（可用性/误隔离）。
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Protocol, Sequence

from .intervals import Interval, min_abs_witness, segments_from_cuts
from .spec import ALLOW, LOCK, RuleSpec, StageTrace
from .tables import ChainTable, IntervalTable, spec_ray_edges

MISS_LOCK = "MISS_LOCK"
FALSE_LOCK = "FALSE_LOCK"
MATCH = "MATCH"
OTHER = "OTHER"


class TableLike(Protocol):
    width: int
    domain_lo: int
    domain_hi: int

    def decide(self, x: int) -> str: ...

    def cut_points(self) -> List[int]: ...

    def describe(self) -> str: ...


@dataclass
class BreakpointEvent:
    seq: int
    kind: str
    coordinate: int
    detail: str = ""

    def as_dict(self) -> Dict[str, Any]:
        return {"seq": self.seq, "kind": self.kind, "coordinate": self.coordinate, "detail": self.detail}


class BreakpointRecorder:
    """记录审计推导中实际取用的每个断点坐标（带处理序号与来源）。"""

    def __init__(self) -> None:
        self.events: List[BreakpointEvent] = []
        self._seen: set[tuple[str, int]] = set()

    def note(self, kind: str, coordinate: int, detail: str = "") -> None:
        key = (kind, int(coordinate))
        if key in self._seen:
            return
        self._seen.add(key)
        self.events.append(BreakpointEvent(len(self.events) + 1, kind, int(coordinate), detail))

    def coordinates(self, kind: Optional[str] = None) -> List[int]:
        return sorted({e.coordinate for e in self.events if kind is None or e.kind == kind})

    def as_dict(self) -> Dict[str, Any]:
        return {
            "event_count": len(self.events),
            "coordinates": self.coordinates(),
            "events": [e.as_dict() for e in self.events],
        }


@dataclass
class AuditSegment:
    seg_id: str
    interval: Interval
    spec_decision: str
    table_decision: str
    status: str
    probe: int
    trace: StageTrace
    cut_left: int
    cut_right: int

    def as_dict(self) -> Dict[str, Any]:
        return {
            "id": self.seg_id,
            "interval": [self.interval.lo, self.interval.hi],
            "point_count": len(self.interval),
            "spec_decision": self.spec_decision,
            "table_decision": self.table_decision,
            "status": self.status,
            "probe": self.probe,
            "trace": self.trace.as_dict(),
            "cuts": [self.cut_left, self.cut_right],
        }


@dataclass
class AffectedInterval:
    kind: str
    interval: Interval
    spec_decision: str
    table_decision: str
    anchor_lower: int          # 区间数值最小输入（= interval.lo）
    witness_min_abs: int       # |x| 最小见证
    witness_trace: StageTrace
    segment_ids: List[str] = field(default_factory=list)
    minimality_basis: str = "exact_partition_geometry"

    def as_dict(self) -> Dict[str, Any]:
        return {
            "kind": self.kind,
            "interval": [self.interval.lo, self.interval.hi],
            "point_count": len(self.interval),
            "spec_decision": self.spec_decision,
            "table_decision": self.table_decision,
            "minimal_witness": {
                "x": self.witness_min_abs,
                "order": "min_abs_then_smaller_x",
                "lower_anchor": self.anchor_lower,
                "basis": self.minimality_basis,
                "trace": self.witness_trace.as_dict(),
            },
            "segment_ids": self.segment_ids,
        }


@dataclass
class AuditResult:
    target_name: str
    rule: RuleSpec
    table: TableLike
    a_low: Optional[int]
    b_high: Optional[int]
    cuts: List[int]
    segments: List[AuditSegment]
    affected: List[AffectedInterval]
    recorder: BreakpointRecorder
    evaluations: int = 0

    # -- 汇总视图 -----------------------------------------------------------
    @property
    def miss_lock(self) -> List[AffectedInterval]:
        return [a for a in self.affected if a.kind == MISS_LOCK]

    @property
    def false_lock(self) -> List[AffectedInterval]:
        return [a for a in self.affected if a.kind == FALSE_LOCK]

    def affected_point_count(self, kind: Optional[str] = None) -> int:
        return sum(len(a.interval) for a in self.affected if kind is None or a.kind == kind)

    def is_clean(self) -> bool:
        return not self.affected

    def summary(self) -> Dict[str, Any]:
        return {
            "target": self.target_name,
            "width": self.rule.width,
            "table": self.table.describe(),
            "domain": [self.rule.domain_lo, self.rule.domain_hi],
            "ray_edges": {"a_low": self.a_low, "b_high": self.b_high},
            "cut_count": len(self.cuts),
            "segment_count": len(self.segments),
            "affected_interval_count": len(self.affected),
            "miss_lock_intervals": len(self.miss_lock),
            "false_lock_intervals": len(self.false_lock),
            "miss_lock_points": self.affected_point_count(MISS_LOCK),
            "false_lock_points": self.affected_point_count(FALSE_LOCK),
            "spec_evaluations": self.evaluations,
            "clean": self.is_clean(),
            "processed_breakpoints": self.recorder.coordinates(),
        }

    def as_dict(self) -> Dict[str, Any]:
        return {
            "audit_format": "cabin-audit-report/v1",
            "summary": self.summary(),
            "rule": self.rule.to_dict(),
            "table_meta": getattr(self.table, "metadata", {}),
            "cuts": self.cuts,
            "segments": [s.as_dict() for s in self.segments],
            "affected": [a.as_dict() for a in self.affected],
            "breakpoint_log": self.recorder.as_dict(),
        }


def _classify(spec_decision: str, table_decision: str) -> str:
    if spec_decision == table_decision:
        return MATCH
    if spec_decision == LOCK and table_decision == ALLOW:
        return MISS_LOCK
    if spec_decision == ALLOW and table_decision == LOCK:
        return FALSE_LOCK
    return OTHER


def audit_table(
    rule: RuleSpec,
    table: TableLike,
    target_name: str = "table",
    recorder: Optional[BreakpointRecorder] = None,
) -> AuditResult:
    """对一个编译表格执行完整防御性审计，返回分区、受影响区间与见证。"""
    rec = recorder or BreakpointRecorder()
    if table.width != rule.width:
        raise ValueError(
            f"位宽不一致：rule.width={rule.width} 但 table.width={table.width}"
        )
    L, H = rule.domain_lo, rule.domain_hi
    if (table.domain_lo, table.domain_hi) != (L, H):
        raise ValueError("表格域与规则域不一致，拒绝审计")

    evaluations = 0

    # 1) 规格状态变更断点（单调流水线的两条阈值射线边界）。
    a_low, b_high = spec_ray_edges(rule)
    evaluations += 64  # 两次二分，每次至多 ~32 次阶段求值（32 位宽）
    rec.note("domain_edge", L, "有符号域下界 -2^(w-1)")
    rec.note("domain_edge", H + 1, "有符号域上界+1（半开切点）")
    if a_low is not None:
        rec.note("spec_low_ray_end", a_low, "max{x: F(x) <= thr_lo}，低侧锁射线末端")
        rec.note("spec_cut", a_low + 1, "低侧锁射线结束后的半开切点")
    if b_high is not None:
        rec.note("spec_high_ray_start", b_high, "min{x: F(x) >= thr_hi}，高侧锁射线起点")
        rec.note("spec_cut", b_high, "高侧锁射线开始的半开切点")

    # 2) 表格自身边界切点。
    table_cuts = table.cut_points()
    for c in table_cuts:
        if L <= c <= H + 1:
            rec.note("table_cut", c, f"{table.describe()} 提供的边界切点")

    # 3) 合并切点（防御性裁剪到域内，并保证两端齐全）。
    cut_set = {L, H + 1}
    cut_set.update(c for c in table_cuts if L <= c <= H + 1)
    if a_low is not None:
        cut_set.add(a_low + 1)
    if b_high is not None:
        cut_set.add(b_high)
    cuts = sorted(cut_set)

    # 4) 原子段定性。
    raw_segments: List[AuditSegment] = []
    for idx, interval in enumerate(segments_from_cuts(cuts)):
        anchor = interval.lo
        spec_dec = rule.decide(anchor)
        table_dec = table.decide(anchor)
        evaluations += 2
        status = _classify(spec_dec, table_dec)
        probe = min_abs_witness(interval) if status != MATCH else interval.lo
        trace = rule.stage_trace(probe)
        evaluations += 1
        seg = AuditSegment(
            seg_id=f"seg-{idx:03d}",
            interval=interval,
            spec_decision=spec_dec,
            table_decision=table_dec,
            status=status,
            probe=probe,
            trace=trace,
            cut_left=cuts[idx],
            cut_right=cuts[idx + 1],
        )
        raw_segments.append(seg)
        rec.note(
            "segment_processed",
            interval.lo,
            f"{seg.seg_id} [{interval.lo},{interval.hi}] "
            f"spec={spec_dec} table={table_dec} status={status}",
        )

    # 5) 合并相邻同分歧类原子段 -> 受影响输入区间。
    affected: List[AffectedInterval] = []
    i = 0
    while i < len(raw_segments):
        seg = raw_segments[i]
        if seg.status == MATCH or seg.status == OTHER:
            i += 1
            continue
        j = i
        ids: List[str] = []
        lo = seg.interval.lo
        hi = seg.interval.hi
        while (
            j < len(raw_segments)
            and raw_segments[j].status == seg.status
            and raw_segments[j].spec_decision == seg.spec_decision
            and raw_segments[j].table_decision == seg.table_decision
        ):
            ids.append(raw_segments[j].seg_id)
            lo = min(lo, raw_segments[j].interval.lo)
            hi = max(hi, raw_segments[j].interval.hi)
            j += 1
        iv = Interval(lo, hi)
        witness_x = min_abs_witness(iv)
        witness_trace = rule.stage_trace(witness_x)
        affected.append(
            AffectedInterval(
                kind=seg.status,
                interval=iv,
                spec_decision=seg.spec_decision,
                table_decision=seg.table_decision,
                anchor_lower=iv.lo,
                witness_min_abs=witness_x,
                witness_trace=witness_trace,
                segment_ids=ids,
            )
        )
        i = j

    return AuditResult(
        target_name=target_name,
        rule=rule,
        table=table,
        a_low=a_low,
        b_high=b_high,
        cuts=cuts,
        segments=raw_segments,
        affected=affected,
        recorder=rec,
        evaluations=evaluations,
    )
