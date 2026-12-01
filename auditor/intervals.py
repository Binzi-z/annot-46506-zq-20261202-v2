"""整数区间工具与单调断点查找。

审计的核心推导不依赖逐值枚举：流水线 ``round -> trunc -> sat`` 对整数
输入单调不降，阈值判定只产生两条射线（低侧 ``F(x) <= thr_lo``、
高侧 ``F(x) >= thr_hi``）。因此所有决策断点都可用二分在 ``O(log 2^w)``
次阶段求值内定位，32 位域同样可行。
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Callable, Iterable, List, Optional, Sequence, Tuple

from .spec import ALLOW, LOCK

# 闭区间 [lo, hi]，两个端点都属于区间内的整数输入。
ClosedInterval = Tuple[int, int]


@dataclass(frozen=True, order=True)
class Interval:
    """闭整数区间 ``[lo, hi]``。"""

    lo: int
    hi: int

    def __post_init__(self) -> None:
        if self.lo > self.hi:
            raise ValueError(f"非法区间：lo={self.lo} > hi={self.hi}")

    def __contains__(self, x: int) -> bool:
        return self.lo <= x <= self.hi

    def __len__(self) -> int:
        """区间内整数个数。"""
        return self.hi - self.lo + 1

    @property
    def length(self) -> int:
        """区间内整数个数（``len(interval)`` 的具名形式）。"""
        return self.hi - self.lo + 1

    @property
    def half_open(self) -> Tuple[int, int]:
        """转成半开整数切点 ``[lo, hi+1)``。"""
        return self.lo, self.hi + 1

    def as_pair(self) -> ClosedInterval:
        return self.lo, self.hi

    def contains_point(self, x: int) -> bool:
        return self.lo <= x <= self.hi


def merge_closed(intervals: Iterable[ClosedInterval]) -> List[ClosedInterval]:
    """合并相交或相邻（端点差 1）的闭区间，返回有序、不相交列表。"""
    ordered = sorted((int(a), int(b)) for a, b in intervals)
    merged: List[List[int]] = []
    for lo, hi in ordered:
        if not merged or lo > merged[-1][1] + 1:
            merged.append([lo, hi])
        elif hi > merged[-1][1]:
            merged[-1][1] = hi
    return [(a, b) for a, b in merged]


def cuts_from_closed(intervals: Sequence[ClosedInterval], domain_lo: int, domain_hi: int) -> List[int]:
    """把闭区间列表的边界转成半开切点并补上域端点。

    返回有序去重切点 ``c0 < c1 < ... < ck``，其中 ``c0 == domain_lo``、
    ``ck == domain_hi + 1``；相邻切点构成半开段 ``[c_i, c_{i+1})``。
    """
    cuts = {domain_lo, domain_hi + 1}
    for lo, hi in intervals:
        if lo < domain_lo or hi > domain_hi or lo > hi:
            raise ValueError(f"区间 {[lo, hi]} 超出域 [{domain_lo},{domain_hi}]")
        cuts.add(lo)
        cuts.add(hi + 1)
    return sorted(cuts)


def segments_from_cuts(cuts: Sequence[int]) -> List[Interval]:
    """切点序列 -> 闭整数段列表 ``[c_i, c_{i+1}-1]``。"""
    return [Interval(cuts[i], cuts[i + 1] - 1) for i in range(len(cuts) - 1)]


def find_last_true(lo: int, hi: int, pred: Callable[[int], bool]) -> Optional[int]:
    """在 ``[lo, hi]`` 上找单调谓词（真前缀）最后一个为真的位置。

    要求 ``pred`` 对 x 单调：形如 ``F(x) <= T``。若 ``pred(lo)`` 为假
    返回 ``None``；若 ``pred(hi)`` 为真返回 ``hi``。
    """
    if lo > hi:
        raise ValueError("空搜索域")
    if not pred(lo):
        return None
    if pred(hi):
        return hi
    left, right = lo, hi
    while left + 1 < right:
        mid = (left + right) // 2
        if pred(mid):
            left = mid
        else:
            right = mid
    return left


def find_first_true(lo: int, hi: int, pred: Callable[[int], bool]) -> Optional[int]:
    """在 ``[lo, hi]`` 上找单调谓词（真后缀）第一个为真的位置。

    要求 ``pred`` 单调：形如 ``F(x) >= T``。若 ``pred(hi)`` 为假
    返回 ``None``；若 ``pred(lo)`` 为真返回 ``lo``。
    """
    if lo > hi:
        raise ValueError("空搜索域")
    if not pred(hi):
        return None
    if pred(lo):
        return lo
    left, right = lo, hi
    while left + 1 < right:
        mid = (left + right) // 2
        if pred(mid):
            right = mid
        else:
            left = mid
    return right


def min_abs_witness(interval: Interval) -> int:
    """区间内 ``|x|`` 最小的点；并列时取较小的 x（负数侧优先）。

    区间几何直接给出 O(1) 答案：包含 0 则为 0；全负取最靠近 0 的 hi；
    全正取 lo。
    """
    if interval.lo <= 0 <= interval.hi:
        return 0
    if interval.hi < 0:
        return interval.hi
    return interval.lo


def decision_rank(decision: str) -> int:
    """决策排序辅助：LOCK 在前。"""
    return 0 if decision == LOCK else 1 if decision == ALLOW else 2
