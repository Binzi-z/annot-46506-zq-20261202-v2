"""旧规则的权威逐阶段语义（Windows Python 标准库，纯整数）。

场景：合成的 ``w`` 位有符号计数（``w`` ∈ [8, 32]）落在域
``D_w = [-2**(w-1), 2**(w-1)-1]``。旧规则按固定顺序逐阶段规定：

1. ``round``  —— 按量化步长 ``round_R`` 取整到最近倍数，等距 tie 远离零
                  （round-half-away-from-zero），负数边界因此与 Python
                  默认的 round / 银行家舍入 / 向下取整都不同；
2. ``trunc``  —— 向零截断除以 ``trunc_D``（C 风格，``trunc(-4/3) = -1``，
                  而不是 floor 的 -2）；
3. ``sat``    —— 饱和钳位到有符号守卫区间 ``[sat_lo, sat_hi]``；
4. ``cmp``    —— 双侧阈值判定，闭区间包含端点：
                  LOCK 当且仅当 ``s <= thr_lo`` 或 ``s >= thr_hi``。

审计器把本模块作为“规格（spec）”，把编译产物（区间表/比较链）作为
“被审对象（table）”。两者的任何分歧都由 audit 模块精确推导。
"""

from __future__ import annotations

import json
from dataclasses import dataclass, asdict
from pathlib import Path
from typing import Any, Dict

LOCK = "LOCK"
ALLOW = "ALLOW"
DECISIONS = (LOCK, ALLOW)

MIN_WIDTH = 8
MAX_WIDTH = 32


def domain_bounds(width: int) -> tuple[int, int]:
    """返回 w 位有符号整数域 ``(lo, hi)``（闭区间）。"""
    if not isinstance(width, int) or not (MIN_WIDTH <= width <= MAX_WIDTH):
        raise ValueError(f"width 必须是 {MIN_WIDTH}..{MAX_WIDTH} 的整数，收到 {width!r}")
    return -(1 << (width - 1)), (1 << (width - 1)) - 1


def round_away_to_multiple(x: int, R: int) -> int:
    """把 ``x`` 舍入到 ``R`` 的最近倍数；恰好半格时远离零。

    例：R=4 时 ``round(-2)=-4``、``round(2)=4``、``round(-1)=0``、
    ``round(127)=128``（取整可能越过 w 位域上界，这是旧规则允许的，
    后续截断/饱和阶段处理）。
    """
    if not isinstance(R, int) or R <= 0:
        raise ValueError(f"round_R 必须是正整数，收到 {R!r}")
    if x >= 0:
        q, rem = divmod(x, R)
        if rem * 2 >= R:  # 半格或超过半格 -> 向上（远离零）
            q += 1
        return q * R
    mag = -x
    q, rem = divmod(mag, R)
    if rem * 2 >= R:
        q += 1  # 幅度增大 -> 向更负方向（远离零）
    return -q * R


def trunc_toward_zero(y: int, D: int) -> int:
    """向零截断除以 ``D``：``trunc(y/D)``，余数丢弃，符号保留。"""
    if not isinstance(D, int) or D <= 0:
        raise ValueError(f"trunc_D 必须是正整数，收到 {D!r}")
    if y >= 0:
        return y // D
    return -((-y) // D)


def clamp_saturate(v: int, lo: int, hi: int) -> int:
    """饱和钳位到 ``[lo, hi]``。"""
    if lo > hi:
        raise ValueError(f"饱和区间非法：sat_lo={lo} > sat_hi={hi}")
    if v < lo:
        return lo
    if v > hi:
        return hi
    return v


@dataclass(frozen=True)
class StageTrace:
    """单个输入走完四个阶段的完整轨迹（证明与测试都用它）。"""

    x: int
    rounded: int
    truncated: int
    saturated: int
    low_hit: bool
    high_hit: bool
    decision: str

    def as_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class RuleSpec:
    """一条（或一版）离线隔离规则的全部参数。

    阈值策略固定为双侧“越界即锁”，端点闭包含；参数均可由 JSON 载入，
    以便 ``change_log`` 只改单条规则参数并记录断点变化。
    """

    width: int = 8
    round_R: int = 4
    round_tie: str = "away_from_zero"
    trunc_D: int = 3
    trunc_mode: str = "toward_zero"
    sat_lo: int = -10
    sat_hi: int = 9
    thr_lo: int = -3
    thr_hi: int = 4
    policy: str = "outside_inclusive"
    rule_id: str = "rule-v1"

    def __post_init__(self) -> None:
        domain_bounds(self.width)  # 校验位宽
        if self.round_R <= 0 or self.trunc_D <= 0:
            raise ValueError("round_R / trunc_D 必须为正整数")
        if self.round_tie != "away_from_zero":
            raise ValueError(f"本实现只声明 round_tie='away_from_zero'，收到 {self.round_tie!r}")
        if self.trunc_mode != "toward_zero":
            raise ValueError(f"本实现只声明 trunc_mode='toward_zero'，收到 {self.trunc_mode!r}")
        if self.policy != "outside_inclusive":
            raise ValueError(f"未知 policy {self.policy!r}")
        if self.sat_lo > self.sat_hi:
            raise ValueError("sat_lo 不得大于 sat_hi")
        if self.thr_lo > self.thr_hi:
            raise ValueError("thr_lo 不得大于 thr_hi")
        # 阈值应落在饱和输出可达区间内（本夹具的设计前提；否则该侧射线为空）
        if not (self.sat_lo <= self.thr_lo <= self.sat_hi):
            raise ValueError("thr_lo 必须位于饱和区间内")
        if not (self.sat_lo <= self.thr_hi <= self.sat_hi):
            raise ValueError("thr_hi 必须位于饱和区间内")

    @property
    def domain_lo(self) -> int:
        return domain_bounds(self.width)[0]

    @property
    def domain_hi(self) -> int:
        return domain_bounds(self.width)[1]

    # -- 逐阶段（证明解释器之外的“参考实现”，审计器本体使用） -------------
    def round_stage(self, x: int) -> int:
        return round_away_to_multiple(x, self.round_R)

    def trunc_stage(self, y: int) -> int:
        return trunc_toward_zero(y, self.trunc_D)

    def sat_stage(self, z: int) -> int:
        return clamp_saturate(z, self.sat_lo, self.sat_hi)

    def low_lock_pred(self, s: int) -> bool:
        return s <= self.thr_lo

    def high_lock_pred(self, s: int) -> bool:
        return s >= self.thr_hi

    def stage_trace(self, x: int) -> StageTrace:
        y = self.round_stage(x)
        z = self.trunc_stage(y)
        s = self.sat_stage(z)
        low_hit = self.low_lock_pred(s)
        high_hit = self.high_lock_pred(s)
        decision = LOCK if (low_hit or high_hit) else ALLOW
        return StageTrace(x, y, z, s, low_hit, high_hit, decision)

    def decide(self, x: int) -> str:
        return self.stage_trace(x).decision

    def lock_bool(self, x: int) -> bool:
        return self.decide(x) == LOCK

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "RuleSpec":
        known = {f for f in cls.__dataclass_fields__}  # type: ignore[attr-defined]
        return cls(**{k: v for k, v in data.items() if k in known})


def load_rule(path: str | Path) -> RuleSpec:
    """从 JSON 载入规则参数（UTF-8）。"""
    raw = json.loads(Path(path).read_text(encoding="utf-8"))
    return RuleSpec.from_dict(raw)


def write_rule(rule: RuleSpec, path: str | Path) -> Path:
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(
        json.dumps(rule.to_dict(), ensure_ascii=False, indent=2, sort_keys=True) + "\n",
        encoding="utf-8",
    )
    return path
