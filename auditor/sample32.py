"""32 位域样本测试：不逐值枚举（2^32 不可行也不必要）。

审计器的区间推导本身是精确的（二分定位断点 + 切点分段），本模块用三类
样本来独立施压并对账：

1. 域极端值与断点邻域（每个切点/射线边界 ±2，含负分界 -2^31）；
2. 题面关注的手工锚点（0、±1、±6、±9、±10、13/14/15 等）；
3. 固定种子的确定性均匀样本（``random.Random(20261202)``），
   每个样本同时比对规格、表格与“它所属审计段”的结论。

任何样本与区间分区结论冲突都会记录为 failure。
"""

from __future__ import annotations

import bisect
import random
from typing import Any, Dict, List, Optional, Sequence

from .audit import AuditResult
from .spec import RuleSpec

SEED = 20261202
N_RANDOM = 2000
NEIGHBOR_RADIUS = 2

CRAFTED_POINTS: Sequence[int] = (
    0, 1, -1, 2, -2, 3, -3, 4, -4, 5, -5, 6, -6, 7, -7, 8, -8, 9, -9,
    10, -10, 11, 12, 13, 14, 15, 16, 17, -128, 127,
)


def build_sample_points(result: AuditResult, n_random: int = N_RANDOM, seed: int = SEED) -> List[int]:
    rule = result.rule
    L, H = rule.domain_lo, rule.domain_hi
    points = set(CRAFTED_POINTS)

    # 域极端。
    points.update((L, L + 1, L + 2, H, H - 1, H - 2))

    # 所有切点与射线边界的邻域。
    anchors = list(result.cuts)
    if result.a_low is not None:
        anchors.append(result.a_low)
    if result.b_high is not None:
        anchors.append(result.b_high)
    for c in anchors:
        for d in range(-NEIGHBOR_RADIUS, NEIGHBOR_RADIUS + 1):
            p = c + d
            if L <= p <= H:
                points.add(p)

    # 确定性伪随机均匀样本（不依赖系统时间，结果可复现）。
    rng = random.Random(seed)
    for _ in range(n_random):
        points.add(rng.randint(L, H))

    return sorted(points)


def run_w32_sample_check(
    rule32: RuleSpec,
    table32,
    result32: AuditResult,
    n_random: int = N_RANDOM,
    seed: int = SEED,
) -> Dict[str, Any]:
    assert rule32.width == 32
    points = build_sample_points(result32, n_random=n_random, seed=seed)
    cuts = result32.cuts
    failures: List[Dict[str, Any]] = []
    category_counts = {"extreme": 0, "boundary_neighborhood": 0, "crafted": 0, "random": 0}
    checked = 0
    mismatch_hits: List[Dict[str, Any]] = []

    extreme_set = {rule32.domain_lo, rule32.domain_hi, rule32.domain_lo + 1,
                   rule32.domain_hi - 1, rule32.domain_lo + 2, rule32.domain_hi - 2}
    crafted_set = set(CRAFTED_POINTS)
    boundary_set = set()
    for c in list(result32.cuts) + [result32.a_low, result32.b_high]:
        if c is None:
            continue
        for d in range(-NEIGHBOR_RADIUS, NEIGHBOR_RADIUS + 1):
            boundary_set.add(c + d)

    for x in points:
        checked += 1
        if x in extreme_set:
            category_counts["extreme"] += 1
        elif x in boundary_set:
            category_counts["boundary_neighborhood"] += 1
        elif x in crafted_set:
            category_counts["crafted"] += 1
        else:
            category_counts["random"] += 1

        spec_dec = rule32.decide(x)
        table_dec = table32.decide(x)

        # 定位 x 所属审计原子段（cuts 为半开切点）。
        idx = bisect.bisect_right(cuts, x) - 1
        seg = result32.segments[idx] if 0 <= idx < len(result32.segments) else None
        seg_spec = seg.spec_decision if seg else None
        seg_table = seg.table_decision if seg else None

        if spec_dec != seg_spec or table_dec != seg_table:
            failures.append(
                {"x": x, "spec": spec_dec, "table": table_dec,
                 "segment_spec": seg_spec, "segment_table": seg_table}
            )
        if spec_dec != table_dec:
            mismatch_hits.append(
                {"x": x, "spec": spec_dec, "table": table_dec,
                 "segment_id": seg.seg_id if seg else None}
            )

    # 已知植入缺陷在 32 位域上的关键见证必须被样本直接命中
    # （区间表靶标的两类缺陷见证为 10（漏锁）与 -6（假锁）；
    # x=0 的顺序抵消假阳性属于比较链靶标，不在此表）。
    must_hit = [10, -6] if table32.metadata.get("defects") else []
    must_hit_rows: List[Dict[str, Any]] = []
    for x in must_hit:
        sd = rule32.decide(x)
        td = table32.decide(x)
        must_hit_rows.append({"x": x, "spec": sd, "table": td, "disagree": sd != td})

    return {
        "mode": "sampled boundary + deterministic PRNG checks (no value-by-value enumeration)",
        "width": 32,
        "domain_size": 1 << 32,
        "enumerated_value_by_value": False,
        "seed": seed,
        "n_random": n_random,
        "samples_evaluated": checked,
        "category_counts": category_counts,
        "partition_consistency_failures": failures,
        "sample_mismatch_points": mismatch_hits,
        "known_defect_witnesses": must_hit_rows,
        "all_samples_consistent_with_partition": not failures,
    }
