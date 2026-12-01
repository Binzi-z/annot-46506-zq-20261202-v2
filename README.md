# 虚拟舱隔离规则 · 编译区间表防御性审计器

面向“离线隔离规则按 8–32 位有符号计数值判定是否锁住虚拟舱”的验真任务。
用 **Windows 自带 Python 3（仅标准库）** 实现：从权威逐阶段语义与编译后的
区间表/比较链出发，经区间与状态变更断点推导**所有受影响输入区间**，
求**最小见证**，并产出可由**独立小解释器**逐条复算的**分段证明**；
小位宽（8/9/10/12/16）完整穷举并与区间推导严格对账，32 位不逐值枚举
而用精确分区 + 边界/确定性样本施压；同时记录**单条规则变更后实际处理
的断点**。

> 题面仓库只提供 `task/PROMPT.txt` 与元数据夹具，未附具体规则/表格。
> 因此本方案按题述“旧规则逐阶段明确了取整、截断和饱和”构造了一套
> 完全确定、可复算的合成规则与编译靶标（含三类典型缺陷），审计器本身
> 对任意符合格式的区间表/比较链通用。所有产物由代码确定性生成。

## 一分钟运行

```powershell
# Windows PowerShell（本机已验证 Python 3.12.1；无需 pip 安装任何包）
$env:PYTHONUTF8=1
python -m auditor run            # 生成夹具 → 审计 → 穷举/采样 → 证明 → 变更记录
python -m unittest discover -s tests -v   # 31 个测试
python -m auditor.replay artifacts/proof_w8.json          # 独立小解释器复算
python -m auditor.replay artifacts/proof_chain_w8.json
python -m auditor.replay artifacts/proof_w32.json
python -m auditor change-log     # 仅重写 recordings/ 断点变更记录
# 或一键脚本：
powershell -ExecutionPolicy Bypass -File .\run_checks.ps1
```

`python -m auditor run` 结束时打印 `ALL CHECKS PASSED`（当前 17 项检查
全过），测试套件 `Ran 31 tests ... OK`，三份证明 replay 均 `REPLAY RESULT: OK`。

## 安全不变量与发现的缺陷

核心安全性质：**凡权威规格判定 LOCK 的输入，编译表不得判定 ALLOW**
（漏锁 `MISS_LOCK`，零容忍）；同时报告反向的假阳性 `FALSE_LOCK`。

合成靶标中植入并被审计器精确捕获的三类缺陷（与题面三个覆盖点一一对应）：

| 靶标文件 | 缺陷机制 | 受影响区间 | 最小见证 | 类别 |
|---|---|---|---|---|
| `tables/table_seeded_w8.json`（w32 同构 `table_seeded_w32.json`） | 高阈值闭包含 `s >= 4` 被编译器错编成严格 `s > 4`，可达值 `s=4` 段被下放 ALLOW | `[10, 13]`（4 点） | **x=10** | 🚨 漏锁 |
| 同上 | 截断在负数上误用地板除 `y//3` 而非向零截断，负余数使结果多 −1 跨过 `thr_lo=-3` | `[-9, -6]`（4 点） | **x=-6** | ⚠️ 假锁（负数分界） |
| `tables/chain_order_cancel_w8.json` | 比较链首匹配顺序错误：反向守卫 `x <= 0 → LOCK` 插在 `x <= 9 → ALLOW` 之前，顺序遮蔽失效 | `[-9, 0]`（10 点） | **x=0** | ⚠️ 比较顺序抵消的假阳性 |

关键见证的逐阶段复算（小解释器与审计参考实现一致）：

- **x=10（漏锁）**：`10 --round(4, tie 远离零)--> 12 --trunc/3 向零--> 4
  --sat[-10,9]--> 4`；`4 >= thr_hi=4`（闭包含）→ 规格 **LOCK**；
  旧表区间 `[-5,13]→ALLOW` → 冲突。
- **x=-6（负数分界假锁）**：`-6 --> -8`（负半格 tie 远离零）`--> trunc(-8/3)=-2`
  （向零；缺陷地板除得 `-3`）`--> -2`；`-2 > thr_lo=-3` → 规格 **ALLOW**；
  缺陷表 `[-128,-6]→LOCK` → 冲突。
- **x=0（顺序假阳性）**：流水线恒为 0 → 规格 **ALLOW**；缺陷链中
  `x <= 0 → LOCK` 先命中 → 表 **LOCK**。把 ALLOW 守卫调到错误守卫之前
  即可遮蔽它（测试 `test_hand_written_chain_order_swap_matters` 固化）。

对照基线 `tables/table_correct_w8.json` / `table_correct_w32.json`
由同一套精确语义编译，审计结果 **clean（零分歧）**，且 w8 逐值穷举零分歧。

## 权威规则语义（`auditor/spec.py` + `rules/rule_v1.json`）

位宽 `w ∈ [8,32]`，有符号域 `D_w = [-2^(w-1), 2^(w-1)-1]`。阶段严格按序、
全部精确整数运算：

1. **取整 round**：到 `round_R=4` 的最近倍数，等距 tie **远离零**
   （`round_away_to_multiple`：R=4 时 `-2→-4`、`2→4`、`-1→0`、`127→128`）；
2. **截断 trunc**：向零除以 `trunc_D=3`（`trunc_toward_zero`：
   `trunc(-8/3)=-2`，区别于地板除 `-3`）；
3. **饱和 sat**：钳位到 `[-10, 9]`；
4. **阈值 cmp**：双侧越界、端点闭包含——
   `LOCK iff s <= thr_lo(-3) 或 s >= thr_hi(4)`，否则 `ALLOW`。

参数全部来自 JSON，`RuleSpec`  dataclass 带校验（位宽、正值、阈值落在
饱和域内等）；`rules/rule_v2.json` 只把 `thr_hi` 改为 `5`，用于变更记录。

## 审计推导方法（32 位也不枚举）

流水线 `round → trunc → sat` 对整数输入**单调不降**，最终阈值判定只产生
两条射线。`auditor/audit.py`：

1. 用单调谓词二分（`intervals.find_last_true/find_first_true`，
   `O(log 2^w)` 次求值）精确定位规格状态变更断点 `a_low`
   （`max{x: F(x) <= -3}`）与 `b_high`（`min{x: F(x) >= 4}`）；
   w8/w32 均得 `a_low=-10, b_high=10`（与位宽无关，因阶段常量固定、
   尾部饱和）；
2. 收集**表格自身边界切点**（区间表行端点；比较链所有规则的 `bound` 与
   `bound+1` 保守超集）与规格切点，合并去重排序；
3. 切点把全域切成原子半开段 `[c_i, c_{i+1})`，每段内规格决策与表格决策
   都恒定，仅在段首锚点各求值一次即给整段定性；
4. 相邻同分歧类段合并为**受影响输入区间**，分类 `MISS_LOCK/FALSE_LOCK`；
5. 每区间给两个见证：下界锚点 `lo` 与 `|x|` 最小点
   （`min_abs_witness` 由区间几何 O(1) 给出：含 0 则 0、全负取 hi、全正取 lo）；
   小位宽再用按 `(abs(x), x)` 全序扫描证明其最小性；
6. `BreakpointRecorder` 记录推导中实际取用的每个断点（序号/来源/坐标）。

审计器只依赖表格协议 `decide(x)` 与 `cut_points()`，因此区间表与比较链
共用同一套推导；对任意表格通用（测试中“全 ALLOW 灾难表”被推导出
`[-128,-10]` 与 `[10,127]` 两条完整漏锁射线，共 237 点）。

## 分段证明与小解释器

- `auditor/proof.py` 生成自包含证明 `artifacts/proof_<target>.json`
  （格式 `cabin-piecewise-proof/v1`）：内嵌规则参数、整张表格、每段的
  小脚本指令 `input/round_away/trunc_zero/sat/cmp_outside`、期望轨迹、
  端点/探针/见证断言、区间覆盖拼接声明与交叉验证摘要；
  同时渲染中文 `proof_*.md` 分段证明表。
- `auditor/replay.py` 是**独立小解释器**：只导入标准库，**不导入审计器
  模型**，阶段算子用直白写法重实现，自带区间线性扫描/比较链首匹配查询。
  它逐段执行脚本、比对轨迹与全部断言、复算探针与两端点的双方决策、
  复算见证、校验段区间首尾相接无缝无叠铺满全域，并复核受影响清单。
  CLI 退出码 0/1；测试证明**篡改期望轨迹或覆盖拼接都会被拒绝**。

```
artifacts/proof_w8.json          5 段 / 67 断言 / 2 见证检查   replay OK
artifacts/proof_chain_w8.json    8 段 / 106 断言 / 2 见证检查  replay OK
artifacts/proof_w32.json         5 段 / 67 断言 / 2 见证检查   replay OK
```

## 题面要求 → 证据落点（覆盖矩阵）

| 要求 | 实现 | 证据 |
|---|---|---|
| Windows Python 标准库防御性审计器 | `auditor/` 全包仅用 stdlib（json/dataclasses/pathlib/random/bisect/unittest） | `run_checks.ps1` |
| 从区间及状态变更推导所有受影响输入区间 | `audit.py` 切点细化 + 射线二分 + 合并 | `artifacts/audit_report.json`、`segments/affected` |
| 最小见证 | 几何最小 `|x|` + 小位宽全序验证 | `enumeration_small_widths.json` 的 `witness_details`；测试 |
| 小解释器可复算的分段证明 | `proof.py` + `replay.py` | 3 份 proof + `python -m auditor.replay` |
| 小位宽完整穷举 | w=8/9/10/12/16 全量 71,424 点 + 链 256 点 | `artifacts/enumeration_small_widths.json`；`test_small_width_suite_full` |
| 负数分界 | `-128` 域下界、`-2/-6` 负 tie 与截断方向 | `coverage_cases` 8 个具名用例；`TestStageSemantics` |
| 截断后仍可被阈值拒绝 | x=15（16→5，截断非恒等，仍 `>=4` LOCK）+ x=7 对照（→2 ALLOW） | `truncation_active_still_locked_15` 等用例断言 |
| 比较顺序抵消的假阳性 | 比较链靶标 + 顺序调换对照测试 | `proof_chain_w8`、`test_hand_written_chain_order_swap_matters` |
| 32 位样本不逐值枚举 | 精确分区 + 2,000 固定种子 PRNG + 极端/切点邻域/手工锚点共 2,038 样本 | `artifacts/sample_w32.json`；`test_w32_sample_check` |
| 记录单条规则变更后实际处理的断点 | `change_log.py` 三 run（旧规旧表/新规旧表/新规重编译）+ 断点 diff | `recordings/rule_change_breakpoints.json/.md`；`TestRuleChangeLog` |
| 对照结果 | 正确编译表 w8/w32 clean | `tables/table_correct_*.json`、检查项 `correct_table_*_clean` |

### 单条规则变更的断点记录（摘要）

唯一语义变更 `thr_hi: 4 → 5`（`rule_id` 版本元数据忽略，语义叶子数=1）。
在 8 位与 32 位域上，新规则 × **同一张旧靶标表**审计时，实际处理断点
坐标集合由 `[-128, …, -10, -9, -5, 10, 14, 128]`（w8）变为
`[-128, …, -10, -9, -5, 14, 128]`：规格高侧断点按来源配对
`spec_high_ray_start: 10 → 14`，坐标集移除 `10`（`14` 本就是旧表的
严格缺陷起点）。受影响区间 2 → 1：`[10,13]` 漏锁因新阈值分界恰好与旧
缺陷边界重合而“被规则变更掩盖”（最小见证 `[10] → []`），但 `[-9,-6]`
假锁仍在；用新规则重编译的对照表射线边界 `a_low=-10, b_high=14`、
审计零分歧。记录文件保留每轮全部断点事件（序号/来源/坐标/说明）与分段表。

## 目录结构

```
auditor/
  spec.py        权威阶段语义 + RuleSpec/JSON 载入（参考实现）
  intervals.py   闭区间、半开切点、单调二分、最小见证几何
  tables.py      IntervalTable/ChainTable 后端 + 正确/缺陷编译器 + 夹具生成
  audit.py      切点分区、受影响区间、最小见证、断点记录器
  proof.py       分段证明文档构建 + 中文 Markdown 渲染
  replay.py      独立小解释器（CLI：python -m auditor.replay <proof.json>）
  enumerate.py   小位宽完整穷举 + 区间推导严格对账 + 8 个边界用例
  sample32.py    32 位边界/邻域/确定性样本测试（不枚举）
  change_log.py  单规则变更断点处理记录与 diff（CLI：python -m auditor change-log）
  run_all.py     端到端编排，写 artifacts/
  __main__.py    python -m auditor 子命令入口
rules/           rule_v1.json（基线）、rule_v2.json（仅 thr_hi=5）
tables/          table_correct_w8/w32、table_seeded_w8/w32、chain_order_cancel_w8
tests/           test_fixture.py（题面元数据夹具，保留）+ test_auditor.py（30 个新测试）
artifacts/       审计报告、三份 proof(json/md)、穷举/采样 JSON、run_manifest
recordings/      rule_change_breakpoints.json/.md
run_checks.ps1   Windows 一键校验
```

`artifacts/` 与 `recordings/` 在 `.gitignore` 中（运行输出目录）；
`rules/`、`tables/` 是可复现输入夹具，`python -m auditor build-fixtures`
会确定性重建（无时间戳、无随机漂移；32 位样本 PRNG 固定种子 `20261202`）。

## 复现实验的退出码与CI 友好性

- `python -m auditor run`：17 项自检全过返回 0，否则 1；
- `python -m unittest discover -s tests`：31 测试 OK 返回 0；
- `python -m auditor.replay <proof>`：复算通过返回 0，断言/覆盖失败返回 1；
- 测试中包含对证明文档的篡改攻击用例，确认解释器不是“橡皮图章”。

## 边界与诚实声明

- 本方案的规则参数与缺陷是**为验真任务构造的合成夹具**（`fixture.json`
  亦声明 `synthetic: true`）；审计器的推导/证明/对账机制不依赖这些具体
  数字，换用真实 `rules/*.json` 与编译表 JSON（同一格式）即可直接审计。
- 分段证明保证“段内决策恒定”依赖：切点覆盖了全部规格决策边界（由单调
  二分精确求得）与全部表格边界；小位宽另有逐值穷举作为独立真值背书，
  32 位由断点邻域 + 固定种子大样本与分区结论逐点对账。
- 未使用任何第三方库或网络访问；`git` 不在当前 shell PATH 中不影响运行。
