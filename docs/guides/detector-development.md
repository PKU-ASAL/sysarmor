# Detector 开发指南

本文说明如何为 SysArmor Streaming 开发云端 Detector，包括输入/输出合同、模块边界、状态和测试方式。Detector 复用标准化事实和共享 ProvenanceGraph；新增 Detector 只需实现合同、注册组件并在 Policy 中启用。

批处理性能指标 `graph_rebuild_calls` 表示本次 `_apply_batch` 实际执行的
`ProvenanceGraph.from_events()` 次数：同一作用域批末重建一次计 1，有序增量更新计 0。
它不包含批处理外的 restore/cleanup 建图。原 `graph_rebuild_count` 累计的是逐记录重建
标志，已停止输出；历史报告中的该字段不能按实际调用次数解释。Metrics Topic 与离线
回放均在批次结果的 `metrics` 中携带新字段。

## 1. 目标与原则

Detector 开发遵循三条原则：

1. **输入标准化**：只消费框架提供的 Event、Signal、ProvenanceGraph 和上下文。
2. **结果自洽**：每个 Finding 同时包含结论、证据、contributors 和稳定关联键。
3. **边界清晰**：算法不直接访问 Kafka、OpenSearch、PostgreSQL 或 Agent 私有状态。

## 2. 输入合同：最小事实原子 + 分级视图

### 2.1 普适底层是 `NormalizedEvent`

Detector 只接受标准化输入，不碰 Kafka、protobuf 解码、原始日志。**`NormalizedEvent` 是「最小事实原子」**——图、序列、特征、时序图都能从事件流派生。所以只要提供事件流，任何模型都能自给自足，合同不需要预判每个模型要什么视角。

```python
@dataclass
class DetectorInputs:
    events: EventWindow             # 普适底层：窗口内 NormalizedEvent 流（任何模型都能从中构建一切）
    signals: tuple[Signal, ...]     # 所有 Signal，统一存储，见 2.3
    graph: ProvenanceGraph | None   # 便捷视图：基础层预构建，可选（None = 框架不构建）
    context: AnalysisContext
    policy: DetectionPolicy | None  # 平台经 Broadcast State 分发的策略上下文（cloud_rules/endpoint_rules/converge），不在 required_inputs 里
    delta: DetectorDelta            # 本次新增、过期及图变化；旧 Detector 可继续读取完整快照
```

`DetectorDelta` 包含 `new_events`、`new_signals`、过期引用、受影响节点/边及
`graph_rebuilt`。框架按 `required_inputs` 与本次变化的交集调度 Detector；未使用
Delta 的 Detector 仍可读取有 TTL/容量上限的完整快照。Nodlink 等增量算法应优先
消费 changed node/edge，只传播受影响区域。

Event 会同时标记 `NORMALIZED_EVENT` 与 `PROVENANCE_EDGE` 发生变化。框架只判断
变化集合与 Detector 声明是否相交，不按 RULE/MODEL/GRAPH/SYSTEM 硬编码调度分支；
因此仅依赖图的 Detector，以及消费任意类型 Signal 的图 Detector，都不会被快捷
路径漏掉。执行前还要求声明的输入类别在当前窗口内齐备，例如 `SIGNAL +
PROVENANCE_EDGE` Detector 在窗口尚无 Signal 时不会被纯 Event 空转唤醒。
该 eligibility 判断在快速路径和逐 Detector 编排中复用同一实现；若变化命中但输入
暂不齐备，框架只保留 `graph_rebuilt=True`，待输入齐备后从完整快照重建，不积累
重复 Event 对象。

### 2.2 三级抽象与成本分级

| 抽象 | 谁构建 | 成本 | 对应 PIDSMaker | 适用 Detector |
|---|---|---|---|---|
| `events`（原始事实） | Normalize | 一次、流式共享 | 原始日志 | 任何模型自给自足 |
| `graph`（便捷视图） | Provenance Builder | 一次、多 Detector 共享 | 默认构图 | 轻量 Detector（rule/shortest-path） |
| Detector 自建视图 | Detector 自己 | 每个算法独立 | 独立 construction | 专用派生状态（如 nodlink 的 ISG/Hopset） |

- `graph` 是**可选优化，不是强制**：Detector 在 `required_inputs` 里声明要 `events`、`graph` 还是两者。Nodlink 首版复用共享 ProvenanceGraph，再从中维护算法私有的 ISG/Hopset；其他模型只有确有不同构图语义时才从 Event 自建视图。
- 自建视图的成本先靠 `state_requirements` 约束和指标观测；只有实测需要时才拆独立 Job（见第 8 节），守住「数据只消费一次」的流式底线。

### 2.3 `signals` 统一存储，派生视图过滤

**Candidate 不是独立消息类型**。所有检测发现都使用 `Signal`；`stage` 表示发现的成熟度，`detector_kind` 表示产生方式：

```proto
enum DetectorKind { UNSPECIFIED=0; RULE=1; MODEL=2; GRAPH=3; SYSTEM=4; }
enum SignalStage  { UNSPECIFIED=0; CANDIDATE=1; CONCLUSION=2; }
```

例如，端侧模型输出是 `where=ENDPOINT + detector_kind=MODEL + stage=CANDIDATE` 的
`Signal`，下文简称 `MODEL+CANDIDATE Signal`。规则候选、模型候选和图检测结论
不是三种消息，而是同一数据结构的不同分类。

`DetectorKind` 已有 5 个值（GRAPH/SYSTEM 预留给未来），因此输入统一为一个
`signals` 集合，框架只提供便捷的派生视图：

```python
@property
def candidates(self):   # detector_kind==MODEL and stage==CANDIDATE
    return tuple(s for s in self.signals
                 if s.detector_kind == MODEL and s.stage == CANDIDATE)

@property
def conclusions(self):  # stage==CONCLUSION
    return tuple(s for s in self.signals if s.stage == CONCLUSION)
```

- 存储统一、访问便捷（Detector 不手写 filter）、可拓展（GRAPH/SYSTEM 自动进入 signals）。
- **保留的区分只在一处**：数据层对 `MODEL+CANDIDATE Signal` 做强引用校验（Normalize/Gateway 要求其 `event_ref` 必须解析到当前批次）。这是数据完整性合同，本质是「字段过滤 + 校验」，不产生新的消息类型。
- **Terminal 不是 Signal 字段**：Terminal 是 Nodlink 在图内赋予节点的算法角色。Detector 根据 `MODEL+CANDIDATE Signal` 的 process entity 和 `event_refs` 映射 Terminal，不把算法内部状态写回公共输入合同。

### 2.4 `required_inputs` 开放枚举

```python
class RequiredInput(StrEnum):
    NORMALIZED_EVENT = "normalized_event"
    SIGNAL = "signal"              # 所有 Signal（细分用派生视图）
    PROVENANCE_EDGE = "provenance_edge"
```

未来可扩展（如 `PROVENANCE_GRAPH_SNAPSHOT`），不改已有 Detector。

## 3. Detector 合同

逻辑接口（Python Protocol，PyFlink Job 内抽象，不进 Kafka，无需 proto）：

```python
class Detector(Protocol):
    name: str                  # 如 "rule-correlation-v1"
    version: str               # 如 "1"
    required_inputs: tuple[RequiredInput, ...]
    signal_kinds: frozenset[int] | None  # 可激活本 Detector 的 Signal kind；None 表示全部
    state_requirements: StateRequirements
    def analyze(self, inputs: DetectorInputs) -> DetectionResult: ...
    def diagnostics(self) -> dict: ...
```

`DetectorInputs` 是框架按 `required_inputs` 组装的只读视图——Detector 声明了什么，就只拿到什么，不暴露多余运行时状态。`NORMALIZED_EVENT` 控制 `events`，`SIGNAL` 控制 `signals`，`PROVENANCE_EDGE` 控制 `graph` 及节点/边变化；`context`、`policy`、`delta` 和该 Detector 自己的 `detector_state` 始终由框架提供。

### Detector SDK

`Detector` 合同、`DetectorInputs`/`DetectionResult` 等数据结构、状态键推导和
`DetectorRegistry` 统一由 **`detector_sdk`** 包提供
（`apps/streaming/src/detector_sdk/`）。它只依赖生成的 protobuf 契约，不 import
`streaming.*`、Flink、Kafka 或 OpenSearch，因此是编写新算法时唯一需要依赖的稳定面。
SDK **不会自我注册**：裸 `import detector_sdk` 得到空注册表，由装配方决定装入什么。

`streaming.detectors.contracts` 与 `streaming.detectors.registry` 保留为指向 SDK 的
导入路径别名——它们是**同一对象**，不是第二份定义，因此既有调用方、`mock.patch`
与子类隔离测试都不受影响。

### 声明式选择

启用/禁用由 **policy bundle** 声明，`DetectorRegistry` 按 name 实例化：

```python
policy.detectors = ["rule-correlation-v1", "nodlink"]

detectors = DetectorRegistry.build(policy.detectors)  # 未知 name 当场报错（白名单）
```

内置 Detector 的清单集中在 `streaming/detectors/catalog.py`：

```python
BUILTIN_DETECTORS = {
    RuleCorrelationDetector.name: RuleCorrelationDetector,
    NodlinkDetector.name: NodlinkDetector,
}
```

`name → constructor` 用 dict 映射（而非 PIDSMaker 的 if/elif），因为 Detector 数量会持续增长。灰度、A/B、按 tenant/scope 选择都退化为「改 policy 名单」。运行时由 `DetectorRegistry.build(policy.detectors)` 实例化；空名单才使用平台内置默认名单，未知名称立即失败。

`catalog.py` 不是「只增不改」的清单：policy 省略 `detectors` 时会回落到**全部已注册
名称**，所以向 catalog 增加一项，等于让所有未显式声明名单的 policy 都开始运行它。

**新增一个 Detector 需要三步**：实现 `detector_sdk.Detector` 合同 → 在 `catalog.py`
登记 → 在 policy 名单中启用。同时必须同步 Manager 侧
`apps/manager/internal/adapters/outbound/kafka/policy_snapshot.go` 的 `knownDetectors`
白名单，否则 Manager 会以「未知 Detector」为由拒绝发布 policy。
`test/contracts/test_streaming_architecture.py` 用一致性测试锁住这两份清单。

### 算法参数注入：当前决策与将来接缝

Detector 构造函数当前**不接收参数**，`DetectorRegistry.build` 直接调 `constructor()`。
这是有意为之：两个内置 Detector 都没有需要外部注入的算法参数，而唯一可配置的候选
（Nodlink 的 Campaign 分数线与容量上限、rule-correlation 的风险分值）属于算法内部
常量——放进运行时配置会让判定逻辑随策略漂移，破坏「同一 Policy 可重算同一结果」。

将来确有**非性能调优类**的参数需求时再开启，且需同时满足：

1. 出现真实的参数消费者，而非假设中的复用；
2. Manager 有策略编写入口（API/CLI/UI），否则参数只能手改数据库；
3. CI 具备完整 protoc 工具链，能同步生成 Go 与 Python 契约。

届时走 policy 通道：字段加在 `DetectionPolicy`，签名从 `build(names)` 扩展为
`build(names, configs=None)`，**默认零参构造行为保持不变**，因此现有 Detector 与既有
状态键完全不受影响。Nodlink 的分数线与容量上限仍留在算法内部，不进配置通道。

`signal_kinds` 是 Detector 自己声明的轻量激活条件，不是 Flink 的算法分支，也不会
过滤传入的统一 Signal 快照。当前 rule-correlation 声明 RULE，Nodlink 声明 MODEL；
最短路径是 Evidence provider，不是 Detector。输入 Signal 本身的 AnalysisArtifact
投影与云端 Detector 调度相互独立，因此没有可运行云端算法时，端侧模型 Signal 仍会
正常投影。

### 状态需求

```python
@dataclass
class StateRequirements:
    keyed: bool            # 是否独立 keyed state
    ttl_ns: int = 0        # 0 表示复用基础层 TTL
    version: int = 1       # 状态版本，升级触发迁移
```

有状态 Detector 通过纯函数合同读写状态：`DetectorInputs.detector_state` 是框架从
Flink keyed MapState 恢复的不透明 bytes，`DetectionResult.state_update` 是本次更新。
状态 key 为 `name@algorithm-version/state-state-version`；未声明 `keyed=True` 却返回
状态会显式失败。每个状态另存独立 expiry；`ttl_ns=0` 复用 Agent 基础 TTL，非零值
使用 Detector 自己的 TTL，timer 和下一次输入都会删除过期状态。首次无精确版本状态
或发现同名旧版本时，框架删除旧 key，并以空状态和 `graph_rebuilt=True` 传入当前完整
有界快照；不做隐式状态迁移。发生 restore 或 timer 后图重建时，Detector 也必须以
当前有界快照重建自己的派生状态，不能继续沿用过期节点。

Flink keyed state 的逻辑边界是 `tenant_id + agent_id`。`scenario`、`workload` 等只
作为标签参与查询和报告，不切割 Agent 内跨进程攻击链。AgentAnalysisContext 负责
有限窗口内的 Event、Signal、ProvenanceGraph 和发射去重状态；scope 不是事件族，
事件是否属于同一攻击链仍由 lineage、共享实体和可验证图路径决定。

Flink keyed state 是权威状态。TaskManager Python 堆中的 AgentAnalysisContext 只是
LRU 加速缓存，同时限制为最多 64 个 scope、合计最多 100000 条记录；单个活跃 scope
可以独占记录上限。淘汰后从 keyed state 恢复，并强制 `graph_rebuilt=True`。乱序
Event 会先按 event-time 重排内存窗口，再全量重建图，避免到达顺序改变等长路径
选择或把已重写的 ListState 再次追加乱序。

Normalize 将一个上行 `DataBatch` 封装为一个 `NormalizedTelemetryBatch`，Detection
按 Batch 而不是按单条 normalized record 调用 Python 状态逻辑。Batch 保留每条
Event/Signal 的 context、sequence 和引用。标准流只接受 Batch 合同，不保留旧版单条
`NormalizedTelemetry` 解码分支。Flink 的 Batch 边界来自上行最多 256 条的合同，
Detection 不新增 Kafka topic，也不在 Python 堆里维护未 checkpoint 的长期缓冲。
Flink managed `ListState` 内部仍按单条 `NormalizedTelemetry` 保存记录，这是运行时状态
布局，不是 Kafka 输入兼容；恢复使用独立的内部解码函数，不能与 wire Batch 解码混用。

每个 Agent 只维护一个最早 cleanup timer，并把 expiry 向上合并到 1 秒桶。timer 到期
后一次淘汰该桶内全部记录，再登记下一个桶；状态最多额外保留不到 1 秒。禁止为每条
Event 注册独立 timer，否则窗口到期时会出现逐 Event 全量恢复/过滤/重写的 O(n²)
timer 风暴。
Timer 回调先按 Flink current key 查询 LRU；命中时直接清理内存上下文，不从
ListState 逐条恢复 protobuf。只有 cache miss 才从 Flink 权威状态恢复，避免活跃
单 Agent 在 Beam state channel 上重复搬运整个窗口。

## 4. 输出合同：DetectionResult 与 DetectionFinding

所有算法统一输出。`DetectionResult.findings` 是 Detector 的唯一语义结果；每个 Finding
绑定一个结论、一张 EvidenceSubgraph 和它的 contributors。Nodlink 与
`rule-correlation-v1` 已按此输出，最短路径只作为 Evidence provider 被复用。术语和
对象层次见 [检测概念](../concepts/detection.md)。

```python
@dataclass
class DetectionResult:
    algorithm_name: str
    algorithm_version: str
    derived_signals: tuple[Signal, ...]      # 新 Cloud Signal
    findings: tuple[DetectionFinding, ...]
    diagnostics: dict                        # 状态诊断
```

Finding 合同：

```python
@dataclass
class DetectionFinding:
    correlation_key: str
    conclusion: Signal
    evidence: EvidenceSubgraph
    contributors: tuple[Signal, ...]
    event_refs: tuple[str, ...]
    edge_refs: tuple[str, ...]
    signal_refs: tuple[str, ...]
    node_scores: dict[str, float]

@dataclass
class DetectionResult:
    algorithm_name: str
    algorithm_version: str
    findings: tuple[DetectionFinding, ...]
    diagnostics: dict
    state_update: bytes | None
```

Nodlink 可将端侧 `local_rarity` 按 Terminal 节点记录到 `node_scores`，供 Investigation
解释结果；rule 类 Detector 可以留空。`node_scores` 不是第二套云端模型的接口，也不
改变统一 Signal/Evidence 输出。每个结果必须携带 policy ID/version、输入窗口、
watermark，保证可审计、可重算、可比较。

跨进程传输仍走 `AnalysisArtifact`（只载 signal/incident），Detector 不直接写 OpenSearch。
Investigation 只消费通用 `DetectionResult`：每个 Finding 自带 contributors 和 evidence，
Investigation 不扫描整个 Agent 窗口，也不把无关 Conclusion 拼进同一个 Incident。Investigation
不导入具体 Detector，也不重新执行某个 Detector 的算法。

## 5. 平台能力（Detector 不碰的八件事）

| 能力 | 实现层 |
|---|---|
| 数据接入与标准化（NormalizedEvent） | Normalize Job |
| 图构建与维护（Event→ProvenanceEdge、身份连续性、gap、TTL 淘汰） | Provenance Builder |
| 状态持久化（keyed state / checkpoint / savepoint / 恢复） | Flink Runtime |
| 时间语义（watermark、late data、窗口推进） | Flink Runtime |
| 策略分发与 Detector 选择 | Broadcast State + Factory |
| 失败隔离（单算法崩溃不阻塞他算法与 Normalize） | 框架 try/catch |
| 指标采集（CPU/RSS/state size/延迟/backpressure） | OpenTelemetry |
| 输出投影（DetectionResult → OpenSearch） | Projection Job |

Detector 只写「声明 + analyze」，不读 PostgreSQL/OpenSearch/Agent 私有结构。

## 6. 首批 Detector

| Detector | 迁移来源 | required_inputs | 输出重点 |
|---|---|---|---|
| `rule-correlation-v1` | `analysis.py` 的 `_cloud_matches` | EDGE + SIGNAL | derived_signals |
| Evidence provider | `provenance.py` 的 `connecting_evidence` | EDGE + SIGNAL | 被结论型 Detector 组合进 Finding |
| `nodlink` | 原始 NodLink 的 Terminal/ISG/Hopset/Campaign 阶段 | SIGNAL + EDGE | derived_signals + findings |

`rule-correlation-v1` 的 `signal_kinds={RULE}`；`nodlink` 的值为 `{MODEL}`。

命名统一不带 `-v1` 后缀的 `nodlink`（降低理解门槛）；版本号放在 `version` 字段，算法升级改 version 而非新名字。

## 7. Nodlink 定位：端侧识别 Terminal，云端关联攻击链

SysArmor 只保留一套进程异常模型。Agent 已实现 FastText、VAE reconstruction score
和 SV 稳定性修正，负责从单个进程行为画像产生 `MODEL+CANDIDATE Signal`。云端
Nodlink 不训练、不加载、也不运行第二套 FastText/VAE/GLSTM 模型。

| 阶段 | Agent | 云端 Nodlink Detector |
|---|---|---|
| 进程画像与向量化 | ProcessProfile + FastText | 不重复计算 |
| 异常评分 | VAE reconstruction score + SV | 不重复计算 |
| Terminal Identification | 发出带 process entity、`local_rarity` 和 `event_refs` 的 `MODEL+CANDIDATE Signal` | 将 Signal 映射为图内 Terminal 节点 |
| 图关联 | 只上传构成因果关系的 Event | 构建 ISG、Hopset 和跨窗口攻击链 |
| 最终发现 | 不下云端结论 | 发出 `GRAPH+CONCLUSION Signal` 和 Evidence |

`nodlink.analyze()` 的在线链路为：

```text
NormalizedEvent + ProvenanceEdge + MODEL+CANDIDATE Signal
  -> 校验模型身份和 process/event 引用
  -> 将端侧模型 Signal 映射为 Terminal
  -> 更新有界 ISG 和 Hopset 状态
  -> 跨窗口连接可能属于同一攻击链的 Terminal
  -> 计算路径与 Campaign 分数
  -> 输出 Evidence 和 GRAPH+CONCLUSION Signal
```

`local_rarity` 是端侧模型已经计算出的 Terminal 异常分。云端可以把它记录到
`node_scores` 以便解释，但不能把它描述成云端图 VAE 的重建误差。ISG、Hopset、路径
分数和 Campaign 分数属于 Detector 私有状态或 diagnostics；只有可审计的节点、边和
引用进入 Evidence。PIDSMaker 的 `SumAggregation + NodLink decoder` 可作为离线研究
基线，但不是这条生产链路的运行时依赖。

当前在线实现先落地有界 Steiner 贪心基线：每个新 Terminal 只连接同模型、局部可达的
Campaign，否则建立新 Campaign。单次搜索最多包含 10 个节点；每个 Agent 最多保留
64 个 Campaign，每个 Campaign 最多 128 个节点和 128 个 Terminal。Signal 过期时同步
清理 Terminal 并重建相关子图。首版使用 Terminal 数、行为种类、跨进程、路径长度和
不完整边组成可解释结构分，达到 70 分才输出结论。该门槛不是论文最终检测器；完成 HAS 历史
分布和 Grubbs 校准前，不应把当前结果标记为完整 NodLink 复现。

## 8. 运行与成本边界

内置 Detector 运行在同一个 Detection Job 中，共享标准化输入和 ProvenanceGraph。
Detector 私有状态必须有明确容量、TTL 和版本；诊断必须暴露输入规模、状态规模和输出数量。
只有性能数据证明某个算法显著影响 checkpoint、延迟或其他 Detector 时，才考虑拆分独立 Job。

## 9. 提交检查清单

- Detector 名称唯一，版本与状态版本明确。
- `required_inputs` 与实际读取字段一致。
- 每个 Finding 可独立解释，不共享其他 Campaign 的 Evidence。
- 状态容量、TTL、过期和恢复行为有测试。
- 重复输入、乱序输入和 Batch 切分不改变逻辑结果。
- Detector 异常只产生诊断，不阻断其他算法。
- Python 代码兼容部署端 Python 3.10。
- 新增 Detector 已同时登记 Python `catalog.py` 与 Go `knownDetectors`，两份清单一致。
- 未破坏 SDK 边界：`detector_sdk` 不 import `streaming.*`、Flink、Kafka、OpenSearch。
- 未改动既有 Detector 的 name、version 与 state version（改动会静默丢弃跨窗口状态）。
- 单元测试、Replay 和相关 managed E2E 通过。
# 方案 B 首批运行与评测接口

领域批处理结果现在保留 `metrics` 和 `detector_diagnostics`。Detection Job 在
Metrics Topic 输出 `metric_kind=analysis` 的独立记录，包含 tenant、scope、
各 Detector 的耗时、版本和失败诊断。原有窗口记录与分析记录分别聚合，
`nodlink-metrics.json` 的 `analysis_batches` 保存分析明细。

注意：历史报告 `processing_ms` 是窗口耗时的最大值，不是总耗时，也不是
Nodlink 独立耗时；`state_bytes` 是 Detector 状态字节数，不代表 Flink 总状态。

离线对比通过生产状态机执行：

```python
from streaming.evaluation import replay

baseline = replay(records, policies, ["rule-correlation-v1"])
hybrid = replay(records, policies, ["rule-correlation-v1", "nodlink"])
```

`records` 为按到达顺序提供的 NormalizedTelemetry，`policies` 为
`(tenant_id, policy_id, policy_version)` 到 DetectionPolicySnapshot 的映射。
每次调用拥有独立状态，不修改输入策略，也不读取任何算法私有 Campaign。
结果包含序列化 AnalysisArtifact 与逐批耗时；耗时不参与确定性结果比较。
该入口不模拟 watermark/checkpoint，不能代替真实 Flink 恢复、迟到与背压验收。

共享图的 `nearest_path(start, targets, max_hops)` 使用一次有界无向 BFS，
距离相同时按目标 ID 选择，保持既有邻接顺序。Nodlink 使用 9 条边上限，
等价于原有最多 10 个路径节点。它只缩小计算量，不升级为有向因果推理。
