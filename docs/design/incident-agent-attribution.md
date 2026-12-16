# Incident 归属字段与投影信封校验设计

本文定义 Incident 的端点归属字段,以及投影前对 Signal、Incident 信封的一致性校验。它是设计文档,实现分步进行,每一节标明当前状态。

## 结论

1. `Incident` 增加 `string agent_id = 17` 字段,表示产生该 Incident 的端点。当前分析作用域以 Agent 为锚,一个 Incident 只属于一个 Agent。
2. 投影入口对 Signal、Incident 补信封一致性校验:租户一致、`agent_id` 非空、`analysis_scope_key` 与 `agent_id` 匹配;Incident 另外校验对象字段与信封一致。
3. `Signal` 暂不增加 `agent_id` 字段。它的归属由信封承载,投影时写入索引;补校验比增加副本更直接。
4. 不增加 `affected_agent_ids`、批量接口和主端点规则。跨 Agent 聚合能力尚不存在,这些设计等该能力立项后再定。

## 背景

### 现状

归属数据在 Event 上有字段,在 Signal 和 Incident 上只存在于承载它们的 `AnalysisArtifact.context`(`RecordContext`)中:

| 层 | 是否带端点归属 | 位置 |
|---|---|---|
| `CanonicalEvent` | 有 | `event.proto:33` `agent_id` |
| `Signal` | 无 | 信封 `AnalysisArtifact.context.agent_id` |
| `Incident` | 无 | 信封 `AnalysisArtifact.context.agent_id` |
| `RecordContext` | 有 | `streaming.proto:14` `agent_id` |

数据流:

```text
normalizer.py:131   analysis_scope_key = _scope_key(batch.header.agent_id)
        │
        ▼
detection/artifacts.py   所有 artifact 都带同一个 context
        │
        ▼
projection/transform.py:24   document["agent_id"] = artifact.context.agent_id
        │ 写入 OpenSearch 索引
        ▼
manager/.../response_signal.go:32   按 {tenant_id, agent_id, id} 查询 Signal
```

### 为什么需要改动

1. **Incident 没有可独立消费的归属。** STAIR 消费 Incident 时只取 `artifact.incident`,丢掉信封,只能通过命令行参数 `--agent-id` 固定下发目标(`apps/stair/src/stair/sidecar/incident_consumer.py`、`run_stair.py`)。多端点部署下这个参数与 Incident 无关。
2. **Signal、Incident 没有归属校验。** `projection/transform.py` 只对 event 调用 `_validate_event`,校验租户一致、`agent_id` 非空、`event.agent_id` 与信封一致;Signal 和 Incident 直接信任信封,归属写错不会报错。
3. **下游把索引中的 `agent_id` 当作真实依据。** Manager 的 `ResponseSignalResolver` 按它查询 Signal 并生成响应命令;写错的归属会导致命令发往错误端点,或查不到 Signal。

### 已确认的代码事实

- `analysis_scope_key` 当前等于 `agent_id`:`normalizer.py:153` 的 `_scope_key(agent_id)` 返回 `agent_id.strip()`。
- 架构文档写明"分析作用域以 Agent 身份为锚"(`docs/architecture/overview.md:145`),`cross_lineage` 不跨作用域。
- `Incident` 在 `apps/streaming/src/streaming/investigation/incident.py` 构造时没有端点参数,由 `detection/artifacts.py` 在组装 artifact 时附带 context。

## 字段设计

### Incident

```proto
message Incident {
  // ... 现有字段,16 = conclusion_entities
  string agent_id = 17;
}
```

- 语义:产生该 Incident 的端点 Agent ID,与信封 `context.agent_id` 相同。
- 填充:在 `detection/artifacts.py` 组装 Incident artifact 时,用 `context.agent_id` 写入;不修改 `build_incident` 的签名。
- 兼容:proto3 字符串默认空;旧版本数据读出时为空,消费方需回退到信封或按旧逻辑处理。

### Signal(不变)

不增加字段。理由:

- 归属已由投影从信封写入索引(`transform.py:24`),Manager 查询已经可用。
- Signal 数量大,多一份副本会增加存储和一致性成本。
- 消费方若需要独立使用 Signal,应携带信封;这是投影契约的一部分。

## 信封校验设计

### 校验位置

`apps/streaming/src/streaming/projection/transform.py` 的 `project_artifact`,在 `MessageToDict` 和写入索引之前。与现有 `_validate_event` 同级。

### 校验规则

新增 `_validate_signal_artifact` 和 `_validate_incident_artifact`,与 `_validate_event` 保持相同风格,失败抛出 `ValueError`,由投影流程按稳定 reason code 拒绝。

**Signal 与 Incident 共同校验(信封自洽)**

| 规则 | 说明 |
|---|---|
| `artifact.tenant_id` 非空且等于 `context.tenant_id` | 防止租户错配 |
| `context.agent_id` 非空 | 归属缺失时拒绝,不写入无主文档 |
| `artifact.analysis_scope_key` 等于 `context.agent_id` | 与当前实现的不变式一致;未来作用域细分时同步调整 |
| payload 的 `id` 非空 | 与 event 的 identity 校验对齐 |

**Incident 额外校验**

| 规则 | 说明 |
|---|---|
| `incident.agent_id` 等于 `context.agent_id` | 对象字段与信封必须一致;旧数据为空时按兼容策略处理 |

**Event** 保持现有规则不变,可把公共部分抽取复用。

### 失败语义

- 校验失败:抛出 `ValueError`,消息包含 `projection_kind` 和失败字段,便于定位;不写入索引。
- 兼容期:对 `incident.agent_id` 为空的旧数据,允许回退为信封值并记录一次计数;观察期后改为拒绝。具体开关和周期在实现时确定。

## 消费方迁移

1. `apps/stair` 的 Incident 消费从 `artifact.context.agent_id` 或 `incident.agent_id` 取值,删除 `--agent-id` 固定参数。
2. `entity_index.py` 对 `normalized` 流的依赖可随后删除;依赖推断相关的流暂不受影响。
3. Manager 查询 Signal 的逻辑不变,因为索引字段 `agent_id` 已存在。

## 非目标

- `Signal` 增加 `agent_id` 字段。
- `Incident` 增加 `affected_agent_ids` 或跨 Agent 聚合。
- 批量响应接口(`targets[]` 或多操作提交)。
- 主端点选择规则:当前单 Agent,无需规则。
- 修改检测作用域模型。

## 影响与风险

- **proto 变更:** 新增字段向后兼容;需要同步重新生成 Go 与 Python 代码。
- **投影拒绝行为:** 补齐校验后,原先能入库的畸形 artifact 会被拒绝。上线前应在测试环境检查历史数据是否存在租户/归属不一致;必要时先开观察期。
- **STAIR 迁移:** 删除 `--agent-id` 后,依赖固定参数的测试或脚本需要更新。
- **文档与测试:** `docs/architecture/overview.md` 和 `docs/concepts/security-data-model.md` 应补充"单端点对象自带端点"的约定;布局/文档契约测试需保持通过。

## 实施顺序

1. proto 增加 `Incident.agent_id`,重新生成代码。
2. `detection/artifacts.py` 组装 Incident artifact 时填充 `agent_id`。
3. `projection/transform.py` 增加 Signal/Incident 信封校验及单元测试。
4. 兼容策略(观察期计数)上线并观察。
5. STAIR 改为读取 Incident 归属,移除 `--agent-id` 与 `entity_index` 依赖。
6. 更新架构与数据模型文档。

## 验收

- 单元测试:合法 Signal/Incident artifact 通过投影,文档中 `agent_id` 与信封一致。
- 单元测试:租户不一致、`agent_id` 为空、`analysis_scope_key` 与 `agent_id` 不符、`incident.agent_id` 与信封不符均被拒绝,且不写入索引。
- 兼容测试:旧版无 `incident.agent_id` 的数据按约定回退或拒绝。
- 集成测试:STAIR 对单端点 Incident 的下发目标来自 Incident 归属,不依赖命令行参数。

## 验证状态

本文基于对 `dev` 源码的阅读,未运行系统;字段号、校验点和调用关系需在实现时以当前代码为准复核。
