# M1 报告：STAIR 核心合并 + IncidentToGAS 适配器

## 目的/结论

将 STAIR 核心代码从 llm4playbook 合并进 sysarmor 仓库（`apps/stair/`），实现 Incident State Manager 接缝——sysarmor 的 `Incident` protojson 转换为 STAIR 的 `GASState`。使用真实 `GASState` + `StageRouter` 验证，17 项检查全部通过。

- **Commit**: `c91e961c` on `stair` 分支
- **Remote**: `origin/stair` (已推送)
- **改动**: 12 files, +3632 lines

## 背景

论文 SYSEVOLVE §6.4 Figure 15 定义 STAIR 的第一个子组件是 Incident State Manager：从 SOC Alerts/Logs/Topology 构建 GAS（Graph-as-State）。sysarmor streaming 检测（NODLINK + 规则引擎）产出 `Incident`（`incident.proto`），含 `EvidenceSubgraph`（GraphNode/GraphEdge）、`contributing_signals`（Signal with EntityRef）、`conclusion_entities`、`mitre`、`labels`。M1 的任务是打通 Incident → GAS 的数据流，作为后续 Stage-Specialized Agent Planner（M2）的输入。

STAIR 原始代码位于 llm4playbook 仓库（论文复现包）。按照"把 STAIR 合并进 sysarmor"的要求，将所需核心模块合并到 sysarmor 的 `apps/stair/` 目录，使 sysarmor 自包含。

## 改动点

### 目录结构

```
apps/stair/
├── pyproject.toml                          # uv + hatchling, Python >=3.10,<3.12
├── src/stair/
│   ├── __init__.py
│   ├── core/
│   │   ├── gas_state.py                    # 合并: GASState + init_gas (2827行)
│   │   └── stage_router.py                 # 合并: 六阶段路由器 (136行)
│   ├── resources/
│   │   └── service_state_profiles.py       # 合并: 服务伴侣规格 (133行)
│   └── sidecar/
│       ├── incident_to_gas.py              # 新增: Incident→GAS 适配器 (149行)
│       └── service.py                      # 新增: StairSidecar 骨架 (36行)
└── tests/
    ├── test_incident_to_gas.py             # unittest 测试套件 (167行)
    └── verify_standalone.py               # Python 3.8 验证脚本 (170行)
```

### 合并的 STAIR 核心模块（from llm4playbook）

| 文件 | 来源 | 行数 | 外部依赖 |
|---|---|---|---|
| `core/gas_state.py` | `response_planner/core/gas_state.py` | 2827 | 仅标准库 + service_state_profiles |
| `core/stage_router.py` | `response_planner/core/stage_router.py` | 136 | 仅标准库 |
| `resources/service_state_profiles.py` | `response_planner/resources/service_state_profiles.py` | 133 | 无 |

### 新增适配器映射（Incident protojson → init_gas 场景上下文）

适配器 `incident_to_gas.py` 是纯函数，将 Incident protojson dict 映射为 `init_gas()` 已有的场景上下文 dict，不重写 GAS 构造逻辑（DRY）。

| Incident 字段 | 场景上下文字段 | 说明 |
|---|---|---|
| `evidence.nodes[].entities[]` | `observed_target_objects` | EntityRef{kind,key,role} → {identifier,artifact_type,priority} |
| `contributing_signals[].entities[]` | `observed_target_objects`（补充去重） | 同上 |
| `contributing_signals[].labels`(peerRole=attacker) | `suspected_attacker_hostname/ip` | 网络连接信号识别攻击者 |
| `evidence.edges[]` | `attack_chain_steps` | `"{from} --{kind}--> {to}"` |
| `labels.host_id` | `suspected_victim_hostname` + topology machines | 主机识别 |
| `summary` + `mitre[]` | `threat_summary` | 威胁摘要 |
| `mitre[0]` | `attack_type` | 攻击类型 |
| EntityRef.kind → artifact_type | process→process, file→file, network/socket→endpoint | 类型映射 |

### StairSidecar 骨架

`service.py` 提供 `StairSidecar` 类，持有活跃 Incident 的 GAS 状态，供 M2 的 Stage-Specialized Agent Planner 取用。M1 只暴露 `handle_incident` 入口；Incident 订阅后端（OpenSearch/Kafka）在 M2 接入。

## 影响与风险

1. **影响范围**：纯新增 `apps/stair/` 目录，不修改 sysarmor 任何既有文件。对 endpoint/manager/streaming 无副作用。
2. **protojson 格式**：适配器假设输入为 proto3 JSON（camelCase）。`labels` 字段已兼容 snake_case/camelCase，但 `contributingSignals`/`conclusionEntities` 仅认 camelCase。如 OpenSearch 存储格式不同需加 key 归一化。
3. **攻击者识别**：依赖 signal labels 携带 `peerRole=attacker`。sysarmor 当前 Incident proto 无显式 attacker 字段。KNOWHOW（§6.3，后补）可增强 TTP 推理补充攻击者画像。
4. **gas_state.py 体量**：2827 行，超过 AGENTS.md 的 500 行限制。此为从 llm4playbook 合并的既有代码，分解是独立重构任务，不在 M1 范围内。
5. **Python 版本**：`stage_router.py` 使用 `@dataclass(slots=True)`（3.10+）。项目目标 >=3.10 正确。`verify_standalone.py` patch 兼容 3.8 验证环境。

## 验收结果

### 独立验证（verify_standalone.py，使用真实 GASState + StageRouter）

```
=== Scenario Context Mapping === (9/9)
  PASS: threat_summary includes MITRE
  PASS: attack_type from mitre
  PASS: victim hostname from labels
  PASS: observed_target_objects non-empty
  PASS: shell.php in target objects
  PASS: process:/bin/sh in target objects
  PASS: file type extracted to confirmed_artifact_paths
  PASS: attack_chain_steps from edges
  PASS: attack step has write verb

=== Full incident_to_gas (real GASState) === (7/7)
  PASS: returns GASState instance
  PASS: GAS current_phase is containment
  PASS: GAS threat_summary has MITRE
  PASS: GAS has machine node for victim
  PASS: GAS has shell.php artifact
  PASS: GAS has /bin/sh artifact
  PASS: GAS has attack edges

=== StageRouter (real) === (1/1)
  PASS: StageRouter routes to Containment

=== StairSidecar Service === (1/1)
  PASS: sidecar stores gas reference, phase is containment

RESULT: ALL CHECKS PASSED
```

### 编译检查

全部 12 个文件 `py_compile` 通过。

### 运行方式

```bash
# Python 3.10+ (目标环境)
cd apps/stair && PYTHONPATH=src python3 -m unittest discover -s tests -v

# Python 3.8 (当前开发环境)
cd apps/stair && PYTHONPATH=src python3 tests/verify_standalone.py
```

## 里程碑路径

| 里程碑 | 内容 | 状态 |
|---|---|---|
| **M1** | IncidentToGAS + sidecar 骨架 | ✅ 完成 |
| M2 | Stage-Specialized Agent Planner | 待开始 |
| M3 | Command 扩展 + 下发通道 | 待开始 |
| M4 | Tetragon enforcement（containment 实时阻断） | 待开始 |
| M5 | Python script executor + effect check | 待开始 |
| M6 | Experience 闭环 | 待开始 |
