# STAIR — Automated Incident Response for SysArmor

STAIR（Stage-aware Tracking and Incident Response）是 SysArmor 的自动响应组件，将检测产出的 Incident 转化为有界的响应动作序列，经 Tetragon 内核态阻断和 Python 脚本修复性执行，形成 plan → dispatch → execute → feedback → experience 的闭环。

基于论文 SYSEVOLVE §6.4 的 Graph-as-State（GAS）架构实现。

## 架构总览

```
sysarmor streaming (NODLINK + rule engine)
  │ Incident protojson
  ▼
┌─────────────── STAIR Sidecar (Python) ───────────────┐
│                                                        │
│  Incident → GAS          Stage Router → Agent          │
│  (incident_to_gas)       (planner_service)             │
│                               │                        │
│  GAS ←──── update_gas ←─── LLM generate                │
│    │                        │                          │
│    │              Structured Response Action            │
│    │                        │                          │
│    │              action_mapper → Command               │
│    │                        │                          │
│    │              dispatcher → POST /responses          │
│    │                        │                          │
│    │              experience_bridge.record()            │
│                                                        │
└────────────────────────────────────────────────────────┘
                    │
          sysarmor 既有通道 (Go)
          Create → Policy → Approval → Gateway → Agent
                    │
          ┌─────────┴─────────┐
          ▼                   ▼
   Tetragon Enforce     Script Executor
   (containment)        (eradication/hardening)
   Sigkill / Override   33 bounded scripts
          │                   │
          ▼                   ▼
        effect_check (validate_clean_state)
          │
          ▼  effect=effective/ineffective/high_risk
        ack → dispatcher.poll_ack()
          │
          ▼  update_gas() + experience_bridge.record()
        下一轮 planning
```

## 目录结构

```
apps/stair/
├── pyproject.toml                      # uv + hatchling, Python >=3.10
├── stair.md                           # 本文件
├── src/stair/
│   ├── core/                           # STAIR 核心模块（从 llm4playbook 合并）
│   │   ├── gas_state.py                #   Graph-as-State：GASState + init_gas
│   │   ├── stage_router.py             #   六阶段路由器
│   │   ├── stage_agents.py             #   六阶段 Agent 池
│   │   ├── llm_backend.py              #   LLM 后端（APIBackend / CommandJSONBackend）
│   │   └── models.py                   #   Phase 枚举 + IncidentState
│   ├── resources/
│   │   ├── execution_profiles.py       #   33 capability 目录 + 阶段允许列表
│   │   ├── phase_defs.py               #   阶段定义（goal/constraints）
│   │   ├── prompts.py                  #   LIVE_ACTION_PROMPT 模板
│   │   ├── script_catalog.json         #   bounded response capability 目录
│   │   └── service_state_profiles.py   #   服务伴侣规格
│   ├── experience/                     # 经验库子包
│   │   ├── schema.py                   #   ExperienceRecord 数据结构
│   │   ├── store.py                    #   JSONL + NumPy 向量存储
│   │   ├── retriever.py               #   相似度检索
│   │   ├── recorder.py                 #   从执行轨迹构建经验记录
│   │   ├── provider.py                 #   经验注入 prompt
│   │   ├── prompt_builder.py           #   经验 prompt 格式化
│   │   └── embeddings.py               #   嵌入（HashingEmbedder / StellaEmbedder）
│   └── sidecar/                        # Sidecar 服务（对接 sysarmor）
│       ├── incident_to_gas.py          #   Incident protojson → GASState
│       ├── planner_service.py          #   plan_one_step: GAS → Action
│       ├── action_mapper.py            #   33 capability → 5 coarse action 映射
│       ├── dispatcher.py               #   HTTP 下发 + poll ack
│       ├── gas_updater.py              #   执行反馈 → GAS 回写
│       ├── experience_bridge.py        #   执行结果 → 经验记录
│       └── service.py                  #   StairSidecar: run_response_loop
├── scripts/                            # 33 个 bounded response 脚本
│   ├── common.py                       #   docker_exec / emit_result 约定
│   ├── kill_process.py                 #   ...
│   ├── delete_file.py
│   ├── isolate_host_network.py
│   ├── validate_clean_state.py
│   └── ...                             #   共 33 个 capability + 2 个 test 脚本
└── tests/
    ├── test_incident_to_gas.py         #   M1: Incident → GAS
    ├── test_planner_service.py         #   M2: GAS → Action
    ├── test_m3_dispatch.py             #   M3: Action → Command → dispatch
    ├── verify_standalone.py            #   M1 独立验证
    ├── verify_m2.py                    #   M2 独立验证
    ├── verify_m3.py                    #   M3 独立验证
    └── verify_m6.py                    #   M6 闭环验证
```

## 数据流

### Incident → GAS（M1）

`incident_to_gas.py` 将 sysarmor streaming 产出的 `Incident` protojson 转换为 STAIR 的 `GASState`：

| Incident 字段 | GAS 落点 |
|---|---|
| `evidence.nodes[].entities[]` | artifact 节点（process/file/endpoint） |
| `evidence.edges[]` | attack 边（from --kind--> to） |
| `contributing_signals[].entities[]` | 补充 artifact 节点（去重） |
| `contributing_signals[].labels`(peerRole=attacker) | attacker machine 节点 |
| `labels.host_id` | victim machine 节点 |
| `mitre[]` + `summary` | graph_state.threat_summary |

### GAS → Action（M2）

`planner_service.py` 的 `plan_one_step(gas, llm)` 串联：

1. `StageRouter.route(gas)` → 当前阶段 + recovery focus
2. `StageAgentPool.get(stage)` → 阶段 Agent（role/definition/goal/constraints）
3. `execution_profiles.get_phase_allowed_capabilities(stage)` → 允许的 capability 列表
4. `gas.render_for_action_planner(stage)` + `gas.exact_values_summary(stage)` → 场景上下文
5. `ExperienceRetriever.retrieve(gas, stage)` → 历史经验（如有）
6. `LIVE_ACTION_PROMPT.format(...)` → LLM prompt
7. `llm.generate_json("ActionPlanner", prompt)` → Structured Response Action

输出：`{action_id, description, tool_capability, args, target_entities, stage}`

### Action → Command → 下发（M3）

`action_mapper.py` 将 33 个 capability 映射到 5 个粗动作：

| Action（粗） | Capability（细） |
|---|---|
| `kill` | kill_process, terminate_user_sessions |
| `block` | isolate_host_network, deploy_host_firewall_policy, configure_sshd, ... |
| `quarantine` | delete_file, remove_persistence, tighten_file_permissions |
| `collect` | enumerate_host_profile, validate_clean_state, ... |

`dispatcher.py` 调 sysarmor HTTP `POST /api/v1/responses` 创建 Response Command，走既有 Create → Policy → Approval → Gateway → Agent 通道。Go 侧 `Command` struct 已扩展 `Capability` + `Args` 字段透传到端侧。

### 端侧执行（M4 + M5）

端侧 `Enforcer` 按 capability 路由到两个后端：

| 后端 | 覆盖 capability | 机制 |
|---|---|---|
| **Tetragon**（M4） | kill_process, isolate_host_network, terminate_user_sessions, deploy_host_firewall_policy | 渲染 enforcement TracingPolicy YAML（matchActions: Sigkill / Override），通过 `tetra tracingpolicy add` 加载，内核态实时阻断 |
| **ScriptExecutor**（M5） | 其余 29 个 | `os/exec` 调 Python 脚本（`scripts/{capability}.py`），解析 `emit_result` JSON 输出 |

执行后 `effect_check.go` 跑 `validate_clean_state` 脚本，产出 effect label：`effective` / `ineffective` / `high_risk`。

### 闭环（M6）

`dispatcher.poll_ack()` 解析 ack message 中的 `effect=` label。

`gas_updater.update_gas()` 调 `infer_delta_from_action_result()` + `apply_action_delta()` 回写 GAS：
- 新增 response edge（记录尝试的动作和结果）
- 更新 artifact 状态（preserved/removed/contained）
- 更新 machine 状态（containment_state/compromise_state）
- 更新 graph_state（attack_observations/control_candidates/validated_controls）

`experience_bridge.record()` 写入 `(state, phase, action, effect_label, feedback)` 到 JSONL 经验库，供后续同类 Incident 检索。

`StairSidecar.run_response_loop(agent_id, max_steps)` 循环执行上述流程，直到 GAS 无剩余阶段或达到步数上限。

## 六阶段恢复流程

| 阶段 | 目标 | 典型 capability |
|---|---|---|
| Containment | 降低暴露，保留可见性 | kill_process, isolate_host_network |
| Assessment | 只读调查 | enumerate_host_profile, collect_network_connections |
| Preservation | 保存+哈希证据 | preserve_artifact_copy, hash_preserved_artifact |
| Eradication | 移除持久化 | delete_file, remove_persistence |
| Hardening | 部署防护控制 | deploy_web_access_control, configure_sshd, harden_smb_service |
| Recovery | 验证+恢复服务 | validate_clean_state, restart_service |

## Go 侧改动

STAIR 接入涉及对 sysarmor Go 代码的手术式修改：

| 文件 | 改动 |
|---|---|
| `endpoint/domain/response/model.go` | Command += Capability, Args |
| `endpoint/adapters/contracts/response.go` | wire struct + encode/decode 透传 |
| `endpoint/adapters/response/enforcer.go` | NewMultiEnforcer 按 capability 路由 |
| `endpoint/adapters/response/script_executor.go` | ScriptExecutor Backend（os/exec 调脚本） |
| `endpoint/adapters/response/effect_check.go` | validate_clean_state → effect label |
| `endpoint/adapters/sensor/tetragon/enforce_policy.go` | enforcement TracingPolicy 渲染 |
| `endpoint/adapters/sensor/tetragon/backend.go` | Enforce() 实现 |
| `endpoint/application/response/service.go` | 传递 Capability+Args 到执行链路 |
| `endpoint/ports/response.go` | ResponseExecution += Capability, Args |
| `endpoint/bootstrap/runtime/transport_runtime*.go` | MultiEnforcer 接线 |
| `endpoint/adapters/config/types.go` | ResponseConfig{ScriptDir, PythonBin} |
| `manager/domain/response/model.go` | Command += Capability, Args |
| `manager/adapters/inbound/http/response/dto.go` | request/document DTO + mapper 透传 |
| `manager/adapters/outbound/postgres/response/mapper.go` | postgres document + encode/decode 透传 |
| `sensor-sdk/contract/contract.go` | EnforcementCmd += Capability, Args |

不改：`knownResponseAction()`（仍只校验 5 个粗 Action）、`destructive()`、审批流程、Gateway 下发通道。

## 运行方式

### 安装

```bash
cd apps/stair
uv sync
```

### 配置

环境变量：

| 变量 | 说明 |
|---|---|
| `RESPONSE_PLANNER_LLM_TYPE` | LLM 后端类型（api / command） |
| `RESPONSE_PLANNER_LLM_API_KEY` | LLM API key |
| `RESPONSE_PLANNER_LLM_API_BASE_URL` | LLM API base URL |
| `RESPONSE_PLANNER_LLM_MODEL` | 模型名（如 deepseek-v4-pro） |
| `SYSARMOR_BASE_URL` | sysarmor manager API 地址 |
| `SYSARMOR_AUTH_TOKEN` | sysarmor service account JWT |
| `EXPERIENCE_STORE_PATH` | 经验库 JSONL 路径 |
| `STAIR_SCRIPT_DIR` | bounded response 脚本目录 |

端侧配置（`sysarmorctl` 或 config 文件）：

```yaml
response:
  script_dir: /opt/sysarmor/stair/scripts
  python_bin: python3
```

### 测试

```bash
# Python 3.10+（目标环境）
cd apps/stair && PYTHONPATH=src python3 -m unittest discover -s tests -v

# Python 3.8（开发环境，stub pydantic/numpy）
cd apps/stair && PYTHONPATH=src python3 tests/verify_standalone.py  # M1
cd apps/stair && PYTHONPATH=src python3 tests/verify_m2.py          # M2
cd apps/stair && PYTHONPATH=src python3 tests/verify_m3.py          # M3
cd apps/stair && PYTHONPATH=src python3 tests/verify_m6.py          # M6 闭环
```

### Go 侧

```bash
go build ./apps/endpoint/... ./apps/manager/... ./packages/sensor-sdk/...
go test ./apps/endpoint/internal/adapters/response/...
go test ./apps/endpoint/internal/adapters/sensor/tetragon/...
go test ./apps/endpoint/internal/adapters/contracts/...
go test ./apps/endpoint/internal/domain/response/...
go test ./apps/manager/internal/adapters/inbound/http/response/...
go test ./apps/manager/internal/adapters/outbound/postgres/response/...
go test ./apps/manager/internal/domain/response/...
```

## 代码来源

STAIR 核心模块（`core/`、`resources/`、`experience/`、`scripts/`）从 [llm4playbook](https://github.com/sf-ls/llm4playbook) 仓库合并，保留原始实现逻辑。适配 sysarmor 的改动：

- `execution_profiles.py`：PROJECT_ROOT + catalog 路径适配 stair 包位置
- `execution_profiles.py` + `llm_backend.py`：添加 `from __future__ import annotations`
- `experience/schema.py`：`datetime.UTC` → `timezone.utc`（Python 3.10 兼容）

Sidecar 模块（`sidecar/`）为 sysarmor 新增代码，对接 sysarmor HTTP API 和 proto 契约。

cd apps/stair
PYTHONPATH=src python3 -c "
from stair.sidecar.service import StairSidecar
from stair.core.llm_backend import APIBackend

llm = APIBackend(api_key='sk-EBDraCR7KYw7nTNpOvarrvBzVYaTOiefSrMaR4dkM4VkF1Ea', base_url='http://api.pkuoslab.com:3000/v1', model_name='deepseek-v4-pro')
sidecar = StairSidecar(llm=llm, dispatcher=..., experience_bridge=...)
sidecar.handle_incident(incident_json)
results = sidecar.run_response_loop('agent-a')
"
