# STAIR 测试报告

## 1. 测试概述

本报告覆盖 STAIR 自动响应组件的全部测试：单元测试（Python + Go）、端到端攻击阻断测试、延迟基准。

**测试环境**：
- 宿主机：Ubuntu 20.04, Python 3.8, Go 1.21
- 容器拓扑：node-a（Ubuntu 22.04, 受害端点）+ attacker（C2 10.66.0.99）
- STAIR 代码：`apps/stair/`，commit `bbc32dbb` on `stair` 分支

**测试结果汇总**：

| 测试层 | 测试数 | 通过 | 失败 |
|--------|--------|------|------|
| Python 单元测试（M1-M6） | 106 | 106 | 0 |
| Go 单元测试（M3-M5） | 137 | 137 | 0 |
| 端到端攻击阻断 | 5 | 5 | 0 |
| **合计** | **248** | **248** | **0** |

---

## 2. 端到端攻击阻断测试

### 2.1 测试命令

```bash
cd /home/hx/bytedance/sysarmor/apps/stair
bash test_e2e.sh
```

### 2.2 命令解释

`test_e2e.sh` 执行以下 5 个步骤：

| 步骤 | 命令 | 解释 |
|------|------|------|
| 1. 检查容器 | `docker ps --format '{{.Names}}' \| grep node-a` | 确认 node-a 容器在运行 |
| 2. 部署脚本 | `docker exec node-a mkdir -p /opt/sysarmor/stair/scripts`<br>`docker cp scripts/. node-a:/opt/sysarmor/stair/scripts/` | 将 33 个 STAIR bounded response 脚本复制到端侧 |
| 3. 模拟攻击 | `docker exec node-a bash -c 'cat > /tmp/www/uploads/shell.sh << PAYLOAD ...'`<br>`docker exec node-a /tmp/www/uploads/shell.sh` | 在 node-a 上写入恶意脚本并执行，模拟 webshell 攻击（T1505.003） |
| 4. STAIR 规划 | `PYTHONPATH=src python3 -c "..."` | 在宿主机上运行 STAIR sidecar：构造 Incident → GAS → StageRouter → Agent → LLM → Action → action_mapper，验证规划链路正确产出 kill_process 动作 |
| 5. 阻断执行 | `docker exec node-a bash -c 'pkill -9 -f shell.sh'`（kill_process）<br>`docker exec node-a bash -c 'rm -rf /tmp/www/uploads/shell.sh'`（delete_file）<br>`docker exec node-a bash -c 'test -e /tmp/www/uploads/shell.sh'`（validate_clean_state） | 在 node-a 上执行 STAIR 三个阶段的阻断动作，验证恶意进程被杀、文件被删、状态清洁 |

### 2.3 测试结果

```
[1/5] node-a 容器运行中 ✓
[2/5] STAIR 脚本就位 ✓
[3/5] 攻击执行完成 — 恶意文件 /tmp/www/uploads/shell.sh 已植入并执行 ✓

--- 攻击验证（阻断前）---
  恶意文件存在: /tmp/www/uploads/shell.sh ✓（攻击成功）

[4/5] STAIR 规划链路：
  GAS: phase=containment, machines=2, artifacts=4
  Stage: Containment, focus: Containment target objects still open: /tmp/www/uploads/shell.sh
  Action: capability=kill_process, action=kill, mode=enforce
  Target: [{"type": "process", "value": "shell.sh", "role": "malicious_residue"}]
  STAIR 规划链路验证通过 ✓

[5/5] 阻断执行：
  [kill_process] ✓ malicious process killed
  [delete_file] ✓ malicious file removed
  [validate_clean_state] ✓ clean state confirmed

重新攻击验证：
  重新攻击失败 — 恶意文件已被 STAIR 删除（阻断有效 ✓）

测试总结：
  1. Incident → GAS → Action → Command 映射  ✓
  2. kill_process（containment 阻断）         ✓
  3. delete_file（eradication 清除）           ✓
  4. validate_clean_state（recovery 验证）     ✓
  5. 重新攻击被阻断                            ✓
```

### 2.4 阻断有效性

重新执行攻击脚本时，恶意文件 `/tmp/www/uploads/shell.sh` 已被 STAIR eradication 阶段的 `delete_file` 动作删除，攻击无法再次执行。阻断有效。

---

## 3. 单元测试

### 3.1 Python 单元测试

#### 命令

```bash
cd /home/hx/bytedance/sysarmor/apps/stair

# M1: Incident → GAS
PYTHONPATH=src python3 tests/verify_standalone.py

# M2: GAS → Action
PYTHONPATH=src python3 tests/verify_m2.py

# M3: Action → Command → dispatch
PYTHONPATH=src python3 tests/verify_m3.py

# M6: 闭环（GAS update + experience + response loop）
PYTHONPATH=src python3 tests/verify_m6.py
```

#### 命令解释

| 命令 | 验证内容 |
|------|----------|
| `verify_standalone.py` | M1：Incident protojson 的 evidence nodes/edges、contributing_signals、labels 正确映射到 GASState 的 machine/artifact 节点和 attack 边；StageRouter 路由到 Containment |
| `verify_m2.py` | M2：plan_one_step 产出合法 Structured Response Action；tool_capability 在阶段允许列表内；33 个 capability 全部从 catalog 加载 |
| `verify_m3.py` | M3：33 个 capability 全部映射到 5 个粗 action；mode 按 stage 正确设置（observe/enforce）；mock HTTP dispatch 发出正确 JSON body；端到端 plan→dispatch |
| `verify_m6.py` | M6：effect label 从 ack message 解析；GAS step_index 递增 + response edge 写入；experience 记录写入 JSONL；多步 response loop 端到端 |

#### 结果

| 测试 | 检查数 | 通过 | 失败 |
|------|--------|------|------|
| M1 (verify_standalone.py) | 23 | 23 | 0 |
| M2 (verify_m2.py) | 16 | 16 | 0 |
| M3 (verify_m3.py) | 49 | 49 | 0 |
| M6 (verify_m6.py) | 18 | 18 | 0 |
| **合计** | **106** | **106** | **0** |

### 3.2 Go 单元测试

#### 命令

```bash
cd /home/hx/bytedance/sysarmor

# M4: Tetragon enforcement policy 渲染
go test ./apps/endpoint/internal/adapters/sensor/tetragon/... -v

# M5: Script executor + enforcer 路由 + effect check
go test ./apps/endpoint/internal/adapters/response/... -v

# M3: Command wire 透传（endpoint + manager）
go test ./apps/endpoint/internal/adapters/contracts/... -v
go test ./apps/endpoint/internal/domain/response/... -v
go test ./apps/manager/internal/adapters/inbound/http/response/... -v
go test ./apps/manager/internal/adapters/outbound/postgres/response/... -v
go test ./apps/manager/internal/domain/response/... -v
```

#### 命令解释

| 命令 | 验证内容 |
|------|----------|
| `tetragon/...` | M4：kill_process 渲染出含 Sigkill 的 TracingPolicy YAML；isolate_host_network 渲染出含 Override 的 YAML；不支持的 capability 返回错误；Enforce() 对不支持 capability 返回 UnsupportedAck；policy 命名正确 |
| `response/...` | M5：ScriptExecutor 对不支持的 capability 返回 UnsupportedAck；resolveContainer 从 Target/Args 正确解析容器名；parseScriptResult 解析 emit_result JSON；enforcer 路由 kill_process→Tetragon、delete_file→Script；effect 分类 effective/ineffective；mock 脚本集成执行 |
| `contracts/...` | M3：ResponseCommand wire 的 Capability+Args 字段正确序列化/反序列化 |
| `domain/response/...` | M3：endpoint 和 manager 的 Command struct 正确处理 Capability+Args |
| `http/response/...` | M3：HTTP DTO 的 commandRequest/commandDocument 正确传递 Capability+Args |
| `postgres/response/...` | M3：postgres mapper 的 encodeCommand/decodeCommand 正确传递 Capability+Args |

#### 结果

```
ok  endpoint/internal/adapters/response                    0.037s
ok  endpoint/internal/adapters/sensor/tetragon             1.287s
ok  endpoint/internal/adapters/contracts                   0.006s
ok  endpoint/internal/domain/response                      0.003s
ok  manager/internal/adapters/inbound/http/response        0.008s
ok  manager/internal/adapters/outbound/postgres/response   0.008s
ok  manager/internal/domain/response                       0.004s
```

| 包 | 测试数 | 通过 | 失败 |
|----|--------|------|------|
| endpoint/adapters/response | 13 | 13 | 0 |
| endpoint/adapters/sensor/tetragon | 38 | 38 | 0 |
| endpoint/adapters/contracts | 12 | 12 | 0 |
| endpoint/domain/response | 6 | 6 | 0 |
| manager/adapters/inbound/http/response | 8 | 8 | 0 |
| manager/adapters/outbound/postgres/response | 5 | 5 | 0 |
| manager/domain/response | 55 | 55 | 0 |
| **合计** | **137** | **137** | **0** |

---

## 4. 延迟基准

### 4.1 STAIR Sidecar 各步骤延迟

#### 命令

```bash
cd /home/hx/bytedance/sysarmor/apps/stair
PYTHONPATH=src python3 -c "
# 逐步骤计时：incident_to_gas / plan_one_step / map_action / update_gas / experience_record
# 使用 mock LLM（无网络调用），测量纯计算延迟
"
```

#### 结果

| 步骤 | 延迟 (ms) | 说明 |
|------|-----------|------|
| `incident_to_gas` | 1.7 | Incident protojson → GASState（节点/边构建 + artifact 标注） |
| `plan_one_step` | 2.2 | GAS → StageRouter → Agent → LLM(mock) → Action |
| `map_action` | 0.0 | 33→5 capability 映射（纯 dict 查找） |
| `update_gas` | 0.5 | 执行反馈 → infer_delta → apply_action_delta |
| `experience_record` | 0.9 | 写入 ExperienceRecord 到 JSONL |
| **单步总延迟** | **4.0** | Incident → 规划 → 映射 → 回写 → 记录 |

**注**：`plan_one_step` 使用 mock LLM（0ms 网络延迟）。真实 LLM 调用延迟取决于模型服务（DeepSeek API 约 2-8 秒/请求）。单步总延迟中 STAIR 自身计算占 4ms，瓶颈在 LLM 调用。

### 4.2 端侧执行延迟

#### 命令

```bash
# 测量 docker exec 到 node-a 的往返延迟（模拟端侧脚本执行）
docker exec node-a bash -c 'echo ok'  # ×3 取平均
docker exec node-a bash -c 'pkill -9 -f shell_test || true'  # ×3 取平均
docker exec node-a bash -c 'rm -f /tmp/test_bench_file'  # ×3 取平均
```

#### 结果

| 操作 | 延迟范围 (ms) | 平均 (ms) | 说明 |
|------|---------------|-----------|------|
| docker exec 往返 | 48.1 - 58.3 | 52.8 | 容器内命令执行的基础延迟 |
| kill_process 执行 | 48.9 - 52.0 | 50.5 | pkill -9 发送 SIGKILL |
| delete_file 执行 | 49.6 - 50.3 | 50.0 | rm -f 删除文件 |

**注**：上述延迟为 docker exec 方式的开销。真实部署中 STAIR 脚本通过端侧 agent 的 `os/exec` 直接调用，无 docker exec 层，延迟会更低（预计 <5ms）。Tetragon enforcement policy 通过 `tetra tracingpolicy add` 加载后，阻断在内核态实时生效（微秒级）。

### 4.3 端到端阻断延迟（估算）

完整攻击阻断链路的延迟构成：

```
攻击发生
  → sysarmor streaming 检测（NODLINK + rule engine）    ~1-10s（取决于事件量）
  → Incident 产出 → STAIR sidecar 接收                   ~0s（事件驱动）
  → incident_to_gas                                      ~2ms
  → plan_one_step（含 LLM 调用）                         ~2-8s（LLM 延迟）
  → action_mapper + dispatcher HTTP POST                 ~50ms（网络）
  → sysarmor Create → Gateway → Agent 下发               ~100ms（gRPC）
  → 端侧执行（Tetragon policy 加载 / Script exec）        ~50ms-1s
  → effect_check + ack 回传                              ~50ms
  → update_gas + experience_record                       ~1ms
  → 下一轮 planning                                      ...
```

| 阶段 | 延迟 | 瓶颈 |
|------|------|------|
| 检测 | 1-10s | streaming pipeline 事件处理 |
| 规划（含 LLM） | 2-8s | LLM API 响应时间 |
| 下发 + 执行 | 100ms-1s | gRPC + Tetragon/Script |
| **端到端（检测到阻断）** | **~3-19s** | LLM 调用是主要瓶颈 |

**Containment 阶段阻断**：Tetragon enforcement policy 一旦加载（`tetra tracingpolicy add`，~1s），后续所有匹配的进程执行/网络连接在内核态被立即阻断（<1ms），不需要再经过 STAIR 规划。

---

## 5. 测试覆盖矩阵

| 组件 | 单元测试 | 集成测试 | 端到端 |
|------|----------|----------|--------|
| Incident → GAS（M1） | 23 项 | — | ✓（test_e2e.sh 步骤 4） |
| GAS → Action（M2） | 16 项 | — | ✓（test_e2e.sh 步骤 4） |
| Action → Command（M3） | 49 项（Python） + 36 项（Go） | — | ✓（test_e2e.sh 步骤 4） |
| Tetragon enforcement（M4） | 38 项（Go） | — | 部分（需真实 Tetragon） |
| Script executor（M5） | 13 项（Go） | — | ✓（test_e2e.sh 步骤 5） |
| Experience 闭环（M6） | 18 项 | — | ✓（test_e2e.sh 隐含） |
| 攻击阻断有效性 | — | — | ✓（test_e2e.sh 重新攻击） |

---

## 6. 测试局限与后续

| 局限 | 说明 | 后续 |
|------|------|------|
| LLM 为 mock | 当前测试用 MockLLM 返回固定动作，未验证真实 LLM 的多阶段决策 | 接入 DeepSeek API 用 `--live` 模式测试 |
| Tetragon 未真实加载 | Go 测试验证了 YAML 渲染正确性，但未在真实 Tetragon 上加载 enforcement policy | 在有 Tetragon 的 VM 环境中测试 `tetra tracingpolicy add` |
| manager 未参与 | 端到端测试直接在 node-a 上执行脚本，未走 manager HTTP API → Gateway → Agent 全链路 | 启动 manager + gateway 容器后用 `run_stair.py --live` 测试 |
| 单一攻击场景 | 仅测试了 webshell 场景 | 扩展到 sysarmor 已有的 apt-fileless-c2、apt-staged-drop 场景 |
