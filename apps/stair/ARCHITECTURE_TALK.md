# STAIR 架构讲解稿

## 开场

各位好。今天给大家讲解的是 STAIR 自动响应系统在 sysarmor 中的架构。这张图展示了从攻击检测到阻断的完整数据流。

我会从上到下，分六个层次来讲解。

---

## 第一层：检测源头

图的最顶部：

> sysarmor streaming (NODLINK + rule engine)

这是 sysarmor 已有的检测层，运行在 Apache Flink 上，包含两个检测器。

第一个是 **NODLINK**，图异常检测器。它把端侧上报的进程执行、文件读写、网络连接等事件组织成一张溯源图（provenance graph），然后用 Online Steiner Tree 算法在图上发现可疑的因果链。它擅长发现那种"每一步看起来都正常，但串起来构成 APT 攻击"的行为。

第二个是 **rule engine**，Falco 兼容的规则引擎。它用编译后的规则对事件做高速匹配，擅长发现已知攻击模式，比如从 /tmp 目录执行二进制文件、读取 /etc/shadow 等。

这两个检测器各自产出 Signal（信号），多个 Signal 经过收敛判定后合成一个 **Incident**（安全事件）。Incident 里包含了完整的证据：攻击图（哪些进程对哪些文件做了什么）、贡献信号、MITRE ATT&CK 技术编号、主机标签等。

Incident 被打包成 AnalysisArtifact protobuf 消息，发布到 Kafka。这就是 STAIR 的数据入口。

在这之前，sysarmor 只能做到检测——发现攻击，产出告警。但怎么响应、怎么阻断，完全靠人工。STAIR 要解决的就是这个问题。

---

## 第二层：STAIR Sidecar

图的中间大框：

> STAIR Sidecar (Python)

这是一个独立的 Python 进程，是整个系统的"大脑"。它内部有四个子模块，我按数据流顺序讲解。

### 第一个模块：Incident → GAS

图的左上角：

> Incident → GAS (incident_to_gas)

这个模块做的事情是把 sysarmor 的 Incident 转成 STAIR 内部的一种数据结构叫 **GAS**，全称是 Graph-as-State。

GAS 和 Incident 的区别在于：Incident 是一个**静态快照**——它描述了"发生了什么"。而 GAS 是一个**持续演化的状态图**——它不仅记录发生了什么，还记录"已经做了什么响应"、"环境现在是什么状态"、"还有哪些没处理完"。

具体来说，incident_to_gas 做以下映射：

- Incident 证据图里的进程、文件、网络节点，变成 GAS 里的 artifact 节点。每个节点会自动标注角色：这个文件是"恶意残留"还是"合法服务"，这个进程是"攻击载荷"还是"持续性目标"。还会标注它和哪些恢复阶段相关。
- Incident 证据图里的边（谁写了哪个文件、谁执行了什么），变成 GAS 里的 attack 边。
- Incident 标签里的主机名，变成 GAS 里的 machine 节点。
- 如果信号里有攻击者 IP 信息，还会创建一个 attacker 机器节点。

GAS 初始化后，当前阶段设为 Containment（遏制），剩余阶段包含全部六个阶段。这个 GAS 不是一次性的——它会在后续每一步响应后不断更新。

### 第二个模块：Stage Router → Agent

图的右上角：

> Stage Router → Agent (planner_service)

GAS 初始化好之后，Stage Router 来决定"现在该做什么"。

STAIR 把响应分成六个阶段，有严格的顺序：

1. **Containment（遏制）**：降低暴露，阻止攻击继续。比如杀掉恶意进程、隔离网络。
2. **Assessment（评估）**：只读调查，搞清楚发生了什么。比如枚举主机信息、搜索日志。
3. **Preservation（保全）**：保存和哈希证据。在删证据之前必须先保全。
4. **Eradication（清除）**：删除恶意文件、移除持久化机制。
5. **Hardening（加固）**：部署防护控制。比如配置 SSH、部署 WAF 规则。
6. **Recovery（恢复）**：验证清洁状态，恢复服务。

Stage Router 看 GAS 的阶段状态——哪些阶段已完成、哪些还没——选下一个未完成的阶段。同时它还会从 GAS 中提取一个"恢复焦点"，比如"Containment 待处理目标：/tmp/www/uploads/shell.sh"，告诉 Agent 当前最该处理什么。

选好阶段后，派发给对应的 **Stage Agent**。六个阶段各有一个专用 Agent，每个 Agent 有自己的角色定义、目标、约束和允许使用的工具子集。比如 Containment Agent 只能用 kill_process、isolate_host_network 等 6 个工具，不能用 delete_file——因为还没到清除阶段。这避免了"在不该删东西的时候删了东西"的阶段错配问题。

### 第三个模块：LLM generate

图的中间偏右：

> LLM generate

Agent 选好后，把以下信息组装成一个 prompt 发给大语言模型：

- **场景上下文**：GAS 渲染出的当前状态——哪些机器受影响、哪些 artifact 存在、有哪些 attack 边。
- **阶段定义**：当前阶段的目标和约束。
- **恢复焦点**：Stage Router 给的具体 focus。
- **精确值**：GAS 里提取的具体主机名、文件路径、进程名——让 LLM 不要瞎编。
- **历史经验**：从经验库检索到的类似场景下哪些动作有效、哪些有风险。
- **工具列表**：当前阶段允许的 capability 及其参数 schema。

LLM 返回一个 JSON 格式的 Structured Response Action，比如：

```json
{
  "tool_capability": "kill_process",
  "args": {"process_names": ["/bin/sh"]},
  "target_entities": [{"type": "process", "value": "/bin/sh"}]
}
```

这就是"下一步该执行什么动作"。

### 第四个模块：GAS ← update_gas

图的左边回路：

> GAS ←──── update_gas

动作执行完之后，执行结果（成功还是失败、效果如何）会通过 update_gas 回写到 GAS。

比如 kill_process 成功了，GAS 里对应的 artifact 会被标记为 removed。isolate_host_network 成功了，machine 会被标记为 containment_state=isolated，相关的 attack 边会被标记为 blocked。

这个回写非常重要。因为下一次规划时，Stage Router 和 Agent 看到的是**更新后的** GAS。如果 Containment 阶段的所有 attack 边都被标记为 blocked，Router 可能判定 Containment 完成，推进到 Assessment 阶段。这就是"闭环"——执行结果影响下一步决策。

---

## 第三层：Action 到 Command 的转换和下发

图的中间偏下：

> Structured Response Action → action_mapper → Command → dispatcher → POST /responses

STAIR 产出的 action 是细粒度的——33 种 capability，比如 kill_process、delete_file、configure_sshd。但 sysarmor 的 Response Command 只有 5 个粗动作：kill、block、quarantine、collect、noop。

**action_mapper** 做映射：kill_process 映射到 kill，delete_file 映射到 quarantine，configure_sshd 映射到 block。粗动作用于策略授权——sysarmor 的 policy 检查这个动作是否被允许、是否是 destructive。细 capability 用于端侧执行——告诉执行器具体做什么。这样既复用了 sysarmor 既有的审批体系，又保留了 STAIR 的细粒度控制。

同时还设置执行模式：containment 和 eradication 阶段是 enforce（实际执行），assessment 和 preservation 阶段是 observe（只观察不执行）。

**dispatcher** 调 sysarmor manager 的 HTTP API 创建 Response Command。Command 创建后进入 sysarmor 既有的下发通道。

---

## 第四层：sysarmor 既有通道

图的中间：

> sysarmor 既有通道 (Go)：Create → Policy → Approval → Gateway → Agent

这部分完全不改，是 sysarmor 已有的基础设施：

1. **Create**：manager 收到 HTTP 请求，创建 Command 存入 postgres。
2. **Policy**：检查 Command 的 Action 是否在 policy 允许列表里。如果是 kill、block、quarantine 这种破坏性动作，还要检查 policy 是否允许破坏性操作。
3. **Approval**：如果策略要求审批，Command 进入待审批状态，等待人工 approve。这保证了 STAIR 的自动响应可以被人工否决。
4. **Gateway**：审批通过后，Command 变成 pending control message，Agent 通过 gRPC 长连接连到 Gateway，Gateway 把 Command 推给 Agent。
5. **Agent**：Agent 收到 Command，解码出 capability 和 args，交给 Enforcer 执行。

STAIR 不建第二套下发通路，完全复用这个既有通道。这意味着 STAIR 创建的 Command 和人工创建的走完全一样的路径，受同样的策略管控。

---

## 第五层：端侧执行

图的底部左右分叉：

> Tetragon Enforce（左） / Script Executor（右）

Agent 的 Enforcer 按 capability 路由到两个后端。

### 左路：Tetragon Enforce

覆盖 containment 阶段的 4 个能力：kill_process、isolate_host_network、terminate_user_sessions、deploy_host_firewall_policy。

它的工作方式是渲染一个 Tetragon TracingPolicy YAML，然后通过 tetra CLI 加载。比如 kill_process 会生成这样的策略：在 sys_execve 这个 syscall 上挂 kprobe，如果被执行的进程路径匹配恶意进程名，就执行 matchActions: Sigkill——内核态直接杀进程。

isolate_host_network 类似，在 security_socket_connect 上挂 kprobe，如果目标 IP 匹配攻击者 IP，就执行 matchActions: Override，让 connect 系统调用返回错误。

策略一旦加载，**持续生效**。后续任何匹配的进程执行或网络连接都会被内核态立即阻断，微秒级延迟，不需要再经过 STAIR。这是实时阻断的核心——Tetragon policy 在内核态形成了一道屏障。

### 右路：Script Executor

覆盖其余 29 个能力，主要是 eradication（删文件、移除持久化）、hardening（配置 SSH、部署 WAF 规则）、assessment（枚举主机信息）、recovery（验证清洁状态）。

它通过 os/exec 调 Python 脚本。比如 delete_file.py 会在目标容器里执行 rm 删除恶意文件，configure_sshd.py 会修改 sshd 配置加固 SSH。每个脚本都遵循统一的接口：接收 --container 和 --args-json 参数，输出 JSON 格式的结果。

这些操作是修复性的，不需要内核态实时性，用脚本更灵活。

---

## 第六层：效果验证和闭环

图的最底部：

> effect_check → ack → poll_ack → update_gas + experience_bridge → 下一轮 planning

动作执行完后，effect_check 跑 validate_clean_state 脚本验证效果：恶意文件删了没有？恶意进程停了没有？合法服务还在不在？

验证结果是一个 effect label：effective（有效）、ineffective（无效）、high_risk（有风险，比如误删了合法服务文件）。

这个 effect label 附加到 ack message 里，通过 gRPC 控制面回传给 manager。dispatcher 的 poll_ack 轮询到 ack 后解析 effect label。

然后两件事同时发生：

**第一，update_gas**：把执行结果回写到 GAS。新增一条 response 边记录这次尝试，更新 artifact 和 machine 状态。如果 effect=effective，可能推进阶段。

**第二，experience_bridge.record**：把这次"在什么状态下、什么阶段、用了什么动作、效果如何"写入经验库的 JSONL 文件。下次同类 Incident 发生时，经验检索器会按相似度找到这条记录，注入到 LLM prompt 里——让 Agent 知道"上次在类似场景下，kill_process 是有效的"。这就是经验积累和复用。

更新完 GAS 和经验后，循环回到顶部：plan_one_step 用更新后的 GAS 重新规划。如果当前阶段完成，推进到下一个阶段。如果所有六个阶段都完成，循环结束，攻击阻断完毕。

---

## 总结

整个系统的核心设计思想有三个：

**第一，状态不丢失**。GAS 持续记录 incident 的完整演化状态——哪些 artifact 还在、哪些 attack 路径被阻断了、当前在哪个恢复阶段。不会因为步骤多了就忘记之前做了什么。

**第二，阶段不错配**。六个阶段各有专用 Agent 和工具子集。Containment 阶段不会去删文件，Eradication 阶段不会去做评估。每个阶段只做该做的事。

**第三，经验会积累**。每次响应的结果都写入经验库。系统越用越聪明——同类 Incident 第二次遇到时，Agent 能检索到上次的有效动作。

从检测到阻断的完整链路是：sysarmor streaming 检测攻击 → Kafka 发布 Incident → STAIR sidecar 自动消费 → GAS 初始化 → 六阶段循环规划执行 → Tetragon 内核态阻断 + 脚本修复 → 效果验证 → 经验积累 → 直到所有阶段完成。全程无需人工介入（除非策略要求审批）。

谢谢大家。
