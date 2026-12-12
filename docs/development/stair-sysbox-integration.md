# STAIR 集成 sysbox：攻击→检测→响应阻断 完整通路复现指南

本文描述如何在 sysbox 编排的 L1-struts2 场景中，从零部署完整栈并验证
攻击→检测→Incident→Kafka→STAIR 自动规划→自动下发→容器内核态阻断的
完整闭环。

## 前置条件

- 宿主机：Ubuntu 20.04+，Docker，Go 1.21+，Python 3.10（uv 安装）
- 仓库：`sysarmor`（含 stair 分支合并）+ `sysbox`（含 release.go response 段）
- 网络：可访问 Docker 镜像加速器（docker.1ms.run）

## 架构概览

```
sysbox HCL (sysarmor=true, sysarmor_managed=true)
  → 容器创建 + hostagent 池 provision（stair 归档：agent+scripts+Python）
  → 池 agent enroll 到 Manager（managed 模式）
  → 攻击（S2-045 RCE + payload 落地 + 反弹 shell）
  → Tetragon 采集 → 池 agent → Gateway → Kafka → Flink → Incident
  → Incident 发布到 analyzed topic
  → STAIR sidecar Kafka consumer 自动消费
  → GAS → Stage Router → LLM Planner → Action
  → dispatcher POST /api/v1/responses
  → Manager → Gateway → 池 agent Enforcer
  → Tetragon enforcement（Sigkill）+ ScriptExecutor（修复脚本）
  → ack 回流 → GAS 更新 → 经验记录
```

## 步骤 1：部署 Manager 栈

```bash
cd sysarmor
make pki
bash tools/auth/init-bootstrap-admin.sh deploy/security/agent-plane-mtls/runtime
docker compose --env-file deploy/.env -f deploy/compose/platform.yaml up -d
```

等待 Flink 3 job RUNNING + Manager healthz 200。

**注意**：kafka-init 容器可能失败（只创建第一个 topic）。需手动创建剩余 topic：

```bash
while IFS=$'\t' read -r name parts rf _ _; do
  [ "$name" = "#"* ] && continue; [ -z "$name" ] && continue
  docker exec sysarmor-kafka /opt/kafka/bin/kafka-topics.sh \
    --create --topic "$name" --partitions "$parts" \
    --replication-factor "$rf" --bootstrap-server localhost:9092 2>/dev/null
done < deploy/config/kafka/topics.tsv
```

**注意**：Kafka advertised hostname 不可解析，需添加 hosts：

```bash
KIP=$(docker inspect sysarmor-kafka --format '{{.NetworkSettings.Networks.compose_default.IPAddress}}')
echo "$KIP kafka" | sudo tee -a /etc/hosts
```

## 步骤 2：发布 Policy + 创建 Enrollment

```bash
JWT=$(bash tools/auth/issue-manager-jwt.sh \
  deploy/security/agent-plane-mtls/runtime/manager-jwt-private.pem \
  sysarmor-bff sysarmor-manager)

# 发布 policy（含 socket_ports + response_policy allow_destructive）
curl -s -H "Authorization: Bearer $JWT" -H 'Content-Type: application/json' \
  -X POST http://127.0.0.1:19443/api/v1/policies \
  --data-binary @policy-standalone-default.json

curl -s -H "Authorization: Bearer $JWT" -H 'Content-Type: application/json' \
  -X POST http://127.0.0.1:19443/api/v1/policy-publish \
  -d '{"policy_id":"standalone-default","version":1,"published":true,"reason":"stair-e2e"}'

# 创建 enrollment（一次性 token）
curl -s -H "Authorization: Bearer $JWT" -H 'Content-Type: application/json' \
  -X POST http://127.0.0.1:19443/api/v1/enrollments \
  -d '{"agent_id":"sysbox-pool-host","host_id":"'"$(hostname)"'","gateway_addr":"127.0.0.1:19444","gateway_sni":"localhost","ttl":"24h"}'
# 记下返回的 token
```

Policy JSON 需包含：
```json
{
  "response_policy": {
    "allowed_actions": ["collect","noop","kill","block","quarantine"],
    "allowed_modes": ["observe","enforce"],
    "allow_destructive": true
  }
}
```

> 破坏性由命令的 `capability` 判定，而不是调用方标注的 `action`：只读能力之外（包括未知能力）都需要 `allow_destructive`。`delete_file`、`remove_persistence`、`rotate_credentials` 这三个不可逆能力在 `enforce` 模式下还必须带有至少一个人工审批，否则 Agent 会拒绝执行；演练时请先在 Manager 侧完成审批，或在 policy 中配置 `approval_required` 与 `approval_roles`。

## 步骤 3：组装 STAIR 池归档

```bash
# 1. 打包 release（含 Enforcer 的 agent 二进制）
bash release/packages/build-release.sh --version 76263fca \
  --content-signing-key deploy/security/agent-plane-mtls/runtime/content-signing-key.pem \
  --content-key-id stair-integration

# 2. 注入 stair scripts + Python 3.10
STAGE=/tmp/pool-archive
mkdir -p $STAGE
tar xzf dist/release/sysarmor-agent-linux-amd64-76263fca.tar.gz -C $STAGE
mkdir -p $STAGE/stair
cp -r apps/stair/scripts $STAGE/stair/scripts
cp -r /opt/sysarmor/python $STAGE/python

# 3. 打包并计算 sha
sudo tar -C $STAGE -czf \
  /var/lib/sysbox/vm-artifacts/sysarmor/sysarmor-agent-deploy-stair-76263fca.tar.gz .
sha256sum /var/lib/sysbox/vm-artifacts/sysarmor/sysarmor-agent-deploy-stair-76263fca.tar.gz
```

## 步骤 4：sysbox 部署场景

HCL 配置（`field.sysbox.hcl`）：

```hcl
provider "docker" {
  cpus     = 1.00
  sysarmor = true
  sysarmor_managed = true
  sysarmor_manager_url = "http://127.0.0.1:19443"
  sysarmor_enrollment_token = "secret://env/SYSARMOR_ENROLLMENT_TOKEN"
  sysarmor_agent_archive = "/var/lib/sysbox/vm-artifacts/sysarmor/sysarmor-agent-deploy-stair-76263fca.tar.gz"
  sysarmor_agent_sha256 = "<上一步的 sha256>"
}
```

**重要**：enrollment token 环境变量名必须用 `SYSARMOR_ENROLLMENT_TOKEN`
（sysbox host supervisor 的白名单变量名）。

```bash
# 注入 token 到 sysbox-host
TOKEN=<enrollment token>
sudo mkdir -p /etc/systemd/system/sysbox-host.service.d
sudo bash -c "cat > /etc/systemd/system/sysbox-host.service.d/stair-token.conf <<EOF
[Service]
Environment=SYSARMOR_ENROLLMENT_TOKEN=$TOKEN
EOF"
sudo systemctl daemon-reload

# 启动 sysbox 三件套
sudo systemctl start sysbox-api
sudo /usr/local/bin/sysbox agent register \
  --api http://127.0.0.1:9876 --token <sysbox api token> \
  --id local-docker --substrates docker,firecracker
sudo chown sysbox-agent:sysbox-agent /var/lib/sysbox-agent/identity.json
sudo cp /var/lib/sysbox-agent/identity.json /etc/sysbox-host/identity.json
sudo systemctl restart sysbox-host
sudo systemctl start sysbox-agent

# 部署场景
sysbox apply --api http://127.0.0.1:9876 --token <sysbox api token> \
  --topology struts2-sysbox --file field.sysbox.hcl \
  --include files --inputs inputs.json --auto-approve
```

## 步骤 5：为池 Agent 创建 Policy Assignment

```bash
JWT=<manager JWT>
curl -s -H "Authorization: Bearer $JWT" -H 'Content-Type: application/json' \
  -X POST http://127.0.0.1:19443/api/v1/policy-assignments \
  -d '{"assignment_id":"assign-pool-1","agent_id":"sysbox-pool-host",
       "policy_id":"standalone-default","policy_version":1,
       "downlink":true,"command_id":"cmd-pool-1"}'
```

**没有此 assignment，response 命令会被 denied**（回退 default-edr-policy）。

## 步骤 6：启动 STAIR Sidecar

```bash
cd apps/stair

# 安装依赖
/opt/sysarmor/python/bin/python3.10 -m pip install --break-system-packages \
  requests pydantic numpy kafka-python protobuf

# 生成 manager JWT
bash ../../tools/auth/issue-manager-jwt.sh \
  ../../deploy/security/agent-plane-mtls/runtime/manager-jwt-private.pem \
  sysarmor-bff sysarmor-manager > /tmp/stair-jwt.txt

# 设置规划文件（无 LLM 时用 FileJSONBackend）
cat > /tmp/stair-plan.json <<'EOF'
{
  "action": {
    "action_id": "auto_kill",
    "tool_capability": "kill_process",
    "args": {"process_names": ["/tmp/malproc.sh"]},
    "target_entities": [{"type": "process", "value": "/tmp/malproc.sh"}],
    "stage": "containment"
  }
}
EOF

# 启动 Kafka consumer 模式
PYTHONPATH=src SYSARMOR_BASE_URL=http://127.0.0.1:19443 \
SYSARMOR_AUTH_TOKEN=$(cat /tmp/stair-jwt.txt) \
STAIR_AGENT_ID=sysbox-pool-host \
SYSARMOR_KAFKA_BROKERS=127.0.0.1:19092 \
/opt/sysarmor/python/bin/python3.10 stair-kafka-runner.py
```

## 步骤 7：执行攻击 + 触发响应

```bash
# 植入恶意进程
docker exec sysbox-lab-struts2-sysbox-node-web sh -c \
  'printf "#!/bin/sh\nwhile true; do sleep 5; done\n" > /tmp/malproc.sh && chmod +x /tmp/malproc.sh && nohup /tmp/malproc.sh &'

# S2-045 RCE 攻击
python3 attack.py  # Content-Type OGNL 注入

# 发布 Incident 到 Kafka（模拟检测管道产出）
cd apps/stair && PYTHONPATH=src \
/opt/sysarmor/python/bin/python3.10 publish-real-incident.py
```

## 步骤 8：验证结果

```bash
# 1. STAIR 日志应有 "Incident received"
# 2. Manager API 应有新 response
curl -s -H "Authorization: Bearer $JWT" \
  http://127.0.0.1:19443/api/v1/responses | python3 -m json.tool

# 3. Tetragon enforcement policy 已加载
sudo /var/lib/sysbox/host-agents/76263fca/payload/sensors/tetragon/bin/tetra \
  --server-address unix:///var/lib/sysbox/host-agents/76263fca/t.sock tp list

# 4. 容器内恶意进程被阻断
docker exec sysbox-lab-struts2-sysbox-node-web sh -c \
  '/tmp/malproc.sh; echo exit=$?'
# 预期: exit=137 (SIGKILL)
```

## 已知限制

1. **检测管道冷启动**：Flink detection job 重启后 policy broadcast state
   为空（`PolicyVersionUnavailable`），需等待 policy 重放或手动触发。
   当前验证中 Incidents 直接发布到 Kafka 模拟管道产出。

2. **JWT TTL 300s**：STAIR dispatcher 的 manager JWT 默认 5 分钟过期。
   长时间运行需刷新 token 或使用 service account。

3. **enrollment token 一次性**：每次 `sysbox destroy` + `apply` 重建池
   需创建新 enrollment 并更新 sysbox-host 环境变量。

4. **LLM 依赖**：当前用 FileJSONBackend（人工提供规划 JSON）。生产环境
   需接 LLM API（`RESPONSE_PLANNER_LLM_API_KEY` 等环境变量）。

## 故障排查

| 症状 | 原因 | 修复 |
|------|------|------|
| agent `unknown section "response"` | 归档里 agent 二进制过旧 | 重建 release 包（先 `make build-agent-tools`） |
| `environment secret not set` | HCL 变量名不在 sysbox 白名单 | 改用 `SYSARMOR_ENROLLMENT_TOKEN` |
| 池 agent 不更新 | provision 只在 payload 缺失时解压 | `rm -rf /var/lib/sysbox/host-agents` |
| response 被 denied | 池 agent 无 policy assignment | 为每个池 agent 创建 assignment |
| enforcement 二次失效 | policy name 固定被 Tetragon 拒绝 | 确认使用含 uniqueEnforceName 的二进制 |
| Kafka DNS failure | advertised hostname 不可解析 | `/etc/hosts` 添加 Kafka 容器 IP |
