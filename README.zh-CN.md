# SysArmor

[English](README.md) | 简体中文

SysArmor 是面向 Linux 的端点安全与关联分析系统。Agent 默认独立运行，在主机本地管理采集、检测和有界保存；接入管理平台后，系统增加集中策略、可靠上传、实体图关联、调查和响应编排能力。

项目处于活跃开发阶段，适合开发、评估和测试；稳定版本发布前，接口与部署流程仍可能变化。

## 设计原则

- **动态博弈：** collection、detection、telemetry、response 通过统一控制平面持续调整，为受约束的 Agentic 策略奠定基础。
- **效能平衡：** Event、Signal、Evidence、Incident 分层保留安全信息，在行为粒度与 CPU、内存、磁盘、网络成本之间建立可测量边界。
- **端云协同：** 端侧完成低延迟过滤和检测，云侧在 tenant、作用域和时间窗口约束下进行历史与实体图关联。

完整设计取舍见[设计原则](docs/design/principles.md)，Event、Signal、Evidence 和 Incident 的定义见[安全数据模型](docs/concepts/security-data-model.md)。

## 系统结构

```mermaid
flowchart LR
  subgraph Endpoint["Linux 端点"]
    Sensor["托管 Sensor"] --> Agent["SysArmor Agent"]
    Agent --> Local["Event + Endpoint Signal<br/>有界本地状态"]
  end

  subgraph Platform["管理平台"]
    Gateway["身份认证 Gateway"] --> Kafka
    Kafka --> Flink["Flink<br/>Normalize / Detection / Projection"]
    Flink --> Search["OpenSearch<br/>Event / Signal / Evidence / Incident"]
    Search -->|"查询"| Manager["Manager API"]
    Console["Web Console"] --> Manager
    Manager --> ControlDB["PostgreSQL<br/>控制面状态"]
    ControlDB -.->|"待下发控制"| Gateway
  end

  Agent -->|"DataBatch / mTLS"| Gateway
  Gateway -->|"控制流"| Agent
```

Agent 未注册或断网时仍可本地采集、检测和查询。注册只增加上传与控制能力，不会创建第二条端点数据路径。详见[系统架构](docs/architecture/overview.md)。

云侧流式分析位于 `apps/streaming`，由 Normalize、Detection、Projection 三个 PyFlink Job
组成。Detection 内置 `rule-correlation-v1` 和 `nodlink`；Nodlink 消费端侧 Model Candidate
Signal，为每个 Campaign 输出带证据子图的独立 Finding。详见[Detector 开发指南](docs/guides/detector-development.md)
和[检测概念](docs/concepts/detection.md)。

云侧同时输出逐 Detector 耗时、`graph_rebuild_calls` 和路径缓存指标；性能复盘见[检测性能复盘](docs/guides/detection-performance-review.md)。

### 核心组件

| 组件 | 职责 |
|---|---|
| Agent | 端点采集、检测和有界本地状态；默认 standalone |
| Gateway | mTLS 身份校验、`DataBatch` 接入、双向控制流 |
| Kafka | 接入与流式分析之间的可靠交接 |
| Flink（Normalize / Detection / Projection） | 标准化、有状态关联、确定性投影 |
| OpenSearch | Event / Signal / Evidence / Incident 查询投影 |
| Manager | 注册、策略、响应、查询和审计 API |
| PostgreSQL | 控制面状态（身份、策略、注册、审计） |
| Redis | Gateway 短期连接状态 |
| Web Console（BFF） | 会话认证的 UI，代理到 Manager |

## 系统要求

- **架构：** 仅支持 x86_64（amd64）。当前不支持 aarch64/arm64，因为托管的 Tetragon sensor 只提供 amd64 bundle（`deployments/sensors/tetragon/bundle.env` 中 `TETRAGON_ARCH=amd64`）；Go 二进制也仅发布 `linux-amd64`。
- **操作系统：** Linux；standalone Agent 安装还要求 systemd 和 root 权限。
- **内核：** 真实 sensor 采集要求内核支持 BTF（`/sys/kernel/btf/vmlinux`）和 eBPF（`/sys/fs/bpf`）。
- **工具链：** Go 1.26+、`make`、`curl`、OpenSSL。
- **平台（可选）：** Docker 和 Docker Compose；`make deploy` 还要求设置 `SYSARMOR_POSTGRES_PASSWORD` 与 `SYSARMOR_S3_SECRET_KEY` 环境变量（或 `.env` 文件）。
- **流式分析（可选）：** Python 3.10–3.11 和 `uv`。

Agent 可在端点独立运行，平台为可选组件。完整支持矩阵和前置条件见[部署指南](docs/operations/deployment.md)。

## 快速开始

在使用 systemd 的 x86_64 Linux 主机上：

```bash
make install-agent
sudo sysarmorctl agent health
sudo sysarmorctl event watch --include-recent
sudo sysarmorctl signal watch --include-recent
```

也可以从 [Forgejo Releases](https://git.pku.edu.cn/oslab/sysarmor/releases) 选择目标版本，执行其页面提供的一键安装命令。候选版本标记为
Pre-release，验收通过的版本发布为正式版本；公开发行包默认安装为 standalone。详细的校验、
平台限制和离线分发边界见[部署指南](docs/operations/deployment.md)。

完整前置条件、验证步骤和下一步见[快速开始](docs/quickstart.md)。

## 开发与测试

```bash
make build-binary
make test-unit
make test-streaming
make test-nodlink-replay
make nodlink-replay EVENTS=test/.results/<run>/events.scope.ndjson SIGNALS=test/.results/<run>/signals.scope.ndjson OUTPUT=/tmp/nodlink-replay
make test-doctor
make test-performance DOMAIN=endpoint PROFILE=medium
make test-help
```

`make test-streaming` 与 `make test-nodlink-replay` 使用 `pytest` 运行 PyFlink 与 Nodlink 测试；请确保 Python 环境中有 `pytest`（streaming 项目通过 `uv` 管理 Python，但尚未把 `pytest` 声明为依赖）。

Functional、Detection 和 Performance 测试回答不同问题，不应互相替代。详见[测试指南](docs/contributing/testing.md)。

## 文档

- [文档首页](docs/README.md)
- [安全数据模型](docs/concepts/security-data-model.md)
- [设计原则](docs/design/principles.md)
- [系统架构](docs/architecture/overview.md)
- [策略指南](docs/guides/policy.md)
- [Agent 管理](docs/guides/agent-management.md)
- [调查指南](docs/guides/investigation.md)
- [部署指南](docs/operations/deployment.md)
- [配置参考](docs/reference/configuration.md)
- [API 参考](docs/reference/api.md)
- [CLI 参考](docs/reference/cli.md)
- [贡献指南](CONTRIBUTING.md)
- [测试指南](docs/contributing/testing.md)

## 许可证

SysArmor 使用[木兰宽松许可证，第 2 版](LICENSE)（`MulanPSL-2.0`）。第三方组件仍适用其各自的许可证。
