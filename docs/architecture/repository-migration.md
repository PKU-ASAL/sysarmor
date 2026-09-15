# 产品域 Monorepo 迁移计划

## 目标与基线

在 `refactor/edr-xdr-monorepo-layout` 分支实施，从 `2f9572f4` 保存的工作区基线继续。目标是让产品代码、部署资源、发布资源各有明确归属。每批迁移同时修改消费者、测试和文档，不依赖最后一次全局替换补救。

当前分支从已有功能分支创建，PR 合并前必须与 Forgejo 的 dev 比较祖先和提交差异，确认没有夹带其他功能；不直接提交或推送 dev。

## 已核实事实与前版方案修正

- Python Streaming 业务源码、依赖和测试已经在 `apps/streaming`，不再重复迁移。
- `deploy/images/streaming` 只有 Dockerfile 和 Java schema 支持代码。将其作为完整镜像构建资源迁移，避免为少量 Java 文件再造共享库。
- Gateway 和 Manager 两个命令均使用 `apps/manager/internal/bootstrap`。直接移动 Gateway 命令会违反 Go internal 可见性规则。
- `apps/cli` 同时具有本地 Agent 和 Manager 管理命令，不是纯端侧 CLI。
- 容器 entrypoint 是 Agent 与业务进程的进程组监督脚本，应保持启动、就绪、信号转发和退出码语义。
- 私钥不能统一搬进 dotenv；PKI 和登录 secret 文件继续独立生成、限制权限、通过文件挂载。
- 当前测试按领域和场景组织，本轮不再平铺 unit/e2e 目录；单元测试继续与源码相邻。
- 不新增空的 Kubernetes、identity 或 SDK 目录，也不为统一名字重命名已有共享库。

## 目标归属

| 当前路径 | 目标路径 | 注意事项 |
| --- | --- | --- |
| apps/endpoint | apps/endpoint | 保留 cmd/internal 结构和 Go module 名，更新 import |
| apps/cli | apps/cli | 同时服务端侧与云端，保持独立 |
| apps/manager | apps/manager | Gateway 是否独立拆分须先确定依赖边界 |
| apps/console、apps/streaming | 原路径 | 无需迁移 |
| packages | 原路径 | 保持 protobuf 路径和已建立的库边界 |
| deploy/compose | deploy/compose | 验证基础与 VM 合并配置 |
| deploy/config | deploy/config | 服务默认值不是第二个部署者配置入口 |
| deploy/images | deploy/images | 基础设施镜像 |
| deploy/images/manager、gateway、manager-ui、streaming | deploy/images 下同名目录 | 同步 Dockerfile COPY 和构建脚本 |
| deploy/images/vm | deploy/images/vm | 预构建二进制镜像；同步 VM 上传路径 |
| deploy/security/pki | deploy/security/pki | 运行时材料保留且忽略 Git |
| release/endpoint | release/endpoint | 安装器、默认内容和 package-agent.sh 先整体迁移，保持相邻依赖 |
| release/packages | release/packages | 发布脚本与安装模板 |
| release/sensors | release/sensors | 传感器版本和安装资源 |
| deploy/.env.example | deploy/.env.example | 移除根目录重复模板，实际 env 不提交 |

## 顺序与验收

### 1. 修复迁移基线

- 修复 VM env_file、VM build context 和 Streaming bind mount。
- 使用 Docker Compose 解析后的 JSON 检查源码路径、build context 和 Dockerfile。
- 保留策略 schema 校验契约，跟随校验函数实际位置更新断言。
- 验证：基础与 VM config 均成功，路径与 Streaming 契约全部通过。

### 2. 平台部署资源归入 deploy

- 迁移 compose/config/images/security，合并散落的服务镜像目录。
- 更新 Makefile、Dockerfile、VM 构建/上传、doctor、维护命令、CI 和测试路径。
- Compose 相对路径以第一个 Compose 文件为基准；Dockerfile 相对 build context，不以调用者 cwd 猜测。
- 验证：解析两种 Compose、检查所有源文件路径、运行布局与文档契约、检查脚本语法。

### 3. 集中部署者配置

- 唯一部署者入口为 deploy/.env；Makefile、doctor、VM harness 显式传 --env-file。
- Postgres 服务密码和 Manager/Gateway DSN、S3 服务和全部 Flink 客户端使用同一来源。
- 特殊字符密码必须正确编码或使用可安全传递的连接参数，不能简单拼 URI。
- 现有本地 env 迁移前保留原值；如果不存在则生成独立随机凭据，文件权限 0600。示例不包含可直接复用的密码。
- VM 使用独立受限配置文件，不无差别复制开发机 secret；提供必填检查。
- 已初始化数据库卷不会因 POSTGRES_PASSWORD 改变而自动修改密码，文档说明凭据迁移；不自动删卷。
- 验证：两组测试凭据分别解析，确认所有生产者和消费者一致；缺少必填值时明确失败，不打印真实密钥。

### 4. 发布资源归入 release

- 先整体移动 endpoint/packages/sensors，避免同时调整安装器内部布局。
- 检查基于 dirname 的仓库定位、脚本相互调用、发布包内路径与 CI 资产选择。
- 用户机器上的 /etc、/opt、/run 路径及发布包格式不变。
- 验证：安装器契约、发布包测试、entrypoint 生命周期测试、shell 语法。

### 5. 产品应用边界

- apps/endpoint 改为 apps/endpoint，仅调整路径/import/build target，不改变内部领域层次。
- CLI 保持独立；Gateway 是否独立拆分作为明确决策，不通过把整个后端塞入 packages 来绕过 internal。
- 保持命令名称、API、protobuf 包名、Python 包名、数据库结构不变。
- 验证：go list/go test、端侧安装测试；涉及新边界时新增依赖约束。

### 6. 最终交付

- 扫描 git 跟踪文件中的旧路径，区分迁移历史说明与可执行引用。
- 全量运行 test/contracts、相关发布测试、Go 测试；业务代码未变的前端/Streaming 按受影响范围验证。
- 镜像构建和 VM 生命周期需具备 Docker/网络/VM 条件；静态检查不能代替运行验证。
- 每阶段形成可独立审查的提交，PR 目标 dev。尚未验证的运行场景在 PR 中明确列出。

## 提交与回滚

推荐提交依次为：修复部署路径基线、迁移平台资源、集中配置、迁移发布资源、迁移端侧源码。每次目录移动都与引用、文档和契约一起提交，不产生中间不可运行提交。

提交失败不影响文件验证。Git 写入应走授权执行机制；不得通过重挂载或替换 .git 绕过沙箱。回滚使用对应提交的 revert，不删除用户数据卷或本地凭据。
