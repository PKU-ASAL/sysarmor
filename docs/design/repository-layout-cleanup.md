# 仓库目录清理与边界收敛设计

本文定义 SysArmor 仓库目录的职责边界和清理顺序。它面向后续的独立重构分支,不包含具体实现代码。目标是把产品代码、实验资产、共享契约和检测内容分开,避免研究向产物继续混入产品目录。

## 结论

目录清理围绕三条边界展开:

1. **产品代码与实验资产分开**:`apps/` 只放运行时及其单元测试;实验脚本、演示脚本和报告进入 `test/` 或 `docs/`。
2. **契约与检测内容单一来源**:proto 只保留 `packages/contracts/proto`;检测内容收敛到一个 `content/` 目录,消除 `deploy/content-v3` 与 `release/endpoint/content` 两套并存。
3. **工具按用途分层**:`tools/` 区分运维工具和研究/实验工具。

整体骨架保持现有顶层目录不变,不新增无必要的顶层目录;清理重点是 `apps/stair`、`deploy/content-v3`、`release/endpoint/content`、`tools/` 和顶层 `scripts/`。

## 背景

### 当前目录构成

| 顶层目录 | 定位 | 主要问题 |
|---|---|---|
| `apps/` | 产品组件 | `apps/stair` 混入实验脚本、演示文件和重复 proto 生成物 |
| `packages/` | 跨产品契约与共享能力 | 存在与 `apps/stair/src/stair/proto` 重复的生成代码 |
| `test/` | 测试框架、环境、数据 | 已有清晰分层,但实验脚本尚未迁入 |
| `tools/` | 维护工具 | 运维工具、模型训练工具、实验工具混在一起 |
| `deploy/` | 部署配置 | 混入版本化检测内容 `deploy/content-v3`;README 已过期 |
| `release/` | 发布打包 | `release/endpoint/content` 与 `deploy/content-v3` 内容不一致 |
| `configs/` | 配置与规则 | `configs/rules` 与 content rulepack 的关系不明确 |
| `scripts/` | 顶层脚本 | 只有两个测试辅助脚本,位置尴尬 |
| `integrations/` | Windows 集成 | 内部有平台专用 content,需要明确边界 |
| `docs/` | 文档 | 部分开发文档未纳入文档地图 |

### 已确认的关键事实

- `deploy/content-v3` 由 hx 在提交 `d3b608b9` 引入,包含 `content-manifest.json`、10 个 `context-*` / `ioc-*` 文件和一个 `rulepack-cep-endpoint.json`。目前主要被 `apps/endpoint/internal/bootstrap/runtime/rulepack_v3_validation_test.go` 读取,产品运行时通过配置的 `content.default_path` 加载已签名内容,不直接读取该路径。
- `release/endpoint/content` 是 `release/endpoint/package-agent.sh` 的打包输入,共 11 个文件。它与 `deploy/content-v3` 的同名文件全部不一致:规则版本和结构不同(前者为 `v1`/`v2`,后者为 `v3`),且缺少 `content-payload-churn-exclusions.json` 和 `content-manifest.json`。
- `apps/stair` 同时包含 `src/stair/` 运行时代码、`scripts/` 实验脚本、`publish_*.py`、`run_stair.py`、`test_e2e.sh`、`TEST_REPORT.md`、`ARCHITECTURE_TALK.md` 和 `src/stair/proto/**/*_pb2.py`。
- `tools/` 混合了运维工具(`auth`、`pki`、`doctor.sh`、`web-console.sh`)与研究/模型工具(`learning_detector`、`velox`、`nodlink`)。
- `scripts/` 目前只有 `test-endpoint-policy-ack.sh` 和 `test-manager-docker-integration.sh`。
- `test/contracts/` 已有布局与文档契约测试,目录调整需要同步更新。

## 目标目录

```text
apps/
  endpoint/
  manager/
  streaming/
  console/
  cli/
  stair/                         # 只保留 STAIR 运行时和单元测试
    src/stair/
    tests/
    pyproject.toml

packages/
  contracts/proto/               # 唯一 proto 来源
  sensor-sdk/contract/
  tlsconfig/

content/                         # 新增:唯一检测内容源
  README.md
  v3/
    content-manifest.json
    context-*.json
    ioc-*.json
    rulepack-cep-endpoint.json
  windows/                       # 可选:Windows 平台内容覆盖

integrations/
  windows-etw-standalone/
  windows-managed/

test/
  contracts/                     # 目录布局、文档契约测试
  suites/
    functional/
    performance/
    detection/
    distribution/
    response/stair-lab/          # 原 apps/stair 的实验脚本、演示脚本
  environments/
    container/
    vm-endpoint/
    vm-topology/
  shared/
  data/
    content/                     # 仅测试夹具
  fixtures/

tools/
  ops/                           # auth、pki、doctor.sh、web-console.sh
  research/                      # learning_detector、velox 等,标注实验性
  README.md

deploy/                          # 只放部署配置:compose、config、images、security
release/                         # 只放打包和发布脚本
docs/
```

## 分类与迁移规则

### 1. 检测内容

| 现位置 | 去向 | 说明 |
|---|---|---|
| `deploy/content-v3/` | `content/v3/` | 保留 manifest 与全部内容文件;更新 `rulepack_v3_validation_test.go` 引用 |
| `release/endpoint/content/` | 删除或由 `content/v3/` 生成 | 先确认目标版本;不得与 `content/v3/` 长期并存 |
| `release/endpoint/package-agent.sh` | 改为读取 `content/v3/` | 签名和 manifest 生成逻辑保持 |
| `integrations/windows-managed/content/` | 保留在集成目录,或合并到 `content/windows/` | 明确是 Windows 平台覆盖,不是默认内容 |
| `test/data/content/` | 保留 | 仅测试夹具,README 标注用途 |
| `configs/rules/` | 先分类再决定 | 若仍是活跃规则源,明确与 content rulepack 的边界;若已废弃,迁移或删除 |

迁移风险:`release/endpoint/content` 与 `content/v3` 版本和内容差异很大,直接切换会改变发行包内的规则版本。需要先确认 v3 是否已通过发行验证;可以分两步,先移动目录并保留当前打包输入,再单独切换版本。

### 2. `apps/stair` 边界

| 现位置 | 去向 |
|---|---|
| `apps/stair/scripts/*.py`、`script_catalog.json` | `test/suites/response/stair-lab/`;运行时通过配置加载实验 catalog,不把实验脚本作为默认产品词汇 |
| `publish_incident.py`、`publish_red_r2.py`、`run_stair.py`、`test_e2e.sh` | `test/suites/response/stair-lab/` |
| `TEST_REPORT.md`、`ARCHITECTURE_TALK.md` | `docs/development/` 或 `test/suites/response/stair-lab/README.md` |
| `src/stair/proto/**/*_pb2.py` | 构建期由 `packages/contracts/proto` 生成,应用目录不提交重复生成物 |
| `src/stair/`、`tests/`、`pyproject.toml` | 保留 |

同步更新 `docs/development/stair-sysbox-integration.md`、`execution_profiles.py` 的 catalog 路径和默认值,以及布局契约测试。

### 3. 工具与脚本

- `tools/` 拆分为 `tools/ops/` 与 `tools/research/`;补 `tools/README.md`,说明每个工具的定位、是否产品必需、运行方式。
- `scripts/test-endpoint-policy-ack.sh`、`scripts/test-manager-docker-integration.sh` 移入 `test/` 或 `tools/` 后删除顶层 `scripts/`。
- `.scratchpad/` 已在 `.gitignore` 中,保持不入库。
- `docs/README.md` 文档地图补充新增设计文档和开发文档;修正 `deploy/README.md` 中已不存在的目录说明。

## 执行阶段

| 阶段 | 内容 | 验证 |
|---|---|---|
| 0 | 冻结与确认:确认 `content/v3` 与 `release/endpoint/content` 的目标版本、`configs/rules` 是否废弃、`apps/stair/scripts` 的归属 | 形成确认记录;不修改代码 |
| 1 | 内容收敛:迁移 `deploy/content-v3` 到 `content/v3`,更新测试和打包引用,删除旧副本,修正 `deploy/README.md` | 相关 Go 单测、发行打包测试、文档链接测试 |
| 2 | `apps/stair` 边界:迁出实验脚本与演示文件,消除 proto 副本,更新集成文档 | `apps/stair` 单测、布局测试、文档测试 |
| 3 | 工具与顶层脚本整理:拆分 `tools/`,合并 `scripts/` | 相关脚本测试、`test/contracts` |
| 4 | 固化约束:更新并扩展布局契约测试,防止重复内容目录、产品代码引用实验目录 | `test/contracts` 全量 |

每个阶段单独提交,目录移动和行为变更分开;无法确认归属的内容先保留原位并记录待决,不强行迁移。

## 待决事项

1. `content/v3` 是否作为发行目标版本,`release/endpoint/content` 是否直接删除。
2. `configs/rules` 与 `rulepack-cep-endpoint.json` 的关系,以及是否仍被产品链路使用。
3. `apps/stair/scripts` 中是否全部为实验资产,是否存在必须保留为产品能力的脚本。
4. `tools/research/` 是否满足治理要求,或应整体迁入 `test/`。

## 验收

- 仓库中不存在两套同名检测内容目录;`content/v3` 是唯一内容源,测试与打包脚本引用一致。
- `apps/` 下不包含实验脚本、演示报告和重复 proto 生成物。
- 顶层不存在 `scripts/`;`tools/` 有明确分层和 README。
- `test/contracts` 的布局测试、文档链接测试和全量相关测试通过。
- 所有迁移后的文档路径可解析,`deploy/README.md` 与实际目录一致。

## 验证状态

本文基于对 `dev` 源码的阅读和目录盘点,未修改任何文件,也未运行系统。迁移前需在重构分支按当前代码复核引用关系。
