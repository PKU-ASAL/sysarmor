# Velox 基线

Velox（USENIX Security 2025）是 SysArmor 接入的第二个端侧无监督检测**基线**。本文说明它的检测方法、如何训练模型、如何复现评测效果，以及新增 baseline 时需要遵循的结构约定。

## 检测方法

Velox 的原始思想是「预测 provenance 边的类型，预测误差即异常」。SysArmor 端侧把它落地为**行为分布分类**：

```text
进程行为画像(命令/文件/网络/BehaviorCounts)
  → FastText 向量(与 VAE 基线共用同一 embedding)
  → 单层线性分类头 → 8 类行为 logits
  → cross-entropy(预测分布, 实际行为分布) = 异常分   (score_profile_velox)
  → score ≥ threshold → Model Candidate(FeatureSchemaV4, model_ref=model:process-profile-velox)
```

云端 `velox` Detector 只消费 `FeatureSchemaV4` 的候选，用自适应 P95 分位阈值把显著偏离近期行为的候选提升为 `MODEL+CONCLUSION Signal`。

与 VAE/nodlink 基线的关系是**并列可插拔**：

| 基线 | 端侧模型 | feature_schema | 云端 detector | 关联方式 |
|---|---|---|---|---|
| nodlink | VAE 重建误差 | `FeatureSchemaV3` | `nodlink` | 图关联(Campaign/Evidence) |
| velox | 行为分类 CE | `FeatureSchemaV4` | `velox` | 分位阈值收敛 |

端侧 `NewDetector` 按 `feature_schema` 自动选择推理路径，一个 Agent 部署一个模型(二选一)。

## baseline 构成约定

每个检测 baseline 落盘为四部分，新增 baseline 时按同样结构扩展：

```text
tools/learning_detector/<name>_training.py   # 端侧模型训练逻辑(与 VAE 并列)
tools/learning_detector/prepare_<name>.py    # 训练入口
tools/<name>/train.py                        # 从录制事件训练(供评测复现)
tools/<name>/eval.py                         # 端到端评测(训练→推理→云端→对账)
apps/streaming/src/streaming/detectors/<name>/ # 云端 detector
docs/guides/<name>-baseline.md               # 本文档
```

端侧推理在 `apps/endpoint/internal/domain/detection/model/`，由 `feature_schema` 分流。

## 训练 Velox 模型

### 用录制事件训练(评测复现)

```bash
cd tools/learning_detector && uv run python ../velox/train.py \
  /abs/path/events.scope.ndjson \
  /abs/path/scenario-truth.json \
  /tmp/velox-bundle.json
```

`train.py` 会剔除与本场景真值规则匹配的攻击事件，重建良性进程画像，按 `stable_id` 切半为训练集和校准集，产出 `FeatureSchemaV4` bundle。

### 用独立训练/校准集训练(生产)

仓库自带合成样例仅验证链路，训练生产模型需独立良性集：

```bash
cd tools/learning_detector && uv run python prepare_velox.py \
  --training /abs/training.ndjson \
  --calibration /abs/calibration.ndjson \
  --output velox-bundle.json \
  --target-rate 0.005
```

默认 `target-rate=0.005` 要求校准集 ≥ 200 个 profile。训练产物签名后才能被 Agent 加载：

```bash
./dist/bin/sysarmor-model-sign --key model-signing.key --key-id learning-release-velox \
  --input velox-bundle.json --output velox-bundle.signed.json
```

## 端到端评测

```bash
cd tools/learning_detector && uv run python ../velox/train.py \
  <train-recording>/events.scope.ndjson <train-truth>.json /tmp/velox-bundle.json

apps/streaming/.venv/bin/python tools/velox/eval.py \
  /tmp/velox-bundle.json <eval-recording>/events.scope.ndjson <eval-truth>.json
```

`eval.py` 重建评测进程 → 端侧打分 → 云端 `velox` detector 收敛 → 对照场景攻击进程，输出：

```json
{
  "endpoint_candidates": 148,
  "cloud_conclusions": 6,
  "attack_processes": 4,
  "tp": 3, "fp_count": 3, "fn": 1,
  "precision": 0.5, "recall": 0.75, "f1": 0.6
}
```

### 交叉评测结果(学习基线，非性能门禁)

用 `20261014`(`apt-staged-drop`)与 `20261015`(`apt-fileless-c2`)两组 learning-only 录制交叉训练/评测：

| 训练 → 评测 | 端侧候选 | 云端结论 | Precision | Recall | F1 |
|---|---|---|---|---|---|
| staged → fileless | 148 | 6 | 50% | 75% | 60% |
| fileless → staged | 98 | 5 | 60% | 100% | 75% |

结论：行为分类目标把攻击进程与正常进程的异常分显著拉开(相对旧「复用 VAE 分数」方案的 ~6% precision 提升到 ~55%)；样本仅 3~4 个攻击进程，趋势可信但区间宽，不宜当作生产验收门禁。

## 相关文档

- 云端 Detector 开发规范：[detector-development.md](detector-development.md)
- VAE/nodlink 基线评测：[nodlink-evaluation.md](nodlink-evaluation.md)