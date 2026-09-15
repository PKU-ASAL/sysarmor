# 部署目录

部署配置统一从 `deploy/.env` 读取，首次使用请复制 `.env.example` 并填写密码、密钥和端口。`.env` 不提交版本库。

- `compose/`：平台 Compose 编排与 VM 覆盖
- `config/`：服务环境模板和 Kafka/OpenSearch 初始化资源
- `images/`：服务镜像构建文件
- `agent/`、`packages/`、`pki/`、`sensors/`：Agent 安装、发布、证书和传感器资源

启动平台：

```bash
make up
```

手动组合 VM 拓扑：

```bash
docker compose --env-file deploy/.env \
  -f deploy/compose/platform.yaml \
  -f deploy/compose/vm-topology.yaml up -d
```
