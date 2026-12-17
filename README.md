# cdk-redeem

自助卡密兑换系统（Go 实现）：卖家导入库存 → 后台生成 CDK → 买家打开 `https://域名/<产品>#code=卡密` 自助兑换或再次提取。

## 特性

- 单二进制部署（`CGO_ENABLED=0`，前端 `embed` 内嵌），仅依赖纯 Go 的 `modernc.org/sqlite`
- 首次兑换在事务内分配库存，同一卡密重复提取返回同一批结果（幂等）
- 管理后台 `/admin` + 管理员 API，支持卡密有效期（`expires_days` / `expires_at`）
- 可选 AES-256-GCM 库存加密（`ENC_KEY`）
- 限流、最小响应时间、可选 Cloudflare Turnstile 人机验证、审计日志
- 多种产品类型与自定义整页模板
- 子进程 JSON-RPC 插件系统，插件语言不限
- 官方 Docker 镜像构建：多阶段、非 root、带 `/healthz` 健康检查

## 快速开始

### Docker

```bash
git clone https://github.com/Jinxuans/CDK-Redeem.git && cd CDK-Redeem
printf 'ADMIN_TOKEN=%s\nBASE_URL=https://你的域名\n' "$(openssl rand -base64 32)" > .env
mkdir -p data && sudo chown 10001 data
docker compose up -d
```

compose 仅绑定 `127.0.0.1:8080`，默认 `TRUST_PROXY=1`，供本机反向代理使用。
`./plugins` 会只读挂载并覆盖镜像内置插件：宿主机目录需放 `kiro.py`（`chmod +x`）与 Linux 版 `example_tier.bin`；不需要覆盖可删除 compose 中对应 volume 行。

### 二进制

从 Releases 下载 `cdk-linux-amd64` 或 `cdk-linux-arm64`，并用 `SHA256SUMS` 校验：

```bash
sha256sum -c --ignore-missing SHA256SUMS
chmod +x cdk-linux-amd64
export ADMIN_TOKEN=$(openssl rand -base64 32) BASE_URL=https://你的域名
./cdk-linux-amd64        # 买家页 /<产品>，后台 /admin
```

### 源码构建

Go 版本见 `go.mod`。

```bash
CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o cdk .
CGO_ENABLED=0 go build -o plugins/example_tier.bin ./plugins/example_tier   # 可选：示例插件
export ADMIN_TOKEN=$(openssl rand -base64 32) BASE_URL=https://你的域名
./cdk
```

交叉编译：

```bash
GOOS=linux GOARCH=arm64 CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o cdk-linux-arm64 .
```

## 配置（环境变量）

| 变量 | 默认 | 说明 |
|---|---|---|
| `ADMIN_TOKEN` | 空（后台禁用） | ≥32 位 ASCII；弱令牌拒绝启动 |
| `BASE_URL` | 空 | 生成链接的域名；为空则返回相对链接 |
| `TRUST_PROXY` | 0 | 反代后设 1（限流取 `X-Forwarded-For` 最后一跳）；不在反代后请勿开启 |
| `RATE_LIMIT` | 30 | 每 IP 每分钟兑换次数 |
| `MAX_BODY` | 5242880 | 请求体上限，超出返回 413 |
| `DB_PATH` / `PORT` | `data.db` / 8080 | 数据库路径 / 监听端口 |
| `TEMPLATE_DIR` | `templates` | 自定义模板目录 |
| `ENC_KEY` | 空（明文） | 32 字节 base64url，开启库存加密 |
| `REDEEM_MIN_DELAY_MS` | 300 | 兑换最小响应时间，0 关闭 |
| `TURNSTILE_SITE_KEY` + `TURNSTILE_SECRET` | 空 | 两者都设才启用 Cloudflare Turnstile |
| `CHECK_TIMEOUT` | 3 | `check_url` 校验钩子超时（秒） |
| `AUDIT_KEEP` | 100000 | 审计保留条数 |
| `PLUGIN_DIR` / `PLUGINS` | `plugins` / 空 | 插件目录 / 启用清单（`a,b` 只启用；`-a` 禁用） |
| `PLUGIN_TIMEOUT_MS` | 15000 | 单次插件调用超时 |

## 产品类型

| 类型 | 说明 |
|---|---|
| `generic` | 一行一条，通用自动提取 |
| `json` | JSON 账号 |
| `kiro` | Kiro 账号（只预填） |
| `custom:<名>` | 用 `templates/<名>.html` 整页替换，示例见 `templates/example.html` |

流程：后台新建产品 → 导入库存 → 生成 CDK → 发送链接给买家。

## 插件系统

插件是 `plugins/` 目录下的可执行文件（或带 shebang 的脚本），核心为每个插件启动一个子进程，通过 stdin/stdout 一行一个 JSON 通信。
支持导入校验/转换、库存健康检查、选号、兑换响应改写、SSE 流、页面渲染、管理动作与定时任务；插件崩溃或超时只影响自身。
参考实现：`plugins/kiro.py`（Python）、`plugins/example_tier/`（Go）。

## 文档

- [API.md](API.md)：管理员 API
- [PLUGINS.md](PLUGINS.md)：插件规范

## 安全说明

- **管理员令牌**：`ADMIN_TOKEN` 须为 ≥32 位随机值（如 `openssl rand -base64 32`），请勿提交到仓库；后台页面中令牌仅保存在本浏览器。
- **加密密钥备份**：启用 `ENC_KEY` 后务必妥善备份，**丢失即无法解密库存**。未设置 `ENC_KEY` 时遇到密文库存会报错而不会返回乱码。
  已有明文库存可用 `./cdk encrypt-existing` 就地加密（幂等）。
- **买家页无后台入口**：买家页独立，不含任何后台链接；后台仅在 `/admin`，且所有管理接口都需令牌。
- **插件隔离**：插件子进程只继承 `PATH`/`HOME` 与 `PLUGIN_<名>_*`、`<名>_*` 环境变量，拿不到 `ADMIN_TOKEN` / `ENC_KEY`。
- **备份**：数据库为 WAL 模式，请勿直接复制文件：`sqlite3 data/data.db ".backup data/backup-$(date +%F).db"`。

## 与 Python 版的关系

本项目是 Python v12 的 Go 移植，使用同一份 `data.db`（表结构、迁移版本、`enc:v1:` 加密格式一致）即可互通；插件改为子进程 JSON-RPC，Python 插件需按新协议改写。
