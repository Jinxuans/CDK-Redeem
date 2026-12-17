# 管理员 API（Go 版）

与 Python 版 API 一致（同路径、同字段、同状态码），此处列要点。

认证：`Authorization: Bearer <ADMIN_TOKEN>` 或 `X-Admin-Token`。未设置 ADMIN_TOKEN 则后台接口 401；弱令牌拒绝启动。
错误统一 `{"error":"说明"}`：400 参数 / 401 令牌 / 403 停用·过期·人机验证 / 404 / 409 库存不足 / 413 / 429 / 500 / 503。

校验：`slug` `^[a-z0-9-]{1,32}$`（不能是 admin/api/healthz/index.html）；`prefix` 1-8 位字母数字（存大写）；`quantity`/`count` 1-1000；`limit` 1-1000；非法值返回 400，不静默纠正。

| 方法 | 路径 | 说明 |
|---|---|---|
| GET/POST | `/api/admin/stats` | 各产品库存/卡密统计（英文键 + 旧中文键兼容） |
| GET | `/api/admin/products` | 产品列表 |
| POST | `/api/admin/product` | 新建/更新：`slug,prefix,title,subtitle,delivery_note,template,check_url?,check_on?` |
| POST | `/api/admin/import` | `{slug,items[],dedupe?}`；整批校验，坏行 400 并报行号；→ `{imported,skipped,rejected?}` |
| GET | `/api/admin/inventory?slug=&status=&limit=` | 查库存（自动解密） |
| GET | `/api/admin/audit?limit=&action=&slug=` | 审计（新在前，卡密脱敏） |
| POST | `/api/admin/generate` | `{slug,quantity,count,expires_days?\|expires_at?}` → `{codes,links,expires_at}`（160bit 卡密） |
| GET | `/api/admin/codes?slug=&status=&state=&code=&limit=` | `state`: unused/redeemed/disabled/expired |
| POST | `/api/admin/codes/disable` · `enable` | `{code}` |
| POST | `/api/admin/codes/extend` | `{code, expires_days \| expires_at \| clear:true}` 三选一 |
| POST | `/api/redeem` | `{slug,code,token?,stream?}`；启用 Turnstile 须带 `token`；`stream:true` 且有 stream 插件 → SSE |
| GET | `/api/admin/plugins` | 插件列表（name/version/enabled/hooks/admin/schedule/error/meta） |
| POST | `/api/admin/plugin/<名>/<动作>` | 调用插件管理动作 |
| POST | `/api/admin/kiro/check` | 旧路径别名 = `/api/admin/plugin/kiro/check` |
| GET | `/healthz` | `{"ok":true}` |

## 有效期

存储/返回均为 UTC `YYYY-MM-DD HH:MM:SS`，`null`=永不过期。`expires_at` 为 ISO 8601（可带时区，无时区按 UTC），`<=` 当前即过期。
过期卡兑换（含已兑换再次提取）返回 403 `卡密已过期`；extend 后立即恢复。

## 示例

```bash
H="Authorization: Bearer $ADMIN_TOKEN"; J="Content-Type: application/json"
curl -X POST $URL/api/admin/import   -H "$H" -H "$J" -d '{"slug":"icloud","dedupe":true,"items":["a@icloud.com----https://x"]}'
curl -X POST $URL/api/admin/generate -H "$H" -H "$J" -d '{"slug":"icloud","quantity":50,"count":10,"expires_days":30}'
curl -X POST $URL/api/admin/codes/extend  -H "$H" -H "$J" -d '{"code":"IC-...","expires_days":7}'
curl -X POST $URL/api/admin/codes/disable -H "$H" -H "$J" -d '{"code":"IC-..."}'
curl -X POST $URL/api/redeem -H "$J" -d '{"slug":"icloud","code":"IC-..."}'
```

`check_url`：`https://…{content}…` 或 `POST https://…`（通用 URL 钩子），或 `plugin`/`kiro`（交给插件 `check_item`）。
查库存接口返回凭证原文，仅管理员可用，调用方日志勿记录响应。
