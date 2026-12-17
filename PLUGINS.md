# 插件规范（Go 版）

插件 = `plugins/` 目录下的**可执行文件**（或带 shebang 且 `chmod +x` 的脚本），语言不限。核心为每个插件起一个子进程，
通过 **stdin/stdout 一行一个 JSON** 通信。丢进去、重启即生效。插件崩溃/超时/输出乱码只影响自己：记日志 + 审计 `plugin:<名>:error`
+ 后台「错误」列，核心照常；崩溃后下次调用自动重启。文件名（去扩展名）= 插件名；`_`/`.` 开头或无执行权限的文件被忽略。
子目录不会被扫描：示例 Go 插件源码在 `plugins/example_tier/`，编译产物放 `plugins/example_tier.bin`（扩展名去掉后插件名为 `example_tier`）：
`CGO_ENABLED=0 go build -o plugins/example_tier.bin ./plugins/example_tier`。示例默认禁用，用 `PLUGINS=example_tier` 启用。

## 1. 握手

进程启动后 5 秒内向 stdout 写第一行：

```json
{"meta":{"name":"hello","version":"1.0","slugs":["vip"],"templates":[],"enabled":true,"keep_unknown":false,
 "hooks":["import_transform","redeem_response"],"admin":["status"],"schedule":[{"every":3600,"method":"patrol"}]}}
```

- `slugs`/`templates` 任一命中产品才调用钩子；都为空 = 适用所有产品。`enabled` 缺省 true，环境变量 `PLUGINS`（`a,b` / `-a`）覆盖。
- `keep_unknown`：`check_item` 返回「无法判断」时导入照常入库。
- 握手失败（超时/首行不是 `{"meta":…}`）= 加载失败，后台显示错误。

## 2. 请求/应答

核心 → 插件：`{"id":1,"method":"<钩子>","params":{"p":{产品行},...}}`
插件 → 核心：`{"id":1,"result":...}`；业务拒绝 `{"id":1,"error":{"message":"…","bad":true,"status":400}}`（原样返回调用方）；
其他 error / 崩溃 / 超时（`PLUGIN_TIMEOUT_MS`，默认 15s，超时杀进程）= **插件故障**，该次调用视为没有该钩子。
同一插件的调用串行；`result` 为 `null` 表示「不处理」。

| method | params（除 `p`） | result |
|---|---|---|
| `import_validate` | `items` | `rows:[[内容,去重键],...]` 或 null（走默认）；error.bad = 整批 400 |
| `import_transform` | `rows` | rows（管道） |
| `check_item` | `content`, `usage` | `{"ok":true/false/null,"content":新内容,"info":{}}`；false→标 bad 换下一条；null→兑换 503 |
| `select_inventory` | `rows:[{id,content}]`, `qty`, `code` | `[{id,content}]`，空=409 |
| `redeem_response` | `resp` | resp（仅首次兑换；再次提取原样） |
| `stream` | `items` | 处理期间可发 `{"id":N,"event":{...}}`，每条作为 SSE `event: item`；最后 `result` 结束 → `event: done` |
| `render` | — | HTML 片段字符串（追加在 `</body>` 前） |
| `admin.<动作>` | `data` | dict，可带 `"_audit":[动作,附注]`；经 `POST /api/admin/plugin/<名>/<动作>` 调用 |
| 定时（握手 `schedule[].method`） | — | 先睡一个间隔再调用，最小 0.2s，出错记日志下周期照跑 |

（精确字段以 `plugins/kiro.py` 与 `plugins/example_tier/main.go` 为准，二者是可运行的参考实现。）

## 3. 回调核心（host.*）

处理请求期间插件可向核心发 `{"id":"h1","method":"host.xxx","params":{...}}`（id 用字符串，核心回 `result`/`error`）：
`host.seal/unseal {text}`（加解密）· `host.digest {text}` · `host.log {msg}` · `host.audit {action,slug,note}` ·
`host.env {key}`（读 `PLUGIN_<名>_<KEY>`）· `host.config` · `host.db_query/db_exec {sql,args}`（直接操作 data.db）。

注意：`select_inventory`/`check_item`/`redeem_response` 在核心的兑换写事务内执行，此时 `host.db_exec`（写）会等待事务结束而阻塞到超时——这几个钩子里只读（`db_query`）；写库请放在 `admin.*` 与定时任务里。`host.audit` 为异步写入，任何钩子都可用。

## 4. 安全

子进程环境只含 `PATH/HOME` 与 `PLUGIN_<名>_*`、`<名>_*`（如 `KIRO_*`），拿不到 `ADMIN_TOKEN`/`ENC_KEY`；需要加解密请用 host.seal/unseal。
日志写 stderr（会进核心日志），**不要打印凭证**。

## 5. 示例

- `plugins/kiro.py`：Python 实现，导入校验去重（refreshToken）、`check_item`（刷新 token+探活）、管理动作 `check`；上游地址由 `KIRO_*` 环境变量覆盖（可指向 mock）。产品 `check_url` 填 `kiro`/`plugin` 开启。
- `plugins/example_tier/main.go`：Go 实现，档位选号（`select_inventory`）、SSE（`stream`）、`render` 页脚、异步导入（`import_async`/`status`）、定时巡检；默认只作用 slug `tier-demo`。
