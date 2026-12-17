#!/usr/bin/env python3
"""Kiro 子进程插件（Python 实现，证明插件语言不限）：导入校验去重（按 refreshToken）、健康检查（刷新 token + 模型探活 + 可选用量）、后台手动检查。
协议：stdin/stdout 一行一个 JSON，详见 PLUGINS.md。上游地址可用 KIRO_* 环境变量覆盖（如指向 mock）。
行为与 Python 版 plugins/kiro.py 一致；产品 check_url 填 kiro / plugin 即开启检查。"""
import os, sys, json, itertools
from urllib.parse import urlparse, urlencode
from urllib.request import Request, urlopen
from urllib.error import HTTPError

ENV = os.environ.get
META = {"name": "kiro", "version": "2.0", "templates": ["kiro"], "keep_unknown": True, "enabled": True,
        "hooks": ["import_validate", "check_item"], "admin": ["check"]}
KIRO_STR = ("accessToken", "refreshToken", "clientId", "clientSecret", "provider", "region", "email", "subscription")
KIRO = {k: ENV("KIRO_" + k.upper(), v) for k, v in {
    "oidc_url": "https://oidc.us-east-1.amazonaws.com/token", "social_url": "https://prod.us-east-1.auth.desktop.kiro.dev/refreshToken",
    "q_url": "https://q.us-east-1.amazonaws.com", "profile_arn": "arn:aws:codewhisperer:us-east-1:638616132270:profile/AAAACCCCXXXX"}.items()}
TIMEOUT = float(ENV("KIRO_TIMEOUT", "10"))

# ---- 与核心通信：核心发请求（id 为整数），本进程可在处理期间向核心发 host.* 回调（id 为字符串）
_ids = itertools.count(1)
def send(o): sys.stdout.write(json.dumps(o, ensure_ascii=False) + "\n"); sys.stdout.flush()
def host(method, **params):
    i = f"h{next(_ids)}"; send({"id": i, "method": "host." + method, "params": params})
    while True:
        r = json.loads(sys.stdin.readline())
        if r.get("id") == i:
            if "error" in r: raise RuntimeError(r["error"]["message"])
            return r["result"]
class Bad(Exception):
    def __init__(self, msg, status=400): super().__init__(msg); self.status = status
def log(*a): print("kiro:", *a, file=sys.stderr, flush=True)  # 只记主机/状态，不记凭证

# ---- 钩子：导入。items 可为对象数组 / 一行一个 JSON / 整段 JSON 数组；坏行整批 400 带行号；按 refreshToken 去重（摘要存哈希）
def import_validate(p, params):
    items = [x if isinstance(x, dict) else str(x).strip() for x in params["items"] if isinstance(x, dict) or str(x).strip()]
    rows = items
    if all(isinstance(x, str) for x in items):
        try: v = json.loads("\n".join(items)); rows = v if isinstance(v, list) else [v]
        except ValueError: rows = None
    errs, out = [], []
    for i, a in enumerate(rows or items, 1):
        if rows is None:
            try: a = json.loads(a)
            except ValueError: errs.append(f"第 {i} 行：不是合法 JSON"); continue
        if not isinstance(a, dict): errs.append(f"第 {i} 行：须为 JSON 对象"); continue
        bad = [k for k in KIRO_STR if k in a and not isinstance(a[k], str)] + \
              [k for k in ("creditLimit", "creditUsed") if k in a and type(a[k]) not in (int, float)]
        if not isinstance(a.get("refreshToken"), str) or not a["refreshToken"].strip(): errs.append(f"第 {i} 行：缺少 refreshToken"); continue
        if bad: errs.append(f"第 {i} 行：字段类型错误 {','.join(bad)}"); continue
        a = {**a, "refreshToken": a["refreshToken"].strip()}
        a.setdefault("provider", "idc" if a.get("clientId") and a.get("clientSecret") else "social"); a.setdefault("region", "us-east-1")
        out.append([json.dumps(a, ensure_ascii=False, separators=(",", ":")), "kiro:" + host("digest", text=a["refreshToken"])])
    if errs: raise Bad("Kiro 账号格式错误，整批未导入：" + "；".join(errs[:20]) + (f"…（共 {len(errs)} 行）" if len(errs) > 20 else ""))
    return out

# ---- 钩子：健康检查 → {ok: True 可用 / False 封号 / None 无法判断, content: 新内容, info}；刷新后的 token 由核心回写
def http(url, body=None, token=None):
    hd = {"Accept": "application/json", **({"Content-Type": "application/json"} if body is not None else {}), **({"Authorization": "Bearer " + token} if token else {})}
    try:
        with urlopen(Request(url, None if body is None else json.dumps(body).encode(), hd), timeout=TIMEOUT) as r: return r.status, json.loads(r.read() or b"{}")
    except HTTPError as e: st = e.code
    except Exception as e: st = type(e).__name__
    u = urlparse(url); log("upstream", u.netloc + u.path, st)
    return (st if isinstance(st, int) else 0), None

def check(content, usage=False):
    a, info = json.loads(content), {}
    dump = lambda: json.dumps(a, ensure_ascii=False, separators=(",", ":"))
    if a.get("clientId") and a.get("clientSecret"):
        st, r = http(KIRO["oidc_url"], {"clientId": a["clientId"], "clientSecret": a["clientSecret"], "refreshToken": a["refreshToken"], "grantType": "refresh_token"})
    else: st, r = http(KIRO["social_url"], {"refreshToken": a["refreshToken"]})
    if not (isinstance(r, dict) and isinstance(r.get("accessToken"), str)): return (False if st == 403 else None), content, {"step": "refresh", "status": st}
    a["accessToken"], a["refreshToken"] = r["accessToken"], r.get("refreshToken") or a["refreshToken"]
    if usage:
        st, u = http(KIRO["q_url"] + "/getUsageLimits?" + urlencode({"isEmailRequired": "true", "origin": "AI_EDITOR", "profileArn": KIRO["profile_arn"], "resourceType": "AGENTIC_REQUEST"}), token=a["accessToken"])
        if st == 403: return False, dump(), {"step": "usage", "status": 403}
        if isinstance(u, dict):
            cr = next((x for x in u.get("usageBreakdownList") or [] if isinstance(x, dict) and x.get("resourceType") in ("CREDIT", None)), {})
            for k, v in (("email", (u.get("userInfo") or {}).get("email") or u.get("email")),
                         ("subscription", (u.get("subscriptionInfo") or {}).get("subscriptionTitle") or u.get("subscriptionTitle")),
                         ("creditLimit", cr.get("usageLimitWithPrecision", cr.get("usageLimit"))), ("creditUsed", cr.get("currentUsageWithPrecision", cr.get("currentUsage")))):
                if v not in (None, ""): a[k] = info[k] = v
    st, m = http(KIRO["q_url"] + "/ListAvailableModels?origin=AI_EDITOR", token=a["accessToken"])
    if not (200 <= st < 300): return (False if st == 403 else None), dump(), {**info, "step": "models", "status": st}
    if usage: info["models"] = [x.get("modelId") or x.get("modelName") for x in (m or {}).get("models") or [] if isinstance(x, dict)]
    return True, dump(), info

def check_item(p, params):
    ok, content, info = check(params["content"], params.get("usage", False))
    return {"ok": ok, "content": content, "info": info}

# ---- 管理员动作：POST /api/admin/plugin/kiro/check（旧路径 /api/admin/kiro/check 同义）{slug, limit?, id?, usage?}
def admin_check(p, params):
    d = params["data"]; slug = str(d.get("slug", "")); usage = d.get("usage") in (True, "1", "true")
    prod = (host("db_query", sql="SELECT * FROM products WHERE slug=?", args=[slug]) or [None])[0]
    if not prod: raise Bad("产品不存在", 404)
    if prod["template"] != "kiro": raise Bad("仅 kiro 模板产品可用")
    try:
        if d.get("id") not in (None, ""): where, arg = "id=?", int(d["id"])
        else: where, arg = "status='available' ORDER BY id LIMIT ?", int(d.get("limit", 20)); assert 1 <= arg <= 200
    except (ValueError, AssertionError): raise Bad("limit/id 必须是 1-200 的整数")
    rows = host("db_query", sql=f"SELECT id,content,status FROM inventory WHERE product_slug=? AND {where}", args=[slug, arg])
    out, n = [], {True: 0, False: 0, None: 0}
    for r in rows:
        old = host("unseal", text=r["content"]); ok, new, info = check(old, usage); n[ok] += 1
        bad = ok is False and r["status"] == "available"
        if new != old or bad:
            host("db_exec", sql="UPDATE inventory SET content=?,status=? WHERE id=?", args=[host("seal", text=new), "bad" if bad else r["status"], r["id"]])
        out.append({"id": r["id"], "result": {True: "ok", False: "banned", None: "unknown"}[ok], "status": "bad" if bad else r["status"], **info})
    note = f"ok={n[True]} banned={n[False]} unknown={n[None]}" + (" usage" if usage else "")
    return {"_audit": ["kiro_check", note], "ok": True, "checked": len(rows), "healthy": n[True], "banned": n[False], "unknown": n[None], "items": out}

HANDLERS = {"import_validate": import_validate, "check_item": check_item, "admin.check": admin_check}

if __name__ == "__main__":
    send({"meta": META})  # 握手：声明 META / 钩子 / 动作 / 定时
    for line in sys.stdin:
        req = json.loads(line)
        try: send({"id": req["id"], "result": HANDLERS[req["method"]](req["params"].get("p"), req["params"])})
        except Bad as e: send({"id": req["id"], "error": {"message": str(e), "bad": True, "status": e.status}})
        except Exception as e: send({"id": req["id"], "error": {"message": f"{type(e).__name__}: {e}"}})
