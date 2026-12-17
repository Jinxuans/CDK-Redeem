package main

// 插件运行时：每个插件一个子进程，JSON-RPC（一行一条 JSON）走 stdin/stdout，语言不限。规范见 PLUGINS.md。
// 崩溃/超时/乱码只影响该插件（记日志+审计+后台错误列），核心照常；崩溃的插件下次调用时自动重启。

import (
	"bufio"
	"database/sql"
	"encoding/json"
	"fmt"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"
)

type Plugin struct {
	Name, Version, Error string
	Enabled              bool
	Hooks, Admin         []string
	Schedule             []sched
	Meta                 map[string]any

	path   string
	mu     sync.Mutex // 串行化调用（一个子进程一次一个请求）
	cmd    *exec.Cmd
	in     *json.Encoder
	out    *bufio.Scanner
	stdin  interface{ Close() error }
	nextID int
}
type sched struct {
	Every  float64 `json:"every"`
	Method string  `json:"method"`
}

type Plugins struct {
	list_ []*Plugin
}

var plugins = &Plugins{}

var allHooks = []string{"import_validate", "import_transform", "check_item", "select_inventory", "redeem_response", "stream", "render"}
var callTimeout = time.Duration(envInt("PLUGIN_TIMEOUT_MS", 15000)) * time.Millisecond

// load：扫描目录，可执行文件（或带 shebang 的脚本）逐个启动并握手。_ 开头、.、非可执行的忽略。
func (ps *Plugins) load(dir, allowEnv string) {
	allow := map[string]bool{}
	for _, x := range strings.Split(allowEnv, ",") {
		if x = strings.TrimSpace(x); x != "" {
			allow[x] = true
		}
	}
	ents, _ := os.ReadDir(dir)
	sort.Slice(ents, func(i, j int) bool { return ents[i].Name() < ents[j].Name() })
	for _, e := range ents {
		fi, err := e.Info()
		name := strings.TrimSuffix(e.Name(), filepath.Ext(e.Name()))
		if err != nil || e.IsDir() || strings.HasPrefix(e.Name(), "_") || strings.HasPrefix(e.Name(), ".") || fi.Mode().Perm()&0o111 == 0 {
			continue
		}
		pl := &Plugin{Name: name, path: filepath.Join(dir, e.Name())}
		ps.list_ = append(ps.list_, pl)
		if err := pl.start(); err != nil {
			pl.fail("启动/握手", err)
			continue
		}
		on := true
		if v, ok := pl.Meta["enabled"].(bool); ok {
			on = v
		}
		if len(allow) > 0 && !allow["-"+name] {
			on = allow[name]
		}
		if allow["-"+name] {
			on = false
		}
		pl.Enabled = on
		if !on {
			pl.kill()
			continue
		}
		for _, s := range pl.Schedule {
			go pl.loop(s)
		}
	}
}

func (ps *Plugins) stop() {
	for _, p := range ps.list_ {
		p.kill()
	}
}

func (ps *Plugins) summary() string {
	var s []string
	for _, p := range ps.list_ {
		t := p.Name
		if p.Error != "" {
			t += "(失败)"
		} else if !p.Enabled {
			t += "(停用)"
		}
		s = append(s, t)
	}
	if len(s) == 0 {
		return "无"
	}
	return strings.Join(s, ", ")
}

// ---- 子进程生命周期
func (p *Plugin) start() error {
	cmd := exec.Command(p.path)
	cmd.Dir = filepath.Dir(p.path)
	// 只透传 PATH/HOME 与 PLUGIN_<名>_* 与 KIRO_*：ADMIN_TOKEN、ENC_KEY 不进子进程
	cmd.Env = []string{"PATH=" + os.Getenv("PATH"), "HOME=" + os.Getenv("HOME")}
	pre := "PLUGIN_" + strings.ToUpper(p.Name) + "_"
	for _, kv := range os.Environ() {
		if strings.HasPrefix(kv, pre) || strings.HasPrefix(kv, strings.ToUpper(p.Name)+"_") {
			cmd.Env = append(cmd.Env, kv)
		}
	}
	cmd.Stderr = &logWriter{p.Name}
	w, err := cmd.StdinPipe()
	if err != nil {
		return err
	}
	r, err := cmd.StdoutPipe()
	if err != nil {
		return err
	}
	if err := cmd.Start(); err != nil {
		return err
	}
	p.cmd, p.in, p.stdin = cmd, json.NewEncoder(w), w
	p.out = bufio.NewScanner(r)
	p.out.Buffer(make([]byte, 1<<20), 16<<20)
	line, err := p.readLine(5 * time.Second) // 握手：首行 {"meta":{...}}
	if err != nil {
		p.kill()
		return fmt.Errorf("握手失败：%w", err)
	}
	var h struct{ Meta map[string]any }
	if json.Unmarshal(line, &h) != nil || h.Meta == nil {
		p.kill()
		return fmt.Errorf("握手失败：首行须为 {\"meta\":{...}}")
	}
	p.Meta = h.Meta
	p.Version, _ = h.Meta["version"].(string)
	p.Hooks, p.Admin, p.Schedule = nil, nil, nil
	for _, x := range strs(h.Meta["hooks"]) {
		for _, k := range allHooks {
			if x == k {
				p.Hooks = append(p.Hooks, x)
			}
		}
	}
	p.Admin = strs(h.Meta["admin"])
	if b, err := json.Marshal(h.Meta["schedule"]); err == nil {
		json.Unmarshal(b, &p.Schedule)
	}
	p.Error = ""
	return nil
}

func strs(v any) (o []string) {
	a, _ := v.([]any)
	for _, x := range a {
		if s, ok := x.(string); ok {
			o = append(o, s)
		}
	}
	return
}

func (p *Plugin) kill() {
	if p.cmd != nil && p.cmd.Process != nil {
		p.stdin.Close()
		p.cmd.Process.Kill()
		go p.cmd.Wait()
	}
	p.cmd = nil
}

// readLine 带超时读一行（Scanner 在后台 goroutine 读，超时即视为故障并杀进程）。
func (p *Plugin) readLine(d time.Duration) ([]byte, error) {
	type r struct {
		b   []byte
		err error
	}
	ch := make(chan r, 1)
	sc := p.out
	go func() {
		if sc.Scan() {
			ch <- r{append([]byte(nil), sc.Bytes()...), nil}
		} else if err := sc.Err(); err != nil {
			ch <- r{nil, err}
		} else {
			ch <- r{nil, fmt.Errorf("插件进程已退出")}
		}
	}()
	select {
	case x := <-ch:
		return x.b, x.err
	case <-time.After(d):
		p.kill()
		return nil, fmt.Errorf("超时（%s）", d)
	}
}

type logWriter struct{ name string }

func (w *logWriter) Write(b []byte) (int, error) {
	for _, l := range strings.Split(strings.TrimSpace(string(b)), "\n") {
		slog.Info("plugin", "name", w.name, "msg", l)
	}
	return len(b), nil
}

func (p *Plugin) fail(what string, err error) {
	p.Error = trunc(fmt.Sprintf("%s: %v", what, err), 300)
	slog.Error("插件故障", "plugin", p.Name, "what", what, "err", err)
	// 异步写审计：钩子可能正在核心的写事务内被调用，同步写会和该事务自己抢写锁（自死锁）；busy_timeout 会让它等到事务结束再写入。
	go insertAudit("plugin:"+p.Name+":error", "", "", "plugin", "ok "+p.Error)
}
func trunc(s string, n int) string {
	if r := []rune(s); len(r) > n {
		return string(r[:n])
	}
	return s
}

// call：向插件发一次 RPC，处理其间的 host.* 回调与 stream 事件。返回 result；插件业务拒绝 → *Bad；故障 → 其他 error。
func (p *Plugin) call(method string, params any, onEvent func(json.RawMessage)) (json.RawMessage, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.cmd == nil { // 崩溃后自动重启
		if err := p.start(); err != nil {
			return nil, err
		}
	}
	p.nextID++
	id := p.nextID
	if err := p.in.Encode(map[string]any{"id": id, "method": method, "params": params}); err != nil {
		p.kill()
		return nil, err
	}
	deadline := time.Now().Add(callTimeout)
	for {
		line, err := p.readLine(time.Until(deadline))
		if err != nil {
			p.kill()
			return nil, err
		}
		var m struct {
			ID     any             `json:"id"`
			Method string          `json:"method"`
			Params json.RawMessage `json:"params"`
			Result json.RawMessage `json:"result"`
			Event  json.RawMessage `json:"event"`
			Error  *struct {
				Message string `json:"message"`
				Bad     bool   `json:"bad"`
				Status  int    `json:"status"`
			} `json:"error"`
		}
		if json.Unmarshal(line, &m) != nil {
			p.kill()
			return nil, fmt.Errorf("插件输出不是合法 JSON")
		}
		switch {
		case m.Event != nil:
			if onEvent != nil {
				onEvent(m.Event)
			}
		case m.Method != "": // 插件回调核心
			res, herr := p.host(m.Method, m.Params)
			reply := map[string]any{"id": m.ID}
			if herr != nil {
				reply["error"] = map[string]any{"message": herr.Error()}
			} else {
				reply["result"] = res
			}
			if err := p.in.Encode(reply); err != nil {
				p.kill()
				return nil, err
			}
		case fmt.Sprint(m.ID) == fmt.Sprint(id):
			if m.Error != nil {
				if m.Error.Bad {
					st := m.Error.Status
					if st == 0 {
						st = 400
					}
					return nil, &Bad{m.Error.Message, st}
				}
				return nil, fmt.Errorf("%s", m.Error.Message)
			}
			return m.Result, nil
		}
	}
}

// host：插件可回调的核心能力（受限：只有 DB / 加解密 / 摘要 / 日志 / 审计 / 配置）。
func (p *Plugin) host(method string, raw json.RawMessage) (any, error) {
	var a map[string]any
	json.Unmarshal(raw, &a)
	s := func(k string) string { v, _ := a[k].(string); return v }
	switch method {
	case "host.seal":
		return seal(s("text")), nil
	case "host.unseal":
		return unseal(s("text"))
	case "host.digest":
		return digestOf([]byte(s("text"))), nil
	case "host.log":
		slog.Info("plugin", "name", p.Name, "msg", s("msg"))
		return true, nil
	case "host.audit":
		go insertAudit("plugin:"+p.Name+":"+s("action"), s("slug"), "", "plugin", "ok "+s("note")) // 异步：避免在核心写事务内自锁
		return true, nil
	case "host.env": // 只读 PLUGIN_<名>_*
		return os.Getenv("PLUGIN_" + strings.ToUpper(p.Name) + "_" + strings.ToUpper(s("key"))), nil
	case "host.config":
		return map[string]any{"base_url": baseURL, "check_timeout": checkTO.Seconds()}, nil
	case "host.db_query", "host.db_exec":
		c, err := openDB()
		if err != nil {
			return nil, err
		}
		defer c.Close()
		args, _ := a["args"].([]any)
		if method == "host.db_query" {
			return queryAll(c, s("sql"), args...)
		}
		r, err := c.Exec(s("sql"), args...)
		if err != nil {
			return nil, err
		}
		n, _ := r.RowsAffected()
		return map[string]any{"rows_affected": n}, nil
	}
	return nil, fmt.Errorf("未知回调 %s", method)
}

// 定时任务：先睡一个间隔再调用；抛错只记日志，下个周期照跑
func (p *Plugin) loop(s sched) {
	t := time.Duration(max(s.Every, 0.2) * float64(time.Second))
	for {
		time.Sleep(t)
		if _, err := p.call(s.Method, map[string]any{}, nil); err != nil {
			p.fail("schedule "+s.Method, err)
		}
	}
}

// ---- 供核心使用的钩子调度
func (ps *Plugins) each(hook string, prod map[string]any, fn func(p *Plugin) bool) {
	for _, pl := range ps.list_ {
		if pl.Enabled && pl.Error == "" || pl.Enabled && pl.cmd == nil {
			if has(pl.Hooks, hook) && applies(pl, prod) && !fn(pl) {
				return
			}
		}
	}
}
func has(l []string, s string) bool {
	for _, x := range l {
		if x == s {
			return true
		}
	}
	return false
}
func applies(pl *Plugin, p map[string]any) bool {
	sl, tp := strs(pl.Meta["slugs"]), strs(pl.Meta["templates"])
	s, _ := p["slug"].(string)
	t, _ := p["template"].(string)
	return len(sl)+len(tp) == 0 || has(sl, s) || has(tp, t)
}

func (ps *Plugins) has(hook string, p map[string]any) (ok bool) {
	ps.each(hook, p, func(*Plugin) bool { ok = true; return false })
	return
}
func (ps *Plugins) meta(p map[string]any, key string) (ok bool) {
	for _, pl := range ps.list_ {
		if v, _ := pl.Meta[key].(bool); v && pl.Enabled && applies(pl, p) {
			ok = true
		}
	}
	return
}

func withProduct(prod map[string]any, extra map[string]any) map[string]any {
	extra["p"] = prod
	return extra
}

// first：取第一个返回非 null 的插件结果。Bad 原样上抛；故障 → 记录并跳过该插件。
func (ps *Plugins) first(hook string, prod map[string]any, params map[string]any) (json.RawMessage, bool, error) {
	var res json.RawMessage
	var berr error
	found := false
	ps.each(hook, prod, func(pl *Plugin) bool {
		r, err := pl.call(hook, withProduct(prod, params), nil)
		if err != nil {
			if b, ok := err.(*Bad); ok {
				berr = b
				return false
			}
			pl.fail(hook, err)
			return true
		}
		if len(r) > 0 && string(r) != "null" {
			res, found = r, true
			return false
		}
		return true
	})
	return res, found, berr
}

// pipe：依次传递（首个参数 value），故障/null 保持原值。
func (ps *Plugins) pipe(hook string, prod map[string]any, val any) any {
	ps.each(hook, prod, func(pl *Plugin) bool {
		r, err := pl.call(hook, withProduct(prod, map[string]any{"value": val}), nil)
		if err != nil {
			if _, ok := err.(*Bad); !ok {
				pl.fail(hook, err)
			}
			return true
		}
		if len(r) > 0 && string(r) != "null" {
			var v any
			if json.Unmarshal(r, &v) == nil {
				val = v
			}
		}
		return true
	})
	return val
}

// stream：买家带 "stream":true 且产品有插件 stream 钩子 → SSE。插件每发一条 {"event":...} 推一个 event: item，
// 最终 result 到达 → event: done；插件出错 → event: error，连接正常收尾。返回是否已接管响应。
func (ps *Plugins) stream(q *Req, prod map[string]any, out map[string]any) bool {
	var pl *Plugin
	ps.each("stream", prod, func(x *Plugin) bool { pl = x; return false })
	if pl == nil {
		return false
	}
	w := q.w
	secHeaders(w)
	w.Header().Set("Content-Type", "text/event-stream; charset=utf-8")
	w.WriteHeader(200)
	fl, _ := w.(interface{ Flush() })
	emit := func(ev string, v any) {
		fmt.Fprintf(w, "event: %s\ndata: %s\n\n", ev, mustJSON(v))
		if fl != nil {
			fl.Flush()
		}
	}
	q.done = true
	_, err := pl.call("stream", withProduct(prod, map[string]any{"items": out["items"]}), func(e json.RawMessage) { emit("item", e) })
	if err != nil {
		if _, ok := err.(*Bad); !ok {
			pl.fail("stream", err)
		}
		emit("error", map[string]any{"error": "流式交付出错"})
		return true
	}
	emit("done", map[string]any{"ok": true, "again": false})
	return true
}

// ---- 后台：列表与管理员动作
func (ps *Plugins) list() []map[string]any {
	out := []map[string]any{}
	for _, p := range ps.list_ {
		sc := []string{}
		for _, s := range p.Schedule {
			sc = append(sc, s.Method)
		}
		meta := p.Meta
		if meta == nil {
			meta = map[string]any{}
		}
		out = append(out, map[string]any{"name": p.Name, "version": p.Version, "enabled": p.Enabled, "hooks": nz(p.Hooks), "admin": nz(p.Admin), "error": p.Error, "schedule": sc, "meta": meta})
	}
	return out
}
func nz(s []string) []string {
	if s == nil {
		return []string{}
	}
	return s
}

func (ps *Plugins) adminAction(q *Req, name, action string) (map[string]any, error) {
	var pl *Plugin
	for _, p := range ps.list_ {
		if p.Name == name && p.Enabled {
			pl = p
		}
	}
	if pl == nil || !has(pl.Admin, action) {
		return nil, bad(404, "插件或动作不存在")
	}
	slug, _ := q.d["slug"].(string)
	q.au = []string{trunc("plugin:"+name+":"+action, 64), slug, "", ""} // 统一审计；插件可返回 "_audit": [动作, 附注] 覆盖
	r, err := pl.call("admin."+action, map[string]any{"data": q.d}, nil)
	if err != nil {
		if b, ok := err.(*Bad); ok {
			return nil, b
		}
		pl.fail("admin "+action, err)
		return nil, bad(500, "插件执行出错，详见后台插件列表与服务端日志")
	}
	out := map[string]any{"ok": true}
	json.Unmarshal(r, &out)
	if a, ok := out["_audit"].([]any); ok && len(a) == 2 {
		q.au[0], q.au[3] = fmt.Sprint(a[0]), fmt.Sprint(a[1])
		delete(out, "_audit")
	}
	return out, nil
}

var _ = sql.ErrNoRows
