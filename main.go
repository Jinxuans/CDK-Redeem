// CDK 卡密兑换系统（Go 版）：标准库 net/http + modernc sqlite（纯 Go）+ embed 前端 + 子进程插件。
// 文件：main.go 配置/启动/HTTP/页面；store.go 数据库/加密/校验；api.go 接口；plugin.go 插件运行时。
package main

import (
	"context"
	"crypto/hmac"
	"embed"
	"encoding/json"
	"fmt"
	"html"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

//go:embed web/buyer.html web/admin.html
var webFS embed.FS

func env(k, d string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return d
}
func envInt(k string, d int) int {
	if n, err := strconv.Atoi(env(k, "")); err == nil {
		return n
	}
	return d
}

var (
	port       = env("PORT", "8080")
	dbPath     = env("DB_PATH", "data.db")
	adminToken = env("ADMIN_TOKEN", "")
	baseURL    = strings.TrimRight(env("BASE_URL", ""), "/")
	templDir   = env("TEMPLATE_DIR", "templates")
	trustProxy = map[string]bool{"1": true, "true": true, "yes": true}[env("TRUST_PROXY", "")]
	rateLimit  = envInt("RATE_LIMIT", 30)
	maxBody    = int64(envInt("MAX_BODY", 5<<20))
	minDelay   = time.Duration(envInt("REDEEM_MIN_DELAY_MS", 300)) * time.Millisecond
	tsKey      = env("TURNSTILE_SITE_KEY", "")
	tsSecret   = env("TURNSTILE_SECRET", "")
	tsOn       = tsKey != "" && tsSecret != ""
	tsVerify   = env("TURNSTILE_VERIFY_URL", "https://challenges.cloudflare.com/turnstile/v0/siteverify")
	checkTO    = time.Duration(float64(time.Second) * func() float64 { f, _ := strconv.ParseFloat(env("CHECK_TIMEOUT", "3"), 64); return f }())
	auditKeep  = envInt("AUDIT_KEEP", 100000)
	weakTokens = map[string]bool{"change-me-to-a-strong-token": true, "changeme": true, "admin": true, "password": true, "token": true}
	reserved   = map[string]bool{"admin": true, "api": true, "index.html": true, "healthz": true}
	slugRe     = regexp.MustCompile(`^[a-z0-9-]{1,32}$`)
	prefixRe   = regexp.MustCompile(`^[A-Za-z0-9]{1,8}$`)
	customRe   = regexp.MustCompile(`^custom:([A-Za-z0-9_-]+)$`)
)

// Bad 是业务错误：状态码 + 可读说明，统一返回 {"error": ...}。
type Bad struct {
	Msg    string
	Status int
}

func (b *Bad) Error() string { return b.Msg }
func bad(status int, f string, a ...any) *Bad {
	return &Bad{fmt.Sprintf(f, a...), status}
}

// ---- 请求上下文：路由函数拿到它，设 au 即由统一出口落审计
type Req struct {
	r    *http.Request
	w    http.ResponseWriter
	d    map[string]any
	au   []string // [动作, 产品, 卡密, 附注]
	ip   string
	done bool // 响应已自行写出（SSE）
}

func (q *Req) str(key, def string, maxlen int) (string, error) {
	v, ok := q.d[key]
	if !ok || v == nil {
		if def == "\x00" {
			return "", bad(400, "缺少字段 %s", key)
		}
		return def, nil
	}
	s, ok := v.(string)
	if !ok {
		return "", bad(400, "%s 必须是字符串", key)
	}
	s = strings.TrimSpace(s)
	if len([]rune(s)) > maxlen {
		return "", bad(400, "%s 过长（最多 %d 字符）", key, maxlen)
	}
	return s, nil
}
func (q *Req) strRe(key string, re *regexp.Regexp) (string, error) {
	s, err := q.str(key, "\x00", 2000)
	if err == nil && !re.MatchString(s) {
		err = bad(400, "%s 格式不正确", key)
	}
	return s, err
}
func (q *Req) num(key string, lo, hi, def int) (int, error) {
	v, ok := q.d[key]
	if !ok || v == nil {
		return def, nil
	}
	var n int
	switch t := v.(type) {
	case float64:
		n = int(t)
		if float64(n) != t {
			return 0, bad(400, "%s 必须是 %d-%d 的整数", key, lo, hi)
		}
	case string:
		var err error
		if n, err = strconv.Atoi(strings.TrimSpace(t)); err != nil {
			return 0, bad(400, "%s 必须是 %d-%d 的整数", key, lo, hi)
		}
	default:
		return 0, bad(400, "%s 必须是 %d-%d 的整数", key, lo, hi)
	}
	if n < lo || n > hi {
		return 0, bad(400, "%s 必须是 %d-%d 的整数", key, lo, hi)
	}
	return n, nil
}

func mask(c string) string {
	if r := []rune(c); len(r) > 10 {
		return string(r[:4]) + "…" + string(r[len(r)-4:])
	}
	return "…"
}

// ---- 限流（每 IP 每分钟）
var (
	hitsMu sync.Mutex
	hits   = map[string][]time.Time{}
)

func rateLimited(ip string) bool {
	now := time.Now()
	hitsMu.Lock()
	defer hitsMu.Unlock()
	if len(hits) > 5000 {
		for k, v := range hits {
			if now.Sub(v[len(v)-1]) >= time.Minute {
				delete(hits, k)
			}
		}
	}
	l := hits[ip][:0:0]
	for _, t := range hits[ip] {
		if now.Sub(t) < time.Minute {
			l = append(l, t)
		}
	}
	l = append(l, now)
	hits[ip] = l
	return len(l) > rateLimit
}

func clientIP(r *http.Request) string {
	if trustProxy {
		if f := r.Header.Get("X-Forwarded-For"); f != "" {
			p := strings.Split(f, ",")
			return strings.TrimSpace(p[len(p)-1]) // 取反代追加的最后一跳
		}
	}
	h, _, _ := net.SplitHostPort(r.RemoteAddr)
	return h
}

// ---- HTTP
func secHeaders(w http.ResponseWriter) {
	cf := ""
	if tsOn {
		cf = " https://challenges.cloudflare.com"
	}
	h := w.Header()
	h.Set("Cache-Control", "no-store")
	h.Set("Referrer-Policy", "no-referrer")
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("X-Frame-Options", "DENY")
	h.Set("Content-Security-Policy", "default-src 'self'; script-src 'self' 'unsafe-inline'"+cf+"; style-src 'self' 'unsafe-inline'; img-src 'self' data:; frame-src 'self'"+cf+"; base-uri 'none'; form-action 'self'; frame-ancestors 'none'")
}

func send(w http.ResponseWriter, status int, ctype string, body []byte) {
	secHeaders(w)
	w.Header().Set("Content-Type", ctype)
	w.WriteHeader(status)
	w.Write(body)
}
func sendJSON(w http.ResponseWriter, status int, v any) {
	b, _ := json.Marshal(v)
	send(w, status, "application/json; charset=utf-8", b)
}

type routeFn func(q *Req) (map[string]any, error)

// handle 是所有 API 的统一入口：鉴权 → 解析 → 路由 → 最小延迟 → 响应 → 审计。
func handle(admin bool, fn routeFn) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		q := &Req{r: r, w: w, ip: clientIP(r)}
		isRedeem := r.URL.Path == "/api/redeem"
		result, status := "ok", 200
		var out map[string]any
		err := func() error {
			if admin && !isAdmin(r) {
				q.au = []string{"admin_auth", "", "", r.URL.Path}
				return bad(401, "管理员令牌不正确（或未设置 ADMIN_TOKEN）")
			}
			q.d = map[string]any{}
			if r.Method == "GET" {
				for k, v := range r.URL.Query() {
					q.d[k] = v[0]
				}
			} else {
				r.Body = http.MaxBytesReader(w, r.Body, maxBody)
				dec := json.NewDecoder(r.Body)
				var raw any
				if err := dec.Decode(&raw); err != nil && err.Error() != "EOF" {
					if strings.Contains(err.Error(), "too large") {
						return bad(413, "请求体过大（上限 %d MB）", maxBody>>20)
					}
					return bad(400, "请求格式错误：需要 JSON")
				}
				if raw != nil {
					m, ok := raw.(map[string]any)
					if !ok {
						return bad(400, "请求体必须是 JSON 对象")
					}
					q.d = m
				}
			}
			var err error
			out, err = fn(q)
			return err
		}()
		if err != nil {
			be, ok := err.(*Bad)
			if err == errSent {
				be, ok = &Bad{"", 200}, true
			} else if !ok {
				slog.Error("internal", "path", r.URL.Path, "err", err)
				be = bad(500, "服务器内部错误")
			}
			if err == errSent {
				status, result, q.done = 200, "ok stream", true
			} else {
				status, result, out = be.Status, fmt.Sprintf("fail %d: %s", be.Status, be.Msg), map[string]any{"error": be.Msg}
			}
		}
		if isRedeem { // 兑换最小响应时间：成功失败一致，抗时序枚举
			if w := minDelay - time.Since(start); w > 0 {
				time.Sleep(w)
			}
		}
		if !q.done {
			sendJSON(w, status, out)
		}
		slog.Info("req", "ip", q.ip, "method", r.Method, "path", r.URL.Path, "status", status) // 不记 query（可能带卡密）
		if q.au != nil {
			writeAudit(q, result)
		}
	}
}

func isAdmin(r *http.Request) bool {
	t := r.Header.Get("X-Admin-Token")
	if a := r.Header.Get("Authorization"); strings.HasPrefix(a, "Bearer ") {
		t = a[7:]
	}
	return adminToken != "" && hmac.Equal([]byte(t), []byte(adminToken))
}

func jsStr(v string) string { // 安全写入内联 <script> 的 JSON 字符串
	b, _ := json.Marshal(v)
	s := string(b)
	for _, p := range [][2]string{{"<", `\u003c`}, {">", `\u003e`}, {"&", `\u0026`}, {"\u2028", `\u2028`}, {"\u2029", `\u2029`}} {
		s = strings.ReplaceAll(s, p[0], p[1])
	}
	return s
}

var placeholder = regexp.MustCompile(`__([A-Z]+(?:_JSON)?)__`)

func renderProduct(p map[string]any) string {
	tpl, _ := p["template"].(string)
	if tpl == "" {
		tpl = "generic"
	}
	src, _ := webFS.ReadFile("web/buyer.html")
	page := string(src)
	if f := customFile(tpl); f != "" {
		if b, err := os.ReadFile(f); err == nil {
			page = string(b)
		}
	}
	s := func(k string) string { v, _ := p[k].(string); return v }
	tsDiv := ""
	if tsOn {
		tsDiv = `<div class="cf-turnstile" data-sitekey="` + html.EscapeString(tsKey) + `" data-callback="onTs" style="margin-top:16px;min-height:65px"></div>`
	}
	v := map[string]string{"TITLE": html.EscapeString(s("title")), "TITLE_JSON": jsStr(s("title")), "SUBTITLE_JSON": jsStr(s("subtitle")),
		"PREFIX_JSON": jsStr(s("prefix")), "NOTE_JSON": jsStr(s("delivery_note")), "TEMPLATE_JSON": jsStr(tpl), "SLUG_JSON": jsStr(s("slug")), "TS_JSON": jsStr(tsDiv)}
	out := placeholder.ReplaceAllStringFunc(page, func(m string) string { // 单次替换，值不会被二次展开
		if r, ok := v[m[2:len(m)-2]]; ok {
			return r
		}
		return m
	})
	if tsOn {
		out = strings.Replace(out, "</body>", `<script src="https://challenges.cloudflare.com/turnstile/v0/api.js" async defer></script></body>`, 1)
	}
	if snip, _ := plugins.pipe("render", p, "").(string); snip != "" {
		out = strings.Replace(out, "</body>", snip+"</body>", 1)
	}
	return out
}

func customFile(tpl string) string {
	m := customRe.FindStringSubmatch(tpl)
	if m == nil {
		return ""
	}
	f := templDir + "/" + m[1] + ".html"
	if st, err := os.Stat(f); err == nil && !st.IsDir() {
		return f
	}
	return ""
}

func pageHandler(w http.ResponseWriter, r *http.Request) {
	path := strings.Trim(r.URL.Path, "/")
	switch {
	case path == "" || path == "index.html":
		w.Header().Set("Location", "/admin")
		send(w, 302, "text/plain", nil)
	case path == "admin":
		b, _ := webFS.ReadFile("web/admin.html")
		send(w, 200, "text/html; charset=utf-8", b)
	default:
		c, err := openDB()
		if err == nil {
			defer c.Close()
		}
		p, _ := queryOne(c, "SELECT * FROM products WHERE slug=?", path)
		if p == nil {
			send(w, 404, "text/plain; charset=utf-8", []byte("404 page not found"))
			return
		}
		send(w, 200, "text/html; charset=utf-8", []byte(renderProduct(p)))
	}
}

func main() {
	slog.SetDefault(slog.New(slog.NewTextHandler(os.Stderr, nil)))
	die := func(msg string) { fmt.Fprintln(os.Stderr, "拒绝启动："+msg); os.Exit(1) }
	if adminToken != "" && (len(adminToken) < 32 || weakTokens[strings.ToLower(adminToken)] || !isASCII(adminToken)) {
		die("ADMIN_TOKEN 太弱（至少 32 位 ASCII 随机值，如 openssl rand -base64 32）")
	}
	if err := loadKey(); err != nil {
		die(err.Error())
	}
	if err := initDB(); err != nil {
		die(err.Error())
	}
	if len(os.Args) > 1 && os.Args[1] == "encrypt-existing" {
		n, err := encryptExisting()
		if err != nil {
			die(err.Error())
		}
		fmt.Printf("已加密 %d 条明文库存\n", n)
		return
	}
	plugins.load(env("PLUGIN_DIR", "plugins"), env("PLUGINS", ""))
	defer plugins.stop()
	slog.Info("启动", "plugins", plugins.summary(), "encryption", aead != nil, "turnstile", tsOn, "proxy", trustProxy)
	if adminToken == "" {
		slog.Warn("未设置 ADMIN_TOKEN，后台接口已禁用")
	}
	mux := http.NewServeMux()
	routes(mux)
	mux.HandleFunc("GET /{path...}", pageHandler)
	srv := &http.Server{Addr: ":" + port, Handler: mux, ReadHeaderTimeout: 10 * time.Second}
	go func() {
		sig := make(chan os.Signal, 1)
		signal.Notify(sig, syscall.SIGINT, syscall.SIGTERM)
		<-sig
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		srv.Shutdown(ctx)
	}()
	slog.Info("CDK 兑换系统启动", "addr", srv.Addr, "admin", "/admin")
	if err := srv.ListenAndServe(); err != http.ErrServerClosed {
		die(err.Error())
	}
}

func isASCII(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] > 127 {
			return false
		}
	}
	return true
}
