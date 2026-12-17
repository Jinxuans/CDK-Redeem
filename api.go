package main

import (
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"strings"
	"time"
)

func mustJSON(v any) []byte               { b, _ := json.Marshal(v); return b }
func jsonDecode(r io.Reader, v any) error { return json.NewDecoder(r).Decode(v) }

const utcFmt = "2006-01-02 15:04:05"

// 展示/筛选用的有效状态：未停用且到期 = expired（status 列保持原值，启用/延期后自然恢复）
const stateSQL = "CASE WHEN status!='disabled' AND expires_at IS NOT NULL AND expires_at<=datetime('now') THEN 'expired' ELSE status END"

func routes(mux *http.ServeMux) {
	mux.HandleFunc("POST /api/redeem", handle(false, redeem))
	mux.HandleFunc("GET /healthz", handle(false, func(q *Req) (map[string]any, error) {
		c, err := openDB()
		if err != nil {
			return nil, err
		}
		defer c.Close()
		return map[string]any{"ok": c.Ping() == nil}, nil
	}))
	a := func(m, p string, f routeFn) { mux.HandleFunc(m+" /api/admin/"+p, handle(true, f)) }
	a("GET", "stats", stats)
	a("POST", "stats", stats)
	a("GET", "products", withDB(func(q *Req, c *sql.DB) (map[string]any, error) {
		r, err := queryAll(c, "SELECT * FROM products")
		return map[string]any{"ok": true, "products": r}, err
	}))
	a("GET", "codes", lister("codes", "code,product_slug,quantity,status,created_at,redeemed_at,expires_at,"+stateSQL+" AS state", "created_at",
		[][2]string{{"slug", "product_slug"}, {"status", "status"}, {"state", "(" + stateSQL + ")"}, {"code", "code"}}, ""))
	a("GET", "inventory", lister("inventory", "id,product_slug,content,status,assigned_code", "id",
		[][2]string{{"slug", "product_slug"}, {"status", "status"}}, "inventory_view"))
	a("GET", "audit", lister("audit", "id,ts,action,slug,code,ip,result", "id", [][2]string{{"action", "action"}, {"slug", "slug"}}, ""))
	a("POST", "product", withDB(product))
	a("POST", "import", withDB(importItems))
	a("POST", "generate", withDB(generate))
	a("POST", "codes/disable", withDB(toggle(false)))
	a("POST", "codes/enable", withDB(toggle(true)))
	a("POST", "codes/extend", withDB(extend))
	a("GET", "plugins", func(q *Req) (map[string]any, error) {
		return map[string]any{"ok": true, "plugins": plugins.list()}, nil
	})
	mux.HandleFunc("POST /api/admin/plugin/{name}/{action}", handle(true, func(q *Req) (map[string]any, error) {
		return plugins.adminAction(q, q.r.PathValue("name"), q.r.PathValue("action"))
	}))
	mux.HandleFunc("POST /api/admin/kiro/check", handle(true, func(q *Req) (map[string]any, error) { // 旧路径别名
		return plugins.adminAction(q, "kiro", "check")
	}))
}

func withDB(f func(q *Req, c *sql.DB) (map[string]any, error)) routeFn {
	return func(q *Req) (map[string]any, error) {
		c, err := openDB()
		if err != nil {
			return nil, err
		}
		defer c.Close()
		return f(q, c)
	}
}

// ---- 兑换：首次绑定在一个 IMMEDIATE 事务内分配，并发下同一库存不会发给两张卡
func redeem(q *Req) (map[string]any, error) {
	slug, err := q.str("slug", "", 64)
	if err != nil {
		return nil, err
	}
	code, err := q.str("code", "", 128)
	if err != nil {
		return nil, err
	}
	q.au = []string{"redeem", slug, code, ""}
	if rateLimited(q.ip) {
		return nil, bad(429, "尝试过于频繁，请稍后再试")
	}
	if code == "" {
		return nil, bad(400, "请输入卡密")
	}
	if tsOn {
		if err := turnstile(q.d["token"], q.ip); err != nil {
			return nil, err
		}
	}
	db, err := openDB()
	if err != nil {
		return nil, err
	}
	defer db.Close()
	tx, err := db.Begin() // _txlock=immediate → BEGIN IMMEDIATE
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	out, err := redeemTx(q, tx, slug, code)
	if err != nil {
		if be, ok := err.(*Bad); ok && be.Status != 503 && be.Status != 409 {
			return nil, err
		}
		tx.Commit() // 409/503：保留已打的 bad 标记与刷新回写
		return nil, err
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	if out["ok"] == true && q.d["stream"] == true && out["again"] == false {
		p, _ := queryOne(db, "SELECT * FROM products WHERE slug=?", slug)
		if p != nil && plugins.stream(q, p, out) {
			return nil, errSent
		}
	}
	return out, nil
}

var errSent = fmt.Errorf("sent") // 响应已由 SSE 写出

func redeemTx(q *Req, tx *sql.Tx, slug, code string) (map[string]any, error) {
	row, _ := queryOne(tx, "SELECT * FROM codes WHERE code=? AND product_slug=?", code, slug)
	if row == nil {
		return nil, bad(404, "卡密无效")
	}
	if row["status"] == "disabled" {
		return nil, bad(403, "卡密已停用")
	}
	if e, _ := row["expires_at"].(string); e != "" && e <= time.Now().UTC().Format(utcFmt) {
		return nil, bad(403, "卡密已过期") // 首次兑换与再次提取都拦
	}
	if row["status"] == "redeemed" { // 再次提取：保持首次分配顺序
		var ids []int64
		json.Unmarshal([]byte(fmt.Sprint(row["inventory_ids"])), &ids)
		items := []string{}
		for _, id := range ids {
			var s string
			if tx.QueryRow("SELECT content FROM inventory WHERE id=?", id).Scan(&s) == nil {
				v, err := unseal(s)
				if err != nil {
					return nil, err
				}
				items = append(items, v)
			}
		}
		q.au[3] = "again"
		return map[string]any{"ok": true, "items": items, "again": true}, nil
	}
	p, _ := queryOne(tx, "SELECT * FROM products WHERE slug=?", slug)
	if p == nil {
		p = map[string]any{"slug": slug, "template": "", "check_url": "", "check_on": ""}
	}
	checkURLv, _ := p["check_url"].(string)
	checkOn, _ := p["check_on"].(string)
	hook := checkURLv != "" && (checkOn == "redeem" || checkOn == "both")
	qty := int(row["quantity"].(int64))
	type item struct {
		id int64
		v  string
	}
	var picked []item
	seen := map[int64]bool{}
	var last int64
	for len(picked) < qty {
		var batch []item
		rows, err := tx.Query("SELECT id,content FROM inventory WHERE product_slug=? AND status='available' AND id>? ORDER BY id LIMIT ?", slug, last, qty-len(picked))
		if err != nil {
			return nil, err
		}
		for rows.Next() {
			var it item
			rows.Scan(&it.id, &it.v)
			batch = append(batch, it)
		}
		rows.Close()
		if len(batch) == 0 {
			break
		}
		last = batch[len(batch)-1].id
		for i := range batch {
			if batch[i].v, err = unseal(batch[i].v); err != nil {
				return nil, err
			}
		}
		if plugins.has("select_inventory", p) { // 钩子拿到全部可用库存，返回排好序的 [[id, content]]
			all, _ := queryAll(tx, "SELECT id,content FROM inventory WHERE product_slug=? AND status='available' ORDER BY id", slug)
			cand := [][]any{}
			for _, r := range all {
				v, err := unseal(r["content"].(string))
				if err != nil {
					return nil, err
				}
				cand = append(cand, []any{r["id"], v})
			}
			res, ok, err := plugins.first("select_inventory", p, map[string]any{"rows": cand, "qty": qty - len(picked), "code": row})
			if err != nil {
				return nil, err
			}
			if ok {
				batch = batch[:0]
				var lst [][]any
				json.Unmarshal(res, &lst)
				for _, x := range lst {
					if len(x) == 2 && len(batch) < qty-len(picked) {
						id, _ := x[0].(float64)
						s, _ := x[1].(string)
						batch = append(batch, item{int64(id), s})
					}
				}
			}
			last = 1 << 62 // 钩子已看过全部候选，不再续取
		}
		for _, it := range batch {
			if seen[it.id] {
				continue
			}
			seen[it.id] = true
			ok, nv := verify(p, it.v, false)
			if hook == false {
				ok, nv = ptr(true), it.v
			}
			if nv != it.v {
				tx.Exec("UPDATE inventory SET content=? WHERE id=?", seal(nv), it.id) // 刷新后的 token 回写
				it.v = nv
			}
			switch {
			case ok == nil:
				return nil, bad(503, "库存校验服务暂不可用，请稍后重试") // 不发未验证的，也不误标
			case *ok:
				picked = append(picked, it)
			default:
				tx.Exec("UPDATE inventory SET status='bad' WHERE id=?", it.id)
			}
		}
	}
	if len(picked) < qty {
		return nil, bad(409, "库存不足，请联系卖家")
	}
	ids := make([]int64, len(picked))
	items := make([]string, len(picked))
	for i, it := range picked {
		ids[i], items[i] = it.id, it.v
		tx.Exec("UPDATE inventory SET status='assigned',assigned_code=? WHERE id=?", code, it.id)
	}
	tx.Exec("UPDATE codes SET status='redeemed',redeemed_at=datetime('now'),inventory_ids=? WHERE code=?", string(mustJSON(ids)), code)
	q.au[3] = fmt.Sprintf("items=%d", qty)
	resp := map[string]any{"ok": true, "items": items, "again": false}
	if r, ok := plugins.pipe("redeem_response", p, resp).(map[string]any); ok {
		resp = r
	}
	return resp, nil
}

func ptr(b bool) *bool { return &b }

// verify：统一校验入口 → (可用/无效/无法判断, 新内容)。check_url 为 plugin / kiro → 插件 check_item；其余走通用 URL 钩子。
func verify(p map[string]any, v string, usage bool) (*bool, string) {
	u, _ := p["check_url"].(string)
	if u == "" {
		return ptr(true), v
	}
	if u == "kiro" || strings.HasPrefix(u, "plugin") {
		res, ok, _ := plugins.first("check_item", p, map[string]any{"content": v, "usage": usage})
		if !ok {
			return nil, v // 无插件处理 = 无法判断，不误杀
		}
		var r struct {
			Ok      *bool  `json:"ok"`
			Content string `json:"content"`
		}
		if json.Unmarshal(res, &r) != nil {
			return nil, v
		}
		if r.Content == "" {
			r.Content = v
		}
		return r.Ok, r.Content
	}
	return checkURL(u, v), v
}

// ---- 统计 / 列表
var statKeys = []string{"inventory_available", "inventory_assigned", "inventory_bad", "codes_unused", "codes_redeemed", "codes_disabled", "codes_expired"}
var legacyKeys = map[string]string{"inventory_available": "库存可用", "inventory_assigned": "库存已分配", "codes_unused": "卡密未用", "codes_redeemed": "卡密已兑换"}

func stats(q *Req) (map[string]any, error) {
	c, err := openDB()
	if err != nil {
		return nil, err
	}
	defer c.Close()
	n := map[string]int64{}
	for _, t := range []string{"inventory", "codes"} {
		col := "status"
		if t == "codes" {
			col = stateSQL
		}
		rows, err := queryAll(c, fmt.Sprintf("SELECT product_slug AS s,%s AS st,COUNT(*) AS n FROM %s GROUP BY 1,2", col, t))
		if err != nil {
			return nil, err
		}
		for _, r := range rows {
			n[fmt.Sprintf("%v|%s_%v", r["s"], t, r["st"])] = r["n"].(int64)
		}
	}
	ps, err := queryAll(c, "SELECT slug,title,template FROM products ORDER BY slug")
	for _, p := range ps {
		for _, k := range statKeys {
			p[k] = n[fmt.Sprintf("%v|%s", p["slug"], k)]
		}
		for k, v := range legacyKeys {
			p[v] = p[k]
		}
	}
	return map[string]any{"ok": true, "products": ps}, err
}

func lister(table, cols, order string, filters [][2]string, audit string) routeFn {
	return withDB(func(q *Req, c *sql.DB) (map[string]any, error) {
		if audit != "" {
			s, _ := q.d["slug"].(string)
			q.au = []string{audit, s, "", ""}
		}
		sqlq, args := fmt.Sprintf("SELECT %s FROM %s WHERE 1=1", cols, table), []any{}
		for _, f := range filters {
			if v, _ := q.d[f[0]].(string); v != "" {
				s, err := q.str(f[0], "", 128)
				if err != nil {
					return nil, err
				}
				sqlq += " AND " + f[1] + "=?"
				args = append(args, s)
			}
		}
		lim, err := q.num("limit", 1, 1000, 100)
		if err != nil {
			return nil, err
		}
		rows, err := queryAll(c, sqlq+" ORDER BY "+order+" DESC LIMIT ?", append(args, lim)...)
		if err != nil {
			return nil, err
		}
		if table == "inventory" {
			for _, r := range rows {
				if r["content"], err = unseal(r["content"].(string)); err != nil {
					return nil, err
				}
			}
		}
		return map[string]any{"ok": true, table: rows}, nil
	})
}

// ---- 管理写接口
func product(q *Req, c *sql.DB) (map[string]any, error) {
	slug, err := q.strRe("slug", slugRe)
	if err != nil {
		return nil, err
	}
	if reserved[slug] {
		return nil, bad(400, "slug 不能使用保留字：%s", slug)
	}
	tpl, err := q.str("template", "generic", 64)
	if err != nil {
		return nil, err
	}
	if !map[string]bool{"generic": true, "mailbox": true, "json": true, "kiro": true}[tpl] && customFile(tpl) == "" {
		return nil, bad(400, "template 无效：可选 generic / mailbox / json / kiro / custom:<templates 目录下存在的文件名>")
	}
	prefix, err := q.strRe("prefix", prefixRe)
	if err != nil {
		return nil, err
	}
	title, err := q.str("title", "\x00", 200)
	if err != nil {
		return nil, err
	}
	sub, err := q.str("subtitle", "", 500)
	if err != nil {
		return nil, err
	}
	note, err := q.str("delivery_note", "", 1000)
	if err != nil {
		return nil, err
	}
	var chk, on any // 不传则保留原值，兼容旧调用方
	if _, ok := q.d["check_url"]; ok && q.d["check_url"] != nil {
		s, err := q.str("check_url", "", 1000)
		if err != nil {
			return nil, err
		}
		if s != "" && s != "kiro" && s != "plugin" && !regexp.MustCompile(`^(POST )?https?://`).MatchString(s) {
			return nil, bad(400, "check_url 须为 http(s) 地址、'POST http(s)://…'，或 plugin（交给插件 check_item；kiro 为其旧写法）")
		}
		chk = s
	}
	if _, ok := q.d["check_on"]; ok {
		s, err := q.str("check_on", "both", 8)
		if err != nil {
			return nil, err
		}
		if s != "import" && s != "redeem" && s != "both" {
			return nil, bad(400, "check_on 可选 import / redeem / both")
		}
		on = s
	}
	_, err = c.Exec(`INSERT INTO products(slug,prefix,title,subtitle,delivery_note,template,check_url,check_on) VALUES(?1,?2,?3,?4,?5,?6,COALESCE(?7,''),COALESCE(?8,'both'))
		ON CONFLICT(slug) DO UPDATE SET prefix=excluded.prefix,title=excluded.title,subtitle=excluded.subtitle,delivery_note=excluded.delivery_note,
		template=excluded.template,check_url=COALESCE(?7,check_url),check_on=COALESCE(?8,check_on)`,
		slug, strings.ToUpper(prefix), title, sub, note, tpl, chk, on)
	note2 := tpl
	if chk != nil {
		note2 += " check"
	}
	q.au = []string{"product", slug, "", note2}
	return map[string]any{"ok": true}, err
}

func productOf(q *Req, c *sql.DB) (map[string]any, error) {
	slug, err := q.strRe("slug", slugRe)
	if err != nil {
		return nil, err
	}
	p, err := queryOne(c, "SELECT * FROM products WHERE slug=?", slug)
	if err == nil && p == nil {
		err = bad(404, "产品不存在")
	}
	return p, err
}

func importItems(q *Req, c *sql.DB) (map[string]any, error) {
	p, err := productOf(q, c)
	if err != nil {
		return nil, err
	}
	items, ok := q.d["items"].([]any)
	if _, has := q.d["items"]; has && !ok {
		return nil, bad(400, "items 必须是数组")
	}
	type row struct {
		content string
		dg      any
	}
	var rows []row
	forced := false
	res, ok, err := plugins.first("import_validate", p, map[string]any{"items": items})
	if err != nil {
		return nil, err
	}
	if ok { // 插件接管解析 = 强制去重
		forced = true
		var pr [][]string
		json.Unmarshal(res, &pr)
		for _, x := range pr {
			rows = append(rows, row{x[0], x[1]})
		}
	} else {
		for _, x := range items {
			s := strings.TrimSpace(fmt.Sprint(x))
			if s != "" {
				rows = append(rows, row{s, lineDigest(s)})
			}
		}
	}
	if len(rows) > 0 && plugins.has("import_transform", p) { // 管道：[(内容, 去重键)] → 同形
		in := make([][]any, len(rows))
		for i, r := range rows {
			in[i] = []any{r.content, r.dg}
		}
		if out, ok := plugins.pipe("import_transform", p, in).([]any); ok {
			rows = rows[:0]
			for _, x := range out {
				if a, _ := x.([]any); len(a) == 2 {
					rows = append(rows, row{fmt.Sprint(a[0]), a[1]})
				}
			}
		}
	}
	chk, _ := p["check_url"].(string)
	if on, _ := p["check_on"].(string); on != "import" && on != "both" {
		chk = ""
	}
	soft := plugins.meta(p, "keep_unknown") // 无法判断时是否照常入库：由适用插件 META 声明，默认否
	type res2 struct {
		ok *bool
		v  string
		dg any
	}
	var checked []res2
	for _, r := range rows { // 先校验再写库，不在 HTTP 期间持写锁
		if chk == "" {
			checked = append(checked, res2{ptr(true), r.content, r.dg})
		} else {
			ok, nv := verify(p, r.content, false)
			checked = append(checked, res2{ok, nv, r.dg})
		}
	}
	dedupe := q.d["dedupe"] == true || forced
	added, good := 0, 0
	tx, err := c.Begin()
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	for _, r := range checked {
		if !(r.ok != nil && *r.ok) && !(soft && r.ok == nil) {
			continue
		}
		good++
		sq := "INSERT INTO inventory(product_slug,content,digest) SELECT ?1,?2,?4"
		if dedupe {
			sq += " WHERE NOT EXISTS(SELECT 1 FROM inventory WHERE product_slug=?1 AND (content=?3 OR digest=?4))"
		}
		rs, err := tx.Exec(sq, p["slug"], seal(r.v), r.v, r.dg)
		if err != nil {
			return nil, err
		}
		n, _ := rs.RowsAffected()
		added += int(n)
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	rejected := len(rows) - good
	q.au = []string{"import", p["slug"].(string), "", fmt.Sprintf("imported=%d rejected=%d", added, rejected)}
	out := map[string]any{"ok": true, "imported": added, "skipped": good - added, "rejected": rejected}
	if chk != "" && soft {
		banned, unk := []int{}, 0
		for i, r := range checked {
			if r.ok == nil {
				unk++
			} else if !*r.ok {
				banned = append(banned, i+1)
			}
		}
		out["banned_rows"], out["unchecked"] = banned, unk
	}
	return out, nil
}

// expiry：expires_days / expires_at / clear 三选一 → (UTC 字符串或 nil, 是否给了)
func expiry(q *Req, clearOK bool) (any, bool, error) {
	var given []string
	for _, k := range []string{"expires_days", "expires_at", "clear"} {
		if v, ok := q.d[k]; ok && v != nil && !(k == "clear" && v == false) {
			given = append(given, k)
		}
	}
	if !clearOK {
		for _, k := range given {
			if k == "clear" {
				return nil, false, bad(400, "clear 仅用于延期接口")
			}
		}
	}
	if len(given) > 1 {
		return nil, false, bad(400, "expires_days / expires_at%s 只能传一个", map[bool]string{true: " / clear"}[clearOK])
	}
	if len(given) == 0 {
		return nil, false, nil
	}
	switch k, v := given[0], q.d[given[0]]; k {
	case "clear":
		if v != true {
			return nil, false, bad(400, "clear 必须是 true")
		}
		return nil, true, nil
	case "expires_days":
		f, ok := v.(float64)
		if !ok || f != float64(int(f)) || f < 1 || f > 36500 {
			return nil, false, bad(400, "expires_days 必须是 1-36500 的整数（天）")
		}
		return time.Now().UTC().AddDate(0, 0, int(f)).Format(utcFmt), true, nil
	default:
		s, err := q.str("expires_at", "", 64)
		if err != nil {
			return nil, false, err
		}
		for _, l := range []string{time.RFC3339, "2006-01-02T15:04:05", "2006-01-02 15:04:05", "2006-01-02T15:04", "2006-01-02"} {
			if t, err := time.Parse(l, s); err == nil { // 无时区按 UTC
				return t.UTC().Format(utcFmt), true, nil
			}
		}
		return nil, false, bad(400, "expires_at 不是合法 ISO 时间（如 2027-01-31T23:59:59+08:00）")
	}
}

func generate(q *Req, c *sql.DB) (map[string]any, error) {
	p, err := productOf(q, c)
	if err != nil {
		return nil, err
	}
	qty, err := q.num("quantity", 1, 1000, 1)
	if err != nil {
		return nil, err
	}
	count, err := q.num("count", 1, 1000, 1)
	if err != nil {
		return nil, err
	}
	exp, _, err := expiry(q, false)
	if err != nil {
		return nil, err
	}
	tx, err := c.Begin()
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	codes, links := []string{}, []string{}
	for i := 0; i < count; i++ {
		b := make([]byte, 20) // 160bit
		rand.Read(b)
		code := fmt.Sprintf("%s-%s", p["prefix"], hex.EncodeToString(b))
		if _, err := tx.Exec("INSERT INTO codes(code,product_slug,quantity,created_at,expires_at) VALUES(?,?,?,datetime('now'),?)", code, p["slug"], qty, exp); err != nil {
			return nil, err
		}
		codes = append(codes, code)
		links = append(links, fmt.Sprintf("%s/%s#code=%s", baseURL, p["slug"], code)) // 未设 BASE_URL 返回相对链接，不信任 Host 头
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	note := fmt.Sprintf("%dx%d", count, qty)
	if exp != nil {
		note += " exp=" + exp.(string)
	}
	q.au = []string{"generate", p["slug"].(string), "", note}
	return map[string]any{"ok": true, "codes": codes, "links": links, "expires_at": exp}, nil
}

func extend(q *Req, c *sql.DB) (map[string]any, error) {
	code, err := q.str("code", "\x00", 128)
	if err != nil {
		return nil, err
	}
	exp, given, err := expiry(q, true)
	if err != nil {
		return nil, err
	}
	if !given {
		return nil, bad(400, "需要 expires_days、expires_at 或 clear=true 之一")
	}
	rs, err := c.Exec("UPDATE codes SET expires_at=? WHERE code=?", exp, code)
	if err != nil {
		return nil, err
	}
	if n, _ := rs.RowsAffected(); n == 0 {
		return nil, bad(404, "卡密不存在")
	}
	var state string
	c.QueryRow("SELECT "+stateSQL+" FROM codes WHERE code=?", code).Scan(&state)
	note := "never"
	if exp != nil {
		note = exp.(string)
	}
	q.au = []string{"extend", "", code, "exp=" + note}
	return map[string]any{"ok": true, "code": code, "expires_at": exp, "state": state}, nil
}

func toggle(enable bool) func(q *Req, c *sql.DB) (map[string]any, error) {
	return func(q *Req, c *sql.DB) (map[string]any, error) {
		code, err := q.str("code", "\x00", 128)
		if err != nil {
			return nil, err
		}
		var ids sql.NullString
		if err := c.QueryRow("SELECT inventory_ids FROM codes WHERE code=?", code).Scan(&ids); err != nil {
			return nil, bad(404, "卡密不存在")
		}
		status, act := "disabled", "disable"
		if enable { // 启用时恢复原状态
			act, status = "enable", "unused"
			if ids.String != "" {
				status = "redeemed"
			}
		}
		if _, err := c.Exec("UPDATE codes SET status=? WHERE code=?", status, code); err != nil {
			return nil, err
		}
		q.au = []string{act, "", code, ""}
		return map[string]any{"ok": true, "code": code, "status": status}, nil
	}
}
