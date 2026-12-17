package main

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"strings"
	"time"

	_ "modernc.org/sqlite"
)

// ---- 可选静态加密：与 Python 版同格式 enc:v1:<base64url(12B nonce + 密文 + 16B tag)>，AAD=cdk-inventory，
// 子密钥 = HMAC-SHA256(ENC_KEY, "enc"/"mac")；去重摘要 = HMAC-SHA256(macKey, 原文)。
const encPrefix = "enc:v1:"

var (
	aead   cipher.AEAD
	macKey []byte
)

func loadKey() error {
	k := env("ENC_KEY", "")
	if k == "" {
		return nil
	}
	raw, err := base64.URLEncoding.DecodeString(k + strings.Repeat("=", (4-len(k)%4)%4))
	if err != nil || len(raw) != 32 {
		return errors.New("ENC_KEY 须为 32 字节 base64url（生成：openssl rand -base64 32 | tr '+/' '-_'）")
	}
	sub := func(label string) []byte { m := hmac.New(sha256.New, raw); m.Write([]byte(label)); return m.Sum(nil) }
	blk, _ := aes.NewCipher(sub("enc"))
	aead, _ = cipher.NewGCM(blk)
	macKey = sub("mac")
	return nil
}

func seal(s string) string {
	if aead == nil {
		return s
	}
	n := make([]byte, 12)
	io.ReadFull(rand.Reader, n)
	return encPrefix + base64.URLEncoding.EncodeToString(aead.Seal(n, n, []byte(s), []byte("cdk-inventory")))
}

func unseal(s string) (string, error) {
	if !strings.HasPrefix(s, encPrefix) {
		return s, nil
	}
	if aead == nil {
		return "", bad(500, "库存已加密，但服务未设置 ENC_KEY")
	}
	b, err := base64.URLEncoding.DecodeString(s[len(encPrefix):])
	if err == nil && len(b) > 12 {
		var p []byte
		if p, err = aead.Open(nil, b[:12], b[12:], []byte("cdk-inventory")); err == nil {
			return string(p), nil
		}
	}
	return "", bad(500, "库存解密失败：ENC_KEY 不正确或数据已损坏")
}

// digestOf：有 ENC_KEY 用 HMAC，否则 SHA256（与 Python 版 Ctx.digest_of 一致）。
func digestOf(b []byte) string {
	if macKey != nil {
		m := hmac.New(sha256.New, macKey)
		m.Write(b)
		return hex.EncodeToString(m.Sum(nil))
	}
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:])
}

// 默认去重键：仅加密模式有（Python 版明文模式为 NULL，靠 content 比对）。
func lineDigest(s string) any {
	if macKey == nil {
		return nil
	}
	return digestOf([]byte(s))
}

// ---- 数据库与迁移（user_version 与 Python 版对齐：v1 template / v2 索引 / v3 digest+check+audit / v4 expires_at）
func openDB() (*sql.DB, error) {
	c, err := sql.Open("sqlite", "file:"+dbPath+"?_pragma=busy_timeout(30000)&_pragma=journal_mode(WAL)&_txlock=immediate")
	if err != nil {
		return nil, err
	}
	c.SetMaxOpenConns(8)
	return c, nil
}

const schema = `
CREATE TABLE IF NOT EXISTS products(slug TEXT PRIMARY KEY, prefix TEXT NOT NULL, title TEXT NOT NULL, subtitle TEXT DEFAULT '', delivery_note TEXT DEFAULT '', template TEXT DEFAULT 'generic');
CREATE TABLE IF NOT EXISTS inventory(id INTEGER PRIMARY KEY AUTOINCREMENT, product_slug TEXT NOT NULL, content TEXT NOT NULL, status TEXT DEFAULT 'available', assigned_code TEXT);
CREATE TABLE IF NOT EXISTS codes(code TEXT PRIMARY KEY, product_slug TEXT NOT NULL, quantity INTEGER DEFAULT 1, status TEXT DEFAULT 'unused', created_at TEXT, redeemed_at TEXT, inventory_ids TEXT);`

var migrations = []string{
	`UPDATE products SET template='generic' WHERE template IS NULL OR template=''`, // v1（新库已含 template 列；旧库缺列见 initDB）
	`CREATE INDEX IF NOT EXISTS ix_inv_slug_status ON inventory(product_slug,status,id);
	 CREATE INDEX IF NOT EXISTS ix_inv_slug_content ON inventory(product_slug,content);
	 CREATE INDEX IF NOT EXISTS ix_codes_slug_status ON codes(product_slug,status);`,
	`ALTER TABLE inventory ADD COLUMN digest TEXT;
	 CREATE INDEX IF NOT EXISTS ix_inv_slug_digest ON inventory(product_slug,digest);
	 ALTER TABLE products ADD COLUMN check_url TEXT DEFAULT '';
	 ALTER TABLE products ADD COLUMN check_on TEXT DEFAULT 'both';
	 CREATE TABLE IF NOT EXISTS audit(id INTEGER PRIMARY KEY AUTOINCREMENT, ts TEXT DEFAULT (datetime('now')), action TEXT, slug TEXT, code TEXT, ip TEXT, result TEXT);
	 CREATE INDEX IF NOT EXISTS ix_audit_action ON audit(action,id);`,
	`ALTER TABLE codes ADD COLUMN expires_at TEXT`,
}

var demos = [][]any{
	{"icloud", "IC", "iCloud 邮箱兑换", "输入卡密获取邮箱。已兑换的卡密会自动显示原邮箱列表。", "每行一条：邮箱 取件地址。", "mailbox"},
	{"quick", "QU", "AWS Quick 卡密兑换中心", "输入卡密序列号，提取账号凭证", "请妥善保管 JSON 和 urlapi，不要转发或公开。", "json"},
	{"chatgpt", "GPT", "ChatGPT 卡密兑换", "输入卡密，提取兑换凭证", "请妥善保管凭证，不要转发或公开", "generic"},
	{"kiro", "KIRO", "Kiro 卡密兑换中心", "输入卡密序列号，提取 Kiro 账号凭证", "refreshToken 等同密码，请勿转发或公开。", "kiro"},
}

func initDB() error {
	c, err := openDB()
	if err != nil {
		return err
	}
	defer c.Close()
	if _, err = c.Exec(schema); err != nil {
		return err
	}
	var v int
	c.QueryRow("PRAGMA user_version").Scan(&v)
	for i := v; i < len(migrations); i++ {
		if i == 0 { // v1：早期库没有 template 列
			var n int
			c.QueryRow("SELECT COUNT(*) FROM pragma_table_info('products') WHERE name='template'").Scan(&n)
			if n == 0 {
				c.Exec(`ALTER TABLE products ADD COLUMN template TEXT DEFAULT 'generic'`)
				c.Exec(`UPDATE products SET template='mailbox' WHERE slug='icloud'`)
				c.Exec(`UPDATE products SET template='json' WHERE slug='quick'`)
			}
		}
		if _, err = c.Exec(migrations[i]); err != nil {
			return fmt.Errorf("迁移 v%d 失败：%w", i+1, err)
		}
		c.Exec(fmt.Sprintf("PRAGMA user_version=%d", i+1))
	}
	for _, d := range demos {
		c.Exec("INSERT OR IGNORE INTO products(slug,prefix,title,subtitle,delivery_note,template) VALUES(?,?,?,?,?,?)", d...)
	}
	var s string // 启动即发现密钥错误/缺失，不等到买家兑换
	if c.QueryRow("SELECT content FROM inventory WHERE content LIKE 'enc:v1:%' LIMIT 1").Scan(&s) == nil {
		if _, err := unseal(s); err != nil {
			return fmt.Errorf("%v（库中已有加密库存）", err)
		}
	}
	return nil
}

func encryptExisting() (int, error) {
	if aead == nil {
		return 0, errors.New("请先设置 ENC_KEY")
	}
	c, err := openDB()
	if err != nil {
		return 0, err
	}
	defer c.Close()
	tx, _ := c.Begin()
	rows, _ := tx.Query("SELECT id,content FROM inventory WHERE content NOT LIKE 'enc:v1:%'")
	type r struct {
		id int
		s  string
	}
	var all []r
	for rows.Next() {
		var x r
		rows.Scan(&x.id, &x.s)
		all = append(all, x)
	}
	rows.Close()
	for _, x := range all {
		if _, err := tx.Exec("UPDATE inventory SET content=?,digest=? WHERE id=?", seal(x.s), digestOf([]byte(x.s)), x.id); err != nil {
			tx.Rollback()
			return 0, err
		}
	}
	return len(all), tx.Commit()
}

type queryer interface {
	Query(string, ...any) (*sql.Rows, error)
}

// queryAll 把结果转成 []map（TEXT 一律 string，NULL 为 nil），免去逐表写结构体。
func queryAll(c queryer, q string, a ...any) ([]map[string]any, error) {
	rows, err := c.Query(q, a...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	cols, _ := rows.Columns()
	out := []map[string]any{}
	for rows.Next() {
		vals := make([]any, len(cols))
		ptr := make([]any, len(cols))
		for i := range vals {
			ptr[i] = &vals[i]
		}
		if err := rows.Scan(ptr...); err != nil {
			return nil, err
		}
		m := map[string]any{}
		for i, col := range cols {
			if b, ok := vals[i].([]byte); ok {
				vals[i] = string(b)
			}
			m[col] = vals[i]
		}
		out = append(out, m)
	}
	return out, rows.Err()
}

func queryOne(c queryer, q string, a ...any) (map[string]any, error) {
	if c == nil {
		return nil, nil
	}
	r, err := queryAll(c, q, a...)
	if err != nil || len(r) == 0 {
		return nil, err
	}
	return r[0], nil
}

func writeAudit(q *Req, result string) { // 独立连接写入：兑换失败回滚也照样留痕；只存脱敏卡密，不存凭证
	code := ""
	if q.au[2] != "" {
		code = mask(q.au[2])
	}
	note := ""
	if q.au[3] != "" {
		note = " " + q.au[3]
	}
	insertAudit(q.au[0], q.au[1], code, q.ip, result+note)
}

func insertAudit(action, slug, code, ip, result string) {
	c, err := openDB()
	if err != nil {
		return
	}
	defer c.Close()
	trim := func(s string, n int) string {
		if r := []rune(s); len(r) > n {
			return string(r[:n])
		}
		return s
	}
	res, err := c.Exec("INSERT INTO audit(action,slug,code,ip,result) VALUES(?,?,?,?,?)", trim(action, 64), trim(slug, 64), code, ip, trim(result, 300))
	if err != nil {
		slog.Error("audit write failed", "err", err)
		return
	}
	if id, _ := res.LastInsertId(); id > int64(auditKeep) {
		c.Exec("DELETE FROM audit WHERE id<=?", id-int64(auditKeep))
	}
}

// ---- 外部校验钩子 / Turnstile
// checkURL：true 有效 / false 无效（4xx）/ nil 无法判断（超时、网络、5xx）。tpl: 'https://x/?i={content}' 或 'POST https://x/'
func checkURL(tpl, content string) *bool {
	post := strings.HasPrefix(tpl, "POST ")
	var req *http.Request
	if post {
		req, _ = http.NewRequest("POST", strings.TrimSpace(tpl[5:]), strings.NewReader(string(mustJSON(map[string]string{"content": content}))))
		req.Header.Set("Content-Type", "application/json")
	} else {
		req, _ = http.NewRequest("GET", strings.ReplaceAll(tpl, "{content}", url.QueryEscape(content)), nil)
	}
	t := func(b bool) *bool { return &b }
	resp, err := (&http.Client{Timeout: checkTO}).Do(req)
	if err != nil {
		slog.Warn("check fail", "host", req.URL.Host) // 只记主机，不记 URL（含原文）
		return nil
	}
	resp.Body.Close()
	switch {
	case resp.StatusCode >= 200 && resp.StatusCode < 300:
		return t(true)
	case resp.StatusCode < 500:
		return t(false)
	}
	slog.Warn("check fail", "host", req.URL.Host, "status", resp.StatusCode)
	return nil
}

func turnstile(token any, ip string) error {
	s, _ := token.(string)
	if s == "" {
		return bad(403, "请先完成人机验证")
	}
	if len(s) > 2048 {
		s = s[:2048]
	}
	cl := &http.Client{Timeout: 5 * time.Second}
	resp, err := cl.PostForm(tsVerify, url.Values{"secret": {tsSecret}, "response": {s}, "remoteip": {ip}})
	if err != nil {
		slog.Warn("turnstile error", "err", err)
		return bad(503, "人机验证服务暂不可用，请稍后重试")
	}
	defer resp.Body.Close()
	var r struct{ Success bool }
	if json := jsonDecode(resp.Body, &r); json != nil || !r.Success {
		if json != nil {
			return bad(503, "人机验证服务暂不可用，请稍后重试")
		}
		return bad(403, "人机验证失败，请刷新页面重试")
	}
	return nil
}
