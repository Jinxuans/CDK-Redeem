// example_tier：Go 写的示例插件（按档位选号 + 定时巡检 + SSE 流式发货 + 异步导入 + 页脚片段）。
// 默认禁用，只作用于 slug=tier-demo。启用：PLUGINS=example_tier。
// 构建：CGO_ENABLED=0 go build -o plugins/example_tier ./plugins/example_tier   （用 go:build ignore 以外的独立 main 包，不被核心引用）
package main

import (
	"bufio"
	"encoding/json"
	"fmt"
	"os"
	"sort"
	"strconv"
	"sync"
	"time"
)

type M = map[string]any

var (
	out  = json.NewEncoder(os.Stdout)
	in   = bufio.NewScanner(os.Stdin)
	hid  int
	jobs = map[string]M{}
	mu   sync.Mutex
)

func send(v any) { out.Encode(v) }

// host 回调核心（DB / 加解密 / 审计…），在处理请求期间同步等待应答。
func host(method string, params M) any {
	hid++
	id := "h" + strconv.Itoa(hid)
	send(M{"id": id, "method": "host." + method, "params": params})
	for in.Scan() {
		var r struct {
			ID     string
			Result any
			Error  *struct{ Message string }
		}
		json.Unmarshal(in.Bytes(), &r)
		if r.ID == id {
			if r.Error != nil {
				panic(r.Error.Message)
			}
			return r.Result
		}
	}
	panic("核心已断开")
}

var rank = map[string]int{"PRO+": 0, "PRO": 1, "FREE": 2}

// select_inventory：按档位（PRO+ > PRO > FREE），同档位剩余额度多的先发。
func selectInventory(p M) any {
	rows, _ := p["rows"].([]any)
	type r struct {
		id, content any
		k1, k2      float64
	}
	var l []r
	for _, x := range rows {
		a := x.([]any)
		var acct M
		json.Unmarshal([]byte(fmt.Sprint(a[1])), &acct)
		sub, _ := acct["subscription"].(string)
		k, ok := rank[sub]
		if !ok {
			k = 9
		}
		lim, _ := acct["creditLimit"].(float64)
		used, _ := acct["creditUsed"].(float64)
		l = append(l, r{a[0], a[1], float64(k), -(lim - used)})
	}
	sort.SliceStable(l, func(i, j int) bool { return l[i].k1 < l[j].k1 || l[i].k1 == l[j].k1 && l[i].k2 < l[j].k2 })
	res := [][]any{}
	for _, x := range l {
		res = append(res, []any{x.id, x.content})
	}
	return res
}

// stream：每个账号单独推一条 {"event":...}，最后返回 result 收尾；可在中间做耗时处理。
func stream(p M) any {
	items, _ := p["items"].([]any)
	d, _ := strconv.ParseFloat(fmt.Sprint(host("env", M{"key": "STREAM_DELAY"})), 64)
	for i, it := range items {
		send(M{"event": M{"n": i + 1, "total": len(items), "item": it}})
		time.Sleep(time.Duration(d * float64(time.Second)))
	}
	return true
}

// patrol：定时巡检，把额度用尽的可用库存标 bad。
func patrol(M) any {
	r := host("db_exec", M{"sql": `UPDATE inventory SET status='bad' WHERE product_slug='tier-demo' AND status='available'
		AND json_extract(content,'$.creditLimit') IS NOT NULL AND json_extract(content,'$.creditUsed') >= json_extract(content,'$.creditLimit')`}).(M)
	if n, _ := r["rows_affected"].(float64); n > 0 {
		host("audit", M{"action": "patrol", "slug": "tier-demo", "note": fmt.Sprintf("marked_bad=%d", int(n))})
	}
	return true
}

// import_async：起 goroutine 分块写库并立即返回 job id；status 查进度。
func importAsync(p M) any {
	d, _ := p["data"].(M)
	items, _ := d["items"].([]any)
	slug, _ := d["slug"].(string)
	if len(items) == 0 {
		panic(bad("items 为空"))
	}
	job := fmt.Sprintf("%x", time.Now().UnixNano()&0xffffffffff)
	mu.Lock()
	jobs[job] = M{"total": len(items), "done": 0, "imported": 0, "state": "running"}
	mu.Unlock()
	// 注意：核心与插件是同步 RPC，后台 goroutine 里不能再用 host 回调（会和主循环抢 stdin），所以这里在请求内分块写完。
	for i := 0; i < len(items); i += 100 {
		end := min(i+100, len(items))
		for _, x := range items[i:end] {
			s := fmt.Sprint(x)
			r := host("db_exec", M{"sql": "INSERT INTO inventory(product_slug,content) SELECT ?,? WHERE NOT EXISTS(SELECT 1 FROM inventory WHERE product_slug=? AND content=?)",
				"args": []any{slug, host("seal", M{"text": s}), slug, s}}).(M)
			n, _ := r["rows_affected"].(float64)
			mu.Lock()
			jobs[job]["imported"] = jobs[job]["imported"].(int) + int(n)
			mu.Unlock()
		}
		jobs[job]["done"] = end
	}
	jobs[job]["state"] = "done"
	host("audit", M{"action": "import_async", "slug": slug, "note": fmt.Sprintf("job=%s imported=%v done", job, jobs[job]["imported"])})
	return M{"ok": true, "job": job}
}

func status(p M) any {
	d, _ := p["data"].(M)
	mu.Lock()
	defer mu.Unlock()
	if j, ok := jobs[fmt.Sprint(d["job"])]; ok {
		r := M{"ok": true}
		for k, v := range j {
			r[k] = v
		}
		return r
	}
	return M{"ok": true, "state": "unknown"}
}

func render(M) any {
	return `<p style="text-align:center;color:#6c6b66;font-size:13px">按档位优先发货：PRO+ → PRO → FREE</p>`
}

type badErr string

func bad(s string) badErr { return badErr(s) }

func main() {
	in.Buffer(make([]byte, 1<<20), 16<<20)
	every, _ := strconv.ParseFloat(os.Getenv("PLUGIN_EXAMPLE_TIER_INTERVAL"), 64)
	if every == 0 {
		every = 3600
	}
	send(M{"meta": M{"name": "example_tier", "version": "1.0", "slugs": []string{"tier-demo"}, "enabled": false,
		"hooks": []string{"select_inventory", "stream", "render"}, "admin": []string{"import_async", "status"},
		"schedule": []M{{"every": every, "method": "patrol"}}}})
	h := map[string]func(M) any{"select_inventory": selectInventory, "stream": stream, "render": render, "patrol": patrol,
		"admin.import_async": importAsync, "admin.status": status}
	for in.Scan() {
		var req struct {
			ID     int
			Method string
			Params M
		}
		if json.Unmarshal(in.Bytes(), &req) != nil {
			continue
		}
		func() {
			defer func() {
				if r := recover(); r != nil {
					if b, ok := r.(badErr); ok {
						send(M{"id": req.ID, "error": M{"message": string(b), "bad": true, "status": 400}})
					} else {
						send(M{"id": req.ID, "error": M{"message": fmt.Sprint(r)}})
					}
				}
			}()
			send(M{"id": req.ID, "result": h[req.Method](req.Params)})
		}()
	}
}
