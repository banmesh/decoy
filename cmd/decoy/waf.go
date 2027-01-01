package main

import (
	"encoding/json"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"runtime"
	"slices"
	"time"

	coreruleset "github.com/corazawaf/coraza-coreruleset/v4"
	wasilibs "github.com/corazawaf/coraza-wasilibs"
	"github.com/corazawaf/coraza/v3"
	txhttp "github.com/corazawaf/coraza/v3/http"
	"github.com/corazawaf/coraza/v3/types"
	"golang.org/x/sys/cpu"

	"decoy/internal/util"
)

// wazero compiles to native code on arm64, and on amd64 only with SSE4.1.
// Without that it interprets, which is far slower than Coraza's own operators.
func init() {
	fast := runtime.GOARCH == "arm64" ||
		(runtime.GOARCH == "amd64" && cpu.X86.HasSSE41)
	if fast {
		wasilibs.Register()
	}
	log.Printf("waf: wasilibs enabled=%t", fast)
}

// withWAF runs the CRS and optional custom rules in detection-only mode in
// front of next and logs one "waf" event per request that matched a rule.
func withWAF(next http.Handler, customRulesPath string) (http.Handler, error) {
	directives := `
Include @coraza.conf-recommended
Include @crs-setup.conf.example
Include @owasp_crs/*.conf
SecRuleEngine DetectionOnly
SecRequestBodyLimit 65536
SecRequestBodyInMemoryLimit 65536
SecRequestBodyLimitAction ProcessPartial
SecResponseBodyAccess Off
SecAuditEngine Off
`
	if customRulesPath != "" {
		customRules, err := os.ReadFile(customRulesPath)
		if err != nil {
			return nil, fmt.Errorf("read custom WAF rules file %q: %w", customRulesPath, err)
		}
		directives += string(customRules)
	}

	waf, err := coraza.NewWAF(coraza.NewWAFConfig().
		WithRootFS(coreruleset.FS).
		WithDirectives(directives))
	if err != nil {
		return nil, err
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// nginx is the only peer (internal network), so X-Real-IP is trusted.
		if ip := net.ParseIP(r.Header.Get("X-Real-IP")); ip != nil {
			r = r.Clone(r.Context())
			r.RemoteAddr = net.JoinHostPort(ip.String(), "0")
		}
		// Taken before the handler runs, so they describe the request as received.
		ip, host, uri := r.Header.Get("X-Real-IP"), r.Host, r.RequestURI
		if h, _, err := net.SplitHostPort(host); err == nil {
			host = h
		}
		rec := &recorder{WAF: waf}
		txhttp.WrapHandler(rec, next).ServeHTTP(w, r)
		logMatches(ip, host, uri, rec.matched)
	}), nil
}

// recorder serves a single request and keeps the rules its transaction matched.
type recorder struct {
	coraza.WAF
	matched []types.MatchedRule
}

func (rec *recorder) NewTransaction() types.Transaction {
	return &recordedTx{rec.WAF.NewTransaction(), rec}
}

type recordedTx struct {
	types.Transaction
	rec *recorder
}

// ProcessLogging is the last step before Close, so all matches are in.
func (tx *recordedTx) ProcessLogging() {
	tx.Transaction.ProcessLogging()
	tx.rec.matched = slices.Clone(tx.MatchedRules())
}

func logMatches(ip, host, uri string, matched []types.MatchedRule) {
	var ids []int
	var worst types.MatchedRule
	for _, m := range matched {
		// Skip CRS setup rules (below 910000) and score summaries.
		id := m.Rule().ID()
		if g := id / 1000; m.Message() == "" || id < 910000 || g == 949 || g == 959 || g == 980 {
			continue
		}
		ids = append(ids, id)
		if worst == nil || m.Rule().Severity() < worst.Rule().Severity() {
			worst = m
		}
	}
	if worst == nil {
		return
	}
	slices.Sort(ids)
	ev := map[string]any{
		"ts": time.Now().UTC().Format(time.RFC3339), "ip": ip,
		"host": util.Clip(host), "uri": util.Clip(uri), "rule_ids": slices.Compact(ids),
		"severity": worst.Rule().Severity().String(), "msg": util.Clip(worst.Message()),
	}
	if reqLog != nil {
		reqLog.Event("waf", ev)
		return
	}
	ev["event"] = "waf"
	b, _ := json.Marshal(ev)
	events.Print(string(b))
}
