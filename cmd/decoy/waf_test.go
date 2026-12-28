package main

import (
	"bytes"
	"log"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestWithWAFLoadsCustomRules(t *testing.T) {
	rulesPath := filepath.Join(t.TempDir(), "custom-rules.conf")
	rules := `SecRule REQUEST_URI "@contains /custom-waf-test" "id:1000001,phase:1,pass,log,msg:'custom test rule',severity:WARNING"`
	if err := os.WriteFile(rulesPath, []byte(rules), 0o600); err != nil {
		t.Fatal(err)
	}

	var output bytes.Buffer
	previousEvents, previousReqLog := events, reqLog
	events = log.New(&output, "", 0)
	reqLog = nil
	t.Cleanup(func() {
		events, reqLog = previousEvents, previousReqLog
	})

	handler, err := withWAF(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}), rulesPath)
	if err != nil {
		t.Fatalf("initialize WAF with custom rules: %v", err)
	}

	recorder := httptest.NewRecorder()
	handler.ServeHTTP(recorder, httptest.NewRequest(http.MethodGet, "http://example.test/custom-waf-test", nil))
	if recorder.Code != http.StatusNoContent {
		t.Fatalf("custom rule changed response status: got %d", recorder.Code)
	}
	for _, want := range []string{`"event":"waf"`, `"rule_ids":[1000001]`, `custom test rule`} {
		if !strings.Contains(output.String(), want) {
			t.Errorf("custom WAF event missing %q: %s", want, output.String())
		}
	}
}

func TestWithWAFMissingCustomRulesReturnsError(t *testing.T) {
	missingPath := filepath.Join(t.TempDir(), "missing-rules.conf")
	if _, err := withWAF(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}), missingPath); err == nil {
		t.Fatal("expected missing custom rules file to fail WAF initialization")
	}
}
