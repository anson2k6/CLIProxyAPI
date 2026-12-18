package management

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"

	"github.com/MoeForge/moego/json"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/config"
)

func TestRemoteQuotaSourceUsesRemoteCredentials(t *testing.T) {
	var mu sync.Mutex
	calls := map[string]map[string]any{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer remote-mgmt-key" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		switch r.URL.Path {
		case "/v8/management/credentials":
			_, _ = io.WriteString(w, `{"files":[
				{"auth_index":"c1","provider":"claude","email":"a@example.com"},
				{"auth_index":"x1","provider":"codex","email":"b@example.com","id_token":{"chatgpt_account_id":"acct-1","plan_type":"team"}},
				{"auth_index":"g1","provider":"antigravity","email":"c@example.com","disabled":true},
				{"auth_index":"o1","provider":"openai-compatibility","email":"skip@example.com"}]}`)
		case "/v8/management/requests/api-call":
			var body map[string]any
			raw, _ := io.ReadAll(r.Body)
			if err := json.Unmarshal(raw, &body); err != nil {
				t.Errorf("api-call body: %v", err)
			}
			idx, _ := body["auth_index"].(string)
			mu.Lock()
			calls[idx] = body
			mu.Unlock()
			upstream := map[string]string{
				"c1": `{"five_hour":{"utilization":12.0,"resets_at":"2026-12-18T16:00:00+00:00"},"seven_day":{"utilization":40.0,"resets_at":"2026-12-22T04:00:00+00:00"}}`,
				"x1": `{"plan_type":"team","rate_limit":{"primary_window":{"used_percent":39,"limit_window_seconds":18000,"reset_at":1797604711}}}`,
			}[idx]
			out, _ := json.Marshal(map[string]any{"status_code": 200, "body": upstream})
			_, _ = w.Write(out)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	h := NewHandler(&config.Config{}, "", nil)
	quotas := h.NewRemoteQuotaSource(srv.URL+"/", "remote-mgmt-key").ProviderQuotas(context.Background())
	if len(quotas) != 3 {
		t.Fatalf("quotas = %+v", quotas)
	}
	byProvider := map[string]ProviderQuota{}
	for _, q := range quotas {
		byProvider[q.Provider] = q
	}
	claude := byProvider["claude"]
	if claude.Account != "a@example.com" || claude.Error != "" || len(claude.Windows) != 2 || *claude.Windows[1].UsedPercent != 40 {
		t.Fatalf("claude = %+v", claude)
	}
	codex := byProvider["codex"]
	if codex.Plan != "team" || len(codex.Windows) != 1 || *codex.Windows[0].UsedPercent != 39 {
		t.Fatalf("codex = %+v", codex)
	}
	if !byProvider["antigravity"].Disabled {
		t.Fatalf("antigravity should be disabled: %+v", byProvider["antigravity"])
	}
	if _, called := calls["g1"]; called {
		t.Fatal("disabled credential must not be queried")
	}
	header, _ := calls["x1"]["header"].(map[string]any)
	if header["Authorization"] != "Bearer $TOKEN$" || header["Chatgpt-Account-Id"] != "acct-1" || calls["x1"]["url"] != codexQuotaURL {
		t.Fatalf("codex api-call = %+v", calls["x1"])
	}
}

func TestRemoteQuotaSourceReportsUnreachable(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusUnauthorized)
	}))
	defer srv.Close()
	h := NewHandler(&config.Config{}, "", nil)
	quotas := h.NewRemoteQuotaSource(srv.URL, "wrong").ProviderQuotas(context.Background())
	if len(quotas) != 1 || quotas[0].Error != "remote management API returned HTTP 401" {
		t.Fatalf("quotas = %+v", quotas)
	}
}
