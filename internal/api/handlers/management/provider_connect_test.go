package management

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/MoeForge/moego/json"
	"github.com/gin-gonic/gin"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/config"
)

func newProviderConnectTestRouter(t *testing.T) *gin.Engine {
	t.Helper()
	gin.SetMode(gin.TestMode)
	cfg := &config.Config{AuthDir: t.TempDir()}
	cfg.Port = 8317
	h := NewHandler(cfg, "", nil)
	router := gin.New()
	h.NewProviderConnect("invite-secret").RegisterRoutes(router)
	return router
}

func TestProviderConnectRejectsWrongToken(t *testing.T) {
	router := newProviderConnectTestRouter(t)
	for _, req := range []*http.Request{
		httptest.NewRequest(http.MethodGet, "/connect/wrong", nil),
		httptest.NewRequest(http.MethodPost, "/connect/wrong/start", strings.NewReader(`{"provider":"claude"}`)),
		httptest.NewRequest(http.MethodGet, "/connect/wrong/status?state=x", nil),
	} {
		rec := httptest.NewRecorder()
		router.ServeHTTP(rec, req)
		if rec.Code != http.StatusNotFound {
			t.Fatalf("%s %s: status = %d, want 404", req.Method, req.URL.Path, rec.Code)
		}
	}
}

func TestProviderConnectServesPage(t *testing.T) {
	router := newProviderConnectTestRouter(t)
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/connect/invite-secret", nil))
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "Connect your AI account") {
		t.Fatalf("page status = %d", rec.Code)
	}
}

func TestProviderConnectRejectsUnsupportedProvider(t *testing.T) {
	router := newProviderConnectTestRouter(t)
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/connect/invite-secret/start", strings.NewReader(`{"provider":"gemini-cli"}`))
	req.Header.Set("Content-Type", "application/json")
	router.ServeHTTP(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("status = %d, want 400", rec.Code)
	}
}

func TestProviderConnectStartsClaudeSignIn(t *testing.T) {
	router := newProviderConnectTestRouter(t)
	rec := httptest.NewRecorder()
	// Extra fields that could target an existing credential must be ignored.
	req := httptest.NewRequest(http.MethodPost, "/connect/invite-secret/start?auth_index=1&name=x.json",
		strings.NewReader(`{"provider":"claude","name":"existing.json","auth_index":"1"}`))
	req.Header.Set("Content-Type", "application/json")
	router.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, body = %s", rec.Code, rec.Body.String())
	}
	var resp struct {
		URL          string `json:"url"`
		State        string `json:"state"`
		TargetAuthID string `json:"target_auth_id"`
	}
	if errUnmarshal := json.Unmarshal(rec.Body.Bytes(), &resp); errUnmarshal != nil {
		t.Fatalf("decode: %v", errUnmarshal)
	}
	if !strings.HasPrefix(resp.URL, "https://") || resp.State == "" {
		t.Fatalf("unexpected response: %s", rec.Body.String())
	}
	if resp.TargetAuthID != "" {
		t.Fatalf("sign-in must not target an existing credential, got %q", resp.TargetAuthID)
	}
	CompleteOAuthSession(resp.State)

	rec = httptest.NewRecorder()
	router.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/connect/invite-secret/status?state="+resp.State, nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("status endpoint = %d", rec.Code)
	}
}
