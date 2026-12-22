package api

import (
	"bytes"
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"math/big"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"
	"time"

	"github.com/MoeForge/moego/base64"
	"github.com/MoeForge/moego/json"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/api/handlers/management"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/config"
	tenantcore "github.com/router-for-me/CLIProxyAPI/v8/internal/tenant"
	sdkaccess "github.com/router-for-me/CLIProxyAPI/v8/sdk/access"
)

func TestTenantEndToEndFlow(t *testing.T) {
	privKey, errGen := rsa.GenerateKey(rand.Reader, 2048)
	if errGen != nil {
		t.Fatalf("generate rsa key: %v", errGen)
	}
	kid := "e2e-kid-1"
	nB64 := base64.RawURLEncoding.EncodeToString(privKey.PublicKey.N.Bytes())
	eB64 := base64.RawURLEncoding.EncodeToString(big.NewInt(int64(privKey.PublicKey.E)).Bytes())
	jwksSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := json.Marshal(map[string]any{
			"keys": []map[string]any{
				{"kty": "RSA", "kid": kid, "use": "sig", "alg": "RS256", "n": nB64, "e": eB64},
			},
		})
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(raw)
	}))
	t.Cleanup(jwksSrv.Close)

	now := time.Date(2026, 12, 18, 15, 0, 0, 0, time.UTC)
	issuer := "https://clerk.sudosapient.test"
	signJWT := func(claims map[string]any) string {
		hdr, _ := json.Marshal(map[string]any{"alg": "RS256", "typ": "JWT", "kid": kid})
		pay, _ := json.Marshal(claims)
		input := base64.RawURLEncoding.EncodeToString(hdr) + "." + base64.RawURLEncoding.EncodeToString(pay)
		digest := sha256.Sum256([]byte(input))
		sig, errSign := rsa.SignPKCS1v15(rand.Reader, privKey, crypto.SHA256, digest[:])
		if errSign != nil {
			t.Fatalf("sign jwt: %v", errSign)
		}
		return input + "." + base64.RawURLEncoding.EncodeToString(sig)
	}

	store, errStore := tenantcore.NewBBoltStore(filepath.Join(t.TempDir(), "e2e-tenant.db"))
	if errStore != nil {
		t.Fatalf("new bbolt store: %v", errStore)
	}
	t.Cleanup(func() {
		sdkaccess.UnregisterProvider(tenantcore.AccessProviderID)
		_ = store.Close()
	})

	verifier := tenantcore.NewClerkVerifier(config.TenantClerkConfig{
		JWKSURL:             jwksSrv.URL,
		Issuer:              issuer,
		AdminRoles:          []string{"org:admin"},
		AdminEmails:         []string{"sabari@sudosapient.com"},
		AllowedEmailDomains: []string{"sudosapient.com"},
	}, nil, jwksSrv.Client())
	svc := tenantcore.NewService(store, verifier, tenantcore.UserLimits{}, tenantcore.DefaultPlanID)
	svc.SetNowFunc(func() time.Time { return now })
	// pk_test_ + base64("clerk.sudosapient.test$")
	svc.SetClerkPublishableKey("pk_test_" + base64.StdEncoding.EncodeToString([]byte("clerk.sudosapient.test$")))

	cfg := &config.Config{
		Port:    0,
		AuthDir: t.TempDir(),
		SDKConfig: config.SDKConfig{
			APIKeys: []string{"sk-legacy-shared-key"},
		},
		RemoteManagement: config.RemoteManagement{
			SecretKey: "test-mgmt-secret",
		},
	}
	accessManager := sdkaccess.NewManager()
	srv := NewServer(cfg, nil, accessManager, "", WithTenantService(svc))
	handler := srv.Handler()

	userJWT := signJWT(map[string]any{
		"sub":   "user_member_1",
		"iss":   issuer,
		"exp":   now.Add(time.Hour).Unix(),
		"email": "member@sudosapient.com",
	})
	adminJWT := signJWT(map[string]any{
		"sub":      "user_admin_1",
		"iss":      issuer,
		"exp":      now.Add(time.Hour).Unix(),
		"email":    "admin@sudosapient.com",
		"org_role": "org:admin",
	})
	outsiderJWT := signJWT(map[string]any{
		"sub":   "user_outsider_1",
		"iss":   issuer,
		"exp":   now.Add(time.Hour).Unix(),
		"email": "outsider@gmail.com",
	})
	spoofJWT := signJWT(map[string]any{
		"sub":   "user_spoof_1",
		"iss":   issuer,
		"exp":   now.Add(time.Hour).Unix(),
		"email": "spoof@notsudosapient.com",
	})

	doReq := func(method, path, authHeader string, body any) *httptest.ResponseRecorder {
		var buf bytes.Buffer
		if body != nil {
			raw, errMarshal := json.Marshal(body)
			if errMarshal != nil {
				t.Fatalf("marshal body: %v", errMarshal)
			}
			buf.Write(raw)
		}
		req := httptest.NewRequest(method, path, &buf)
		if authHeader != "" {
			req.Header.Set("Authorization", authHeader)
		}
		if body != nil {
			req.Header.Set("Content-Type", "application/json")
		}
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		return rec
	}

	// 0. Embedded /portal UI and public /v8/tenant/config endpoint work without auth.
	portalRec := doReq(http.MethodGet, "/portal", "", nil)
	if portalRec.Code != http.StatusOK || !bytes.Contains(portalRec.Body.Bytes(), []byte("CLIProxyAPI Portal")) {
		t.Fatalf("GET /portal status=%d bodyLen=%d", portalRec.Code, portalRec.Body.Len())
	}
	if bytes.Contains(portalRec.Body.Bytes(), []byte("Legacy Management")) || bytes.Contains(portalRec.Body.Bytes(), []byte("serverMgmtLink")) {
		t.Fatalf("GET /portal should not expose Legacy Management link")
	}
	if bytes.Contains(portalRec.Body.Bytes(), []byte("planIdInput")) || bytes.Contains(portalRec.Body.Bytes(), []byte("savePlanBtn")) {
		t.Fatalf("GET /portal should not expose manual Plan ID creation form")
	}
	cfgRec := doReq(http.MethodGet, "/v8/tenant/config", "", nil)
	if cfgRec.Code != http.StatusOK {
		t.Fatalf("GET /v8/tenant/config status=%d body=%s", cfgRec.Code, cfgRec.Body.String())
	}
	var pubCfg struct {
		Enabled             bool     `json:"enabled"`
		ClerkConfigured     bool     `json:"clerk_configured"`
		ClerkFrontendAPI    string   `json:"clerk_frontend_api"`
		ClerkPublishableKey string   `json:"clerk_publishable_key"`
		AllowedEmailDomains []string `json:"allowed_email_domains"`
	}
	if err := json.Unmarshal(cfgRec.Body.Bytes(), &pubCfg); err != nil {
		t.Fatalf("unmarshal /v8/tenant/config: %v", err)
	}
	if !pubCfg.Enabled || !pubCfg.ClerkConfigured || pubCfg.ClerkFrontendAPI != "clerk.sudosapient.test" ||
		len(pubCfg.AllowedEmailDomains) != 1 || pubCfg.AllowedEmailDomains[0] != "sudosapient.com" {
		t.Fatalf("unexpected /v8/tenant/config response: %+v", pubCfg)
	}

	// 0b. Non-sudosapient.com Clerk users are rejected with 403 and not provisioned.
	if rec := doReq(http.MethodGet, "/v8/tenant/me", "Bearer "+outsiderJWT, nil); rec.Code != http.StatusForbidden {
		t.Fatalf("outsider@gmail.com expected 403, got %d body=%s", rec.Code, rec.Body.String())
	}
	if rec := doReq(http.MethodGet, "/v8/tenant/me", "Bearer "+spoofJWT, nil); rec.Code != http.StatusForbidden {
		t.Fatalf("spoof@notsudosapient.com expected 403, got %d body=%s", rec.Code, rec.Body.String())
	}
	if _, errGet := svc.GetUser(context.Background(), "user_outsider_1"); errGet == nil {
		t.Fatalf("outsider user should not be provisioned in store")
	}

	// 1. Clerk-authenticated user calls /v8/tenant/me -> auto-provisioned with default subscription.
	meRec := doReq(http.MethodGet, "/v8/tenant/me", "Bearer "+userJWT, nil)
	if meRec.Code != http.StatusOK {
		t.Fatalf("GET /v8/tenant/me status=%d body=%s", meRec.Code, meRec.Body.String())
	}
	var meResp struct {
		User struct {
			ID string `json:"id"`
		} `json:"user"`
		Subscription struct {
			UserID   string `json:"user_id"`
			PlanID   string `json:"plan_id"`
			Enforced bool   `json:"enforced"`
		} `json:"subscription"`
	}
	if err := json.Unmarshal(meRec.Body.Bytes(), &meResp); err != nil {
		t.Fatalf("unmarshal /me: %v", err)
	}
	if meResp.User.ID != "user_member_1" || meResp.Subscription.UserID != "user_member_1" || meResp.Subscription.Enforced {
		t.Fatalf("unexpected /me response: %+v", meResp)
	}

	// 2. Non-admin user cannot create workspace API keys (403).
	forbiddenRec := doReq(http.MethodPost, "/v8/tenant/workspace/api-keys", "Bearer "+userJWT, map[string]any{"name": "nope"})
	if forbiddenRec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for non-admin workspace key creation, got %d", forbiddenRec.Code)
	}

	// 3. User creates a sub API key tied to their account.
	createUserKeyRec := doReq(http.MethodPost, "/v8/tenant/me/api-keys", "Bearer "+userJWT, map[string]any{"name": "cli-dev"})
	if createUserKeyRec.Code != http.StatusCreated {
		t.Fatalf("create user key status=%d body=%s", createUserKeyRec.Code, createUserKeyRec.Body.String())
	}
	var createdUserKey tenantcore.CreatedAPIKey
	if err := json.Unmarshal(createUserKeyRec.Body.Bytes(), &createdUserKey); err != nil {
		t.Fatalf("unmarshal user key: %v", err)
	}
	if createdUserKey.Key == "" || createdUserKey.Scope != tenantcore.APIKeyScopeUser {
		t.Fatalf("unexpected created user key: %+v", createdUserKey)
	}

	// 4. Admin sets a user-specific limit of 1 request/minute for user_member_1.
	limitRec := doReq(http.MethodPut, "/v8/tenant/admin/users/user_member_1/limits", "Bearer "+adminJWT, map[string]any{
		"limits": map[string]any{"requests_per_minute": 1},
	})
	if limitRec.Code != http.StatusOK {
		t.Fatalf("update user limits status=%d body=%s", limitRec.Code, limitRec.Body.String())
	}

	// 5. Admin creates a workspace-level API key that bypasses user limits.
	createWSRec := doReq(http.MethodPost, "/v8/tenant/workspace/api-keys", "Bearer "+adminJWT, map[string]any{"name": "internal-shared"})
	if createWSRec.Code != http.StatusCreated {
		t.Fatalf("create workspace key status=%d body=%s", createWSRec.Code, createWSRec.Body.String())
	}
	var createdWSKey tenantcore.CreatedAPIKey
	if err := json.Unmarshal(createWSRec.Body.Bytes(), &createdWSKey); err != nil {
		t.Fatalf("unmarshal workspace key: %v", err)
	}
	if !createdWSKey.BypassUserLimits || createdWSKey.Scope != tenantcore.APIKeyScopeWorkspace {
		t.Fatalf("unexpected workspace key: %+v", createdWSKey)
	}

	// 6. Non-metered GET /v1/models authenticates user sub API key without burning request limits.
	for i := 0; i < 3; i++ {
		mReq := doReq(http.MethodGet, "/v1/models", "Bearer "+createdUserKey.Key, nil)
		if mReq.Code != http.StatusOK {
			t.Fatalf("GET /v1/models %d expected 200, got %d body=%s", i, mReq.Code, mReq.Body.String())
		}
	}

	// 6b. Metered inference endpoint (POST /v1/chat/completions): 1st passes limit middleware, 2nd is rate-limited (429).
	c1 := doReq(http.MethodPost, "/v1/chat/completions", "Bearer "+createdUserKey.Key, map[string]any{
		"model":    "gpt-5",
		"messages": []map[string]any{{"role": "user", "content": "hi"}},
	})
	if c1.Code == http.StatusTooManyRequests || c1.Code == http.StatusUnauthorized {
		t.Fatalf("1st user inference request should not be auth/rate-limited, got %d body=%s", c1.Code, c1.Body.String())
	}
	c2 := doReq(http.MethodPost, "/v1/chat/completions", "Bearer "+createdUserKey.Key, map[string]any{
		"model":    "gpt-5",
		"messages": []map[string]any{{"role": "user", "content": "hi again"}},
	})
	if c2.Code != http.StatusTooManyRequests {
		t.Fatalf("2nd user inference request expected 429, got %d body=%s", c2.Code, c2.Body.String())
	}

	// 6c. An imported key that ALSO exists in legacy config.yaml api-keys must still be matched
	// by tenant-api-key first so user limits and usage tracking apply.
	importRec := doReq(http.MethodPost, "/v8/tenant/admin/users/user_member_1/api-keys/import", "Bearer "+adminJWT, map[string]any{
		"name": "legacy-imported",
		"key":  "sk-legacy-shared-key",
	})
	if importRec.Code != http.StatusCreated {
		t.Fatalf("import legacy key status=%d body=%s", importRec.Code, importRec.Body.String())
	}
	legacyLimited := doReq(http.MethodPost, "/v1/chat/completions", "Bearer sk-legacy-shared-key", map[string]any{
		"model":    "gpt-5",
		"messages": []map[string]any{{"role": "user", "content": "hi"}},
	})
	if legacyLimited.Code != http.StatusTooManyRequests {
		t.Fatalf("imported legacy key should hit user_member_1's 1 RPM limit (429), got %d body=%s", legacyLimited.Code, legacyLimited.Body.String())
	}

	// 7. Proxy calls with workspace API key: always bypass user limits (never 429).
	for i := 0; i < 3; i++ {
		wsReq := doReq(http.MethodPost, "/v1/chat/completions", "Bearer "+createdWSKey.Key, map[string]any{
			"model":    "gpt-5",
			"messages": []map[string]any{{"role": "user", "content": "ws"}},
		})
		if wsReq.Code == http.StatusTooManyRequests || wsReq.Code == http.StatusUnauthorized {
			t.Fatalf("workspace proxy request %d should never be limited/unauthorized, got %d body=%s", i, wsReq.Code, wsReq.Body.String())
		}
	}

	// 8. Admin creates a plan and assigns a separate subscription to user_member_1.
	planRec := doReq(http.MethodPut, "/v8/tenant/admin/plans/team", "Bearer test-mgmt-secret", map[string]any{
		"name":        "Team",
		"price_cents": 2900,
		"currency":    "USD",
		"interval":    "month",
		"active":      true,
		"limits":      map[string]any{"requests_per_day": 5000},
	})
	if planRec.Code != http.StatusOK {
		t.Fatalf("upsert plan status=%d body=%s", planRec.Code, planRec.Body.String())
	}
	subRec := doReq(http.MethodPut, "/v8/tenant/admin/users/user_member_1/subscription", "Bearer test-mgmt-secret", map[string]any{
		"plan_id":  "team",
		"status":   "active",
		"enforced": false,
	})
	if subRec.Code != http.StatusOK {
		t.Fatalf("upsert user subscription status=%d body=%s", subRec.Code, subRec.Body.String())
	}

	// 9. User revokes their sub API key -> subsequent proxy calls return 401.
	delRec := doReq(http.MethodDelete, "/v8/tenant/me/api-keys/"+createdUserKey.ID, "Bearer "+userJWT, nil)
	if delRec.Code != http.StatusOK {
		t.Fatalf("revoke user key status=%d body=%s", delRec.Code, delRec.Body.String())
	}
	revokedReq := doReq(http.MethodGet, "/v1/models", "Bearer "+createdUserKey.Key, nil)
	if revokedReq.Code != http.StatusUnauthorized {
		t.Fatalf("revoked key expected 401, got %d body=%s", revokedReq.Code, revokedReq.Body.String())
	}

	// 10. Live provider quota: members see masked account names, admins see real ones.
	used := 39.0
	fetches := 0
	srv.tenantHandler.SetProviderQuotaSource(func(context.Context) []management.ProviderQuota {
		fetches++
		return []management.ProviderQuota{{
			Provider: "claude",
			Account:  "owner@sudosapient.dev",
			Plan:     "Ultra",
			Windows:  []management.ProviderQuotaWindow{{Label: "Weekly", UsedPercent: &used}},
		}}
	})
	type quotaResp struct {
		Accounts []management.ProviderQuota `json:"accounts"`
	}
	memberQuotaRec := doReq(http.MethodGet, "/v8/tenant/me/provider-quota", "Bearer "+userJWT, nil)
	var memberQuota quotaResp
	if memberQuotaRec.Code != http.StatusOK || json.Unmarshal(memberQuotaRec.Body.Bytes(), &memberQuota) != nil {
		t.Fatalf("member provider quota status=%d body=%s", memberQuotaRec.Code, memberQuotaRec.Body.String())
	}
	if len(memberQuota.Accounts) != 1 || memberQuota.Accounts[0].Account != "Claude account 1" || *memberQuota.Accounts[0].Windows[0].UsedPercent != 39 {
		t.Fatalf("member provider quota = %s", memberQuotaRec.Body.String())
	}
	adminQuotaRec := doReq(http.MethodGet, "/v8/tenant/admin/provider-quota", "Bearer "+adminJWT, nil)
	var adminQuota quotaResp
	if adminQuotaRec.Code != http.StatusOK || json.Unmarshal(adminQuotaRec.Body.Bytes(), &adminQuota) != nil {
		t.Fatalf("admin provider quota status=%d body=%s", adminQuotaRec.Code, adminQuotaRec.Body.String())
	}
	if len(adminQuota.Accounts) != 1 || adminQuota.Accounts[0].Account != "owner@sudosapient.dev" {
		t.Fatalf("admin provider quota = %s", adminQuotaRec.Body.String())
	}
	if fetches != 1 {
		t.Fatalf("provider quota should be cached between requests, fetches=%d", fetches)
	}
	if rec := doReq(http.MethodGet, "/v8/tenant/admin/provider-quota", "Bearer "+userJWT, nil); rec.Code != http.StatusForbidden {
		t.Fatalf("member on admin provider quota expected 403, got %d", rec.Code)
	}
	if rec := doReq(http.MethodGet, "/v8/tenant/admin/provider-quota?refresh=1", "Bearer "+adminJWT, nil); rec.Code != http.StatusOK || fetches != 2 {
		t.Fatalf("admin provider quota refresh expected 200 and fetches=2, got status=%d fetches=%d", rec.Code, fetches)
	}

	// 10b. Admin plans endpoint auto-syncs plans from connected provider accounts with provider + account metadata.
	plansRec := doReq(http.MethodGet, "/v8/tenant/admin/plans", "Bearer "+adminJWT, nil)
	if plansRec.Code != http.StatusOK {
		t.Fatalf("admin list plans status=%d body=%s", plansRec.Code, plansRec.Body.String())
	}
	var plansResp struct {
		Plans []struct {
			ID       string `json:"id"`
			Name     string `json:"name"`
			Provider string `json:"provider"`
			Account  string `json:"account"`
			Active   bool   `json:"active"`
		} `json:"plans"`
	}
	if err := json.Unmarshal(plansRec.Body.Bytes(), &plansResp); err != nil {
		t.Fatalf("unmarshal admin plans: %v", err)
	}
	foundSyncedPlan := false
	for _, p := range plansResp.Plans {
		if p.ID == "claude-ultra-owner-sudosapient-dev" && p.Name == "Ultra" && p.Provider == "claude" && p.Account == "owner@sudosapient.dev" && p.Active {
			foundSyncedPlan = true
			break
		}
	}
	if !foundSyncedPlan {
		t.Fatalf("expected auto-synced provider account plan in /v8/tenant/admin/plans, got %s", plansRec.Body.String())
	}
	// Assigning the auto-synced plan to a non-admin user must not leak upstream account email in /v8/tenant/me/subscription.
	assignSyncedRec := doReq(http.MethodPut, "/v8/tenant/admin/users/user_member_1/subscription", "Bearer "+adminJWT, map[string]any{
		"plan_id":  "claude-ultra-owner-sudosapient-dev",
		"status":   "active",
		"enforced": false,
	})
	if assignSyncedRec.Code != http.StatusOK {
		t.Fatalf("assign synced plan status=%d body=%s", assignSyncedRec.Code, assignSyncedRec.Body.String())
	}
	mySubRec := doReq(http.MethodGet, "/v8/tenant/me/subscription", "Bearer "+userJWT, nil)
	if mySubRec.Code != http.StatusOK || bytes.Contains(mySubRec.Body.Bytes(), []byte("owner@sudosapient.dev")) {
		t.Fatalf("member /me/subscription should not leak upstream account email, status=%d body=%s", mySubRec.Code, mySubRec.Body.String())
	}

	// 11. Admin overall usage endpoint aggregates all users + workspace keys; non-admin gets 403.
	if rec := doReq(http.MethodGet, "/v8/tenant/admin/usage/overall", "Bearer "+userJWT, nil); rec.Code != http.StatusForbidden {
		t.Fatalf("member on admin overall usage expected 403, got %d", rec.Code)
	}
	overallRec := doReq(http.MethodGet, "/v8/tenant/admin/usage/overall", "Bearer "+adminJWT, nil)
	if overallRec.Code != http.StatusOK {
		t.Fatalf("admin overall usage status=%d body=%s", overallRec.Code, overallRec.Body.String())
	}
	var overallResp struct {
		TotalUsers          int `json:"total_users"`
		ActiveWorkspaceKeys int `json:"active_workspace_keys"`
		ByUser              []struct {
			User struct {
				ID string `json:"id"`
			} `json:"user"`
		} `json:"by_user"`
	}
	if err := json.Unmarshal(overallRec.Body.Bytes(), &overallResp); err != nil {
		t.Fatalf("unmarshal overall usage: %v", err)
	}
	if overallResp.TotalUsers < 2 || overallResp.ActiveWorkspaceKeys != 1 || len(overallResp.ByUser) < 2 {
		t.Fatalf("unexpected overall usage response: %+v", overallResp)
	}

	// 12. Admin can create, list, and revoke a user's sub API keys; non-admin gets 403.
	if rec := doReq(http.MethodGet, "/v8/tenant/admin/users/user_member_1/api-keys", "Bearer "+userJWT, nil); rec.Code != http.StatusForbidden {
		t.Fatalf("member on admin user keys expected 403, got %d", rec.Code)
	}
	adminCreateKeyRec := doReq(http.MethodPost, "/v8/tenant/admin/users/user_member_1/api-keys", "Bearer "+adminJWT, map[string]any{"name": "admin-issued"})
	if adminCreateKeyRec.Code != http.StatusCreated {
		t.Fatalf("admin create user key status=%d body=%s", adminCreateKeyRec.Code, adminCreateKeyRec.Body.String())
	}
	var adminIssuedKey tenantcore.CreatedAPIKey
	if err := json.Unmarshal(adminCreateKeyRec.Body.Bytes(), &adminIssuedKey); err != nil {
		t.Fatalf("unmarshal admin issued key: %v", err)
	}
	adminListKeysRec := doReq(http.MethodGet, "/v8/tenant/admin/users/user_member_1/api-keys", "Bearer "+adminJWT, nil)
	if adminListKeysRec.Code != http.StatusOK || !bytes.Contains(adminListKeysRec.Body.Bytes(), []byte(adminIssuedKey.ID)) {
		t.Fatalf("admin list user keys status=%d body=%s", adminListKeysRec.Code, adminListKeysRec.Body.String())
	}
	adminRevokeRec := doReq(http.MethodDelete, "/v8/tenant/admin/users/user_member_1/api-keys/"+adminIssuedKey.ID, "Bearer "+adminJWT, nil)
	if adminRevokeRec.Code != http.StatusOK {
		t.Fatalf("admin revoke user key status=%d body=%s", adminRevokeRec.Code, adminRevokeRec.Body.String())
	}

	// 13. Admin provider account management endpoints require admin auth.
	if rec := doReq(http.MethodGet, "/v8/tenant/admin/providers/accounts", "Bearer "+userJWT, nil); rec.Code != http.StatusForbidden {
		t.Fatalf("member on admin provider accounts expected 403, got %d", rec.Code)
	}
	if rec := doReq(http.MethodGet, "/v8/tenant/admin/providers/accounts", "Bearer "+adminJWT, nil); rec.Code != http.StatusOK {
		t.Fatalf("admin provider accounts status=%d body=%s", rec.Code, rec.Body.String())
	}

	// 14. User listed in AdminEmails is granted admin access automatically on login.
	emailAdminJWT := signJWT(map[string]any{
		"sub":   "user_sabari_1",
		"iss":   issuer,
		"exp":   now.Add(time.Hour).Unix(),
		"email": "sabari@sudosapient.com",
	})
	if rec := doReq(http.MethodGet, "/v8/tenant/admin/users", "Bearer "+emailAdminJWT, nil); rec.Code != http.StatusOK {
		t.Fatalf("admin-email user expected 200 on /v8/tenant/admin/users, got %d body=%s", rec.Code, rec.Body.String())
	}

	// 15. Clerk admin JWT can also call /v8/management/* directly; regular member is rejected.
	if rec := doReq(http.MethodGet, "/v8/management/server/server-id", "Bearer "+adminJWT, nil); rec.Code != http.StatusOK {
		t.Fatalf("clerk admin expected 200 on /v8/management/server/server-id, got %d body=%s", rec.Code, rec.Body.String())
	}
	if rec := doReq(http.MethodGet, "/v8/management/server/server-id", "Bearer "+userJWT, nil); rec.Code != http.StatusUnauthorized && rec.Code != http.StatusForbidden {
		t.Fatalf("clerk member expected 401/403 on /v8/management/server/server-id, got %d body=%s", rec.Code, rec.Body.String())
	}

	// Verify Stop succeeds cleanly.
	if errStop := srv.Stop(context.Background()); errStop != nil {
		t.Fatalf("stop server: %v", errStop)
	}
}
