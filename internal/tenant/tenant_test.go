package tenant

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"errors"
	"math/big"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/MoeForge/moego/base64"
	"github.com/MoeForge/moego/json"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/config"
	coreusage "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/usage"
)

type testClerkEnv struct {
	privateKey *rsa.PrivateKey
	kid        string
	issuer     string
	server     *httptest.Server
	verifier   *ClerkVerifier
}

func newTestClerkEnv(t *testing.T, adminUserIDs []string) *testClerkEnv {
	t.Helper()
	privKey, errGen := rsa.GenerateKey(rand.Reader, 2048)
	if errGen != nil {
		t.Fatalf("generate rsa key: %v", errGen)
	}
	kid := "test-kid-1"
	nB64 := base64.RawURLEncoding.EncodeToString(privKey.PublicKey.N.Bytes())
	eB64 := base64.RawURLEncoding.EncodeToString(big.NewInt(int64(privKey.PublicKey.E)).Bytes())

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		doc := map[string]any{
			"keys": []map[string]any{
				{
					"kty": "RSA",
					"kid": kid,
					"use": "sig",
					"alg": "RS256",
					"n":   nB64,
					"e":   eB64,
				},
			},
		}
		raw, _ := json.Marshal(doc)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(raw)
	}))
	t.Cleanup(srv.Close)

	issuer := "https://clerk.example.test"
	verifier := NewClerkVerifier(config.TenantClerkConfig{
		JWKSURL:      srv.URL,
		Issuer:       issuer,
		AdminRoles:   []string{"org:admin", "admin"},
		AdminUserIDs: adminUserIDs,
	}, nil, srv.Client())

	return &testClerkEnv{
		privateKey: privKey,
		kid:        kid,
		issuer:     issuer,
		server:     srv,
		verifier:   verifier,
	}
}

func (e *testClerkEnv) signToken(t *testing.T, claims map[string]any) string {
	t.Helper()
	hdrRaw, errHdr := json.Marshal(map[string]any{
		"alg": "RS256",
		"typ": "JWT",
		"kid": e.kid,
	})
	if errHdr != nil {
		t.Fatalf("marshal header: %v", errHdr)
	}
	payloadRaw, errPayload := json.Marshal(claims)
	if errPayload != nil {
		t.Fatalf("marshal payload: %v", errPayload)
	}
	signingInput := base64.RawURLEncoding.EncodeToString(hdrRaw) + "." + base64.RawURLEncoding.EncodeToString(payloadRaw)
	digest := sha256.Sum256([]byte(signingInput))
	sig, errSign := rsa.SignPKCS1v15(rand.Reader, e.privateKey, crypto.SHA256, digest[:])
	if errSign != nil {
		t.Fatalf("sign jwt: %v", errSign)
	}
	return signingInput + "." + base64.RawURLEncoding.EncodeToString(sig)
}

func TestClerkVerifierRS256AndClaims(t *testing.T) {
	env := newTestClerkEnv(t, []string{"user_explicit_admin"})
	now := time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC)
	env.verifier.SetNowFunc(func() time.Time { return now })

	token := env.signToken(t, map[string]any{
		"sub":      "user_123",
		"iss":      env.issuer,
		"exp":      now.Add(10 * time.Minute).Unix(),
		"email":    "alice@example.com",
		"org_role": "org:admin",
	})

	claims, errVerify := env.verifier.VerifyToken(context.Background(), token)
	if errVerify != nil {
		t.Fatalf("expected valid token, got error: %v", errVerify)
	}
	if claims.Subject != "user_123" || claims.Email != "alice@example.com" {
		t.Fatalf("unexpected claims: %+v", claims)
	}
	if !env.verifier.IsAdmin(claims) {
		t.Fatalf("expected org:admin to be treated as admin")
	}

	// Expired token must fail deterministically via controllable clock.
	env.verifier.SetNowFunc(func() time.Time { return now.Add(20 * time.Minute) })
	if _, errExp := env.verifier.VerifyToken(context.Background(), token); !errors.Is(errExp, ErrClerkUnverified) {
		t.Fatalf("expected expired token error, got: %v", errExp)
	}

	// Wrong issuer must fail.
	env.verifier.SetNowFunc(func() time.Time { return now })
	badIss := env.signToken(t, map[string]any{
		"sub": "user_123",
		"iss": "https://other.issuer",
		"exp": now.Add(10 * time.Minute).Unix(),
	})
	if _, errIss := env.verifier.VerifyToken(context.Background(), badIss); !errors.Is(errIss, ErrClerkUnverified) {
		t.Fatalf("expected issuer mismatch error, got: %v", errIss)
	}
}

func TestServiceUserKeysLimitsWorkspaceBypassAndSubscriptions(t *testing.T) {
	ctx := context.Background()
	store, errStore := NewBBoltStore(filepath.Join(t.TempDir(), "tenant.db"))
	if errStore != nil {
		t.Fatalf("open bbolt store: %v", errStore)
	}
	t.Cleanup(func() { _ = store.Close() })

	now := time.Date(2026, 12, 18, 10, 0, 0, 0, time.UTC)
	svc := NewService(store, nil, UserLimits{RequestsPerDay: 100}, DefaultPlanID)
	svc.SetNowFunc(func() time.Time { return now })
	if errSeed := svc.ensureDefaultPlan(ctx); errSeed != nil {
		t.Fatalf("seed default plan: %v", errSeed)
	}

	// Provision two users via Clerk claims and verify separate non-enforced subscriptions.
	alice, aliceSub, errAlice := svc.EnsureUserFromClerk(ctx, &ClerkClaims{Subject: "user_alice", Email: "alice@example.com"})
	if errAlice != nil {
		t.Fatalf("ensure alice: %v", errAlice)
	}
	bob, bobSub, errBob := svc.EnsureUserFromClerk(ctx, &ClerkClaims{Subject: "user_bob", Email: "bob@example.com"})
	if errBob != nil {
		t.Fatalf("ensure bob: %v", errBob)
	}
	if aliceSub.ID == bobSub.ID || aliceSub.UserID != alice.ID || bobSub.UserID != bob.ID {
		t.Fatalf("expected separate subscriptions per user: alice=%+v bob=%+v", aliceSub, bobSub)
	}
	if aliceSub.Enforced || bobSub.Enforced {
		t.Fatalf("expected subscriptions to be non-enforced by default")
	}

	// Configure a strict user-specific limit for Alice (2 requests/min, 500 tokens/day).
	if _, errLim := svc.UpdateUserLimits(ctx, alice.ID, &UserLimits{
		RequestsPerMinute: 2,
		TokensPerDay:      500,
	}); errLim != nil {
		t.Fatalf("update alice limits: %v", errLim)
	}

	// Create two sub API keys for Alice and verify both count toward Alice's user limits.
	keyA1, errK1 := svc.CreateUserAPIKey(ctx, alice.ID, "laptop", nil, nil)
	if errK1 != nil {
		t.Fatalf("create keyA1: %v", errK1)
	}
	keyA2, errK2 := svc.CreateUserAPIKey(ctx, alice.ID, "ci", nil, nil)
	if errK2 != nil {
		t.Fatalf("create keyA2: %v", errK2)
	}
	if !strings.HasPrefix(keyA1.Key, UserKeyPrefix) || keyA1.BypassUserLimits {
		t.Fatalf("unexpected user key properties: %+v", keyA1)
	}

	idA1, errAuth1 := svc.AuthenticateAPIKey(ctx, keyA1.Key)
	if errAuth1 != nil {
		t.Fatalf("authenticate keyA1: %v", errAuth1)
	}
	idA2, errAuth2 := svc.AuthenticateAPIKey(ctx, keyA2.Key)
	if errAuth2 != nil {
		t.Fatalf("authenticate keyA2: %v", errAuth2)
	}

	// First two requests across Alice's two sub keys succeed; third hits user RPM limit.
	if err := svc.CheckAndReserveRequest(ctx, idA1); err != nil {
		t.Fatalf("request 1 should succeed: %v", err)
	}
	if err := svc.CheckAndReserveRequest(ctx, idA2); err != nil {
		t.Fatalf("request 2 should succeed: %v", err)
	}
	var limitErr *LimitExceededError
	if err := svc.CheckAndReserveRequest(ctx, idA1); !errors.As(err, &limitErr) || limitErr.Metric != "requests_per_minute" {
		t.Fatalf("expected requests_per_minute limit exceeded, got: %v", err)
	}

	// Simulate UsagePlugin recording the 2 completed requests (plus 1 failed attempt that must NOT be counted).
	plugin := NewUsagePlugin(svc)
	plugin.HandleUsage(WithIdentity(ctx, idA1), coreusage.Record{
		Model:    "gpt-5",
		Provider: "openai",
		Failed:   true,
		Detail:   coreusage.Detail{InputTokens: 100, OutputTokens: 0, TotalTokens: 100},
	})
	plugin.HandleUsage(WithIdentity(ctx, idA1), coreusage.Record{
		Model:    "gpt-5",
		Provider: "openai",
		Detail:   coreusage.Detail{InputTokens: 50, OutputTokens: 50, TotalTokens: 100},
	})
	plugin.HandleUsage(WithIdentity(ctx, idA2), coreusage.Record{
		Model:    "gpt-5",
		Provider: "openai",
		Detail:   coreusage.Detail{InputTokens: 50, OutputTokens: 50, TotalTokens: 100},
	})

	// Workspace-level API key bypasses all user limits and never increments Alice's counters.
	wsKey, errWS := svc.CreateWorkspaceAPIKey(ctx, "admin_1", "internal-shared", nil)
	if errWS != nil {
		t.Fatalf("create workspace key: %v", errWS)
	}
	if !strings.HasPrefix(wsKey.Key, WorkspaceKeyPrefix) || !wsKey.BypassUserLimits {
		t.Fatalf("unexpected workspace key properties: %+v", wsKey)
	}
	idWS, errAuthWS := svc.AuthenticateAPIKey(ctx, wsKey.Key)
	if errAuthWS != nil {
		t.Fatalf("authenticate workspace key: %v", errAuthWS)
	}
	for i := 0; i < 5; i++ {
		if err := svc.CheckAndReserveRequest(ctx, idWS); err != nil {
			t.Fatalf("workspace key request %d should never be limited: %v", i, err)
		}
		plugin.HandleUsage(WithIdentity(ctx, idWS), coreusage.Record{
			Model:    "gpt-5",
			Provider: "openai",
			Detail:   coreusage.Detail{InputTokens: 10, OutputTokens: 10, TotalTokens: 20},
		})
	}
	aliceUsage, errAU := svc.GetUserUsageSummary(ctx, alice.ID)
	if errAU != nil {
		t.Fatalf("get alice usage: %v", errAU)
	}
	if aliceUsage.TotalRequests != 2 || aliceUsage.TotalTokens != 200 {
		t.Fatalf("expected alice requests=2 tokens=200 (failed attempt excluded), got %+v", aliceUsage)
	}
	wsUsage, errWSU := svc.GetWorkspaceUsageSummary(ctx)
	if errWSU != nil {
		t.Fatalf("get workspace usage: %v", errWSU)
	}
	if wsUsage.TotalRequests != 5 || wsUsage.TotalTokens != 100 {
		t.Fatalf("expected workspace requests=5 tokens=100, got %+v", wsUsage)
	}

	// Advance clock past 1 minute so RPM resets, then test token limit via UsagePlugin.
	now = now.Add(2 * time.Minute)
	plugin.HandleUsage(WithIdentity(ctx, idA1), coreusage.Record{
		Model:    "gpt-5",
		Provider: "openai",
		Detail:   coreusage.Detail{InputTokens: 200, OutputTokens: 150, TotalTokens: 350},
	})
	if err := svc.CheckAndReserveRequest(ctx, idA1); !errors.As(err, &limitErr) || limitErr.Metric != "tokens_per_day" {
		t.Fatalf("expected tokens_per_day limit exceeded, got: %v", err)
	}

	// Cross-user key revocation must be forbidden.
	if errRevoke := svc.RevokeUserAPIKey(ctx, bob.ID, keyA1.ID); !errors.Is(errRevoke, ErrForbidden) {
		t.Fatalf("expected ErrForbidden when bob revokes alice's key, got: %v", errRevoke)
	}
	// Owner revocation succeeds and invalidates the key.
	if errRevoke := svc.RevokeUserAPIKey(ctx, alice.ID, keyA1.ID); errRevoke != nil {
		t.Fatalf("expected alice to revoke own key: %v", errRevoke)
	}
	if _, errAuthRevoked := svc.AuthenticateAPIKey(ctx, keyA1.Key); !errors.Is(errAuthRevoked, ErrKeyRevoked) {
		t.Fatalf("expected ErrKeyRevoked, got: %v", errAuthRevoked)
	}

	// Verify separate subscription plan scaffolding: inactive when Enforced=false, active when Enforced=true.
	if _, errPlan := svc.UpsertPlan(ctx, &SubscriptionPlan{
		ID:     "pro",
		Name:   "Pro",
		Limits: UserLimits{RequestsPerMinute: 1},
		Active: true,
	}); errPlan != nil {
		t.Fatalf("upsert pro plan: %v", errPlan)
	}
	if _, errSub := svc.UpsertUserSubscription(ctx, &UserSubscription{
		UserID:   bob.ID,
		PlanID:   "pro",
		Status:   SubscriptionStatusActive,
		Enforced: false,
	}); errSub != nil {
		t.Fatalf("assign bob pro plan (non-enforced): %v", errSub)
	}
	bobEff, errBobEff := svc.ResolveEffectiveUserLimits(ctx, bob.ID)
	if errBobEff != nil {
		t.Fatalf("resolve bob limits: %v", errBobEff)
	}
	if bobEff.RequestsPerMinute != 0 || bobEff.RequestsPerDay != 100 {
		t.Fatalf("non-enforced subscription should not override default limits, got: %+v", bobEff)
	}
	if _, errSub := svc.UpsertUserSubscription(ctx, &UserSubscription{
		UserID:   bob.ID,
		PlanID:   "pro",
		Status:   SubscriptionStatusActive,
		Enforced: true,
	}); errSub != nil {
		t.Fatalf("enable enforcement for bob subscription: %v", errSub)
	}
	bobEffEnforced, errBobEff2 := svc.ResolveEffectiveUserLimits(ctx, bob.ID)
	if errBobEff2 != nil {
		t.Fatalf("resolve bob enforced limits: %v", errBobEff2)
	}
	if bobEffEnforced.RequestsPerMinute != 1 {
		t.Fatalf("enforced subscription should apply plan limits, got: %+v", bobEffEnforced)
	}
}
