package tenant

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/config"
)

// Service orchestrates Clerk authentication, user/workspace API keys,
// user-specific limit enforcement, usage attribution, and per-user subscriptions.
type Service struct {
	store               Store
	clerk               *ClerkVerifier
	clerkPublishableKey string
	defaultLimits       UserLimits
	defaultPlanID       string
	nowFunc             func() time.Time

	rpmMu     sync.Mutex
	rpmBursts map[string][]time.Time
}

// NewServiceFromConfig builds a Service from application configuration and environment overrides.
func NewServiceFromConfig(ctx context.Context, cfg *config.Config) (*Service, error) {
	if cfg == nil {
		return nil, fmt.Errorf("%w: config is required", ErrInvalidArgument)
	}
	tenantCfg := cfg.Tenant

	// Resolve Clerk configuration with env fallbacks.
	clerkCfg := tenantCfg.Clerk
	if strings.TrimSpace(clerkCfg.PublishableKey) == "" {
		clerkCfg.PublishableKey = strings.TrimSpace(os.Getenv("CLERK_PUBLISHABLE_KEY"))
	}
	if strings.TrimSpace(clerkCfg.JWKSURL) == "" {
		clerkCfg.JWKSURL = strings.TrimSpace(os.Getenv("CLERK_JWKS_URL"))
	}
	if strings.TrimSpace(clerkCfg.Issuer) == "" {
		clerkCfg.Issuer = strings.TrimSpace(os.Getenv("CLERK_ISSUER"))
	}
	if strings.TrimSpace(clerkCfg.SecretKey) == "" {
		clerkCfg.SecretKey = strings.TrimSpace(os.Getenv("CLERK_SECRET_KEY"))
	}
	if rawDomains := strings.TrimSpace(os.Getenv("CLERK_ALLOWED_EMAIL_DOMAINS")); rawDomains != "" {
		for _, part := range strings.Split(rawDomains, ",") {
			if trimmed := strings.TrimSpace(part); trimmed != "" {
				clerkCfg.AllowedEmailDomains = append(clerkCfg.AllowedEmailDomains, trimmed)
			}
		}
	}
	var envAdmins []string
	if rawAdmins := strings.TrimSpace(os.Getenv("CLERK_ADMIN_USER_IDS")); rawAdmins != "" {
		for _, part := range strings.Split(rawAdmins, ",") {
			if trimmed := strings.TrimSpace(part); trimmed != "" {
				envAdmins = append(envAdmins, trimmed)
			}
		}
	}
	if rawAdminEmails := strings.TrimSpace(os.Getenv("CLERK_ADMIN_EMAILS")); rawAdminEmails != "" {
		for _, part := range strings.Split(rawAdminEmails, ",") {
			if trimmed := strings.TrimSpace(part); trimmed != "" {
				clerkCfg.AdminEmails = append(clerkCfg.AdminEmails, trimmed)
			}
		}
	}
	clerkVerifier := NewClerkVerifier(clerkCfg, envAdmins, nil)

	// Resolve storage backend: Postgres if explicitly selected or DSN provided, else bbolt.
	driver := strings.ToLower(strings.TrimSpace(tenantCfg.Storage.Driver))
	pgDSN := strings.TrimSpace(tenantCfg.Storage.PostgresDSN)
	if pgDSN == "" {
		pgDSN = strings.TrimSpace(os.Getenv("TENANT_POSTGRES_DSN"))
	}
	if driver == "" {
		if pgDSN != "" {
			driver = "postgres"
		} else {
			driver = "bbolt"
		}
	}

	var store Store
	var errStore error
	switch driver {
	case "postgres":
		store, errStore = NewPostgresStore(ctx, pgDSN)
	case "bbolt":
		bboltPath := strings.TrimSpace(tenantCfg.Storage.BBoltPath)
		if bboltPath == "" {
			authDir := strings.TrimSpace(cfg.AuthDir)
			if authDir == "" {
				authDir = "auths"
			}
			bboltPath = filepath.Join(authDir, "tenant.db")
		}
		store, errStore = NewBBoltStore(bboltPath)
	default:
		return nil, fmt.Errorf("%w: unsupported tenant storage driver %q", ErrInvalidArgument, driver)
	}
	if errStore != nil {
		return nil, errStore
	}

	defaultLimits := UserLimits{
		RequestsPerMinute: envInt64OrDefault("TENANT_DEFAULT_RPM", tenantCfg.DefaultLimits.RequestsPerMinute),
		RequestsPerDay:    envInt64OrDefault("TENANT_DEFAULT_RPD", tenantCfg.DefaultLimits.RequestsPerDay),
		RequestsPerMonth:  envInt64OrDefault("TENANT_DEFAULT_RPMO", tenantCfg.DefaultLimits.RequestsPerMonth),
		TokensPerDay:      envInt64OrDefault("TENANT_DEFAULT_TPD", tenantCfg.DefaultLimits.TokensPerDay),
		TokensPerMonth:    envInt64OrDefault("TENANT_DEFAULT_TPMO", tenantCfg.DefaultLimits.TokensPerMonth),
	}
	defaultPlanID := strings.TrimSpace(tenantCfg.DefaultPlanID)
	if defaultPlanID == "" {
		defaultPlanID = DefaultPlanID
	}

	svc := NewService(store, clerkVerifier, defaultLimits, defaultPlanID)
	svc.SetClerkPublishableKey(clerkCfg.PublishableKey)
	if errSeed := svc.ensureDefaultPlan(ctx); errSeed != nil {
		_ = store.Close()
		return nil, errSeed
	}
	return svc, nil
}

// NewService constructs a Service with explicit dependencies (useful for testing).
func NewService(store Store, clerk *ClerkVerifier, defaultLimits UserLimits, defaultPlanID string) *Service {
	if strings.TrimSpace(defaultPlanID) == "" {
		defaultPlanID = DefaultPlanID
	}
	return &Service{
		store:         store,
		clerk:         clerk,
		defaultLimits: defaultLimits,
		defaultPlanID: defaultPlanID,
		nowFunc:       time.Now,
		rpmBursts:     make(map[string][]time.Time),
	}
}

// SetNowFunc overrides the service clock (used for deterministic unit tests).
func (s *Service) SetNowFunc(fn func() time.Time) {
	if s != nil && fn != nil {
		s.nowFunc = fn
		if s.clerk != nil {
			s.clerk.SetNowFunc(fn)
		}
	}
}

// Close releases underlying storage resources.
func (s *Service) Close() error {
	if s == nil || s.store == nil {
		return nil
	}
	return s.store.Close()
}

// Clerk returns the configured ClerkVerifier (may be nil if Clerk is not configured).
func (s *Service) Clerk() *ClerkVerifier {
	if s == nil {
		return nil
	}
	return s.clerk
}

// SetClerkPublishableKey sets the public Clerk publishable key exposed to the embedded /portal UI.
func (s *Service) SetClerkPublishableKey(key string) {
	if s != nil {
		s.clerkPublishableKey = strings.TrimSpace(key)
	}
}

// ClerkPublishableKey returns the public Clerk publishable key (pk_test_... / pk_live_...).
func (s *Service) ClerkPublishableKey() string {
	if s == nil {
		return ""
	}
	return s.clerkPublishableKey
}

func (s *Service) ensureDefaultPlan(ctx context.Context) error {
	if s == nil || s.store == nil {
		return nil
	}
	if _, err := s.store.GetPlan(ctx, s.defaultPlanID); err == nil {
		return nil
	} else if !errors.Is(err, ErrNotFound) {
		return err
	}
	now := s.nowFunc().UTC()
	_, errUpsert := s.store.UpsertPlan(ctx, &SubscriptionPlan{
		ID:          s.defaultPlanID,
		Name:        "Default",
		Description: "Default per-user subscription plan (scaffolded; not enforced until enabled).",
		Limits:      s.defaultLimits,
		PriceCents:  0,
		Currency:    "USD",
		Interval:    "month",
		Active:      true,
		CreatedAt:   now,
		UpdatedAt:   now,
	})
	return errUpsert
}

// EnsureUserFromClerk provisions or updates a user record from verified Clerk claims
// and ensures a per-user subscription record is in place (with Enforced=false by default).
func (s *Service) EnsureUserFromClerk(ctx context.Context, claims *ClerkClaims) (*User, *UserSubscription, error) {
	if claims == nil || strings.TrimSpace(claims.Subject) == "" {
		return nil, nil, fmt.Errorf("%w: clerk subject is required", ErrInvalidArgument)
	}
	now := s.nowFunc().UTC()
	role := strings.TrimSpace(claims.OrgRole)
	if role == "" {
		role = strings.TrimSpace(claims.Role)
	}
	user, errUpsert := s.store.UpsertUser(ctx, &User{
		ID:        claims.Subject,
		Email:     strings.TrimSpace(claims.Email),
		Role:      role,
		CreatedAt: now,
		UpdatedAt: now,
	})
	if errUpsert != nil {
		return nil, nil, errUpsert
	}
	sub, errSub := s.EnsureUserSubscription(ctx, user.ID)
	if errSub != nil {
		return user, nil, errSub
	}
	return user, sub, nil
}

// EnsureUserSubscription returns the user's subscription, creating a default non-enforced
// subscription record if one does not exist yet.
func (s *Service) EnsureUserSubscription(ctx context.Context, userID string) (*UserSubscription, error) {
	if strings.TrimSpace(userID) == "" {
		return nil, fmt.Errorf("%w: user id is required", ErrInvalidArgument)
	}
	sub, errGet := s.store.GetUserSubscription(ctx, userID)
	if errGet == nil {
		return sub, nil
	}
	if !errors.Is(errGet, ErrNotFound) {
		return nil, errGet
	}
	now := s.nowFunc().UTC()
	return s.store.UpsertUserSubscription(ctx, &UserSubscription{
		ID:        "sub_" + uuid.NewString(),
		UserID:    userID,
		PlanID:    s.defaultPlanID,
		Status:    SubscriptionStatusActive,
		Enforced:  false,
		CreatedAt: now,
		UpdatedAt: now,
	})
}

// UpdateUserEmail updates the stored email address for userID.
func (s *Service) UpdateUserEmail(ctx context.Context, userID, email string) (*User, error) {
	email = strings.TrimSpace(email)
	if strings.TrimSpace(userID) == "" || email == "" {
		return nil, fmt.Errorf("%w: user_id and email are required", ErrInvalidArgument)
	}
	now := s.nowFunc().UTC()
	return s.store.UpsertUser(ctx, &User{
		ID:        strings.TrimSpace(userID),
		Email:     email,
		CreatedAt: now,
		UpdatedAt: now,
	})
}

func envInt64OrDefault(envKey string, fallback int64) int64 {
	if fallback > 0 {
		return fallback
	}
	raw := strings.TrimSpace(os.Getenv(envKey))
	if raw == "" {
		return fallback
	}
	if parsed, errParse := strconv.ParseInt(raw, 10, 64); errParse == nil && parsed > 0 {
		return parsed
	}
	return fallback
}

// GetUser retrieves a user by ID.
func (s *Service) GetUser(ctx context.Context, userID string) (*User, error) {
	return s.store.GetUser(ctx, userID)
}

// ListUsers returns all provisioned users.
func (s *Service) ListUsers(ctx context.Context) ([]*User, error) {
	return s.store.ListUsers(ctx)
}

// UpdateUserLimits updates a user's explicit quota limits.
func (s *Service) UpdateUserLimits(ctx context.Context, userID string, limits *UserLimits) (*User, error) {
	if limits != nil {
		if errVal := limits.Validate(); errVal != nil {
			return nil, errVal
		}
	}
	return s.store.UpdateUserLimits(ctx, userID, limits)
}

// SetUserDisabled enables or disables a user account.
func (s *Service) SetUserDisabled(ctx context.Context, userID string, disabled bool) (*User, error) {
	return s.store.SetUserDisabled(ctx, userID, disabled)
}

// CreateUserAPIKey creates a new sub API key tied to userID.
func (s *Service) CreateUserAPIKey(ctx context.Context, userID, name string, limits *UserLimits, expiresAt *time.Time) (*CreatedAPIKey, error) {
	userID = strings.TrimSpace(userID)
	if userID == "" {
		return nil, fmt.Errorf("%w: user id is required", ErrInvalidArgument)
	}
	if limits != nil {
		if errVal := limits.Validate(); errVal != nil {
			return nil, errVal
		}
	}
	// Ensure user exists.
	if _, errGet := s.store.GetUser(ctx, userID); errors.Is(errGet, ErrNotFound) {
		now := s.nowFunc().UTC()
		if _, errUpsert := s.store.UpsertUser(ctx, &User{ID: userID, CreatedAt: now, UpdatedAt: now}); errUpsert != nil {
			return nil, errUpsert
		}
		if _, errSub := s.EnsureUserSubscription(ctx, userID); errSub != nil {
			return nil, errSub
		}
	} else if errGet != nil {
		return nil, errGet
	}

	return s.createAPIKey(ctx, APIKeyScopeUser, userID, userID, name, false, limits, expiresAt)
}

// ImportUserAPIKey binds an existing raw API key secret to userID so requests using it
// are attributed to that user and enforced against their limits.
func (s *Service) ImportUserAPIKey(ctx context.Context, userID, createdBy, name, rawSecret string, limits *UserLimits, expiresAt *time.Time) (*APIKey, error) {
	userID = strings.TrimSpace(userID)
	rawSecret = strings.TrimSpace(rawSecret)
	if userID == "" || rawSecret == "" {
		return nil, fmt.Errorf("%w: user_id and key are required", ErrInvalidArgument)
	}
	if limits != nil {
		if errVal := limits.Validate(); errVal != nil {
			return nil, errVal
		}
	}
	if _, errGet := s.store.GetUser(ctx, userID); errors.Is(errGet, ErrNotFound) {
		now := s.nowFunc().UTC()
		if _, errUpsert := s.store.UpsertUser(ctx, &User{ID: userID, CreatedAt: now, UpdatedAt: now}); errUpsert != nil {
			return nil, errUpsert
		}
		if _, errSub := s.EnsureUserSubscription(ctx, userID); errSub != nil {
			return nil, errSub
		}
	} else if errGet != nil {
		return nil, errGet
	}

	hash := HashAPIKey(rawSecret)
	if existing, errExisting := s.store.GetAPIKeyByHash(ctx, hash); errExisting == nil && existing != nil {
		return existing, nil
	}

	name = strings.TrimSpace(name)
	if name == "" {
		name = "imported"
	}
	now := s.nowFunc().UTC()
	var expCopy *time.Time
	if expiresAt != nil {
		t := expiresAt.UTC()
		expCopy = &t
	}
	var limitsCopy *UserLimits
	if limits != nil {
		c := *limits
		limitsCopy = &c
	}
	key := &APIKey{
		ID:               "key_" + uuid.NewString(),
		Name:             name,
		KeyPrefix:        maskKeyPrefix(rawSecret),
		KeyHash:          hash,
		Scope:            APIKeyScopeUser,
		UserID:           userID,
		CreatedBy:        strings.TrimSpace(createdBy),
		BypassUserLimits: false,
		Limits:           limitsCopy,
		ExpiresAt:        expCopy,
		CreatedAt:        now,
	}
	if errCreate := s.store.CreateAPIKey(ctx, key); errCreate != nil {
		return nil, errCreate
	}
	return key, nil
}

// CreateWorkspaceAPIKey creates a shared workspace-level API key that does not count
// against any user's limits (BypassUserLimits is always true).
func (s *Service) CreateWorkspaceAPIKey(ctx context.Context, createdBy, name string, expiresAt *time.Time) (*CreatedAPIKey, error) {
	return s.createAPIKey(ctx, APIKeyScopeWorkspace, "", strings.TrimSpace(createdBy), name, true, nil, expiresAt)
}

func (s *Service) createAPIKey(
	ctx context.Context,
	scope APIKeyScope,
	userID string,
	createdBy string,
	name string,
	bypassUserLimits bool,
	limits *UserLimits,
	expiresAt *time.Time,
) (*CreatedAPIKey, error) {
	name = strings.TrimSpace(name)
	if name == "" {
		name = "default"
	}
	prefix := UserKeyPrefix
	if scope == APIKeyScopeWorkspace {
		prefix = WorkspaceKeyPrefix
	}
	rawSecret, errGen := generateAPIKey(prefix)
	if errGen != nil {
		return nil, errGen
	}
	now := s.nowFunc().UTC()
	var expCopy *time.Time
	if expiresAt != nil {
		t := expiresAt.UTC()
		expCopy = &t
	}
	var limitsCopy *UserLimits
	if limits != nil {
		c := *limits
		limitsCopy = &c
	}

	key := &APIKey{
		ID:               "key_" + uuid.NewString(),
		Name:             name,
		KeyPrefix:        maskKeyPrefix(rawSecret),
		KeyHash:          HashAPIKey(rawSecret),
		Scope:            scope,
		UserID:           userID,
		CreatedBy:        createdBy,
		BypassUserLimits: bypassUserLimits,
		Limits:           limitsCopy,
		ExpiresAt:        expCopy,
		CreatedAt:        now,
	}
	if errCreate := s.store.CreateAPIKey(ctx, key); errCreate != nil {
		return nil, errCreate
	}
	return &CreatedAPIKey{
		APIKey: *key,
		Key:    rawSecret,
	}, nil
}

// ListUserAPIKeys lists all sub API keys owned by userID.
func (s *Service) ListUserAPIKeys(ctx context.Context, userID string) ([]*APIKey, error) {
	return s.store.ListAPIKeysByUser(ctx, userID)
}

// ListWorkspaceAPIKeys lists all workspace-level API keys.
func (s *Service) ListWorkspaceAPIKeys(ctx context.Context) ([]*APIKey, error) {
	return s.store.ListWorkspaceAPIKeys(ctx)
}

// RevokeUserAPIKey revokes a sub API key only if it belongs to userID.
func (s *Service) RevokeUserAPIKey(ctx context.Context, userID, keyID string) error {
	key, errGet := s.store.GetAPIKeyByID(ctx, keyID)
	if errGet != nil {
		return errGet
	}
	if key.Scope != APIKeyScopeUser || key.UserID != userID {
		return ErrForbidden
	}
	return s.store.RevokeAPIKey(ctx, keyID, s.nowFunc().UTC())
}

// RevokeWorkspaceAPIKey revokes a workspace-level API key.
func (s *Service) RevokeWorkspaceAPIKey(ctx context.Context, keyID string) error {
	key, errGet := s.store.GetAPIKeyByID(ctx, keyID)
	if errGet != nil {
		return errGet
	}
	if key.Scope != APIKeyScopeWorkspace {
		return ErrForbidden
	}
	return s.store.RevokeAPIKey(ctx, keyID, s.nowFunc().UTC())
}

// AuthenticateAPIKey validates a raw API key and returns the resolved tenant Identity.
func (s *Service) AuthenticateAPIKey(ctx context.Context, rawKey string) (*Identity, error) {
	if s == nil || s.store == nil {
		return nil, ErrNotFound
	}
	key, errGet := s.store.GetAPIKeyByHash(ctx, HashAPIKey(rawKey))
	if errGet != nil {
		return nil, errGet
	}
	now := s.nowFunc().UTC()
	if key.RevokedAt != nil {
		return nil, ErrKeyRevoked
	}
	if key.Disabled {
		return nil, ErrKeyDisabled
	}
	if key.ExpiresAt != nil && now.After(*key.ExpiresAt) {
		return nil, ErrKeyExpired
	}
	if key.Scope == APIKeyScopeUser && key.UserID != "" {
		user, errUser := s.store.GetUser(ctx, key.UserID)
		if errUser == nil && user.Disabled {
			return nil, ErrUserDisabled
		}
	}
	_ = s.store.TouchAPIKeyLastUsed(ctx, key.ID, now)

	return &Identity{
		UserID:       key.UserID,
		APIKeyID:     key.ID,
		KeyPrefix:    key.KeyPrefix,
		Scope:        key.Scope,
		BypassLimits: key.BypassUserLimits || key.Scope == APIKeyScopeWorkspace,
	}, nil
}

// ResolveEffectiveUserLimits returns the active limits for userID:
//  1. Explicit per-user limits (if configured)
//  2. Enforced subscription plan limits (only when subscription.Enforced == true)
//  3. Default workspace user limits
func (s *Service) ResolveEffectiveUserLimits(ctx context.Context, userID string) (UserLimits, error) {
	user, errUser := s.store.GetUser(ctx, userID)
	if errUser != nil && !errors.Is(errUser, ErrNotFound) {
		return UserLimits{}, errUser
	}
	if user != nil && user.Limits != nil {
		return *user.Limits, nil
	}
	if sub, errSub := s.store.GetUserSubscription(ctx, userID); errSub == nil && sub != nil && sub.Enforced {
		if plan, errPlan := s.store.GetPlan(ctx, sub.PlanID); errPlan == nil && plan != nil {
			return plan.Limits, nil
		}
	}
	return s.defaultLimits, nil
}

// CheckAndReserveRequest verifies that the caller has not exceeded their user-specific
// or sub-key limits before forwarding an inference request.
// Workspace-level API keys (BypassLimits=true) always bypass user limit checks.
// Persistent usage (requests + exact model/provider/tokens) is recorded by UsagePlugin
// upon successful upstream completion so failed upstream attempts never burn user quotas;
// an in-memory 1-minute sliding window prevents concurrent bursts from exceeding RPM.
func (s *Service) CheckAndReserveRequest(ctx context.Context, identity *Identity) error {
	if s == nil || s.store == nil || identity == nil {
		return nil
	}
	if identity.BypassLimits || identity.Scope == APIKeyScopeWorkspace {
		return nil
	}
	now := s.nowFunc().UTC()

	// Enforce user-specific limits.
	userLimits, errLimits := s.ResolveEffectiveUserLimits(ctx, identity.UserID)
	if errLimits != nil {
		return errLimits
	}
	if !userLimits.IsZero() {
		summary, errSummary := s.store.GetUserUsageSummary(ctx, identity.UserID, now)
		if errSummary != nil {
			return errSummary
		}
		if burst := s.countRecentBursts("user:"+identity.UserID, now); burst > summary.RequestsMinute {
			summary.RequestsMinute = burst
		}
		if errExceeded := checkLimits("user", userLimits, summary); errExceeded != nil {
			return errExceeded
		}
	}

	// Enforce optional per-sub-key limits if set.
	if key, errKey := s.store.GetAPIKeyByID(ctx, identity.APIKeyID); errKey == nil && key != nil && key.Limits != nil && !key.Limits.IsZero() {
		keySummary, errKeySummary := s.store.GetAPIKeyUsageSummary(ctx, identity.APIKeyID, now)
		if errKeySummary != nil {
			return errKeySummary
		}
		if burst := s.countRecentBursts("key:"+identity.APIKeyID, now); burst > keySummary.RequestsMinute {
			keySummary.RequestsMinute = burst
		}
		if errExceeded := checkLimits("api_key", *key.Limits, keySummary); errExceeded != nil {
			return errExceeded
		}
	}

	s.recordBurst("user:"+identity.UserID, now)
	s.recordBurst("key:"+identity.APIKeyID, now)
	return nil
}

func (s *Service) countRecentBursts(bucket string, now time.Time) int64 {
	s.rpmMu.Lock()
	defer s.rpmMu.Unlock()
	if s.rpmBursts == nil {
		return 0
	}
	cutoff := now.Add(-time.Minute)
	entries := s.rpmBursts[bucket]
	kept := entries[:0]
	for _, ts := range entries {
		if !ts.Before(cutoff) && !ts.After(now.Add(time.Second)) {
			kept = append(kept, ts)
		}
	}
	if len(kept) == 0 {
		delete(s.rpmBursts, bucket)
		return 0
	}
	s.rpmBursts[bucket] = kept
	return int64(len(kept))
}

func (s *Service) recordBurst(bucket string, now time.Time) {
	s.rpmMu.Lock()
	defer s.rpmMu.Unlock()
	if s.rpmBursts == nil {
		s.rpmBursts = make(map[string][]time.Time)
	}
	cutoff := now.Add(-time.Minute)
	entries := s.rpmBursts[bucket]
	kept := entries[:0]
	for _, ts := range entries {
		if !ts.Before(cutoff) && !ts.After(now.Add(time.Second)) {
			kept = append(kept, ts)
		}
	}
	s.rpmBursts[bucket] = append(kept, now)
}

// RecordCompletedUsage records a single authoritative usage event (1 request + exact
// model, provider, and token counts) for a completed upstream LLM call.
func (s *Service) RecordCompletedUsage(ctx context.Context, identity *Identity, model, provider string, inputTokens, outputTokens, totalTokens int64) error {
	if s == nil || s.store == nil || identity == nil {
		return nil
	}
	if totalTokens <= 0 && (inputTokens > 0 || outputTokens > 0) {
		totalTokens = inputTokens + outputTokens
	}
	scope := identity.Scope
	userID := identity.UserID
	if identity.BypassLimits || scope == APIKeyScopeWorkspace {
		scope = APIKeyScopeWorkspace
		userID = ""
	}
	return s.store.RecordUsage(ctx, UsageEvent{
		UserID:       userID,
		APIKeyID:     identity.APIKeyID,
		Scope:        scope,
		Model:        model,
		Provider:     provider,
		Requests:     1,
		InputTokens:  inputTokens,
		OutputTokens: outputTokens,
		TotalTokens:  totalTokens,
		Timestamp:    s.nowFunc().UTC(),
	})
}

// RecordTokenUsage is retained as an alias for RecordCompletedUsage.
func (s *Service) RecordTokenUsage(ctx context.Context, identity *Identity, model, provider string, inputTokens, outputTokens, totalTokens int64) error {
	return s.RecordCompletedUsage(ctx, identity, model, provider, inputTokens, outputTokens, totalTokens)
}

func checkLimits(scope string, limits UserLimits, usage UsageSummary) error {
	if limits.RequestsPerMinute > 0 && usage.RequestsMinute >= limits.RequestsPerMinute {
		return &LimitExceededError{
			Scope:      scope,
			Metric:     "requests_per_minute",
			Limit:      limits.RequestsPerMinute,
			Current:    usage.RequestsMinute,
			RetryAfter: time.Minute,
		}
	}
	if limits.RequestsPerDay > 0 && usage.RequestsDay >= limits.RequestsPerDay {
		return &LimitExceededError{
			Scope:      scope,
			Metric:     "requests_per_day",
			Limit:      limits.RequestsPerDay,
			Current:    usage.RequestsDay,
			RetryAfter: time.Hour,
		}
	}
	if limits.RequestsPerMonth > 0 && usage.RequestsMonth >= limits.RequestsPerMonth {
		return &LimitExceededError{
			Scope:      scope,
			Metric:     "requests_per_month",
			Limit:      limits.RequestsPerMonth,
			Current:    usage.RequestsMonth,
			RetryAfter: 24 * time.Hour,
		}
	}
	if limits.TokensPerDay > 0 && usage.TokensDay >= limits.TokensPerDay {
		return &LimitExceededError{
			Scope:      scope,
			Metric:     "tokens_per_day",
			Limit:      limits.TokensPerDay,
			Current:    usage.TokensDay,
			RetryAfter: time.Hour,
		}
	}
	if limits.TokensPerMonth > 0 && usage.TokensMonth >= limits.TokensPerMonth {
		return &LimitExceededError{
			Scope:      scope,
			Metric:     "tokens_per_month",
			Limit:      limits.TokensPerMonth,
			Current:    usage.TokensMonth,
			RetryAfter: 24 * time.Hour,
		}
	}
	return nil
}

// GetUserUsageSummary returns rolling usage counters for userID.
func (s *Service) GetUserUsageSummary(ctx context.Context, userID string) (UsageSummary, error) {
	return s.store.GetUserUsageSummary(ctx, userID, s.nowFunc().UTC())
}

// GetAPIKeyUsageSummary returns rolling usage counters for a specific API key.
func (s *Service) GetAPIKeyUsageSummary(ctx context.Context, apiKeyID string) (UsageSummary, error) {
	return s.store.GetAPIKeyUsageSummary(ctx, apiKeyID, s.nowFunc().UTC())
}

// GetWorkspaceUsageSummary returns rolling usage counters for all workspace-level API keys.
func (s *Service) GetWorkspaceUsageSummary(ctx context.Context) (UsageSummary, error) {
	return s.store.GetWorkspaceUsageSummary(ctx, s.nowFunc().UTC())
}

// UpsertPlan creates or updates a subscription plan.
func (s *Service) UpsertPlan(ctx context.Context, plan *SubscriptionPlan) (*SubscriptionPlan, error) {
	if plan == nil {
		return nil, fmt.Errorf("%w: plan is required", ErrInvalidArgument)
	}
	if errVal := plan.Limits.Validate(); errVal != nil {
		return nil, errVal
	}
	now := s.nowFunc().UTC()
	if plan.CreatedAt.IsZero() {
		plan.CreatedAt = now
	}
	plan.UpdatedAt = now
	return s.store.UpsertPlan(ctx, plan)
}

// ListPlans returns all subscription plans.
func (s *Service) ListPlans(ctx context.Context) ([]*SubscriptionPlan, error) {
	return s.store.ListPlans(ctx)
}

// GetPlan retrieves a subscription plan by ID.
func (s *Service) GetPlan(ctx context.Context, planID string) (*SubscriptionPlan, error) {
	return s.store.GetPlan(ctx, planID)
}

// UpsertUserSubscription creates or updates an individual user's subscription record.
func (s *Service) UpsertUserSubscription(ctx context.Context, sub *UserSubscription) (*UserSubscription, error) {
	if sub == nil || strings.TrimSpace(sub.UserID) == "" {
		return nil, fmt.Errorf("%w: subscription user_id is required", ErrInvalidArgument)
	}
	now := s.nowFunc().UTC()
	if sub.PlanID == "" {
		sub.PlanID = s.defaultPlanID
	}
	if sub.Status == "" {
		sub.Status = SubscriptionStatusActive
	}
	if sub.CreatedAt.IsZero() {
		sub.CreatedAt = now
	}
	sub.UpdatedAt = now
	return s.store.UpsertUserSubscription(ctx, sub)
}

// HashAPIKey returns the SHA-256 hex digest of a raw API key.
func HashAPIKey(rawKey string) string {
	sum := sha256.Sum256([]byte(strings.TrimSpace(rawKey)))
	return hex.EncodeToString(sum[:])
}

func generateAPIKey(prefix string) (string, error) {
	buf := make([]byte, 24)
	if _, errRand := rand.Read(buf); errRand != nil {
		return "", fmt.Errorf("generate api key randomness: %w", errRand)
	}
	return prefix + hex.EncodeToString(buf), nil
}

func maskKeyPrefix(rawKey string) string {
	if len(rawKey) <= 14 {
		return rawKey
	}
	return rawKey[:14] + "..."
}
