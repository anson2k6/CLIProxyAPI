package tenant

import (
	"errors"
	"fmt"
	"time"
)

const (
	// AccessProviderID is the sdk/access provider identifier for tenant-managed API keys.
	AccessProviderID = "tenant-api-key"

	// UserKeyPrefix prefixes all user-scoped sub API keys.
	UserKeyPrefix = "sk-usr-"

	// WorkspaceKeyPrefix prefixes all workspace-scoped API keys that bypass user limits.
	WorkspaceKeyPrefix = "sk-ws-"

	// DefaultPlanID is the built-in default subscription plan ID assigned to new users.
	DefaultPlanID = "free"
)

// APIKeyScope distinguishes user-owned sub API keys from workspace-wide internal keys.
type APIKeyScope string

const (
	// APIKeyScopeUser ties the key to a specific user and enforces that user's limits.
	APIKeyScopeUser APIKeyScope = "user"

	// APIKeyScopeWorkspace creates a shared workspace-level key that bypasses user limits.
	APIKeyScopeWorkspace APIKeyScope = "workspace"
)

// SubscriptionStatus tracks the lifecycle state of a user's subscription.
type SubscriptionStatus string

const (
	SubscriptionStatusActive   SubscriptionStatus = "active"
	SubscriptionStatusInactive SubscriptionStatus = "inactive"
	SubscriptionStatusTrialing SubscriptionStatus = "trialing"
	SubscriptionStatusPastDue  SubscriptionStatus = "past_due"
	SubscriptionStatusCanceled SubscriptionStatus = "canceled"
)

var (
	ErrNotFound         = errors.New("tenant: not found")
	ErrKeyRevoked       = errors.New("tenant: api key revoked")
	ErrKeyExpired       = errors.New("tenant: api key expired")
	ErrKeyDisabled      = errors.New("tenant: api key disabled")
	ErrUserDisabled     = errors.New("tenant: user disabled")
	ErrForbidden        = errors.New("tenant: forbidden")
	ErrInvalidArgument  = errors.New("tenant: invalid argument")
	ErrClerkUnverified  = errors.New("tenant: clerk token verification failed")
	ErrClerkNotConfiged = errors.New("tenant: clerk authentication not configured")
)

// UserLimits defines request and token quotas. Zero values mean unlimited.
type UserLimits struct {
	RequestsPerMinute int64 `json:"requests_per_minute"`
	RequestsPerDay    int64 `json:"requests_per_day"`
	RequestsPerMonth  int64 `json:"requests_per_month"`
	TokensPerDay      int64 `json:"tokens_per_day"`
	TokensPerMonth    int64 `json:"tokens_per_month"`
}

// IsZero reports whether all limit fields are zero (unlimited).
func (l UserLimits) IsZero() bool {
	return l.RequestsPerMinute <= 0 &&
		l.RequestsPerDay <= 0 &&
		l.RequestsPerMonth <= 0 &&
		l.TokensPerDay <= 0 &&
		l.TokensPerMonth <= 0
}

// Validate rejects negative limit values.
func (l UserLimits) Validate() error {
	if l.RequestsPerMinute < 0 || l.RequestsPerDay < 0 || l.RequestsPerMonth < 0 || l.TokensPerDay < 0 || l.TokensPerMonth < 0 {
		return fmt.Errorf("%w: limits cannot be negative", ErrInvalidArgument)
	}
	return nil
}

// User represents a Clerk-authenticated tenant user.
type User struct {
	ID        string      `json:"id"`
	Email     string      `json:"email,omitempty"`
	Role      string      `json:"role,omitempty"`
	Limits    *UserLimits `json:"limits,omitempty"`
	Disabled  bool        `json:"disabled"`
	CreatedAt time.Time   `json:"created_at"`
	UpdatedAt time.Time   `json:"updated_at"`
}

// APIKey represents either a user's sub API key or a workspace-level API key.
// The plaintext secret is never stored; only KeyHash (SHA-256 hex) is persisted.
type APIKey struct {
	ID               string      `json:"id"`
	Name             string      `json:"name"`
	KeyPrefix        string      `json:"key_prefix"`
	KeyHash          string      `json:"-"`
	Scope            APIKeyScope `json:"scope"`
	UserID           string      `json:"user_id,omitempty"`
	CreatedBy        string      `json:"created_by,omitempty"`
	BypassUserLimits bool        `json:"bypass_user_limits"`
	Limits           *UserLimits `json:"limits,omitempty"`
	Disabled         bool        `json:"disabled"`
	ExpiresAt        *time.Time  `json:"expires_at,omitempty"`
	LastUsedAt       *time.Time  `json:"last_used_at,omitempty"`
	RevokedAt        *time.Time  `json:"revoked_at,omitempty"`
	CreatedAt        time.Time   `json:"created_at"`
}

// CreatedAPIKey wraps a newly created APIKey with its one-time plaintext secret.
type CreatedAPIKey struct {
	APIKey
	Key string `json:"key"`
}

// SubscriptionPlan defines a reusable subscription tier and its default limits.
type SubscriptionPlan struct {
	ID          string            `json:"id"`
	Name        string            `json:"name"`
	Description string            `json:"description,omitempty"`
	Limits      UserLimits        `json:"limits"`
	PriceCents  int64             `json:"price_cents"`
	Currency    string            `json:"currency,omitempty"`
	Interval    string            `json:"interval,omitempty"`
	Active      bool              `json:"active"`
	Metadata    map[string]string `json:"metadata,omitempty"`
	CreatedAt   time.Time         `json:"created_at"`
	UpdatedAt   time.Time         `json:"updated_at"`
}

// UserSubscription holds a user's individual subscription record.
// By default Enforced is false so per-user subscriptions are in place without
// gating requests until billing enforcement is explicitly turned on.
type UserSubscription struct {
	ID                     string             `json:"id"`
	UserID                 string             `json:"user_id"`
	PlanID                 string             `json:"plan_id"`
	Status                 SubscriptionStatus `json:"status"`
	ExternalProvider       string             `json:"external_provider,omitempty"`
	ExternalSubscriptionID string             `json:"external_subscription_id,omitempty"`
	ExternalCustomerID     string             `json:"external_customer_id,omitempty"`
	CurrentPeriodStart     *time.Time         `json:"current_period_start,omitempty"`
	CurrentPeriodEnd       *time.Time         `json:"current_period_end,omitempty"`
	CancelAtPeriodEnd      bool               `json:"cancel_at_period_end"`
	Enforced               bool               `json:"enforced"`
	Metadata               map[string]string  `json:"metadata,omitempty"`
	CreatedAt              time.Time          `json:"created_at"`
	UpdatedAt              time.Time          `json:"updated_at"`
}

// UsageEvent captures a single request or token accounting entry.
type UsageEvent struct {
	ID           string      `json:"id"`
	UserID       string      `json:"user_id,omitempty"`
	APIKeyID     string      `json:"api_key_id"`
	Scope        APIKeyScope `json:"scope"`
	Model        string      `json:"model,omitempty"`
	Provider     string      `json:"provider,omitempty"`
	Requests     int64       `json:"requests"`
	InputTokens  int64       `json:"input_tokens"`
	OutputTokens int64       `json:"output_tokens"`
	TotalTokens  int64       `json:"total_tokens"`
	Timestamp    time.Time   `json:"timestamp"`
}

// UsageSummary aggregates request and token usage across enforcement windows.
type UsageSummary struct {
	RequestsMinute int64 `json:"requests_minute"`
	RequestsDay    int64 `json:"requests_day"`
	RequestsMonth  int64 `json:"requests_month"`
	TokensDay      int64 `json:"tokens_day"`
	TokensMonth    int64 `json:"tokens_month"`
	TotalRequests  int64 `json:"total_requests"`
	TotalTokens    int64 `json:"total_tokens"`
}

// Identity describes the authenticated tenant principal for a proxy request.
type Identity struct {
	UserID       string
	APIKeyID     string
	KeyPrefix    string
	Scope        APIKeyScope
	BypassLimits bool
}

// LimitExceededError is returned when a user or sub API key exceeds its configured quota.
type LimitExceededError struct {
	Scope      string
	Metric     string
	Limit      int64
	Current    int64
	RetryAfter time.Duration
}

func (e *LimitExceededError) Error() string {
	if e == nil {
		return "rate limit exceeded"
	}
	return fmt.Sprintf("%s limit exceeded for %s (%d/%d)", e.Scope, e.Metric, e.Current, e.Limit)
}
