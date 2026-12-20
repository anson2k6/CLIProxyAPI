package config

import (
	"os"
	"strings"
)

// TenantConfig configures multi-tenant authentication (Clerk), user/workspace API keys,
// user-specific limits, and per-user subscription scaffolding.
type TenantConfig struct {
	// Enabled toggles the multi-tenant subsystem.
	// It is also implicitly enabled if CLERK_JWKS_URL, CLERK_ISSUER, or TENANT_ENABLED=true is set.
	Enabled bool `yaml:"enabled" json:"enabled"`

	// Clerk configures Clerk JWT verification and workspace admin role mapping.
	Clerk TenantClerkConfig `yaml:"clerk" json:"clerk"`

	// Storage configures where tenant users, API keys, usage, and subscriptions are persisted.
	Storage TenantStorageConfig `yaml:"storage" json:"storage"`

	// DefaultLimits defines fallback limits applied to users without explicit overrides.
	// Zero values mean unlimited.
	DefaultLimits TenantLimitsConfig `yaml:"default-limits" json:"default-limits"`

	// DefaultPlanID is the subscription plan automatically assigned to newly provisioned users.
	// Defaults to "free" when empty.
	DefaultPlanID string `yaml:"default-plan-id" json:"default-plan-id"`
}

// TenantClerkConfig holds Clerk JWT verification and admin role settings.
type TenantClerkConfig struct {
	// PublishableKey is the public Clerk publishable key (pk_test_... / pk_live_...)
	// used by the embedded /portal web UI. Falls back to CLERK_PUBLISHABLE_KEY.
	PublishableKey string `yaml:"publishable-key" json:"publishable-key"`

	// JWKSURL is the Clerk JWKS endpoint URL (e.g. https://<domain>/.well-known/jwks.json).
	// Falls back to CLERK_JWKS_URL or "<issuer>/.well-known/jwks.json".
	JWKSURL string `yaml:"jwks-url" json:"jwks-url"`

	// Issuer is the expected JWT "iss" claim (e.g. https://<domain>).
	// Falls back to CLERK_ISSUER.
	Issuer string `yaml:"issuer" json:"issuer"`

	// AuthorizedParties optionally restricts the JWT "azp" claim to allowed frontend origins.
	AuthorizedParties []string `yaml:"authorized-parties,omitempty" json:"authorized-parties,omitempty"`

	// AdminRoles lists Clerk "org_role" or "role" claim values granted workspace admin privileges.
	// Defaults to ["org:admin", "admin"] when empty.
	AdminRoles []string `yaml:"admin-roles,omitempty" json:"admin-roles,omitempty"`

	// AdminUserIDs lists explicit Clerk user IDs ("sub") granted workspace admin privileges.
	// Additional IDs may be supplied via comma-separated CLERK_ADMIN_USER_IDS.
	AdminUserIDs []string `yaml:"admin-user-ids,omitempty" json:"admin-user-ids,omitempty"`

	// AdminEmails lists explicit email addresses granted workspace admin privileges.
	// Additional emails may be supplied via comma-separated CLERK_ADMIN_EMAILS.
	AdminEmails []string `yaml:"admin-emails,omitempty" json:"admin-emails,omitempty"`

	// AllowedEmailDomains restricts Clerk portal and API access to users whose email
	// belongs to one of these domains (e.g. ["sudosapient.com"]). Empty means unrestricted.
	// Additional domains may be supplied via comma-separated CLERK_ALLOWED_EMAIL_DOMAINS.
	AllowedEmailDomains []string `yaml:"allowed-email-domains,omitempty" json:"allowed-email-domains,omitempty"`

	// SecretKey is an optional Clerk Backend API secret key (sk_test_... / sk_live_...)
	// used to fetch authoritative user emails when JWTs omit the email claim.
	// Falls back to CLERK_SECRET_KEY.
	SecretKey string `yaml:"secret-key,omitempty" json:"-"`
}

// TenantStorageConfig selects the persistence backend for multi-tenant data.
type TenantStorageConfig struct {
	// Driver selects "bbolt" (default) or "postgres".
	// When empty, "postgres" is auto-selected if PostgresDSN or TENANT_POSTGRES_DSN is set.
	Driver string `yaml:"driver" json:"driver"`

	// BBoltPath is the file path for the local bbolt database (defaults to "<auth-dir>/tenant.db").
	BBoltPath string `yaml:"bbolt-path" json:"bbolt-path"`

	// PostgresDSN is the PostgreSQL connection string (falls back to TENANT_POSTGRES_DSN).
	PostgresDSN string `yaml:"postgres-dsn" json:"-"`
}

// TenantLimitsConfig defines request and token quota limits. Zero means unlimited.
type TenantLimitsConfig struct {
	RequestsPerMinute int64 `yaml:"requests-per-minute" json:"requests-per-minute"`
	RequestsPerDay    int64 `yaml:"requests-per-day" json:"requests-per-day"`
	RequestsPerMonth  int64 `yaml:"requests-per-month" json:"requests-per-month"`
	TokensPerDay      int64 `yaml:"tokens-per-day" json:"tokens-per-day"`
	TokensPerMonth    int64 `yaml:"tokens-per-month" json:"tokens-per-month"`
}

// IsEnabled reports whether multi-tenant mode is enabled via config or environment variables.
func (c TenantConfig) IsEnabled() bool {
	if c.Enabled {
		return true
	}
	if strings.EqualFold(strings.TrimSpace(os.Getenv("TENANT_ENABLED")), "true") {
		return true
	}
	if strings.TrimSpace(c.Clerk.PublishableKey) != "" || strings.TrimSpace(c.Clerk.JWKSURL) != "" || strings.TrimSpace(c.Clerk.Issuer) != "" {
		return true
	}
	if strings.TrimSpace(os.Getenv("CLERK_PUBLISHABLE_KEY")) != "" || strings.TrimSpace(os.Getenv("CLERK_JWKS_URL")) != "" || strings.TrimSpace(os.Getenv("CLERK_ISSUER")) != "" {
		return true
	}
	return false
}
