package tenant

import (
	"context"
	"time"
)

// Store defines the persistence contract for multi-tenant users, API keys,
// usage accounting, and per-user subscriptions.
type Store interface {
	// Users
	UpsertUser(ctx context.Context, user *User) (*User, error)
	GetUser(ctx context.Context, userID string) (*User, error)
	ListUsers(ctx context.Context) ([]*User, error)
	UpdateUserLimits(ctx context.Context, userID string, limits *UserLimits) (*User, error)
	SetUserDisabled(ctx context.Context, userID string, disabled bool) (*User, error)

	// API Keys
	CreateAPIKey(ctx context.Context, key *APIKey) error
	GetAPIKeyByHash(ctx context.Context, keyHash string) (*APIKey, error)
	GetAPIKeyByID(ctx context.Context, keyID string) (*APIKey, error)
	ListAPIKeysByUser(ctx context.Context, userID string) ([]*APIKey, error)
	ListWorkspaceAPIKeys(ctx context.Context) ([]*APIKey, error)
	RevokeAPIKey(ctx context.Context, keyID string, revokedAt time.Time) error
	TouchAPIKeyLastUsed(ctx context.Context, keyID string, usedAt time.Time) error

	// Subscriptions & Plans
	UpsertPlan(ctx context.Context, plan *SubscriptionPlan) (*SubscriptionPlan, error)
	GetPlan(ctx context.Context, planID string) (*SubscriptionPlan, error)
	ListPlans(ctx context.Context) ([]*SubscriptionPlan, error)
	UpsertUserSubscription(ctx context.Context, sub *UserSubscription) (*UserSubscription, error)
	GetUserSubscription(ctx context.Context, userID string) (*UserSubscription, error)

	// Usage
	RecordUsage(ctx context.Context, event UsageEvent) error
	GetUserUsageSummary(ctx context.Context, userID string, now time.Time) (UsageSummary, error)
	GetAPIKeyUsageSummary(ctx context.Context, apiKeyID string, now time.Time) (UsageSummary, error)
	GetWorkspaceUsageSummary(ctx context.Context, now time.Time) (UsageSummary, error)

	Close() error
}

// accumulateSummary adds a usage event into the rolling UTC windows relative to now.
func accumulateSummary(summary *UsageSummary, ev UsageEvent, now time.Time) {
	if summary == nil {
		return
	}
	nowUTC := now.UTC()
	tsUTC := ev.Timestamp.UTC()

	summary.TotalRequests += ev.Requests
	summary.TotalTokens += ev.TotalTokens

	if tsUTC.Year() == nowUTC.Year() && tsUTC.Month() == nowUTC.Month() {
		summary.RequestsMonth += ev.Requests
		summary.TokensMonth += ev.TotalTokens
		if tsUTC.Day() == nowUTC.Day() {
			summary.RequestsDay += ev.Requests
			summary.TokensDay += ev.TotalTokens
		}
	}
	if !tsUTC.Before(nowUTC.Add(-time.Minute)) && !tsUTC.After(nowUTC.Add(time.Second)) {
		summary.RequestsMinute += ev.Requests
	}
}
