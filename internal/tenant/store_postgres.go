package tenant

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/MoeForge/moego/json"
	"github.com/google/uuid"
	_ "github.com/jackc/pgx/v5/stdlib"
)

// PostgresStore persists multi-tenant data in PostgreSQL using pgx/v5/stdlib.
type PostgresStore struct {
	db *sql.DB
}

// NewPostgresStore connects to PostgreSQL and ensures the multi-tenant schema exists.
func NewPostgresStore(ctx context.Context, dsn string) (*PostgresStore, error) {
	trimmed := strings.TrimSpace(dsn)
	if trimmed == "" {
		return nil, fmt.Errorf("%w: postgres dsn is required", ErrInvalidArgument)
	}
	db, errOpen := sql.Open("pgx", trimmed)
	if errOpen != nil {
		return nil, fmt.Errorf("tenant postgres: open: %w", errOpen)
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if errPing := db.PingContext(ctx); errPing != nil {
		_ = db.Close()
		return nil, fmt.Errorf("tenant postgres: ping: %w", errPing)
	}
	store := &PostgresStore{db: db}
	if errMigrate := store.ensureSchema(ctx); errMigrate != nil {
		_ = db.Close()
		return nil, fmt.Errorf("tenant postgres: migrate: %w", errMigrate)
	}
	return store, nil
}

// Close closes the PostgreSQL connection pool.
func (s *PostgresStore) Close() error {
	if s == nil || s.db == nil {
		return nil
	}
	return s.db.Close()
}

func (s *PostgresStore) ensureSchema(ctx context.Context) error {
	stmts := []string{
		`CREATE TABLE IF NOT EXISTS tenant_users (
			id TEXT PRIMARY KEY,
			email TEXT NOT NULL DEFAULT '',
			role TEXT NOT NULL DEFAULT '',
			limits_json JSONB,
			disabled BOOLEAN NOT NULL DEFAULT FALSE,
			created_at TIMESTAMPTZ NOT NULL,
			updated_at TIMESTAMPTZ NOT NULL
		)`,
		`CREATE TABLE IF NOT EXISTS tenant_api_keys (
			id TEXT PRIMARY KEY,
			name TEXT NOT NULL,
			key_prefix TEXT NOT NULL,
			key_hash TEXT NOT NULL UNIQUE,
			scope TEXT NOT NULL,
			user_id TEXT NOT NULL DEFAULT '',
			created_by TEXT NOT NULL DEFAULT '',
			bypass_user_limits BOOLEAN NOT NULL DEFAULT FALSE,
			limits_json JSONB,
			disabled BOOLEAN NOT NULL DEFAULT FALSE,
			expires_at TIMESTAMPTZ,
			last_used_at TIMESTAMPTZ,
			revoked_at TIMESTAMPTZ,
			created_at TIMESTAMPTZ NOT NULL
		)`,
		`CREATE INDEX IF NOT EXISTS idx_tenant_api_keys_user_id ON tenant_api_keys(user_id)`,
		`CREATE INDEX IF NOT EXISTS idx_tenant_api_keys_scope ON tenant_api_keys(scope)`,
		`CREATE TABLE IF NOT EXISTS tenant_plans (
			id TEXT PRIMARY KEY,
			name TEXT NOT NULL,
			description TEXT NOT NULL DEFAULT '',
			limits_json JSONB NOT NULL,
			price_cents BIGINT NOT NULL DEFAULT 0,
			currency TEXT NOT NULL DEFAULT '',
			interval TEXT NOT NULL DEFAULT '',
			active BOOLEAN NOT NULL DEFAULT TRUE,
			metadata_json JSONB,
			created_at TIMESTAMPTZ NOT NULL,
			updated_at TIMESTAMPTZ NOT NULL
		)`,
		`CREATE TABLE IF NOT EXISTS tenant_subscriptions (
			id TEXT PRIMARY KEY,
			user_id TEXT NOT NULL UNIQUE,
			plan_id TEXT NOT NULL,
			status TEXT NOT NULL,
			external_provider TEXT NOT NULL DEFAULT '',
			external_subscription_id TEXT NOT NULL DEFAULT '',
			external_customer_id TEXT NOT NULL DEFAULT '',
			current_period_start TIMESTAMPTZ,
			current_period_end TIMESTAMPTZ,
			cancel_at_period_end BOOLEAN NOT NULL DEFAULT FALSE,
			enforced BOOLEAN NOT NULL DEFAULT FALSE,
			metadata_json JSONB,
			created_at TIMESTAMPTZ NOT NULL,
			updated_at TIMESTAMPTZ NOT NULL
		)`,
		`CREATE TABLE IF NOT EXISTS tenant_usage_events (
			id TEXT PRIMARY KEY,
			user_id TEXT NOT NULL DEFAULT '',
			api_key_id TEXT NOT NULL,
			scope TEXT NOT NULL,
			model TEXT NOT NULL DEFAULT '',
			provider TEXT NOT NULL DEFAULT '',
			requests BIGINT NOT NULL DEFAULT 0,
			input_tokens BIGINT NOT NULL DEFAULT 0,
			output_tokens BIGINT NOT NULL DEFAULT 0,
			total_tokens BIGINT NOT NULL DEFAULT 0,
			recorded_at TIMESTAMPTZ NOT NULL
		)`,
		`CREATE INDEX IF NOT EXISTS idx_tenant_usage_user_time ON tenant_usage_events(user_id, recorded_at)`,
		`CREATE INDEX IF NOT EXISTS idx_tenant_usage_key_time ON tenant_usage_events(api_key_id, recorded_at)`,
		`CREATE INDEX IF NOT EXISTS idx_tenant_usage_scope_time ON tenant_usage_events(scope, recorded_at)`,
	}
	for _, stmt := range stmts {
		if _, errExec := s.db.ExecContext(ctx, stmt); errExec != nil {
			return errExec
		}
	}
	return nil
}

func (s *PostgresStore) UpsertUser(ctx context.Context, user *User) (*User, error) {
	if user == nil || strings.TrimSpace(user.ID) == "" {
		return nil, fmt.Errorf("%w: user id is required", ErrInvalidArgument)
	}
	var limitsRaw any
	if user.Limits != nil {
		b, errMarshal := json.Marshal(user.Limits)
		if errMarshal != nil {
			return nil, errMarshal
		}
		limitsRaw = string(b)
	}
	_, errExec := s.db.ExecContext(ctx, `
		INSERT INTO tenant_users (id, email, role, limits_json, disabled, created_at, updated_at)
		VALUES ($1, $2, $3, $4, $5, $6, $7)
		ON CONFLICT (id) DO UPDATE SET
			email = CASE WHEN EXCLUDED.email <> '' THEN EXCLUDED.email ELSE tenant_users.email END,
			role = CASE WHEN EXCLUDED.role <> '' THEN EXCLUDED.role ELSE tenant_users.role END,
			limits_json = COALESCE(EXCLUDED.limits_json, tenant_users.limits_json),
			updated_at = EXCLUDED.updated_at
	`, user.ID, user.Email, user.Role, limitsRaw, user.Disabled, user.CreatedAt.UTC(), user.UpdatedAt.UTC())
	if errExec != nil {
		return nil, errExec
	}
	return s.GetUser(ctx, user.ID)
}

func (s *PostgresStore) GetUser(ctx context.Context, userID string) (*User, error) {
	row := s.db.QueryRowContext(ctx, `
		SELECT id, email, role, limits_json, disabled, created_at, updated_at
		FROM tenant_users WHERE id = $1
	`, userID)
	var u User
	var limitsRaw []byte
	if errScan := row.Scan(&u.ID, &u.Email, &u.Role, &limitsRaw, &u.Disabled, &u.CreatedAt, &u.UpdatedAt); errScan != nil {
		if errors.Is(errScan, sql.ErrNoRows) {
			return nil, ErrNotFound
		}
		return nil, errScan
	}
	if len(limitsRaw) > 0 && string(limitsRaw) != "null" {
		var l UserLimits
		if errUnmarshal := json.Unmarshal(limitsRaw, &l); errUnmarshal != nil {
			return nil, errUnmarshal
		}
		u.Limits = &l
	}
	return &u, nil
}

func (s *PostgresStore) ListUsers(ctx context.Context) ([]*User, error) {
	rows, errQuery := s.db.QueryContext(ctx, `
		SELECT id, email, role, limits_json, disabled, created_at, updated_at
		FROM tenant_users ORDER BY created_at ASC
	`)
	if errQuery != nil {
		return nil, errQuery
	}
	defer func() { _ = rows.Close() }()
	var users []*User
	for rows.Next() {
		var u User
		var limitsRaw []byte
		if errScan := rows.Scan(&u.ID, &u.Email, &u.Role, &limitsRaw, &u.Disabled, &u.CreatedAt, &u.UpdatedAt); errScan != nil {
			return nil, errScan
		}
		if len(limitsRaw) > 0 && string(limitsRaw) != "null" {
			var l UserLimits
			if errUnmarshal := json.Unmarshal(limitsRaw, &l); errUnmarshal != nil {
				return nil, errUnmarshal
			}
			u.Limits = &l
		}
		users = append(users, &u)
	}
	return users, rows.Err()
}

func (s *PostgresStore) UpdateUserLimits(ctx context.Context, userID string, limits *UserLimits) (*User, error) {
	var limitsRaw any
	if limits != nil {
		b, errMarshal := json.Marshal(limits)
		if errMarshal != nil {
			return nil, errMarshal
		}
		limitsRaw = string(b)
	}
	res, errExec := s.db.ExecContext(ctx, `
		UPDATE tenant_users SET limits_json = $2, updated_at = $3 WHERE id = $1
	`, userID, limitsRaw, time.Now().UTC())
	if errExec != nil {
		return nil, errExec
	}
	if affected, _ := res.RowsAffected(); affected == 0 {
		return nil, ErrNotFound
	}
	return s.GetUser(ctx, userID)
}

func (s *PostgresStore) SetUserDisabled(ctx context.Context, userID string, disabled bool) (*User, error) {
	res, errExec := s.db.ExecContext(ctx, `
		UPDATE tenant_users SET disabled = $2, updated_at = $3 WHERE id = $1
	`, userID, disabled, time.Now().UTC())
	if errExec != nil {
		return nil, errExec
	}
	if affected, _ := res.RowsAffected(); affected == 0 {
		return nil, ErrNotFound
	}
	return s.GetUser(ctx, userID)
}

func (s *PostgresStore) CreateAPIKey(ctx context.Context, key *APIKey) error {
	if key == nil || strings.TrimSpace(key.ID) == "" || strings.TrimSpace(key.KeyHash) == "" {
		return fmt.Errorf("%w: api key id and hash are required", ErrInvalidArgument)
	}
	var limitsRaw any
	if key.Limits != nil {
		b, errMarshal := json.Marshal(key.Limits)
		if errMarshal != nil {
			return errMarshal
		}
		limitsRaw = string(b)
	}
	_, errExec := s.db.ExecContext(ctx, `
		INSERT INTO tenant_api_keys
			(id, name, key_prefix, key_hash, scope, user_id, created_by, bypass_user_limits, limits_json, disabled, expires_at, last_used_at, revoked_at, created_at)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14)
	`, key.ID, key.Name, key.KeyPrefix, key.KeyHash, string(key.Scope), key.UserID, key.CreatedBy,
		key.BypassUserLimits, limitsRaw, key.Disabled, key.ExpiresAt, key.LastUsedAt, key.RevokedAt, key.CreatedAt.UTC())
	return errExec
}

func scanAPIKey(scanner interface{ Scan(dest ...any) error }) (*APIKey, error) {
	var k APIKey
	var scope string
	var limitsRaw []byte
	var expiresAt, lastUsedAt, revokedAt sql.NullTime
	if errScan := scanner.Scan(
		&k.ID, &k.Name, &k.KeyPrefix, &k.KeyHash, &scope, &k.UserID, &k.CreatedBy,
		&k.BypassUserLimits, &limitsRaw, &k.Disabled, &expiresAt, &lastUsedAt, &revokedAt, &k.CreatedAt,
	); errScan != nil {
		return nil, errScan
	}
	k.Scope = APIKeyScope(scope)
	if len(limitsRaw) > 0 && string(limitsRaw) != "null" {
		var l UserLimits
		if errUnmarshal := json.Unmarshal(limitsRaw, &l); errUnmarshal != nil {
			return nil, errUnmarshal
		}
		k.Limits = &l
	}
	if expiresAt.Valid {
		t := expiresAt.Time.UTC()
		k.ExpiresAt = &t
	}
	if lastUsedAt.Valid {
		t := lastUsedAt.Time.UTC()
		k.LastUsedAt = &t
	}
	if revokedAt.Valid {
		t := revokedAt.Time.UTC()
		k.RevokedAt = &t
	}
	return &k, nil
}

const selectAPIKeyCols = `id, name, key_prefix, key_hash, scope, user_id, created_by, bypass_user_limits, limits_json, disabled, expires_at, last_used_at, revoked_at, created_at`

func (s *PostgresStore) GetAPIKeyByHash(ctx context.Context, keyHash string) (*APIKey, error) {
	row := s.db.QueryRowContext(ctx, `SELECT `+selectAPIKeyCols+` FROM tenant_api_keys WHERE key_hash = $1`, keyHash)
	k, err := scanAPIKey(row)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	return k, err
}

func (s *PostgresStore) GetAPIKeyByID(ctx context.Context, keyID string) (*APIKey, error) {
	row := s.db.QueryRowContext(ctx, `SELECT `+selectAPIKeyCols+` FROM tenant_api_keys WHERE id = $1`, keyID)
	k, err := scanAPIKey(row)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	return k, err
}

func (s *PostgresStore) ListAPIKeysByUser(ctx context.Context, userID string) ([]*APIKey, error) {
	rows, errQuery := s.db.QueryContext(ctx, `
		SELECT `+selectAPIKeyCols+` FROM tenant_api_keys
		WHERE scope = $1 AND user_id = $2 ORDER BY created_at ASC
	`, string(APIKeyScopeUser), userID)
	if errQuery != nil {
		return nil, errQuery
	}
	defer func() { _ = rows.Close() }()
	var keys []*APIKey
	for rows.Next() {
		k, errScan := scanAPIKey(rows)
		if errScan != nil {
			return nil, errScan
		}
		keys = append(keys, k)
	}
	return keys, rows.Err()
}

func (s *PostgresStore) ListWorkspaceAPIKeys(ctx context.Context) ([]*APIKey, error) {
	rows, errQuery := s.db.QueryContext(ctx, `
		SELECT `+selectAPIKeyCols+` FROM tenant_api_keys
		WHERE scope = $1 ORDER BY created_at ASC
	`, string(APIKeyScopeWorkspace))
	if errQuery != nil {
		return nil, errQuery
	}
	defer func() { _ = rows.Close() }()
	var keys []*APIKey
	for rows.Next() {
		k, errScan := scanAPIKey(rows)
		if errScan != nil {
			return nil, errScan
		}
		keys = append(keys, k)
	}
	return keys, rows.Err()
}

func (s *PostgresStore) RevokeAPIKey(ctx context.Context, keyID string, revokedAt time.Time) error {
	res, errExec := s.db.ExecContext(ctx, `
		UPDATE tenant_api_keys SET revoked_at = $2, disabled = TRUE WHERE id = $1
	`, keyID, revokedAt.UTC())
	if errExec != nil {
		return errExec
	}
	if affected, _ := res.RowsAffected(); affected == 0 {
		return ErrNotFound
	}
	return nil
}

func (s *PostgresStore) TouchAPIKeyLastUsed(ctx context.Context, keyID string, usedAt time.Time) error {
	_, errExec := s.db.ExecContext(ctx, `
		UPDATE tenant_api_keys SET last_used_at = $2 WHERE id = $1
	`, keyID, usedAt.UTC())
	return errExec
}

func (s *PostgresStore) UpsertPlan(ctx context.Context, plan *SubscriptionPlan) (*SubscriptionPlan, error) {
	if plan == nil || strings.TrimSpace(plan.ID) == "" {
		return nil, fmt.Errorf("%w: plan id is required", ErrInvalidArgument)
	}
	limitsRaw, errMarshal := json.Marshal(&plan.Limits)
	if errMarshal != nil {
		return nil, errMarshal
	}
	var metaRaw any
	if len(plan.Metadata) > 0 {
		b, errMeta := json.Marshal(plan.Metadata)
		if errMeta != nil {
			return nil, errMeta
		}
		metaRaw = string(b)
	}
	_, errExec := s.db.ExecContext(ctx, `
		INSERT INTO tenant_plans (id, name, description, limits_json, price_cents, currency, interval, active, metadata_json, created_at, updated_at)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11)
		ON CONFLICT (id) DO UPDATE SET
			name = EXCLUDED.name,
			description = EXCLUDED.description,
			limits_json = EXCLUDED.limits_json,
			price_cents = EXCLUDED.price_cents,
			currency = EXCLUDED.currency,
			interval = EXCLUDED.interval,
			active = EXCLUDED.active,
			metadata_json = EXCLUDED.metadata_json,
			updated_at = EXCLUDED.updated_at
	`, plan.ID, plan.Name, plan.Description, string(limitsRaw), plan.PriceCents, plan.Currency, plan.Interval, plan.Active, metaRaw, plan.CreatedAt.UTC(), plan.UpdatedAt.UTC())
	if errExec != nil {
		return nil, errExec
	}
	return s.GetPlan(ctx, plan.ID)
}

func (s *PostgresStore) GetPlan(ctx context.Context, planID string) (*SubscriptionPlan, error) {
	row := s.db.QueryRowContext(ctx, `
		SELECT id, name, description, limits_json, price_cents, currency, interval, active, metadata_json, created_at, updated_at
		FROM tenant_plans WHERE id = $1
	`, planID)
	var p SubscriptionPlan
	var limitsRaw, metaRaw []byte
	if errScan := row.Scan(&p.ID, &p.Name, &p.Description, &limitsRaw, &p.PriceCents, &p.Currency, &p.Interval, &p.Active, &metaRaw, &p.CreatedAt, &p.UpdatedAt); errScan != nil {
		if errors.Is(errScan, sql.ErrNoRows) {
			return nil, ErrNotFound
		}
		return nil, errScan
	}
	if len(limitsRaw) > 0 {
		if errUnmarshal := json.Unmarshal(limitsRaw, &p.Limits); errUnmarshal != nil {
			return nil, errUnmarshal
		}
	}
	if len(metaRaw) > 0 && string(metaRaw) != "null" {
		if errUnmarshal := json.Unmarshal(metaRaw, &p.Metadata); errUnmarshal != nil {
			return nil, errUnmarshal
		}
	}
	return &p, nil
}

func (s *PostgresStore) ListPlans(ctx context.Context) ([]*SubscriptionPlan, error) {
	rows, errQuery := s.db.QueryContext(ctx, `
		SELECT id, name, description, limits_json, price_cents, currency, interval, active, metadata_json, created_at, updated_at
		FROM tenant_plans ORDER BY id ASC
	`)
	if errQuery != nil {
		return nil, errQuery
	}
	defer func() { _ = rows.Close() }()
	var plans []*SubscriptionPlan
	for rows.Next() {
		var p SubscriptionPlan
		var limitsRaw, metaRaw []byte
		if errScan := rows.Scan(&p.ID, &p.Name, &p.Description, &limitsRaw, &p.PriceCents, &p.Currency, &p.Interval, &p.Active, &metaRaw, &p.CreatedAt, &p.UpdatedAt); errScan != nil {
			return nil, errScan
		}
		if len(limitsRaw) > 0 {
			if errUnmarshal := json.Unmarshal(limitsRaw, &p.Limits); errUnmarshal != nil {
				return nil, errUnmarshal
			}
		}
		if len(metaRaw) > 0 && string(metaRaw) != "null" {
			if errUnmarshal := json.Unmarshal(metaRaw, &p.Metadata); errUnmarshal != nil {
				return nil, errUnmarshal
			}
		}
		plans = append(plans, &p)
	}
	return plans, rows.Err()
}

func (s *PostgresStore) UpsertUserSubscription(ctx context.Context, sub *UserSubscription) (*UserSubscription, error) {
	if sub == nil || strings.TrimSpace(sub.UserID) == "" {
		return nil, fmt.Errorf("%w: subscription user_id is required", ErrInvalidArgument)
	}
	id := sub.ID
	if id == "" {
		id = "sub_" + uuid.NewString()
	}
	var metaRaw any
	if len(sub.Metadata) > 0 {
		b, errMeta := json.Marshal(sub.Metadata)
		if errMeta != nil {
			return nil, errMeta
		}
		metaRaw = string(b)
	}
	_, errExec := s.db.ExecContext(ctx, `
		INSERT INTO tenant_subscriptions
			(id, user_id, plan_id, status, external_provider, external_subscription_id, external_customer_id,
			 current_period_start, current_period_end, cancel_at_period_end, enforced, metadata_json, created_at, updated_at)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14)
		ON CONFLICT (user_id) DO UPDATE SET
			plan_id = EXCLUDED.plan_id,
			status = EXCLUDED.status,
			external_provider = EXCLUDED.external_provider,
			external_subscription_id = EXCLUDED.external_subscription_id,
			external_customer_id = EXCLUDED.external_customer_id,
			current_period_start = EXCLUDED.current_period_start,
			current_period_end = EXCLUDED.current_period_end,
			cancel_at_period_end = EXCLUDED.cancel_at_period_end,
			enforced = EXCLUDED.enforced,
			metadata_json = EXCLUDED.metadata_json,
			updated_at = EXCLUDED.updated_at
	`, id, sub.UserID, sub.PlanID, string(sub.Status), sub.ExternalProvider, sub.ExternalSubscriptionID,
		sub.ExternalCustomerID, sub.CurrentPeriodStart, sub.CurrentPeriodEnd, sub.CancelAtPeriodEnd,
		sub.Enforced, metaRaw, sub.CreatedAt.UTC(), sub.UpdatedAt.UTC())
	if errExec != nil {
		return nil, errExec
	}
	return s.GetUserSubscription(ctx, sub.UserID)
}

func (s *PostgresStore) GetUserSubscription(ctx context.Context, userID string) (*UserSubscription, error) {
	row := s.db.QueryRowContext(ctx, `
		SELECT id, user_id, plan_id, status, external_provider, external_subscription_id, external_customer_id,
		       current_period_start, current_period_end, cancel_at_period_end, enforced, metadata_json, created_at, updated_at
		FROM tenant_subscriptions WHERE user_id = $1
	`, userID)
	var sub UserSubscription
	var status string
	var periodStart, periodEnd sql.NullTime
	var metaRaw []byte
	if errScan := row.Scan(
		&sub.ID, &sub.UserID, &sub.PlanID, &status, &sub.ExternalProvider, &sub.ExternalSubscriptionID,
		&sub.ExternalCustomerID, &periodStart, &periodEnd, &sub.CancelAtPeriodEnd, &sub.Enforced,
		&metaRaw, &sub.CreatedAt, &sub.UpdatedAt,
	); errScan != nil {
		if errors.Is(errScan, sql.ErrNoRows) {
			return nil, ErrNotFound
		}
		return nil, errScan
	}
	sub.Status = SubscriptionStatus(status)
	if periodStart.Valid {
		t := periodStart.Time.UTC()
		sub.CurrentPeriodStart = &t
	}
	if periodEnd.Valid {
		t := periodEnd.Time.UTC()
		sub.CurrentPeriodEnd = &t
	}
	if len(metaRaw) > 0 && string(metaRaw) != "null" {
		if errUnmarshal := json.Unmarshal(metaRaw, &sub.Metadata); errUnmarshal != nil {
			return nil, errUnmarshal
		}
	}
	return &sub, nil
}

func (s *PostgresStore) RecordUsage(ctx context.Context, event UsageEvent) error {
	if event.ID == "" {
		event.ID = uuid.NewString()
	}
	ts := event.Timestamp
	if ts.IsZero() {
		ts = time.Now().UTC()
	} else {
		ts = ts.UTC()
	}
	_, errExec := s.db.ExecContext(ctx, `
		INSERT INTO tenant_usage_events
			(id, user_id, api_key_id, scope, model, provider, requests, input_tokens, output_tokens, total_tokens, recorded_at)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11)
	`, event.ID, event.UserID, event.APIKeyID, string(event.Scope), event.Model, event.Provider,
		event.Requests, event.InputTokens, event.OutputTokens, event.TotalTokens, ts)
	return errExec
}

func (s *PostgresStore) queryUsageSummary(ctx context.Context, whereClause string, args []any, now time.Time) (UsageSummary, error) {
	nowUTC := now.UTC()
	minStart := nowUTC.Add(-time.Minute)
	dayStart := time.Date(nowUTC.Year(), nowUTC.Month(), nowUTC.Day(), 0, 0, 0, 0, time.UTC)
	monthStart := time.Date(nowUTC.Year(), nowUTC.Month(), 1, 0, 0, 0, 0, time.UTC)

	fullArgs := append([]any{minStart, dayStart, monthStart}, args...)
	query := fmt.Sprintf(`
		SELECT
			COALESCE(SUM(CASE WHEN recorded_at >= $1 THEN requests ELSE 0 END), 0),
			COALESCE(SUM(CASE WHEN recorded_at >= $2 THEN requests ELSE 0 END), 0),
			COALESCE(SUM(CASE WHEN recorded_at >= $3 THEN requests ELSE 0 END), 0),
			COALESCE(SUM(CASE WHEN recorded_at >= $2 THEN total_tokens ELSE 0 END), 0),
			COALESCE(SUM(CASE WHEN recorded_at >= $3 THEN total_tokens ELSE 0 END), 0),
			COALESCE(SUM(requests), 0),
			COALESCE(SUM(total_tokens), 0)
		FROM tenant_usage_events
		WHERE %s
	`, whereClause)

	var summary UsageSummary
	errScan := s.db.QueryRowContext(ctx, query, fullArgs...).Scan(
		&summary.RequestsMinute,
		&summary.RequestsDay,
		&summary.RequestsMonth,
		&summary.TokensDay,
		&summary.TokensMonth,
		&summary.TotalRequests,
		&summary.TotalTokens,
	)
	return summary, errScan
}

func (s *PostgresStore) GetUserUsageSummary(ctx context.Context, userID string, now time.Time) (UsageSummary, error) {
	return s.queryUsageSummary(ctx, "scope = $4 AND user_id = $5", []any{string(APIKeyScopeUser), userID}, now)
}

func (s *PostgresStore) GetAPIKeyUsageSummary(ctx context.Context, apiKeyID string, now time.Time) (UsageSummary, error) {
	return s.queryUsageSummary(ctx, "api_key_id = $4", []any{apiKeyID}, now)
}

func (s *PostgresStore) GetWorkspaceUsageSummary(ctx context.Context, now time.Time) (UsageSummary, error) {
	return s.queryUsageSummary(ctx, "scope = $4", []any{string(APIKeyScopeWorkspace)}, now)
}
