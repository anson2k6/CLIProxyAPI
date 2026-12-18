package tenant

import (
	"context"
	"errors"
	"net/http"
	"strconv"
	"strings"

	sdkaccess "github.com/router-for-me/CLIProxyAPI/v8/sdk/access"
)

type identityContextKey struct{}

// WithIdentity attaches a resolved tenant Identity to ctx.
func WithIdentity(ctx context.Context, identity *Identity) context.Context {
	if ctx == nil {
		ctx = context.Background()
	}
	if identity == nil {
		return ctx
	}
	copied := *identity
	return context.WithValue(ctx, identityContextKey{}, &copied)
}

// IdentityFromContext retrieves a tenant Identity from ctx, or nil if absent.
func IdentityFromContext(ctx context.Context) *Identity {
	if ctx == nil {
		return nil
	}
	if id, ok := ctx.Value(identityContextKey{}).(*Identity); ok && id != nil {
		copied := *id
		return &copied
	}
	return nil
}

// IdentityFromAccessResult reconstructs a tenant Identity from an sdkaccess.Result
// produced by the tenant access provider. Returns nil for non-tenant providers.
func IdentityFromAccessResult(res *sdkaccess.Result) *Identity {
	if res == nil || res.Provider != AccessProviderID || len(res.Metadata) == 0 {
		return nil
	}
	bypass, _ := strconv.ParseBool(res.Metadata["bypass_limits"])
	return &Identity{
		UserID:       res.Metadata["user_id"],
		APIKeyID:     res.Metadata["api_key_id"],
		KeyPrefix:    res.Metadata["key_prefix"],
		Scope:        APIKeyScope(res.Metadata["scope"]),
		BypassLimits: bypass,
	}
}

// AccessProvider implements sdk/access.Provider for user sub API keys and workspace API keys.
type AccessProvider struct {
	service *Service
}

// NewAccessProvider constructs an sdk/access.Provider backed by service.
func NewAccessProvider(service *Service) *AccessProvider {
	return &AccessProvider{service: service}
}

// Identifier returns the unique provider identifier registered with sdk/access.
func (p *AccessProvider) Identifier() string {
	return AccessProviderID
}

// Authenticate validates incoming proxy API keys against the tenant key store.
func (p *AccessProvider) Authenticate(ctx context.Context, r *http.Request) (*sdkaccess.Result, *sdkaccess.AuthError) {
	if p == nil || p.service == nil || r == nil {
		return nil, sdkaccess.NewNotHandledError()
	}

	authHeader := r.Header.Get("Authorization")
	authHeaderGoogle := r.Header.Get("X-Goog-Api-Key")
	authHeaderAnthropic := r.Header.Get("X-Api-Key")
	queryKey := ""
	queryAuthToken := ""
	if r.URL != nil {
		queryKey = r.URL.Query().Get("key")
		queryAuthToken = r.URL.Query().Get("auth_token")
	}
	if authHeader == "" && authHeaderGoogle == "" && authHeaderAnthropic == "" && queryKey == "" && queryAuthToken == "" {
		return nil, sdkaccess.NewNoCredentialsError()
	}

	candidates := []struct {
		value  string
		source string
	}{
		{extractBearerToken(authHeader), "authorization"},
		{strings.TrimSpace(authHeaderGoogle), "x-goog-api-key"},
		{strings.TrimSpace(authHeaderAnthropic), "x-api-key"},
		{strings.TrimSpace(queryKey), "query-key"},
		{strings.TrimSpace(queryAuthToken), "query-auth-token"},
	}

	sawTenantPrefixed := false
	for _, candidate := range candidates {
		if candidate.value == "" {
			continue
		}
		if strings.HasPrefix(candidate.value, UserKeyPrefix) || strings.HasPrefix(candidate.value, WorkspaceKeyPrefix) {
			sawTenantPrefixed = true
		}
		identity, errAuth := p.service.AuthenticateAPIKey(ctx, candidate.value)
		if errAuth == nil && identity != nil {
			return &sdkaccess.Result{
				Provider:  AccessProviderID,
				Principal: identity.APIKeyID,
				Metadata: map[string]string{
					"source":        candidate.source,
					"user_id":       identity.UserID,
					"api_key_id":    identity.APIKeyID,
					"key_prefix":    identity.KeyPrefix,
					"scope":         string(identity.Scope),
					"bypass_limits": strconv.FormatBool(identity.BypassLimits),
				},
			}, nil
		}
		if errors.Is(errAuth, ErrKeyRevoked) || errors.Is(errAuth, ErrKeyExpired) || errors.Is(errAuth, ErrKeyDisabled) || errors.Is(errAuth, ErrUserDisabled) {
			return nil, sdkaccess.NewInvalidCredentialError()
		}
	}

	if sawTenantPrefixed {
		return nil, sdkaccess.NewInvalidCredentialError()
	}
	return nil, sdkaccess.NewNotHandledError()
}

func extractBearerToken(header string) string {
	trimmed := strings.TrimSpace(header)
	if trimmed == "" {
		return ""
	}
	parts := strings.SplitN(trimmed, " ", 2)
	if len(parts) != 2 {
		return trimmed
	}
	if !strings.EqualFold(parts[0], "bearer") {
		return trimmed
	}
	return strings.TrimSpace(parts[1])
}
