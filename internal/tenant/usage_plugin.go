package tenant

import (
	"context"

	coreusage "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/usage"
	log "github.com/sirupsen/logrus"
)

// UsagePlugin consumes proxy usage records and attributes token consumption
// to the corresponding tenant user or workspace key.
type UsagePlugin struct {
	service *Service
}

// NewUsagePlugin creates a usage.Plugin bound to service.
func NewUsagePlugin(service *Service) *UsagePlugin {
	return &UsagePlugin{service: service}
}

// HandleUsage records request and token usage for completed, non-failed upstream calls
// authenticated via a tenant API key.
func (p *UsagePlugin) HandleUsage(ctx context.Context, record coreusage.Record) {
	if p == nil || p.service == nil || record.Failed {
		return
	}
	identity := IdentityFromContext(ctx)
	if identity == nil && record.AccessProvider == AccessProviderID && record.APIKey != "" {
		if key, errGet := p.service.store.GetAPIKeyByID(ctx, record.APIKey); errGet == nil && key != nil {
			identity = &Identity{
				UserID:       key.UserID,
				APIKeyID:     key.ID,
				KeyPrefix:    key.KeyPrefix,
				Scope:        key.Scope,
				BypassLimits: key.BypassUserLimits || key.Scope == APIKeyScopeWorkspace,
			}
		}
	}
	if identity == nil {
		return
	}
	inputTokens := record.Detail.InputTokens
	outputTokens := record.Detail.OutputTokens
	totalTokens := record.Detail.TotalTokens
	if totalTokens <= 0 {
		totalTokens = record.Detail.TokenBreakdown.TotalTokens
	}
	if errRec := p.service.RecordCompletedUsage(ctx, identity, record.Model, record.Provider, inputTokens, outputTokens, totalTokens); errRec != nil {
		log.WithError(errRec).Warn("tenant: failed to record completed usage")
	}
}
