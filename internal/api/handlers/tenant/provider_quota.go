package tenant

import (
	"context"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/api/handlers/management"
)

// providerQuotaCacheTTL limits how often provider quota endpoints are queried when
// many portal users refresh at once.
const providerQuotaCacheTTL = 60 * time.Second

// ProviderQuotaSource fetches live provider-reported quota for all upstream credentials.
type ProviderQuotaSource func(ctx context.Context) []management.ProviderQuota

type providerQuotaCache struct {
	mu        sync.Mutex
	fetchedAt time.Time
	quotas    []management.ProviderQuota
}

// SetProviderQuotaSource wires the live provider quota fetcher used by the portal.
func (h *Handler) SetProviderQuotaSource(source ProviderQuotaSource) {
	if h == nil {
		return
	}
	h.quotaCache.mu.Lock()
	h.quotaSource = source
	h.quotaCache.fetchedAt = time.Time{}
	h.quotaCache.quotas = nil
	h.quotaCache.mu.Unlock()
}

// InvalidateProviderQuotaCache clears the cached provider quota snapshot so the next
// read fetches fresh values from upstream providers.
func (h *Handler) InvalidateProviderQuotaCache() {
	if h == nil {
		return
	}
	h.quotaCache.mu.Lock()
	h.quotaCache.fetchedAt = time.Time{}
	h.quotaCache.quotas = nil
	h.quotaCache.mu.Unlock()
}

func (h *Handler) providerQuotas(ctx context.Context, forceRefresh bool) ([]management.ProviderQuota, time.Time, bool) {
	h.quotaCache.mu.Lock()
	defer h.quotaCache.mu.Unlock()
	if h.quotaSource == nil {
		return nil, time.Time{}, false
	}
	now := time.Now()
	if forceRefresh || h.quotaCache.quotas == nil || now.Sub(h.quotaCache.fetchedAt) >= providerQuotaCacheTTL {
		// Detach from the caller so one cancelled request does not cache failures for everyone.
		h.quotaCache.quotas = h.quotaSource(context.WithoutCancel(ctx))
		if h.quotaCache.quotas == nil {
			h.quotaCache.quotas = []management.ProviderQuota{}
		}
		h.quotaCache.fetchedAt = now
	}
	out := make([]management.ProviderQuota, len(h.quotaCache.quotas))
	copy(out, h.quotaCache.quotas)
	return out, h.quotaCache.fetchedAt, true
}

// GetMyProviderQuota returns live provider-reported quota for the shared upstream pool.
// Non-admin users see account identities masked.
func (h *Handler) GetMyProviderQuota(c *gin.Context) {
	isAdmin := false
	if claims := claimsFromContext(c); claims != nil && h.service.Clerk() != nil {
		isAdmin = h.service.Clerk().IsAdmin(claims)
	}
	h.writeProviderQuota(c, !isAdmin, false)
}

// GetAdminProviderQuota returns live provider-reported quota with account identities.
// Pass ?refresh=1 to bypass the 60-second cache.
func (h *Handler) GetAdminProviderQuota(c *gin.Context) {
	force := strings.EqualFold(strings.TrimSpace(c.Query("refresh")), "1") ||
		strings.EqualFold(strings.TrimSpace(c.Query("refresh")), "true")
	h.writeProviderQuota(c, false, force)
}

func (h *Handler) writeProviderQuota(c *gin.Context, mask bool, forceRefresh bool) {
	quotas, fetchedAt, ok := h.providerQuotas(c.Request.Context(), forceRefresh)
	if !ok {
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": "provider quota is unavailable"})
		return
	}
	if mask {
		quotas = maskProviderQuotaAccounts(quotas)
	}
	c.JSON(http.StatusOK, gin.H{
		"accounts":   quotas,
		"fetched_at": fetchedAt.UTC(),
	})
}

func maskProviderQuotaAccounts(quotas []management.ProviderQuota) []management.ProviderQuota {
	counters := map[string]int{}
	for i := range quotas {
		counters[quotas[i].Provider]++
		quotas[i].Account = providerDisplayName(quotas[i].Provider) + " account " + strconv.Itoa(counters[quotas[i].Provider])
	}
	return quotas
}

func providerDisplayName(provider string) string {
	switch strings.ToLower(provider) {
	case "claude":
		return "Claude"
	case "codex":
		return "Codex"
	case "xai":
		return "Grok"
	case "antigravity":
		return "Antigravity"
	default:
		return provider
	}
}
