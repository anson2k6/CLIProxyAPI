package management

import (
	"context"
	"fmt"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/MoeForge/moego/json"
	coreauth "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/auth"
	log "github.com/sirupsen/logrus"
)

// Provider quota endpoints and headers mirror the ones used by the management web UI
// so values match what operators already see there.
const (
	claudeQuotaURL       = "https://api.anthropic.com/api/oauth/usage"
	codexQuotaURL        = "https://chatgpt.com/backend-api/wham/usage"
	xaiQuotaURL          = "https://cli-chat-proxy.grok.com/v1/billing?format=credits"
	antigravityQuotaURL  = "https://cloudcode-pa.googleapis.com/v1internal:retrieveUserQuotaSummary"
	claudeQuotaUserAgent = "claude-cli/2.1.280 (external, cli)"
	codexQuotaUserAgent  = "codex-tui/0.149.1 (Mac OS 26.5.2; arm64) iTerm.app/3.6.11 (codex-tui; 0.149.1)"
	xaiQuotaVersion      = "1.0.70"
	antigravityQuotaUA   = "antigravity/hub/2.23.0 darwin/arm64"
)

// ProviderQuotaWindow is one provider-reported usage window for an upstream account.
type ProviderQuotaWindow struct {
	Label       string   `json:"label"`
	UsedPercent *float64 `json:"used_percent"`
	ResetsAt    string   `json:"resets_at,omitempty"`
}

// ProviderQuota is the live provider-reported quota for one upstream credential.
type ProviderQuota struct {
	Provider string                `json:"provider"`
	Account  string                `json:"account"`
	Plan     string                `json:"plan,omitempty"`
	Disabled bool                  `json:"disabled"`
	Windows  []ProviderQuotaWindow `json:"windows"`
	Error    string                `json:"error,omitempty"`
}

// ProviderQuotas fetches live quota for every supported upstream credential directly from
// the providers (Claude, Codex, Grok/xAI, Antigravity). Values are returned exactly as the
// providers report them; nothing is estimated.
func (h *Handler) ProviderQuotas(ctx context.Context) []ProviderQuota {
	if h == nil {
		return nil
	}
	h.mu.Lock()
	manager := h.authManager
	h.mu.Unlock()
	if manager == nil {
		return nil
	}

	var auths []*coreauth.Auth
	for _, auth := range manager.List() {
		if auth == nil || !isFileBackedUsageAuth(auth) {
			continue
		}
		switch strings.ToLower(strings.TrimSpace(auth.Provider)) {
		case "claude", "codex", "xai", "antigravity":
			auths = append(auths, auth)
		}
	}

	out := make([]ProviderQuota, len(auths))
	var wg sync.WaitGroup
	for i, auth := range auths {
		wg.Add(1)
		go func(i int, auth *coreauth.Auth) {
			defer wg.Done()
			out[i] = h.providerQuotaForAuth(ctx, auth)
		}(i, auth)
	}
	wg.Wait()

	sort.SliceStable(out, func(i, j int) bool {
		if out[i].Provider != out[j].Provider {
			return out[i].Provider < out[j].Provider
		}
		return out[i].Account < out[j].Account
	})
	return out
}

func (h *Handler) providerQuotaForAuth(ctx context.Context, auth *coreauth.Auth) ProviderQuota {
	provider := strings.ToLower(strings.TrimSpace(auth.Provider))
	quota := ProviderQuota{
		Provider: provider,
		Account:  quotaAccountLabel(auth),
		Plan:     metadataStringValue(auth.Metadata, "plan_type"),
		Disabled: auth.Disabled || auth.Status == coreauth.StatusDisabled,
		Windows:  []ProviderQuotaWindow{},
	}
	if quota.Disabled {
		return quota
	}

	token, errToken := h.resolveTokenForAuth(ctx, auth, "")
	if token == "" {
		if errToken != nil {
			log.WithError(errToken).Debugf("provider quota: token resolution failed for %s", provider)
		}
		quota.Error = "credential token unavailable"
		return quota
	}

	method := http.MethodGet
	var url, data string
	headers := map[string]string{"Authorization": "Bearer " + token}
	switch provider {
	case "claude":
		url = claudeQuotaURL
		headers["User-Agent"] = claudeQuotaUserAgent
		headers["Accept"] = "application/json"
		headers["anthropic-beta"] = "oauth-2025-04-20"
	case "codex":
		url = codexQuotaURL
		headers["User-Agent"] = codexQuotaUserAgent
		headers["Content-Type"] = "application/json"
		if accountID := metadataStringValue(auth.Metadata, "account_id"); accountID != "" {
			headers["Chatgpt-Account-Id"] = accountID
		}
	case "xai":
		url = xaiQuotaURL
		headers["x-xai-token-auth"] = "xai-grok-cli"
		headers["x-grok-client-version"] = xaiQuotaVersion
		headers["accept"] = "*/*"
		headers["user-agent"] = "grok-pager/" + xaiQuotaVersion + " grok-shell/" + xaiQuotaVersion + " (macos; aarch64)"
	case "antigravity":
		projectID := metadataStringValue(auth.Metadata, "project_id")
		if projectID == "" {
			quota.Error = "missing project_id"
			return quota
		}
		body, errMarshal := json.Marshal(map[string]string{"project": projectID})
		if errMarshal != nil {
			quota.Error = "failed to build request"
			return quota
		}
		method = http.MethodPost
		url = antigravityQuotaURL
		data = string(body)
		headers["Content-Type"] = "application/json"
		headers["User-Agent"] = antigravityQuotaUA
	}

	resp, respBody, errCall := h.doAPICallRequest(ctx, auth, "", method, url, headers, data)
	if errCall != nil {
		log.WithError(errCall).Debugf("provider quota: request failed for %s", provider)
		quota.Error = "request to provider failed"
		return quota
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		quota.Error = fmt.Sprintf("provider returned HTTP %d", resp.StatusCode)
		return quota
	}

	var errParse error
	switch provider {
	case "claude":
		errParse = parseClaudeQuota(respBody, &quota)
	case "codex":
		errParse = parseCodexQuota(respBody, &quota)
	case "xai":
		errParse = parseXAIQuota(respBody, &quota)
	case "antigravity":
		errParse = parseAntigravityQuota(respBody, &quota)
	}
	if errParse != nil {
		quota.Error = "unexpected provider response"
	}
	return quota
}

func quotaAccountLabel(auth *coreauth.Auth) string {
	if email := metadataStringValue(auth.Metadata, "email"); email != "" {
		return email
	}
	if label := strings.TrimSpace(auth.Label); label != "" {
		return label
	}
	return auth.ID
}

func percentPtr(v float64) *float64 { return &v }

// parseClaudeQuota reads utilization windows from GET /api/oauth/usage.
func parseClaudeQuota(body []byte, quota *ProviderQuota) error {
	type window struct {
		Utilization *float64 `json:"utilization"`
		ResetsAt    string   `json:"resets_at"`
	}
	var payload map[string]json.RawMessage
	if errUnmarshal := json.Unmarshal(body, &payload); errUnmarshal != nil {
		return errUnmarshal
	}
	windows := []struct{ key, label string }{
		{"five_hour", "5-hour"},
		{"seven_day", "Weekly"},
		{"seven_day_opus", "Weekly (Opus)"},
		{"seven_day_sonnet", "Weekly (Sonnet)"},
		{"seven_day_oauth_apps", "Weekly (OAuth apps)"},
	}
	for _, w := range windows {
		raw, ok := payload[w.key]
		if !ok || len(raw) == 0 || string(raw) == "null" {
			continue
		}
		var win window
		if errWin := json.Unmarshal(raw, &win); errWin != nil || win.Utilization == nil {
			continue
		}
		quota.Windows = append(quota.Windows, ProviderQuotaWindow{Label: w.label, UsedPercent: win.Utilization, ResetsAt: win.ResetsAt})
	}
	// Model-scoped weekly limits (e.g. Fable) are reported under "limits".
	if raw, ok := payload["limits"]; ok {
		var limits []struct {
			Kind     string   `json:"kind"`
			Percent  *float64 `json:"percent_precise"`
			ResetsAt string   `json:"resets_at"`
			Scope    *struct {
				Model *struct {
					DisplayName string `json:"display_name"`
				} `json:"model"`
			} `json:"scope"`
		}
		if json.Unmarshal(raw, &limits) == nil {
			for _, l := range limits {
				if l.Kind != "weekly_scoped" || l.Percent == nil || l.Scope == nil || l.Scope.Model == nil || l.Scope.Model.DisplayName == "" {
					continue
				}
				quota.Windows = append(quota.Windows, ProviderQuotaWindow{Label: "Weekly (" + l.Scope.Model.DisplayName + ")", UsedPercent: l.Percent, ResetsAt: l.ResetsAt})
			}
		}
	}
	return nil
}

// parseCodexQuota reads rate-limit windows from GET /backend-api/wham/usage.
func parseCodexQuota(body []byte, quota *ProviderQuota) error {
	type window struct {
		UsedPercent        *float64 `json:"used_percent"`
		LimitWindowSeconds int64    `json:"limit_window_seconds"`
		ResetAt            int64    `json:"reset_at"`
	}
	var payload struct {
		PlanType  string `json:"plan_type"`
		RateLimit *struct {
			Primary   *window `json:"primary_window"`
			Secondary *window `json:"secondary_window"`
		} `json:"rate_limit"`
	}
	if errUnmarshal := json.Unmarshal(body, &payload); errUnmarshal != nil {
		return errUnmarshal
	}
	if payload.PlanType != "" {
		quota.Plan = payload.PlanType
	}
	if payload.RateLimit == nil {
		return nil
	}
	for _, w := range []*window{payload.RateLimit.Primary, payload.RateLimit.Secondary} {
		if w == nil || w.UsedPercent == nil {
			continue
		}
		resets := ""
		if w.ResetAt > 0 {
			resets = time.Unix(w.ResetAt, 0).UTC().Format(time.RFC3339)
		}
		quota.Windows = append(quota.Windows, ProviderQuotaWindow{Label: windowLabel(w.LimitWindowSeconds), UsedPercent: w.UsedPercent, ResetsAt: resets})
	}
	return nil
}

func windowLabel(seconds int64) string {
	switch {
	case seconds == 18000:
		return "5-hour"
	case seconds == 604800:
		return "Weekly"
	case seconds >= 2419200 && seconds <= 2678400:
		return "Monthly"
	case seconds > 0 && seconds%3600 == 0:
		return strconv.FormatInt(seconds/3600, 10) + "-hour"
	default:
		return "Window"
	}
}

// parseXAIQuota reads credit usage from GET /v1/billing?format=credits.
func parseXAIQuota(body []byte, quota *ProviderQuota) error {
	var payload struct {
		Config struct {
			CurrentPeriod struct {
				Type string `json:"type"`
				End  string `json:"end"`
			} `json:"currentPeriod"`
			CreditUsagePercent *float64 `json:"creditUsagePercent"`
		} `json:"config"`
	}
	if errUnmarshal := json.Unmarshal(body, &payload); errUnmarshal != nil {
		return errUnmarshal
	}
	if payload.Config.CreditUsagePercent == nil {
		// The billing API serializes protobuf JSON, which omits zero-valued fields:
		// an active period without creditUsagePercent means 0% used.
		if payload.Config.CurrentPeriod.Type == "" {
			return nil
		}
		payload.Config.CreditUsagePercent = percentPtr(0)
	}
	label := "Credits"
	switch payload.Config.CurrentPeriod.Type {
	case "USAGE_PERIOD_TYPE_WEEKLY":
		label = "Weekly credits"
	case "USAGE_PERIOD_TYPE_MONTHLY":
		label = "Monthly credits"
	}
	quota.Windows = append(quota.Windows, ProviderQuotaWindow{Label: label, UsedPercent: payload.Config.CreditUsagePercent, ResetsAt: payload.Config.CurrentPeriod.End})
	return nil
}

// parseAntigravityQuota reads bucket fractions from POST v1internal:retrieveUserQuotaSummary.
// The provider reports remainingFraction; used percent is 100*(1-remainingFraction).
func parseAntigravityQuota(body []byte, quota *ProviderQuota) error {
	var payload struct {
		Groups []struct {
			DisplayName string `json:"displayName"`
			Buckets     []struct {
				DisplayName       string   `json:"displayName"`
				Window            string   `json:"window"`
				ResetTime         string   `json:"resetTime"`
				RemainingFraction *float64 `json:"remainingFraction"`
			} `json:"buckets"`
		} `json:"groups"`
	}
	if errUnmarshal := json.Unmarshal(body, &payload); errUnmarshal != nil {
		return errUnmarshal
	}
	for _, g := range payload.Groups {
		for _, b := range g.Buckets {
			if b.RemainingFraction == nil {
				continue
			}
			label := strings.TrimSpace(g.DisplayName)
			if b.Window != "" {
				label = strings.TrimSpace(label + " (" + b.Window + ")")
			}
			quota.Windows = append(quota.Windows, ProviderQuotaWindow{Label: label, UsedPercent: percentPtr((1 - *b.RemainingFraction) * 100), ResetsAt: b.ResetTime})
		}
	}
	return nil
}
