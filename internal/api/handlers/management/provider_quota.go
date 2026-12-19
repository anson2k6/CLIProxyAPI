package management

import (
	"context"
	"errors"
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
	claudeProfileURL     = "https://api.anthropic.com/api/oauth/profile"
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

// ProviderQuotaDetail is one extra provider-reported fact about an account, such as
// subscription status or credits.
type ProviderQuotaDetail struct {
	Label string `json:"label"`
	Value string `json:"value"`
}

// ProviderQuota is the live provider-reported quota for one upstream credential.
type ProviderQuota struct {
	Provider string                `json:"provider"`
	Account  string                `json:"account"`
	Plan     string                `json:"plan,omitempty"`
	Disabled bool                  `json:"disabled"`
	Windows  []ProviderQuotaWindow `json:"windows"`
	Details  []ProviderQuotaDetail `json:"details,omitempty"`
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
		if auth == nil || !isFileBackedUsageAuth(auth) || !quotaProviderSupported(auth.Provider) {
			continue
		}
		auths = append(auths, auth)
	}

	return collectProviderQuotas(len(auths), func(i int) ProviderQuota {
		auth := auths[i]
		cred := quotaCredential{
			Provider:  auth.Provider,
			Account:   quotaAccountLabel(auth),
			Plan:      metadataStringValue(auth.Metadata, "plan_type"),
			AccountID: metadataStringValue(auth.Metadata, "account_id"),
			ProjectID: metadataStringValue(auth.Metadata, "project_id"),
			Disabled:  auth.Disabled || auth.Status == coreauth.StatusDisabled,
		}
		return fetchProviderQuota(cred, func(req quotaRequest) (int, []byte, error) {
			token, errToken := h.resolveTokenForAuth(ctx, auth, "")
			if token == "" {
				if errToken != nil {
					log.WithError(errToken).Debugf("provider quota: token resolution failed for %s", cred.Provider)
				}
				return 0, nil, errQuotaTokenUnavailable
			}
			headers := make(map[string]string, len(req.Headers))
			for k, v := range req.Headers {
				headers[k] = strings.ReplaceAll(v, quotaTokenPlaceholder, token)
			}
			resp, body, errCall := h.doAPICallRequest(ctx, auth, "", req.Method, req.URL, headers, req.Data)
			if errCall != nil {
				return 0, nil, errCall
			}
			return resp.StatusCode, body, nil
		})
	})
}

// quotaTokenPlaceholder is substituted with the credential's access token, matching the
// management api-call "$TOKEN$" convention so the same request works locally and remotely.
const quotaTokenPlaceholder = "$TOKEN$"

var errQuotaTokenUnavailable = errors.New("credential token unavailable")

// quotaCredential is the provider-agnostic view of one upstream credential.
type quotaCredential struct {
	Provider  string
	Account   string
	Plan      string
	AccountID string
	ProjectID string
	Disabled  bool
}

// quotaRequest is one provider quota request with "$TOKEN$" placeholders in headers.
type quotaRequest struct {
	Method  string
	URL     string
	Headers map[string]string
	Data    string
}

// quotaExecutor performs a quotaRequest and returns the provider status code and body.
type quotaExecutor func(req quotaRequest) (int, []byte, error)

func quotaProviderSupported(provider string) bool {
	switch strings.ToLower(strings.TrimSpace(provider)) {
	case "claude", "codex", "xai", "antigravity":
		return true
	}
	return false
}

func collectProviderQuotas(n int, fetch func(i int) ProviderQuota) []ProviderQuota {
	out := make([]ProviderQuota, n)
	var wg sync.WaitGroup
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			out[i] = fetch(i)
		}(i)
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

func buildQuotaRequest(cred quotaCredential) (quotaRequest, error) {
	req := quotaRequest{
		Method:  http.MethodGet,
		Headers: map[string]string{"Authorization": "Bearer " + quotaTokenPlaceholder},
	}
	switch strings.ToLower(strings.TrimSpace(cred.Provider)) {
	case "claude":
		req.URL = claudeQuotaURL
		req.Headers["User-Agent"] = claudeQuotaUserAgent
		req.Headers["Accept"] = "application/json"
		req.Headers["anthropic-beta"] = "oauth-2025-04-20"
	case "codex":
		req.URL = codexQuotaURL
		req.Headers["User-Agent"] = codexQuotaUserAgent
		req.Headers["Content-Type"] = "application/json"
		if cred.AccountID != "" {
			req.Headers["Chatgpt-Account-Id"] = cred.AccountID
		}
	case "xai":
		req.URL = xaiQuotaURL
		req.Headers["x-xai-token-auth"] = "xai-grok-cli"
		req.Headers["x-grok-client-version"] = xaiQuotaVersion
		req.Headers["accept"] = "*/*"
		req.Headers["user-agent"] = "grok-pager/" + xaiQuotaVersion + " grok-shell/" + xaiQuotaVersion + " (macos; aarch64)"
	case "antigravity":
		if cred.ProjectID == "" {
			return quotaRequest{}, errors.New("missing project_id")
		}
		body, errMarshal := json.Marshal(map[string]string{"project": cred.ProjectID})
		if errMarshal != nil {
			return quotaRequest{}, errors.New("failed to build request")
		}
		req.Method = http.MethodPost
		req.URL = antigravityQuotaURL
		req.Data = string(body)
		req.Headers["Content-Type"] = "application/json"
		req.Headers["User-Agent"] = antigravityQuotaUA
	default:
		return quotaRequest{}, errors.New("unsupported provider")
	}
	return req, nil
}

// fetchProviderQuota builds the provider request for cred, runs it with exec and parses
// the provider-reported windows.
func fetchProviderQuota(cred quotaCredential, exec quotaExecutor) ProviderQuota {
	provider := strings.ToLower(strings.TrimSpace(cred.Provider))
	quota := ProviderQuota{
		Provider: provider,
		Account:  cred.Account,
		Plan:     cred.Plan,
		Disabled: cred.Disabled,
		Windows:  []ProviderQuotaWindow{},
	}
	if quota.Disabled {
		return quota
	}
	req, errBuild := buildQuotaRequest(cred)
	if errBuild != nil {
		quota.Error = errBuild.Error()
		return quota
	}
	status, respBody, errCall := exec(req)
	if errCall != nil {
		if errors.Is(errCall, errQuotaTokenUnavailable) {
			quota.Error = errQuotaTokenUnavailable.Error()
		} else {
			log.WithError(errCall).Debugf("provider quota: request failed for %s", provider)
			quota.Error = "request to provider failed"
		}
		return quota
	}
	if status < 200 || status >= 300 {
		quota.Error = fmt.Sprintf("provider returned HTTP %d", status)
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
		return quota
	}
	if provider == "claude" {
		// The plan and subscription only come from the profile endpoint. It is optional:
		// a failure here keeps the usage windows already read.
		profileReq := req
		profileReq.URL = claudeProfileURL
		if profileStatus, profileBody, errProfile := exec(profileReq); errProfile == nil && profileStatus >= 200 && profileStatus < 300 {
			if errProfileParse := parseClaudeProfile(profileBody, &quota); errProfileParse != nil {
				log.WithError(errProfileParse).Debug("provider quota: unexpected claude profile response")
			}
		}
	}
	return quota
}

func (q *ProviderQuota) addDetail(label, value string) {
	if strings.TrimSpace(value) == "" {
		return
	}
	q.Details = append(q.Details, ProviderQuotaDetail{Label: label, Value: value})
}

func formatPercent(v float64) string {
	return strconv.FormatFloat(v, 'f', -1, 64) + "%"
}

// parseClaudeProfile reads the plan name and subscription status from GET /api/oauth/profile.
func parseClaudeProfile(body []byte, quota *ProviderQuota) error {
	var payload struct {
		Organization struct {
			PlanDisplayName       string `json:"plan_display_name"`
			OrganizationType      string `json:"organization_type"`
			RateLimitTier         string `json:"rate_limit_tier"`
			SubscriptionStatus    string `json:"subscription_status"`
			SubscriptionCreatedAt string `json:"subscription_created_at"`
		} `json:"organization"`
	}
	if errUnmarshal := json.Unmarshal(body, &payload); errUnmarshal != nil {
		return errUnmarshal
	}
	org := payload.Organization
	switch {
	case org.PlanDisplayName != "":
		quota.Plan = org.PlanDisplayName
	case org.OrganizationType != "":
		quota.Plan = org.OrganizationType
	}
	quota.addDetail("Rate limit tier", org.RateLimitTier)
	if org.SubscriptionStatus != "" {
		status := org.SubscriptionStatus
		if len(org.SubscriptionCreatedAt) >= 10 {
			status += " since " + org.SubscriptionCreatedAt[:10]
		}
		quota.addDetail("Subscription", status)
	}
	return nil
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
		Utilization        *float64 `json:"utilization"`
		UtilizationPrecise *float64 `json:"utilization_precise"`
		ResetsAt           string   `json:"resets_at"`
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
		used := win.Utilization
		if win.UtilizationPrecise != nil {
			used = win.UtilizationPrecise
		}
		quota.Windows = append(quota.Windows, ProviderQuotaWindow{Label: w.label, UsedPercent: used, ResetsAt: win.ResetsAt})
	}
	// Which product used the weekly limit (Claude Code, chat, ...), as a share of the limit.
	if raw, ok := payload["seven_day_breakdown"]; ok {
		var breakdown struct {
			Rows []struct {
				DisplayName    string   `json:"display_name"`
				PercentOfLimit *float64 `json:"percent_of_limit"`
			} `json:"rows"`
		}
		if json.Unmarshal(raw, &breakdown) == nil {
			for _, row := range breakdown.Rows {
				if row.DisplayName == "" || row.PercentOfLimit == nil || *row.PercentOfLimit <= 0 {
					continue
				}
				quota.addDetail("Weekly used by "+row.DisplayName, formatPercent(*row.PercentOfLimit)+" of limit")
			}
		}
	}
	if raw, ok := payload["extra_usage"]; ok {
		var extra struct {
			IsEnabled *bool `json:"is_enabled"`
		}
		if json.Unmarshal(raw, &extra) == nil && extra.IsEnabled != nil {
			quota.addDetail("Extra usage", map[bool]string{true: "On", false: "Off"}[*extra.IsEnabled])
		}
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
			LimitReached *bool   `json:"limit_reached"`
			Primary      *window `json:"primary_window"`
			Secondary    *window `json:"secondary_window"`
		} `json:"rate_limit"`
		Credits *struct {
			HasCredits bool     `json:"has_credits"`
			Unlimited  bool     `json:"unlimited"`
			Balance    *float64 `json:"balance"`
		} `json:"credits"`
	}
	if errUnmarshal := json.Unmarshal(body, &payload); errUnmarshal != nil {
		return errUnmarshal
	}
	if payload.PlanType != "" {
		quota.Plan = payload.PlanType
	}
	if payload.RateLimit != nil && payload.RateLimit.LimitReached != nil {
		quota.addDetail("Limit reached", map[bool]string{true: "Yes", false: "No"}[*payload.RateLimit.LimitReached])
	}
	if c := payload.Credits; c != nil {
		switch {
		case c.Unlimited:
			quota.addDetail("Credits", "Unlimited")
		case c.Balance != nil:
			quota.addDetail("Credits", strconv.FormatFloat(*c.Balance, 'f', -1, 64))
		case !c.HasCredits:
			quota.addDetail("Credits", "None")
		}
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
