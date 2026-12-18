package management

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"

	"github.com/MoeForge/moego/json"
)

// RemoteQuotaSource reads provider quota through another CLIProxyAPI server's management
// API, the same way the management web UI does: it lists credentials and asks that server
// to call each provider with its own stored token ("$TOKEN$"). Credentials never leave the
// remote server, so its tokens are not copied or refreshed here.
type RemoteQuotaSource struct {
	handler       *Handler
	baseURL       string
	managementKey string
}

// NewRemoteQuotaSource returns a quota source backed by the management API at baseURL.
func (h *Handler) NewRemoteQuotaSource(baseURL, managementKey string) *RemoteQuotaSource {
	return &RemoteQuotaSource{
		handler:       h,
		baseURL:       strings.TrimRight(strings.TrimSpace(baseURL), "/"),
		managementKey: strings.TrimSpace(managementKey),
	}
}

type remoteCredential struct {
	AuthIndex   string `json:"auth_index"`
	Provider    string `json:"provider"`
	Type        string `json:"type"`
	Email       string `json:"email"`
	Label       string `json:"label"`
	Name        string `json:"name"`
	Status      string `json:"status"`
	Disabled    bool   `json:"disabled"`
	ProjectID   string `json:"project_id"`
	AccountType string `json:"account_type"`
	IDToken     *struct {
		ChatgptAccountID string `json:"chatgpt_account_id"`
		PlanType         string `json:"plan_type"`
	} `json:"id_token"`
}

// ProviderQuotas fetches live provider quota for every supported credential on the remote server.
func (r *RemoteQuotaSource) ProviderQuotas(ctx context.Context) []ProviderQuota {
	creds, errList := r.listCredentials(ctx)
	if errList != nil {
		return []ProviderQuota{{Provider: "remote", Account: r.baseURL, Windows: []ProviderQuotaWindow{}, Error: errList.Error()}}
	}
	return collectProviderQuotas(len(creds), func(i int) ProviderQuota {
		c := creds[i]
		cred := quotaCredential{
			Provider:  c.provider(),
			Account:   c.account(),
			ProjectID: c.ProjectID,
			Disabled:  c.Disabled || strings.EqualFold(c.Status, "disabled"),
		}
		if c.IDToken != nil {
			cred.AccountID = c.IDToken.ChatgptAccountID
			cred.Plan = c.IDToken.PlanType
		}
		return fetchProviderQuota(cred, func(req quotaRequest) (int, []byte, error) {
			return r.apiCall(ctx, c.AuthIndex, req)
		})
	})
}

func (c remoteCredential) provider() string {
	if p := strings.TrimSpace(c.Provider); p != "" {
		return p
	}
	return strings.TrimSpace(c.Type)
}

func (c remoteCredential) account() string {
	for _, v := range []string{c.Email, c.Label, c.Name} {
		if v = strings.TrimSpace(v); v != "" {
			return v
		}
	}
	return c.AuthIndex
}

func (r *RemoteQuotaSource) managementHeaders() map[string]string {
	return map[string]string{
		"Authorization": "Bearer " + r.managementKey,
		"Accept":        "application/json",
		"Content-Type":  "application/json",
	}
}

func (r *RemoteQuotaSource) listCredentials(ctx context.Context) ([]remoteCredential, error) {
	if r.baseURL == "" || r.managementKey == "" {
		return nil, errors.New("remote quota source is not configured")
	}
	resp, body, errCall := r.handler.doAPICallRequest(ctx, nil, "", http.MethodGet, r.baseURL+"/v8/management/credentials", r.managementHeaders(), "")
	if errCall != nil {
		return nil, errors.New("remote management API unreachable")
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("remote management API returned HTTP %d", resp.StatusCode)
	}
	var payload struct {
		Files []remoteCredential `json:"files"`
	}
	if errUnmarshal := json.Unmarshal(body, &payload); errUnmarshal != nil {
		return nil, errors.New("unexpected remote management response")
	}
	out := make([]remoteCredential, 0, len(payload.Files))
	for _, c := range payload.Files {
		if c.AuthIndex == "" || !quotaProviderSupported(c.provider()) {
			continue
		}
		out = append(out, c)
	}
	return out, nil
}

// apiCall asks the remote server to perform req with the credential identified by authIndex.
func (r *RemoteQuotaSource) apiCall(ctx context.Context, authIndex string, req quotaRequest) (int, []byte, error) {
	reqBody, errMarshal := json.Marshal(map[string]any{
		"auth_index": authIndex,
		"method":     req.Method,
		"url":        req.URL,
		"header":     req.Headers,
		"data":       req.Data,
	})
	if errMarshal != nil {
		return 0, nil, errMarshal
	}
	resp, body, errCall := r.handler.doAPICallRequest(ctx, nil, "", http.MethodPost, r.baseURL+"/v8/management/requests/api-call", r.managementHeaders(), string(reqBody))
	if errCall != nil {
		return 0, nil, errCall
	}
	if resp.StatusCode != http.StatusOK {
		if resp.StatusCode == http.StatusBadRequest && strings.Contains(string(body), "token") {
			return 0, nil, errQuotaTokenUnavailable
		}
		return 0, nil, fmt.Errorf("remote api-call returned HTTP %d", resp.StatusCode)
	}
	var result struct {
		StatusCode int    `json:"status_code"`
		Body       string `json:"body"`
	}
	if errUnmarshal := json.Unmarshal(body, &result); errUnmarshal != nil {
		return 0, nil, errUnmarshal
	}
	return result.StatusCode, []byte(result.Body), nil
}
