package management

import (
	"crypto/subtle"
	_ "embed"
	"net/http"
	"net/url"
	"strings"

	"github.com/gin-gonic/gin"
)

//go:embed provider_connect.html
var providerConnectHTML []byte

// providerConnectProviders are the providers an account owner may connect through an invite link.
// They match the providers whose quota is shown in the tenant portal.
var providerConnectProviders = map[string]bool{
	"claude":      true,
	"codex":       true,
	"antigravity": true,
	"xai":         true,
}

// ProviderConnect lets upstream account owners sign in to their provider accounts through a
// shared invite link, without the management key. It only wraps the existing OAuth flows.
type ProviderConnect struct {
	handler *Handler
	token   string
}

// NewProviderConnect returns invite-link handlers guarded by token. A blank token disables them.
func (h *Handler) NewProviderConnect(token string) *ProviderConnect {
	return &ProviderConnect{handler: h, token: strings.TrimSpace(token)}
}

// RegisterRoutes attaches the invite page and its OAuth wrappers under /connect/:token.
func (p *ProviderConnect) RegisterRoutes(router gin.IRouter) {
	if p == nil || p.handler == nil || p.token == "" {
		return
	}
	group := router.Group("/connect/:token", p.requireToken)
	group.GET("", p.servePage)
	group.POST("/start", p.start)
	group.POST("/callback", p.callback)
	group.GET("/status", p.status)
}

func (p *ProviderConnect) requireToken(c *gin.Context) {
	if subtle.ConstantTimeCompare([]byte(c.Param("token")), []byte(p.token)) != 1 {
		c.AbortWithStatus(http.StatusNotFound)
		return
	}
	c.Next()
}

func (p *ProviderConnect) servePage(c *gin.Context) {
	c.Header("Cache-Control", "no-store")
	c.Header("Referrer-Policy", "no-referrer")
	c.Data(http.StatusOK, "text/html; charset=utf-8", providerConnectHTML)
}

// start begins a new-account sign-in. Only the provider is forwarded, so an invite holder
// cannot target, replace, or re-login an existing credential.
func (p *ProviderConnect) start(c *gin.Context) {
	var req struct {
		Provider string `json:"provider"`
	}
	if errBind := c.ShouldBindJSON(&req); errBind != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid body"})
		return
	}
	provider := strings.ToLower(strings.TrimSpace(req.Provider))
	if !providerConnectProviders[provider] {
		c.JSON(http.StatusBadRequest, gin.H{"error": "unsupported provider"})
		return
	}
	c.Request.Method = http.MethodGet
	c.Request.Body = http.NoBody
	c.Request.ContentLength = 0
	c.Request.URL.RawQuery = url.Values{"provider": {provider}}.Encode()
	p.handler.StartOAuthV8(c)
}

func (p *ProviderConnect) callback(c *gin.Context) {
	p.handler.PostOAuthCallbackV8(c)
}

func (p *ProviderConnect) status(c *gin.Context) {
	c.Request.URL.RawQuery = url.Values{"state": {c.Query("state")}}.Encode()
	p.handler.GetAuthStatus(c)
}
