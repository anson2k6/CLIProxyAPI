package tenant

import (
	_ "embed"
	"net/http"
	"strings"

	"github.com/MoeForge/moego/base64"
	"github.com/gin-gonic/gin"
)

//go:embed portal.html
var portalHTML []byte

// ServePortal serves the embedded single-file multi-tenant web portal.
func (h *Handler) ServePortal(c *gin.Context) {
	c.Header("Cache-Control", "no-store")
	c.Data(http.StatusOK, "text/html; charset=utf-8", portalHTML)
}

// GetPublicConfig exposes non-secret tenant portal configuration (such as Clerk publishable key).
func (h *Handler) GetPublicConfig(c *gin.Context) {
	if h == nil || h.service == nil {
		c.JSON(http.StatusOK, gin.H{
			"enabled":               false,
			"clerk_configured":      false,
			"clerk_publishable_key": "",
			"clerk_frontend_api":    "",
			"allowed_email_domains": []string{},
		})
		return
	}
	pubKey := h.service.ClerkPublishableKey()
	frontendAPI := clerkFrontendAPIFromPublishableKey(pubKey)
	allowedDomains := []string{}
	if clerk := h.service.Clerk(); clerk != nil {
		allowedDomains = clerk.AllowedEmailDomains()
	}
	c.JSON(http.StatusOK, gin.H{
		"enabled":               true,
		"clerk_configured":      h.service.Clerk() != nil && pubKey != "",
		"clerk_publishable_key": pubKey,
		"clerk_frontend_api":    frontendAPI,
		"allowed_email_domains": allowedDomains,
	})
}

// clerkFrontendAPIFromPublishableKey decodes the Clerk Frontend API host from a
// standard Clerk publishable key (pk_test_<base64(domain$)> or pk_live_<base64(domain$)>).
func clerkFrontendAPIFromPublishableKey(pubKey string) string {
	trimmed := strings.TrimSpace(pubKey)
	var encoded string
	switch {
	case strings.HasPrefix(trimmed, "pk_live_"):
		encoded = strings.TrimPrefix(trimmed, "pk_live_")
	case strings.HasPrefix(trimmed, "pk_test_"):
		encoded = strings.TrimPrefix(trimmed, "pk_test_")
	default:
		return ""
	}
	if encoded == "" {
		return ""
	}
	decoded, errDec := base64.StdEncoding.DecodeString(encoded)
	if errDec != nil {
		decoded, errDec = base64.RawStdEncoding.DecodeString(encoded)
		if errDec != nil {
			return ""
		}
	}
	host := strings.TrimSuffix(strings.TrimSpace(string(decoded)), "$")
	return host
}
