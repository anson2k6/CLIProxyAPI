package tenant

import (
	"context"
	"crypto/subtle"
	"errors"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/MoeForge/moego/json"
	"github.com/gin-gonic/gin"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/api/handlers/management"
	tenantcore "github.com/router-for-me/CLIProxyAPI/v8/internal/tenant"
	"golang.org/x/crypto/bcrypt"
)

const (
	ctxKeyClerkClaims = "tenant.clerk_claims"
	ctxKeyActorID     = "tenant.actor_id"
	maxJSONBodyBytes  = 1 << 20
)

// Handler exposes HTTP endpoints for Clerk-authenticated user API keys,
// workspace-level API keys, user-specific limits, and per-user subscriptions.
type Handler struct {
	service            *tenantcore.Service
	managementSecretFn func() string
	quotaSource        ProviderQuotaSource
	quotaCache         providerQuotaCache
	mgmtHandler        *management.Handler
}

// SetManagementHandler attaches the server's management handler so workspace admins can
// manage upstream provider accounts (OAuth login, status toggle, upload, delete) directly
// from the tenant portal without a separate management login.
func (h *Handler) SetManagementHandler(mgmt *management.Handler) {
	if h == nil {
		return
	}
	h.mgmtHandler = mgmt
}

// NewHandler constructs a tenant HTTP handler.
func NewHandler(service *tenantcore.Service, managementSecretFn func() string) *Handler {
	return &Handler{
		service:            service,
		managementSecretFn: managementSecretFn,
	}
}

// RegisterRoutes attaches all /v8/tenant routes and the embedded /portal UI to router.
func (h *Handler) RegisterRoutes(router gin.IRouter) {
	if h == nil || h.service == nil || router == nil {
		return
	}
	router.GET("/portal", h.ServePortal)
	router.GET("/portal/", h.ServePortal)

	group := router.Group("/v8/tenant")
	group.GET("/config", h.GetPublicConfig)

	// User self-service endpoints authenticated via Clerk session JWT.
	me := group.Group("/me")
	me.Use(h.clerkAuthMiddleware())
	{
		me.GET("", h.GetMe)
		me.PUT("/profile", h.UpdateMyProfile)
		me.GET("/api-keys", h.ListMyAPIKeys)
		me.POST("/api-keys", h.CreateMyAPIKey)
		me.DELETE("/api-keys/:id", h.RevokeMyAPIKey)
		me.GET("/usage", h.GetMyUsage)
		me.GET("/subscription", h.GetMySubscription)
		me.GET("/provider-quota", h.GetMyProviderQuota)
	}

	// Workspace-level API keys (bypass user limits) — accessible by Clerk admins or management secret.
	ws := group.Group("/workspace")
	ws.Use(h.adminAuthMiddleware())
	{
		ws.GET("/api-keys", h.ListWorkspaceAPIKeys)
		ws.POST("/api-keys", h.CreateWorkspaceAPIKey)
		ws.DELETE("/api-keys/:id", h.RevokeWorkspaceAPIKey)
		ws.GET("/usage", h.GetWorkspaceUsage)
	}

	// Admin endpoints for user limits, overall usage, plans, subscriptions, and provider accounts.
	admin := group.Group("/admin")
	admin.Use(h.adminAuthMiddleware())
	{
		admin.GET("/usage/overall", h.GetAdminOverallUsage)
		admin.GET("/users", h.ListUsers)
		admin.GET("/provider-quota", h.GetAdminProviderQuota)
		admin.PUT("/users/:user_id/limits", h.UpdateUserLimits)
		admin.PUT("/users/:user_id/disabled", h.SetUserDisabled)
		admin.GET("/users/:user_id/api-keys", h.AdminListUserAPIKeys)
		admin.POST("/users/:user_id/api-keys", h.AdminCreateUserAPIKey)
		admin.DELETE("/users/:user_id/api-keys/:id", h.AdminRevokeUserAPIKey)
		admin.POST("/users/:user_id/api-keys/import", h.ImportUserAPIKey)
		admin.GET("/plans", h.ListPlans)
		admin.PUT("/plans/:plan_id", h.UpsertPlan)
		admin.PUT("/users/:user_id/subscription", h.UpsertUserSubscription)

		providers := admin.Group("/providers")
		{
			providers.GET("/accounts", h.AdminListProviderAccounts)
			providers.POST("/accounts/upload", h.AdminUploadProviderAccount)
			providers.PATCH("/accounts/status", h.AdminPatchProviderAccountStatus)
			providers.DELETE("/accounts", h.AdminDeleteProviderAccount)
			providers.POST("/oauth/start", h.AdminStartProviderOAuth)
			providers.POST("/oauth/callback", h.AdminSubmitProviderOAuthCallback)
			providers.GET("/oauth/status", h.AdminGetProviderOAuthStatus)
		}
	}
}

func (h *Handler) clerkAuthMiddleware() gin.HandlerFunc {
	return func(c *gin.Context) {
		verifier := h.service.Clerk()
		if verifier == nil {
			c.AbortWithStatusJSON(http.StatusServiceUnavailable, gin.H{"error": "clerk authentication is not configured"})
			return
		}
		token := extractBearer(c.GetHeader("Authorization"))
		if token == "" {
			c.AbortWithStatusJSON(http.StatusUnauthorized, gin.H{"error": "missing clerk authorization token"})
			return
		}
		claims, errVerify := verifier.VerifyToken(c.Request.Context(), token)
		if errVerify != nil {
			c.AbortWithStatusJSON(http.StatusUnauthorized, gin.H{"error": "invalid clerk token"})
			return
		}
		if !h.enforceClerkEmailDomain(c, verifier, claims) {
			return
		}
		user, _, errUser := h.service.EnsureUserFromClerk(c.Request.Context(), claims)
		if errUser != nil {
			c.AbortWithStatusJSON(http.StatusInternalServerError, gin.H{"error": "failed to provision user"})
			return
		}
		if user.Disabled {
			c.AbortWithStatusJSON(http.StatusForbidden, gin.H{"error": "user account is disabled"})
			return
		}
		c.Set(ctxKeyClerkClaims, claims)
		c.Set(ctxKeyActorID, claims.Subject)
		c.Next()
	}
}

func (h *Handler) adminAuthMiddleware() gin.HandlerFunc {
	return func(c *gin.Context) {
		token := extractBearer(c.GetHeader("Authorization"))
		mgmtHeader := strings.TrimSpace(c.GetHeader("X-Management-Key"))

		// 1. Allow existing management secret key for backend/operator automation.
		if h.matchesManagementSecret(mgmtHeader) || h.matchesManagementSecret(token) {
			c.Set(ctxKeyActorID, "management-admin")
			c.Next()
			return
		}

		// 2. Otherwise require a verified Clerk JWT with admin role or admin user ID.
		verifier := h.service.Clerk()
		if verifier == nil {
			c.AbortWithStatusJSON(http.StatusUnauthorized, gin.H{"error": "admin authentication required"})
			return
		}
		if token == "" {
			c.AbortWithStatusJSON(http.StatusUnauthorized, gin.H{"error": "missing authorization token"})
			return
		}
		claims, errVerify := verifier.VerifyToken(c.Request.Context(), token)
		if errVerify != nil {
			c.AbortWithStatusJSON(http.StatusUnauthorized, gin.H{"error": "invalid clerk token"})
			return
		}
		if !h.enforceClerkEmailDomain(c, verifier, claims) {
			return
		}
		if !verifier.IsAdmin(claims) {
			c.AbortWithStatusJSON(http.StatusForbidden, gin.H{"error": "workspace admin privileges required"})
			return
		}
		_, _, _ = h.service.EnsureUserFromClerk(c.Request.Context(), claims)
		c.Set(ctxKeyClerkClaims, claims)
		c.Set(ctxKeyActorID, claims.Subject)
		c.Next()
	}
}

func formatAllowedDomainsMessage(domains []string) string {
	formatted := make([]string, 0, len(domains))
	for _, d := range domains {
		if trimmed := strings.TrimSpace(d); trimmed != "" {
			formatted = append(formatted, "@"+trimmed)
		}
	}
	if len(formatted) == 0 {
		return "email domain is not allowed"
	}
	return "access is restricted to " + strings.Join(formatted, ", ") + " email addresses"
}

func (h *Handler) enforceClerkEmailDomain(c *gin.Context, verifier *tenantcore.ClerkVerifier, claims *tenantcore.ClerkClaims) bool {
	if verifier == nil {
		return true
	}
	email := strings.TrimSpace(claims.Email)
	if email == "" && verifier.HasSecretKey() {
		resolved, errResolve := verifier.ResolveUserEmail(c.Request.Context(), claims.Subject)
		if errResolve != nil {
			if verifier.HasEmailDomainRestriction() {
				c.AbortWithStatusJSON(http.StatusServiceUnavailable, gin.H{"error": "unable to verify user email with clerk"})
				return false
			}
		} else {
			email = strings.TrimSpace(resolved)
		}
	}
	if email == "" {
		if headerEmail := strings.TrimSpace(c.GetHeader("X-Clerk-Email")); headerEmail != "" {
			email = headerEmail
		} else if existing, errGet := h.service.GetUser(c.Request.Context(), claims.Subject); errGet == nil && existing != nil {
			email = strings.TrimSpace(existing.Email)
		}
	}
	if verifier.HasEmailDomainRestriction() && !verifier.IsEmailAllowed(email) {
		c.AbortWithStatusJSON(http.StatusForbidden, gin.H{
			"error":                 formatAllowedDomainsMessage(verifier.AllowedEmailDomains()),
			"allowed_email_domains": verifier.AllowedEmailDomains(),
		})
		return false
	}
	if claims.Email == "" && email != "" {
		claims.Email = email
	}
	return true
}

// VerifyClerkAdminRequest validates a bearer token as a Clerk workspace admin JWT
// without writing an HTTP response, allowing management middleware to fall back to
// management-key authentication when the bearer token is not a Clerk admin JWT.
func (h *Handler) VerifyClerkAdminRequest(c *gin.Context, token string) bool {
	if h == nil || h.service == nil || c == nil {
		return false
	}
	token = strings.TrimSpace(token)
	if token == "" {
		return false
	}
	verifier := h.service.Clerk()
	if verifier == nil {
		return false
	}
	claims, errVerify := verifier.VerifyToken(c.Request.Context(), token)
	if errVerify != nil {
		return false
	}
	email := strings.TrimSpace(claims.Email)
	if email == "" && verifier.HasSecretKey() {
		if resolved, errResolve := verifier.ResolveUserEmail(c.Request.Context(), claims.Subject); errResolve == nil {
			email = strings.TrimSpace(resolved)
		}
	}
	if email == "" {
		if headerEmail := strings.TrimSpace(c.GetHeader("X-Clerk-Email")); headerEmail != "" {
			email = headerEmail
		} else if existing, errGet := h.service.GetUser(c.Request.Context(), claims.Subject); errGet == nil && existing != nil {
			email = strings.TrimSpace(existing.Email)
		}
	}
	if verifier.HasEmailDomainRestriction() && !verifier.IsEmailAllowed(email) {
		return false
	}
	if claims.Email == "" && email != "" {
		claims.Email = email
	}
	if !verifier.IsAdmin(claims) {
		return false
	}
	_, _, _ = h.service.EnsureUserFromClerk(c.Request.Context(), claims)
	c.Set(ctxKeyClerkClaims, claims)
	c.Set(ctxKeyActorID, claims.Subject)
	return true
}

func (h *Handler) matchesManagementSecret(candidate string) bool {
	if candidate == "" || h.managementSecretFn == nil {
		return false
	}
	secret := strings.TrimSpace(h.managementSecretFn())
	if secret == "" {
		return false
	}
	if strings.HasPrefix(secret, "$2a$") || strings.HasPrefix(secret, "$2b$") || strings.HasPrefix(secret, "$2y$") {
		return bcrypt.CompareHashAndPassword([]byte(secret), []byte(candidate)) == nil
	}
	return subtle.ConstantTimeCompare([]byte(secret), []byte(candidate)) == 1
}

func (h *Handler) GetMe(c *gin.Context) {
	claims := claimsFromContext(c)
	if claims == nil {
		c.JSON(http.StatusUnauthorized, gin.H{"error": "unauthorized"})
		return
	}
	ctx := c.Request.Context()
	user, errUser := h.service.GetUser(ctx, claims.Subject)
	if errUser != nil {
		writeServiceError(c, errUser)
		return
	}
	limits, errLimits := h.service.ResolveEffectiveUserLimits(ctx, user.ID)
	if errLimits != nil {
		writeServiceError(c, errLimits)
		return
	}
	usageSummary, errUsage := h.service.GetUserUsageSummary(ctx, user.ID)
	if errUsage != nil {
		writeServiceError(c, errUsage)
		return
	}
	sub, errSub := h.service.EnsureUserSubscription(ctx, user.ID)
	if errSub != nil {
		writeServiceError(c, errSub)
		return
	}
	var plan *tenantcore.SubscriptionPlan
	isAdmin := h.service.Clerk().IsAdmin(claims)
	if sub != nil && sub.PlanID != "" {
		plan, _ = h.service.GetPlan(ctx, sub.PlanID)
		plan = sanitizePlanForUser(plan, isAdmin)
	}
	c.JSON(http.StatusOK, gin.H{
		"user":             user,
		"is_admin":         isAdmin,
		"effective_limits": limits,
		"usage":            usageSummary,
		"subscription":     sub,
		"plan":             plan,
	})
}

type updateProfileRequest struct {
	Email string `json:"email"`
}

func (h *Handler) UpdateMyProfile(c *gin.Context) {
	claims := claimsFromContext(c)
	if claims == nil {
		c.JSON(http.StatusUnauthorized, gin.H{"error": "unauthorized"})
		return
	}
	var req updateProfileRequest
	if errDecode := decodeJSON(c.Request.Body, &req); errDecode != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid request body"})
		return
	}
	if verifier := h.service.Clerk(); verifier != nil && verifier.HasEmailDomainRestriction() && !verifier.IsEmailAllowed(req.Email) {
		c.JSON(http.StatusForbidden, gin.H{
			"error":                 formatAllowedDomainsMessage(verifier.AllowedEmailDomains()),
			"allowed_email_domains": verifier.AllowedEmailDomains(),
		})
		return
	}
	user, errUpdate := h.service.UpdateUserEmail(c.Request.Context(), claims.Subject, req.Email)
	if errUpdate != nil {
		writeServiceError(c, errUpdate)
		return
	}
	c.JSON(http.StatusOK, gin.H{"user": user})
}

func (h *Handler) ListMyAPIKeys(c *gin.Context) {
	claims := claimsFromContext(c)
	if claims == nil {
		c.JSON(http.StatusUnauthorized, gin.H{"error": "unauthorized"})
		return
	}
	keys, errList := h.service.ListUserAPIKeys(c.Request.Context(), claims.Subject)
	if errList != nil {
		writeServiceError(c, errList)
		return
	}
	if keys == nil {
		keys = []*tenantcore.APIKey{}
	}
	c.JSON(http.StatusOK, gin.H{"api_keys": keys})
}

type createUserKeyRequest struct {
	Name      string                 `json:"name"`
	ExpiresAt *time.Time             `json:"expires_at,omitempty"`
	Limits    *tenantcore.UserLimits `json:"limits,omitempty"`
}

func (h *Handler) CreateMyAPIKey(c *gin.Context) {
	claims := claimsFromContext(c)
	if claims == nil {
		c.JSON(http.StatusUnauthorized, gin.H{"error": "unauthorized"})
		return
	}
	var req createUserKeyRequest
	if errDecode := decodeOptionalJSON(c.Request.Body, &req); errDecode != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid request body"})
		return
	}
	created, errCreate := h.service.CreateUserAPIKey(c.Request.Context(), claims.Subject, req.Name, req.Limits, req.ExpiresAt)
	if errCreate != nil {
		writeServiceError(c, errCreate)
		return
	}
	c.JSON(http.StatusCreated, created)
}

func (h *Handler) RevokeMyAPIKey(c *gin.Context) {
	claims := claimsFromContext(c)
	if claims == nil {
		c.JSON(http.StatusUnauthorized, gin.H{"error": "unauthorized"})
		return
	}
	keyID := strings.TrimSpace(c.Param("id"))
	if errRevoke := h.service.RevokeUserAPIKey(c.Request.Context(), claims.Subject, keyID); errRevoke != nil {
		writeServiceError(c, errRevoke)
		return
	}
	c.JSON(http.StatusOK, gin.H{"status": "revoked", "id": keyID})
}

func (h *Handler) GetMyUsage(c *gin.Context) {
	claims := claimsFromContext(c)
	if claims == nil {
		c.JSON(http.StatusUnauthorized, gin.H{"error": "unauthorized"})
		return
	}
	ctx := c.Request.Context()
	summary, errSummary := h.service.GetUserUsageSummary(ctx, claims.Subject)
	if errSummary != nil {
		writeServiceError(c, errSummary)
		return
	}
	limits, errLimits := h.service.ResolveEffectiveUserLimits(ctx, claims.Subject)
	if errLimits != nil {
		writeServiceError(c, errLimits)
		return
	}
	keys, errKeys := h.service.ListUserAPIKeys(ctx, claims.Subject)
	if errKeys != nil {
		writeServiceError(c, errKeys)
		return
	}
	perKey := make(map[string]tenantcore.UsageSummary, len(keys))
	for _, k := range keys {
		if kSummary, errK := h.service.GetAPIKeyUsageSummary(ctx, k.ID); errK == nil {
			perKey[k.ID] = kSummary
		}
	}
	c.JSON(http.StatusOK, gin.H{
		"usage":            summary,
		"effective_limits": limits,
		"by_api_key":       perKey,
	})
}

func (h *Handler) GetMySubscription(c *gin.Context) {
	claims := claimsFromContext(c)
	if claims == nil {
		c.JSON(http.StatusUnauthorized, gin.H{"error": "unauthorized"})
		return
	}
	ctx := c.Request.Context()
	sub, errSub := h.service.EnsureUserSubscription(ctx, claims.Subject)
	if errSub != nil {
		writeServiceError(c, errSub)
		return
	}
	var plan *tenantcore.SubscriptionPlan
	isAdmin := h.service.Clerk() != nil && h.service.Clerk().IsAdmin(claims)
	if sub != nil && sub.PlanID != "" {
		plan, _ = h.service.GetPlan(ctx, sub.PlanID)
		plan = sanitizePlanForUser(plan, isAdmin)
	}
	c.JSON(http.StatusOK, gin.H{
		"subscription": sub,
		"plan":         plan,
	})
}

func (h *Handler) ListWorkspaceAPIKeys(c *gin.Context) {
	keys, errList := h.service.ListWorkspaceAPIKeys(c.Request.Context())
	if errList != nil {
		writeServiceError(c, errList)
		return
	}
	if keys == nil {
		keys = []*tenantcore.APIKey{}
	}
	c.JSON(http.StatusOK, gin.H{"api_keys": keys})
}

type createWorkspaceKeyRequest struct {
	Name      string     `json:"name"`
	ExpiresAt *time.Time `json:"expires_at,omitempty"`
}

func (h *Handler) CreateWorkspaceAPIKey(c *gin.Context) {
	var req createWorkspaceKeyRequest
	if errDecode := decodeOptionalJSON(c.Request.Body, &req); errDecode != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid request body"})
		return
	}
	actor := actorFromContext(c)
	created, errCreate := h.service.CreateWorkspaceAPIKey(c.Request.Context(), actor, req.Name, req.ExpiresAt)
	if errCreate != nil {
		writeServiceError(c, errCreate)
		return
	}
	c.JSON(http.StatusCreated, created)
}

func (h *Handler) RevokeWorkspaceAPIKey(c *gin.Context) {
	keyID := strings.TrimSpace(c.Param("id"))
	if errRevoke := h.service.RevokeWorkspaceAPIKey(c.Request.Context(), keyID); errRevoke != nil {
		writeServiceError(c, errRevoke)
		return
	}
	c.JSON(http.StatusOK, gin.H{"status": "revoked", "id": keyID})
}

func (h *Handler) GetWorkspaceUsage(c *gin.Context) {
	ctx := c.Request.Context()
	summary, errSummary := h.service.GetWorkspaceUsageSummary(ctx)
	if errSummary != nil {
		writeServiceError(c, errSummary)
		return
	}
	keys, errKeys := h.service.ListWorkspaceAPIKeys(ctx)
	if errKeys != nil {
		writeServiceError(c, errKeys)
		return
	}
	perKey := make(map[string]tenantcore.UsageSummary, len(keys))
	for _, k := range keys {
		if kSummary, errK := h.service.GetAPIKeyUsageSummary(ctx, k.ID); errK == nil {
			perKey[k.ID] = kSummary
		}
	}
	c.JSON(http.StatusOK, gin.H{
		"usage":      summary,
		"by_api_key": perKey,
	})
}

func (h *Handler) ListUsers(c *gin.Context) {
	users, errList := h.service.ListUsers(c.Request.Context())
	if errList != nil {
		writeServiceError(c, errList)
		return
	}
	if users == nil {
		users = []*tenantcore.User{}
	}
	verifier := h.service.Clerk()
	type adminUserEntry struct {
		*tenantcore.User
		IsAdmin bool `json:"is_admin"`
	}
	enriched := make([]adminUserEntry, 0, len(users))
	adminUsers := make([]adminUserEntry, 0)
	for _, u := range users {
		isAdmin := verifier != nil && (verifier.IsAdminUserID(u.ID) || verifier.IsAdminRole(u.Role) || verifier.IsAdminEmail(u.Email))
		entry := adminUserEntry{User: u, IsAdmin: isAdmin}
		enriched = append(enriched, entry)
		if isAdmin {
			adminUsers = append(adminUsers, entry)
		}
	}
	adminIDs := []string{}
	if verifier != nil {
		adminIDs = verifier.AdminUserIDs()
	}
	c.JSON(http.StatusOK, gin.H{
		"users":          enriched,
		"admin_users":    adminUsers,
		"admin_user_ids": adminIDs,
	})
}

type importUserAPIKeyRequest struct {
	Name      string                 `json:"name"`
	Key       string                 `json:"key"`
	Limits    *tenantcore.UserLimits `json:"limits,omitempty"`
	ExpiresAt *time.Time             `json:"expires_at,omitempty"`
}

func (h *Handler) ImportUserAPIKey(c *gin.Context) {
	userID := strings.TrimSpace(c.Param("user_id"))
	var req importUserAPIKeyRequest
	if errDecode := decodeJSON(c.Request.Body, &req); errDecode != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid request body"})
		return
	}
	key, errImport := h.service.ImportUserAPIKey(c.Request.Context(), userID, actorFromContext(c), req.Name, req.Key, req.Limits, req.ExpiresAt)
	if errImport != nil {
		writeServiceError(c, errImport)
		return
	}
	c.JSON(http.StatusCreated, gin.H{"api_key": key})
}

type updateUserLimitsRequest struct {
	Limits *tenantcore.UserLimits `json:"limits"`
}

func (h *Handler) UpdateUserLimits(c *gin.Context) {
	userID := strings.TrimSpace(c.Param("user_id"))
	var req updateUserLimitsRequest
	if errDecode := decodeJSON(c.Request.Body, &req); errDecode != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid request body"})
		return
	}
	updated, errUpdate := h.service.UpdateUserLimits(c.Request.Context(), userID, req.Limits)
	if errUpdate != nil {
		writeServiceError(c, errUpdate)
		return
	}
	c.JSON(http.StatusOK, gin.H{"user": updated})
}

type setUserDisabledRequest struct {
	Disabled bool `json:"disabled"`
}

func (h *Handler) SetUserDisabled(c *gin.Context) {
	userID := strings.TrimSpace(c.Param("user_id"))
	var req setUserDisabledRequest
	if errDecode := decodeJSON(c.Request.Body, &req); errDecode != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid request body"})
		return
	}
	updated, errUpdate := h.service.SetUserDisabled(c.Request.Context(), userID, req.Disabled)
	if errUpdate != nil {
		writeServiceError(c, errUpdate)
		return
	}
	c.JSON(http.StatusOK, gin.H{"user": updated})
}

func (h *Handler) ListPlans(c *gin.Context) {
	ctx := c.Request.Context()
	force := strings.EqualFold(strings.TrimSpace(c.Query("refresh")), "1") ||
		strings.EqualFold(strings.TrimSpace(c.Query("refresh")), "true")
	h.syncProviderAccountPlans(ctx, force)

	plans, errList := h.service.ListPlans(ctx)
	if errList != nil {
		writeServiceError(c, errList)
		return
	}
	type adminPlanEntry struct {
		*tenantcore.SubscriptionPlan
		Provider string `json:"provider,omitempty"`
		Account  string `json:"account,omitempty"`
	}
	entries := make([]adminPlanEntry, 0, len(plans))
	for _, p := range plans {
		if p == nil {
			continue
		}
		entry := adminPlanEntry{SubscriptionPlan: p}
		if p.Metadata != nil {
			entry.Provider = strings.TrimSpace(p.Metadata["provider"])
			entry.Account = strings.TrimSpace(p.Metadata["account"])
		}
		entries = append(entries, entry)
	}
	c.JSON(http.StatusOK, gin.H{"plans": entries})
}

func (h *Handler) syncProviderAccountPlans(ctx context.Context, forceRefresh bool) {
	if h == nil || h.service == nil {
		return
	}
	quotas, _, ok := h.providerQuotas(ctx, forceRefresh)
	if !ok {
		return
	}
	seenIDs := make(map[string]struct{}, len(quotas))
	for _, q := range quotas {
		planName := strings.TrimSpace(q.Plan)
		if planName == "" {
			continue
		}
		planID := buildProviderPlanID(q.Provider, planName, q.Account)
		if planID == "" {
			continue
		}
		seenIDs[planID] = struct{}{}

		existing, errGet := h.service.GetPlan(ctx, planID)
		var plan *tenantcore.SubscriptionPlan
		if errGet == nil && existing != nil {
			cloned := *existing
			meta := make(map[string]string, len(existing.Metadata)+4)
			for k, v := range existing.Metadata {
				meta[k] = v
			}
			meta["source"] = "provider_account"
			meta["provider"] = strings.TrimSpace(q.Provider)
			meta["account"] = strings.TrimSpace(q.Account)
			meta["account_plan"] = planName
			cloned.Name = planName
			cloned.Active = !q.Disabled
			cloned.Metadata = meta
			plan = &cloned
		} else {
			plan = &tenantcore.SubscriptionPlan{
				ID:          planID,
				Name:        planName,
				Description: "Auto-synced from connected " + providerDisplayName(q.Provider) + " account.",
				Active:      !q.Disabled,
				Metadata: map[string]string{
					"source":       "provider_account",
					"provider":     strings.TrimSpace(q.Provider),
					"account":      strings.TrimSpace(q.Account),
					"account_plan": planName,
				},
			}
		}
		_, _ = h.service.UpsertPlan(ctx, plan)
	}

	existingPlans, errList := h.service.ListPlans(ctx)
	if errList != nil {
		return
	}
	for _, p := range existingPlans {
		if p == nil || p.Metadata == nil || p.Metadata["source"] != "provider_account" {
			continue
		}
		if _, stillPresent := seenIDs[p.ID]; !stillPresent && p.Active {
			cloned := *p
			cloned.Active = false
			_, _ = h.service.UpsertPlan(ctx, &cloned)
		}
	}
}

func sanitizePlanSlug(s string) string {
	s = strings.ToLower(strings.TrimSpace(s))
	if s == "" {
		return ""
	}
	var b strings.Builder
	prevDash := false
	for _, r := range s {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') {
			b.WriteRune(r)
			prevDash = false
		} else if !prevDash && b.Len() > 0 {
			b.WriteByte('-')
			prevDash = true
		}
	}
	return strings.Trim(b.String(), "-")
}

func buildProviderPlanID(provider, planName, account string) string {
	parts := make([]string, 0, 3)
	if p := sanitizePlanSlug(provider); p != "" {
		parts = append(parts, p)
	}
	if pl := sanitizePlanSlug(planName); pl != "" {
		parts = append(parts, pl)
	}
	if acc := sanitizePlanSlug(account); acc != "" {
		parts = append(parts, acc)
	}
	return strings.Join(parts, "-")
}

func sanitizePlanForUser(plan *tenantcore.SubscriptionPlan, isAdmin bool) *tenantcore.SubscriptionPlan {
	if plan == nil || isAdmin || plan.Metadata == nil {
		return plan
	}
	if _, hasAccount := plan.Metadata["account"]; !hasAccount {
		return plan
	}
	cloned := *plan
	meta := make(map[string]string, len(plan.Metadata))
	for k, v := range plan.Metadata {
		if k == "account" {
			continue
		}
		meta[k] = v
	}
	cloned.Metadata = meta
	return &cloned
}

func (h *Handler) UpsertPlan(c *gin.Context) {
	planID := strings.TrimSpace(c.Param("plan_id"))
	var plan tenantcore.SubscriptionPlan
	if errDecode := decodeJSON(c.Request.Body, &plan); errDecode != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid request body"})
		return
	}
	plan.ID = planID
	if plan.Name == "" {
		plan.Name = planID
	}
	saved, errSave := h.service.UpsertPlan(c.Request.Context(), &plan)
	if errSave != nil {
		writeServiceError(c, errSave)
		return
	}
	c.JSON(http.StatusOK, gin.H{"plan": saved})
}

func (h *Handler) UpsertUserSubscription(c *gin.Context) {
	userID := strings.TrimSpace(c.Param("user_id"))
	var sub tenantcore.UserSubscription
	if errDecode := decodeJSON(c.Request.Body, &sub); errDecode != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid request body"})
		return
	}
	sub.UserID = userID
	saved, errSave := h.service.UpsertUserSubscription(c.Request.Context(), &sub)
	if errSave != nil {
		writeServiceError(c, errSave)
		return
	}
	c.JSON(http.StatusOK, gin.H{"subscription": saved})
}

func addUsageSummary(dst *tenantcore.UsageSummary, src tenantcore.UsageSummary) {
	dst.RequestsMinute += src.RequestsMinute
	dst.RequestsDay += src.RequestsDay
	dst.RequestsMonth += src.RequestsMonth
	dst.TokensDay += src.TokensDay
	dst.TokensMonth += src.TokensMonth
	dst.TotalRequests += src.TotalRequests
	dst.TotalTokens += src.TotalTokens
}

// GetAdminOverallUsage returns company-wide usage across all users and workspace keys,
// along with a per-user breakdown against each user's effective limits.
func (h *Handler) GetAdminOverallUsage(c *gin.Context) {
	ctx := c.Request.Context()
	users, errUsers := h.service.ListUsers(ctx)
	if errUsers != nil {
		writeServiceError(c, errUsers)
		return
	}
	wsUsage, errWS := h.service.GetWorkspaceUsageSummary(ctx)
	if errWS != nil {
		writeServiceError(c, errWS)
		return
	}
	wsKeys, errWSKeys := h.service.ListWorkspaceAPIKeys(ctx)
	if errWSKeys != nil {
		writeServiceError(c, errWSKeys)
		return
	}
	activeWSKeys := 0
	for _, k := range wsKeys {
		if k != nil && k.RevokedAt == nil && !k.Disabled {
			activeWSKeys++
		}
	}

	type userUsageBreakdown struct {
		User            *tenantcore.User        `json:"user"`
		IsAdmin         bool                    `json:"is_admin"`
		Usage           tenantcore.UsageSummary `json:"usage"`
		EffectiveLimits tenantcore.UserLimits   `json:"effective_limits"`
		TotalKeys       int                     `json:"total_keys"`
		ActiveKeys      int                     `json:"active_keys"`
	}

	verifier := h.service.Clerk()
	var usersTotal tenantcore.UsageSummary
	var overall tenantcore.UsageSummary
	addUsageSummary(&overall, wsUsage)

	activeUsers := 0
	totalUserKeys := 0
	activeUserKeys := 0
	byUser := make([]userUsageBreakdown, 0, len(users))

	for _, u := range users {
		if u == nil {
			continue
		}
		if !u.Disabled {
			activeUsers++
		}
		uUsage, _ := h.service.GetUserUsageSummary(ctx, u.ID)
		uLimits, _ := h.service.ResolveEffectiveUserLimits(ctx, u.ID)
		uKeys, _ := h.service.ListUserAPIKeys(ctx, u.ID)
		uActiveKeys := 0
		for _, k := range uKeys {
			if k != nil && k.RevokedAt == nil && !k.Disabled {
				uActiveKeys++
			}
		}
		totalUserKeys += len(uKeys)
		activeUserKeys += uActiveKeys
		addUsageSummary(&usersTotal, uUsage)
		addUsageSummary(&overall, uUsage)

		isAdmin := verifier != nil && (verifier.IsAdminUserID(u.ID) || verifier.IsAdminRole(u.Role) || verifier.IsAdminEmail(u.Email))
		byUser = append(byUser, userUsageBreakdown{
			User:            u,
			IsAdmin:         isAdmin,
			Usage:           uUsage,
			EffectiveLimits: uLimits,
			TotalKeys:       len(uKeys),
			ActiveKeys:      uActiveKeys,
		})
	}

	c.JSON(http.StatusOK, gin.H{
		"overall":               overall,
		"users_total":           usersTotal,
		"workspace_total":       wsUsage,
		"total_users":           len(byUser),
		"active_users":          activeUsers,
		"total_user_keys":       totalUserKeys,
		"active_user_keys":      activeUserKeys,
		"total_workspace_keys":  len(wsKeys),
		"active_workspace_keys": activeWSKeys,
		"by_user":               byUser,
	})
}

// AdminListUserAPIKeys lists all sub API keys belonging to a specific user along with per-key usage.
func (h *Handler) AdminListUserAPIKeys(c *gin.Context) {
	ctx := c.Request.Context()
	userID := strings.TrimSpace(c.Param("user_id"))
	keys, errList := h.service.ListUserAPIKeys(ctx, userID)
	if errList != nil {
		writeServiceError(c, errList)
		return
	}
	if keys == nil {
		keys = []*tenantcore.APIKey{}
	}
	byKey := make(map[string]tenantcore.UsageSummary, len(keys))
	for _, k := range keys {
		if kSummary, errK := h.service.GetAPIKeyUsageSummary(ctx, k.ID); errK == nil {
			byKey[k.ID] = kSummary
		}
	}
	c.JSON(http.StatusOK, gin.H{
		"api_keys":   keys,
		"by_api_key": byKey,
	})
}

// AdminCreateUserAPIKey creates a new sub API key tied to a specific user.
func (h *Handler) AdminCreateUserAPIKey(c *gin.Context) {
	userID := strings.TrimSpace(c.Param("user_id"))
	var req createUserKeyRequest
	if errDecode := decodeOptionalJSON(c.Request.Body, &req); errDecode != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid request body"})
		return
	}
	created, errCreate := h.service.CreateUserAPIKey(c.Request.Context(), userID, req.Name, req.Limits, req.ExpiresAt)
	if errCreate != nil {
		writeServiceError(c, errCreate)
		return
	}
	c.JSON(http.StatusCreated, created)
}

// AdminRevokeUserAPIKey revokes a specific user's sub API key.
func (h *Handler) AdminRevokeUserAPIKey(c *gin.Context) {
	userID := strings.TrimSpace(c.Param("user_id"))
	keyID := strings.TrimSpace(c.Param("id"))
	if errRevoke := h.service.RevokeUserAPIKey(c.Request.Context(), userID, keyID); errRevoke != nil {
		writeServiceError(c, errRevoke)
		return
	}
	c.JSON(http.StatusOK, gin.H{"status": "revoked", "id": keyID})
}

// AdminListProviderAccounts lists all upstream provider credentials managed by this server.
func (h *Handler) AdminListProviderAccounts(c *gin.Context) {
	if h.mgmtHandler == nil {
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": "provider account management is unavailable"})
		return
	}
	h.mgmtHandler.ListAuthFiles(c)
}

// AdminUploadProviderAccount uploads an upstream provider credential JSON file.
func (h *Handler) AdminUploadProviderAccount(c *gin.Context) {
	if h.mgmtHandler == nil {
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": "provider account management is unavailable"})
		return
	}
	h.mgmtHandler.UploadAuthFileV8(c)
	h.InvalidateProviderQuotaCache()
}

// AdminPatchProviderAccountStatus enables or disables an upstream provider account.
func (h *Handler) AdminPatchProviderAccountStatus(c *gin.Context) {
	if h.mgmtHandler == nil {
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": "provider account management is unavailable"})
		return
	}
	h.mgmtHandler.PatchAuthFileStatus(c)
	h.InvalidateProviderQuotaCache()
}

// AdminDeleteProviderAccount deletes an upstream provider account by ?name=...
func (h *Handler) AdminDeleteProviderAccount(c *gin.Context) {
	if h.mgmtHandler == nil {
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": "provider account management is unavailable"})
		return
	}
	h.mgmtHandler.DeleteAuthFileV8(c)
	h.InvalidateProviderQuotaCache()
}

// AdminStartProviderOAuth starts an upstream provider OAuth/device login flow.
func (h *Handler) AdminStartProviderOAuth(c *gin.Context) {
	if h.mgmtHandler == nil {
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": "provider account management is unavailable"})
		return
	}
	h.mgmtHandler.StartOAuthV8(c)
}

// AdminSubmitProviderOAuthCallback submits a pasted OAuth redirect URL / callback code.
func (h *Handler) AdminSubmitProviderOAuthCallback(c *gin.Context) {
	if h.mgmtHandler == nil {
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": "provider account management is unavailable"})
		return
	}
	h.mgmtHandler.PostOAuthCallbackV8(c)
	h.InvalidateProviderQuotaCache()
}

// AdminGetProviderOAuthStatus polls the status of an in-progress provider OAuth flow.
func (h *Handler) AdminGetProviderOAuthStatus(c *gin.Context) {
	if h.mgmtHandler == nil {
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": "provider account management is unavailable"})
		return
	}
	h.mgmtHandler.GetAuthStatus(c)
}

func claimsFromContext(c *gin.Context) *tenantcore.ClerkClaims {
	if c == nil {
		return nil
	}
	val, exists := c.Get(ctxKeyClerkClaims)
	if !exists {
		return nil
	}
	claims, _ := val.(*tenantcore.ClerkClaims)
	return claims
}

func actorFromContext(c *gin.Context) string {
	if c == nil {
		return ""
	}
	if val, exists := c.Get(ctxKeyActorID); exists {
		if s, ok := val.(string); ok {
			return s
		}
	}
	return ""
}

func extractBearer(header string) string {
	trimmed := strings.TrimSpace(header)
	if trimmed == "" {
		return ""
	}
	parts := strings.SplitN(trimmed, " ", 2)
	if len(parts) == 2 && strings.EqualFold(parts[0], "bearer") {
		return strings.TrimSpace(parts[1])
	}
	return ""
}

func decodeJSON(r io.Reader, dst any) error {
	if r == nil {
		return errors.New("empty body")
	}
	data, errRead := io.ReadAll(io.LimitReader(r, maxJSONBodyBytes))
	if errRead != nil {
		return errRead
	}
	if len(strings.TrimSpace(string(data))) == 0 {
		return errors.New("empty body")
	}
	return json.Unmarshal(data, dst)
}

func decodeOptionalJSON(r io.Reader, dst any) error {
	if r == nil {
		return nil
	}
	data, errRead := io.ReadAll(io.LimitReader(r, maxJSONBodyBytes))
	if errRead != nil {
		return errRead
	}
	if len(strings.TrimSpace(string(data))) == 0 {
		return nil
	}
	return json.Unmarshal(data, dst)
}

func writeServiceError(c *gin.Context, err error) {
	switch {
	case errors.Is(err, tenantcore.ErrNotFound):
		c.JSON(http.StatusNotFound, gin.H{"error": err.Error()})
	case errors.Is(err, tenantcore.ErrForbidden):
		c.JSON(http.StatusForbidden, gin.H{"error": err.Error()})
	case errors.Is(err, tenantcore.ErrInvalidArgument):
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
	default:
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
	}
}
