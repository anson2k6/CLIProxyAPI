package tenant

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rsa"
	"crypto/sha256"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/MoeForge/moego/base64"
	"github.com/MoeForge/moego/json"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/config"
)

const (
	defaultJWKSCacheTTL   = 15 * time.Minute
	defaultJWKSFetchLimit = 10 * time.Second
	defaultClockSkew      = 30 * time.Second
)

// ClerkClaims holds the verified claims extracted from a Clerk session JWT.
type ClerkClaims struct {
	Subject         string `json:"sub"`
	Issuer          string `json:"iss"`
	ExpiresAt       int64  `json:"exp"`
	NotBefore       int64  `json:"nbf"`
	IssuedAt        int64  `json:"iat"`
	AuthorizedParty string `json:"azp"`
	Email           string `json:"email"`
	OrgID           string `json:"org_id"`
	OrgRole         string `json:"org_role"`
	Role            string `json:"role"`
	SessionID       string `json:"sid"`
}

// ClerkVerifier verifies Clerk session JWTs against Clerk's JWKS endpoint.
type ClerkVerifier struct {
	jwksURL             string
	issuer              string
	authorizedParties   map[string]struct{}
	adminRoles          map[string]struct{}
	adminUserIDs        map[string]struct{}
	adminEmails         map[string]struct{}
	allowedEmailDomains []string
	allowedDomainSet    map[string]struct{}
	secretKey           string

	httpClient *http.Client
	nowFunc    func() time.Time
	cacheTTL   time.Duration

	mu         sync.RWMutex
	keys       map[string]crypto.PublicKey
	fetchedAt  time.Time
	emailCache map[string]cachedClerkEmail
}

type cachedClerkEmail struct {
	email     string
	fetchedAt time.Time
}

// ClerkFrontendAPIFromPublishableKey decodes the Clerk Frontend API host from a
// Clerk publishable key (pk_test_<base64(domain$)> or pk_live_<base64(domain$)>).
func ClerkFrontendAPIFromPublishableKey(pubKey string) string {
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
	return strings.TrimSuffix(strings.TrimSpace(string(decoded)), "$")
}

// NewClerkVerifier constructs a ClerkVerifier from TenantClerkConfig.
// Returns nil if neither PublishableKey, JWKS URL, nor Issuer is configured.
func NewClerkVerifier(cfg config.TenantClerkConfig, extraAdminUserIDs []string, httpClient *http.Client) *ClerkVerifier {
	issuer := strings.TrimRight(strings.TrimSpace(cfg.Issuer), "/")
	if issuer == "" {
		if frontendAPI := ClerkFrontendAPIFromPublishableKey(cfg.PublishableKey); frontendAPI != "" {
			issuer = "https://" + frontendAPI
		}
	}
	jwksURL := strings.TrimSpace(cfg.JWKSURL)
	if jwksURL == "" && issuer != "" {
		jwksURL = issuer + "/.well-known/jwks.json"
	}
	if jwksURL == "" {
		return nil
	}

	azpSet := make(map[string]struct{}, len(cfg.AuthorizedParties))
	for _, azp := range cfg.AuthorizedParties {
		if trimmed := strings.TrimSpace(azp); trimmed != "" {
			azpSet[trimmed] = struct{}{}
		}
	}

	roles := cfg.AdminRoles
	if len(roles) == 0 {
		roles = []string{"org:admin", "admin"}
	}
	roleSet := make(map[string]struct{}, len(roles))
	for _, r := range roles {
		if trimmed := strings.ToLower(strings.TrimSpace(r)); trimmed != "" {
			roleSet[trimmed] = struct{}{}
		}
	}

	adminUsers := make(map[string]struct{}, len(cfg.AdminUserIDs)+len(extraAdminUserIDs))
	for _, id := range cfg.AdminUserIDs {
		if trimmed := strings.TrimSpace(id); trimmed != "" {
			adminUsers[trimmed] = struct{}{}
		}
	}
	for _, id := range extraAdminUserIDs {
		if trimmed := strings.TrimSpace(id); trimmed != "" {
			adminUsers[trimmed] = struct{}{}
		}
	}

	adminEmails := make(map[string]struct{}, len(cfg.AdminEmails))
	for _, email := range cfg.AdminEmails {
		if trimmed := strings.ToLower(strings.TrimSpace(email)); trimmed != "" {
			adminEmails[trimmed] = struct{}{}
		}
	}

	allowedDomainSet := make(map[string]struct{}, len(cfg.AllowedEmailDomains))
	allowedDomains := make([]string, 0, len(cfg.AllowedEmailDomains))
	for _, rawDomain := range cfg.AllowedEmailDomains {
		domain := strings.ToLower(strings.TrimPrefix(strings.TrimSpace(rawDomain), "@"))
		if domain == "" {
			continue
		}
		if _, exists := allowedDomainSet[domain]; !exists {
			allowedDomainSet[domain] = struct{}{}
			allowedDomains = append(allowedDomains, domain)
		}
	}

	if httpClient == nil {
		// Timeout is permitted here because JWKS fetch is part of credential/auth acquisition.
		httpClient = &http.Client{Timeout: defaultJWKSFetchLimit}
	}

	return &ClerkVerifier{
		jwksURL:             jwksURL,
		issuer:              issuer,
		authorizedParties:   azpSet,
		adminRoles:          roleSet,
		adminUserIDs:        adminUsers,
		adminEmails:         adminEmails,
		allowedEmailDomains: allowedDomains,
		allowedDomainSet:    allowedDomainSet,
		secretKey:           strings.TrimSpace(cfg.SecretKey),
		httpClient:          httpClient,
		nowFunc:             time.Now,
		cacheTTL:            defaultJWKSCacheTTL,
		keys:                make(map[string]crypto.PublicKey),
		emailCache:          make(map[string]cachedClerkEmail),
	}
}

// SetNowFunc overrides the clock used for JWT and JWKS cache expiration checks (for tests).
func (v *ClerkVerifier) SetNowFunc(fn func() time.Time) {
	if v != nil && fn != nil {
		v.nowFunc = fn
	}
}

// IsAdmin reports whether the verified Clerk claims grant workspace admin privileges.
func (v *ClerkVerifier) IsAdmin(claims *ClerkClaims) bool {
	if v == nil || claims == nil {
		return false
	}
	if v.IsAdminUserID(claims.Subject) || v.IsAdminEmail(claims.Email) {
		return true
	}
	if role := strings.ToLower(strings.TrimSpace(claims.OrgRole)); role != "" {
		if _, ok := v.adminRoles[role]; ok {
			return true
		}
	}
	if role := strings.ToLower(strings.TrimSpace(claims.Role)); role != "" {
		if _, ok := v.adminRoles[role]; ok {
			return true
		}
	}
	return false
}

// IsAdminUserID reports whether userID is explicitly listed in admin-user-ids.
func (v *ClerkVerifier) IsAdminUserID(userID string) bool {
	if v == nil {
		return false
	}
	_, ok := v.adminUserIDs[strings.TrimSpace(userID)]
	return ok
}

// IsAdminEmail reports whether email is explicitly listed in admin-emails.
func (v *ClerkVerifier) IsAdminEmail(email string) bool {
	if v == nil || len(v.adminEmails) == 0 {
		return false
	}
	_, ok := v.adminEmails[strings.ToLower(strings.TrimSpace(email))]
	return ok
}

// IsAdminRole reports whether role matches a configured admin role.
func (v *ClerkVerifier) IsAdminRole(role string) bool {
	if v == nil {
		return false
	}
	_, ok := v.adminRoles[strings.ToLower(strings.TrimSpace(role))]
	return ok
}

// AdminUserIDs returns the configured list of explicit admin Clerk user IDs.
func (v *ClerkVerifier) AdminUserIDs() []string {
	if v == nil || len(v.adminUserIDs) == 0 {
		return []string{}
	}
	out := make([]string, 0, len(v.adminUserIDs))
	for id := range v.adminUserIDs {
		out = append(out, id)
	}
	return out
}

// AllowedEmailDomains returns a copy of the configured allowed email domains (e.g. ["sudosapient.com"]).
func (v *ClerkVerifier) AllowedEmailDomains() []string {
	if v == nil || len(v.allowedEmailDomains) == 0 {
		return []string{}
	}
	out := make([]string, len(v.allowedEmailDomains))
	copy(out, v.allowedEmailDomains)
	return out
}

// HasEmailDomainRestriction reports whether Clerk access is restricted to specific email domains.
func (v *ClerkVerifier) HasEmailDomainRestriction() bool {
	return v != nil && len(v.allowedDomainSet) > 0
}

// IsEmailAllowed reports whether email satisfies the configured allowed email domains.
// When no allowed email domains are configured, all emails are allowed.
func (v *ClerkVerifier) IsEmailAllowed(email string) bool {
	if v == nil || len(v.allowedDomainSet) == 0 {
		return true
	}
	trimmed := strings.ToLower(strings.TrimSpace(email))
	atIdx := strings.LastIndex(trimmed, "@")
	if atIdx <= 0 || atIdx >= len(trimmed)-1 {
		return false
	}
	if strings.Contains(trimmed[:atIdx], "@") {
		return false
	}
	domain := trimmed[atIdx+1:]
	_, ok := v.allowedDomainSet[domain]
	return ok
}

// HasSecretKey reports whether a Clerk Backend API secret key is configured.
func (v *ClerkVerifier) HasSecretKey() bool {
	return v != nil && v.secretKey != ""
}

type clerkUserResponse struct {
	PrimaryEmailAddressID string `json:"primary_email_address_id"`
	EmailAddresses        []struct {
		ID           string `json:"id"`
		EmailAddress string `json:"email_address"`
	} `json:"email_addresses"`
}

// ResolveUserEmail fetches the authoritative primary email for userID from Clerk's Backend API.
// Returns ("", nil) when no Clerk secret key is configured.
func (v *ClerkVerifier) ResolveUserEmail(ctx context.Context, userID string) (string, error) {
	if v == nil || v.secretKey == "" {
		return "", nil
	}
	uid := strings.TrimSpace(userID)
	if uid == "" {
		return "", fmt.Errorf("empty clerk user id")
	}
	now := v.nowFunc()
	v.mu.RLock()
	if cached, ok := v.emailCache[uid]; ok && now.Sub(cached.fetchedAt) < v.cacheTTL {
		v.mu.RUnlock()
		return cached.email, nil
	}
	v.mu.RUnlock()

	if ctx == nil {
		ctx = context.Background()
	}
	req, errReq := http.NewRequestWithContext(ctx, http.MethodGet, "https://api.clerk.com/v1/users/"+uid, nil)
	if errReq != nil {
		return "", fmt.Errorf("create clerk user request: %w", errReq)
	}
	req.Header.Set("Authorization", "Bearer "+v.secretKey)
	resp, errDo := v.httpClient.Do(req)
	if errDo != nil {
		return "", fmt.Errorf("fetch clerk user: %w", errDo)
	}
	defer func() {
		if errClose := resp.Body.Close(); errClose != nil {
			_ = errClose
		}
	}()
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("clerk user endpoint returned status %d", resp.StatusCode)
	}
	body, errRead := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if errRead != nil {
		return "", fmt.Errorf("read clerk user body: %w", errRead)
	}
	var userResp clerkUserResponse
	if errUnmarshal := json.Unmarshal(body, &userResp); errUnmarshal != nil {
		return "", fmt.Errorf("decode clerk user json: %w", errUnmarshal)
	}
	var resolved string
	for _, entry := range userResp.EmailAddresses {
		if entry.ID != "" && entry.ID == userResp.PrimaryEmailAddressID {
			resolved = strings.TrimSpace(entry.EmailAddress)
			break
		}
	}
	if resolved == "" && len(userResp.EmailAddresses) > 0 {
		resolved = strings.TrimSpace(userResp.EmailAddresses[0].EmailAddress)
	}
	v.mu.Lock()
	v.emailCache[uid] = cachedClerkEmail{email: resolved, fetchedAt: now}
	v.mu.Unlock()
	return resolved, nil
}

type jwtHeader struct {
	Alg string `json:"alg"`
	Kid string `json:"kid"`
	Typ string `json:"typ"`
}

// VerifyToken validates a Clerk JWT signature and standard claims.
func (v *ClerkVerifier) VerifyToken(ctx context.Context, rawToken string) (*ClerkClaims, error) {
	if v == nil {
		return nil, ErrClerkNotConfiged
	}
	token := strings.TrimSpace(rawToken)
	if token == "" {
		return nil, fmt.Errorf("%w: empty token", ErrClerkUnverified)
	}
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return nil, fmt.Errorf("%w: malformed jwt", ErrClerkUnverified)
	}

	headerBytes, errHeader := base64.RawURLEncoding.DecodeString(parts[0])
	if errHeader != nil {
		return nil, fmt.Errorf("%w: invalid jwt header encoding", ErrClerkUnverified)
	}
	var hdr jwtHeader
	if errUnmarshalHdr := json.Unmarshal(headerBytes, &hdr); errUnmarshalHdr != nil {
		return nil, fmt.Errorf("%w: invalid jwt header json", ErrClerkUnverified)
	}
	if hdr.Alg != "RS256" && hdr.Alg != "ES256" {
		return nil, fmt.Errorf("%w: unsupported jwt alg %q", ErrClerkUnverified, hdr.Alg)
	}

	payloadBytes, errPayload := base64.RawURLEncoding.DecodeString(parts[1])
	if errPayload != nil {
		return nil, fmt.Errorf("%w: invalid jwt payload encoding", ErrClerkUnverified)
	}
	sigBytes, errSig := base64.RawURLEncoding.DecodeString(parts[2])
	if errSig != nil {
		return nil, fmt.Errorf("%w: invalid jwt signature encoding", ErrClerkUnverified)
	}

	pubKey, errKey := v.getPublicKey(ctx, hdr.Kid)
	if errKey != nil {
		return nil, fmt.Errorf("%w: %v", ErrClerkUnverified, errKey)
	}

	signingInput := []byte(parts[0] + "." + parts[1])
	if errVerify := verifyJWTSignature(hdr.Alg, pubKey, signingInput, sigBytes); errVerify != nil {
		return nil, fmt.Errorf("%w: %v", ErrClerkUnverified, errVerify)
	}

	var claims ClerkClaims
	if errClaims := json.Unmarshal(payloadBytes, &claims); errClaims != nil {
		return nil, fmt.Errorf("%w: invalid jwt claims json", ErrClerkUnverified)
	}
	if strings.TrimSpace(claims.Subject) == "" {
		return nil, fmt.Errorf("%w: missing sub claim", ErrClerkUnverified)
	}

	now := v.nowFunc().UTC()
	if claims.ExpiresAt > 0 && now.After(time.Unix(claims.ExpiresAt, 0).Add(defaultClockSkew)) {
		return nil, fmt.Errorf("%w: token expired", ErrClerkUnverified)
	}
	if claims.NotBefore > 0 && now.Before(time.Unix(claims.NotBefore, 0).Add(-defaultClockSkew)) {
		return nil, fmt.Errorf("%w: token not yet valid", ErrClerkUnverified)
	}
	if v.issuer != "" && strings.TrimRight(strings.TrimSpace(claims.Issuer), "/") != v.issuer {
		return nil, fmt.Errorf("%w: issuer mismatch", ErrClerkUnverified)
	}
	if len(v.authorizedParties) > 0 {
		if _, ok := v.authorizedParties[strings.TrimSpace(claims.AuthorizedParty)]; !ok {
			return nil, fmt.Errorf("%w: authorized party mismatch", ErrClerkUnverified)
		}
	}

	return &claims, nil
}

func verifyJWTSignature(alg string, pubKey crypto.PublicKey, signingInput, sigBytes []byte) error {
	digest := sha256.Sum256(signingInput)
	switch alg {
	case "RS256":
		rsaPub, ok := pubKey.(*rsa.PublicKey)
		if !ok {
			return fmt.Errorf("expected RSA public key for RS256")
		}
		return rsa.VerifyPKCS1v15(rsaPub, crypto.SHA256, digest[:], sigBytes)
	case "ES256":
		ecPub, ok := pubKey.(*ecdsa.PublicKey)
		if !ok {
			return fmt.Errorf("expected ECDSA public key for ES256")
		}
		if len(sigBytes) != 64 {
			return fmt.Errorf("invalid ES256 signature length")
		}
		r := new(big.Int).SetBytes(sigBytes[:32])
		s := new(big.Int).SetBytes(sigBytes[32:])
		if !ecdsa.Verify(ecPub, digest[:], r, s) {
			return fmt.Errorf("invalid ES256 signature")
		}
		return nil
	default:
		return fmt.Errorf("unsupported algorithm %q", alg)
	}
}

func (v *ClerkVerifier) getPublicKey(ctx context.Context, kid string) (crypto.PublicKey, error) {
	now := v.nowFunc()
	v.mu.RLock()
	cacheValid := !v.fetchedAt.IsZero() && now.Sub(v.fetchedAt) < v.cacheTTL
	key, exists := v.lookupKeyLocked(kid)
	v.mu.RUnlock()
	if cacheValid && exists {
		return key, nil
	}

	if errRefresh := v.refreshJWKS(ctx); errRefresh != nil {
		// Fall back to cached key if present when refresh fails.
		if exists {
			return key, nil
		}
		return nil, errRefresh
	}

	v.mu.RLock()
	defer v.mu.RUnlock()
	key, exists = v.lookupKeyLocked(kid)
	if !exists {
		return nil, fmt.Errorf("signing key %q not found in JWKS", kid)
	}
	return key, nil
}

func (v *ClerkVerifier) lookupKeyLocked(kid string) (crypto.PublicKey, bool) {
	if kid != "" {
		k, ok := v.keys[kid]
		return k, ok
	}
	if len(v.keys) == 1 {
		for _, k := range v.keys {
			return k, true
		}
	}
	return nil, false
}

type jwksDocument struct {
	Keys []jwkKey `json:"keys"`
}

type jwkKey struct {
	Kty string `json:"kty"`
	Kid string `json:"kid"`
	Use string `json:"use"`
	Alg string `json:"alg"`
	N   string `json:"n"`
	E   string `json:"e"`
	Crv string `json:"crv"`
	X   string `json:"x"`
	Y   string `json:"y"`
}

func (v *ClerkVerifier) refreshJWKS(ctx context.Context) error {
	if ctx == nil {
		ctx = context.Background()
	}
	req, errReq := http.NewRequestWithContext(ctx, http.MethodGet, v.jwksURL, nil)
	if errReq != nil {
		return fmt.Errorf("create jwks request: %w", errReq)
	}
	resp, errDo := v.httpClient.Do(req)
	if errDo != nil {
		return fmt.Errorf("fetch jwks: %w", errDo)
	}
	defer func() {
		if errClose := resp.Body.Close(); errClose != nil {
			// Best-effort close; response body is already read or discarded.
			_ = errClose
		}
	}()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("jwks endpoint returned status %d", resp.StatusCode)
	}
	body, errRead := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if errRead != nil {
		return fmt.Errorf("read jwks body: %w", errRead)
	}
	var doc jwksDocument
	if errUnmarshal := json.Unmarshal(body, &doc); errUnmarshal != nil {
		return fmt.Errorf("decode jwks json: %w", errUnmarshal)
	}

	parsed := make(map[string]crypto.PublicKey, len(doc.Keys))
	for _, k := range doc.Keys {
		pub, errParse := parseJWKPublicKey(k)
		if errParse != nil {
			continue
		}
		keyID := k.Kid
		if keyID == "" {
			keyID = fmt.Sprintf("_key_%d", len(parsed))
		}
		parsed[keyID] = pub
	}
	if len(parsed) == 0 {
		return fmt.Errorf("jwks contained no usable signing keys")
	}

	v.mu.Lock()
	v.keys = parsed
	v.fetchedAt = v.nowFunc()
	v.mu.Unlock()
	return nil
}

func parseJWKPublicKey(k jwkKey) (crypto.PublicKey, error) {
	switch k.Kty {
	case "RSA":
		nBytes, errN := base64.RawURLEncoding.DecodeString(k.N)
		if errN != nil || len(nBytes) == 0 {
			return nil, fmt.Errorf("invalid RSA modulus")
		}
		eBytes, errE := base64.RawURLEncoding.DecodeString(k.E)
		if errE != nil || len(eBytes) == 0 {
			return nil, fmt.Errorf("invalid RSA exponent")
		}
		n := new(big.Int).SetBytes(nBytes)
		e := int(new(big.Int).SetBytes(eBytes).Int64())
		if e <= 0 {
			return nil, fmt.Errorf("invalid RSA exponent value")
		}
		return &rsa.PublicKey{N: n, E: e}, nil
	case "EC":
		if k.Crv != "P-256" {
			return nil, fmt.Errorf("unsupported EC curve %q", k.Crv)
		}
		xBytes, errX := base64.RawURLEncoding.DecodeString(k.X)
		if errX != nil || len(xBytes) == 0 {
			return nil, fmt.Errorf("invalid EC x coordinate")
		}
		yBytes, errY := base64.RawURLEncoding.DecodeString(k.Y)
		if errY != nil || len(yBytes) == 0 {
			return nil, fmt.Errorf("invalid EC y coordinate")
		}
		return &ecdsa.PublicKey{
			Curve: elliptic.P256(),
			X:     new(big.Int).SetBytes(xBytes),
			Y:     new(big.Int).SetBytes(yBytes),
		}, nil
	default:
		return nil, fmt.Errorf("unsupported key type %q", k.Kty)
	}
}
