// Package orgidauthplugin is a Traefik middleware plugin that authorises
// requests by checking the client IP against per-organisation allowlists
// stored in Valkey.
package orgidauthplugin

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"
)

type Config struct {
	RedisAddr             string `json:"redisAddr,omitempty"`
	RedisUsername         string `json:"redisUsername,omitempty"`
	RedisPassword         string `json:"redisPassword,omitempty"`
	OrgHeader             string `json:"orgHeader,omitempty"`
	PoolSize              int    `json:"poolSize,omitempty"`
	MaxConnIdleTime       string `json:"maxConnIdleTime,omitempty"`
	PoolWaitTimeout       string `json:"poolWaitTimeout,omitempty"`
	CacheTTL              string `json:"cacheTTL,omitempty"`
	CacheMaxSize          int    `json:"cacheMaxSize,omitempty"`
	OrgCacheMaxSize       int    `json:"orgCacheMaxSize,omitempty"`
	ClusterMode           bool   `json:"clusterMode,omitempty"`
	TLSMode               string `json:"tlsMode,omitempty"`
	KeyPrefix             string `json:"keyPrefix,omitempty"`
	FailOpen              bool   `json:"failOpen,omitempty"`
	RequestTimeout        string `json:"requestTimeout,omitempty"`
	Global                bool   `json:"global,omitempty"`
	TrustCloudflareHeader bool   `json:"trustCloudflareHeader,omitempty"`
}

func CreateConfig() *Config {
	return &Config{
		RedisAddr:       "valkey-redis-master.traefik.svc.cluster.local:6379",
		RedisUsername:   "",
		RedisPassword:   "traefik",
		OrgHeader:       "X-Org",
		PoolSize:        500,
		MaxConnIdleTime: "5m",
		PoolWaitTimeout: "500ms",
		CacheTTL:        "10m",
		CacheMaxSize:    100000,
		OrgCacheMaxSize: 10000,
		ClusterMode:     true,
		TLSMode:         "secure",
		KeyPrefix:       "uuid",
		FailOpen:        true,
		RequestTimeout:  "5s",
	}
}

func (c *Config) Validate() error {
	if c.PoolSize <= 0 {
		return fmt.Errorf("poolSize must be positive, got %d", c.PoolSize)
	}
	if c.CacheMaxSize <= 0 {
		return fmt.Errorf("cacheMaxSize must be positive, got %d", c.CacheMaxSize)
	}
	if c.OrgCacheMaxSize <= 0 {
		return fmt.Errorf("orgCacheMaxSize must be positive, got %d", c.OrgCacheMaxSize)
	}
	if c.OrgHeader == "" {
		return fmt.Errorf("orgHeader cannot be empty")
	}
	if _, err := time.ParseDuration(c.MaxConnIdleTime); err != nil {
		return fmt.Errorf("invalid maxConnIdleTime '%s': %w", c.MaxConnIdleTime, err)
	}
	if d, err := time.ParseDuration(c.PoolWaitTimeout); err != nil {
		return fmt.Errorf("invalid poolWaitTimeout '%s': %w", c.PoolWaitTimeout, err)
	} else if d <= 0 {
		return fmt.Errorf("poolWaitTimeout must be positive, got '%s'", c.PoolWaitTimeout)
	}
	if d, err := time.ParseDuration(c.CacheTTL); err != nil {
		return fmt.Errorf("invalid cacheTTL '%s': %w", c.CacheTTL, err)
	} else if d <= 0 {
		return fmt.Errorf("cacheTTL must be positive, got '%s'", c.CacheTTL)
	}
	if d, err := time.ParseDuration(c.RequestTimeout); err != nil {
		return fmt.Errorf("invalid requestTimeout '%s': %w", c.RequestTimeout, err)
	} else if d <= 0 {
		return fmt.Errorf("requestTimeout must be positive, got '%s'", c.RequestTimeout)
	}
	if c.TLSMode == "" {
		c.TLSMode = "secure"
	}
	if c.TLSMode != "disabled" && c.TLSMode != "secure" && c.TLSMode != "insecure" {
		return fmt.Errorf("tlsMode must be 'disabled', 'secure', or 'insecure', got '%s'", c.TLSMode)
	}
	if c.KeyPrefix == "" {
		c.KeyPrefix = "uuid"
	}
	return nil
}

const (
	maxOrgIDLen       = 128
	maxOrgsPerRequest = 10
)

type orgHeaderViolation string

const (
	violationTooManyOrgs  orgHeaderViolation = "too_many_orgs"
	violationInvalidOrgID orgHeaderViolation = "invalid_org_id"
)

const invalidOrgHeaderStatusError = "Invalid organization header"

type OrgIDAuth struct {
	next                  http.Handler
	orgHeader             string
	name                  string
	pool                  *ConnectionPool
	cache                 *IPCache
	orgAllowlistCache     *OrgAllowlistCache
	clusterMode           bool
	tlsMode               string
	keyPrefix             string
	failOpen              bool
	requestTimeout        time.Duration
	global                bool
	trustCloudflareHeader bool
}

// validOrgID reports whether id is 1..maxOrgIDLen bytes of [A-Za-z0-9_-].
func validOrgID(id string) bool {
	if len(id) == 0 || len(id) > maxOrgIDLen {
		return false
	}
	for i := 0; i < len(id); i++ {
		c := id[i]
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_' || c == '-' {
			continue
		}
		return false
	}
	return true
}

// New returns the middleware. Connection pools and caches are shared across
// New calls (Traefik calls New per router on every configuration reload).
// Pools are keyed by address, username, password hash, tlsMode, poolSize,
// maxConnIdleTime and poolWaitTimeout, so poolSize bounds connections per
// Traefik process per Valkey node for each distinct pool configuration.
// Caches are keyed by the endpoint identity plus keyPrefix, cacheTTL,
// cacheMaxSize and orgCacheMaxSize.
func New(ctx context.Context, next http.Handler, config *Config, name string) (http.Handler, error) {
	if config == nil {
		config = CreateConfig()
	}

	if err := config.Validate(); err != nil {
		return nil, fmt.Errorf("invalid config: %w", err)
	}

	maxConnIdleTime, err := time.ParseDuration(config.MaxConnIdleTime)
	if err != nil {
		maxConnIdleTime = 5 * time.Minute
	}

	poolWaitTimeout, err := time.ParseDuration(config.PoolWaitTimeout)
	if err != nil {
		poolWaitTimeout = 2 * time.Second
	}

	cacheTTL, err := time.ParseDuration(config.CacheTTL)
	if err != nil {
		cacheTTL = 30 * time.Second
	}

	requestTimeout, err := time.ParseDuration(config.RequestTimeout)
	if err != nil {
		requestTimeout = 5 * time.Second
	}

	passwordHash := hashPassword(config.RedisPassword)
	pool := getOrCreatePool(poolSettings{
		addr:            config.RedisAddr,
		username:        config.RedisUsername,
		password:        config.RedisPassword,
		passwordHash:    passwordHash,
		tlsMode:         config.TLSMode,
		poolSize:        config.PoolSize,
		maxConnIdleTime: maxConnIdleTime,
		poolWaitTimeout: poolWaitTimeout,
	}, true)

	cacheKey := connIdentityKey(config.RedisAddr, config.RedisUsername, passwordHash, config.TLSMode) +
		"\x00" + config.KeyPrefix +
		"\x00" + cacheTTL.String() +
		"\x00" + strconv.Itoa(config.CacheMaxSize) +
		"\x00" + strconv.Itoa(config.OrgCacheMaxSize)
	caches := getOrCreateCaches(cacheKey, config.CacheMaxSize, config.OrgCacheMaxSize, cacheTTL)

	return &OrgIDAuth{
		next:                  next,
		orgHeader:             config.OrgHeader,
		name:                  name,
		pool:                  pool,
		cache:                 caches.ips,
		orgAllowlistCache:     caches.orgs,
		clusterMode:           config.ClusterMode,
		tlsMode:               config.TLSMode,
		keyPrefix:             config.KeyPrefix,
		failOpen:              config.FailOpen,
		requestTimeout:        requestTimeout,
		global:                config.Global,
		trustCloudflareHeader: config.TrustCloudflareHeader,
	}, nil
}

func (o *OrgIDAuth) ServeHTTP(rw http.ResponseWriter, req *http.Request) {
	if req.Method == http.MethodOptions {
		o.next.ServeHTTP(rw, req)
		return
	}

	ctx, cancel := context.WithTimeout(req.Context(), o.requestTimeout)
	defer cancel()

	select {
	case <-ctx.Done():
		http.Error(rw, "Request cancelled", http.StatusRequestTimeout)
		return
	default:
	}

	clientIP := o.getClientIP(req)

	orgHeaders := req.Header.Values(o.orgHeader)
	var orgIDs []string

	for _, orgHeader := range orgHeaders {
		if orgHeader != "" {
			if strings.Contains(orgHeader, ",") {
				for _, orgID := range strings.Split(orgHeader, ",") {
					trimmed := strings.TrimSpace(orgID)
					if trimmed != "" {
						orgIDs = append(orgIDs, trimmed)
					}
				}
			} else {
				trimmed := strings.TrimSpace(orgHeader)
				if trimmed != "" {
					orgIDs = append(orgIDs, trimmed)
				}
			}
		}
	}

	if len(orgIDs) == 0 {
		o.next.ServeHTTP(rw, req)
		return
	}

	if len(orgIDs) > maxOrgsPerRequest {
		o.logInvalidOrgHeader(violationTooManyOrgs)
		http.Error(rw, invalidOrgHeaderStatusError, http.StatusForbidden)
		return
	}
	for _, orgID := range orgIDs {
		if !validOrgID(orgID) {
			o.logInvalidOrgHeader(violationInvalidOrgID)
			http.Error(rw, invalidOrgHeaderStatusError, http.StatusForbidden)
			return
		}
	}

	for _, orgID := range orgIDs {

		select {
		case <-ctx.Done():
			http.Error(rw, "Request timeout", http.StatusRequestTimeout)
			return
		default:
		}

		cacheKey := orgID + "\x00" + clientIP
		if cached, ok := o.cache.get(cacheKey); ok {
			if cached {
				o.next.ServeHTTP(rw, req)
				return
			}
			continue
		}

		allowed, shouldCache, allowlistExpiry := o.isIPAllowedForOrg(ctx, orgID, clientIP)

		if shouldCache {
			expiresAt := time.Now().Add(o.cache.cacheTTL)
			if allowlistExpiry.Before(expiresAt) {
				expiresAt = allowlistExpiry
			}
			o.cache.set(cacheKey, allowed, expiresAt)
		}

		if allowed {
			o.next.ServeHTTP(rw, req)
			return
		}

	}

	http.Error(rw, "IP not allowed for any organization", http.StatusForbidden)
}

func getHeaderCaseInsensitive(headers http.Header, name string) string {
	lower := strings.ToLower(name)
	for k, v := range headers {
		if strings.ToLower(k) == lower && len(v) > 0 {
			return v[0]
		}
	}
	return ""
}

func (o *OrgIDAuth) getClientIP(req *http.Request) string {
	if o.trustCloudflareHeader {
		if cf := getHeaderCaseInsensitive(req.Header, "cf-connecting-ip"); cf != "" && isValidIP(cf) {
			return cf
		}
	}

	if o.global {
		if fwd := getHeaderCaseInsensitive(req.Header, "forwarded"); fwd != "" {
			for _, part := range strings.Split(fwd, ";") {
				part = strings.TrimSpace(part)
				lower := strings.ToLower(part)
				if strings.HasPrefix(lower, "for=") {
					ip := part[4:]
					ip = strings.Trim(ip, `"`)
					if bracketIdx := strings.Index(ip, "["); bracketIdx >= 0 {
						if endBracket := strings.Index(ip, "]"); endBracket > bracketIdx {
							ip = ip[bracketIdx+1 : endBracket]
						}
					}
					if host, _, err := net.SplitHostPort(ip); err == nil {
						ip = host
					}
					if isValidIP(ip) {
						return ip
					}
				}
			}
		}
	}

	if xri := getHeaderCaseInsensitive(req.Header, "x-real-ip"); xri != "" && isValidIP(xri) {
		return xri
	}

	if host, _, err := net.SplitHostPort(req.RemoteAddr); err == nil {
		return host
	}
	return req.RemoteAddr
}

func isValidIP(ip string) bool {
	return net.ParseIP(ip) != nil
}

// isIPAllowedForOrg decides whether clientIP is allowed for orgID. It returns
// the decision, whether it may be cached, and the expiry of the allowlist
// entry it was derived from, which bounds the decision's cache lifetime. A
// freshly fetched allowlist is decided from the parsed values directly, never
// from a cache read-back.
func (o *OrgIDAuth) isIPAllowedForOrg(ctx context.Context, orgID, clientIP string) (bool, bool, time.Time) {
	if exactIPs, parsedCIDRs, expiresAt, ok := o.orgAllowlistCache.lookup(orgID); ok {
		return allowlistPermits(exactIPs, parsedCIDRs, clientIP), true, expiresAt
	}

	select {
	case <-ctx.Done():
		o.logLookupFailure(ctx.Err())
		return o.failOpen, false, time.Time{}
	default:
	}

	key := fmt.Sprintf("%s:{%s}:allowed", o.keyPrefix, orgID)

	members, err := o.redisSMembers(ctx, key)
	if err != nil {
		o.logLookupFailure(err)
		return o.failOpen, false, time.Time{}
	}

	exactIPs, parsedCIDRs := parseAllowlist(members)
	expiresAt := time.Now().Add(o.orgAllowlistCache.cacheTTL)
	o.orgAllowlistCache.store(orgID, exactIPs, parsedCIDRs, expiresAt)

	return allowlistPermits(exactIPs, parsedCIDRs, clientIP), true, expiresAt
}

// allowlistPermits reports whether clientIP matches the allowlist. An
// allowlist with no usable entries permits every IP.
func allowlistPermits(exactIPs map[string]struct{}, parsedCIDRs []*net.IPNet, clientIP string) bool {
	if len(exactIPs) == 0 && len(parsedCIDRs) == 0 {
		return true
	}

	if _, found := exactIPs[clientIP]; found {
		return true
	}

	if len(parsedCIDRs) == 0 {
		return false
	}

	clientIPParsed := net.ParseIP(clientIP)
	if clientIPParsed == nil {
		return false
	}

	for _, ipnet := range parsedCIDRs {
		if ipnet.Contains(clientIPParsed) {
			return true
		}
	}

	return false
}

// redisSMembers returns the complete member set of key or an error; a
// partial set is never returned. Only an array of non-null bulk strings is
// accepted.
func (o *OrgIDAuth) redisSMembers(ctx context.Context, key string) ([]string, error) {
	reply, err := o.command(ctx, "SMEMBERS", key)
	if err != nil {
		return nil, fmt.Errorf("SMEMBERS: %w", err)
	}
	if reply.kind != '*' || reply.null || !reply.allBulk {
		return nil, fmt.Errorf("%w: SMEMBERS reply is not an array of bulk strings", errProtocol)
	}
	return reply.items, nil
}

// parseAllowlist splits members into exact IPs and parsed CIDR blocks,
// skipping blanks and invalid CIDRs.
func parseAllowlist(members []string) (map[string]struct{}, []*net.IPNet) {
	exactIPs := make(map[string]struct{}, len(members))
	parsedCIDRs := make([]*net.IPNet, 0)

	for _, member := range members {
		member = strings.TrimSpace(member)
		if member == "" {
			continue
		}
		if strings.Contains(member, "/") {
			_, ipnet, err := net.ParseCIDR(member)
			if err != nil {
				continue
			}
			parsedCIDRs = append(parsedCIDRs, ipnet)
		} else {
			exactIPs[member] = struct{}{}
		}
	}

	return exactIPs, parsedCIDRs
}

const (
	cacheEvictionPercent = 10
	minEvictionCount     = 1
)

type CacheEntry struct {
	allowed   bool
	expiresAt time.Time
	lastUsed  time.Time
}

type IPCache struct {
	entries       map[string]*CacheEntry
	mutex         sync.RWMutex
	maxSize       int
	cacheTTL      time.Duration
	lastAccess    time.Time
	evictionScans int
}

type OrgAllowlistEntry struct {
	exactIPs    map[string]struct{}
	parsedCIDRs []*net.IPNet
	expiresAt   time.Time
	lastUsed    time.Time
}

type OrgAllowlistCache struct {
	entries       map[string]*OrgAllowlistEntry
	mutex         sync.RWMutex
	maxSize       int
	cacheTTL      time.Duration
	lastAccess    time.Time
	evictionScans int
}

// sharedCaches holds the caches shared by every middleware instance with the
// same cache registry key. lastHandedOut is guarded by cacheRegistryMu.
type sharedCaches struct {
	ips           *IPCache
	orgs          *OrgAllowlistCache
	cacheTTL      time.Duration
	lastHandedOut time.Time
}

var (
	cacheRegistryMu sync.Mutex
	cacheRegistry   = map[string]*sharedCaches{}
)

// getOrCreateCaches returns the IP and allowlist caches shared under key,
// creating them if absent. Registry entries neither handed out nor read or
// written for more than twice their cacheTTL are dropped first; instances
// already holding them are unaffected.
func getOrCreateCaches(key string, maxSize, orgMaxSize int, cacheTTL time.Duration) *sharedCaches {
	now := time.Now()

	cacheRegistryMu.Lock()
	defer cacheRegistryMu.Unlock()

	for k, c := range cacheRegistry {
		if now.Sub(c.lastActive()) > 2*c.cacheTTL {
			delete(cacheRegistry, k)
		}
	}

	if existing, ok := cacheRegistry[key]; ok {
		existing.lastHandedOut = now
		return existing
	}

	caches := &sharedCaches{
		ips: &IPCache{
			entries:    make(map[string]*CacheEntry),
			maxSize:    maxSize,
			cacheTTL:   cacheTTL,
			lastAccess: now,
		},
		orgs: &OrgAllowlistCache{
			entries:    make(map[string]*OrgAllowlistEntry),
			maxSize:    orgMaxSize,
			cacheTTL:   cacheTTL,
			lastAccess: now,
		},
		cacheTTL:      cacheTTL,
		lastHandedOut: now,
	}
	cacheRegistry[key] = caches
	return caches
}

// lastActive returns the latest of the handout time and both caches' last
// access. Callers must hold cacheRegistryMu.
func (c *sharedCaches) lastActive() time.Time {
	latest := c.lastHandedOut
	if t := c.ips.lastAccessed(); t.After(latest) {
		latest = t
	}
	if t := c.orgs.lastAccessed(); t.After(latest) {
		latest = t
	}
	return latest
}

func (c *IPCache) get(key string) (bool, bool) {
	now := time.Now()

	c.mutex.Lock()
	defer c.mutex.Unlock()

	c.lastAccess = now
	entry, exists := c.entries[key]
	if !exists {
		return false, false
	}

	if now.After(entry.expiresAt) {
		delete(c.entries, key)
		return false, false
	}

	entry.lastUsed = now

	return entry.allowed, true
}

func (c *IPCache) set(key string, allowed bool, expiresAt time.Time) {
	now := time.Now()

	c.mutex.Lock()
	defer c.mutex.Unlock()

	c.lastAccess = now
	if _, exists := c.entries[key]; !exists && len(c.entries) >= c.maxSize {
		c.evict()
	}

	c.entries[key] = &CacheEntry{
		allowed:   allowed,
		expiresAt: expiresAt,
		lastUsed:  now,
	}
}

// evict removes expired entries, then arbitrary entries (map iteration
// order) until the cache is at its low watermark, so each O(n) scan is
// followed by at least maxSize/cacheEvictionPercent inserts without one.
// Callers must hold the mutex.
func (c *IPCache) evict() {
	c.evictionScans++
	now := time.Now()
	for key, entry := range c.entries {
		if now.After(entry.expiresAt) {
			delete(c.entries, key)
		}
	}

	excess := len(c.entries) - evictionWatermark(c.maxSize)
	for key := range c.entries {
		if excess <= 0 {
			break
		}
		delete(c.entries, key)
		excess--
	}
}

// evictionWatermark returns the size a full cache of maxSize is trimmed to.
func evictionWatermark(maxSize int) int {
	drop := maxSize / cacheEvictionPercent
	if drop < minEvictionCount {
		drop = minEvictionCount
	}
	return maxSize - drop
}

// lastAccessed returns the time of the last get or set.
func (c *IPCache) lastAccessed() time.Time {
	c.mutex.Lock()
	defer c.mutex.Unlock()
	return c.lastAccess
}

func (c *OrgAllowlistCache) get(orgID string) (map[string]struct{}, []*net.IPNet, bool) {
	exactIPs, parsedCIDRs, _, ok := c.lookup(orgID)
	return exactIPs, parsedCIDRs, ok
}

// lookup returns the cached allowlist for orgID and its expiry.
func (c *OrgAllowlistCache) lookup(orgID string) (map[string]struct{}, []*net.IPNet, time.Time, bool) {
	now := time.Now()

	c.mutex.Lock()
	defer c.mutex.Unlock()

	c.lastAccess = now
	entry, exists := c.entries[orgID]
	if !exists {
		return nil, nil, time.Time{}, false
	}

	if now.After(entry.expiresAt) {
		delete(c.entries, orgID)
		return nil, nil, time.Time{}, false
	}

	entry.lastUsed = now

	return entry.exactIPs, entry.parsedCIDRs, entry.expiresAt, true
}

// lastAccessed returns the time of the last lookup or store.
func (c *OrgAllowlistCache) lastAccessed() time.Time {
	c.mutex.Lock()
	defer c.mutex.Unlock()
	return c.lastAccess
}

func (c *OrgAllowlistCache) set(orgID string, members []string, expiresAt time.Time) {
	exactIPs, parsedCIDRs := parseAllowlist(members)
	c.store(orgID, exactIPs, parsedCIDRs, expiresAt)
}

// store caches an already parsed allowlist for orgID.
func (c *OrgAllowlistCache) store(orgID string, exactIPs map[string]struct{}, parsedCIDRs []*net.IPNet, expiresAt time.Time) {
	now := time.Now()

	c.mutex.Lock()
	defer c.mutex.Unlock()

	c.lastAccess = now
	if _, exists := c.entries[orgID]; !exists && len(c.entries) >= c.maxSize {
		c.evict()
	}

	c.entries[orgID] = &OrgAllowlistEntry{
		exactIPs:    exactIPs,
		parsedCIDRs: parsedCIDRs,
		expiresAt:   expiresAt,
		lastUsed:    now,
	}
}

// evict removes expired entries, then arbitrary entries until the cache is
// at its low watermark. Callers must hold the mutex.
func (c *OrgAllowlistCache) evict() {
	c.evictionScans++
	now := time.Now()
	for key, entry := range c.entries {
		if now.After(entry.expiresAt) {
			delete(c.entries, key)
		}
	}

	excess := len(c.entries) - evictionWatermark(c.maxSize)
	for key := range c.entries {
		if excess <= 0 {
			break
		}
		delete(c.entries, key)
		excess--
	}
}

const (
	redisReadTimeout  = 1 * time.Second
	redisWriteTimeout = 1 * time.Second
)

// Connection is one pooled Valkey connection. The reader is created once per
// net.Conn so buffered reply bytes are never lost between commands; reused
// reports whether the connection has completed at least one command.
type Connection struct {
	conn     net.Conn
	reader   *bufio.Reader
	lastUsed time.Time
	inUse    bool
	reused   bool
}

// isTimeout reports whether err is a deadline or context timeout/cancellation.
func isTimeout(err error) bool {
	if errors.Is(err, context.DeadlineExceeded) || errors.Is(err, context.Canceled) || errors.Is(err, os.ErrDeadlineExceeded) {
		return true
	}
	var netErr net.Error
	return errors.As(err, &netErr) && netErr.Timeout()
}

// isStaleConnErr reports whether err looks like a peer-closed connection
// (EOF, reset, broken pipe, closed) rather than a timeout. ECONNRESET and
// EPIPE are matched as non-timeout *net.OpError because syscall is a
// restricted import for Traefik Yaegi plugins.
func isStaleConnErr(err error) bool {
	if err == nil || isTimeout(err) {
		return false
	}
	if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) || errors.Is(err, net.ErrClosed) {
		return true
	}
	var opErr *net.OpError
	return errors.As(err, &opErr)
}

// opDeadline returns now+timeout, or the context deadline if that is sooner.
func opDeadline(ctx context.Context, timeout time.Duration) time.Time {
	deadline := time.Now().Add(timeout)
	if ctxDeadline, ok := ctx.Deadline(); ok && ctxDeadline.Before(deadline) {
		return ctxDeadline
	}
	return deadline
}

// roundTrip writes one command and reads its complete reply within the
// read/write timeouts, bounded by the context deadline. Error replies are
// returned as a reply with kind '-' and a nil error because the stream stays
// in sync. retryable is true only when the failure looks like a peer-closed
// connection and no reply byte had been received.
func (c *Connection) roundTrip(ctx context.Context, args []string) (respReply, bool, error) {
	if err := c.conn.SetWriteDeadline(opDeadline(ctx, redisWriteTimeout)); err != nil {
		return respReply{}, false, fmt.Errorf("set write deadline: %w", err)
	}
	if _, err := c.conn.Write(encodeCommand(args)); err != nil {
		return respReply{}, isStaleConnErr(err), fmt.Errorf("write %s: %w", args[0], err)
	}
	if err := c.conn.SetReadDeadline(opDeadline(ctx, redisReadTimeout)); err != nil {
		return respReply{}, false, fmt.Errorf("set read deadline: %w", err)
	}
	if _, err := c.reader.Peek(1); err != nil {
		return respReply{}, isStaleConnErr(err), fmt.Errorf("read %s reply: %w", args[0], err)
	}
	reply, err := readReply(c.reader)
	if err != nil {
		return respReply{}, false, fmt.Errorf("read %s reply: %w", args[0], err)
	}
	return reply, false, nil
}

// execute runs args on c, preceded by ASKING when asking is true. Only a
// failure of the first command sent can be retryable.
func (c *Connection) execute(ctx context.Context, asking bool, args []string) (respReply, bool, error) {
	if !asking {
		return c.roundTrip(ctx, args)
	}
	reply, retryable, err := c.roundTrip(ctx, []string{"ASKING"})
	if err != nil || reply.kind == '-' {
		return reply, retryable, err
	}
	reply, _, err = c.roundTrip(ctx, args)
	return reply, false, err
}

const (
	redisConnectTimeout = 2 * time.Second
	tcpKeepAlivePeriod  = 30 * time.Second
	poolRetryInterval   = 10 * time.Millisecond
	minReapInterval     = 1 * time.Second
	minPoolGCAfter      = 1 * time.Minute
	poolGCIdleFactor    = 2
)

var (
	errPoolExhausted = errors.New("connection pool exhausted")
	errPoolClosed    = errors.New("connection pool is closing")
	errDial          = errors.New("dial failed")
	errAuth          = errors.New("authentication failed")
)

// ConnectionPool is a bounded set of connections to one Valkey node. Pools are
// shared process-wide through the pool registry and are reaped by a
// background goroutine that closes connections idle for longer than
// maxConnIdleTime. Pools never handed out by New (root is false) exist only
// as redirect targets and are garbage-collected once unused for gcAfter.
type ConnectionPool struct {
	connections     []*Connection
	pendingCount    int
	mutex           sync.Mutex
	available       chan struct{}
	stop            chan struct{}
	key             string
	redisAddr       string
	redisUsername   string
	redisPassword   string
	passwordHash    string
	poolSize        int
	maxConnIdleTime time.Duration
	poolWaitTimeout time.Duration
	tlsMode         string
	closing         bool
	root            bool
	lastCheckout    time.Time
	gcAfter         time.Duration
	redirectMu      sync.Mutex
	redirectTargets map[string]*ConnectionPool
}

// exec runs args on a pooled connection. Any network or protocol error
// removes the connection. If a previously used connection fails with a
// stale-connection signature before any reply byte arrives, the command is
// retried once on a freshly dialled connection, provided the pool has a free
// slot and ctx is still live.
func (p *ConnectionPool) exec(ctx context.Context, asking bool, args []string) (respReply, error) {
	conn, err := p.getConnectionWithContext(ctx)
	if err != nil {
		return respReply{}, err
	}

	reply, retryable, err := conn.execute(ctx, asking, args)
	if err == nil {
		p.returnConnection(conn)
		return reply, nil
	}

	reused := conn.reused
	p.removeConnection(conn)
	if !reused || !retryable || ctx.Err() != nil {
		return respReply{}, err
	}

	fresh, freshErr := p.getFreshConnection(ctx)
	if freshErr != nil {
		return respReply{}, fmt.Errorf("%w; retry: %w", err, freshErr)
	}
	if fresh == nil {
		return respReply{}, err
	}

	reply, _, err = fresh.execute(ctx, asking, args)
	if err != nil {
		p.removeConnection(fresh)
		return respReply{}, fmt.Errorf("retry on fresh connection: %w", err)
	}
	p.returnConnection(fresh)
	return reply, nil
}

func (p *ConnectionPool) getConnectionWithContext(ctx context.Context) (*Connection, error) {
	startTime := time.Now()

	for {

		select {
		case <-ctx.Done():
			return nil, fmt.Errorf("context cancelled: %w", ctx.Err())
		default:
		}

		p.mutex.Lock()

		if p.closing {
			p.mutex.Unlock()
			return nil, errPoolClosed
		}
		p.lastCheckout = time.Now()

		for i := len(p.connections) - 1; i >= 0; i-- {
			conn := p.connections[i]
			if !conn.inUse {
				if time.Since(conn.lastUsed) > p.maxConnIdleTime {
					conn.conn.Close()
					p.connections = append(p.connections[:i], p.connections[i+1:]...)
					continue
				}

				conn.inUse = true
				conn.lastUsed = time.Now()
				p.mutex.Unlock()
				return conn, nil
			}
		}

		if len(p.connections)+p.pendingCount < p.poolSize {
			p.pendingCount++
			p.mutex.Unlock()
			return p.dialReserved(ctx)
		}

		p.mutex.Unlock()

		remaining := p.poolWaitTimeout - time.Since(startTime)
		if remaining <= 0 {
			return nil, fmt.Errorf("%w after %v wait", errPoolExhausted, p.poolWaitTimeout)
		}

		select {
		case <-p.available:

			continue
		case <-time.After(poolRetryInterval):

			continue
		case <-ctx.Done():
			return nil, fmt.Errorf("context cancelled while waiting for connection: %w", ctx.Err())
		}
	}
}

// getFreshConnection dials a new in-use connection if the pool has a free
// slot. It returns nil and no error when the pool is full; it never closes
// another connection to make room and never waits.
func (p *ConnectionPool) getFreshConnection(ctx context.Context) (*Connection, error) {
	p.mutex.Lock()
	if p.closing {
		p.mutex.Unlock()
		return nil, errPoolClosed
	}
	if len(p.connections)+p.pendingCount >= p.poolSize {
		p.mutex.Unlock()
		return nil, nil
	}
	p.pendingCount++
	p.lastCheckout = time.Now()
	p.mutex.Unlock()

	return p.dialReserved(ctx)
}

// dialReserved dials a connection for a slot already reserved via
// pendingCount and registers it as in use.
func (p *ConnectionPool) dialReserved(ctx context.Context) (*Connection, error) {
	conn, err := p.createConnection(ctx)

	p.mutex.Lock()
	p.pendingCount--
	if err != nil {
		p.mutex.Unlock()
		p.signalAvailable()
		return nil, fmt.Errorf("create connection: %w", err)
	}
	if p.closing {
		p.mutex.Unlock()
		conn.conn.Close()
		return nil, errPoolClosed
	}
	conn.inUse = true
	p.connections = append(p.connections, conn)
	p.mutex.Unlock()

	return conn, nil
}

// signalAvailable wakes one waiter without blocking; the channel is never closed.
func (p *ConnectionPool) signalAvailable() {
	select {
	case p.available <- struct{}{}:
	default:
	}
}

// returnConnection marks conn idle, or closes it if the pool has been closed.
func (p *ConnectionPool) returnConnection(conn *Connection) {
	p.mutex.Lock()
	if p.closing {
		p.mutex.Unlock()
		if conn.conn != nil {
			conn.conn.Close()
		}
		return
	}
	conn.inUse = false
	conn.reused = true
	conn.lastUsed = time.Now()
	p.mutex.Unlock()

	p.signalAvailable()
}

// removeConnection closes conn and drops it from the pool; safe after Close.
func (p *ConnectionPool) removeConnection(conn *Connection) {
	p.mutex.Lock()
	for i, c := range p.connections {
		if c == conn {
			p.connections = append(p.connections[:i], p.connections[i+1:]...)
			break
		}
	}
	p.mutex.Unlock()

	if conn.conn != nil {
		conn.conn.Close()
	}

	p.signalAvailable()
}

// isClosed reports whether Close has been called.
func (p *ConnectionPool) isClosed() bool {
	p.mutex.Lock()
	defer p.mutex.Unlock()
	return p.closing
}

// touch records a checkout and, if root is true, marks the pool as handed
// out by New. It returns false if the pool is closed.
func (p *ConnectionPool) touch(root bool) bool {
	p.mutex.Lock()
	defer p.mutex.Unlock()
	if p.closing {
		return false
	}
	p.lastCheckout = time.Now()
	if root {
		p.root = true
	}
	return true
}

// reapLoop closes idle connections older than maxConnIdleTime every interval
// and garbage-collects the pool once unused, until the pool is closed.
func (p *ConnectionPool) reapLoop(interval time.Duration) {
	ticker := time.NewTicker(interval)
	defer ticker.Stop()

	for {
		select {
		case <-p.stop:
			return
		case <-ticker.C:
			p.reapIdle()
			p.collectIfUnused(time.Now())
		}
	}
}

// reapIdle closes idle connections unused for longer than maxConnIdleTime.
func (p *ConnectionPool) reapIdle() {
	var expired []*Connection

	p.mutex.Lock()
	kept := p.connections[:0]
	for _, conn := range p.connections {
		if !conn.inUse && time.Since(conn.lastUsed) > p.maxConnIdleTime {
			expired = append(expired, conn)
			continue
		}
		kept = append(kept, conn)
	}
	for i := len(kept); i < len(p.connections); i++ {
		p.connections[i] = nil
	}
	p.connections = kept
	p.mutex.Unlock()

	for _, conn := range expired {
		conn.conn.Close()
	}
}

// collectIfUnused closes and deregisters a non-root pool that has no
// connections and has not been checked out for longer than gcAfter. It
// reports whether the pool was collected. The registry lock is taken before
// the pool lock, matching getOrCreatePool, so collection cannot race a
// concurrent checkout.
func (p *ConnectionPool) collectIfUnused(now time.Time) bool {
	poolRegistryMu.Lock()
	defer poolRegistryMu.Unlock()

	p.mutex.Lock()
	defer p.mutex.Unlock()

	if p.root || p.closing || len(p.connections) != 0 || p.pendingCount != 0 || now.Sub(p.lastCheckout) <= p.gcAfter {
		return false
	}

	p.closing = true
	close(p.stop)
	if poolRegistry[p.key] == p {
		delete(poolRegistry, p.key)
	}
	return true
}

// lastCheckedOut returns the time of the last checkout.
func (p *ConnectionPool) lastCheckedOut() time.Time {
	p.mutex.Lock()
	defer p.mutex.Unlock()
	return p.lastCheckout
}

// closeIfIdle reports whether the pool can be dropped by a redirect map
// because it has no in-use or pending connections. A root pool is left open;
// any other pool is closed and deregistered. The registry lock is taken
// before the pool lock, matching getOrCreatePool.
func (p *ConnectionPool) closeIfIdle() bool {
	var idle []*Connection

	poolRegistryMu.Lock()
	p.mutex.Lock()

	if p.pendingCount != 0 {
		p.mutex.Unlock()
		poolRegistryMu.Unlock()
		return false
	}
	for _, conn := range p.connections {
		if conn.inUse {
			p.mutex.Unlock()
			poolRegistryMu.Unlock()
			return false
		}
	}
	if p.root || p.closing {
		p.mutex.Unlock()
		poolRegistryMu.Unlock()
		return true
	}

	idle = p.connections
	p.connections = nil
	p.closing = true
	close(p.stop)
	if poolRegistry[p.key] == p {
		delete(poolRegistry, p.key)
	}
	p.mutex.Unlock()
	poolRegistryMu.Unlock()

	for _, conn := range idle {
		conn.conn.Close()
	}
	return true
}

// Close closes every connection, stops the reaper and removes the pool from
// the registry. It is idempotent; connections still in use are closed when
// returned or removed.
func (p *ConnectionPool) Close() {
	p.mutex.Lock()
	if p.closing {
		p.mutex.Unlock()
		return
	}
	p.closing = true

	for _, conn := range p.connections {
		if conn != nil && conn.conn != nil {
			conn.conn.Close()
		}
	}
	p.connections = nil
	close(p.stop)
	p.mutex.Unlock()

	poolRegistryMu.Lock()
	if poolRegistry[p.key] == p {
		delete(poolRegistry, p.key)
	}
	poolRegistryMu.Unlock()
}

func (p *ConnectionPool) Stats() map[string]interface{} {
	p.mutex.Lock()
	defer p.mutex.Unlock()

	total := len(p.connections)
	inUse := 0
	idle := 0

	for _, conn := range p.connections {
		if conn == nil {
			continue
		}
		if conn.inUse {
			inUse++
		} else {
			idle++
		}
	}

	utilizationPct := float64(0)
	if p.poolSize > 0 {
		utilizationPct = float64(inUse) / float64(p.poolSize) * 100
	}

	return map[string]interface{}{
		"total":       total,
		"in_use":      inUse,
		"idle":        idle,
		"pending":     p.pendingCount,
		"max_size":    p.poolSize,
		"utilization": utilizationPct,
	}
}

// createConnection dials and, if a password is configured, authenticates a
// new connection, bounded by redisConnectTimeout and ctx.
func (p *ConnectionPool) createConnection(ctx context.Context) (*Connection, error) {
	dialer := &net.Dialer{Timeout: redisConnectTimeout, KeepAlive: tcpKeepAlivePeriod}

	var conn net.Conn
	var err error
	if p.tlsMode == "disabled" {
		conn, err = dialer.DialContext(ctx, "tcp", p.redisAddr)
	} else {
		tlsDialer := &tls.Dialer{
			NetDialer: dialer,
			Config:    &tls.Config{InsecureSkipVerify: p.tlsMode == "insecure"},
		}
		conn, err = tlsDialer.DialContext(ctx, "tcp", p.redisAddr)
	}
	if err != nil {
		return nil, fmt.Errorf("%w: %s: %w", errDial, p.redisAddr, err)
	}

	c := &Connection{
		conn:     conn,
		reader:   bufio.NewReader(conn),
		lastUsed: time.Now(),
	}

	if p.redisPassword != "" {
		authArgs := []string{"AUTH", p.redisPassword}
		if p.redisUsername != "" {
			authArgs = []string{"AUTH", p.redisUsername, p.redisPassword}
		}

		reply, _, err := c.roundTrip(ctx, authArgs)
		if err != nil {
			conn.Close()
			return nil, fmt.Errorf("%w: %w", errAuth, err)
		}
		if reply.kind != '+' {
			conn.Close()
			return nil, fmt.Errorf("%w: %s", errAuth, sanitizeDetail(reply.str))
		}
	}

	return c, nil
}

// poolSettings carries everything needed to create a ConnectionPool.
type poolSettings struct {
	addr            string
	username        string
	password        string
	passwordHash    string
	tlsMode         string
	poolSize        int
	maxConnIdleTime time.Duration
	poolWaitTimeout time.Duration
}

var (
	poolRegistryMu sync.Mutex
	poolRegistry   = map[string]*ConnectionPool{}
)

// hashPassword returns the hex SHA-256 of password so registry keys never hold the secret.
func hashPassword(password string) string {
	sum := sha256.Sum256([]byte(password))
	return hex.EncodeToString(sum[:])
}

// connIdentityKey identifies a Valkey endpoint by address, credentials and TLS mode.
func connIdentityKey(addr, username, passwordHash, tlsMode string) string {
	return addr + "\x00" + username + "\x00" + passwordHash + "\x00" + tlsMode
}

// poolRegistryKey identifies a pool by endpoint identity plus its sizing and timeouts.
func poolRegistryKey(s poolSettings) string {
	return connIdentityKey(s.addr, s.username, s.passwordHash, s.tlsMode) +
		"\x00" + strconv.Itoa(s.poolSize) +
		"\x00" + s.maxConnIdleTime.String() +
		"\x00" + s.poolWaitTimeout.String()
}

// getOrCreatePool returns the live shared pool for s, creating it if none
// exists or the existing one was closed, and records a checkout so the pool
// cannot be garbage-collected immediately. root marks pools handed out by New,
// which are never garbage-collected.
func getOrCreatePool(s poolSettings, root bool) *ConnectionPool {
	key := poolRegistryKey(s)

	poolRegistryMu.Lock()
	defer poolRegistryMu.Unlock()

	if existing, ok := poolRegistry[key]; ok && existing.touch(root) {
		return existing
	}

	pool := newConnectionPool(key, s, root)
	poolRegistry[key] = pool
	return pool
}

// newConnectionPool builds a pool and starts its idle reaper.
func newConnectionPool(key string, s poolSettings, root bool) *ConnectionPool {
	gcAfter := s.maxConnIdleTime * poolGCIdleFactor
	if gcAfter < minPoolGCAfter {
		gcAfter = minPoolGCAfter
	}

	pool := &ConnectionPool{
		connections:     make([]*Connection, 0, min(s.poolSize, maxPreallocItems)),
		available:       make(chan struct{}, 1),
		stop:            make(chan struct{}),
		key:             key,
		redisAddr:       s.addr,
		redisUsername:   s.username,
		redisPassword:   s.password,
		passwordHash:    s.passwordHash,
		poolSize:        s.poolSize,
		maxConnIdleTime: s.maxConnIdleTime,
		poolWaitTimeout: s.poolWaitTimeout,
		tlsMode:         s.tlsMode,
		root:            root,
		lastCheckout:    time.Now(),
		gcAfter:         gcAfter,
		redirectTargets: make(map[string]*ConnectionPool),
	}

	interval := s.maxConnIdleTime / 2
	if interval < minReapInterval {
		interval = minReapInterval
	}
	go pool.reapLoop(interval)

	return pool
}

const (
	maxRedirects     = 2
	maxRedirectPools = 16
)

var (
	errServerReply          = errors.New("server error reply")
	errRedirect             = errors.New("malformed redirect")
	errRedirectLimit        = errors.New("redirect limit exceeded")
	errMovedWithoutCluster  = errors.New("redirect received with clusterMode disabled")
	errTooManyRedirectPools = errors.New("too many redirect target pools")
)

// parseRedirect classifies an error reply. isRedirect is true for MOVED/ASK;
// kind and addr are empty if the redirect is malformed. An empty host is
// resolved to the host of currentAddr.
func parseRedirect(msg, currentAddr string) (string, string, bool) {
	fields := strings.Fields(msg)
	if len(fields) == 0 || (fields[0] != "MOVED" && fields[0] != "ASK") {
		return "", "", false
	}
	if len(fields) != 3 {
		return "", "", true
	}
	addr := fields[2]
	if strings.HasPrefix(addr, ":") {
		if host, _, err := net.SplitHostPort(currentAddr); err == nil {
			addr = net.JoinHostPort(host, addr[1:])
		}
	}
	if _, _, err := net.SplitHostPort(addr); err != nil {
		return "", "", true
	}
	return fields[0], addr, true
}

// poolForAddr returns the shared pool for redirect target addr using this
// instance's credentials, TLS mode and pool settings. At most
// maxRedirectPools live targets are tracked per root pool; when full, the
// least recently checked-out idle target is released to make room.
func (o *OrgIDAuth) poolForAddr(addr string) (*ConnectionPool, error) {
	root := o.pool
	if addr == root.redisAddr {
		return root, nil
	}

	root.redirectMu.Lock()
	defer root.redirectMu.Unlock()

	if p, ok := root.redirectTargets[addr]; ok {
		if p.touch(false) {
			return p, nil
		}
		delete(root.redirectTargets, addr)
	}

	if len(root.redirectTargets) >= maxRedirectPools {
		for a, p := range root.redirectTargets {
			if p.isClosed() {
				delete(root.redirectTargets, a)
			}
		}
	}
	if len(root.redirectTargets) >= maxRedirectPools && !root.releaseOldestRedirectTarget() {
		return nil, fmt.Errorf("%w: limit %d, all busy", errTooManyRedirectPools, maxRedirectPools)
	}

	p := getOrCreatePool(poolSettings{
		addr:            addr,
		username:        root.redisUsername,
		password:        root.redisPassword,
		passwordHash:    root.passwordHash,
		tlsMode:         root.tlsMode,
		poolSize:        root.poolSize,
		maxConnIdleTime: root.maxConnIdleTime,
		poolWaitTimeout: root.poolWaitTimeout,
	}, false)
	root.redirectTargets[addr] = p
	return p, nil
}

// releaseOldestRedirectTarget drops the least recently checked-out redirect
// target that has no in-use or pending connections, closing it unless it is
// also a root pool. It reports whether a slot was freed. Callers must hold
// redirectMu.
func (p *ConnectionPool) releaseOldestRedirectTarget() bool {
	tried := make(map[string]bool, len(p.redirectTargets))
	for len(tried) < len(p.redirectTargets) {
		oldestAddr := ""
		var oldest time.Time
		for addr, target := range p.redirectTargets {
			if tried[addr] {
				continue
			}
			checkout := target.lastCheckedOut()
			if oldestAddr == "" || checkout.Before(oldest) {
				oldestAddr = addr
				oldest = checkout
			}
		}
		tried[oldestAddr] = true
		if p.redirectTargets[oldestAddr].closeIfIdle() {
			delete(p.redirectTargets, oldestAddr)
			return true
		}
	}
	return false
}

// command runs args against the configured node, following up to
// maxRedirects MOVED/ASK redirects through pooled connections when
// clusterMode is enabled. Every error reply, including a redirect received
// with clusterMode disabled, is returned as an error.
func (o *OrgIDAuth) command(ctx context.Context, args ...string) (respReply, error) {
	pool := o.pool
	asking := false
	for hop := 0; hop <= maxRedirects; hop++ {
		reply, err := pool.exec(ctx, asking, args)
		if err != nil {
			return respReply{}, err
		}
		if reply.kind != '-' {
			return reply, nil
		}

		kind, addr, isRedirect := parseRedirect(reply.str, pool.redisAddr)
		if !isRedirect {
			return respReply{}, fmt.Errorf("%w: %s: %s", errServerReply, args[0], sanitizeDetail(reply.str))
		}
		if !o.clusterMode {
			return respReply{}, fmt.Errorf("%w: %s", errMovedWithoutCluster, args[0])
		}
		if kind == "" {
			return respReply{}, fmt.Errorf("%w: %s", errRedirect, args[0])
		}
		next, err := o.poolForAddr(addr)
		if err != nil {
			return respReply{}, err
		}
		pool = next
		asking = kind == "ASK"
	}
	return respReply{}, fmt.Errorf("%w: %s after %d redirects", errRedirectLimit, args[0], maxRedirects)
}

const (
	maxBulkLen       = 64 * 1024
	maxLineLen       = 64 * 1024
	maxArrayLen      = 100000
	maxReplyBytes    = 8 * 1024 * 1024
	maxPreallocItems = 1024
)

var errProtocol = errors.New("RESP protocol error")

// respReply is one parsed RESP2 reply. Arrays may contain bulk strings,
// simple strings, integers and null bulks (as empty strings); allBulk reports
// whether every element was a non-null bulk string. Nested arrays are
// rejected as a protocol error.
type respReply struct {
	kind    byte
	str     string
	integer int64
	items   []string
	allBulk bool
	null    bool
}

// encodeCommand renders args as a RESP array of bulk strings.
func encodeCommand(args []string) []byte {
	var b bytes.Buffer
	b.WriteString("*")
	b.WriteString(strconv.Itoa(len(args)))
	b.WriteString("\r\n")
	for _, arg := range args {
		b.WriteString("$")
		b.WriteString(strconv.Itoa(len(arg)))
		b.WriteString("\r\n")
		b.WriteString(arg)
		b.WriteString("\r\n")
	}
	return b.Bytes()
}

// readLine reads one CRLF-terminated RESP line of at most maxLineLen bytes
// and returns it without the terminator.
func readLine(r *bufio.Reader) (string, error) {
	var long []byte
	var line []byte
	for {
		chunk, err := r.ReadSlice('\n')
		if err == nil {
			if long == nil {
				line = chunk
			} else {
				line = append(long, chunk...)
			}
			break
		}
		if !errors.Is(err, bufio.ErrBufferFull) {
			return "", fmt.Errorf("read reply line: %w", err)
		}
		long = append(long, chunk...)
		if len(long) > maxLineLen {
			return "", fmt.Errorf("%w: reply line exceeds %d bytes", errProtocol, maxLineLen)
		}
	}
	if len(line) > maxLineLen {
		return "", fmt.Errorf("%w: reply line exceeds %d bytes", errProtocol, maxLineLen)
	}
	if len(line) < 2 || line[len(line)-2] != '\r' {
		return "", fmt.Errorf("%w: reply line not CRLF-terminated", errProtocol)
	}
	return string(line[:len(line)-2]), nil
}

// readBulk reads a bulk string body whose header length is lenStr; null is true for $-1.
func readBulk(r *bufio.Reader, lenStr string) (string, bool, error) {
	n, err := strconv.Atoi(lenStr)
	if err != nil {
		return "", false, fmt.Errorf("%w: bulk length %q", errProtocol, lenStr)
	}
	if n < 0 {
		return "", true, nil
	}
	if n > maxBulkLen {
		return "", false, fmt.Errorf("%w: bulk length %d exceeds %d", errProtocol, n, maxBulkLen)
	}
	buf := make([]byte, n+2)
	if _, err := io.ReadFull(r, buf); err != nil {
		return "", false, fmt.Errorf("read bulk body: %w", err)
	}
	if buf[n] != '\r' || buf[n+1] != '\n' {
		return "", false, fmt.Errorf("%w: bulk body not CRLF-terminated", errProtocol)
	}
	return string(buf[:n]), false, nil
}

// readArrayItem reads one array element and returns it as a string and
// whether it was a non-null bulk string.
func readArrayItem(r *bufio.Reader) (string, bool, error) {
	line, err := readLine(r)
	if err != nil {
		return "", false, err
	}
	if len(line) == 0 {
		return "", false, fmt.Errorf("%w: empty array element header", errProtocol)
	}
	switch line[0] {
	case '$':
		s, null, err := readBulk(r, line[1:])
		return s, !null, err
	case '+', ':':
		return line[1:], false, nil
	default:
		return "", false, fmt.Errorf("%w: unsupported array element type %q", errProtocol, line[0])
	}
}

// readReply reads exactly one complete RESP2 reply from r. Any error leaves
// the stream position undefined, so callers must discard the connection.
func readReply(r *bufio.Reader) (respReply, error) {
	line, err := readLine(r)
	if err != nil {
		return respReply{}, err
	}
	if len(line) == 0 {
		return respReply{}, fmt.Errorf("%w: empty reply line", errProtocol)
	}

	switch line[0] {
	case '+', '-':
		return respReply{kind: line[0], str: line[1:]}, nil
	case ':':
		n, err := strconv.ParseInt(line[1:], 10, 64)
		if err != nil {
			return respReply{}, fmt.Errorf("%w: integer reply %q", errProtocol, line)
		}
		return respReply{kind: ':', integer: n}, nil
	case '$':
		s, null, err := readBulk(r, line[1:])
		if err != nil {
			return respReply{}, err
		}
		return respReply{kind: '$', str: s, null: null}, nil
	case '*':
		count, err := strconv.Atoi(line[1:])
		if err != nil {
			return respReply{}, fmt.Errorf("%w: array length %q", errProtocol, line)
		}
		if count < 0 {
			return respReply{kind: '*', null: true}, nil
		}
		if count > maxArrayLen {
			return respReply{}, fmt.Errorf("%w: array length %d exceeds %d", errProtocol, count, maxArrayLen)
		}
		items := make([]string, 0, min(count, maxPreallocItems))
		allBulk := true
		total := 0
		for i := 0; i < count; i++ {
			item, bulk, err := readArrayItem(r)
			if err != nil {
				return respReply{}, fmt.Errorf("array element %d/%d: %w", i, count, err)
			}
			total += len(item)
			if total > maxReplyBytes {
				return respReply{}, fmt.Errorf("%w: reply exceeds %d bytes", errProtocol, maxReplyBytes)
			}
			allBulk = allBulk && bulk
			items = append(items, item)
		}
		return respReply{kind: '*', items: items, allBulk: allBulk}, nil
	default:
		return respReply{}, fmt.Errorf("%w: unknown reply type %q", errProtocol, line[0])
	}
}

type failureReason string

const (
	reasonPoolExhausted        failureReason = "pool_exhausted"
	reasonPoolClosed           failureReason = "pool_closed"
	reasonDialError            failureReason = "dial_error"
	reasonAuthError            failureReason = "auth_error"
	reasonProtocolError        failureReason = "protocol_error"
	reasonServerError          failureReason = "server_error"
	reasonConnectionError      failureReason = "connection_error"
	reasonRedirectError        failureReason = "redirect_error"
	reasonRedirectLimit        failureReason = "redirect_limit"
	reasonMovedWithoutCluster  failureReason = "moved_without_cluster_mode"
	reasonTimeout              failureReason = "timeout"
	reasonTooManyRedirectPools failureReason = "too_many_redirect_pools"
	reasonUnclassified         failureReason = "unclassified"
	reasonInvalidOrgHeader     failureReason = "invalid_org_header"
)

const (
	failureLogInterval = 10 * time.Second
	maxLogDetailLen    = 200
)

const (
	failureLogMessage          = "valkey lookup failed; request resolved by failOpen policy"
	invalidOrgHeaderLogMessage = "request rejected: invalid organization header"
)

var (
	failureLogMu    sync.Mutex
	failureLogLast  = map[string]time.Time{}
	failureLogSkips = map[string]int{}
)

func logJSON(level, msg string, fields map[string]interface{}) {
	entry := map[string]interface{}{
		"time":   time.Now().UTC().Format(time.RFC3339),
		"level":  level,
		"msg":    msg,
		"logger": "orgidauthplugin",
	}
	for k, v := range fields {
		entry[k] = v
	}
	if data, err := json.Marshal(entry); err == nil {
		os.Stdout.WriteString(string(data) + "\n")
	}
}

// classifyFailure maps an error to a bounded reason label for logs.
func classifyFailure(err error) failureReason {
	switch {
	case errors.Is(err, errPoolExhausted):
		return reasonPoolExhausted
	case errors.Is(err, errPoolClosed):
		return reasonPoolClosed
	case errors.Is(err, errDial):
		return reasonDialError
	case errors.Is(err, errAuth):
		return reasonAuthError
	case errors.Is(err, errTooManyRedirectPools):
		return reasonTooManyRedirectPools
	case errors.Is(err, errRedirectLimit):
		return reasonRedirectLimit
	case errors.Is(err, errMovedWithoutCluster):
		return reasonMovedWithoutCluster
	case errors.Is(err, errRedirect):
		return reasonRedirectError
	case errors.Is(err, errServerReply):
		return reasonServerError
	case isTimeout(err):
		return reasonTimeout
	case errors.Is(err, errProtocol):
		return reasonProtocolError
	case err != nil:
		return reasonConnectionError
	default:
		return reasonUnclassified
	}
}

// allowFailureLog reports whether a log line for reason and middleware may
// be emitted at now (at most one per failureLogInterval per pair per
// process) and how many lines were suppressed since the last one.
func allowFailureLog(reason failureReason, middleware string, now time.Time) (bool, int) {
	key := string(reason) + "\x00" + middleware

	failureLogMu.Lock()
	defer failureLogMu.Unlock()

	if last, ok := failureLogLast[key]; ok && now.Sub(last) < failureLogInterval {
		failureLogSkips[key]++
		return false, 0
	}
	skipped := failureLogSkips[key]
	failureLogLast[key] = now
	failureLogSkips[key] = 0
	return true, skipped
}

// sanitizeDetail keeps printable ASCII from s and truncates it to maxLogDetailLen bytes.
func sanitizeDetail(s string) string {
	b := make([]byte, 0, min(len(s), maxLogDetailLen))
	for i := 0; i < len(s) && len(b) < maxLogDetailLen; i++ {
		if s[i] >= 0x20 && s[i] < 0x7f {
			b = append(b, s[i])
		}
	}
	return string(b)
}

// logLookupFailure emits a rate-limited warn line for a failed allowlist
// lookup. It never logs org IDs, client IPs or credentials; error text is
// included only for authentication failures.
func (o *OrgIDAuth) logLookupFailure(err error) {
	reason := classifyFailure(err)
	detail := ""
	if reason == reasonAuthError {
		detail = sanitizeDetail(err.Error())
	}
	o.logWarn(reason, failureLogMessage, detail)
}

// logInvalidOrgHeader emits a rate-limited warn line when a request is
// rejected by org ID validation; violation is a fixed label, never the
// header value.
func (o *OrgIDAuth) logInvalidOrgHeader(violation orgHeaderViolation) {
	o.logWarn(reasonInvalidOrgHeader, invalidOrgHeaderLogMessage, string(violation))
}

// logWarn writes one rate-limited warn line for reason with an optional detail.
func (o *OrgIDAuth) logWarn(reason failureReason, msg, detail string) {
	ok, skipped := allowFailureLog(reason, o.name, time.Now())
	if !ok {
		return
	}
	fields := map[string]interface{}{
		"reason":     string(reason),
		"middleware": o.name,
		"redis_addr": o.pool.redisAddr,
		"fail_open":  o.failOpen,
		"suppressed": skipped,
	}
	if detail != "" {
		fields["detail"] = detail
	}
	logJSON("warn", msg, fields)
}

func min(a, b int) int {
	if a < b {
		return a
	}
	return b
}
