package orgidauthplugin

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

const fakePassword = "secret"

var passwordSeq atomic.Int64

// uniquePassword returns a fake-server-accepted password unique to this process, isolating registry keys between tests.
func uniquePassword() string {
	return fmt.Sprintf("%s-%d", fakePassword, passwordSeq.Add(1))
}

type fakeOpts struct {
	sets       map[string][]string
	raw        map[string]string
	movedMap   map[string]string
	delay      time.Duration
	movedTo    string
	askTo      string
	chunkSize  int
	chunkPause time.Duration
	idleClose  time.Duration
	stall      time.Duration
}

type fakeValkey struct {
	t        *testing.T
	ln       net.Listener
	opts     fakeOpts
	open     atomic.Int64
	accepted atomic.Int64
	smembers atomic.Int64
	asking   atomic.Int64
	stalling atomic.Bool
	mu       sync.Mutex
	conns    map[net.Conn]struct{}
	wg       sync.WaitGroup
}

// newFakeValkey starts a minimal RESP server on loopback and registers its shutdown with t.Cleanup.
func newFakeValkey(t *testing.T, opts fakeOpts) *fakeValkey {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	f := &fakeValkey{t: t, ln: ln, opts: opts, conns: make(map[net.Conn]struct{})}
	f.wg.Add(1)
	go f.acceptLoop()
	t.Cleanup(f.shutdown)
	return f
}

func (f *fakeValkey) addr() string { return f.ln.Addr().String() }

func (f *fakeValkey) acceptLoop() {
	defer f.wg.Done()
	for {
		c, err := f.ln.Accept()
		if err != nil {
			return
		}
		f.accepted.Add(1)
		f.open.Add(1)
		f.mu.Lock()
		f.conns[c] = struct{}{}
		f.mu.Unlock()
		f.wg.Add(1)
		go f.serve(c)
	}
}

func (f *fakeValkey) shutdown() {
	f.ln.Close()
	f.mu.Lock()
	for c := range f.conns {
		c.Close()
	}
	f.mu.Unlock()
	f.wg.Wait()
}

func (f *fakeValkey) serve(c net.Conn) {
	defer f.wg.Done()
	defer func() {
		c.Close()
		f.mu.Lock()
		delete(f.conns, c)
		f.mu.Unlock()
		f.open.Add(-1)
	}()
	r := bufio.NewReader(c)
	for {
		if f.opts.idleClose > 0 {
			c.SetReadDeadline(time.Now().Add(f.opts.idleClose))
		}
		args, err := readRESPCommand(r)
		if err != nil {
			return
		}
		if len(args) == 0 {
			continue
		}
		var reply []byte
		switch strings.ToUpper(args[0]) {
		case "AUTH":
			if strings.HasPrefix(args[len(args)-1], fakePassword) {
				reply = []byte("+OK\r\n")
			} else {
				reply = []byte("-WRONGPASS invalid password\r\n")
			}
		case "ASKING":
			f.asking.Add(1)
			reply = []byte("+OK\r\n")
		case "SMEMBERS":
			f.smembers.Add(1)
			if f.opts.delay > 0 {
				time.Sleep(f.opts.delay)
			}
			if f.stalling.Load() {
				time.Sleep(f.opts.stall)
			}
			reply = f.smembersReply(args)
		default:
			reply = []byte("-ERR unknown command\r\n")
		}
		if err := f.write(c, reply); err != nil {
			return
		}
	}
}

func (f *fakeValkey) smembersReply(args []string) []byte {
	switch {
	case f.opts.movedTo != "":
		return []byte("-MOVED 1234 " + f.opts.movedTo + "\r\n")
	case len(args) == 2 && f.opts.movedMap[args[1]] != "":
		return []byte("-MOVED 1234 " + f.opts.movedMap[args[1]] + "\r\n")
	case f.opts.askTo != "":
		return []byte("-ASK 1234 " + f.opts.askTo + "\r\n")
	case len(args) != 2:
		return []byte("-ERR wrong number of arguments\r\n")
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if raw, ok := f.opts.raw[args[1]]; ok {
		return []byte(raw)
	}
	return encodeArray(f.opts.sets[args[1]])
}

// resetAll aborts every open connection with a TCP RST (SO_LINGER 0).
func (f *fakeValkey) resetAll() {
	f.mu.Lock()
	defer f.mu.Unlock()
	for c := range f.conns {
		if tc, ok := c.(*net.TCPConn); ok {
			tc.SetLinger(0)
		}
		c.Close()
	}
}

// setMembers replaces the members of key while the server is running.
func (f *fakeValkey) setMembers(key string, members []string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.opts.sets[key] = members
}

func (f *fakeValkey) write(c net.Conn, data []byte) error {
	if f.opts.chunkSize <= 0 {
		_, err := c.Write(data)
		return err
	}
	for len(data) > 0 {
		n := f.opts.chunkSize
		if n > len(data) {
			n = len(data)
		}
		if _, err := c.Write(data[:n]); err != nil {
			return err
		}
		data = data[n:]
		if len(data) > 0 {
			time.Sleep(f.opts.chunkPause)
		}
	}
	return nil
}

// readRESPCommand parses one RESP array of bulk strings from r.
func readRESPCommand(r *bufio.Reader) ([]string, error) {
	line, err := r.ReadString('\n')
	if err != nil {
		return nil, err
	}
	line = strings.TrimRight(line, "\r\n")
	if !strings.HasPrefix(line, "*") {
		return nil, fmt.Errorf("unexpected line %q", line)
	}
	n, err := strconv.Atoi(line[1:])
	if err != nil {
		return nil, err
	}
	args := make([]string, 0, n)
	for i := 0; i < n; i++ {
		hdr, err := r.ReadString('\n')
		if err != nil {
			return nil, err
		}
		hdr = strings.TrimRight(hdr, "\r\n")
		if !strings.HasPrefix(hdr, "$") {
			return nil, fmt.Errorf("unexpected bulk header %q", hdr)
		}
		l, err := strconv.Atoi(hdr[1:])
		if err != nil {
			return nil, err
		}
		buf := make([]byte, l+2)
		if _, err := io.ReadFull(r, buf); err != nil {
			return nil, err
		}
		args = append(args, string(buf[:l]))
	}
	return args, nil
}

// encodeArray renders members as a RESP array of bulk strings.
func encodeArray(members []string) []byte {
	var b strings.Builder
	fmt.Fprintf(&b, "*%d\r\n", len(members))
	for _, m := range members {
		fmt.Fprintf(&b, "$%d\r\n%s\r\n", len(m), m)
	}
	return []byte(b.String())
}

// generateIPs returns n distinct IPv4 addresses under 10.0.0.0/8.
func generateIPs(n int) []string {
	ips := make([]string, n)
	for i := range ips {
		ips[i] = fmt.Sprintf("10.%d.%d.%d", (i>>16)&0xff, (i>>8)&0xff, i&0xff)
	}
	return ips
}

// testConfig returns a plain-TCP, single-node config pointing at addr.
func testConfig(addr string, failOpen bool) *Config {
	c := CreateConfig()
	c.RedisAddr = addr
	c.RedisPassword = uniquePassword()
	c.TLSMode = "disabled"
	c.ClusterMode = false
	c.FailOpen = failOpen
	c.PoolSize = 4
	c.RequestTimeout = "2s"
	return c
}

// newPlugin builds the middleware with a next handler that always returns 200.
func newPlugin(t *testing.T, cfg *Config) *OrgIDAuth {
	t.Helper()
	next := http.HandlerFunc(func(rw http.ResponseWriter, _ *http.Request) { rw.WriteHeader(http.StatusOK) })
	h, err := New(context.Background(), next, cfg, "test")
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	o, ok := h.(*OrgIDAuth)
	if !ok {
		t.Fatalf("New returned %T, want *OrgIDAuth", h)
	}
	return o
}

// do sends one request through h with the given client IP and org header and returns the status code.
func do(h http.Handler, ip, org string) int {
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	if ip != "" {
		req.Header.Set("X-Real-IP", ip)
	}
	if org != "" {
		req.Header.Set("X-Org", org)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec.Code
}

// waitFor polls cond until it holds or timeout elapses and reports whether it held.
func waitFor(timeout time.Duration, cond func() bool) bool {
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if cond() {
			return true
		}
		time.Sleep(5 * time.Millisecond)
	}
	return cond()
}

func orgKey(org string) string { return fmt.Sprintf("uuid:{%s}:allowed", org) }

// TestBasicAllowDeny covers exact, CIDR, empty-allowlist, missing-header and multi-org matching.
func TestBasicAllowDeny(t *testing.T) {
	t.Parallel()
	f := newFakeValkey(t, fakeOpts{sets: map[string][]string{
		orgKey("org-a"):     {"1.1.1.1", "2.2.2.2"},
		orgKey("org-b"):     {"192.168.0.0/24"},
		orgKey("org-c"):     {"3.3.3.3"},
		orgKey("org-empty"): {},
	}})
	h := newPlugin(t, testConfig(f.addr(), false))

	cases := []struct {
		name string
		ip   string
		org  string
		want int
	}{
		{"exact allowed", "1.1.1.1", "org-a", http.StatusOK},
		{"exact denied", "9.9.9.9", "org-a", http.StatusForbidden},
		{"cidr allowed", "192.168.0.77", "org-b", http.StatusOK},
		{"cidr denied", "192.168.1.77", "org-b", http.StatusForbidden},
		{"empty allowlist allows", "9.9.9.9", "org-empty", http.StatusOK},
		{"unknown org allows", "9.9.9.9", "org-missing", http.StatusOK},
		{"no org header passes", "9.9.9.9", "", http.StatusOK},
		{"comma orgs any match", "3.3.3.3", "org-a, org-c", http.StatusOK},
		{"comma orgs none match", "8.8.8.8", "org-a,org-c", http.StatusForbidden},
	}
	for _, tc := range cases {
		if got := do(h, tc.ip, tc.org); got != tc.want {
			t.Errorf("%s: status %d, want %d", tc.name, got, tc.want)
		}
	}
}

// TestCacheHitAvoidsSecondLookup asserts a repeated request is served without another SMEMBERS.
func TestCacheHitAvoidsSecondLookup(t *testing.T) {
	t.Parallel()
	f := newFakeValkey(t, fakeOpts{sets: map[string][]string{orgKey("org-a"): {"1.1.1.1"}}})
	h := newPlugin(t, testConfig(f.addr(), false))

	for i := 0; i < 3; i++ {
		if got := do(h, "1.1.1.1", "org-a"); got != http.StatusOK {
			t.Fatalf("request %d: status %d, want 200", i, got)
		}
	}
	if got := do(h, "4.4.4.4", "org-a"); got != http.StatusForbidden {
		t.Fatalf("other IP: status %d, want 403", got)
	}
	if n := f.smembers.Load(); n != 1 {
		t.Fatalf("SMEMBERS calls = %d, want 1", n)
	}
}

// TestPoolLeakAcrossNew asserts that repeated New calls (Traefik reloads) share one connection pool.
func TestPoolLeakAcrossNew(t *testing.T) {
	f := newFakeValkey(t, fakeOpts{sets: map[string][]string{orgKey("org-a"): {"1.1.1.1"}}})
	cfg := testConfig(f.addr(), false)

	const instances = 20
	for i := 0; i < instances; i++ {
		h := newPlugin(t, cfg)
		if got := do(h, "1.1.1.1", "org-a"); got != http.StatusOK {
			t.Fatalf("instance %d: status %d, want 200", i, got)
		}
	}
	time.Sleep(50 * time.Millisecond)
	open, accepted := f.open.Load(), f.accepted.Load()
	t.Logf("after %d New calls: open=%d accepted=%d", instances, open, accepted)
	if open > 1 {
		t.Errorf("open connections = %d after %d New calls, want <= 1 (shared pool)", open, instances)
	}
}

// TestOrphanedPoolIdleConnsReaped asserts idle connections are closed after maxConnIdleTime without further traffic.
func TestOrphanedPoolIdleConnsReaped(t *testing.T) {
	f := newFakeValkey(t, fakeOpts{sets: map[string][]string{orgKey("org-a"): {"1.1.1.1"}}})
	cfg := testConfig(f.addr(), false)
	cfg.MaxConnIdleTime = "50ms"
	h := newPlugin(t, cfg)

	if got := do(h, "1.1.1.1", "org-a"); got != http.StatusOK {
		t.Fatalf("status %d, want 200", got)
	}
	reaped := waitFor(3*time.Second, func() bool { return f.open.Load() == 0 })
	t.Logf("open connections after reaper window with maxConnIdleTime=50ms: %d", f.open.Load())
	if !reaped {
		t.Errorf("idle connection still open after reaper interval")
	}
}

// TestReaperClosesIdleConnsWithoutTraffic asserts the reaper empties a pool of idle connections with no further requests.
func TestReaperClosesIdleConnsWithoutTraffic(t *testing.T) {
	t.Parallel()
	f := newFakeValkey(t, fakeOpts{sets: map[string][]string{orgKey("org-a"): {"1.1.1.1"}}})
	cfg := testConfig(f.addr(), false)
	cfg.MaxConnIdleTime = "50ms"
	o := newPlugin(t, cfg)

	conns := make([]*Connection, 0, 3)
	for i := 0; i < 3; i++ {
		c, err := o.pool.getConnectionWithContext(context.Background())
		if err != nil {
			t.Fatalf("getConnection %d: %v", i, err)
		}
		conns = append(conns, c)
	}
	for _, c := range conns {
		o.pool.returnConnection(c)
	}
	if total := o.pool.Stats()["total"]; total != 3 {
		t.Fatalf("pool total = %v, want 3", total)
	}
	if !waitFor(3*time.Second, func() bool { return o.pool.Stats()["total"] == 0 && f.open.Load() == 0 }) {
		t.Errorf("pool total = %v, server open = %d; want 0 after reaper", o.pool.Stats()["total"], f.open.Load())
	}
}

// TestReturnAfterCloseNoPanic asserts returning or removing an in-flight connection after Close is safe and closes it.
func TestReturnAfterCloseNoPanic(t *testing.T) {
	t.Parallel()
	f := newFakeValkey(t, fakeOpts{})
	cfg := testConfig(f.addr(), false)
	o := newPlugin(t, cfg)

	conn, err := o.pool.getConnectionWithContext(context.Background())
	if err != nil {
		t.Fatalf("getConnection: %v", err)
	}
	conn2, err := o.pool.getConnectionWithContext(context.Background())
	if err != nil {
		t.Fatalf("getConnection: %v", err)
	}
	o.pool.Close()
	o.pool.Close()
	if _, err := o.pool.getConnectionWithContext(context.Background()); err == nil {
		t.Errorf("getConnection after Close succeeded, want error")
	}

	func() {
		defer func() {
			if r := recover(); r != nil {
				t.Fatalf("returnConnection/removeConnection after Close panicked: %v", r)
			}
		}()
		o.pool.returnConnection(conn)
		o.pool.removeConnection(conn2)
	}()
	if !waitFor(time.Second, func() bool { return f.open.Load() == 0 }) {
		t.Errorf("server open connections = %d after Close, want 0", f.open.Load())
	}

	o2 := newPlugin(t, cfg)
	if o2.pool == o.pool {
		t.Errorf("New after Close returned the closed pool")
	}
}

// TestMovedRedirectReusesPooledConnection asserts MOVED is followed through a pooled connection to the target.
func TestMovedRedirectReusesPooledConnection(t *testing.T) {
	t.Parallel()
	const orgs = 30
	sets := make(map[string][]string, orgs)
	for i := 0; i < orgs; i++ {
		sets[orgKey(fmt.Sprintf("org-%d", i))] = []string{fmt.Sprintf("1.1.1.%d", i)}
	}
	target := newFakeValkey(t, fakeOpts{sets: sets})
	source := newFakeValkey(t, fakeOpts{movedTo: target.addr()})
	cfg := testConfig(source.addr(), false)
	cfg.ClusterMode = true
	h := newPlugin(t, cfg)

	for i := 0; i < orgs; i++ {
		org := fmt.Sprintf("org-%d", i)
		if got := do(h, fmt.Sprintf("1.1.1.%d", i), org); got != http.StatusOK {
			t.Errorf("%s allowed IP: status %d, want 200", org, got)
		}
		if got := do(h, "9.9.9.9", org); got != http.StatusForbidden {
			t.Errorf("%s denied IP: status %d, want 403", org, got)
		}
	}
	if n := source.accepted.Load(); n != 1 {
		t.Errorf("source accepts = %d, want 1 (pooled)", n)
	}
	if n := target.accepted.Load(); n != 1 {
		t.Errorf("target accepts = %d after %d redirected misses, want 1 (pooled)", n, orgs)
	}
	if n := target.smembers.Load(); n != orgs {
		t.Errorf("target SMEMBERS = %d, want %d", n, orgs)
	}
}

// TestMovedWithClusterModeDisabledFailMode asserts a MOVED reply outside cluster mode is an error resolved by failOpen and never cached.
func TestMovedWithClusterModeDisabledFailMode(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name     string
		failOpen bool
		want     int
	}{
		{"failOpen true bypasses", true, http.StatusOK},
		{"failOpen false denies", false, http.StatusForbidden},
	}
	for _, tc := range cases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			source := newFakeValkey(t, fakeOpts{movedTo: "127.0.0.1:1"})
			h := newPlugin(t, testConfig(source.addr(), tc.failOpen))

			for i := 0; i < 2; i++ {
				if got := do(h, "9.9.9.9", "org-a"); got != tc.want {
					t.Errorf("request %d: status %d, want %d", i, got, tc.want)
				}
			}
			if n := source.smembers.Load(); n != 2 {
				t.Errorf("SMEMBERS calls = %d, want 2 (MOVED result must not be cached)", n)
			}
			if _, _, ok := h.orgAllowlistCache.get("org-a"); ok {
				t.Errorf("allowlist cached after MOVED with clusterMode disabled")
			}
		})
	}
}

// TestAskRedirectFollowed asserts ASK is followed with ASKING on a pooled target connection and yields the target's answer.
func TestAskRedirectFollowed(t *testing.T) {
	t.Parallel()
	target := newFakeValkey(t, fakeOpts{sets: map[string][]string{
		orgKey("org-a"): {"1.1.1.1"},
		orgKey("org-b"): {"2.2.2.2"},
	}})
	source := newFakeValkey(t, fakeOpts{askTo: target.addr()})
	cfg := testConfig(source.addr(), true)
	cfg.ClusterMode = true
	h := newPlugin(t, cfg)

	if got := do(h, "1.1.1.1", "org-a"); got != http.StatusOK {
		t.Errorf("org-a allowed IP: status %d, want 200", got)
	}
	if got := do(h, "9.9.9.9", "org-a"); got != http.StatusForbidden {
		t.Errorf("org-a denied IP: status %d, want 403 (failOpen must not be used)", got)
	}
	if got := do(h, "9.9.9.9", "org-b"); got != http.StatusForbidden {
		t.Errorf("org-b denied IP: status %d, want 403", got)
	}
	if n := target.asking.Load(); n != 2 {
		t.Errorf("ASKING commands on target = %d, want 2", n)
	}
	if n := target.accepted.Load(); n != 1 {
		t.Errorf("target accepts = %d, want 1 (pooled)", n)
	}
}

// TestCachesSurviveSecondNew asserts a later New call (config reload) reuses the populated caches.
func TestCachesSurviveSecondNew(t *testing.T) {
	t.Parallel()
	f := newFakeValkey(t, fakeOpts{sets: map[string][]string{orgKey("org-a"): {"1.1.1.1"}}})
	cfg := testConfig(f.addr(), false)

	h1 := newPlugin(t, cfg)
	if got := do(h1, "1.1.1.1", "org-a"); got != http.StatusOK {
		t.Fatalf("first instance: status %d, want 200", got)
	}
	h2 := newPlugin(t, cfg)
	if got := do(h2, "1.1.1.1", "org-a"); got != http.StatusOK {
		t.Fatalf("second instance: status %d, want 200", got)
	}
	if got := do(h2, "4.4.4.4", "org-a"); got != http.StatusForbidden {
		t.Fatalf("second instance other IP: status %d, want 403", got)
	}
	if n := f.smembers.Load(); n != 1 {
		t.Errorf("SMEMBERS calls = %d, want 1 (caches shared across New)", n)
	}

	other := *cfg
	other.KeyPrefix = "other"
	h3 := newPlugin(t, &other)
	if h3.orgAllowlistCache == h1.orgAllowlistCache {
		t.Errorf("different keyPrefix shares the allowlist cache")
	}
	if h3.pool != h1.pool {
		t.Errorf("different keyPrefix with same connection settings does not share the pool")
	}
}

// TestConcurrentAcrossInstances drives many goroutines through several New instances and checks results and pool bounds.
func TestConcurrentAcrossInstances(t *testing.T) {
	t.Parallel()
	const orgs = 20
	sets := make(map[string][]string, orgs)
	for i := 0; i < orgs; i++ {
		sets[orgKey(fmt.Sprintf("org-%d", i))] = []string{fmt.Sprintf("10.0.0.%d", i), "192.168.0.0/16"}
	}
	f := newFakeValkey(t, fakeOpts{sets: sets, delay: time.Millisecond})
	cfg := testConfig(f.addr(), false)
	cfg.PoolSize = 4
	cfg.PoolWaitTimeout = "2s"
	cfg.CacheTTL = "20ms"

	instances := make([]*OrgIDAuth, 5)
	for i := range instances {
		instances[i] = newPlugin(t, cfg)
	}

	var wg sync.WaitGroup
	var failures atomic.Int64
	for g := 0; g < 32; g++ {
		wg.Add(1)
		go func(g int) {
			defer wg.Done()
			for i := 0; i < 50; i++ {
				h := instances[(g+i)%len(instances)]
				n := (g*7 + i) % orgs
				org := fmt.Sprintf("org-%d", n)
				if do(h, fmt.Sprintf("10.0.0.%d", n), org) != http.StatusOK {
					failures.Add(1)
				}
				if do(h, "192.168.3.4", org) != http.StatusOK {
					failures.Add(1)
				}
				if do(h, "8.8.8.8", org) != http.StatusForbidden {
					failures.Add(1)
				}
			}
		}(g)
	}
	wg.Wait()

	if n := failures.Load(); n != 0 {
		t.Errorf("%d unexpected statuses", n)
	}
	if n := f.accepted.Load(); n > int64(cfg.PoolSize) {
		t.Errorf("server accepts = %d, want <= poolSize %d across %d instances", n, cfg.PoolSize, len(instances))
	}
	t.Logf("accepts=%d SMEMBERS=%d stats=%v", f.accepted.Load(), f.smembers.Load(), instances[0].pool.Stats())
}

// TestSplitReplyFullSetAndNoDesync asserts a reply delivered over several writes is fully read and leaves the pooled connection in sync.
func TestSplitReplyFullSetAndNoDesync(t *testing.T) {
	big := generateIPs(2000)
	f := newFakeValkey(t, fakeOpts{
		sets: map[string][]string{
			orgKey("org-big"):   big,
			orgKey("org-small"): {"172.16.0.1"},
		},
		chunkSize:  4096,
		chunkPause: 5 * time.Millisecond,
	})
	cfg := testConfig(f.addr(), false)
	cfg.PoolSize = 1
	h := newPlugin(t, cfg)

	last := big[len(big)-1]
	if got := do(h, last, "org-big"); got != http.StatusOK {
		t.Errorf("last member %s of %d-entry allowlist: status %d, want 200", last, len(big), got)
	}
	if got := do(h, "172.16.0.1", "org-small"); got != http.StatusOK {
		t.Errorf("follow-up org on same pooled conn, allowed IP: status %d, want 200", got)
	}
	if got := do(h, "172.16.0.2", "org-small"); got != http.StatusForbidden {
		t.Errorf("follow-up org on same pooled conn, denied IP: status %d, want 403", got)
	}

	exact, _, _ := h.orgAllowlistCache.get("org-big")
	allowed := 0
	for _, ip := range big {
		if _, ok := exact[ip]; ok {
			allowed++
		}
	}
	t.Logf("org-big cached members honoured: %d/%d; SMEMBERS calls=%d accepts=%d", allowed, len(big), f.smembers.Load(), f.accepted.Load())
	if allowed != len(big) {
		t.Errorf("cached allowlist has %d/%d members", allowed, len(big))
	}
}

// TestLargeAllowlistSingleWrite asserts every member of a >4KiB reply delivered in one write is honoured.
func TestLargeAllowlistSingleWrite(t *testing.T) {
	big := generateIPs(400)
	f := newFakeValkey(t, fakeOpts{sets: map[string][]string{orgKey("org-big"): big}})
	h := newPlugin(t, testConfig(f.addr(), false))

	var denied []string
	for _, ip := range big {
		if do(h, ip, "org-big") != http.StatusOK {
			denied = append(denied, ip)
		}
	}
	t.Logf("reply bytes=%d denied=%d/%d SMEMBERS calls=%d", len(encodeArray(big)), len(denied), len(big), f.smembers.Load())
	if len(denied) > 0 {
		t.Errorf("%d allowlisted IPs denied, first few: %v", len(denied), denied[:min(len(denied), 5)])
	}
}

// TestStaleConnAfterServerIdleClose asserts a pooled connection closed by the server is transparently replaced.
func TestStaleConnAfterServerIdleClose(t *testing.T) {
	f := newFakeValkey(t, fakeOpts{
		sets:      map[string][]string{orgKey("org-a"): {"1.1.1.1"}, orgKey("org-b"): {"2.2.2.2"}},
		idleClose: 50 * time.Millisecond,
	})
	h := newPlugin(t, testConfig(f.addr(), false))

	if got := do(h, "1.1.1.1", "org-a"); got != http.StatusOK {
		t.Fatalf("first request: status %d, want 200", got)
	}
	if !waitFor(time.Second, func() bool { return f.open.Load() == 0 }) {
		t.Fatalf("server did not close idle connection")
	}
	got := do(h, "2.2.2.2", "org-b")
	t.Logf("after server idle close: status=%d accepts=%d", got, f.accepted.Load())
	if got != http.StatusOK {
		t.Errorf("request after server idle close: status %d, want 200", got)
	}
}

// TestFailOpenOnPoolExhaustion asserts that a request waiting past poolWaitTimeout is resolved by failOpen.
func TestFailOpenOnPoolExhaustion(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name       string
		failOpen   bool
		wantSecond int
	}{
		{"failOpen true bypasses allowlist", true, http.StatusOK},
		{"failOpen false denies", false, http.StatusForbidden},
	}
	for _, tc := range cases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			f := newFakeValkey(t, fakeOpts{
				sets:  map[string][]string{orgKey("org-a"): {"1.1.1.1"}},
				delay: 300 * time.Millisecond,
			})
			cfg := testConfig(f.addr(), tc.failOpen)
			cfg.PoolSize = 1
			cfg.PoolWaitTimeout = "50ms"
			h := newPlugin(t, cfg)

			first := make(chan int, 1)
			go func() { first <- do(h, "9.9.9.9", "org-a") }()
			if !waitFor(time.Second, func() bool { return f.smembers.Load() == 1 }) {
				t.Fatalf("first request never reached Valkey")
			}
			start := time.Now()
			second := do(h, "9.9.9.9", "org-a")
			elapsed := time.Since(start)
			firstCode := <-first

			if firstCode != http.StatusForbidden {
				t.Errorf("first (holding the only conn): status %d, want 403", firstCode)
			}
			if second != tc.wantSecond {
				t.Errorf("second (pool exhausted): status %d, want %d", second, tc.wantSecond)
			}
			if elapsed > 250*time.Millisecond {
				t.Errorf("second request took %v, want ~poolWaitTimeout", elapsed)
			}
			if n := f.smembers.Load(); n != 1 {
				t.Errorf("SMEMBERS calls = %d, want 1", n)
			}
		})
	}
}

// TestCacheEvictionBounded asserts inserting into full caches stays cheap (no O(n·k) eviction under the mutex).
func TestCacheEvictionBounded(t *testing.T) {
	t.Parallel()
	const maxSize = 50000
	ips := &IPCache{entries: make(map[string]*CacheEntry), maxSize: maxSize, cacheTTL: time.Hour}
	orgs := &OrgAllowlistCache{entries: make(map[string]*OrgAllowlistEntry), maxSize: maxSize, cacheTTL: time.Hour}
	exp := time.Now().Add(time.Hour)

	start := time.Now()
	var slowest time.Duration
	for i := 0; i < 2*maxSize; i++ {
		key := strconv.Itoa(i)
		s := time.Now()
		ips.set(key, true, exp)
		orgs.set(key, []string{"1.1.1.1"}, exp)
		if d := time.Since(s); d > slowest {
			slowest = d
		}
	}
	total := time.Since(start)
	t.Logf("%d inserts into full caches: total=%v slowest set pair=%v", 2*maxSize, total, slowest)
	if len(ips.entries) > maxSize || len(orgs.entries) > maxSize {
		t.Errorf("cache sizes ip=%d org=%d exceed maxSize %d", len(ips.entries), len(orgs.entries), maxSize)
	}
	if slowest > time.Second {
		t.Errorf("slowest set took %v, want well under 1s", slowest)
	}
	if total > 20*time.Second {
		t.Errorf("total insert time %v, want bounded", total)
	}
}

// TestOrgIDValidation asserts malformed or excessive org IDs are rejected with 403 before any lookup or caching.
func TestOrgIDValidation(t *testing.T) {
	t.Parallel()
	f := newFakeValkey(t, fakeOpts{sets: map[string][]string{orgKey("org-a"): {"1.1.1.1"}}})
	h := newPlugin(t, testConfig(f.addr(), true))

	tenOrgs := make([]string, 10)
	elevenOrgs := make([]string, 11)
	for i := range elevenOrgs {
		elevenOrgs[i] = fmt.Sprintf("org-x%d", i)
		if i < 10 {
			tenOrgs[i] = elevenOrgs[i]
		}
	}

	invalid := []string{
		"org/a",
		"org:a",
		"org}{a",
		"org.a",
		"org*",
		"org-a, bad id",
		strings.Repeat("a", maxOrgIDLen+1),
		strings.Join(elevenOrgs, ","),
	}
	for _, org := range invalid {
		if got := do(h, "9.9.9.9", org); got != http.StatusForbidden {
			t.Errorf("org header %q: status %d, want 403", org, got)
		}
	}
	if n := f.smembers.Load(); n != 0 {
		t.Errorf("SMEMBERS calls = %d after invalid headers, want 0", n)
	}
	if n := len(h.cache.entries); n != 0 {
		t.Errorf("IP cache entries = %d after invalid headers, want 0", n)
	}

	valid := []string{"org-a", "ORG_b-9", strings.Repeat("a", maxOrgIDLen), "123e4567-e89b-12d3-a456-426614174000", strings.Join(tenOrgs, ",")}
	for _, org := range valid {
		if got := do(h, "1.1.1.1", org); got != http.StatusOK {
			t.Errorf("org header %q: status %d, want 200", org, got)
		}
	}
}

// TestIPCacheExpiryBoundedByAllowlist asserts an IP decision never outlives the allowlist entry it was derived from.
func TestIPCacheExpiryBoundedByAllowlist(t *testing.T) {
	t.Parallel()
	key := orgKey("org-a")
	f := newFakeValkey(t, fakeOpts{sets: map[string][]string{key: {"1.1.1.1", "2.2.2.2"}}})
	cfg := testConfig(f.addr(), false)
	cfg.CacheTTL = "1h"
	h := newPlugin(t, cfg)

	if got := do(h, "1.1.1.1", "org-a"); got != http.StatusOK {
		t.Fatalf("first request: status %d, want 200", got)
	}

	shortExpiry := time.Now().Add(100 * time.Millisecond)
	h.orgAllowlistCache.mutex.Lock()
	h.orgAllowlistCache.entries["org-a"].expiresAt = shortExpiry
	h.orgAllowlistCache.mutex.Unlock()

	if got := do(h, "2.2.2.2", "org-a"); got != http.StatusOK {
		t.Fatalf("second IP: status %d, want 200", got)
	}
	h.cache.mutex.Lock()
	entry := h.cache.entries["org-a\x002.2.2.2"]
	h.cache.mutex.Unlock()
	if entry == nil {
		t.Fatalf("IP decision for 2.2.2.2 not cached")
	}
	if entry.expiresAt.After(shortExpiry) {
		t.Errorf("IP decision expires %v after its allowlist entry", entry.expiresAt.Sub(shortExpiry))
	}

	f.setMembers(key, []string{"1.1.1.1"})
	time.Sleep(150 * time.Millisecond)
	if got := do(h, "2.2.2.2", "org-a"); got != http.StatusForbidden {
		t.Errorf("revoked IP after allowlist expiry: status %d, want 403", got)
	}
	if n := f.smembers.Load(); n != 2 {
		t.Errorf("SMEMBERS calls = %d, want 2", n)
	}
}

// TestReadTimeoutOnReusedConnNotRetried asserts a read timeout on a pooled connection is not retried.
func TestReadTimeoutOnReusedConnNotRetried(t *testing.T) {
	t.Parallel()
	f := newFakeValkey(t, fakeOpts{
		sets:  map[string][]string{orgKey("org-a"): {"1.1.1.1"}, orgKey("org-b"): {"2.2.2.2"}},
		stall: redisReadTimeout + 300*time.Millisecond,
	})
	cfg := testConfig(f.addr(), false)
	cfg.RequestTimeout = "5s"
	h := newPlugin(t, cfg)

	if got := do(h, "1.1.1.1", "org-a"); got != http.StatusOK {
		t.Fatalf("first request: status %d, want 200", got)
	}
	f.stalling.Store(true)

	start := time.Now()
	got := do(h, "2.2.2.2", "org-b")
	elapsed := time.Since(start)
	if got != http.StatusForbidden {
		t.Errorf("timed-out lookup with failOpen=false: status %d, want 403", got)
	}
	if n := f.smembers.Load(); n != 2 {
		t.Errorf("SMEMBERS calls = %d, want 2 (timeout must not be retried)", n)
	}
	if elapsed > redisReadTimeout+250*time.Millisecond {
		t.Errorf("lookup took %v, want ~redisReadTimeout (single attempt)", elapsed)
	}
	if n := f.accepted.Load(); n != 1 {
		t.Errorf("accepts = %d, want 1 (no fresh dial for a timeout)", n)
	}
}

// TestRedirectPoolCap asserts at most maxRedirectPools live redirect targets per root pool.
func TestRedirectPoolCap(t *testing.T) {
	t.Parallel()
	f := newFakeValkey(t, fakeOpts{})
	cfg := testConfig(f.addr(), false)
	cfg.ClusterMode = true
	o := newPlugin(t, cfg)

	if p, err := o.poolForAddr(o.pool.redisAddr); err != nil || p != o.pool {
		t.Fatalf("poolForAddr(root addr) = %p, %v; want root pool", p, err)
	}

	pools := make([]*ConnectionPool, 0, maxRedirectPools)
	for i := 0; i < maxRedirectPools; i++ {
		p, err := o.poolForAddr(fmt.Sprintf("127.0.0.%d:6379", i+2))
		if err != nil {
			t.Fatalf("redirect target %d: %v", i, err)
		}
		pools = append(pools, p)
	}
	if p, err := o.poolForAddr(pools[0].redisAddr); err != nil || p != pools[0] {
		t.Errorf("existing target not reused: %p, %v", p, err)
	}
	setPending := func(n int) {
		for _, p := range pools {
			p.mutex.Lock()
			p.pendingCount = n
			p.mutex.Unlock()
		}
	}
	setPending(1)
	_, err := o.poolForAddr("127.0.0.200:6379")
	if !errors.Is(err, errTooManyRedirectPools) {
		t.Fatalf("target beyond cap with all targets busy: err %v, want errTooManyRedirectPools", err)
	}
	if r := classifyFailure(err); r != reasonTooManyRedirectPools {
		t.Errorf("reason %q, want %q", r, reasonTooManyRedirectPools)
	}
	setPending(0)

	pools[1].mutex.Lock()
	pools[1].lastCheckout = time.Now().Add(-time.Hour)
	pools[1].mutex.Unlock()
	if _, err := o.poolForAddr("127.0.0.200:6379"); err != nil {
		t.Fatalf("target beyond cap with idle targets: %v, want oldest replaced", err)
	}
	if !pools[1].isClosed() {
		t.Errorf("least recently checked-out target not closed")
	}
	for i, p := range pools {
		if i != 1 && p.isClosed() {
			t.Errorf("target %d closed, want only the oldest", i)
		}
	}
	o.pool.redirectMu.Lock()
	n := len(o.pool.redirectTargets)
	o.pool.redirectMu.Unlock()
	if n != maxRedirectPools {
		t.Errorf("tracked targets = %d, want %d", n, maxRedirectPools)
	}
}

// TestRedirectNodeChurn asserts more than maxRedirectPools distinct MOVED targets in sequence all succeed.
func TestRedirectNodeChurn(t *testing.T) {
	t.Parallel()
	const nodes = maxRedirectPools + 4
	moved := make(map[string]string, nodes)
	targets := make([]*fakeValkey, nodes)
	for i := 0; i < nodes; i++ {
		org := fmt.Sprintf("org-%d", i)
		targets[i] = newFakeValkey(t, fakeOpts{sets: map[string][]string{orgKey(org): {fmt.Sprintf("1.1.1.%d", i)}}})
		moved[orgKey(org)] = targets[i].addr()
	}
	source := newFakeValkey(t, fakeOpts{movedMap: moved})
	cfg := testConfig(source.addr(), false)
	cfg.ClusterMode = true
	h := newPlugin(t, cfg)

	for i := 0; i < nodes; i++ {
		org := fmt.Sprintf("org-%d", i)
		if got := do(h, fmt.Sprintf("1.1.1.%d", i), org); got != http.StatusOK {
			t.Errorf("%s via node %d: status %d, want 200", org, i, got)
		}
	}
	h.pool.redirectMu.Lock()
	n := len(h.pool.redirectTargets)
	h.pool.redirectMu.Unlock()
	if n > maxRedirectPools {
		t.Errorf("tracked targets = %d, want <= %d", n, maxRedirectPools)
	}
	if !waitFor(time.Second, func() bool { return targets[0].open.Load() == 0 }) {
		t.Errorf("connections to the replaced first target still open: %d", targets[0].open.Load())
	}
}

// TestRedirectPoolGarbageCollected asserts idle redirect-target pools are collected while root pools are kept.
func TestRedirectPoolGarbageCollected(t *testing.T) {
	t.Parallel()
	f := newFakeValkey(t, fakeOpts{})
	cfg := testConfig(f.addr(), false)
	cfg.ClusterMode = true
	o := newPlugin(t, cfg)

	target, err := o.poolForAddr("127.0.0.250:6379")
	if err != nil {
		t.Fatalf("poolForAddr: %v", err)
	}
	if target.collectIfUnused(time.Now()) {
		t.Fatalf("freshly checked-out target collected")
	}
	later := time.Now().Add(target.gcAfter + time.Minute)
	if !target.collectIfUnused(later) {
		t.Fatalf("idle target not collected after gcAfter")
	}
	if !target.isClosed() {
		t.Errorf("collected target not closed")
	}
	poolRegistryMu.Lock()
	_, registered := poolRegistry[target.key]
	poolRegistryMu.Unlock()
	if registered {
		t.Errorf("collected target still registered")
	}
	again, err := o.poolForAddr("127.0.0.250:6379")
	if err != nil || again == target || again.isClosed() {
		t.Errorf("poolForAddr after collection = %p (closed=%v), %v; want a new live pool", again, again != nil && again.isClosed(), err)
	}

	if o.pool.collectIfUnused(later) {
		t.Errorf("root pool collected")
	}
	if target.gcAfter < minPoolGCAfter {
		t.Errorf("gcAfter = %v, want >= %v", target.gcAfter, minPoolGCAfter)
	}
}

// TestCacheRegistryGarbageCollected asserts cache registry entries not handed out for 2x cacheTTL are dropped.
func TestCacheRegistryGarbageCollected(t *testing.T) {
	t.Parallel()
	f := newFakeValkey(t, fakeOpts{})
	cfg := testConfig(f.addr(), false)
	cfg.CacheTTL = "1m"
	h1 := newPlugin(t, cfg)
	if h2 := newPlugin(t, cfg); h2.cache != h1.cache {
		t.Fatalf("second New within TTL did not share caches")
	}

	age := func(handout, ips, orgs time.Time) {
		cacheRegistryMu.Lock()
		defer cacheRegistryMu.Unlock()
		for _, c := range cacheRegistry {
			if c.ips == h1.cache {
				c.lastHandedOut = handout
				c.ips.mutex.Lock()
				c.ips.lastAccess = ips
				c.ips.mutex.Unlock()
				c.orgs.mutex.Lock()
				c.orgs.lastAccess = orgs
				c.orgs.mutex.Unlock()
			}
		}
	}
	old := time.Now().Add(-3 * time.Minute)

	before := time.Now()
	h1.cache.get("probe")
	h1.orgAllowlistCache.get("probe")
	if h1.cache.lastAccessed().Before(before) || h1.orgAllowlistCache.lastAccessed().Before(before) {
		t.Fatalf("cache reads did not update lastAccess")
	}

	age(old, time.Now(), old)
	if h2 := newPlugin(t, cfg); h2.cache != h1.cache {
		t.Fatalf("cache in active use but not handed out recently was dropped")
	}

	age(old, old, old)
	h3 := newPlugin(t, cfg)
	if h3.cache == h1.cache {
		t.Errorf("stale cache registry entry was handed out again")
	}
}

// TestPoolKeyIncludesSizing asserts pools are not shared across differing poolSize/timeouts.
func TestPoolKeyIncludesSizing(t *testing.T) {
	t.Parallel()
	f := newFakeValkey(t, fakeOpts{})
	cfg := testConfig(f.addr(), false)
	a := newPlugin(t, cfg)
	same := *cfg
	b := newPlugin(t, &same)
	if a.pool != b.pool {
		t.Errorf("identical configs got different pools")
	}
	for name, mutate := range map[string]func(c *Config){
		"poolSize":        func(c *Config) { c.PoolSize = 9 },
		"poolWaitTimeout": func(c *Config) { c.PoolWaitTimeout = "123ms" },
		"maxConnIdleTime": func(c *Config) { c.MaxConnIdleTime = "7m" },
	} {
		other := *cfg
		mutate(&other)
		if o := newPlugin(t, &other); o.pool == a.pool {
			t.Errorf("different %s shares the pool", name)
		} else if o.cache != a.cache {
			t.Errorf("different %s does not share caches", name)
		}
	}
}

// TestFailureLogRateLimit asserts at most one log line per reason per interval, with a suppressed count.
func TestFailureLogRateLimit(t *testing.T) {
	t.Parallel()
	reason := failureReason("test_reason_" + strconv.FormatInt(passwordSeq.Add(1), 10))
	t0 := time.Now()
	if ok, skipped := allowFailureLog(reason, "mw-a", t0); !ok || skipped != 0 {
		t.Fatalf("first: ok=%v skipped=%d", ok, skipped)
	}
	if ok, _ := allowFailureLog(reason, "mw-b", t0); !ok {
		t.Errorf("same reason for another middleware suppressed")
	}
	for i := 1; i <= 3; i++ {
		if ok, _ := allowFailureLog(reason, "mw-a", t0.Add(time.Duration(i)*time.Second)); ok {
			t.Errorf("call %d within interval allowed", i)
		}
	}
	if ok, skipped := allowFailureLog(reason, "mw-a", t0.Add(failureLogInterval+time.Second)); !ok || skipped != 3 {
		t.Errorf("after interval: ok=%v skipped=%d, want true/3", ok, skipped)
	}
}

// TestFailureClassification asserts error-to-reason mapping and stale-connection detection.
func TestFailureClassification(t *testing.T) {
	t.Parallel()
	reasons := []struct {
		err  error
		want failureReason
	}{
		{fmt.Errorf("x: %w", errPoolExhausted), reasonPoolExhausted},
		{fmt.Errorf("create connection: %w", fmt.Errorf("%w: %w", errDial, os.ErrDeadlineExceeded)), reasonDialError},
		{fmt.Errorf("%w: WRONGPASS", errAuth), reasonAuthError},
		{fmt.Errorf("%w: SMEMBERS", errMovedWithoutCluster), reasonMovedWithoutCluster},
		{fmt.Errorf("%w: SMEMBERS", errRedirectLimit), reasonRedirectLimit},
		{fmt.Errorf("%w: SMEMBERS", errRedirect), reasonRedirectError},
		{fmt.Errorf("%w: ERR", errServerReply), reasonServerError},
		{fmt.Errorf("read: %w", os.ErrDeadlineExceeded), reasonTimeout},
		{context.DeadlineExceeded, reasonTimeout},
		{fmt.Errorf("%w: bad", errProtocol), reasonProtocolError},
		{io.EOF, reasonConnectionError},
	}
	for _, tc := range reasons {
		if got := classifyFailure(tc.err); got != tc.want {
			t.Errorf("classifyFailure(%v) = %q, want %q", tc.err, got, tc.want)
		}
	}

	stale := []struct {
		err  error
		want bool
	}{
		{io.EOF, true},
		{fmt.Errorf("read: %w", io.ErrUnexpectedEOF), true},
		{net.ErrClosed, true},
		{&net.OpError{Op: "write", Net: "tcp", Err: errors.New("broken pipe")}, true},
		{&net.OpError{Op: "read", Net: "tcp", Err: os.ErrDeadlineExceeded}, false},
		{fmt.Errorf("read: %w", os.ErrDeadlineExceeded), false},
		{fmt.Errorf("%w: bad", errProtocol), false},
	}
	for _, tc := range stale {
		if got := isStaleConnErr(tc.err); got != tc.want {
			t.Errorf("isStaleConnErr(%v) = %v, want %v", tc.err, got, tc.want)
		}
	}

	if got := sanitizeDetail("WRONGPASS\r\ninvalid\x00" + strings.Repeat("x", 500)); len(got) != maxLogDetailLen || strings.ContainsAny(got, "\r\n\x00") {
		t.Errorf("sanitizeDetail produced %d bytes or control characters", len(got))
	}
}

// TestRejectsMalformedAndOversizedReplies asserts non-bulk, null and oversized SMEMBERS replies fail closed, are not cached and do not poison the pool.
func TestRejectsMalformedAndOversizedReplies(t *testing.T) {
	t.Parallel()
	f := newFakeValkey(t, fakeOpts{
		sets: map[string][]string{orgKey("org-a"): {"1.1.1.1"}},
		raw: map[string]string{
			orgKey("org-int"):      "*1\r\n:5\r\n",
			orgKey("org-nullarr"):  "*-1\r\n",
			orgKey("org-nullbulk"): "*1\r\n$-1\r\n",
			orgKey("org-bigbulk"):  fmt.Sprintf("*1\r\n$%d\r\n", maxBulkLen+1),
			orgKey("org-bigarray"): fmt.Sprintf("*%d\r\n", maxArrayLen+1),
			orgKey("org-longline"): "+" + strings.Repeat("a", maxLineLen+10) + "\r\n",
		},
	})
	h := newPlugin(t, testConfig(f.addr(), false))

	for _, org := range []string{"org-int", "org-nullarr", "org-nullbulk", "org-bigbulk", "org-bigarray", "org-longline"} {
		if got := do(h, "9.9.9.9", org); got != http.StatusForbidden {
			t.Errorf("%s with failOpen=false: status %d, want 403", org, got)
		}
		if _, _, ok := h.orgAllowlistCache.get(org); ok {
			t.Errorf("%s: allowlist cached from a rejected reply", org)
		}
		if got := do(h, "1.1.1.1", "org-a"); got != http.StatusOK {
			t.Errorf("follow-up after %s: status %d, want 200", org, got)
		}
		h.orgAllowlistCache.mutex.Lock()
		delete(h.orgAllowlistCache.entries, "org-a")
		h.orgAllowlistCache.mutex.Unlock()
		h.cache.mutex.Lock()
		h.cache.entries = make(map[string]*CacheEntry)
		h.cache.mutex.Unlock()
	}
}

// TestValidateRejectsNonPositiveDurations asserts zero or negative cacheTTL, requestTimeout and poolWaitTimeout are rejected.
func TestValidateRejectsNonPositiveDurations(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name   string
		mutate func(c *Config)
	}{
		{"cacheTTL 0s", func(c *Config) { c.CacheTTL = "0s" }},
		{"cacheTTL negative", func(c *Config) { c.CacheTTL = "-1s" }},
		{"requestTimeout 0s", func(c *Config) { c.RequestTimeout = "0s" }},
		{"poolWaitTimeout 0s", func(c *Config) { c.PoolWaitTimeout = "0s" }},
		{"orgCacheMaxSize 0", func(c *Config) { c.OrgCacheMaxSize = 0 }},
	}
	for _, tc := range cases {
		c := CreateConfig()
		tc.mutate(c)
		if err := c.Validate(); err == nil {
			t.Errorf("%s: Validate succeeded, want error", tc.name)
		}
	}
	if err := CreateConfig().Validate(); err != nil {
		t.Errorf("default config: %v", err)
	}
}

// TestFreshAllowlistDecisionIgnoresCacheReadBack asserts a fetched non-empty allowlist denies non-members even when the cache entry is gone before the decision.
func TestFreshAllowlistDecisionIgnoresCacheReadBack(t *testing.T) {
	t.Parallel()
	f := newFakeValkey(t, fakeOpts{sets: map[string][]string{orgKey("org-a"): {"1.1.1.1", "10.0.0.0/8"}}})
	cfg := testConfig(f.addr(), false)
	cfg.CacheTTL = "1ns"
	h := newPlugin(t, cfg)

	cases := []struct {
		ip   string
		want int
	}{
		{"9.9.9.9", http.StatusForbidden},
		{"1.1.1.1", http.StatusOK},
		{"10.1.2.3", http.StatusOK},
		{"9.9.9.9", http.StatusForbidden},
	}
	for _, tc := range cases {
		if got := do(h, tc.ip, "org-a"); got != tc.want {
			t.Errorf("%s with already-expired allowlist cache entries: status %d, want %d", tc.ip, got, tc.want)
		}
	}
	if n := f.smembers.Load(); n != int64(len(cases)) {
		t.Errorf("SMEMBERS calls = %d, want %d (entries expire immediately)", n, len(cases))
	}

	exact, cidrs := parseAllowlist([]string{"1.1.1.1", " 10.0.0.0/8 ", "bad/cidr", ""})
	permits := []struct {
		ip   string
		want bool
	}{
		{"1.1.1.1", true},
		{"10.200.0.1", true},
		{"9.9.9.9", false},
		{"not-an-ip", false},
	}
	for _, tc := range permits {
		if got := allowlistPermits(exact, cidrs, tc.ip); got != tc.want {
			t.Errorf("allowlistPermits(%s) = %v, want %v", tc.ip, got, tc.want)
		}
	}
	if !allowlistPermits(map[string]struct{}{}, nil, "9.9.9.9") {
		t.Errorf("empty allowlist must permit (policy)")
	}
}

// TestEvictionWatermarkAvoidsScanPerInsert asserts entries expiring one at a time do not cause a full scan on every insert.
func TestEvictionWatermarkAvoidsScanPerInsert(t *testing.T) {
	t.Parallel()
	const maxSize = 1000
	now := time.Now()
	ips := &IPCache{entries: make(map[string]*CacheEntry), maxSize: maxSize, cacheTTL: time.Hour}
	orgs := &OrgAllowlistCache{entries: make(map[string]*OrgAllowlistEntry), maxSize: maxSize, cacheTTL: time.Hour}
	for i := 0; i < maxSize; i++ {
		exp := now.Add(time.Duration(i-5) * time.Millisecond)
		ips.entries[strconv.Itoa(i)] = &CacheEntry{expiresAt: exp, lastUsed: now}
		orgs.entries[strconv.Itoa(i)] = &OrgAllowlistEntry{expiresAt: exp, lastUsed: now}
	}

	const inserts = maxSize / cacheEvictionPercent
	future := now.Add(time.Hour)
	for i := 0; i < inserts; i++ {
		key := "new-" + strconv.Itoa(i)
		ips.set(key, true, future)
		orgs.set(key, []string{"1.1.1.1"}, future)
	}
	if ips.evictionScans != 1 || orgs.evictionScans != 1 {
		t.Errorf("eviction scans for %d inserts: ip=%d org=%d, want 1 each", inserts, ips.evictionScans, orgs.evictionScans)
	}
	if len(ips.entries) > maxSize || len(orgs.entries) > maxSize {
		t.Errorf("sizes ip=%d org=%d exceed %d", len(ips.entries), len(orgs.entries), maxSize)
	}
}

// TestReplyByteBudget asserts a reply whose elements together exceed maxReplyBytes is rejected and the connection dropped.
func TestReplyByteBudget(t *testing.T) {
	t.Parallel()
	item := strings.Repeat("a", 60000)
	n := maxReplyBytes/len(item) + 2
	var b strings.Builder
	fmt.Fprintf(&b, "*%d\r\n", n)
	for i := 0; i < n; i++ {
		fmt.Fprintf(&b, "$%d\r\n%s\r\n", len(item), item)
	}
	f := newFakeValkey(t, fakeOpts{
		sets: map[string][]string{orgKey("org-a"): {"1.1.1.1"}},
		raw:  map[string]string{orgKey("org-huge"): b.String()},
	})
	h := newPlugin(t, testConfig(f.addr(), false))

	if got := do(h, "9.9.9.9", "org-huge"); got != http.StatusForbidden {
		t.Errorf("oversized reply with failOpen=false: status %d, want 403", got)
	}
	if _, _, ok := h.orgAllowlistCache.get("org-huge"); ok {
		t.Errorf("oversized reply cached")
	}
	if got := do(h, "1.1.1.1", "org-a"); got != http.StatusOK {
		t.Errorf("follow-up: status %d, want 200", got)
	}
	if n := f.accepted.Load(); n != 2 {
		t.Errorf("accepts = %d, want 2 (connection dropped after oversized reply)", n)
	}

	_, err := readReply(bufio.NewReaderSize(strings.NewReader(b.String()), 4096))
	if !errors.Is(err, errProtocol) {
		t.Errorf("readReply over budget: %v, want errProtocol", err)
	}
}

// TestResetPooledConnRetried asserts a pooled connection aborted with TCP RST is classified stale and retried once.
func TestResetPooledConnRetried(t *testing.T) {
	t.Parallel()
	f := newFakeValkey(t, fakeOpts{sets: map[string][]string{orgKey("org-a"): {"1.1.1.1"}, orgKey("org-b"): {"2.2.2.2"}}})
	h := newPlugin(t, testConfig(f.addr(), false))

	if got := do(h, "1.1.1.1", "org-a"); got != http.StatusOK {
		t.Fatalf("first request: status %d, want 200", got)
	}
	f.resetAll()
	if !waitFor(time.Second, func() bool { return f.open.Load() == 0 }) {
		t.Fatalf("server did not drop connections")
	}
	time.Sleep(20 * time.Millisecond)

	if got := do(h, "2.2.2.2", "org-b"); got != http.StatusOK {
		t.Errorf("after RST: status %d, want 200 (one retry)", got)
	}
	if n := f.accepted.Load(); n != 2 {
		t.Errorf("accepts = %d, want 2 (one fresh dial)", n)
	}
	if n := f.smembers.Load(); n != 2 {
		t.Errorf("SMEMBERS calls = %d, want 2 (RST arrives before the command is processed)", n)
	}
}

// TestInvalidOrgHeaderLogged asserts a validation rejection consumes the per-middleware invalid_org_header log slot.
func TestInvalidOrgHeaderLogged(t *testing.T) {
	t.Parallel()
	f := newFakeValkey(t, fakeOpts{})
	name := "invalid-org-" + strconv.FormatInt(passwordSeq.Add(1), 10)
	next := http.HandlerFunc(func(rw http.ResponseWriter, _ *http.Request) { rw.WriteHeader(http.StatusOK) })
	h, err := New(context.Background(), next, testConfig(f.addr(), true), name)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	if got := do(h, "1.1.1.1", "bad/org"); got != http.StatusForbidden {
		t.Fatalf("status %d, want 403", got)
	}
	if ok, _ := allowFailureLog(reasonInvalidOrgHeader, name, time.Now()); ok {
		t.Errorf("invalid_org_header was not logged for middleware %s", name)
	}
}
