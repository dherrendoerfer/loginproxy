// Command loginproxy is a self-contained HTTP gatekeeper.
// (C) 2026 D.Herrendoerfer <d.herrendoerfer@herrendoerfer.name>
// Released under BSD-2 license, see the LICENSE file in this repo
//
// It listens on a port given as a command-line flag, presents a login page,
// checks credentials against a JSON config file, and on success reverse
// proxies all traffic to the target URL configured for that user. The
// session expires automatically after a configurable period of inactivity,
// after which the user must log in again; the timeout resets with every
// request.
package main

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"io"
	"os/exec"
	"html/template"
	"log"
	"math/big"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"os"
	"path"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/pbkdf2"
)

// User is one entry of the "users" map in the config file.
type User struct {
	// PasswordHash stores the password as "pbkdf2-sha256$<iterations>$<salt-b64>$<hash-b64>".
	PasswordHash string `json:"passwordHash"`
	TargetURL    string `json:"targetURL"`
	// Token, when set, allows passwordless login: a request carrying
	// ?mytoken=<token> authenticates as this user.
	Token string `json:"token"`
	// KeepTokenInPath, when set, keeps the token in the URLs the client
	// sees: the token is still stripped before proxying (the target
	// never sees it), but redirects from the target are rewritten to
	// include the /<token> prefix, so the target becomes an integral
	// namespace of the proxy's URL space. Intended for upstreams (e.g.
	// ownCloud) that must be reached under a fixed URL prefix.
	KeepTokenInPath bool `json:"keepTokenInPath"`
	// RedirectOnLogin, when set to false, skips the post-login
	// redirect: the token request is proxied directly to the target
	// instead of sending a 302. Useful for clients that cannot follow
	// redirects (e.g. WebDAV agents). Defaults to true.
	RedirectOnLogin *bool `json:"redirectOnLogin"`
	// Transparent, when set, turns the user's token prefix into a
	// plain pass-through namespace: requests under /<token>/... are
	// forwarded to the target UNCHANGED (the token prefix is kept, not
	// stripped), no proxy session is required, and no response
	// rewriting is done. The target authenticates its clients itself
	// (its own login page, Basic auth for WebDAV, ...). Intended for
	// upstreams that are configured to live under the same path prefix
	// as the public URL (e.g. ownCloud installed at /thisoc), so the
	// proxy only terminates TLS and fixes the Host header.
	Transparent bool `json:"transparent"`
	// RestrictedTo names a group (see ParkingGroup). When set on a
	// transparent user, the pass-through is only allowed for requests
	// whose client IP was seen for a logged-in session of a user in
	// that group; otherwise the request is answered with 404.
	RestrictedTo string `json:"restricted_to,omitempty"`
	// ParkingGroup names a group of users whose logged-in sessions
	// contribute their client IPs to the group. Transparent users with
	// RestrictedTo set to this group name only accept requests from
	// those IPs.
	ParkingGroup string `json:"parking_group,omitempty"`
}

// parkingTargetURL is the sentinel targetURL that makes a user's session
// land on the internal parking page instead of being proxied. The page
// refreshes itself periodically, which keeps the session alive.
const parkingTargetURL = "__parking"

// parkingRefreshSeconds is how often the parking page reloads itself. The
// reload counts as a request, so the session timeout must be longer than
// this for the session to stay alive.
const parkingRefreshSeconds = 150

// version is bumped with every change to the program and printed in every
// log message, so logs always reveal which build produced them.
const version = "42"

// tokenQuery is the URL query parameter that carries the auth token.
const tokenQuery = "mytoken"

// tokenFromPath extracts an auth token from the start of the URL path:
// "/<token>" or "/<token>/...". The token is the first path segment; if
// anything follows it, it starts with a "/" character (which is what
// separates the segments). Returns the token and the remaining path
// including its leading "/" ("" when the token was the whole path).
func tokenFromPath(path string) (token, rest string) {
	path = strings.TrimPrefix(path, "/")
	if path == "" {
		return "", ""
	}
	if i := strings.Index(path, "/"); i >= 0 {
		return path[:i], path[i:]
	}
	return path, ""
}

const (
	pbkdf2Iterations = 120000
	pbkdf2SaltLen    = 16
	pbkdf2KeyLen     = 32
)

// hashPassword derives a PBKDF2-SHA256 hash of the password with a fresh
// random salt.
func hashPassword(password string) (string, error) {
	salt := make([]byte, pbkdf2SaltLen)
	if _, err := rand.Read(salt); err != nil {
		return "", err
	}
	key := pbkdf2.Key([]byte(password), salt, pbkdf2Iterations, pbkdf2KeyLen, sha256.New)
	return fmt.Sprintf("pbkdf2-sha256$%d$%s$%s",
		pbkdf2Iterations,
		base64.RawStdEncoding.EncodeToString(salt),
		base64.RawStdEncoding.EncodeToString(key)), nil
}

// checkPassword verifies a password against a stored hash in constant time.
func checkPassword(password, stored string) bool {
	parts := strings.Split(stored, "$")
	if len(parts) != 4 || parts[0] != "pbkdf2-sha256" {
		return false
	}
	var iter int
	if _, err := fmt.Sscanf(parts[1], "%d", &iter); err != nil || iter <= 0 {
		return false
	}
	salt, err := base64.RawStdEncoding.DecodeString(parts[2])
	if err != nil {
		return false
	}
	want, err := base64.RawStdEncoding.DecodeString(parts[3])
	if err != nil {
		return false
	}
	got := pbkdf2.Key([]byte(password), salt, iter, len(want), sha256.New)
	return subtle.ConstantTimeCompare(got, want) == 1
}

// Config is the on-disk configuration file.
type Config struct {
	// Users maps username -> user settings (password and target URL).
	Users map[string]User `json:"users"`
	// SessionTimeoutSeconds is how long a login session stays valid.
	SessionTimeoutSeconds int `json:"sessionTimeoutSeconds"`
	// LoginRateLimit optionally overrides the login rate limiter.
	LoginRateLimit *RateLimitConfig `json:"loginRateLimit,omitempty"`
	// ConnBlock optionally overrides the connection blocker.
	ConnBlock *RateLimitConfig `json:"connBlock,omitempty"`
	// PublicHostname, when set, is sent to upstreams as the
	// X-Forwarded-Host header, so applications that build absolute URLs
	// from it (e.g. ownCloud) redirect to the address the client
	// actually used instead of the internal one.
	PublicHostname string `json:"publicHostname,omitempty"`
	// NoHTTP2 disables HTTP/2 (which is enabled by default over TLS).
	// Escape hatch for clients that misbehave over HTTP/2; takes
	// effect at startup, a restart is required after changing it.
	NoHTTP2 bool `json:"noHttp2,omitempty"`
	// CertRenewCommand, when set and TLS is enabled, is an external
	// command (run via "sh -c") that updates the certificate/key files
	// in place. The proxy monitors the certificate's expiry and launches
	// the command as the expiry approaches (once per day at 5,4,3,2,1,0
	// days remaining), once at startup if the cert is already expired,
	// and reloads the files automatically once they change. This lets an
	// external tool (e.g. an ACME/DNS-01 renewer, or a self-signed cert
	// regenerator) keep the certificate fresh without the proxy owning
	// any renewal logic.
	CertRenewCommand string `json:"certRenewCommand,omitempty"`
	// SSHForward, when set, is a "hostname:port" address of an SSH
	// daemon. The proxy then listens for SSH connections on its own
	// port: the first bytes of every incoming connection are peeked,
	// and connections that start with the SSH identification banner
	// ("SSH-") are spliced to the configured daemon, while everything
	// else continues as TLS/HTTP as usual. Each spliced connection is
	// tracked as if it belonged to a built-in user called "ssh" (it
	// shows up in the connection report and keeps that user's IPs
	// remembered while the connection is open). When unset, SSH
	// connections are not accepted (they fail the TLS handshake and
	// count towards a connection block, as before).
	SSHForward string `json:"sshForward,omitempty"`

	// modTime and size track the config file state for change detection.
	modTime time.Time
	size    int64
}

// RateLimitConfig holds the tunables for a rate limiter. All fields are
// optional; zero or omitted values fall back to the built-in defaults.
type RateLimitConfig struct {
	// MaxFailures is how many failures within Window trigger a block.
	MaxFailures int `json:"maxFailures,omitempty"`
	// WindowSeconds is the sliding window in which failures are counted.
	WindowSeconds int `json:"windowSeconds,omitempty"`
	// BlockSeconds is how long the client is blocked after triggering.
	BlockSeconds int `json:"blockSeconds,omitempty"`
}

// validate rejects negative values; zero/omitted means "use the default".
func (r *RateLimitConfig) validate(field string) error {
	if r == nil {
		return nil
	}
	if r.MaxFailures < 0 {
		return fmt.Errorf("config: %s.maxFailures must be >= 0", field)
	}
	if r.WindowSeconds < 0 {
		return fmt.Errorf("config: %s.windowSeconds must be >= 0", field)
	}
	if r.BlockSeconds < 0 {
		return fmt.Errorf("config: %s.blockSeconds must be >= 0", field)
	}
	return nil
}

// resolve fills in defaults for any unset field and returns the effective
// values as durations.
func (r *RateLimitConfig) resolve(defMax int, defWindow, defBlock time.Duration) (int, time.Duration, time.Duration) {
	maxFailures := defMax
	window := defWindow
	block := defBlock
	if r != nil {
		if r.MaxFailures > 0 {
			maxFailures = r.MaxFailures
		}
		if r.WindowSeconds > 0 {
			window = time.Duration(r.WindowSeconds) * time.Second
		}
		if r.BlockSeconds > 0 {
			block = time.Duration(r.BlockSeconds) * time.Second
		}
	}
	return maxFailures, window, block
}

func loadConfig(path string) (*Config, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("reading config: %w", err)
	}
	var c Config
	if err := json.Unmarshal(data, &c); err != nil {
		return nil, fmt.Errorf("parsing config: %w", err)
	}
	if len(c.Users) == 0 {
		return nil, errors.New("config: at least one user must be defined")
	}
	for name, u := range c.Users {
		if u.PasswordHash == "" {
			if u.Token == "" {
				return nil, fmt.Errorf("config: user %q must have a passwordHash (or a token)", name)
			}
			// Token-only user: password login is disabled for this user.
		} else if !strings.HasPrefix(u.PasswordHash, "pbkdf2-sha256$") {
			return nil, fmt.Errorf("config: user %q has a malformed passwordHash (use -create-user to set it)", name)
		}
		if u.TargetURL == "" {
			return nil, fmt.Errorf("config: user %q must have a targetURL", name)
		}
		if u.TargetURL != parkingTargetURL {
			if _, err := url.Parse(u.TargetURL); err != nil {
				return nil, fmt.Errorf("config: user %q has invalid targetURL: %w", name, err)
			}
		}
		if u.RestrictedTo != "" && !u.Transparent {
			return nil, fmt.Errorf("config: user %q has restricted_to but is not transparent", name)
		}
	}
	if c.SessionTimeoutSeconds <= 0 {
		return nil, errors.New("config: sessionTimeoutSeconds must be > 0")
	}
	if err := c.LoginRateLimit.validate("loginRateLimit"); err != nil {
		return nil, err
	}
	if err := c.ConnBlock.validate("connBlock"); err != nil {
		return nil, err
	}
	if c.SSHForward != "" {
		if _, _, err := net.SplitHostPort(c.SSHForward); err != nil {
			return nil, fmt.Errorf("config: sshForward must be \"hostname:port\": %w", err)
		}
	}
	seenTokens := make(map[string]string)
	for name, u := range c.Users {
		if u.Token == "" {
			continue
		}
		if other, dup := seenTokens[u.Token]; dup {
			return nil, fmt.Errorf("config: token for user %q is also used by user %q; tokens must be unique", name, other)
		}
		seenTokens[u.Token] = name
	}
	return &c, nil
}

// anyTokenConfigured reports whether at least one user has a token set.
func (s *server) anyTokenConfigured() bool {
	for _, u := range s.currentConfig().Users {
		if u.Token != "" {
			return true
		}
	}
	return false
}

// userForToken returns the username whose configured token matches, using a
// constant-time comparison.
func (s *server) userForToken(tok string) (string, bool) {
	for name, u := range s.currentConfig().Users {
		if u.Token == "" {
			continue
		}
		if subtle.ConstantTimeCompare([]byte(tok), []byte(u.Token)) == 1 {
			return name, true
		}
	}
	return "", false
}

// userInGroup reports whether the user is a member of the named group,
// i.e. whether their parking_group config equals the group name.
func (s *server) userInGroup(user, group string) bool {
	if group == "" {
		return false
	}
	u, ok := s.currentConfig().Users[user]
	return ok && u.ParkingGroup == group
}

// logGroupMembership emits a debug line when the user belongs to a group
// (parking_group set), so logs show which group a logged-in IP joins.
func (s *server) logGroupMembership(user string) {
	if u, ok := s.currentConfig().Users[user]; ok && u.ParkingGroup != "" {
		s.logDebug("group join: user=%q group=%s", user, u.ParkingGroup)
	}
}

// session holds the state of one logged-in session.
type session struct {
	user      string
	targetURL string
	expires   time.Time
	// tokenPrefix is the URL path prefix (including the leading "/",
	// e.g. "/mytoken") the session was opened under. It is set for
	// keepTokenInPath users so redirect rewriting can re-add the token
	// prefix even when the current request path does not start with it
	// (e.g. after the target redirects to a bare /login).
	tokenPrefix string
	// noRedirectRewrite, when set, disables redirect-location rewriting
	// for this session. WebDAV clients do not follow redirects the way
	// browsers do, so rewriting their Location headers is wrong; the
	// upstream's locations are passed through unchanged.
	noRedirectRewrite bool
}

// sessionStore is a concurrency-safe map of session cookie value -> session.
type sessionStore struct {
	mu       sync.Mutex
	sessions map[string]session
	ttl      time.Duration
	// debugf, when non-nil, receives debug lines about session
	// expiration events.
	debugf func(format string, args ...any)
}

func newSessionStore(ttl time.Duration) *sessionStore {
	return &sessionStore{sessions: make(map[string]session), ttl: ttl}
}

func (s *sessionStore) create(user, targetURL, tokenPrefix string) (string, error) {
	buf := make([]byte, 32)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	token := base64.RawURLEncoding.EncodeToString(buf)
	s.mu.Lock()
	defer s.mu.Unlock()
	s.sessions[token] = session{
		user:        user,
		targetURL:   targetURL,
		expires:     time.Now().Add(s.ttl),
		tokenPrefix: tokenPrefix,
	}
	return token, nil
}

// lookup reports whether the token exists and has not expired, returning
// the session. Expired sessions are removed on sight.
func (s *sessionStore) lookup(token string) (session, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	sess, ok := s.sessions[token]
	if !ok {
		return session{}, false
	}
	if time.Now().After(sess.expires) {
		delete(s.sessions, token)
		return session{}, false
	}
	return sess, true
}

// loginLimiter tracks failed login attempts per client IP. After
// maxFailures failures within window the IP is blocked; the counter
// resets resetAfter after the last failure, letting the IP try again.
type loginLimiter struct {
	mu          sync.Mutex
	failures    map[string][]time.Time
	blockedUnt  map[string]time.Time
	maxFailures int
	window      time.Duration
	resetAfter  time.Duration
}

func newLoginLimiter(maxFailures int, window, resetAfter time.Duration) *loginLimiter {
	return &loginLimiter{
		failures:    make(map[string][]time.Time),
		blockedUnt:  make(map[string]time.Time),
		maxFailures: maxFailures,
		window:      window,
		resetAfter:  resetAfter,
	}
}

// blocked reports whether the IP is currently rate limited.
func (l *loginLimiter) blocked(ip string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	if until, ok := l.blockedUnt[ip]; ok {
		if time.Now().Before(until) {
			return true
		}
		delete(l.blockedUnt, ip)
	}
	return false
}

// recordFailure adds a failed attempt for the IP and blocks it once
// maxFailures failures happened within the window.
func (l *loginLimiter) recordFailure(ip string) {
	now := time.Now()
	l.mu.Lock()
	defer l.mu.Unlock()
	// Drop attempts older than the window.
	recent := l.failures[ip][:0]
	for _, t := range l.failures[ip] {
		if now.Sub(t) <= l.window {
			recent = append(recent, t)
		}
	}
	recent = append(recent, now)
	l.failures[ip] = recent
	if len(recent) >= l.maxFailures {
		l.blockedUnt[ip] = now.Add(l.resetAfter)
		l.failures[ip] = nil
	}
}

// reset clears the failure history for the IP (after a successful login).
func (l *loginLimiter) reset(ip string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	delete(l.failures, ip)
	delete(l.blockedUnt, ip)
}

// connBlocker tracks clients whose connections fail (TLS handshake
// errors, malformed requests) and stops accepting connections from them
// after too many failures within the window. Bans are timed: they expire
// after banDuration, because e.g. mobile phones can trigger handshake
// errors when switching networks. It wraps the listener so blocked IPs
// never even get a TCP connection.
type connBlocker struct {
	mu          sync.Mutex
	failures    map[string][]time.Time
	blockedUnt  map[string]time.Time
	conns       map[string]map[net.Conn]struct{}
	maxErrors   int
	window      time.Duration
	banDuration time.Duration
}

func newConnBlocker(maxErrors int, window, banDuration time.Duration) *connBlocker {
	return &connBlocker{
		failures:    make(map[string][]time.Time),
		blockedUnt:  make(map[string]time.Time),
		conns:       make(map[string]map[net.Conn]struct{}),
		maxErrors:   maxErrors,
		window:      window,
		banDuration: banDuration,
	}
}

// track registers an accepted connection so it can be closed if the IP
// gets banned while the connection is still open.
func (b *connBlocker) track(conn net.Conn) {
	ip, _, err := net.SplitHostPort(conn.RemoteAddr().String())
	if err != nil {
		ip = conn.RemoteAddr().String()
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.conns[ip] == nil {
		b.conns[ip] = make(map[net.Conn]struct{})
	}
	b.conns[ip][conn] = struct{}{}
}

// untrack forgets a connection that has been closed.
func (b *connBlocker) untrack(conn net.Conn) {
	b.mu.Lock()
	defer b.mu.Unlock()
	ip, _, err := net.SplitHostPort(conn.RemoteAddr().String())
	if err != nil {
		ip = conn.RemoteAddr().String()
	}
	if set, ok := b.conns[ip]; ok {
		delete(set, conn)
		if len(set) == 0 {
			delete(b.conns, ip)
		}
	}
}

// allow reports whether connections from the IP should be accepted.
// Expired bans are lifted on sight.
func (b *connBlocker) allow(ip string) bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	if until, ok := b.blockedUnt[ip]; ok {
		if time.Now().Before(until) {
			return false
		}
		delete(b.blockedUnt, ip)
		delete(b.failures, ip)
		log.Printf("v%s: connection blocker: ban for %s expired", version, ip)
	}
	return true
}

// recordError counts a connection error from the IP and bans it once
// maxErrors errors happened within the window.
func (b *connBlocker) recordError(ip string) {
	now := time.Now()
	b.mu.Lock()
	if _, banned := b.blockedUnt[ip]; banned {
		b.mu.Unlock()
		return
	}
	// Drop errors older than the window.
	recent := b.failures[ip][:0]
	for _, t := range b.failures[ip] {
		if now.Sub(t) <= b.window {
			recent = append(recent, t)
		}
	}
	recent = append(recent, now)
	b.failures[ip] = recent
	var toClose []net.Conn
	if len(recent) >= b.maxErrors {
		b.blockedUnt[ip] = now.Add(b.banDuration)
		log.Printf("v%s: connection blocker: %s banned for %s after %d connection error(s)",
			version, ip, b.banDuration, len(recent))
		// Force-close any connections the IP still has open, so the
		// ban takes effect immediately instead of waiting for the
		// client to reconnect. Collect them under the lock and close
		// after releasing it, since closing a conn can block.
		for conn := range b.conns[ip] {
			toClose = append(toClose, conn)
		}
		delete(b.conns, ip)
	}
	b.mu.Unlock()
	for _, conn := range toClose {
		conn.Close()
	}
}

// blockedListener wraps a net.Listener and refuses connections from
// blocked IPs.
// sshUser is the name of the built-in pseudo-user that spliced SSH
// connections are tracked under (see sshListener). It is not a
// configurable user and cannot log in.
const sshUser = "ssh"

// sshListener multiplexes one TCP port between SSH and TLS/HTTP. It
// peeks at the first bytes of every accepted connection: connections
// that start with the SSH identification banner ("SSH-", as sent by
// every SSH client in plaintext, RFC 4253) are spliced to the
// configured SSH daemon, everything else is handed to the wrapped
// listener (the TLS listener) untouched.
//
// Each spliced connection is tracked like a session of the built-in
// "ssh" user: its client IP is recorded in the IP tracker and kept
// alive (as a synthetic session) for as long as the connection is
// open, so the connection report shows it and restricted_to groups
// can reference SSH clients. Authentication is entirely up to the
// SSH daemon; the proxy only forwards bytes.
type sshListener struct {
	net.Listener
	target    string // "hostname:port" of the SSH daemon
	ips       *ipTracker
	sessions  *sessionStore
	conns     *connTracker
	blocker   *connBlocker
	sshActive func() int // number of currently open SSH connections
}

func (l *sshListener) Accept() (net.Conn, error) {
	for {
		conn, err := l.Listener.Accept()
		if err != nil {
			return nil, err
		}
		ip, _, splitErr := net.SplitHostPort(conn.RemoteAddr().String())
		if splitErr != nil {
			ip = conn.RemoteAddr().String()
		}
		if !l.blocker.allow(ip) {
			conn.Close()
			continue
		}
		l.blocker.track(conn)

		// Peek at the first bytes to tell SSH from TLS. The SSH
		// banner is sent by the client immediately and in
		// plaintext; a TLS ClientHello starts with the binary
		// record header 0x16 0x03. A short read deadline bounds
		// the wait for slow clients; on timeout or error the
		// connection is passed on to the TLS listener, which
		// reports the problem the usual way.
		_ = conn.SetReadDeadline(time.Now().Add(10 * time.Second))
		buf := make([]byte, 4)
		n, _ := conn.Read(buf)
		_ = conn.SetReadDeadline(time.Time{})
		if n > 0 && bytes.HasPrefix(buf[:n], []byte("SSH-")) {
			// The peeked bytes are part of the client's SSH
			// identification banner; they must be replayed to the
			// daemon (the splice below starts after them).
			go l.serveSSH(conn, ip, buf[:n])
			continue
		}
		// Not SSH: hand the connection to the TLS listener. The
		// peeked bytes are replayed via a prefix reader so the
		// TLS handshake sees the complete ClientHello.
		return &prefixConn{Conn: &trackedConn{Conn: conn, blocker: l.blocker}, prefix: buf[:n]}, nil
	}
}

// serveSSH splices one client connection to the SSH daemon and tracks
// it as a connection of the built-in "ssh" user. The prefix holds the
// bytes already peeked from the client (the start of its SSH
// identification banner); they are replayed to the daemon first, since
// the splice below only forwards what arrives after them.
func (l *sshListener) serveSSH(client net.Conn, ip string, prefix []byte) {
	defer client.Close()
	backend, err := net.DialTimeout("tcp", l.target, 10*time.Second)
	if err != nil {
		log.Printf("v%s: ssh: cannot connect to %s: %v (client %s)", version, l.target, err, ip)
		return
	}
	defer backend.Close()

	// Replay the peeked banner bytes to the daemon.
	if len(prefix) > 0 {
		if _, err := backend.Write(prefix); err != nil {
			log.Printf("v%s: ssh: cannot forward banner to %s: %v (client %s)", version, l.target, err, ip)
			return
		}
	}

	log.Printf("v%s: ssh: connection from %s spliced to %s", version, ip, l.target)

	// Track the connection like a session of the built-in "ssh"
	// user: record the IP, and register a synthetic session so the
	// IP stays remembered (and the connection shows up in the
	// report) for as long as the connection is open.
	l.ips.record(sshUser, ip)
	tok, err := l.sessions.create(sshUser, l.target, "")
	if err != nil {
		log.Printf("v%s: ssh: session create failed: %v", version, err)
		return
	}
	l.conns.setOwner(client, tok)
	l.conns.setState(client, http.StateActive)
	defer func() {
		l.conns.setState(client, http.StateClosed)
		// Drop the synthetic session. When it was the last one
		// for the built-in "ssh" user, forget its IPs too (the
		// reaper only forgets IPs for *expired* sessions, and
		// this one is deleted, not expired).
		l.sessions.delete(tok)
		if !l.sessions.live(sshUser) {
			l.ips.forget(sshUser)
		}
	}()

	// Splice bytes both ways until either side closes.
	var wg sync.WaitGroup
	wg.Add(2)
	go func() { defer wg.Done(); io.Copy(backend, client) }()
	go func() { defer wg.Done(); io.Copy(client, backend) }()
	wg.Wait()
	log.Printf("v%s: ssh: connection from %s closed", version, ip)
}

// prefixConn replays a byte prefix that was already read from the
// underlying connection, then passes everything through. It lets the
// multiplexing listener peek at the first bytes without losing them.
type prefixConn struct {
	net.Conn
	prefix []byte
}

func (c *prefixConn) Read(b []byte) (int, error) {
	if len(c.prefix) > 0 {
		n := copy(b, c.prefix)
		c.prefix = c.prefix[n:]
		return n, nil
	}
	return c.Conn.Read(b)
}

type blockedListener struct {
	net.Listener
	blocker *connBlocker
}

func (l *blockedListener) Accept() (net.Conn, error) {
	for {
		conn, err := l.Listener.Accept()
		if err != nil {
			return nil, err
		}
		ip, _, splitErr := net.SplitHostPort(conn.RemoteAddr().String())
		if splitErr != nil {
			ip = conn.RemoteAddr().String()
		}
		if !l.blocker.allow(ip) {
			conn.Close()
			continue
		}
		l.blocker.track(conn)
		return &trackedConn{Conn: conn, blocker: l.blocker}, nil
	}
}

// trackedConn untracks itself from the blocker when closed.
type trackedConn struct {
	net.Conn
	blocker *connBlocker
}

func (c *trackedConn) Close() error {
	err := c.Conn.Close()
	c.blocker.untrack(c.Conn)
	return err
}

// benignHandshakeError reports whether a Go http server TLS handshake error
// message reflects a client that simply rejected our certificate rather than
// probing or attacking. Such clients (browsers or apps that do not trust a
// self-signed certificate) send a TLS "unknown certificate" or "unknown
// certificate authority" alert, which is normal behaviour and must not count
// towards a connection ban.
func benignHandshakeError(msg string) bool {
	const prefix = "TLS handshake error from "
	i := strings.Index(msg, prefix)
	if i < 0 {
		return false
	}
	reason := msg[i+len(prefix):]
	if j := strings.Index(reason, ": "); j >= 0 {
		reason = reason[j+2:]
	}
	return strings.Contains(reason, "unknown certificate")
}

// delete removes a session from the store, if present.
func (s *sessionStore) delete(token string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.sessions, token)
}

// touch behaves like lookup but also extends the session's expiry, so the
// timeout is a sliding window that resets with every request.
func (s *sessionStore) touch(token string) (session, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	sess, ok := s.sessions[token]
	if !ok {
		return session{}, false
	}
	if time.Now().After(sess.expires) {
		delete(s.sessions, token)
		return session{}, false
	}
	sess.expires = time.Now().Add(s.ttl)
	s.sessions[token] = sess
	return sess, true
}

// extend resets the session's expiry without requiring a request. It is
// used by the reaper for sessions that still have an active connection
// in flight (see connTracker): the client is demonstrably still using
// the session, so the inactivity timeout must not fire.
func (s *sessionStore) extend(token string) (session, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	sess, ok := s.sessions[token]
	if !ok {
		return session{}, false
	}
	sess.expires = time.Now().Add(s.ttl)
	s.sessions[token] = sess
	return sess, true
}

// connTracker records which TCP connections belong to which session, and
// whether each connection is still alive. It is fed by two sources:
//
//   - proxyRequest registers the connection that is serving a request for
//     a session (the conn -> token ownership mapping), via the net.Conn
//     that the http server attaches to the request context.
//   - the http.Server.ConnState hook reports connection lifecycle
//     transitions (active, hijacked, closed).
//
// The reaper reads it: a session with at least one alive connection gets
// its expiry extended. This is what keeps a long-lived WebSocket (an AI
// chat, for example) from having its session reaped while the connection
// is still open: the WebSocket is a single hijacked connection that stays
// alive for the whole session, but no new HTTP requests flow through it,
// so the usual per-request touch() never fires.
//
// Ownership is tracked separately from liveness because ConnState fires
// before the first request is served (when the token is not yet known),
// and because a hijacked WebSocket connection leaves the request-handling
// path entirely while staying alive.
type connTracker struct {
	mu sync.Mutex
	// owner maps a connection ID (the net.Conn pointer, formatted) to
	// the session token that connection is serving.
	owner map[string]string
	// alive is the set of connection IDs that are currently alive
	// (state Active or Hijacked). A connection is added here by
	// ConnState and removed when it closes.
	alive map[string]struct{}
}

func newConnTracker() *connTracker {
	return &connTracker{
		owner: make(map[string]string),
		alive: make(map[string]struct{}),
	}
}

// connID returns the tracker's identifier for a connection.
func connID(conn net.Conn) string {
	return fmt.Sprintf("%p", conn)
}

// setOwner records that the connection is serving a request for the given
// session token. Called from proxyRequest, which knows both.
func (c *connTracker) setOwner(conn net.Conn, token string) {
	if conn == nil || token == "" {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.owner[connID(conn)] = token
}

// setState records a ConnState transition for the connection. A
// connection is considered alive while it is Active or Hijacked (a
// hijacked WebSocket is still a live connection); it stops counting once
// it closes.
func (c *connTracker) setState(conn net.Conn, state http.ConnState) {
	if conn == nil {
		return
	}
	id := connID(conn)
	c.mu.Lock()
	defer c.mu.Unlock()
	switch state {
	case http.StateActive, http.StateHijacked:
		c.alive[id] = struct{}{}
	case http.StateClosed:
		delete(c.alive, id)
		delete(c.owner, id)
	}
}

// active reports the number of alive connections owned by the session
// token.
func (c *connTracker) active(token string) int {
	c.mu.Lock()
	defer c.mu.Unlock()
	n := 0
	for id, tok := range c.owner {
		if tok == token {
			if _, ok := c.alive[id]; ok {
				n++
			}
		}
	}
	return n
}

// snapshot returns a copy of the tracker's state: session token -> number
// of alive connections. Used for the periodic connection report and by
// the reaper to decide which sessions to extend.
func (c *connTracker) snapshot() map[string]int {
	c.mu.Lock()
	defer c.mu.Unlock()
	out := make(map[string]int)
	for id, tok := range c.owner {
		if _, ok := c.alive[id]; ok {
			out[tok]++
		}
	}
	return out
}

// live reports whether the user currently has at least one unexpired
// session. Expired sessions of the user are removed on sight.
func (s *sessionStore) live(user string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := time.Now()
	found := false
	for _, sess := range s.sessions {
		if sess.user != user {
			continue
		}
		if now.After(sess.expires) {
			continue
		}
		found = true
		break
	}
	return found
}

// ipTracker remembers, per user, the client IPs seen during that user's
// live sessions. An IP is forgotten once no session of the user that was
// seen from it is alive anymore (checked lazily against the session store).
// It backs the "restricted_to" group check for transparent users.
type ipTracker struct {
	mu  sync.Mutex
	ips map[string]map[string]struct{} // user -> set of IPs
	// debugf, when non-nil, receives debug lines about IP tracking
	// events (recorded, forgotten).
	debugf func(format string, args ...any)
}

func newIPTracker() *ipTracker {
	return &ipTracker{ips: make(map[string]map[string]struct{})}
}

// record adds an IP to the user's set of known IPs.
func (t *ipTracker) record(user, ip string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.ips[user] == nil {
		t.ips[user] = make(map[string]struct{})
	}
	if _, existed := t.ips[user][ip]; !existed && t.debugf != nil {
		t.debugf("ip recorded: user=%q ip=%s", user, ip)
	}
	t.ips[user][ip] = struct{}{}
}

// forget drops all remembered IPs for the user, logging each one. It is
// called by the reaper when a user's last live session expires, so IPs are
// forgotten promptly rather than lazily on the next request.
func (t *ipTracker) forget(user string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	for ip := range t.ips[user] {
		if t.debugf != nil {
			t.debugf("ip forgotten: user=%q ip=%s reason=session-expired", user, ip)
		}
	}
	delete(t.ips, user)
}

// known reports whether the IP is currently known for the user. IPs that
// are no longer backed by a live session of the user are dropped on the
// spot, so the set never outlives the sessions that put it there.
func (t *ipTracker) known(user, ip string, live func(user string) bool) bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	set := t.ips[user]
	if set == nil {
		return false
	}
	if _, ok := set[ip]; !ok {
		return false
	}
	if !live(user) {
		// No live session for this user anymore: forget all IPs.
		delete(t.ips, user)
		if t.debugf != nil {
			t.debugf("ip forgotten: user=%q ip=%s reason=session-expired", user, ip)
		}
		return false
	}
	return true
}

// clientIP returns the remote IP of a request, preferring the first entry of
// X-Forwarded-For when present (loginproxy may sit behind another proxy).
func clientIP(r *http.Request) string {
	if xff := r.Header.Get("X-Forwarded-For"); xff != "" {
		if i := strings.Index(xff, ","); i >= 0 {
			return strings.TrimSpace(xff[:i])
		}
		return strings.TrimSpace(xff)
	}
	ip, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return ip
}

// logSession reports a session opening or refresh with client details.
func logSession(action, user, ip, userAgent string) {
	log.Printf("v%s: session %s: user=%q ip=%s user-agent=%q", version, action, user, ip, userAgent)
}

// setNoCacheHeaders forces a response to be re-fetched from the server
// instead of served from a cache. Without this, browsers and intermediate
// caches can serve stale pages, or pages that contain another session's
// content. Pragma is included for HTTP/1.0 caches.
func setNoCacheHeaders(h http.Header) {
	h.Set("Cache-Control", "no-store, no-cache, must-revalidate, max-age=0")
	h.Set("Pragma", "no-cache")
	h.Set("Expires", "0")
}

// logAccessDenied reports a rejected or failed pre-login access attempt in
// detail, so the logs show why a client could not get through.
func logAccessDenied(reason string, r *http.Request, args ...any) {
	log.Printf("v%s: access denied (%s): ip=%s method=%s path=%q user-agent=%q %s",
		version, reason, clientIP(r), r.Method, r.URL.RequestURI(), r.UserAgent(),
		fmt.Sprint(args...))
}

// targetPath returns the path (and query) of a target URL, defaulting to
// "/" when the URL has no path.
func targetPath(targetURL string) string {
	target, err := url.Parse(targetURL)
	if err != nil {
		return "/"
	}
	dest := target.EscapedPath()
	if dest == "" {
		dest = "/"
	}
	if target.RawQuery != "" {
		dest += "?" + target.RawQuery
	}
	return dest
}

// reaper periodically drops expired sessions so they don't linger. When a
// user's last live session expires, their remembered IPs are forgotten too
// (via onUserExpired), so the restricted_to group check stops admitting
// them promptly rather than lazily on the next request. The optional
// onTick callback runs on every tick after session cleanup (used to drive
// the certificate expiry monitor).
//
// Before expiring sessions, the reaper checks the connection tracker: a
// session with at least one alive connection gets its expiry extended
// (the client is still connected), so a long-lived connection that carries
// no further HTTP requests — e.g. a WebSocket chat — does not have its
// session reaped while it is still open. Every tick also logs a connection
// report: the number of live sessions and the alive connections per
// session.
func (s *sessionStore) reaper(ctx context.Context, conns *connTracker, onUserExpired func(user string), onTick func()) {
	t := time.NewTicker(time.Minute)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			// Connection report: live sessions and alive
			// connections per session.
			s.mu.Lock()
			liveCount := len(s.sessions)
			s.mu.Unlock()
			snap := conns.snapshot()
			if len(snap) == 0 {
				log.Printf("v%s: connections: %d live session(s), no open connections", version, liveCount)
			} else {
				var b strings.Builder
				fmt.Fprintf(&b, "v%s: connections: %d live session(s), open:", version, liveCount)
				for tok, n := range snap {
					sess, ok := s.lookup(tok)
					user := "?"
					if ok {
						user = sess.user
					}
					fmt.Fprintf(&b, " %s=%d", user, n)
				}
				log.Print(b.String())
			}

			// Extend sessions that still have an alive connection:
			// the client is demonstrably still connected.
			for tok, n := range snap {
				if n == 0 {
					continue
				}
				if sess, ok := s.extend(tok); ok {
					log.Printf("v%s: session extended: user=%q (connection still alive)", version, sess.user)
				}
			}

			now := time.Now()
			s.mu.Lock()
			expired := make(map[string]bool)
			for tok, sess := range s.sessions {
				if now.After(sess.expires) {
					delete(s.sessions, tok)
					expired[sess.user] = true
					if s.debugf != nil {
						s.debugf("session expired: user=%q", sess.user)
					}
				}
			}
			s.mu.Unlock()
			if onUserExpired != nil {
				for user := range expired {
					if s.live(user) {
						continue // user still has another live session
					}
					onUserExpired(user)
				}
			}
			if onTick != nil {
				onTick()
			}
		}
	}
}

// certRenewCheckpoints are the exact minutes-remaining values at which the
// certRenewCommand is launched (once per checkpoint, as the expiry
// approaches). Each is one minute before a day boundary (or one minute
// before expiry for the last), so the fire lands on the reaper tick just
// before the boundary is crossed:
//
//	7201 = 5 days + 1 min
//	5761 = 4 days + 1 min
//	4321 = 3 days + 1 min
//	2881 = 2 days + 1 min
//	1441 = 1 day  + 1 min
//	1    = expired (1 minute before zero)
//
// The monitor fires on exact equality with a checkpoint (discrete
// checkpoints, no range logic). Because the reaper ticks at minute
// intervals, a tick that lands between two checkpoints would skip one;
// that is accepted.
var certRenewCheckpoints = []int{7201, 5761, 4321, 2881, 1441, 1}

// certMonitor watches the TLS certificate's expiry and launches an external
// command to renew it as the expiry approaches. It owns no renewal logic
// itself: the command is expected to update the cert/key files in place,
// which the dynamic cert loader (see certLoader) then picks up.
//
// Behaviour:
//   - On each tick (the reaper's 1-minute cadence) it reads the current
//     certificate's NotAfter and computes whole minutes remaining.
//   - When minutes-remaining exactly equals one of the discrete
//     checkpoints (see certRenewCheckpoints) it launches the command once
//     for that checkpoint.
//   - While the certificate is expired, a warning is logged on every tick
//     until it is renewed.
type certMonitor struct {
	certPath string
	command  string
	logf     func(format string, args ...any)

	mu       sync.Mutex
	firedAt  map[int]bool // checkpoints already launched
	lastDays int          // minutes remaining at the last check (for change detection)
}

func newCertMonitor(certPath, command string, logf func(format string, args ...any)) *certMonitor {
	return &certMonitor{
		certPath: certPath,
		command:  command,
		logf:     logf,
		firedAt:  make(map[int]bool),
		lastDays: -1,
	}
}

// certNotAfter reads the certificate file and returns its NotAfter time.
func certNotAfter(certPath string) (time.Time, error) {
	pemBytes, err := os.ReadFile(certPath)
	if err != nil {
		return time.Time{}, err
	}
	block, _ := pem.Decode(pemBytes)
	if block == nil {
		return time.Time{}, errors.New("no PEM block found in certificate file")
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return time.Time{}, err
	}
	return cert.NotAfter, nil
}

// loadCert reads and parses the certificate file, returning the full
// certificate (for the startup banner).
func loadCert(certPath string) (*x509.Certificate, error) {
	pemBytes, err := os.ReadFile(certPath)
	if err != nil {
		return nil, err
	}
	block, _ := pem.Decode(pemBytes)
	if block == nil {
		return nil, errors.New("no PEM block found in certificate file")
	}
	return x509.ParseCertificate(block.Bytes)
}

// formatCertValidity returns a human-readable summary of the certificate's
// validity for the startup banner, e.g.:
//
//	CN=gigasan.mooo.com, valid until 2026-03-18 (79 days left)
//
// or, when expired:
//
//	CN=gigasan.mooo.com, EXPIRED since 2026-12-01 (18 days ago)
func formatCertValidity(certPath string) string {
	cert, err := loadCert(certPath)
	if err != nil {
		return "unreadable (" + err.Error() + ")"
	}
	cn := cert.Subject.CommonName
	if cn == "" && len(cert.DNSNames) > 0 {
		cn = cert.DNSNames[0]
	}
	until := cert.NotAfter.Format("2006-01-02")
	days := int(time.Until(cert.NotAfter).Hours() / 24)
	if days < 0 {
		return fmt.Sprintf("CN=%s, EXPIRED since %s (%s)", cn, until, pluralDays(-days, "ago"))
	}
	return fmt.Sprintf("CN=%s, valid until %s (%s)", cn, until, pluralDays(days, "left"))
}

// pluralDays formats a day count with correct singular/plural and a suffix,
// e.g. pluralDays(1, "left") -> "1 day left", pluralDays(5, "ago") -> "5 days ago".
func pluralDays(n int, suffix string) string {
	if n == 1 {
		return fmt.Sprintf("1 day %s", suffix)
	}
	return fmt.Sprintf("%d days %s", n, suffix)
}

// check reads the current expiry and launches the renew command as needed.
// It is called once at startup and then on every reaper tick.
func (m *certMonitor) check() {
	notAfter, err := certNotAfter(m.certPath)
	if err != nil {
		m.logf("cert monitor: cannot read certificate %s: %v", m.certPath, err)
		return
	}
	// Work in whole minutes remaining (the reaper's tick granularity).
	minutes := int(time.Until(notAfter).Minutes())

	// Warn while expired (every tick until renewed).
	if time.Now().After(notAfter) {
		m.logf("WARNING: TLS certificate EXPIRED (was valid until %s); run renewal", notAfter.Format(time.RFC3339))
	}

	// Fire on exact equality with a discrete checkpoint (see
	// certRenewCheckpoints). Each checkpoint is hit once as the expiry
	// approaches, giving one renewal attempt per checkpoint. A tick that
	// lands between two checkpoints skips one; that is accepted.
	for _, cp := range certRenewCheckpoints {
		if minutes == cp && !m.firedAt[cp] {
			m.firedAt[cp] = true
			m.launch(cp, minutes)
		}
	}
	m.lastDays = minutes
}

// launch runs the renew command for the given checkpoint (fire-and-forget).
// checkpoint and minutesRemaining are in minutes.
func (m *certMonitor) launch(checkpoint, minutesRemaining int) {
	if m.command == "" {
		return
	}
	// Checkpoints are one minute before a day boundary (or one minute
	// before expiry); derive the whole-days label for the log message.
	days := (checkpoint - 1) / (24 * 60)
	if days < 0 {
		days = 0
	}
	if checkpoint == 1 {
		m.logf("cert monitor: certificate expired or expiring now (%d min left); launching renew command", minutesRemaining)
	} else {
		m.logf("cert monitor: %d day(s) of certificate validity left (%d min); launching renew command",
			days, minutesRemaining)
	}
	cmd := exec.Command("sh", "-c", m.command)
	if err := cmd.Start(); err != nil {
		m.logf("cert monitor: failed to launch renew command: %v", err)
		return
	}
	// Fire-and-forget: do not wait. Detach so the child is not reaped as
	// a zombie when it exits; its output goes to the proxy's stderr.
	cmd.Stderr = os.Stderr
	go func() { _ = cmd.Wait() }()
}

// certLoader serves the TLS certificate from disk and reloads it when the
// file changes, so an external renew command can swap the certificate
// without a restart.
type certLoader struct {
	certPath string
	keyPath  string
	logf     func(format string, args ...any)

	mu        sync.Mutex
	cert      *tls.Certificate
	certMod   time.Time
	keyMod    time.Time
}

func newCertLoader(certPath, keyPath string, logf func(format string, args ...any)) *certLoader {
	return &certLoader{certPath: certPath, keyPath: keyPath, logf: logf}
}

// getCertificate returns the current certificate, reloading it from disk if
// either the cert or key file has changed since the last load.
func (l *certLoader) getCertificate(*tls.ClientHelloInfo) (*tls.Certificate, error) {
	l.mu.Lock()
	defer l.mu.Unlock()

	certInfo, err := os.Stat(l.certPath)
	if err != nil {
		return nil, err
	}
	keyInfo, err := os.Stat(l.keyPath)
	if err != nil {
		return nil, err
	}
	if l.cert != nil && !certInfo.ModTime().After(l.certMod) && !keyInfo.ModTime().After(l.keyMod) {
		return l.cert, nil
	}
	cert, err := tls.LoadX509KeyPair(l.certPath, l.keyPath)
	if err != nil {
		return nil, err
	}
	l.cert = &cert
	l.certMod = certInfo.ModTime()
	l.keyMod = keyInfo.ModTime()
	l.logf("cert loader: loaded certificate %s (expires %s)", l.certPath, certNotAfterOrUnknown(l.certPath))
	return l.cert, nil
}

// certNotAfterOrUnknown returns the expiry of the cert file as a string, or
// "unknown" if it cannot be read (for logging only).
func certNotAfterOrUnknown(certPath string) string {
	if t, err := certNotAfter(certPath); err == nil {
		return t.Format(time.RFC3339)
	}
	return "unknown"
}

const cookieName = "loginproxy_session"

var loginTmpl = template.Must(template.New("login").Parse(`<!DOCTYPE html>
<html>
<head>
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Login</title>
<style>
  body { font-family: system-ui, sans-serif; margin: 0; padding: 1rem;
         box-sizing: border-box; }
  .card { max-width: 24rem; margin: 2rem auto; }
  label { display: block; margin-bottom: 1rem; }
  input { display: block; width: 100%; box-sizing: border-box;
          padding: 0.6rem; margin-top: 0.25rem; font-size: 1rem; }
  button { width: 100%; padding: 0.7rem; font-size: 1rem; cursor: pointer; }
  .error { color: #c00; }
</style>
</head>
<body>
<div class="card">
<h1>Login required</h1>
{{if .Error}}<p class="error">{{.Error}}</p>{{end}}
<form method="POST" action="/__login">
  <label>Username: <input name="username" autocomplete="username" autocapitalize="off" autocorrect="off" required></label>
  <label>Password: <input type="password" name="password" autocomplete="current-password" required></label>
  <button type="submit">Log in</button>
</form>
</div>
</body>
</html>`))

var logoutTmpl = template.Must(template.New("logout").Parse(`<!DOCTYPE html>
<html>
<head><title>Logged out</title></head>
<body>
<h1>Logged out</h1>
<p>You have been logged out. <a href="/__login">Log in again</a>.</p>
</body>
</html>`))

// parkingTmpl is the internal parking page. It reloads itself every
// parkingRefreshSeconds; each reload is a request that refreshes the
// session, so the session stays alive as long as the page is open.
var parkingTmpl = template.Must(template.New("parking").Parse(`<!DOCTYPE html>
<html>
<head>
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta http-equiv="refresh" content="{{.Refresh}}">
<title>Parking</title>
<style>
  body { font-family: system-ui, sans-serif; margin: 0; padding: 1rem;
         box-sizing: border-box; }
  .card { max-width: 28rem; margin: 3rem auto; text-align: center; }
  .muted { color: #666; }
</style>
</head>
<body>
<div class="card">
<h1>Parked</h1>
<p>You are parked. This page refreshes every {{.Refresh}} seconds to keep
your session alive.</p>
<p class="muted">Logged in as {{.User}}.</p>
</div>
</body>
</html>`))

// Login rate limiting defaults: after this many failed attempts within the
// window the client IP is met with 404s until the block expires.
const (
	loginMaxFailures   = 10
	loginFailWindow    = 5 * time.Minute
	loginBlockDuration = 15 * time.Minute
)

// Connection blocker defaults: clients that repeatedly fail the TLS
// handshake (scanners, probes) are banned at the listener level.
const (
	connMaxErrors   = 5
	connErrorWindow = 5 * time.Minute
	connBanDuration = time.Hour
)

type server struct {
	// cfgMu guards cfg, which is swapped in when the config file changes.
	cfgMu    sync.RWMutex
	cfg      *Config
	sessions *sessionStore
	// loginLimiter rate limits failed login attempts per client IP.
	loginLimiter *loginLimiter
	// tlsEnabled controls the Secure attribute on session cookies.
	tlsEnabled bool
	// debug enables verbose per-request logging (user, incoming URL,
	// outgoing URL, remaining session timeout).
	debug bool
	// ips remembers the client IPs seen per user while their sessions
	// are alive (backs the restricted_to group check).
	ips *ipTracker
	// conns tracks which TCP connections are in flight per session
	// token, so the reaper can extend sessions that are still in use
	// over a long-lived connection.
	conns *connTracker
	// proxies caches one reverse proxy per target URL.
	proxiesMu sync.Mutex
	proxies   map[string]*httputil.ReverseProxy
}

func newServer(cfg *Config, tlsEnabled bool) *server {
	maxFailures, window, block := cfg.LoginRateLimit.resolve(loginMaxFailures, loginFailWindow, loginBlockDuration)
	s := &server{
		cfg:          cfg,
		sessions:       newSessionStore(time.Duration(cfg.SessionTimeoutSeconds) * time.Second),
		loginLimiter:   newLoginLimiter(maxFailures, window, block),
		tlsEnabled:   tlsEnabled,
		ips:          newIPTracker(),
		conns:        newConnTracker(),
		proxies:      make(map[string]*httputil.ReverseProxy),
	}
	// Let the IP tracker and session store emit debug lines through the
	// server's debug logger (which is toggled after construction, hence
	// the closures).
	s.ips.debugf = func(format string, args ...any) { s.logDebug(format, args...) }
	s.sessions.debugf = func(format string, args ...any) { s.logDebug(format, args...) }
	return s
}

// logDebug prints a verbose per-request line when debug logging is on.
func (s *server) logDebug(format string, args ...any) {
	if s.debug {
		log.Printf("v"+version+": debug: "+format, args...)
	}
}

// currentConfig returns the currently active configuration.
func (s *server) currentConfig() *Config {
	s.cfgMu.RLock()
	defer s.cfgMu.RUnlock()
	return s.cfg
}

// reloadConfig re-reads the config file and swaps it in if it changed.
// Existing sessions are not affected: they keep the target URL captured at
// login time.
func (s *server) reloadConfig(path string) {
	info, err := os.Stat(path)
	if err != nil {
		log.Printf("v%s: config watch: %v", version, err)
		return
	}
	s.cfgMu.RLock()
	old := s.cfg
	s.cfgMu.RUnlock()
	if old.modTime.Equal(info.ModTime()) && old.size == info.Size() {
		return
	}
	cfg, err := loadConfig(path)
	if err != nil {
		// Keep running with the last good config.
		log.Printf("v%s: config reload failed, keeping previous config: %v", version, err)
		return
	}
	cfg.modTime = info.ModTime()
	cfg.size = info.Size()
	s.cfgMu.Lock()
	s.cfg = cfg
	s.cfgMu.Unlock()
	log.Printf("v%s: config reloaded from %s (%d user(s))", version, path, len(cfg.Users))
}

// watchConfig reloads the config file every 5 seconds until ctx is done.
func (s *server) watchConfig(ctx context.Context, path string) {
	t := time.NewTicker(5 * time.Second)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			s.reloadConfig(path)
		}
	}
}

// proxyFor returns (creating if needed) the reverse proxy for a target URL.
func (s *server) proxyFor(targetURL string) *httputil.ReverseProxy {
	s.proxiesMu.Lock()
	defer s.proxiesMu.Unlock()
	if rp, ok := s.proxies[targetURL]; ok {
		return rp
	}
	target, err := url.Parse(targetURL)
	if err != nil {
		log.Printf("v%s: invalid targetURL %q: %v", version, targetURL, err)
		return nil
	}
	rp := httputil.NewSingleHostReverseProxy(target)
	// Transparent proxy: the incoming request path is forwarded to the
	// upstream unchanged, so /x.y on the proxy reaches <target>/x.y.
	// (The default director would also prepend the target's path, which
	// would rewrite / to the target's path prefix.)
	rp.Director = func(req *http.Request) {
		req.URL.Scheme = target.Scheme
		req.URL.Host = target.Host
		// Preserve the public hostname in the Host header so the
		// upstream sees the address the client actually used.
		// Upstreams like ownCloud use it for CSRF/origin checks and
		// for building absolute URLs; sending the internal target
		// host instead makes them reject requests (403). When no
		// publicHostname is configured, keep the incoming Host.
		if host := s.currentConfig().PublicHostname; host != "" {
			req.Host = host
		}
	}
	// Rewrite redirect locations from the upstream so the client stays
	// inside the proxy's URL space. The user is carried in the request
	// context (set in proxyRequest) because one proxy is shared by all
	// users pointing at the same target.
	rp.ModifyResponse = func(resp *http.Response) error {
		// Log the upstream's response code so failures (403/405/...)
		// can be traced alongside the request that produced them.
		if user, ok := userFromContext(resp.Request.Context()); ok {
			log.Printf("v%s: upstream response: user=%q method=%s path=%q status=%d",
				version, user, resp.Request.Method, resp.Request.URL.EscapedPath(), resp.StatusCode)
		}
		// Rewrite redirect locations from the upstream so the client
		// stays inside the proxy's URL space. Sessions flagged
		// noRedirectRewrite (WebDAV clients, which do not follow
		// redirects like browsers) pass their locations through.
		if loc := resp.Header.Get("Location"); loc != "" && !noRedirectRewriteFromContext(resp.Request.Context()) {
			if user, ok := userFromContext(resp.Request.Context()); ok {
				prefix := tokenPrefixFromContext(resp.Request.Context())
				newLoc := rewriteLocationFor(user, s.currentConfig(), resp.Request, loc, prefix)
				if newLoc != loc {
					log.Printf("v%s: redirect rewritten: user=%q original=%q rewritten=%q",
						version, user, loc, newLoc)
				}
				resp.Header.Set("Location", newLoc)
			}
		}
		return nil
	}
	s.proxies[targetURL] = rp
	return rp
}

func (s *server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	// Internal routes are matched on the last path segment, so they are
	// also caught when a token prefix precedes them (/<token>/__logout)
	// or when the client appends them to a proxied path
	// (/v1/__logout).
	switch strings.Trim(path.Base(r.URL.Path), "/") {
	case "__login":
		s.handleLogin(w, r)
		return
	case "__logout":
		s.handleLogout(w, r)
		return
	}

	// Transparent mode: for users with "transparent": true, the token
	// prefix is a plain pass-through namespace. Requests under
	// /<token>/... are forwarded to the target UNCHANGED (the prefix is
	// kept, not stripped), no proxy session or cookie is required, and
	// no response rewriting is done. The target authenticates its
	// clients itself (its own login page, Basic auth for WebDAV, ...).
	// This is for upstreams configured to live under the same path
	// prefix as the public URL (e.g. ownCloud installed at /thisoc),
	// so the proxy only terminates TLS and fixes the Host header.
	//
	// This runs before the regular token login so the prefix is never
	// consumed as a session-opening token.
	if s.anyTokenConfigured() {
		if tok, _ := tokenFromPath(r.URL.Path); tok != "" {
			if user, known := s.userForToken(tok); known {
				if u := s.currentConfig().Users[user]; u.Transparent {
					// restricted_to: only allow the pass-through for
					// client IPs that were seen for a logged-in
					// session of a user in the named group. Anything
					// else is answered with 404 (the proxy does not
					// reveal that the path exists).
					if u.RestrictedTo != "" {
						allowed := false
						matchedGroup := ""
						for groupUser := range s.currentConfig().Users {
							if !s.userInGroup(groupUser, u.RestrictedTo) {
								continue
							}
							if s.ips.known(groupUser, clientIP(r), s.sessions.live) {
								allowed = true
								matchedGroup = groupUser
								break
							}
						}
						if !allowed {
							s.logDebug("admission denied: user=%s ip=%s group=%s reason=ip-not-in-group",
								user, clientIP(r), u.RestrictedTo)
							logAccessDenied("transparent restricted_to group mismatch", r,
								"user:", user, "group:", u.RestrictedTo)
							http.NotFound(w, r)
							return
						}
						s.logDebug("admission granted: user=%s ip=%s group=%s matched-member=%s",
							user, clientIP(r), u.RestrictedTo, matchedGroup)
					}
					// Forward the request as-is, including the
					// token prefix. An ephemeral session carries
					// the target URL and username for the shared
					// proxy; nothing is stored and no cookie is
					// set. The target builds its own correct URLs
					// (it lives under the same prefix), so its
					// redirects must pass through unrewritten.
					sess := session{
						user:              user,
						targetURL:         u.TargetURL,
						noRedirectRewrite: true,
					}
					s.logDebug("user=%s transparent incoming=%s", user, r.URL.RequestURI())
					s.proxyRequest(w, r, sess)
					return
				}
			}
		}
	}

	// Token authentication (optional): only attempted when at least one
	// user has a token configured. The token is read from the start of
	// the URL path (/<token> or /<token>/rest); a legacy ?mytoken=<token>
	// query parameter is also accepted. A matching token identifies a
	// user directly and starts a session for them.
	//
	// keepTokenInPath users are special: their token stays in the path
	// and is forwarded to the upstream unchanged, so the request is
	// proxied directly instead of being redirected.
	if s.anyTokenConfigured() {
		tok, rest := tokenFromPath(r.URL.Path)
		if tok == "" && r.URL.Query().Get(tokenQuery) != "" {
			tok = r.URL.Query().Get(tokenQuery)
		}
		// Only treat the first path segment as a token when it actually
		// matches a configured one; otherwise the path is a normal
		// proxied path and must not be consumed as a token.
		if tok != "" {
			if _, known := s.userForToken(tok); !known {
				tok = ""
			}
		}
		// A request that already carries a valid session is served from
		// that session below; the token is only used to open a new
		// session when none exists yet.
		hasValidSession := false
		if c, err := r.Cookie(cookieName); err == nil {
			_, hasValidSession = s.sessions.lookup(c.Value)
		}
		if tok != "" && !hasValidSession {
			if user, ok := s.userForToken(tok); ok {
				u := s.currentConfig().Users[user]
				targetURL := u.TargetURL
				// Remember the token prefix for keepTokenInPath
				// sessions so redirect rewriting can re-add it even
				// when later requests do not carry the token.
				prefix := ""
				if u.KeepTokenInPath {
					prefix = "/" + tok
				}
				sessToken, err := s.sessions.create(user, targetURL, prefix)
				if err != nil {
					logAccessDenied("session creation failed", r, "err:", err)
					http.Error(w, "internal error", http.StatusInternalServerError)
					return
				}
				logSession("open (token)", user, clientIP(r), r.UserAgent())
				s.ips.record(user, clientIP(r))
				s.logGroupMembership(user)
				http.SetCookie(w, &http.Cookie{
					Name:     cookieName,
					Value:    sessToken,
					Path:     "/",
					HttpOnly: true,
					Secure:   s.tlsEnabled,
					SameSite: http.SameSiteLaxMode,
					Expires:  time.Now().Add(s.sessions.ttl),
				})
				if targetURL == parkingTargetURL {
					// Parking users land on the parking page instead
					// of being redirected or proxied.
					s.renderParking(w, r, user)
					return
				}
				if u.RedirectOnLogin != nil && !*u.RedirectOnLogin {
					// No redirect for this user (e.g. a client
					// that cannot follow one): proxy the request
					// directly. The token is stripped from the
					// path first, so the target never sees it.
					r2 := new(http.Request)
					*r2 = *r
					u2 := *r.URL
					u2.Path = rest
					if rest == "" {
						u2.Path = "/"
					}
					u2.RawPath = "" // let it be re-derived from Path
					r2.URL = &u2
					if sess, ok := s.sessions.touch(sessToken); ok {
						// Carry the session token so proxyRequest can
						// attribute this connection to the session
						// (see connTracker).
						r2 = r2.WithContext(contextWithSessionToken(r2.Context(), sessToken))
						s.proxyRequest(w, r2, sess)
						return
					}
					http.Error(w, "internal error", http.StatusInternalServerError)
					return
				}
				if u.KeepTokenInPath {
					// The token is stripped before proxying (the
					// target never sees it), but the client stays
					// in the /<token>/... namespace: redirect to
					// the path that followed the token, with the
					// token prefix kept in the URL. Redirects from
					// the target are rewritten to include the
					// prefix (remembered on the session).
					dest := "/" + tok + rest
					if _, q, _ := strings.Cut(dest, "?"); q == "" {
						if _, tq, _ := strings.Cut(targetURL, "?"); tq != "" {
							dest += "?" + tq
						}
					}
					http.Redirect(w, r, dest, http.StatusFound)
					return
				}
				// Send the client to the path that followed the token
				// (or the proxy root when the token was the whole
				// path), keeping the target URL's query if any. The
				// proxy is transparent, so the path is used as-is.
				dest := rest
				if dest == "" {
					dest = "/"
				}
				if _, q, _ := strings.Cut(dest, "?"); q == "" {
					if _, tq, _ := strings.Cut(targetURL, "?"); tq != "" {
						dest += "?" + tq
					}
				}
				http.Redirect(w, r, dest, http.StatusFound)
				return
			}
		}
	}

	// Strip a valid token from the first path segment before proxying,
	// so the upstream never sees the credential: /<token>/rest is
	// forwarded as /rest (and /<token> as /). This applies to all token
	// users, including keepTokenInPath users: for them the token is
	// only kept in the URLs the client sees (redirect rewriting adds
	// it back), never in the request sent to the target.
	if s.anyTokenConfigured() {
		if tok, rest := tokenFromPath(r.URL.Path); tok != "" {
			if _, known := s.userForToken(tok); known {
				if rest == "" {
					rest = "/"
				}
				r2 := new(http.Request)
				*r2 = *r
				u := *r.URL
				u.Path = rest
				u.RawPath = "" // let it be re-derived from Path
				r2.URL = &u
				r = r2
			}
		}
	}

	// Everything else requires a valid session.
	cookie, err := r.Cookie(cookieName)
	if err == nil {
		sess, ok := s.sessions.touch(cookie.Value)
		if !ok {
			logAccessDenied("invalid or expired session cookie", r, "cookie-value-length:", len(cookie.Value))
		}
		if ok {
			logSession("refresh", sess.user, clientIP(r), r.UserAgent())
			s.ips.record(sess.user, clientIP(r))
			s.logDebug("user=%s incoming=%s session-remaining=%s",
				sess.user, r.URL.RequestURI(), time.Until(sess.expires).Truncate(time.Second))
			// Refresh the cookie expiry to match the extended session.
			http.SetCookie(w, &http.Cookie{
				Name:     cookieName,
				Value:    cookie.Value,
				Path:     "/",
				HttpOnly: true,
				Secure:   s.tlsEnabled,
				SameSite: http.SameSiteLaxMode,
				Expires:  time.Now().Add(s.sessions.ttl),
			})
			// Parking users are not proxied: every request (including
			// the page's own periodic reloads) is answered with the
			// parking page, which keeps the session alive.
			if u, known := s.currentConfig().Users[sess.user]; known && u.TargetURL == parkingTargetURL {
				s.renderParking(w, r, sess.user)
				return
			}
			// All requests are proxied as-is (with any leading token
			// already stripped above), so the proxy stays transparent:
			// a logged-in client loading "/" again is served the
			// upstream's "/" instead of being bounced through a
			// redirect.
			// Carry the session token so proxyRequest can attribute
			// this connection to the session (see connTracker).
			r = r.WithContext(contextWithSessionToken(r.Context(), cookie.Value))
			s.proxyRequest(w, r, sess)
			return
		}
	}

	// Clear any stale cookie and show the login page.
	http.SetCookie(w, &http.Cookie{
		Name:     cookieName,
		Value:    "",
		Path:     "/",
		MaxAge:   -1,
		HttpOnly: true,
		Secure:   s.tlsEnabled,
		SameSite: http.SameSiteLaxMode,
	})
	s.renderLogin(w, r, http.StatusUnauthorized, "Please log in to continue.")
}

// proxyRequest forwards the request to the session's target URL. The
// request path is used as-is (any leading token has already been stripped
// or kept, depending on the user's keepTokenInPath setting).
func (s *server) proxyRequest(w http.ResponseWriter, r *http.Request, sess session) {
	if rp := s.proxyFor(sess.targetURL); rp != nil {
		// Tell the upstream which hostname the client used, so
		// applications that build absolute URLs from it (e.g.
		// ownCloud) redirect to the public address instead of
		// the internal one. Only set when configured; Go's
		// ReverseProxy adds X-Forwarded-For on its own.
		if host := s.currentConfig().PublicHostname; host != "" {
			r.Header.Set("X-Forwarded-Host", host)
		}
		s.logDebug("user=%s outgoing=%s%s", sess.user, sess.targetURL, r.URL.RequestURI())
		// Log every proxied request at normal level so WebDAV
		// clients (which log nothing useful on failure) can be
		// traced: method, path and whether Basic auth was sent.
		_, _, hasAuth := r.BasicAuth()
		log.Printf("v%s: proxy: user=%q method=%s path=%q basic-auth=%t",
			version, sess.user, r.Method, r.URL.RequestURI(), hasAuth)
		// Carry the username and the session's token prefix so the
		// shared proxy can rewrite redirect locations per user (see
		// ModifyResponse in proxyFor). WebDAV sessions also carry the
		// no-rewrite flag so their Location headers pass through.
		ctx := contextWithTokenPrefix(contextWithUser(r.Context(), sess.user), sess.tokenPrefix)
		if sess.noRedirectRewrite {
			ctx = contextWithNoRedirectRewrite(ctx)
		}
		// Record that this connection belongs to the session, so the
		// reaper can extend the session while the connection is still
		// alive (see connTracker). Ownership is keyed on the
		// connection, not the request: a WebSocket upgrade returns from
		// here but the connection stays alive for the whole session,
		// and liveness is tracked separately by the ConnState hook.
		// The underlying net.Conn is carried on the request context by
		// the http server (ConnContext).
		if token := sessionTokenFromContext(r.Context()); token != "" {
			if conn, ok := r.Context().Value(contextKeyConn{}).(net.Conn); ok {
				s.conns.setOwner(conn, token)
			}
		}
		rp.ServeHTTP(w, r.WithContext(ctx))
		return
	}
	logAccessDenied("no proxy for session target", r, "target:", sess.targetURL)
	http.Error(w, "bad gateway", http.StatusBadGateway)
}

// contextKeyUser is the context key under which proxyRequest stores the
// session username, so the shared per-target proxy can rewrite redirect
// locations per user.
type contextKeyUser struct{}

func contextWithUser(ctx context.Context, user string) context.Context {
	return context.WithValue(ctx, contextKeyUser{}, user)
}

func userFromContext(ctx context.Context) (string, bool) {
	user, ok := ctx.Value(contextKeyUser{}).(string)
	return user, ok
}

// contextKeyTokenPrefix is the context key under which proxyRequest stores
// the session's token prefix ("" when none), so redirect rewriting can
// re-add it even when the request path does not start with the token.
type contextKeyTokenPrefix struct{}

func contextWithTokenPrefix(ctx context.Context, prefix string) context.Context {
	return context.WithValue(ctx, contextKeyTokenPrefix{}, prefix)
}

func tokenPrefixFromContext(ctx context.Context) string {
	prefix, _ := ctx.Value(contextKeyTokenPrefix{}).(string)
	return prefix
}

// contextKeyNoRedirectRewrite is the context key under which proxyRequest
// marks WebDAV sessions, so ModifyResponse leaves their Location headers
// untouched (WebDAV clients do not follow redirects like browsers).
type contextKeyNoRedirectRewrite struct{}

// contextKeySessionToken is the context key under which the request
// handlers store the session token, so proxyRequest can attribute the
// connection serving the request to the session (see connTracker).
type contextKeySessionToken struct{}

func contextWithSessionToken(ctx context.Context, token string) context.Context {
	return context.WithValue(ctx, contextKeySessionToken{}, token)
}

func sessionTokenFromContext(ctx context.Context) string {
	token, _ := ctx.Value(contextKeySessionToken{}).(string)
	return token
}

// contextKeyConn is the context key under which the http server's
// ConnContext hook stores the underlying net.Conn, so proxyRequest can
// attribute the connection serving the request to a session (see
// connTracker).
type contextKeyConn struct{}

func contextWithNoRedirectRewrite(ctx context.Context) context.Context {
	return context.WithValue(ctx, contextKeyNoRedirectRewrite{}, true)
}

func noRedirectRewriteFromContext(ctx context.Context) bool {
	v, _ := ctx.Value(contextKeyNoRedirectRewrite{}).(bool)
	return v
}

// rewriteLocationFor rewrites a redirect Location header from the upstream
// so the client stays inside the proxy's URL space:
//
//   - Absolute URLs pointing at the target's own host are reduced to
//     their path (e.g. http://127.0.0.1:19994/login becomes /login).
//   - For keepTokenInPath users the token prefix is re-added, so the
//     target becomes an integral namespace of the proxy's URL space
//     (/login becomes /<token>/login).
//   - Relative locations are resolved against the request path and get
//     the token prefix re-added for keepTokenInPath users.
//
// Locations that point at a different host are left unchanged.
func rewriteLocationFor(user string, cfg *Config, r *http.Request, loc, sessionPrefix string) string {
	u := cfg.Users[user]
	// Prefer the token prefix remembered on the session: it applies
	// even when the current request path does not start with the token
	// (e.g. the target redirected to a bare /login). Fall back to the
	// request path for sessions without a remembered prefix.
	prefix := sessionPrefix
	if prefix == "" && u.KeepTokenInPath {
		if tok, _ := tokenFromPath(r.URL.Path); tok != "" && tok == u.Token {
			prefix = "/" + tok
		}
	}
	if parsed, err := url.Parse(loc); err == nil && (parsed.IsAbs() || parsed.Host != "") {
		target, terr := url.Parse(u.TargetURL)
		if terr == nil && parsed.Host == target.Host {
			loc = parsed.EscapedPath()
			if loc == "" {
				loc = "/"
			}
			if parsed.RawQuery != "" {
				loc += "?" + parsed.RawQuery
			}
		} else if parsed.IsAbs() {
			// Absolute location to a different host. Upstreams often
			// build absolute URLs from the Host header (which the
			// proxy sets to the target's host) or from
			// X-Forwarded-Host, so the location may name the public
			// hostname instead of the internal one. When that host
			// matches the public hostname (or the Host the client
			// used), treat it as the target's own address.
			targetHost := ""
			if terr == nil {
				targetHost = target.Host
			}
			publicHost := cfg.PublicHostname
			reqHost := r.Host
			if publicHost == "" && reqHost != "" && reqHost != targetHost {
				// No public hostname configured: accept the request
				// host as the proxy's own address.
				publicHost = reqHost
			}
			if parsed.Host != publicHost && parsed.Host != reqHost {
				// Genuinely different host: leave untouched.
				return loc
			}
			loc = parsed.EscapedPath()
			if loc == "" {
				loc = "/"
			}
			if parsed.RawQuery != "" {
				loc += "?" + parsed.RawQuery
			}
		}
	}
	if prefix == "" {
		return loc
	}
	// Resolve relative locations against the request path, then put
	// the token prefix back in front.
	resolved := loc
	if !strings.HasPrefix(resolved, "/") {
		base := r.URL.Path
		if i := strings.LastIndex(base, "/"); i >= 0 {
			base = base[:i+1]
		} else {
			base = "/"
		}
		resolved = path.Join(base, loc)
	}
	if strings.HasPrefix(resolved, prefix+"/") || resolved == prefix {
		return resolved
	}
	return prefix + resolved
}

func (s *server) handleLogin(w http.ResponseWriter, r *http.Request) {
	// Rate limiting: after too many failed attempts the client is met
	// with 404s until the block expires.
	if s.loginLimiter.blocked(clientIP(r)) {
		logAccessDenied("login rate limited", r)
		http.NotFound(w, r)
		return
	}
	if r.Method != http.MethodPost {
		s.renderLogin(w, r, http.StatusOK, "")
		return
	}
	if err := r.ParseForm(); err != nil {
		logAccessDenied("malformed login form", r, "err:", err)
		s.renderLogin(w, r, http.StatusBadRequest, "Bad request.")
		return
	}
	user := r.FormValue("username")
	pass := r.FormValue("password")

	u, ok := s.currentConfig().Users[user]
	// Users without a password hash can never log in with a password,
	// even if one is supplied.
	if !ok || u.PasswordHash == "" || !checkPassword(pass, u.PasswordHash) {
		reason := "invalid credentials"
		switch {
		case !ok:
			reason = "unknown user"
		case u.PasswordHash == "":
			reason = "user has no password configured"
		}
		logAccessDenied("login failed: "+reason, r, "attempted-user:", user)
		s.logDebug("login failed: user=%q ip=%s reason=%s", user, clientIP(r), reason)
		s.loginLimiter.recordFailure(clientIP(r))
		s.renderLogin(w, r, http.StatusUnauthorized, "Invalid username or password.")
		return
	}
	s.loginLimiter.reset(clientIP(r))

	// keepTokenInPath users also get their token prefix remembered on
	// password login, so redirect rewriting works for them too.
	prefix := ""
	if u.KeepTokenInPath && u.Token != "" {
		prefix = "/" + u.Token
	}
	token, err := s.sessions.create(user, u.TargetURL, prefix)
	if err != nil {
		logAccessDenied("session creation failed", r, "err:", err)
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	logSession("open", user, clientIP(r), r.UserAgent())
	s.ips.record(user, clientIP(r))
	s.logGroupMembership(user)
	http.SetCookie(w, &http.Cookie{
		Name:     cookieName,
		Value:    token,
		Path:     "/",
		HttpOnly: true,
		Secure:   s.tlsEnabled,
		SameSite: http.SameSiteLaxMode,
		Expires:  time.Now().Add(s.sessions.ttl),
	})
	// Send the client straight to the path configured in the target URL,
	// so the browser lands directly on the right page after logging in.
	// Parking users land on the parking page instead of being proxied.
	if u.TargetURL == parkingTargetURL {
		s.renderParking(w, r, user)
		return
	}
	// The redirect itself must not be cached, otherwise a later visit
	// could replay it into a stale page.
	setNoCacheHeaders(w.Header())
	http.Redirect(w, r, targetPath(u.TargetURL), http.StatusSeeOther)
}

// renderParking serves the internal parking page for a logged-in user. The
// page reloads itself every parkingRefreshSeconds; each reload is a request
// that refreshes the session, keeping it alive.
func (s *server) renderParking(w http.ResponseWriter, r *http.Request, user string) {
	setNoCacheHeaders(w.Header())
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	parkingTmpl.Execute(w, map[string]any{
		"Refresh": parkingRefreshSeconds,
		"User":    user,
	})
}

// handleLogout ends the current session (if any) by deleting it from the
// store and clearing the session cookie, then shows a confirmation page.
func (s *server) handleLogout(w http.ResponseWriter, r *http.Request) {
	if cookie, err := r.Cookie(cookieName); err == nil && cookie.Value != "" {
		s.sessions.delete(cookie.Value)
		logSession("close", "", clientIP(r), r.UserAgent())
	}
	http.SetCookie(w, &http.Cookie{
		Name:     cookieName,
		Value:    "",
		Path:     "/",
		MaxAge:   -1,
		HttpOnly: true,
		Secure:   s.tlsEnabled,
		SameSite: http.SameSiteLaxMode,
	})
	// The logout page must never come from a cache, otherwise a
	// "logged out" state could be stale.
	setNoCacheHeaders(w.Header())
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	logoutTmpl.Execute(w, nil)
}

func (s *server) renderLogin(w http.ResponseWriter, r *http.Request, status int, msg string) {
	s.logDebug("login page served: ip=%s status=%d", r.RemoteAddr, status)
	// The login page must never come from a cache: a cached copy
	// could show a stale error or, worse, another session's state.
	setNoCacheHeaders(w.Header())
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(status)
	loginTmpl.Execute(w, map[string]string{"Error": msg})
}

// generateSelfSignedCert writes a self-signed certificate and key valid for
// localhost (all loopback addresses) and the given hostnames.
func generateSelfSignedCert(certPath, keyPath string, hostnames []string) error {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return err
	}
	serialMax := new(big.Int).Lsh(big.NewInt(1), 128)
	serial, err := rand.Int(rand.Reader, serialMax)
	if err != nil {
		return err
	}
	tmpl := x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: "loginproxy"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(10 * 365 * 24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign | x509.KeyUsageKeyEncipherment | x509.KeyUsageDataEncipherment,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		// Marked as a CA so clients (browsers, VS Code) can be told to
		// trust this file and accept certificates it signs.
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	for _, h := range hostnames {
		if ip := net.ParseIP(h); ip != nil {
			tmpl.IPAddresses = append(tmpl.IPAddresses, ip)
		} else {
			tmpl.DNSNames = append(tmpl.DNSNames, h)
		}
	}
	// Strict clients (Chromium/VS Code) reject certificates without a
	// Subject Alternative Name, even when a CommonName is present.
	if len(tmpl.DNSNames) == 0 && len(tmpl.IPAddresses) == 0 {
		return errors.New("generateSelfSignedCert: at least one hostname or IP is required")
	}
	der, err := x509.CreateCertificate(rand.Reader, &tmpl, &tmpl, &key.PublicKey, key)
	if err != nil {
		return err
	}
	certOut, err := os.Create(certPath)
	if err != nil {
		return err
	}
	defer certOut.Close()
	if err := pem.Encode(certOut, &pem.Block{Type: "CERTIFICATE", Bytes: der}); err != nil {
		return err
	}
	keyOut, err := os.OpenFile(keyPath, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0600)
	if err != nil {
		return err
	}
	defer keyOut.Close()
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		return err
	}
	return pem.Encode(keyOut, &pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
}

// createUser adds or updates a user in the config file. The config file is
// created with defaults if it does not exist yet.
func createUser(configPath, username, password, targetURL string) error {
	if username == "" || password == "" || targetURL == "" {
		return errors.New("-create-user requires -username, -password and -target-url")
	}
	if _, err := url.Parse(targetURL); err != nil {
		return fmt.Errorf("invalid targetURL: %w", err)
	}

	cfg := &Config{
		Users:                 make(map[string]User),
		SessionTimeoutSeconds: 300,
	}
	data, err := os.ReadFile(configPath)
	switch {
	case err == nil:
		if err := json.Unmarshal(data, cfg); err != nil {
			return fmt.Errorf("parsing existing config: %w", err)
		}
		if cfg.Users == nil {
			cfg.Users = make(map[string]User)
		}
	case errors.Is(err, os.ErrNotExist):
		log.Printf("v%s: config %s does not exist, creating it", version, configPath)
	default:
		return fmt.Errorf("reading config: %w", err)
	}

	hash, err := hashPassword(password)
	if err != nil {
		return err
	}
	existing := false
	if _, ok := cfg.Users[username]; ok {
		existing = true
	}
	cfg.Users[username] = User{PasswordHash: hash, TargetURL: targetURL}

	out, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return err
	}
	out = append(out, '\n')
	if err := os.WriteFile(configPath, out, 0600); err != nil {
		return err
	}
	if existing {
		log.Printf("v%s: updated user %q in %s", version, username, configPath)
	} else {
		log.Printf("v%s: added user %q to %s", version, username, configPath)
	}
	return nil
}

func main() {
	port := flag.Int("port", 8080, "port to listen on")
	debug := flag.Bool("debug", false, "enable verbose per-request logging (user, incoming URL, outgoing URL, remaining session timeout)")
	configPath := flag.String("config", "config.json", "path to config file")
	certPath := flag.String("cert", "", "path to TLS certificate file (enables HTTPS)")
	keyPath := flag.String("key", "", "path to TLS private key file (enables HTTPS)")
	genCert := flag.Bool("gen-self-signed", false, "generate a self-signed certificate+key (see -cert/-key) and exit")
	genCertPath := flag.String("gen-cert-path", "cert.pem", "output path for generated certificate")
	genKeyPath := flag.String("gen-key-path", "key.pem", "output path for generated key")
	genHostnames := flag.String("gen-hostnames", "", "comma-separated extra hostnames/IPs for the generated certificate (localhost, 127.0.0.1 and ::1 are always included)")
	createUserFlag := flag.Bool("create-user", false, "add or update a user in the config file and exit")
	username := flag.String("username", "", "username for -create-user")
	password := flag.String("password", "", "password for -create-user (stored as a salted PBKDF2-SHA256 hash)")
	targetURL := flag.String("target-url", "", "target URL for -create-user")
	flag.Parse()

	if *createUserFlag {
		if err := createUser(*configPath, *username, *password, *targetURL); err != nil {
			log.Fatalf("v%s: create-user: %v", version, err)
		}
		return
	}

	if *genCert {
		hostnames := []string{"localhost", "127.0.0.1", "::1"}
		for _, h := range strings.Split(*genHostnames, ",") {
			if h = strings.TrimSpace(h); h != "" {
				hostnames = append(hostnames, h)
			}
		}
		if err := generateSelfSignedCert(*genCertPath, *genKeyPath, hostnames); err != nil {
			log.Fatalf("v%s: generating self-signed certificate: %v", version, err)
		}
		log.Printf("v%s: wrote self-signed certificate to %s and key to %s", version, *genCertPath, *genKeyPath)
		return
	}

	if (*certPath == "") != (*keyPath == "") {
		log.Fatalf("v%s: -cert and -key must be provided together", version)
	}

	cfg, err := loadConfig(*configPath)
	if err != nil {
		log.Fatalf("v%s: config error: %v", version, err)
	}
	if info, err := os.Stat(*configPath); err == nil {
		cfg.modTime = info.ModTime()
		cfg.size = info.Size()
	}

	srv := newServer(cfg, *certPath != "")
	srv.debug = *debug
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	// Certificate handling: when TLS is enabled, serve the certificate
	// through a loader that reloads it from disk on change, and (if a
	// renew command is configured) monitor its expiry and launch the
	// command as the expiry approaches.
	var certLoaderInst *certLoader
	var certMon *certMonitor
	if *certPath != "" {
		certLoaderInst = newCertLoader(*certPath, *keyPath, func(format string, args ...any) {
			log.Printf("v%s: "+format, append([]any{version}, args...)...)
		})
		if cfg.CertRenewCommand != "" {
			certMon = newCertMonitor(*certPath, cfg.CertRenewCommand, func(format string, args ...any) {
				log.Printf("v%s: "+format, append([]any{version}, args...)...)
			})
			// Fire immediately if the cert is already expired (or about
			// to), then keep checking on the reaper's tick.
			certMon.check()
		}
	}

	go srv.sessions.reaper(ctx, srv.conns, srv.ips.forget, func() {
		if certMon != nil {
			certMon.check()
		}
	})
	go srv.watchConfig(ctx, *configPath)

	addr := fmt.Sprintf(":%d", *port)
	scheme := "http"
	if *certPath != "" {
		scheme = "https"
	}

	// Startup banner: a short multi-line summary of how the proxy came
	// up, including the certificate's validity when TLS is enabled.
	var banner strings.Builder
	fmt.Fprintf(&banner, "v%s: loginproxy started\n", version)
	fmt.Fprintf(&banner, "  listening   %s://%s\n", scheme, addr)
	fmt.Fprintf(&banner, "  users       %d configured (session timeout %ds)\n", len(cfg.Users), cfg.SessionTimeoutSeconds)
	if *certPath != "" {
		fmt.Fprintf(&banner, "  certificate %s\n", formatCertValidity(*certPath))
		if cfg.CertRenewCommand != "" {
			fmt.Fprintf(&banner, "  renewal     %s\n", cfg.CertRenewCommand)
		}
	}
	if cfg.SSHForward != "" {
		fmt.Fprintf(&banner, "  ssh           forwarding to %s\n", cfg.SSHForward)
	}
	log.Print(banner.String())

	// Connection blocker: clients that repeatedly fail the TLS handshake
	// (scanners, probes) are banned at the listener level afterwards.
	// Defaults: 5 errors within 5 minutes ban the IP for an hour (bans
	// expire, so e.g. mobile phones switching networks recover on their
	// own). Configurable via the connBlock config section.
	connMax, connWindow, connBan := cfg.ConnBlock.resolve(connMaxErrors, connErrorWindow, connBanDuration)
	blocker := newConnBlocker(connMax, connWindow, connBan)
	serverErrors := log.New(os.Stderr, "", log.LstdFlags)
	httpServer := &http.Server{
		Addr:    addr,
		Handler: srv,
		// HTTP/2 is enabled by default (over TLS). It was briefly
		// disabled on suspicion that WebDAV clients misbehaved over
		// it, but that was never the actual cause; the noHttp2 config
		// option remains as an escape hatch (checked at startup). A
		// non-nil empty map is the documented way to turn HTTP/2 off
		// for an http.Server; leaving it nil enables the default.
		ReadHeaderTimeout: 10 * time.Second,
		// Attach the underlying net.Conn to each request's context so
		// proxyRequest can track in-flight connections per session
		// (see connTracker).
		ConnContext: func(ctx context.Context, c net.Conn) context.Context {
			return context.WithValue(ctx, contextKeyConn{}, c)
		},
		// Track connection liveness so the reaper can extend sessions
		// whose connection is still alive (e.g. a long-lived WebSocket
		// that carries no further HTTP requests). A hijacked connection
		// (WebSocket) counts as alive; only StateClosed ends it.
		ConnState: func(c net.Conn, state http.ConnState) {
			srv.conns.setState(c, state)
		},
		ErrorLog: log.New(errorLogFunc(func(msg string) {
			serverErrors.Printf("v%s: %s", version, msg)
			// "http: TLS handshake error from <ip:port>: ..." — count
			// the failure so repeated offenders get blocked.
			const prefix = "TLS handshake error from "
			if i := strings.Index(msg, prefix); i >= 0 {
				// A client that rejects our certificate (e.g. a browser
				// that does not trust a self-signed cert) sends a TLS
				// "unknown certificate" alert. That is normal client
				// behaviour, not probing, so it must not count towards
				// a ban.
				if benignHandshakeError(msg) {
					return
				}
				rest := msg[i+len(prefix):]
				if j := strings.Index(rest, ": "); j >= 0 {
					rest = rest[:j]
				}
				if ip, _, err := net.SplitHostPort(strings.TrimSpace(rest)); err == nil {
					blocker.recordError(ip)
				}
			}
		}), "", 0),
	}
	if cfg.NoHTTP2 {
		// Turn HTTP/2 off (see comment on the struct field above).
		httpServer.TLSNextProto = map[string]func(*http.Server, *tls.Conn, http.Handler){}
	}

	ln, err := net.Listen("tcp", addr)
	if err != nil {
		log.Fatalf("v%s: listen: %v", version, err)
	}
	var bl net.Listener = &blockedListener{Listener: ln, blocker: blocker}

	// When sshForward is configured, multiplex SSH and TLS/HTTP on
	// the same port: SSH connections (identified by their plaintext
	// identification banner) are spliced to the configured daemon,
	// everything else continues to the listener below.
	if cfg.SSHForward != "" {
		bl = &sshListener{
			Listener: bl,
			target:   cfg.SSHForward,
			ips:      srv.ips,
			sessions: srv.sessions,
			conns:    srv.conns,
			blocker:  blocker,
		}
	}

	if *certPath != "" {
		// Serve TLS with a dynamic certificate: wrap the listener in a
		// TLS listener whose GetCertificate callback reloads the cert
		// from disk when it changes, so an external renew command can
		// swap it without a restart. (http.Server.Serve does not enable
		// TLS on its own; the listener must be wrapped with
		// tls.NewListener, or ServeTLS used.)
		tlsCfg := &tls.Config{
			GetCertificate: certLoaderInst.getCertificate,
			MinVersion:     tls.VersionTLS12,
		}
		// Negotiate HTTP/2 via ALPN, as ServeTLS would. When noHttp2 is
		// set, only http/1.1 is offered so HTTP/2 stays off.
		if cfg.NoHTTP2 {
			tlsCfg.NextProtos = []string{"http/1.1"}
		} else {
			tlsCfg.NextProtos = []string{"h2", "http/1.1"}
		}
		tlsListener := tls.NewListener(bl, tlsCfg)
		if err := httpServer.Serve(tlsListener); err != nil && !strings.Contains(err.Error(), "closed") {
			log.Fatalf("v%s: serve tls: %v", version, err)
		}
		return
	}
	if err := httpServer.Serve(bl); err != nil && !strings.Contains(err.Error(), "closed") {
		log.Fatalf("v%s: serve: %v", version, err)
	}
}

// errorLogFunc adapts a function to the io.Writer-based logging used by
// http.Server.ErrorLog.
type errorLogFunc func(msg string)

func (f errorLogFunc) Write(p []byte) (int, error) {
	f(strings.TrimSuffix(string(p), "\n"))
	return len(p), nil
}
