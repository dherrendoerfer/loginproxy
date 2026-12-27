package main

import (
	"bufio"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// TestLoginRedirectCopiesTargetPath verifies that after a successful login
// the 303 response sends the client to the path configured in the target
// URL, and that the session cookie then proxies the request to the upstream
// with the path forwarded unchanged (transparent proxying).
func TestLoginRedirectCopiesTargetPath(t *testing.T) {
	// Upstream that records the path it received.
	var gotPath string
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotPath = r.URL.EscapedPath()
		w.WriteHeader(http.StatusOK)
	}))
	defer upstream.Close()

	hash, err := hashPassword("s3cret")
	if err != nil {
		t.Fatalf("hashPassword: %v", err)
	}
	cfg := &Config{
		Users: map[string]User{
			"alice": {PasswordHash: hash, TargetURL: upstream.URL + "/app"},
		},
		SessionTimeoutSeconds: 300,
	}
	srv := newServer(cfg, false)

	// 1. Complete the login.
	form := url.Values{"username": {"alice"}, "password": {"s3cret"}}
	req := httptest.NewRequest(http.MethodPost, "/__login", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rec := httptest.NewRecorder()
	srv.ServeHTTP(rec, req)

	resp := rec.Result()
	if resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("login status = %d, want %d", resp.StatusCode, http.StatusSeeOther)
	}
	// The login response must point directly at the target URL's path.
	loc, err := resp.Location()
	if err != nil {
		t.Fatalf("login response has no valid Location header: %v", err)
	}
	if loc.Path != "/app" {
		t.Errorf("login redirect Location = %q, want %q", loc.Path, "/app")
	}
	cookies := resp.Cookies()
	if len(cookies) == 0 {
		t.Fatal("login response set no session cookie")
	}

	// 2. Follow the redirect with the session cookie: the request must
	// reach the upstream with the path forwarded unchanged.
	req2 := httptest.NewRequest(http.MethodGet, loc.String(), nil)
	req2.AddCookie(cookies[0])
	rec2 := httptest.NewRecorder()
	srv.ServeHTTP(rec2, req2)
	resp2 := rec2.Result()

	if resp2.StatusCode != http.StatusOK {
		t.Fatalf("proxied status = %d, want %d (body: %s)", resp2.StatusCode, http.StatusOK, rec2.Body.String())
	}
	if gotPath != "/app" {
		t.Errorf("upstream received path %q, want %q", gotPath, "/app")
	}
}

// TestLoggedInRootIsProxiedNotRedirected verifies that a logged-in client
// loading "/" again is proxied to the upstream with the path unchanged,
// instead of being redirected or rewritten to the target's path prefix.
func TestLoggedInRootIsProxiedNotRedirected(t *testing.T) {
	var gotPath string
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotPath = r.URL.EscapedPath()
		w.WriteHeader(http.StatusOK)
	}))
	defer upstream.Close()

	hash, err := hashPassword("s3cret")
	if err != nil {
		t.Fatalf("hashPassword: %v", err)
	}
	cfg := &Config{
		Users: map[string]User{
			"alice": {PasswordHash: hash, TargetURL: upstream.URL + "/app"},
		},
		SessionTimeoutSeconds: 300,
	}
	srv := newServer(cfg, false)

	// Log in to obtain a session cookie.
	form := url.Values{"username": {"alice"}, "password": {"s3cret"}}
	req := httptest.NewRequest(http.MethodPost, "/__login", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rec := httptest.NewRecorder()
	srv.ServeHTTP(rec, req)
	cookies := rec.Result().Cookies()
	if len(cookies) == 0 {
		t.Fatal("login response set no session cookie")
	}

	// A subsequent request to "/" must be proxied, not redirected.
	req2 := httptest.NewRequest(http.MethodGet, "/", nil)
	req2.AddCookie(cookies[0])
	rec2 := httptest.NewRecorder()
	srv.ServeHTTP(rec2, req2)
	resp2 := rec2.Result()
	if resp2.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, want %d (proxy must not redirect logged-in root)", resp2.StatusCode, http.StatusOK)
	}
	if gotPath != "/" {
		t.Errorf("upstream received path %q, want %q", gotPath, "/")
	}
}
func TestTokenFromPath(t *testing.T) {
	cases := []struct {
		path  string
		token string
		rest  string
	}{
		{"/abc", "abc", ""},
		{"/abc/def", "abc", "/def"},
		{"/1234-0000-99/v1/chat/completions", "1234-0000-99", "/v1/chat/completions"},
		{"", "", ""},
		{"/", "", ""},
	}
	for _, c := range cases {
		tok, rest := tokenFromPath(c.path)
		if tok != c.token || rest != c.rest {
			t.Errorf("tokenFromPath(%q) = (%q, %q), want (%q, %q)", c.path, tok, rest, c.token, c.rest)
		}
	}
}

// TestTokenInURLPathLogin verifies that a token at the start of the URL
// path authenticates the user and redirects to the target path, keeping
// any path that followed the token.
func TestTokenInURLPathLogin(t *testing.T) {
	var gotPath string
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotPath = r.URL.EscapedPath()
		w.WriteHeader(http.StatusOK)
	}))
	defer upstream.Close()

	cfg := &Config{
		Users: map[string]User{
			"carol": {Token: "1234-0000-99", TargetURL: upstream.URL + "/app"},
		},
		SessionTimeoutSeconds: 300,
	}
	srv := newServer(cfg, false)

	req := httptest.NewRequest(http.MethodGet, "/1234-0000-99/v1/chat/completions", nil)
	rec := httptest.NewRecorder()
	srv.ServeHTTP(rec, req)

	resp := rec.Result()
	if resp.StatusCode != http.StatusFound {
		t.Fatalf("status = %d, want %d", resp.StatusCode, http.StatusFound)
	}
	loc, err := resp.Location()
	if err != nil {
		t.Fatalf("bad Location: %v", err)
	}
	if loc.Path != "/v1/chat/completions" {
		t.Errorf("redirect Location = %q, want %q", loc.Path, "/v1/chat/completions")
	}

	// Follow the redirect with the session cookie.
	req2 := httptest.NewRequest(http.MethodGet, loc.String(), nil)
	for _, c := range resp.Cookies() {
		req2.AddCookie(c)
	}
	rec2 := httptest.NewRecorder()
	srv.ServeHTTP(rec2, req2)
	if resp2 := rec2.Result(); resp2.StatusCode != http.StatusOK {
		t.Fatalf("proxied status = %d, want %d", resp2.StatusCode, http.StatusOK)
	}
	if gotPath != "/v1/chat/completions" {
		t.Errorf("upstream received path %q, want %q", gotPath, "/v1/chat/completions")
	}
}

// TestTokenStrippedBeforeProxying verifies that a request whose path
// starts with a valid token is proxied to the upstream with the token
// removed from the path.
func TestTokenStrippedBeforeProxying(t *testing.T) {
	var gotPath string
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotPath = r.URL.EscapedPath()
		w.WriteHeader(http.StatusOK)
	}))
	defer upstream.Close()

	cfg := &Config{
		Users: map[string]User{
			"carol": {Token: "1234-0000-99", TargetURL: upstream.URL + "/app"},
		},
		SessionTimeoutSeconds: 300,
	}
	srv := newServer(cfg, false)

	// Log in via the token path first to get a session cookie.
	req := httptest.NewRequest(http.MethodGet, "/1234-0000-99/v1/chat/completions", nil)
	rec := httptest.NewRecorder()
	srv.ServeHTTP(rec, req)
	resp := rec.Result()
	if resp.StatusCode != http.StatusFound {
		t.Fatalf("status = %d, want %d", resp.StatusCode, http.StatusFound)
	}

	// A subsequent request that still carries the token in its path
	// (e.g. the client did not follow the redirect) must be proxied
	// with the token stripped.
	req2 := httptest.NewRequest(http.MethodGet, "/1234-0000-99/v1/chat/completions", nil)
	for _, c := range resp.Cookies() {
		req2.AddCookie(c)
	}
	rec2 := httptest.NewRecorder()
	srv.ServeHTTP(rec2, req2)
	if resp2 := rec2.Result(); resp2.StatusCode != http.StatusOK {
		t.Fatalf("proxied status = %d, want %d", resp2.StatusCode, http.StatusOK)
	}
	if gotPath != "/v1/chat/completions" {
		t.Errorf("upstream received path %q, want %q", gotPath, "/v1/chat/completions")
	}
}

// TestTokenKeptInPathWhenConfigured verifies that a user with
// keepTokenInPath has the token stripped before proxying (the target
// never sees it), while the client stays in the /<token>/... namespace:
// the login redirect keeps the token prefix.
func TestTokenKeptInPathWhenConfigured(t *testing.T) {
	var gotPath string
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotPath = r.URL.EscapedPath()
		w.WriteHeader(http.StatusOK)
	}))
	defer upstream.Close()

	cfg := &Config{
		Users: map[string]User{
			"carol": {Token: "1234-0000-99", TargetURL: upstream.URL + "/app", KeepTokenInPath: true},
		},
		SessionTimeoutSeconds: 300,
	}
	srv := newServer(cfg, false)

	// The token request opens a session and redirects within the
	// /<token>/... namespace.
	req := httptest.NewRequest(http.MethodGet, "/1234-0000-99/v1/chat/completions", nil)
	rec := httptest.NewRecorder()
	srv.ServeHTTP(rec, req)
	resp := rec.Result()
	if resp.StatusCode != http.StatusFound {
		t.Fatalf("status = %d, want %d", resp.StatusCode, http.StatusFound)
	}
	loc, err := resp.Location()
	if err != nil {
		t.Fatalf("bad Location: %v", err)
	}
	if loc.Path != "/1234-0000-99/v1/chat/completions" {
		t.Errorf("redirect Location = %q, want %q", loc.Path, "/1234-0000-99/v1/chat/completions")
	}

	// Following the redirect: the upstream must receive the path
	// WITHOUT the token (it is stripped before proxying).
	req2 := httptest.NewRequest(http.MethodGet, loc.String(), nil)
	for _, c := range resp.Cookies() {
		req2.AddCookie(c)
	}
	rec2 := httptest.NewRecorder()
	srv.ServeHTTP(rec2, req2)
	if resp2 := rec2.Result(); resp2.StatusCode != http.StatusOK {
		t.Fatalf("proxied status = %d, want %d", resp2.StatusCode, http.StatusOK)
	}
	if gotPath != "/v1/chat/completions" {
		t.Errorf("upstream received path %q, want %q", gotPath, "/v1/chat/completions")
	}
}

// TestTokenKeptInPathProxiedDirectly verifies that when the token is the
// whole path (/<token>) and the user has keepTokenInPath, the session is
// opened, the client is redirected within the /<token>/... namespace, and
// the upstream receives the path without the token.
func TestTokenKeptInPathProxiedDirectly(t *testing.T) {
	var gotPath string
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotPath = r.URL.EscapedPath()
		w.WriteHeader(http.StatusOK)
	}))
	defer upstream.Close()

	cfg := &Config{
		Users: map[string]User{
			"carol": {Token: "mytoken", TargetURL: upstream.URL, KeepTokenInPath: true},
		},
		SessionTimeoutSeconds: 300,
	}
	srv := newServer(cfg, false)

	// Request the token as the whole path: session opens, redirect
	// stays in the /<token>/... namespace.
	req := httptest.NewRequest(http.MethodGet, "/mytoken", nil)
	rec := httptest.NewRecorder()
	srv.ServeHTTP(rec, req)
	resp := rec.Result()
	if resp.StatusCode != http.StatusFound {
		t.Fatalf("status = %d, want %d", resp.StatusCode, http.StatusFound)
	}
	loc, err := resp.Location()
	if err != nil {
		t.Fatalf("bad Location: %v", err)
	}
	if loc.Path != "/mytoken" {
		t.Errorf("redirect Location = %q, want %q", loc.Path, "/mytoken")
	}
	// The session cookie must be set for subsequent requests.
	var gotCookie bool
	for _, c := range resp.Cookies() {
		if c.Name == cookieName && c.Value != "" {
			gotCookie = true
		}
	}
	if !gotCookie {
		t.Error("response set no session cookie")
	}

	// Following the redirect: the upstream receives "/" (token
	// stripped before proxying).
	req2 := httptest.NewRequest(http.MethodGet, loc.String(), nil)
	for _, c := range resp.Cookies() {
		req2.AddCookie(c)
	}
	rec2 := httptest.NewRecorder()
	srv.ServeHTTP(rec2, req2)
	if resp2 := rec2.Result(); resp2.StatusCode != http.StatusOK {
		t.Fatalf("proxied status = %d, want %d", resp2.StatusCode, http.StatusOK)
	}
	if gotPath != "/" {
		t.Errorf("upstream received path %q, want %q", gotPath, "/")
	}
}

// TestRedirectLocationRewrittenForKeepTokenInPath verifies that a redirect
// from the upstream is rewritten so the client stays in the proxy's URL
// space: an absolute location pointing at the target's own host is reduced
// to its path, and the token prefix is re-added for keepTokenInPath users.
// The target itself never sees the token.
func TestRedirectLocationRewrittenForKeepTokenInPath(t *testing.T) {
	// The target redirects to its own absolute address, e.g. after a
	// login form post. The URL is only known after the server starts,
	// so it is captured via a closure variable.
	var targetBase string
	var gotPath string
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotPath = r.URL.EscapedPath()
		http.Redirect(w, r, targetBase+"/login", http.StatusFound)
	}))
	defer upstream.Close()
	targetBase = upstream.URL

	cfg := &Config{
		Users: map[string]User{
			"carol": {Token: "mytoken", TargetURL: upstream.URL, KeepTokenInPath: true},
		},
		SessionTimeoutSeconds: 300,
	}
	srv := newServer(cfg, false)

	// Token request: session opens, redirect to the token namespace.
	req := httptest.NewRequest(http.MethodGet, "/mytoken/some/page", nil)
	rec := httptest.NewRecorder()
	srv.ServeHTTP(rec, req)
	resp := rec.Result()
	if resp.StatusCode != http.StatusFound {
		t.Fatalf("status = %d, want %d", resp.StatusCode, http.StatusFound)
	}
	loc, err := resp.Location()
	if err != nil {
		t.Fatalf("bad Location: %v", err)
	}
	if loc.Path != "/mytoken/some/page" {
		t.Errorf("login redirect Location = %q, want %q", loc.Path, "/mytoken/some/page")
	}

	// Follow the redirect: the target receives the path WITHOUT the
	// token and replies with its own redirect, which must be rewritten
	// to include the token prefix.
	req2 := httptest.NewRequest(http.MethodGet, loc.String(), nil)
	for _, c := range resp.Cookies() {
		req2.AddCookie(c)
	}
	rec2 := httptest.NewRecorder()
	srv.ServeHTTP(rec2, req2)
	resp2 := rec2.Result()
	if resp2.StatusCode != http.StatusFound {
		t.Fatalf("status = %d, want %d", resp2.StatusCode, http.StatusFound)
	}
	if gotPath != "/some/page" {
		t.Errorf("upstream received path %q, want %q", gotPath, "/some/page")
	}
	if loc2 := resp2.Header.Get("Location"); loc2 != "/mytoken/login" {
		t.Errorf("Location = %q, want %q", loc2, "/mytoken/login")
	}
}

// TestRedirectLocationRewrittenForPublicHostname verifies that an absolute
// redirect to the proxy's public hostname (which upstreams build from the
// Host header or X-Forwarded-Host) is treated as the target's own address
// and rewritten with the token prefix.
func TestRedirectLocationRewrittenForPublicHostname(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// ownCloud-style: redirect to the public hostname, not the
		// internal target address.
		http.Redirect(w, r, "http://www.example.org/login", http.StatusFound)
	}))
	defer upstream.Close()

	cfg := &Config{
		Users: map[string]User{
			"carol": {Token: "mytoken", TargetURL: upstream.URL, KeepTokenInPath: true},
		},
		SessionTimeoutSeconds: 300,
		PublicHostname:        "www.example.org",
	}
	srv := newServer(cfg, false)

	// Open a session via the token path.
	req := httptest.NewRequest(http.MethodGet, "/mytoken", nil)
	rec := httptest.NewRecorder()
	srv.ServeHTTP(rec, req)
	resp := rec.Result()
	if resp.StatusCode != http.StatusFound {
		t.Fatalf("status = %d, want %d", resp.StatusCode, http.StatusFound)
	}

	// Follow the redirect: the target's redirect to the public
	// hostname must be rewritten with the token prefix.
	req2 := httptest.NewRequest(http.MethodGet, "/mytoken", nil)
	for _, c := range resp.Cookies() {
		req2.AddCookie(c)
	}
	rec2 := httptest.NewRecorder()
	srv.ServeHTTP(rec2, req2)
	resp2 := rec2.Result()
	if resp2.StatusCode != http.StatusFound {
		t.Fatalf("status = %d, want %d", resp2.StatusCode, http.StatusFound)
	}
	if loc := resp2.Header.Get("Location"); loc != "/mytoken/login" {
		t.Errorf("Location = %q, want %q", loc, "/mytoken/login")
	}
}

// TestRedirectRewriteUsesSessionTokenPrefix verifies that the token prefix
// remembered on the session is re-added to rewritten redirects even when
// the request path does not start with the token (e.g. the client follows
// a redirect to a bare /login).
func TestRedirectRewriteUsesSessionTokenPrefix(t *testing.T) {
	var targetBase string
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Redirect to a bare /login, like an app forcing a re-login.
		http.Redirect(w, r, targetBase+"/login", http.StatusFound)
	}))
	defer upstream.Close()
	targetBase = upstream.URL

	cfg := &Config{
		Users: map[string]User{
			"carol": {Token: "mytoken", TargetURL: upstream.URL, KeepTokenInPath: true},
		},
		SessionTimeoutSeconds: 300,
	}
	srv := newServer(cfg, false)

	// Open a session via the token path.
	req := httptest.NewRequest(http.MethodGet, "/mytoken", nil)
	rec := httptest.NewRecorder()
	srv.ServeHTTP(rec, req)
	resp := rec.Result()
	if resp.StatusCode != http.StatusFound {
		t.Fatalf("status = %d, want %d", resp.StatusCode, http.StatusFound)
	}

	// A later request WITHOUT the token prefix (e.g. the client followed
	// a redirect to /login): the rewritten Location must still carry
	// the session's token prefix.
	req2 := httptest.NewRequest(http.MethodGet, "/login", nil)
	for _, c := range resp.Cookies() {
		req2.AddCookie(c)
	}
	rec2 := httptest.NewRecorder()
	srv.ServeHTTP(rec2, req2)
	resp2 := rec2.Result()
	if resp2.StatusCode != http.StatusFound {
		t.Fatalf("status = %d, want %d", resp2.StatusCode, http.StatusFound)
	}
	if loc := resp2.Header.Get("Location"); loc != "/mytoken/login" {
		t.Errorf("Location = %q, want %q", loc, "/mytoken/login")
	}
}

// TestRedirectOnLoginFalseProxiesDirectly verifies that a user with
// redirectOnLogin=false is proxied directly on token login (no 302),
// with the token stripped from the path.
func TestRedirectOnLoginFalseProxiesDirectly(t *testing.T) {
	var gotPath string
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotPath = r.URL.EscapedPath()
		w.WriteHeader(http.StatusOK)
	}))
	defer upstream.Close()

	noRedirect := false
	cfg := &Config{
		Users: map[string]User{
			"carol": {Token: "mytoken", TargetURL: upstream.URL, RedirectOnLogin: &noRedirect},
		},
		SessionTimeoutSeconds: 300,
	}
	srv := newServer(cfg, false)

	req := httptest.NewRequest(http.MethodGet, "/mytoken/some/page", nil)
	rec := httptest.NewRecorder()
	srv.ServeHTTP(rec, req)
	resp := rec.Result()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, want %d (no redirect expected)", resp.StatusCode, http.StatusOK)
	}
	if gotPath != "/some/page" {
		t.Errorf("upstream received path %q, want %q", gotPath, "/some/page")
	}
	var gotCookie bool
	for _, c := range resp.Cookies() {
		if c.Name == cookieName && c.Value != "" {
			gotCookie = true
		}
	}
	if !gotCookie {
		t.Error("response set no session cookie")
	}
}

// TestTransparentModeForwardsPathUnchanged verifies that a transparent
// user's token prefix is a plain pass-through namespace: the request is
// forwarded to the target with the prefix intact, no session or cookie is
// required, and the Basic-auth header is passed through untouched so the
// target authenticates the client itself.
func TestTransparentModeForwardsPathUnchanged(t *testing.T) {
	var gotMethod, gotPath, gotAuth string
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotMethod = r.Method
		gotPath = r.URL.EscapedPath()
		gotAuth = r.Header.Get("Authorization")
		io.ReadAll(r.Body)
		w.WriteHeader(http.StatusMultiStatus)
	}))
	defer upstream.Close()

	cfg := &Config{
		Users: map[string]User{
			"carol": {Token: "thisoc", TargetURL: upstream.URL, Transparent: true},
		},
		SessionTimeoutSeconds: 300,
	}
	srv := newServer(cfg, false)

	// No cookie, no prior login: the request must still be proxied.
	req := httptest.NewRequest("PROPFIND", "/thisoc/remote.php/dav/files/carol", strings.NewReader("<x/>"))
	req.SetBasicAuth("owncloud-user", "owncloud-pass")
	rec := httptest.NewRecorder()
	srv.ServeHTTP(rec, req)

	if rec.Code != http.StatusMultiStatus {
		t.Fatalf("status = %d, want %d", rec.Code, http.StatusMultiStatus)
	}
	if gotMethod != "PROPFIND" {
		t.Errorf("upstream method = %q, want %q", gotMethod, "PROPFIND")
	}
	// The token prefix must be KEPT (ownCloud lives at /thisoc).
	if gotPath != "/thisoc/remote.php/dav/files/carol" {
		t.Errorf("upstream path = %q, want %q", gotPath, "/thisoc/remote.php/dav/files/carol")
	}
	if gotAuth == "" {
		t.Error("Authorization header was not forwarded to the upstream")
	}
	// No session cookie should be set for a transparent request.
	if cookies := rec.Result().Cookies(); len(cookies) != 0 {
		t.Errorf("transparent request set %d cookies, want 0", len(cookies))
	}
}

// TestTransparentModePassesRedirectsThroughUnchanged verifies that a
// transparent user's 3xx Location headers are forwarded exactly as the
// target sent them (the target builds its own correct URLs).
func TestTransparentModePassesRedirectsThroughUnchanged(t *testing.T) {
	const loc = "/thisoc/login"
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, loc, http.StatusFound)
	}))
	defer upstream.Close()

	cfg := &Config{
		Users: map[string]User{
			"carol": {Token: "thisoc", TargetURL: upstream.URL, Transparent: true},
		},
		SessionTimeoutSeconds: 300,
	}
	srv := newServer(cfg, false)

	req := httptest.NewRequest(http.MethodGet, "/thisoc/some/page", nil)
	rec := httptest.NewRecorder()
	srv.ServeHTTP(rec, req)

	if rec.Code != http.StatusFound {
		t.Fatalf("status = %d, want %d", rec.Code, http.StatusFound)
	}
	if got := rec.Header().Get("Location"); got != loc {
		t.Errorf("Location = %q, want %q (must pass through unchanged)", got, loc)
	}
}

// TestTransparentModeDoesNotAffectOtherUsers verifies that the transparent
// pass-through only applies to the configured user's token prefix; a
// request without a valid session to a non-transparent path is still
// rejected with the login page.
func TestTransparentModeDoesNotAffectOtherUsers(t *testing.T) {
	var called bool
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		called = true
		w.WriteHeader(http.StatusOK)
	}))
	defer upstream.Close()

	cfg := &Config{
		Users: map[string]User{
			"carol": {Token: "thisoc", TargetURL: upstream.URL, Transparent: true},
		},
		SessionTimeoutSeconds: 300,
	}
	srv := newServer(cfg, false)

	// A request to an unknown path with no session must not be proxied.
	req := httptest.NewRequest(http.MethodGet, "/somewhere/else", nil)
	rec := httptest.NewRecorder()
	srv.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("status = %d, want %d", rec.Code, http.StatusUnauthorized)
	}
	if called {
		t.Error("upstream was called for an unauthenticated non-transparent request")
	}
}

// TestRedirectLocationRewrittenForNormalTokenUser verifies that for users
// without keepTokenInPath an absolute redirect to the target's own host is
// reduced to its path without a token prefix.
func TestRedirectLocationRewrittenForNormalTokenUser(t *testing.T) {
	var targetBase string
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, targetBase+"/login", http.StatusFound)
	}))
	defer upstream.Close()
	targetBase = upstream.URL

	cfg := &Config{
		Users: map[string]User{
			"carol": {Token: "mytoken", TargetURL: upstream.URL},
		},
		SessionTimeoutSeconds: 300,
	}
	srv := newServer(cfg, false)

	// Log in via the token path to get a session cookie.
	req := httptest.NewRequest(http.MethodGet, "/mytoken", nil)
	rec := httptest.NewRecorder()
	srv.ServeHTTP(rec, req)
	resp := rec.Result()
	if resp.StatusCode != http.StatusFound {
		t.Fatalf("login status = %d, want %d", resp.StatusCode, http.StatusFound)
	}

	// A proxied request that triggers an upstream redirect.
	req2 := httptest.NewRequest(http.MethodGet, "/some/page", nil)
	for _, c := range resp.Cookies() {
		req2.AddCookie(c)
	}
	rec2 := httptest.NewRecorder()
	srv.ServeHTTP(rec2, req2)
	resp2 := rec2.Result()
	if resp2.StatusCode != http.StatusFound {
		t.Fatalf("status = %d, want %d", resp2.StatusCode, http.StatusFound)
	}
	if loc := resp2.Header.Get("Location"); loc != "/login" {
		t.Errorf("Location = %q, want %q", loc, "/login")
	}
}

// TestInternalRoutesMatchedInNestedPaths verifies that /__login and
// /__logout are also caught when they are not the first path segment,
// e.g. /v1/__logout or /<token>/__logout.
func TestInternalRoutesMatchedInNestedPaths(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer upstream.Close()

	hash, err := hashPassword("s3cret")
	if err != nil {
		t.Fatalf("hashPassword: %v", err)
	}
	cfg := &Config{
		Users: map[string]User{
			"alice": {PasswordHash: hash, TargetURL: upstream.URL},
		},
		SessionTimeoutSeconds: 300,
	}
	srv := newServer(cfg, false)

	// Log in to obtain a session cookie.
	form := url.Values{"username": {"alice"}, "password": {"s3cret"}}
	req := httptest.NewRequest(http.MethodPost, "/__login", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rec := httptest.NewRecorder()
	srv.ServeHTTP(rec, req)
	cookies := rec.Result().Cookies()
	if len(cookies) == 0 {
		t.Fatal("login response set no session cookie")
	}

	// /v1/__logout must log out instead of being proxied.
	req2 := httptest.NewRequest(http.MethodGet, "/v1/__logout", nil)
	req2.AddCookie(cookies[0])
	rec2 := httptest.NewRecorder()
	srv.ServeHTTP(rec2, req2)
	if rec2.Code != http.StatusOK || !strings.Contains(rec2.Body.String(), "Logged out") {
		t.Errorf("/v1/__logout: status = %d, body = %q", rec2.Code, rec2.Body.String())
	}
	cleared := false
	for _, c := range rec2.Result().Cookies() {
		if c.Name == cookieName && c.MaxAge < 0 {
			cleared = true
		}
	}
	if !cleared {
		t.Error("/v1/__logout did not clear the session cookie")
	}

	// A normal proxied path must still be proxied, not treated as a
	// route: "/logout" (without the underscores) reaches the upstream.
	req3 := httptest.NewRequest(http.MethodGet, "/logout", nil)
	rec3 := httptest.NewRecorder()
	srv.ServeHTTP(rec3, req3)
	if rec3.Code != http.StatusUnauthorized {
		t.Errorf("/logout (unauthenticated): status = %d, want %d", rec3.Code, http.StatusUnauthorized)
	}
}

// TestLoginRateLimiter verifies that after loginMaxFailures failed login
// attempts within the window the client IP is answered with 404s, and
// that a successful login resets the counter.
func TestLoginRateLimiter(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer upstream.Close()

	hash, err := hashPassword("s3cret")
	if err != nil {
		t.Fatalf("hashPassword: %v", err)
	}
	cfg := &Config{
		Users: map[string]User{
			"alice": {PasswordHash: hash, TargetURL: upstream.URL},
		},
		SessionTimeoutSeconds: 300,
	}
	srv := newServer(cfg, false)

	postLogin := func(user, pass string) *httptest.ResponseRecorder {
		form := url.Values{"username": {user}, "password": {pass}}
		req := httptest.NewRequest(http.MethodPost, "/__login", strings.NewReader(form.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		rec := httptest.NewRecorder()
		srv.ServeHTTP(rec, req)
		return rec
	}

	// 10 failed attempts must still be answered normally (401)...
	for i := 0; i < loginMaxFailures-1; i++ {
		if rec := postLogin("alice", "wrong"); rec.Code != http.StatusUnauthorized {
			t.Fatalf("attempt %d: status = %d, want %d", i+1, rec.Code, http.StatusUnauthorized)
		}
	}
	// ...and the 10th failure triggers the block.
	if rec := postLogin("alice", "wrong"); rec.Code != http.StatusUnauthorized {
		t.Fatalf("final failing attempt: status = %d, want %d", rec.Code, http.StatusUnauthorized)
	}

	// Further attempts (even with correct credentials) get 404.
	if rec := postLogin("alice", "s3cret"); rec.Code != http.StatusNotFound {
		t.Errorf("after block: status = %d, want %d", rec.Code, http.StatusNotFound)
	}
	// The login form (GET) is also blocked for this IP.
	req := httptest.NewRequest(http.MethodGet, "/__login", nil)
	rec := httptest.NewRecorder()
	srv.ServeHTTP(rec, req)
	if rec.Code != http.StatusNotFound {
		t.Errorf("GET /__login after block: status = %d, want %d", rec.Code, http.StatusNotFound)
	}

	// Simulate the block expiring: the IP may try again, and a
	// successful login clears the failure history.
	srv.loginLimiter.mu.Lock()
	delete(srv.loginLimiter.blockedUnt, "192.0.2.1")
	srv.loginLimiter.mu.Unlock()
	if rec := postLogin("alice", "s3cret"); rec.Code != http.StatusSeeOther {
		t.Fatalf("after block expiry: status = %d, want %d", rec.Code, http.StatusSeeOther)
	}
	srv.loginLimiter.mu.Lock()
	n := len(srv.loginLimiter.failures["192.0.2.1"])
	srv.loginLimiter.mu.Unlock()
	if n != 0 {
		t.Errorf("failure history not reset after successful login: %d entries", n)
	}
}

// TestLogoutEndsSession verifies that /__logout clears the session cookie
// and that the session no longer proxies requests afterwards.
func TestLogoutEndsSession(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer upstream.Close()

	hash, err := hashPassword("s3cret")
	if err != nil {
		t.Fatalf("hashPassword: %v", err)
	}
	cfg := &Config{
		Users: map[string]User{
			"alice": {PasswordHash: hash, TargetURL: upstream.URL},
		},
		SessionTimeoutSeconds: 300,
	}
	srv := newServer(cfg, false)

	// Log in to obtain a session cookie.
	form := url.Values{"username": {"alice"}, "password": {"s3cret"}}
	req := httptest.NewRequest(http.MethodPost, "/__login", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rec := httptest.NewRecorder()
	srv.ServeHTTP(rec, req)
	cookies := rec.Result().Cookies()
	if len(cookies) == 0 {
		t.Fatal("login response set no session cookie")
	}

	// Log out: the response must clear the cookie and show the page.
	req2 := httptest.NewRequest(http.MethodGet, "/__logout", nil)
	req2.AddCookie(cookies[0])
	rec2 := httptest.NewRecorder()
	srv.ServeHTTP(rec2, req2)
	resp2 := rec2.Result()
	if resp2.StatusCode != http.StatusOK {
		t.Fatalf("logout status = %d, want %d", resp2.StatusCode, http.StatusOK)
	}
	cleared := false
	for _, c := range resp2.Cookies() {
		if c.Name == cookieName && c.MaxAge < 0 {
			cleared = true
		}
	}
	if !cleared {
		t.Error("logout response did not clear the session cookie")
	}

	// The old session must no longer be valid: a request with it gets
	// the login page instead of being proxied.
	req3 := httptest.NewRequest(http.MethodGet, "/", nil)
	req3.AddCookie(cookies[0])
	rec3 := httptest.NewRecorder()
	srv.ServeHTTP(rec3, req3)
	if resp3 := rec3.Result(); resp3.StatusCode != http.StatusUnauthorized {
		t.Errorf("status after logout = %d, want %d", resp3.StatusCode, http.StatusUnauthorized)
	}
}

func TestBenignHandshakeError(t *testing.T) {
	tests := []struct {
		msg  string
		want bool
	}{
		{"http: TLS handshake error from 1.2.3.4:5678: remote error: tls: unknown certificate", true},
		{"http: TLS handshake error from 1.2.3.4:5678: remote error: tls: unknown certificate authority", true},
		{"http: TLS handshake error from 1.2.3.4:5678: EOF", false},
		{"http: TLS handshake error from 1.2.3.4:5678: tls: client offered only unsupported versions: [302 301]", false},
		{"http: TLS handshake error from 1.2.3.4:5678: tls: no cipher suite supported by both client and server", false},
		{"http: TLS handshake error from 1.2.3.4:5678: tls: server selected unsupported protocol version 303", false},
		{"http: TLS handshake error from 1.2.3.4:5678", false},
		{"some unrelated server error", false},
	}
	for _, tc := range tests {
		if got := benignHandshakeError(tc.msg); got != tc.want {
			t.Errorf("benignHandshakeError(%q) = %v, want %v", tc.msg, got, tc.want)
		}
	}
}

// TestParkingPageServedAfterLogin verifies that a user whose targetURL is
// the __parking sentinel lands on the parking page after login (instead of
// being redirected to a target), and that the page carries the auto-refresh
// meta tag.
func TestParkingPageServedAfterLogin(t *testing.T) {
	hash, err := hashPassword("s3cret")
	if err != nil {
		t.Fatalf("hashPassword: %v", err)
	}
	cfg := &Config{
		Users: map[string]User{
			"alice": {PasswordHash: hash, TargetURL: parkingTargetURL},
		},
		SessionTimeoutSeconds: 300,
	}
	srv := newServer(cfg, false)

	form := url.Values{"username": {"alice"}, "password": {"s3cret"}}
	req := httptest.NewRequest(http.MethodPost, "/__login", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rec := httptest.NewRecorder()
	srv.ServeHTTP(rec, req)

	resp := rec.Result()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("login status = %d, want %d (parking users get the page directly, no redirect)",
			resp.StatusCode, http.StatusOK)
	}
	body := rec.Body.String()
	if !strings.Contains(body, `<meta http-equiv="refresh" content="150">`) {
		t.Errorf("parking page missing refresh meta tag; body: %s", body)
	}
	if !strings.Contains(body, "alice") {
		t.Errorf("parking page does not mention the user; body: %s", body)
	}
}

// TestParkingSessionRefreshKeepsSessionAlive verifies that a request with a
// valid session of a parking user is answered with the parking page (and
// not proxied), which refreshes the session.
func TestParkingSessionRefreshKeepsSessionAlive(t *testing.T) {
	hash, err := hashPassword("s3cret")
	if err != nil {
		t.Fatalf("hashPassword: %v", err)
	}
	cfg := &Config{
		Users: map[string]User{
			"alice": {PasswordHash: hash, TargetURL: parkingTargetURL},
		},
		SessionTimeoutSeconds: 300,
	}
	srv := newServer(cfg, false)

	// Log in to get a session cookie.
	form := url.Values{"username": {"alice"}, "password": {"s3cret"}}
	req := httptest.NewRequest(http.MethodPost, "/__login", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rec := httptest.NewRecorder()
	srv.ServeHTTP(rec, req)
	cookies := rec.Result().Cookies()
	if len(cookies) == 0 {
		t.Fatal("login set no session cookie")
	}

	// A subsequent request (like the page's periodic reload) must be
	// answered with the parking page, not a proxy attempt.
	req2 := httptest.NewRequest(http.MethodGet, "/anything", nil)
	req2.AddCookie(cookies[0])
	rec2 := httptest.NewRecorder()
	srv.ServeHTTP(rec2, req2)

	if rec2.Code != http.StatusOK {
		t.Fatalf("parking refresh status = %d, want %d", rec2.Code, http.StatusOK)
	}
	if !strings.Contains(rec2.Body.String(), `<meta http-equiv="refresh"`) {
		t.Errorf("parking refresh did not serve the parking page; body: %s", rec2.Body.String())
	}
}

// TestTransparentRestrictedToAllowsKnownIP verifies that a transparent user
// with restricted_to set allows the pass-through for a client IP that was
// seen for a logged-in session of a user in the named group.
func TestTransparentRestrictedToAllowsKnownIP(t *testing.T) {
	var called bool
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		called = true
		w.WriteHeader(http.StatusOK)
	}))
	defer upstream.Close()

	hash, err := hashPassword("s3cret")
	if err != nil {
		t.Fatalf("hashPassword: %v", err)
	}
	cfg := &Config{
		Users: map[string]User{
			// bob logs in and is a member of the "home" group.
			"bob": {PasswordHash: hash, TargetURL: upstream.URL, ParkingGroup: "home"},
			// carol is transparent but restricted to the "home" group.
			"carol": {Token: "thisoc", TargetURL: upstream.URL, Transparent: true, RestrictedTo: "home"},
		},
		SessionTimeoutSeconds: 300,
	}
	srv := newServer(cfg, false)

	// bob logs in from 10.0.0.5, which records that IP for the "home" group.
	form := url.Values{"username": {"bob"}, "password": {"s3cret"}}
	req := httptest.NewRequest(http.MethodPost, "/__login", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.RemoteAddr = "10.0.0.5:1234"
	rec := httptest.NewRecorder()
	srv.ServeHTTP(rec, req)
	if rec.Code != http.StatusSeeOther {
		t.Fatalf("bob login status = %d, want %d", rec.Code, http.StatusSeeOther)
	}

	// A transparent request from the known IP must be allowed through.
	req2 := httptest.NewRequest(http.MethodGet, "/thisoc/some/page", nil)
	req2.RemoteAddr = "10.0.0.5:5678"
	rec2 := httptest.NewRecorder()
	srv.ServeHTTP(rec2, req2)

	if !called {
		t.Error("upstream was not called for a request from a known IP")
	}
	if rec2.Code != http.StatusOK {
		t.Errorf("transparent status from known IP = %d, want %d", rec2.Code, http.StatusOK)
	}
}

// TestTransparentRestrictedToDeniesUnknownIP verifies that a transparent
// user with restricted_to set answers requests from IPs that were never
// seen for a logged-in session of a group member with 404.
func TestTransparentRestrictedToDeniesUnknownIP(t *testing.T) {
	var called bool
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		called = true
		w.WriteHeader(http.StatusOK)
	}))
	defer upstream.Close()

	hash, err := hashPassword("s3cret")
	if err != nil {
		t.Fatalf("hashPassword: %v", err)
	}
	cfg := &Config{
		Users: map[string]User{
			"bob": {PasswordHash: hash, TargetURL: upstream.URL, ParkingGroup: "home"},
			"carol": {Token: "thisoc", TargetURL: upstream.URL, Transparent: true, RestrictedTo: "home"},
		},
		SessionTimeoutSeconds: 300,
	}
	srv := newServer(cfg, false)

	// bob logs in from 10.0.0.5.
	form := url.Values{"username": {"bob"}, "password": {"s3cret"}}
	req := httptest.NewRequest(http.MethodPost, "/__login", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.RemoteAddr = "10.0.0.5:1234"
	rec := httptest.NewRecorder()
	srv.ServeHTTP(rec, req)

	// A transparent request from a DIFFERENT, unknown IP must be denied.
	req2 := httptest.NewRequest(http.MethodGet, "/thisoc/some/page", nil)
	req2.RemoteAddr = "10.9.9.9:5678"
	rec2 := httptest.NewRecorder()
	srv.ServeHTTP(rec2, req2)

	if called {
		t.Error("upstream was called for a request from an unknown IP")
	}
	if rec2.Code != http.StatusNotFound {
		t.Errorf("transparent status from unknown IP = %d, want %d", rec2.Code, http.StatusNotFound)
	}
}

// TestTransparentRestrictedToForgetsIPAfterSessionExpiry verifies that an IP
// recorded for a user is forgotten once that user's session has expired, so
// a later transparent request from the same IP is denied again.
func TestTransparentRestrictedToForgetsIPAfterSessionExpiry(t *testing.T) {
	var called bool
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		called = true
		w.WriteHeader(http.StatusOK)
	}))
	defer upstream.Close()

	hash, err := hashPassword("s3cret")
	if err != nil {
		t.Fatalf("hashPassword: %v", err)
	}
	cfg := &Config{
		Users: map[string]User{
			"bob": {PasswordHash: hash, TargetURL: upstream.URL, ParkingGroup: "home"},
			"carol": {Token: "thisoc", TargetURL: upstream.URL, Transparent: true, RestrictedTo: "home"},
		},
		// Very short session so it expires almost immediately.
		SessionTimeoutSeconds: 1,
	}
	srv := newServer(cfg, false)

	// bob logs in from 10.0.0.5.
	form := url.Values{"username": {"bob"}, "password": {"s3cret"}}
	req := httptest.NewRequest(http.MethodPost, "/__login", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.RemoteAddr = "10.0.0.5:1234"
	rec := httptest.NewRecorder()
	srv.ServeHTTP(rec, req)

	// Wait for the session to expire.
	time.Sleep(1100 * time.Millisecond)

	// A transparent request from the (previously known) IP must now be
	// denied, because bob's session — and with it the recorded IP — is
	// gone.
	req2 := httptest.NewRequest(http.MethodGet, "/thisoc/some/page", nil)
	req2.RemoteAddr = "10.0.0.5:5678"
	rec2 := httptest.NewRecorder()
	srv.ServeHTTP(rec2, req2)

	if called {
		t.Error("upstream was called after the session expired")
	}
	if rec2.Code != http.StatusNotFound {
		t.Errorf("transparent status after expiry = %d, want %d", rec2.Code, http.StatusNotFound)
	}
}

// TestConnTrackerExtendKeepsSessionAlive verifies that a session with an
// alive connection is extended by the reaper instead of being expired,
// while a session without an alive connection still expires. It also
// covers the WebSocket case: a hijacked connection counts as alive even
// though no request is being processed on it.
func TestConnTrackerExtendKeepsSessionAlive(t *testing.T) {
	conns := newConnTracker()
	store := newSessionStore(50 * time.Millisecond) // very short TTL

	// Two sessions: one will have an alive connection, one won't.
	tokActive, err := store.create("alice", "http://example.invalid", "")
	if err != nil {
		t.Fatal(err)
	}
	tokIdle, err := store.create("bob", "http://example.invalid", "")
	if err != nil {
		t.Fatal(err)
	}

	// Simulate a connection on the active session: owned by the session
	// and alive (as ConnState would report).
	fakeConn, _ := net.Pipe()
	defer fakeConn.Close()
	conns.setOwner(fakeConn, tokActive)
	conns.setState(fakeConn, http.StateActive)

	if n := conns.active(tokActive); n != 1 {
		t.Fatalf("active conns for alice = %d, want 1", n)
	}

	// Wait past the TTL so both sessions would expire if not extended.
	time.Sleep(120 * time.Millisecond)

	// Run one reaper tick's worth of logic manually: extend sessions
	// with alive connections, then expire the rest.
	for tok, n := range conns.snapshot() {
		if n == 0 {
			continue
		}
		if _, ok := store.extend(tok); !ok {
			t.Errorf("extend(%q) failed for session with alive connection", tok)
		}
	}

	// The active session must still be alive (it was extended).
	if _, ok := store.lookup(tokActive); !ok {
		t.Error("session with alive connection was expired despite being extended")
	}
	// The idle session must be gone.
	if _, ok := store.lookup(tokIdle); ok {
		t.Error("idle session was not expired")
	}

	// A hijacked connection (WebSocket) must count as alive.
	wsConn, _ := net.Pipe()
	defer wsConn.Close()
	conns.setOwner(wsConn, tokActive)
	conns.setState(wsConn, http.StateHijacked)
	if n := conns.active(tokActive); n != 2 {
		t.Fatalf("active conns for alice after hijack = %d, want 2", n)
	}

	// Once the connection closes, it stops counting.
	conns.setState(fakeConn, http.StateClosed)
	if n := conns.active(tokActive); n != 1 {
		t.Fatalf("active conns for alice after close = %d, want 1", n)
	}
	conns.setState(wsConn, http.StateClosed)
	if n := conns.active(tokActive); n != 0 {
		t.Fatalf("active conns for alice after all closed = %d, want 0", n)
	}
}

// TestSSHListenerDiscriminates verifies that the sshListener splices
// connections starting with the SSH banner to the target daemon (with
// the peeked banner replayed), and returns everything else (with the
// peeked prefix replayed) to the caller — i.e. the TLS listener.
func TestSSHListenerDiscriminates(t *testing.T) {
	sshBanner := make(chan string, 1)
	sshLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer sshLn.Close()
	go func() {
		conn, err := sshLn.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		r := bufio.NewReader(conn)
		banner, _ := r.ReadString('\n')
		fmt.Fprintf(conn, "SSH-2.0-fakedaemon\r\n")
		sshBanner <- strings.TrimSpace(banner)
		time.Sleep(300 * time.Millisecond)
	}()

	ips := newIPTracker()
	sessions := newSessionStore(60 * time.Second)
	conns := newConnTracker()
	blocker := newConnBlocker(5, time.Minute, time.Minute)

	muxLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer muxLn.Close()
	mux := &sshListener{
		Listener: muxLn,
		target:   sshLn.Addr().String(),
		ips:      ips,
		sessions: sessions,
		conns:    conns,
		blocker:  blocker,
	}

	// --- SSH connection: Accept splices it to the daemon. ---
	sshClient, err := net.Dial("tcp", muxLn.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer sshClient.Close()
	fmt.Fprintf(sshClient, "SSH-2.0-testclient\r\n")

	accepted := make(chan net.Conn, 1)
	go func() {
		if c, err := mux.Accept(); err == nil {
			accepted <- c
		}
	}()

	sshClient.SetReadDeadline(time.Now().Add(3 * time.Second))
	resp, _ := bufio.NewReader(sshClient).ReadString('\n')
	if !strings.HasPrefix(resp, "SSH-2.0-fakedaemon") {
		t.Errorf("SSH client got %q, want the daemon banner", resp)
	}
	select {
	case banner := <-sshBanner:
		if banner != "SSH-2.0-testclient" {
			t.Errorf("daemon saw client banner %q, want the full banner", banner)
		}
	case <-time.After(3 * time.Second):
		t.Error("daemon never saw the client")
	}
	// Accept must not return a conn for the SSH connection (it was
	// spliced in a goroutine).
	select {
	case c := <-accepted:
		t.Errorf("Accept returned a conn for an SSH connection: %v", c)
		c.Close()
	case <-time.After(200 * time.Millisecond):
	}

	// --- Non-SSH connection: Accept returns it with prefix replayed. ---
	tlsClient, err := net.Dial("tcp", muxLn.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer tlsClient.Close()
	tlsClient.Write([]byte{0x16, 0x03, 0x01, 0x00, 0x01, 0x02, 0x03, 0x04})

	var returned net.Conn
	select {
	case returned = <-accepted:
	case <-time.After(3 * time.Second):
		t.Fatal("Accept never returned the non-SSH connection")
	}
	returned.SetReadDeadline(time.Now().Add(3 * time.Second))
	got, err := io.ReadAll(io.LimitReader(returned, 8))
	if err != nil && len(got) < 8 {
		t.Fatalf("read from returned conn: %v (got %v)", err, got)
	}
	if len(got) < 4 || got[0] != 0x16 || got[1] != 0x03 {
		t.Errorf("returned conn read %v, want the ClientHello prefix replayed", got)
	}
	returned.Close()
}

// TestSSHListenerTracksAsSSHUser verifies that a spliced SSH connection
// is tracked under the built-in "ssh" user: a synthetic session exists
// and the connection is tracked while it is open, and both are cleaned
// up when it closes.
func TestSSHListenerTracksAsSSHUser(t *testing.T) {
	sshLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer sshLn.Close()
	go func() {
		conn, err := sshLn.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		buf := make([]byte, 64)
		conn.Read(buf)
		fmt.Fprintf(conn, "SSH-2.0-fakedaemon\r\n")
		time.Sleep(1500 * time.Millisecond)
	}()

	ips := newIPTracker()
	sessions := newSessionStore(60 * time.Second)
	conns := newConnTracker()
	blocker := newConnBlocker(5, time.Minute, time.Minute)

	muxLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer muxLn.Close()
	mux := &sshListener{
		Listener: muxLn,
		target:   sshLn.Addr().String(),
		ips:      ips,
		sessions: sessions,
		conns:    conns,
		blocker:  blocker,
	}
	go mux.Accept()

	client, err := net.Dial("tcp", muxLn.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	fmt.Fprintf(client, "SSH-2.0-testclient\r\n")
	client.SetReadDeadline(time.Now().Add(3 * time.Second))
	bufio.NewReader(client).ReadString('\n')

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if sessions.live(sshUser) && len(conns.snapshot()) > 0 {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if !sessions.live(sshUser) {
		t.Error("no live session for the built-in ssh user while connection is open")
	}
	if len(conns.snapshot()) == 0 {
		t.Error("no connections tracked while SSH connection is open")
	}

	client.Close()
	deadline = time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if !sessions.live(sshUser) && len(conns.snapshot()) == 0 {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if sessions.live(sshUser) {
		t.Error("ssh user session still live after connection closed")
	}
	if len(conns.snapshot()) != 0 {
		t.Error("connections still tracked after SSH connection closed")
	}
}

// writeTestCert writes a self-signed cert/key pair whose NotAfter is
// notAfter, for testing the certificate expiry monitor.
func writeTestCert(t *testing.T, dir string, notAfter time.Time) (certPath, keyPath string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		t.Fatal(err)
	}
	tmpl := x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: "test"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              notAfter,
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		DNSNames:              []string{"localhost"},
	}
	der, err := x509.CreateCertificate(rand.Reader, &tmpl, &tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	certPath = filepath.Join(dir, "cert.pem")
	keyPath = filepath.Join(dir, "key.pem")
	certOut, err := os.Create(certPath)
	if err != nil {
		t.Fatal(err)
	}
	if err := pem.Encode(certOut, &pem.Block{Type: "CERTIFICATE", Bytes: der}); err != nil {
		t.Fatal(err)
	}
	certOut.Close()
	keyOut, err := os.OpenFile(keyPath, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0600)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	if err := pem.Encode(keyOut, &pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER}); err != nil {
		t.Fatal(err)
	}
	keyOut.Close()
	return certPath, keyPath
}

// certAtCheckpoint writes a cert whose minutes-remaining truncates to the
// given checkpoint value. A 30-second buffer absorbs the small delay
// between cert creation and the check() call so int(...Minutes()) lands
// exactly on the checkpoint.
func certAtCheckpoint(t *testing.T, dir string, checkpointMinutes int) string {
	t.Helper()
	notAfter := time.Now().Add(time.Duration(checkpointMinutes)*time.Minute + 30*time.Second)
	certPath, _ := writeTestCert(t, dir, notAfter)
	return certPath
}

// TestCertMonitorFiresAtCheckpoints verifies that the monitor launches the
// renew command when minutes-remaining exactly equals a checkpoint, and
// only once per checkpoint.
func TestCertMonitorFiresAtCheckpoints(t *testing.T) {
	dir := t.TempDir()
	// Cert positioned exactly at the 1-day checkpoint (1441 minutes).
	certPath := certAtCheckpoint(t, dir, 1441)

	// command="" disables the real launch; we drive firing via check().
	mon := newCertMonitor(certPath, "", func(format string, args ...any) {})

	mon.check()
	if !mon.firedAt[1441] {
		t.Errorf("expected checkpoint 1441 to fire, firedAt=%v", mon.firedAt)
	}
	// Other checkpoints must not have fired.
	for _, cp := range certRenewCheckpoints {
		if cp != 1441 && mon.firedAt[cp] {
			t.Errorf("expected checkpoint %d not to fire, firedAt=%v", cp, mon.firedAt)
		}
	}

	// A second check at the same checkpoint must not re-fire.
	mon.check()
	if firedCount := countTrue(mon.firedAt); firedCount != 1 {
		t.Errorf("expected exactly one checkpoint fired after repeat check, got %d", firedCount)
	}
}

func countTrue(m map[int]bool) int {
	n := 0
	for _, v := range m {
		if v {
			n++
		}
	}
	return n
}

// TestCertMonitorExpiredWarns verifies that an already-expired cert logs an
// EXPIRED warning on every check (the every-minute warning).
func TestCertMonitorExpiredWarns(t *testing.T) {
	dir := t.TempDir()
	certPath, _ := writeTestCert(t, dir, time.Now().Add(-24*time.Hour)) // expired yesterday

	var logLines []string
	mon := newCertMonitor(certPath, "", func(format string, args ...any) {
		logLines = append(logLines, fmt.Sprintf(format, args...))
	})
	mon.check()
	mon.check() // second check should warn again

	warnings := 0
	for _, l := range logLines {
		if strings.Contains(l, "EXPIRED") {
			warnings++
		}
	}
	if warnings != 2 {
		t.Errorf("expected an EXPIRED warning on each check, got %d (lines: %v)", warnings, logLines)
	}
}

// TestCertMonitorNoFireWhenFarFromExpiry verifies no launch when the cert
// is far from any checkpoint.
func TestCertMonitorNoFireWhenFarFromExpiry(t *testing.T) {
	dir := t.TempDir()
	// 100 days = 144000 minutes, far from every checkpoint.
	certPath, _ := writeTestCert(t, dir, time.Now().Add(100*24*time.Hour))

	mon := newCertMonitor(certPath, "", func(format string, args ...any) {})
	mon.check()
	if n := countTrue(mon.firedAt); n != 0 {
		t.Errorf("expected no checkpoint to fire at 100 days, but %d fired", n)
	}
}

// TestCertLoaderReloadsOnChange verifies the cert loader picks up a changed
// certificate file without a restart.
func TestCertLoaderReloadsOnChange(t *testing.T) {
	dir := t.TempDir()
	certPath, keyPath := writeTestCert(t, dir, time.Now().Add(365*24*time.Hour))

	var logLines []string
	loader := newCertLoader(certPath, keyPath, func(format string, args ...any) {
		logLines = append(logLines, fmt.Sprintf(format, args...))
	})

	cert1, err := loader.getCertificate(nil)
	if err != nil {
		t.Fatal(err)
	}
	// Second call with unchanged files should return the cached cert.
	cert1b, err := loader.getCertificate(nil)
	if err != nil {
		t.Fatal(err)
	}
	if cert1 != cert1b {
		t.Errorf("expected cached cert to be returned when files unchanged")
	}

	// Rewrite the cert file (new keypair) and ensure it reloads.
	time.Sleep(10 * time.Millisecond) // ensure mtime differs
	writeTestCert(t, dir, time.Now().Add(365*24*time.Hour))
	cert2, err := loader.getCertificate(nil)
	if err != nil {
		t.Fatal(err)
	}
	if cert2 == cert1 {
		t.Errorf("expected cert to reload after file change")
	}
}
