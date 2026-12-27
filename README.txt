loginproxy
==========

A small, self-contained HTTP(S) gatekeeper written in Go with no external
dependencies. It sits in front of one or more upstream web servers, presents
a login page, checks credentials against a JSON config file, and on success
reverse proxies all traffic to the target URL configured for that user.
Sessions expire automatically after a configurable period of inactivity;
the timeout resets with every request.

Overview
--------

    client --> loginproxy --> (per-user upstream target)

  1. Unauthenticated requests receive a 401 and an HTML login page.
  2. On successful login the server issues a random 256-bit session cookie
     (HttpOnly, SameSite=Lax, plus Secure when TLS is enabled).
  3. All other paths are reverse proxied to the target URL of the logged-in
     user. Each user can point at a different upstream. The proxy is
     transparent: the request path is forwarded to the upstream unchanged
     (only the target host is fixed to the configured targetURL). After
     login the client is redirected once to the path configured in the
     targetURL, so the browser lands directly on the right page; from
     then on no further redirects happen.
  4. Sessions expire after the configured period of inactivity; every
     request resets the timeout. Expired sessions are rejected and
     periodically reaped by a background task.
  5. Session openings and refreshes are logged with the client IP and
     user agent.
  7. Optional token authentication: if any user has a "token" configured,
     a request whose URL path starts with the token (/<token> or
     /<token>/rest) authenticates as that user and starts a session. The
     legacy ?mytoken=<token> query parameter is also accepted. The client
     then receives a 302 redirect to the path that followed the token
     (or "/" when the token was the whole path), so the browser lands
     directly on the right page. The token is always stripped from the
     first path segment before proxying, so the upstream never sees the
     credential: /<token>/v1 is forwarded as /v1. Without any token
     configured this mechanism is entirely inactive.
  8. Optional transparent mode: a user with "transparent": true turns
     its token prefix into a plain pass-through namespace. Requests
     under /<token>/... are forwarded to the target unchanged (the
     prefix is kept, not stripped), no proxy session is required, and
     the target authenticates clients itself. This is the simplest
     setup for an upstream configured to live under the same path
     prefix as the public URL (e.g. ownCloud installed at /thisoc);
     the proxy only terminates TLS and fixes the Host header.

Architecture
------------

The entire program lives in a single file, main.go, and is built with:

    go build -o loginproxy .

Versioning: the "version" constant in main.go is bumped with every
change. Every log message is prefixed with it (e.g. "v7: ..."), so logs
always reveal which build produced them.

Main components:

  Config / loadConfig
      Reads and validates the JSON config file. Every user must have a
      password (or a token) and a valid targetURL; sessionTimeoutSeconds
      must be > 0. Invalid configs cause the program to exit with a clear
      error at startup.

  Config watcher
      The config file is re-checked every 5 seconds. When it changes, the
      new config is loaded and applied without a restart: added or
      modified users take effect immediately. An invalid or unreadable
      file is logged and the previous config stays active. Existing
      sessions are never terminated by config changes (they keep the
      target URL captured at login time).

  session / sessionStore
      A mutex-protected map of session cookie value -> session. Each session
      records the username, that user's target URL (captured at login time),
      and an expiry timestamp. Tokens are 32 random bytes, base64url encoded.
      Lookups that serve a request also extend the expiry (sliding timeout).
      A background reaper goroutine drops expired sessions every minute.

  connTracker
      Tracks which TCP connections belong to which session and whether each
      connection is still alive. proxyRequest records the connection that
      serves an authenticated request (keyed on the net.Conn the http server
      attaches to the request context), and the http.Server ConnState hook
      reports connection lifecycle transitions: a connection counts as alive
      while it is Active or Hijacked, and stops counting once it closes.
      On every reaper tick, sessions with at least one alive connection get
      their expiry extended, so a long-lived connection that carries no
      further HTTP requests — e.g. a WebSocket chat — is not reaped while it
      is still open. Each tick also logs a connection report (live sessions
      and open connections per session).

  server (http.Handler)
      Routes requests:
        /__login  GET shows the login form, POST validates credentials
                  (constant-time password comparison) and creates a
                  session. Rate limited per client IP: after 10 failed
                  attempts within 5 minutes the IP is answered with 404
                  errors for 15 minutes; a successful login resets the
                  counter.
        /__logout Ends the current session (deletes it from the store and
                  clears the cookie) and shows a confirmation page.
        Both internal routes are matched on the last path segment, so
        they also work with a token prefix (/<token>/__logout) or
        appended to a proxied path (/v1/__logout).
        /*        Requires a valid session; otherwise clears any stale
                  cookie and renders the login page with 401.

  Reverse proxy cache
      One httputil.ReverseProxy is created lazily per target URL and cached,
      so multiple users sharing a target share a proxy, and each user's
      requests go to their own configured upstream.

  TLS
      When -cert and -key are provided, the server listens with HTTPS using
      the given certificate and key. Session cookies additionally get the
      Secure attribute. A built-in generator (-gen-self-signed) can create a
      self-signed certificate so no external tooling is required.

      The certificate is reloaded automatically when the file changes, so an
      external tool can swap it without a restart. Additionally, the
      certRenewCommand config option (see below) lets the proxy launch an
      external command as the certificate's expiry approaches, so renewal
      (ACME/DNS-01, or regenerating a self-signed cert) can be fully
      automated. The proxy owns no renewal logic itself; it only monitors
      expiry and triggers the command.

Configuration
-------------

The config file is JSON (default: config.json, override with -config).
Passwords are NOT stored in plaintext: each user has a salted
PBKDF2-SHA256 hash. The easiest way to create or update users is the
-create-user flag (see Usage examples); the file below shows the format:

    {
      "users": {
        "alice": {
          "passwordHash": "pbkdf2-sha256$120000$QHyS...$7lT2...",
          "targetURL": "http://127.0.0.1:19991"
        },
        "bob": {
          "passwordHash": "pbkdf2-sha256$120000$F2X/...$TGZE...",
          "targetURL": "http://127.0.0.1:19992"
        },
        "carol": {
          "token": "000000-0000-00",
          "targetURL": "http://127.0.0.1:19993"
        },
        "dave": {
          "token": "111111-1111-11",
          "targetURL": "http://127.0.0.1:19994",
          "keepTokenInPath": true
        },
        "owncloud": {
          "token": "thisoc",
          "targetURL": "http://127.0.0.1:19995",
          "transparent": true,
          "restricted_to": "home"
        },
        "erin": {
          "passwordHash": "pbkdf2-sha256$120000$...",
          "targetURL": "__parking",
          "parking_group": "home"
        }
      },
      "sessionTimeoutSeconds": 300,
      "publicHostname": "www.example.org",
      "noHttp2": false,
      "loginRateLimit": {
        "maxFailures": 10,
        "windowSeconds": 300,
        "blockSeconds": 900
      },
      "connBlock": {
        "maxFailures": 5,
        "windowSeconds": 300,
        "blockSeconds": 3600
      }
    }

The "carol" entry shows token authentication: no passwordHash, and any
request with ?mytoken=000000-0000-00 authenticates as carol and is
redirected (302) to the path configured in her targetURL.

The "owncloud" entry shows transparent mode: requests under /thisoc/...
are forwarded to the target unchanged (the /thisoc prefix is kept), no
proxy session is required, and the target authenticates clients itself.
This suits an upstream (like ownCloud) that is configured to live under
the same path prefix as the public URL. Its "restricted_to": "home"
limits the pass-through to client IPs that were seen for a logged-in
session of a user in the "home" group (here: erin).

The "erin" entry shows the parking page: targetURL "__parking" serves an
internal page that reloads every 150 seconds, keeping erin's session
alive (and her client IP remembered for the "home" group) without any
real target.

Fields:

  users                    Map of username -> user settings. At least one
                           user is required.
    users.<name>.passwordHash
                           Password hash in the format
                           "pbkdf2-sha256$<iterations>$<salt-base64>$<hash-base64>"
                           (salt and hash are base64, unpadded). Created by
                           -create-user; hand-editing is not practical.
                           May be omitted only for users that have a token
                           configured (token-only users).
    users.<name>.targetURL Upstream URL this user is proxied to after login.
                           Must be a parseable URL. The proxy is
                           transparent: the request path is forwarded
                           unchanged, only the target host is fixed to
                           this URL (any path in the targetURL is not
                           prepended to proxied requests).

                           Special value "__parking": instead of being
                           proxied, the user is served an internal
                           parking page that reloads itself every 150
                           seconds. Each reload is a request that
                           refreshes the session, so the session stays
                           alive as long as the page is open. Useful to
                           keep a user logged in (and their client IP
                           remembered) without any real target.
    users.<name>.token     Optional. Enables passwordless login for this
                           user: a request whose path starts with the
                           token (/<token> or /<token>/rest), or the
                           legacy ?mytoken=<token> query parameter, starts
                           a session and the client is redirected (302) to
                           the path that followed the token (or "/"). The
                           token is always stripped from the first path
                           segment before proxying (/<token>/v1 reaches
                           the upstream as /v1). Tokens must be unique
                           across users. A user with a token may omit
                           passwordHash; such users can never log in with
                           a password.
    users.<name>.keepTokenInPath
                           Optional. Keeps the token in the URLs the
                           client sees, while the token is still stripped
                           before proxying (the target never sees it).
                           Intended for upstreams (e.g. ownCloud) that
                           must be reached under a fixed URL prefix.

                           Pulling https://host/<token>/rest opens a
                           session and redirects to /<token>/rest, so the
                           client stays in the /<token>/... namespace;
                           the target receives /rest. Redirects sent by
                           the target (3xx) are rewritten to include the
                           token prefix: an absolute Location pointing at
                           the target's own host (e.g.
                           http://127.0.0.1:19994/login) is reduced to
                           its path and the prefix is re-added, so
                           /login becomes /<token>/login and the target
                           becomes an integral namespace of the proxy's
                           URL space. The token prefix is remembered on
                           the session at login, so it is re-added even
                           when a later request does not carry the token
                           in its path. Relative locations are resolved
                           against the request path and get the prefix
                           re-added as well. Locations pointing at the
                           target's own host OR at the public hostname
                           (publicHostname, or the request host when
                           publicHostname is not set — upstreams like
                           ownCloud build absolute URLs from those) are
                           rewritten; locations pointing at any other
                           host are passed through unchanged.
    users.<name>.redirectOnLogin
                           Optional, default true. When true, a token
                           login sends a 302 redirect to the path that
                           followed the token. Set to false to skip the
                           redirect entirely: the token request is
                           proxied directly to the target (with the
                           token stripped from the path). Useful for
                           clients that cannot follow redirects, e.g.
                           WebDAV agents authenticating via a token.
                           Redirect rewriting of the target's own 3xx
                           responses (see keepTokenInPath) is not
                           affected.
    users.<name>.transparent
                           Optional, default false. Turns the user's
                           token prefix into a plain pass-through
                           namespace. Requests under /<token>/... are
                           forwarded to the target UNCHANGED (the token
                           prefix is kept, not stripped), no proxy
                           session or cookie is required, and no
                           response rewriting is done. The target
                           authenticates its clients itself (its own
                           login page, Basic auth for WebDAV, ...).

                           This is the simplest way to put an upstream
                           behind the proxy when the upstream is
                           configured to live under the same path
                           prefix as the public URL (e.g. ownCloud
                           installed at /thisoc with
                           overwrite.cli.url set to the public URL).
                           The proxy then only terminates TLS and fixes
                           the Host header (publicHostname); all
                           authentication, URL building, and WebDAV
                           hrefs are handled by the target, so no
                           proxy-side rewriting is needed.

                           Requires a token to be set (the token is the
                           path prefix). A transparent user does not
                           need a passwordHash.
    users.<name>.restricted_to
                           Optional. Only for transparent users. Names a
                           group (a parking_group value). The
                           pass-through is then only allowed for
                           requests whose client IP was seen for a
                           logged-in session of a user in that group;
                           any other request is answered with 404. The
                           proxy remembers the client IP of every user
                           while their session is alive and forgets it
                           when the session expires.
    users.<name>.parking_group
                           Optional. Names a group. Users in the same
                           group contribute their logged-in client IPs
                           to the group, which transparent users can
                           reference via restricted_to. Typically set
                           on the user(s) that keep a session alive
                           (e.g. via the parking page).
  sessionTimeoutSeconds    How long a session may stay idle before it
                           expires, in seconds. The timeout resets with
                           every request, and is also extended while the
                           session still has an open connection (e.g. a
                           WebSocket), so a long-lived connection is not
                           reaped mid-session. Must be greater than 0.
  publicHostname           Optional. The hostname this proxy is reached
                           under on the internet (e.g. "www.example.org").
                           When set, it is sent to upstreams as the
                           X-Forwarded-Host header, so applications that
                           build absolute URLs from it (e.g. ownCloud)
                           redirect to the public address instead of the
                           internal one. When omitted, no
                           X-Forwarded-Host is added (X-Forwarded-For is
                           still sent by the proxy automatically).
  noHttp2                  Optional. Set to true to disable HTTP/2.
                           HTTP/2 is enabled by default over TLS; this
                           is an escape hatch for clients that
                           misbehave over it. Checked at startup — a
                           restart is required after changing it.
  sshForward               Optional. "hostname:port" of an SSH daemon to
                           splice SSH connections to. When set, the
                           proxy peeks at the first bytes of every
                           incoming connection on the listener: a
                           connection that starts with the SSH banner
                           ("SSH-", as sent by every SSH client per
                           RFC 4253) is dialed to the configured
                           daemon and the two directions are spliced
                           together byte-for-byte; anything else (e.g.
                           a TLS ClientHello) is passed to the normal
                           HTTPS handling. The peeked bytes are replayed
                           to the backend, so the sshd sees the full
                           banner. Authentication is entirely up to the
                           sshd — the proxy does not inspect or gate it.
                           Spliced connections are tracked like any
                           other: the client IP is recorded and a
                           synthetic session for the built-in user
                           "ssh" is created, which keeps the connection
                           counted as alive (so it is not reaped) and
                           shows up in the per-minute connection report.
                           The session is deleted and the IP forgotten
                           when the connection closes. The connection
                           blocker still applies before the splice.
                           When unset, the feature is disabled and the
                           listener behaves exactly as before.
  certRenewCommand         Optional. An external command (run via
                           "sh -c") that updates the certificate/key
                           files in place. Only used when TLS is
                           enabled (-cert/-key). The proxy monitors the
                           certificate's expiry and launches the command
                           as the expiry approaches — once at each of
                           the discrete checkpoints 5, 4, 3, 2, 1 days
                           and at expiry (each checkpoint is one minute
                           before the boundary, checked on the reaper's
                           1-minute tick). The command is fire-and-forget;
                           its output goes to the proxy's stderr. The
                           proxy reloads the certificate files
                           automatically once they change, so no restart
                           is needed. This lets an external tool (an
                           ACME/DNS-01 renewer, or a self-signed cert
                           regenerator) keep the certificate fresh
                           without the proxy owning any renewal logic.
                           While the certificate is expired, a warning
                           is logged on every reaper tick until it is
                           renewed.
  loginRateLimit           Optional. Overrides the login rate limiter.
                           Omit the whole section (or any field) to use
                           the defaults.
    loginRateLimit.maxFailures
                           Failed login attempts within the window that
                           trigger a block (default 10).
    loginRateLimit.windowSeconds
                           Sliding window in which failures are counted,
                           in seconds (default 300).
    loginRateLimit.blockSeconds
                           How long the IP is answered with 404 errors
                           after triggering the limiter, in seconds
                           (default 900).
  connBlock                Optional. Overrides the connection blocker
                           that bans clients with repeated TLS handshake
                           errors. Omit the whole section (or any field)
                           to use the defaults.
    connBlock.maxFailures  Connection errors within the window that
                           trigger a ban (default 5).
    connBlock.windowSeconds
                           Sliding window in which errors are counted,
                           in seconds (default 300).
    connBlock.blockSeconds How long the IP is banned, in seconds
                           (default 3600). Bans expire automatically, so
                           clients that triggered errors by mistake
                           recover on their own.

Invocation
----------

    ./loginproxy [flags]

Flags:

  -port int              Port to listen on (default 8080).
  -debug                 Enable verbose per-request logging: user,
                         incoming URL, outgoing URL, and the remaining
                         session timeout for each request.
  -config string         Path to the config file (default "config.json").
  -cert string           Path to a TLS certificate file. Together with -key,
                         enables HTTPS.
  -key string            Path to the TLS private key file.
  -gen-self-signed       Generate a self-signed certificate and key, then
                         exit. The certificate is valid for localhost,
                         127.0.0.1 and ::1 for 10 years.
  -gen-cert-path string  Output path for the generated certificate
                         (default "cert.pem").
  -gen-key-path string   Output path for the generated key (default
                         "key.pem"), written with 0600 permissions.
  -gen-hostnames string  Comma-separated extra hostnames and/or IPs for
                         the generated certificate (e.g. "myhost.local,
                         192.168.1.50"). localhost, 127.0.0.1 and ::1
                         are always included.
  -create-user           Add or update a user in the config file and exit.
                         Requires -username, -password and -target-url.
  -username string       Username for -create-user.
  -password string       Password for -create-user. Stored as a salted
                         PBKDF2-SHA256 hash (120000 iterations), never in
                         plaintext.
  -target-url string     Target URL for -create-user.

-cert and -key must be provided together. Without them the server runs
plain HTTP.

If the config file does not exist when -create-user runs, it is created
with sensible defaults (sessionTimeoutSeconds 300) and written with 0600
permissions. Re-running -create-user for an existing username updates that
user's password and target URL.

Usage examples
--------------

1. Create users (passwords are hashed with PBKDF2-SHA256 before being
   written to the config file):

       ./loginproxy -create-user -username alice -password s3cret -target-url http://127.0.0.1:9001
       ./loginproxy -create-user -username bob -password hunter2 -target-url http://127.0.0.1:9002

   Re-run with the same -username to change a password or target URL.

2. Plain HTTP on port 8080 with the default config file:

       ./loginproxy -port 8080

3. Plain HTTP with an explicit config path:

       ./loginproxy -port 8080 -config /etc/loginproxy/config.json

4. HTTPS with a self-signed certificate (generated by the program itself):
mytoken
       ./loginproxy -gen-self-signed -gen-cert-path cert.pem -gen-key-path key.pem
       ./loginproxy -port 8443 -config config.json -cert cert.pem -key key.pem

   To make the certificate valid for other hostnames (e.g. a LAN name or
   the host an AI agent access URL uses), pass them via -gen-hostnames:

       ./loginproxy -gen-self-signed -gen-hostnames myhost.local,192.168.1.50

   Because the certificate is self-signed, browsers will show a warning
   unless cert.pem is imported into the trust store. With curl, pass it via
   --cacert:

       curl --cacert cert.pem https://localhost:8443/

5. HTTPS with an existing certificate:

       ./loginproxy -port 8443 -cert /etc/ssl/loginproxy.crt -key /etc/ssl/loginproxy.key

6. Typical session walkthrough:

       # Unauthenticated access is rejected with 401 and a login page.
       curl -i http://localhost:8080/anything

       # Log in; a session cookie is stored in the cookie jar.
       curl -c jar.txt -d "username=alice&password=s3cret" http://localhost:8080/__login

       # Requests are now proxied to alice's targetURL.
       curl -b jar.txt http://localhost:8080/some/path

       # Log out manually: deletes the session and clears the cookie.
       curl -b jar.txt -c jar.txt http://localhost:8080/__logout

       # Sessions also end automatically after the configured period of
       # inactivity.

Security notes
--------------

  - Passwords are stored as salted PBKDF2-SHA256 hashes (120000
    iterations), never in plaintext. Still protect the config file with
    restrictive file permissions (0600).
  - Password verification is constant-time to avoid timing leaks.
  - Session tokens are 256 bits of cryptographic randomness.
  - The login page is served over the same scheme as the server; use
    -cert/-key so credentials are not sent in the clear.
  - Clients that repeatedly fail the TLS handshake (scanners, probes)
    are banned at the listener level: by default 5 connection errors
    within 5 minutes ban the IP for 1 hour; banned connections are
    refused immediately without a response, and any connections the
    client still has open are force-closed when the ban starts. Bans
    expire automatically, so clients that triggered errors by mistake
    (e.g. mobile phones switching networks) recover on their own.
    Clients that simply reject the server certificate (e.g. a browser
    that does not trust a self-signed cert, which sends a TLS "unknown
    certificate" alert) are normal and do NOT count towards a ban.
    Thresholds are configurable via the connBlock config section.
  - Failed login attempts are rate limited per client IP (by default 10
    failures within 5 minutes trigger a 15-minute block answered with
    404 errors). Thresholds are configurable via the loginRateLimit
    config section. Note that clientIP trusts X-Forwarded-For when
    present, so behind a proxy the header should be set by trusted
    infrastructure.
  - This is a gatekeeper, not a full authentication system: there is no
    account lockout and no HTTPS enforcement of the upstream connection
    (targetURLs may be plain http).
  - When creaating a self signed certificate you need to trust the cert 
    on each machine before usage (Linux: update-ca-certificates / update-ca-trust; 
    macOS: security add-trusted-cert), and the cert will be valid for 
    whatever hostname the AI Agent access URL actually uses.