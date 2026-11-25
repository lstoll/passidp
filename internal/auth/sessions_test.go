package auth

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	"lds.li/session"
	"lds.li/web"
	"lds.li/web/webtest"
)

// testBrowser is a single browser's session against an in-memory session
// store. It carries the session cookie between requests the way a browser
// would, so handlers exercise the real Save/Renew/Destroy paths.
type testBrowser struct {
	t      *testing.T
	mw     *session.Middleware
	cookie *http.Cookie
}

func newTestBrowser(t *testing.T) *testBrowser {
	t.Helper()
	mgr, err := session.NewManager(session.NewMemoryStore(), session.ManagerOptions{})
	if err != nil {
		t.Fatal(err)
	}
	mw, err := session.NewMiddleware(mgr, session.MiddlewareOptions{})
	if err != nil {
		t.Fatal(err)
	}
	return &testBrowser{t: t, mw: mw}
}

// request returns a request carrying the browser's session cookie, with its
// session loaded into the context.
func (b *testBrowser) request(method, url string, opts ...webtest.RequestOpt) *web.Request {
	b.t.Helper()
	raw := webtest.NewRequest(method, url, opts...).RawRequest()
	if b.cookie != nil {
		raw.AddCookie(b.cookie)
	}
	var loaded *http.Request
	b.mw.Wrap(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		loaded = r
	})).ServeHTTP(httptest.NewRecorder(), raw)
	if loaded == nil {
		b.t.Fatal("session middleware did not call the handler")
	}
	return web.NewRequestFrom(loaded)
}

// receive stores the session cookie a response set, if any.
func (b *testBrowser) receive(resp *http.Response) {
	for _, c := range resp.Cookies() {
		if c.Name != "__Host-session" {
			continue
		}
		if c.MaxAge < 0 {
			b.cookie = nil
		} else {
			b.cookie = c
		}
	}
}

// session loads the browser's current session.
func (b *testBrowser) session() *session.Session {
	b.t.Helper()
	return session.FromContext(b.request("GET", "/").RawRequest().Context())
}

// login establishes ls as the browser's logged-in state.
func (b *testBrowser) login(ls loginState) {
	b.t.Helper()
	ctx := b.request("GET", "/").RawRequest().Context()
	sess := session.FromContext(ctx)
	loginKey.Set(sess, ls)
	rec := httptest.NewRecorder()
	if err := sess.Renew(context.Background(), rec, session.WithFreshLifetime()); err != nil {
		b.t.Fatal(err)
	}
	b.receive(rec.Result())
}

// requestWithLogin returns a request from a fresh browser logged in as ls.
func requestWithLogin(t *testing.T, method, url string, ls loginState, opts ...webtest.RequestOpt) *web.Request {
	t.Helper()
	b := newTestBrowser(t)
	b.login(ls)
	return b.request(method, url, opts...)
}
