package crawler

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/happyhackingspace/dit"
	"github.com/projectdiscovery/katana/internal/testutils/browserlimit"
	"github.com/projectdiscovery/katana/pkg/engine/headless/browser"
	"github.com/projectdiscovery/katana/pkg/engine/headless/types"
	"github.com/projectdiscovery/rod/lib/launcher"
	"github.com/stretchr/testify/require"
)

const reloginFixLoginForm = `<form method="post" action="/login">
	<label>Email <input type="email" name="email" autocomplete="username"></label>
	<label>Password <input type="password" name="password" autocomplete="current-password"></label>
	<button type="submit">Sign in</button>
</form>`

const reloginFixLoginPage = `<!doctype html><html><head><title>Sign in</title></head><body>
<h1>Sign in to your account</h1>` + reloginFixLoginForm + `</body></html>`

// reloginFixModel classifies every form as a login form and tells password
// fields from username fields by input type, so the tests need neither the
// downloaded model nor the shared model cache.
const reloginFixModel = `{
  "form_model": {
    "classes": ["login"],
    "coef": [[]],
    "intercept": [0],
    "pipelines": [
      {"name":"elements","extractor_type":"elements","vec_type":"dict","dict_vec":{}},
      {"name":"submit","extractor_type":"submit","vec_type":"dict","dict_vec":{}},
      {"name":"links","extractor_type":"links","vec_type":"dict","dict_vec":{}},
      {"name":"labels","extractor_type":"labels","vec_type":"dict","dict_vec":{}},
      {"name":"url","extractor_type":"url","vec_type":"dict","dict_vec":{}},
      {"name":"css","extractor_type":"css","vec_type":"dict","dict_vec":{}},
      {"name":"input-css","extractor_type":"input-css","vec_type":"dict","dict_vec":{}},
      {"name":"input-names","extractor_type":"input-names","vec_type":"dict","dict_vec":{}},
      {"name":"input-title","extractor_type":"input-title","vec_type":"dict","dict_vec":{}},
      {"name":"extra","extractor_type":"extra","vec_type":"dict","dict_vec":{}}
    ]
  },
  "field_model": {
    "labels": {"to_id": {"username": 0, "password": 1}, "to_str": ["username", "password"]},
    "attributes": {"to_id": {"input-type=password": 0, "input-type=email": 1}, "to_str": ["input-type=password", "input-type=email"]},
    "weights": [0, 10, 10, 0, 0, 0, 0, 0],
    "num_labels": 2
  },
  "page_model": {
    "classes": ["login"],
    "coef": [[]],
    "intercept": [0],
    "pipelines": [
      {"name":"structure","extractor_type":"structure","vec_type":"dict","dict_vec":{}},
      {"name":"title","extractor_type":"title","vec_type":"dict","dict_vec":{}},
      {"name":"desc","extractor_type":"desc","vec_type":"dict","dict_vec":{}},
      {"name":"headings","extractor_type":"headings","vec_type":"dict","dict_vec":{}},
      {"name":"h1","extractor_type":"h1","vec_type":"dict","dict_vec":{}},
      {"name":"css","extractor_type":"css","vec_type":"dict","dict_vec":{}},
      {"name":"nav","extractor_type":"nav","vec_type":"dict","dict_vec":{}},
      {"name":"forms","extractor_type":"forms","vec_type":"dict","dict_vec":{}},
      {"name":"url","extractor_type":"url","vec_type":"dict","dict_vec":{}},
      {"name":"extra","extractor_type":"extra","vec_type":"dict","dict_vec":{}}
    ]
  }
}`

func reloginFixClassifier(t *testing.T) *dit.Classifier {
	t.Helper()
	modelPath := filepath.Join(t.TempDir(), "model.json")
	require.NoError(t, os.WriteFile(modelPath, []byte(reloginFixModel), 0o600))
	classifier, err := dit.Load(modelPath)
	require.NoError(t, err)
	return classifier
}

func reloginFixPage(t *testing.T, pageURL string) *browser.BrowserPage {
	t.Helper()
	if path, _ := launcher.LookPath(); path == "" {
		t.Skip("chrome/chromium not found, skipping browser test")
	}
	t.Parallel()
	browserlimit.Acquire(t)
	l, err := browser.NewLauncher(browser.LauncherOptions{MaxBrowsers: 1, NoSandbox: true})
	require.NoError(t, err)
	t.Cleanup(l.Close)
	page, err := l.GetPageFromPool()
	require.NoError(t, err)
	t.Cleanup(func() { l.PutBrowserToPool(page) })
	require.NoError(t, page.Navigate(pageURL))
	require.NoError(t, page.WaitLoad())
	return page
}

func reloginFixCrawler(t *testing.T, classifier *dit.Classifier, options Options) *Crawler {
	t.Helper()
	if options.Logger == nil {
		options.Logger = slog.New(slog.NewTextHandler(io.Discard, nil))
	}
	if options.PageMaxTimeout == 0 {
		options.PageMaxTimeout = 10 * time.Second
	}
	if options.AuthUsername == "" {
		options.AuthUsername = "alice@example.com"
	}
	if options.AuthPassword == "" {
		options.AuthPassword = "correct horse"
	}
	options.DitClassifier = classifier
	return &Crawler{logger: options.Logger, options: options}
}

// A login accepted without changing cookies or web storage still counts as
// signed in, and the page the action was opening is loaded again.
func TestSignInAcceptsSameCookieLogin(t *testing.T) {
	classifier := reloginFixClassifier(t)

	var mu sync.Mutex
	authenticated := false
	loginPosts := 0
	dashboardLoads := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		switch {
		case r.URL.Path == "/login" && r.Method == http.MethodPost:
			_ = r.ParseForm()
			if r.PostForm.Get("email") != "alice@example.com" || r.PostForm.Get("password") != "correct horse" {
				_, _ = fmt.Fprint(w, reloginFixLoginPage)
				return
			}
			mu.Lock()
			authenticated = true
			loginPosts++
			mu.Unlock()
			_, _ = fmt.Fprint(w, `<!doctype html><html><body><h1>Signed in</h1></body></html>`)
		case r.URL.Path == "/login":
			http.SetCookie(w, &http.Cookie{Name: "sid", Value: "anonymous", Path: "/"})
			_, _ = fmt.Fprint(w, reloginFixLoginPage)
		case r.URL.Path == "/dashboard":
			cookie, err := r.Cookie("sid")
			mu.Lock()
			ok := authenticated && err == nil && cookie.Value == "anonymous"
			if ok {
				dashboardLoads++
			}
			mu.Unlock()
			if !ok {
				http.Redirect(w, r, "/login", http.StatusFound)
				return
			}
			_, _ = fmt.Fprint(w, `<!doctype html><html><body><h1>Dashboard</h1></body></html>`)
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(server.Close)

	page := reloginFixPage(t, server.URL+"/login")
	c := reloginFixCrawler(t, classifier, Options{})
	action := &types.Action{Type: types.ActionTypeLoadURL, Input: server.URL + "/dashboard"}

	require.NoError(t, c.signIn(context.Background(), page, action, server.URL+"/login"))

	mu.Lock()
	defer mu.Unlock()
	require.True(t, c.loggedIn, "the accepted same-cookie login is signed in")
	require.Equal(t, 1, loginPosts)
	require.Equal(t, 1, dashboardLoads, "the interrupted page is loaded again after sign-in")
}

// A valid login that lands on a page with a different password form, such as a
// forced password change, still counts as signed in and is not rejected.
func TestSignInLandingPasswordFormCountsAsSignedIn(t *testing.T) {
	classifier := reloginFixClassifier(t)

	var mu sync.Mutex
	loginPosts := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		switch {
		case r.URL.Path == "/login" && r.Method == http.MethodPost:
			mu.Lock()
			loginPosts++
			mu.Unlock()
			http.SetCookie(w, &http.Cookie{Name: "sid", Value: "live", Path: "/"})
			_, _ = fmt.Fprint(w, `<!doctype html><html><body>
				<h1>Choose a new password</h1>
				<form method="post" action="/account/password">
					<label>New password <input type="password" name="new_password"></label>
					<button type="submit">Save</button>
				</form>
			</body></html>`)
		case r.URL.Path == "/login":
			_, _ = fmt.Fprint(w, reloginFixLoginPage)
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(server.Close)

	page := reloginFixPage(t, server.URL+"/login")
	c := reloginFixCrawler(t, classifier, Options{})
	require.NoError(t, c.signIn(context.Background(), page, nil, server.URL+"/login"))

	mu.Lock()
	defer mu.Unlock()
	require.Equal(t, 1, loginPosts)
	require.True(t, c.loggedIn, "a landing change-password form is not the login form")
	require.False(t, c.loginRejected, "the accepted login is not marked rejected")
}

// Once signed in, a login form on the login origin whose action posts to
// another in-scope origin does not receive the credentials.
func TestSignInSkipsCrossOriginLoginAction(t *testing.T) {
	classifier := reloginFixClassifier(t)

	var mu sync.Mutex
	otherPosts := 0
	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		otherPosts++
		mu.Unlock()
		_, _ = fmt.Fprint(w, `<!doctype html><html><body><h1>Other</h1></body></html>`)
	}))
	t.Cleanup(other.Close)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		_, _ = fmt.Fprintf(w, `<!doctype html><html><body>
			<form method="post" action="%s/login">
				<label>Email <input type="email" name="email"></label>
				<label>Password <input type="password" name="password"></label>
				<button type="submit">Sign in</button>
			</form>
		</body></html>`, other.URL)
	}))
	t.Cleanup(server.Close)

	page := reloginFixPage(t, server.URL+"/login")
	c := reloginFixCrawler(t, classifier, Options{})
	c.loggedIn = true
	c.loginHost = originOfURL(server.URL)

	require.NoError(t, c.signIn(context.Background(), page, nil, server.URL+"/login"))

	mu.Lock()
	defer mu.Unlock()
	require.Zero(t, otherPosts, "another origin does not receive the credentials")
}

// A fill-form action that landed on the login form is reloaded at its submit
// target after sign-in, like a page load or a link click.
func TestSignInRecoversToFillFormTarget(t *testing.T) {
	classifier := reloginFixClassifier(t)

	var mu sync.Mutex
	targetLoads := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		switch {
		case r.URL.Path == "/login" && r.Method == http.MethodPost:
			http.SetCookie(w, &http.Cookie{Name: "sid", Value: "live", Path: "/"})
			http.Redirect(w, r, "/home", http.StatusFound)
		case r.URL.Path == "/login":
			_, _ = fmt.Fprint(w, reloginFixLoginPage)
		case r.URL.Path == "/home":
			_, _ = fmt.Fprint(w, `<!doctype html><html><body><h1>Home</h1></body></html>`)
		case r.URL.Path == "/target":
			mu.Lock()
			if cookie, err := r.Cookie("sid"); err == nil && cookie.Value == "live" {
				targetLoads++
			}
			mu.Unlock()
			_, _ = fmt.Fprint(w, `<!doctype html><html><body><h1>Target</h1></body></html>`)
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(server.Close)

	page := reloginFixPage(t, server.URL+"/login")
	c := reloginFixCrawler(t, classifier, Options{AutomaticFormFill: true})
	form := &types.HTMLForm{
		Action: server.URL + "/target",
		Elements: []*types.HTMLElement{
			{TagName: "BUTTON", Type: "submit", XPath: "//button", Attributes: map[string]string{}},
		},
	}
	action := &types.Action{Type: types.ActionTypeFillForm, Form: form}

	require.NoError(t, c.signIn(context.Background(), page, action, server.URL+"/login"))

	mu.Lock()
	defer mu.Unlock()
	require.True(t, c.loggedIn)
	require.Equal(t, 1, targetLoads, "the fill form target is loaded again after sign-in")
}

// A page can rewrite a queued link's href before the click. When the click
// lands on the login form, sign-in reloads the live target, not the stale one
// collected when the action was queued.
func TestSignInRecoversToLiveLinkTarget(t *testing.T) {
	classifier := reloginFixClassifier(t)

	var mu sync.Mutex
	oldHits := 0
	freshLoads := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		switch {
		case r.URL.Path == "/start":
			_, _ = fmt.Fprint(w, `<!doctype html><html><body><a id="next" href="/fresh">Open report</a></body></html>`)
		case r.URL.Path == "/fresh":
			cookie, err := r.Cookie("sid")
			if err != nil || cookie.Value != "live" {
				http.Redirect(w, r, "/login", http.StatusFound)
				return
			}
			mu.Lock()
			freshLoads++
			mu.Unlock()
			_, _ = fmt.Fprint(w, `<!doctype html><html><body><h1>Fresh</h1></body></html>`)
		case r.URL.Path == "/old":
			mu.Lock()
			oldHits++
			mu.Unlock()
			_, _ = fmt.Fprint(w, `<!doctype html><html><body><h1>Expired</h1></body></html>`)
		case r.URL.Path == "/login" && r.Method == http.MethodPost:
			_ = r.ParseForm()
			if r.PostForm.Get("email") != "alice@example.com" || r.PostForm.Get("password") != "correct horse" {
				_, _ = fmt.Fprint(w, reloginFixLoginPage)
				return
			}
			http.SetCookie(w, &http.Cookie{Name: "sid", Value: "live", Path: "/"})
			http.Redirect(w, r, "/fresh", http.StatusFound)
		case r.URL.Path == "/login":
			_, _ = fmt.Fprint(w, reloginFixLoginPage)
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(server.Close)

	page := reloginFixPage(t, server.URL+"/start")
	c := reloginFixCrawler(t, classifier, Options{})
	action := &types.Action{
		Type: types.ActionTypeLeftClick,
		Element: &types.HTMLElement{
			TagName:     "A",
			XPath:       `//*[@id="next"]`,
			Href:        server.URL + "/old",
			Attributes:  map[string]string{"href": "/old"},
			TextContent: "Open report",
		},
	}

	require.NoError(t, c.dispatchCrawlAction(context.Background(), action, page, false))
	require.Equal(t, server.URL+"/fresh", action.Element.Href, "the click carries the live href")
	info, err := page.Info()
	require.NoError(t, err)
	require.NoError(t, c.signIn(context.Background(), page, action, info.URL))

	mu.Lock()
	defer mu.Unlock()
	require.True(t, c.loggedIn)
	require.Zero(t, oldHits, "the stale collected href is not reloaded")
	require.NotZero(t, freshLoads, "the live target is loaded after sign-in")
}

// Auto-login submits the login form it filled, not an earlier form's submit
// button that happens to come first in the document.
func TestSignInSubmitsLoginFormNotEarlierForm(t *testing.T) {
	classifier := reloginFixClassifier(t)

	var mu sync.Mutex
	loginPosts := 0
	deletePosts := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		siteURL := "http://" + r.Host
		w.Header().Set("Content-Type", "text/html")
		switch {
		case r.URL.Path == "/login" && r.Method == http.MethodPost:
			_ = r.ParseForm()
			if r.PostForm.Get("email") != "alice@example.com" || r.PostForm.Get("password") != "correct horse" {
				_, _ = fmt.Fprint(w, `<form method="post" action="/login"><input type="email" name="email"><input type="password" name="password"><button type="submit">Sign in</button></form>`)
				return
			}
			mu.Lock()
			loginPosts++
			mu.Unlock()
			http.SetCookie(w, &http.Cookie{Name: "sid", Value: "live", Path: "/"})
			http.Redirect(w, r, "/dashboard", http.StatusFound)
		case r.URL.Path == "/account/delete":
			mu.Lock()
			deletePosts++
			mu.Unlock()
			_, _ = fmt.Fprint(w, `<!doctype html><html><body>Deleted</body></html>`)
		case r.URL.Path == "/login":
			_, _ = fmt.Fprintf(w, `<!doctype html><html><body>
				<form method="post" action="%s/account/delete">
					<button type="submit">Delete account</button>
				</form>
				%s
			</body></html>`, siteURL, reloginFixLoginForm)
		case r.URL.Path == "/dashboard":
			_, _ = fmt.Fprint(w, `<!doctype html><html><body><h1>Dashboard</h1></body></html>`)
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(server.Close)

	page := reloginFixPage(t, server.URL+"/login")
	c := reloginFixCrawler(t, classifier, Options{AllowDestructiveActions: false})
	require.NoError(t, c.signIn(context.Background(), page, nil, server.URL+"/login"))

	mu.Lock()
	defer mu.Unlock()
	require.True(t, c.loggedIn, "the login form was submitted")
	require.Equal(t, 1, loginPosts)
	require.Zero(t, deletePosts, "the earlier form must not be submitted")
}

// A login form whose submit looks destructive is skipped while destructive
// actions are off, just as automatic form fill skips one.
func TestSignInSkipsDestructiveLoginForm(t *testing.T) {
	classifier := reloginFixClassifier(t)

	var mu sync.Mutex
	posts := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		if r.Method == http.MethodPost {
			mu.Lock()
			posts++
			mu.Unlock()
			_, _ = fmt.Fprint(w, `<!doctype html><html><body>Deleted</body></html>`)
			return
		}
		_, _ = fmt.Fprint(w, `<!doctype html><html><body>
			<form method="post" action="/account/delete">
				<label>Email <input type="email" name="email"></label>
				<label>Password <input type="password" name="password"></label>
				<button type="submit">Delete account</button>
			</form>
		</body></html>`)
	}))
	t.Cleanup(server.Close)

	page := reloginFixPage(t, server.URL+"/login")
	c := reloginFixCrawler(t, classifier, Options{AllowDestructiveActions: false})
	require.NoError(t, c.signIn(context.Background(), page, nil, server.URL+"/login"))

	mu.Lock()
	defer mu.Unlock()
	require.False(t, c.loggedIn)
	require.Zero(t, posts, "the destructive login form is not submitted")
}

// A protected URL can serve the login form and redirect elsewhere after
// login. The interrupted URL is loaded again after sign-in, not skipped as if
// it were the login page, and both login and recovery wait for request limits.
func TestSignInRecoversProtectedURLLoginForm(t *testing.T) {
	classifier := reloginFixClassifier(t)

	var mu sync.Mutex
	loginPosts := 0
	reportLoads := 0
	var waited []string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		switch {
		case r.URL.Path == "/login" && r.Method == http.MethodPost:
			mu.Lock()
			loginPosts++
			mu.Unlock()
			http.SetCookie(w, &http.Cookie{Name: "sid", Value: "live", Path: "/"})
			http.Redirect(w, r, "/dashboard", http.StatusFound)
		case r.URL.Path == "/dashboard":
			_, _ = fmt.Fprint(w, `<!doctype html><html><body><h1>Dashboard</h1></body></html>`)
		case r.URL.Path == "/report":
			cookie, err := r.Cookie("sid")
			if err != nil || cookie.Value != "live" {
				_, _ = fmt.Fprint(w, reloginFixLoginPage)
				return
			}
			mu.Lock()
			reportLoads++
			mu.Unlock()
			_, _ = fmt.Fprint(w, `<!doctype html><html><body><h1>Report</h1></body></html>`)
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(server.Close)

	page := reloginFixPage(t, server.URL+"/report")
	c := reloginFixCrawler(t, classifier, Options{})
	c.options.WaitRequest = func(_ context.Context, host string) error {
		mu.Lock()
		waited = append(waited, host)
		mu.Unlock()
		return nil
	}
	action := &types.Action{Type: types.ActionTypeLoadURL, Input: server.URL + "/report"}

	require.NoError(t, c.signIn(context.Background(), page, action, server.URL+"/report"))

	mu.Lock()
	defer mu.Unlock()
	require.True(t, c.loggedIn)
	require.Equal(t, 1, loginPosts)
	require.Equal(t, 1, reportLoads, "the protected URL is loaded again after login")
	info, err := page.Info()
	require.NoError(t, err)
	require.Equal(t, server.URL+"/report", info.URL)
	require.GreaterOrEqual(t, len(waited), 2, "login submit and recovery both wait for request limits")
	for _, host := range waited {
		require.Equal(t, hostOfURL(server.URL), host)
	}
}

// A password input hidden in the DOM, such as a closed login modal, is not a
// login form, so it does not mark an accepted login as rejected.
func TestHasPasswordFieldIgnoresHiddenInput(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		if r.URL.Path == "/hidden" {
			_, _ = fmt.Fprint(w, `<html><body><div style="display:none"><input type="password" name="p"></div></body></html>`)
			return
		}
		_, _ = fmt.Fprint(w, `<html><body><input type="password" name="p"></body></html>`)
	}))
	t.Cleanup(server.Close)

	page := reloginFixPage(t, server.URL+"/hidden")
	require.False(t, hasPasswordField(page))
	require.NoError(t, page.Navigate(server.URL+"/visible"))
	require.NoError(t, page.WaitLoad())
	require.True(t, hasPasswordField(page))
}

// A rejected password is submitted once, even when the response re-sets a
// cookie and leaves the login form on the page.
func TestSignInDoesNotRetryRejectedPassword(t *testing.T) {
	classifier := reloginFixClassifier(t)

	var mu sync.Mutex
	loginPosts := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		if r.Method == http.MethodPost {
			mu.Lock()
			loginPosts++
			n := loginPosts
			mu.Unlock()
			http.SetCookie(w, &http.Cookie{Name: "flash", Value: fmt.Sprintf("%d", n), Path: "/"})
		}
		_, _ = fmt.Fprint(w, reloginFixLoginPage)
	}))
	t.Cleanup(server.Close)

	page := reloginFixPage(t, server.URL+"/login")
	c := reloginFixCrawler(t, classifier, Options{})
	require.NoError(t, c.signIn(context.Background(), page, nil, server.URL+"/login"))
	require.NoError(t, c.signIn(context.Background(), page, nil, server.URL+"/login"))

	mu.Lock()
	defer mu.Unlock()
	require.False(t, c.loggedIn)
	require.True(t, c.loginRejected)
	require.Equal(t, 1, loginPosts, "the rejected password is not submitted again")
}

// A login form that prefills the username sends the configured username
// instead of typing it after the prefilled value.
func TestSignInReplacesPrefilledUsername(t *testing.T) {
	classifier := reloginFixClassifier(t)

	var mu sync.Mutex
	loginPosts := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		if r.Method != http.MethodPost {
			_, _ = fmt.Fprint(w, `<!doctype html><html><body>
				<form method="post" action="/login">
					<label>Email <input type="email" name="email" value="stale@example.com"></label>
					<label>Password <input type="password" name="password"></label>
					<button type="submit">Sign in</button>
				</form>
			</body></html>`)
			return
		}
		_ = r.ParseForm()
		mu.Lock()
		loginPosts++
		mu.Unlock()
		if r.PostForm.Get("email") != "alice@example.com" || r.PostForm.Get("password") != "correct horse" {
			_, _ = fmt.Fprint(w, reloginFixLoginPage)
			return
		}
		_, _ = fmt.Fprint(w, `<!doctype html><html><body><h1>Signed in</h1></body></html>`)
	}))
	t.Cleanup(server.Close)

	page := reloginFixPage(t, server.URL+"/login")
	c := reloginFixCrawler(t, classifier, Options{})
	require.NoError(t, c.signIn(context.Background(), page, nil, server.URL+"/login"))

	mu.Lock()
	defer mu.Unlock()
	require.Equal(t, 1, loginPosts)
	require.True(t, c.loggedIn, "the prefilled username is replaced and the login accepted")
}

// A click the destructive guard refused is not loaded by signIn after login.
func TestSignInDoesNotLoadRefusedClickTarget(t *testing.T) {
	classifier := reloginFixClassifier(t)

	var mu sync.Mutex
	loginPosts := 0
	deleteLoads := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		switch {
		case r.URL.Path == "/login" && r.Method == http.MethodPost:
			mu.Lock()
			loginPosts++
			mu.Unlock()
			_, _ = fmt.Fprint(w, `<!doctype html><html><body><h1>Signed in</h1></body></html>`)
		case r.URL.Path == "/account/delete":
			mu.Lock()
			deleteLoads++
			mu.Unlock()
			_, _ = fmt.Fprint(w, `<!doctype html><html><body><h1>Deleted</h1></body></html>`)
		case r.URL.Path == "/login":
			_, _ = fmt.Fprint(w, reloginFixLoginPage)
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(server.Close)

	page := reloginFixPage(t, server.URL+"/login")
	c := reloginFixCrawler(t, classifier, Options{AllowDestructiveActions: false})
	refused := &types.Action{
		Type: types.ActionTypeLeftClick,
		Element: &types.HTMLElement{
			TagName:     "A",
			TextContent: "Delete account",
			Href:        server.URL + "/account/delete",
			Attributes:  map[string]string{"href": server.URL + "/account/delete"},
		},
	}
	require.NoError(t, c.signIn(context.Background(), page, refused, server.URL+"/login"))

	mu.Lock()
	defer mu.Unlock()
	require.True(t, c.loggedIn)
	require.Equal(t, 1, loginPosts)
	require.Zero(t, deleteLoads, "the refused click target is not loaded after sign-in")
}

// A rejected login whose form action changes on each render still counts as
// rejected, so the password is not submitted again.
func TestSignInRejectsLoginWithChangingAction(t *testing.T) {
	classifier := reloginFixClassifier(t)

	var mu sync.Mutex
	loginPosts := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		render := 1
		if r.Method == http.MethodPost {
			mu.Lock()
			loginPosts++
			render = loginPosts + 1
			mu.Unlock()
		}
		_, _ = fmt.Fprintf(w, `<!doctype html><html><body>
			<form method="post" action="/login?render=%d">
				<label>Email <input type="email" name="email"></label>
				<label>Password <input type="password" name="password"></label>
				<button type="submit">Sign in</button>
			</form>
		</body></html>`, render)
	}))
	t.Cleanup(server.Close)

	page := reloginFixPage(t, server.URL+"/login")
	c := reloginFixCrawler(t, classifier, Options{PageMaxTimeout: 2 * time.Second})
	require.NoError(t, c.signIn(context.Background(), page, nil, server.URL+"/login"))
	require.NoError(t, c.signIn(context.Background(), page, nil, server.URL+"/login"))

	mu.Lock()
	defer mu.Unlock()
	require.False(t, c.loggedIn)
	require.True(t, c.loginRejected)
	require.Equal(t, 1, loginPosts, "the rejected password is not submitted again")
}

// The credentials stay on the host that established the session, so another
// in-scope login form does not receive them.
func TestSignInStaysOnLoginHost(t *testing.T) {
	classifier := reloginFixClassifier(t)

	var mu sync.Mutex
	loginPosts := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		if r.Method == http.MethodPost {
			mu.Lock()
			loginPosts++
			mu.Unlock()
			http.SetCookie(w, &http.Cookie{Name: "sid", Value: "live", Path: "/"})
			_, _ = fmt.Fprint(w, `<!doctype html><html><body><h1>Signed in</h1></body></html>`)
			return
		}
		_, _ = fmt.Fprint(w, reloginFixLoginPage)
	}))
	t.Cleanup(server.Close)

	page := reloginFixPage(t, server.URL+"/login")
	c := reloginFixCrawler(t, classifier, Options{})
	c.loggedIn = true
	c.loginHost = "https://app.example.com"

	require.NoError(t, c.signIn(context.Background(), page, nil, server.URL+"/login"))

	mu.Lock()
	defer mu.Unlock()
	require.Zero(t, loginPosts, "another host's login form does not get the credentials")
}

// With the none page-load strategy, an accepted login whose handler updates the
// session and removes the form asynchronously still counts as signed in.
func TestSignInWaitsForLoginWithPageLoadStrategyNone(t *testing.T) {
	if path, _ := launcher.LookPath(); path == "" {
		t.Skip("chrome/chromium not found, skipping browser test")
	}
	t.Parallel()
	browserlimit.Acquire(t)
	classifier := reloginFixClassifier(t)

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		_, _ = fmt.Fprint(w, `<!doctype html><html><body>
			<form id="login" method="post" action="/login" onsubmit="event.preventDefault(); setTimeout(function(){ document.cookie='sid=live; path=/'; document.getElementById('login').remove(); }, 200);">
				<label>Email <input type="email" name="email"></label>
				<label>Password <input type="password" name="password"></label>
				<button type="submit">Sign in</button>
			</form>
		</body></html>`)
	}))
	t.Cleanup(server.Close)

	l, err := browser.NewLauncher(browser.LauncherOptions{MaxBrowsers: 1, NoSandbox: true, PageLoadStrategy: "none"})
	require.NoError(t, err)
	t.Cleanup(l.Close)
	page, err := l.GetPageFromPool()
	require.NoError(t, err)
	t.Cleanup(func() { l.PutBrowserToPool(page) })
	require.NoError(t, page.Navigate(server.URL+"/login"))
	require.NoError(t, page.WaitLoad())

	c := reloginFixCrawler(t, classifier, Options{PageLoadStrategy: "none"})
	require.NoError(t, c.signIn(context.Background(), page, nil, server.URL+"/login"))
	require.True(t, c.loggedIn, "the asynchronous accepted login is signed in")
}

// With the load page-load strategy, an accepted login whose handler updates
// the session and removes the form asynchronously still counts as signed in.
func TestSignInWaitsForLoginWithPageLoadStrategyLoad(t *testing.T) {
	if path, _ := launcher.LookPath(); path == "" {
		t.Skip("chrome/chromium not found, skipping browser test")
	}
	t.Parallel()
	browserlimit.Acquire(t)
	classifier := reloginFixClassifier(t)

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		_, _ = fmt.Fprint(w, `<!doctype html><html><body>
			<form id="login" method="post" action="/login" onsubmit="event.preventDefault(); setTimeout(function(){ document.cookie='sid=live; path=/'; document.getElementById('login').remove(); }, 200);">
				<label>Email <input type="email" name="email"></label>
				<label>Password <input type="password" name="password"></label>
				<button type="submit">Sign in</button>
			</form>
		</body></html>`)
	}))
	t.Cleanup(server.Close)

	l, err := browser.NewLauncher(browser.LauncherOptions{MaxBrowsers: 1, NoSandbox: true, PageLoadStrategy: "load"})
	require.NoError(t, err)
	t.Cleanup(l.Close)
	page, err := l.GetPageFromPool()
	require.NoError(t, err)
	t.Cleanup(func() { l.PutBrowserToPool(page) })
	require.NoError(t, page.Navigate(server.URL+"/login"))
	require.NoError(t, page.WaitLoad())

	c := reloginFixCrawler(t, classifier, Options{PageLoadStrategy: "load"})
	require.NoError(t, c.signIn(context.Background(), page, nil, server.URL+"/login"))
	require.True(t, c.loggedIn, "the asynchronous accepted login is signed in")
	require.False(t, c.loginRejected, "the accepted login is not marked rejected")
}

// A login form inside a template comes before the real login form in the HTML
// parser's form list but not the browser's. Auto-login still fills and submits
// the real form matched by its field names.
func TestSignInMatchesLoginFormPastTemplateForm(t *testing.T) {
	classifier := reloginFixClassifier(t)

	var mu sync.Mutex
	loginPosts := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		switch {
		case r.URL.Path == "/login" && r.Method == http.MethodPost:
			_ = r.ParseForm()
			if r.PostForm.Get("email") != "alice@example.com" || r.PostForm.Get("password") != "correct horse" {
				_, _ = fmt.Fprint(w, reloginFixLoginPage)
				return
			}
			mu.Lock()
			loginPosts++
			mu.Unlock()
			http.SetCookie(w, &http.Cookie{Name: "sid", Value: "live", Path: "/"})
			http.Redirect(w, r, "/dashboard", http.StatusFound)
		case r.URL.Path == "/login":
			_, _ = fmt.Fprint(w, `<!doctype html><html><body>
				<template>
					<form method="post" action="/template-login">
						<label>Email <input type="email" name="tpl_email"></label>
						<label>Password <input type="password" name="tpl_password"></label>
						<button type="submit">Template sign in</button>
					</form>
				</template>
				`+reloginFixLoginForm+`
			</body></html>`)
		case r.URL.Path == "/dashboard":
			_, _ = fmt.Fprint(w, `<!doctype html><html><body><h1>Dashboard</h1></body></html>`)
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(server.Close)

	page := reloginFixPage(t, server.URL+"/login")
	c := reloginFixCrawler(t, classifier, Options{})
	require.NoError(t, c.signIn(context.Background(), page, nil, server.URL+"/login"))

	mu.Lock()
	defer mu.Unlock()
	require.Equal(t, 1, loginPosts, "the real login form is submitted once")
	require.True(t, c.loggedIn, "the real login form is matched past the template form")
}

type reloginCapSite struct {
	mu       sync.Mutex
	next     int
	sessions map[string]bool
	logins   int
	reached  map[string]bool
}

func (s *reloginCapSite) hasSession(r *http.Request) (string, bool) {
	cookie, err := r.Cookie("sid")
	if err != nil {
		return "", false
	}
	return cookie.Value, s.sessions[cookie.Value]
}

func (s *reloginCapSite) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()
	w.Header().Set("Content-Type", "text/html")
	switch {
	case r.URL.Path == "/login" && r.Method == http.MethodPost:
		_ = r.ParseForm()
		if r.PostForm.Get("email") != "alice@example.com" || r.PostForm.Get("password") != "correct horse" {
			_, _ = fmt.Fprint(w, reloginFixLoginPage)
			return
		}
		s.logins++
		s.next++
		sid := fmt.Sprintf("s%d", s.next)
		s.sessions[sid] = true
		http.SetCookie(w, &http.Cookie{Name: "sid", Value: sid, Path: "/"})
		http.Redirect(w, r, "/", http.StatusFound)
	case r.URL.Path == "/login":
		_, _ = fmt.Fprint(w, reloginFixLoginPage)
	case r.URL.Path == "/":
		if _, ok := s.hasSession(r); !ok {
			http.Redirect(w, r, "/login", http.StatusFound)
			return
		}
		var links strings.Builder
		for i := 1; i <= reloginCapPages; i++ {
			fmt.Fprintf(&links, `<li><a href="/app/report-%d">Report %d</a></li>`, i, i)
		}
		_, _ = fmt.Fprintf(w, `<!doctype html><html><body><h1>Dashboard</h1><ul>%s</ul></body></html>`, links.String())
	case strings.HasPrefix(r.URL.Path, "/app/"):
		sid, ok := s.hasSession(r)
		if !ok {
			http.Redirect(w, r, "/login", http.StatusFound)
			return
		}
		delete(s.sessions, sid)
		s.reached[r.URL.Path] = true
		_, _ = fmt.Fprintf(w, `<!doctype html><html><body><h1>%[1]s</h1></body></html>`, r.URL.Path)
	default:
		http.NotFound(w, r)
	}
}

const reloginCapPages = 11

// A crawl whose session expires on every page signs in again each time,
// beyond the old fixed cap of ten attempts.
func TestCrawlSignsInMoreThanTenTimes(t *testing.T) {
	if path, _ := launcher.LookPath(); path == "" {
		t.Skip("chrome/chromium not found, skipping browser test")
	}
	t.Parallel()
	browserlimit.Acquire(t)
	classifier := reloginFixClassifier(t)
	site := &reloginCapSite{sessions: map[string]bool{}, reached: map[string]bool{}}
	server := httptest.NewServer(site)
	t.Cleanup(server.Close)

	// The heuristic page-load waits make each hop take several seconds, so
	// eleven hops can take a little over two minutes on a loaded runner.
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	c, err := New(Options{
		Context:          ctx,
		MaxBrowsers:      1,
		MaxDepth:         3,
		MaxFailureCount:  20,
		MaxCrawlDuration: 4 * time.Minute,
		PageMaxTimeout:   10 * time.Second,
		NoSandbox:        true,
		AuthUsername:     "alice@example.com",
		AuthPassword:     "correct horse",
		DitClassifier:    classifier,
		Logger:           slog.New(slog.NewTextHandler(io.Discard, nil)),
		ScopeValidator:   func(u string) bool { return strings.HasPrefix(u, server.URL) },
	})
	require.NoError(t, err)
	t.Cleanup(c.Close)
	require.NoError(t, c.Crawl(server.URL+"/"))

	site.mu.Lock()
	defer site.mu.Unlock()
	t.Logf("logins=%d reached=%d", site.logins, len(site.reached))
	require.Len(t, site.reached, reloginCapPages, "every page is reached signed in")
	require.Greater(t, site.logins, 10, "the crawl signs in again beyond ten attempts")
}

// A login handler slower than two seconds is waited for: the result is read
// from the page, not from a fixed delay.
func TestSignInWaitsForSlowLoginResult(t *testing.T) {
	classifier := reloginFixClassifier(t)

	var mu sync.Mutex
	authenticated := false
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		switch {
		case r.URL.Path == "/login" && r.Method == http.MethodPost:
			time.Sleep(3 * time.Second)
			mu.Lock()
			authenticated = true
			mu.Unlock()
			_, _ = fmt.Fprint(w, `<!doctype html><html><body><h1>Signed in</h1></body></html>`)
		case r.URL.Path == "/login":
			_, _ = fmt.Fprint(w, reloginFixLoginPage)
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(server.Close)

	page := reloginFixPage(t, server.URL+"/login")
	c := reloginFixCrawler(t, classifier, Options{PageMaxTimeout: 15 * time.Second})
	require.NoError(t, c.signIn(context.Background(), page, &types.Action{}, server.URL+"/login"))

	mu.Lock()
	defer mu.Unlock()
	require.True(t, authenticated)
	loggedIn, rejected, _ := c.loginState()
	require.True(t, loggedIn, "a slow accepted login is signed in")
	require.False(t, rejected)
}

// A page that cannot be read does not confirm the login form is gone, so a
// read error mid-navigation never counts as an accepted sign-in.
func TestLoginFormPresentOnUnreadablePage(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		_, _ = fmt.Fprint(w, reloginFixLoginPage)
	}))
	t.Cleanup(server.Close)

	page := reloginFixPage(t, server.URL+"/login")
	forms, err := page.GetAllForms()
	require.NoError(t, err)
	require.NotEmpty(t, forms)
	submitted := forms[0]
	require.True(t, loginFormPresent(page, submitted))

	require.NoError(t, page.Close())
	require.True(t, loginFormPresent(page, submitted), "a read error is not proof the form is gone")
}

// Seeding the login URL on an app that serves its form to a signed-in browser
// continues from the page the login landed on, not from the login form.
func TestSignInSeededLoginURLContinuesFromPostLoginPage(t *testing.T) {
	classifier := reloginFixClassifier(t)

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		switch {
		case r.URL.Path == "/login" && r.Method == http.MethodPost:
			http.SetCookie(w, &http.Cookie{Name: "sid", Value: "live", Path: "/"})
			http.Redirect(w, r, "/dashboard", http.StatusFound)
		case r.URL.Path == "/login":
			_, _ = fmt.Fprint(w, reloginFixLoginPage)
		case r.URL.Path == "/dashboard":
			_, _ = fmt.Fprint(w, `<!doctype html><html><body><h1>Dashboard</h1></body></html>`)
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(server.Close)

	page := reloginFixPage(t, server.URL+"/login")
	var waits atomic.Int32
	c := reloginFixCrawler(t, classifier, Options{WaitRequest: func(context.Context, string) error {
		waits.Add(1)
		return nil
	}})
	action := &types.Action{Type: types.ActionTypeLoadURL, Input: server.URL + "/login"}
	require.NoError(t, c.signIn(context.Background(), page, action, server.URL+"/login"))

	loggedIn, rejected, _ := c.loginState()
	require.True(t, loggedIn)
	require.False(t, rejected)
	info, err := page.Info()
	require.NoError(t, err)
	require.Equal(t, server.URL+"/dashboard", info.URL, "the crawl goes on from the post-login page")
	require.Equal(t, int32(3), waits.Load(), "the form submit, the target reload and the post-login load each pass the request limit")
}

// A target with its own password form, such as a change-password page, loaded
// after a good login is not a rejected login: the next session end signs in.
func TestSignInTargetWithOtherPasswordFormIsNotRejected(t *testing.T) {
	classifier := reloginFixClassifier(t)

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		switch {
		case r.URL.Path == "/login" && r.Method == http.MethodPost:
			http.SetCookie(w, &http.Cookie{Name: "sid", Value: "live", Path: "/"})
			http.Redirect(w, r, "/dashboard", http.StatusFound)
		case r.URL.Path == "/login":
			_, _ = fmt.Fprint(w, reloginFixLoginPage)
		case r.URL.Path == "/dashboard":
			_, _ = fmt.Fprint(w, `<!doctype html><html><body><h1>Dashboard</h1></body></html>`)
		case r.URL.Path == "/password":
			cookie, err := r.Cookie("sid")
			if err != nil || cookie.Value != "live" {
				http.Redirect(w, r, "/login", http.StatusFound)
				return
			}
			_, _ = fmt.Fprint(w, `<!doctype html><html><body><h1>Change password</h1>
<form method="post" action="/password"><input type="password" name="new_password"><button>Save</button></form></body></html>`)
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(server.Close)

	page := reloginFixPage(t, server.URL+"/password")
	c := reloginFixCrawler(t, classifier, Options{})
	action := &types.Action{Type: types.ActionTypeLoadURL, Input: server.URL + "/password"}
	require.NoError(t, c.signIn(context.Background(), page, action, server.URL+"/login"))

	loggedIn, rejected, _ := c.loginState()
	require.True(t, loggedIn)
	require.False(t, rejected, "another password form on the target is not a rejected login")
}

// After a confirmed sign-in, a page the user may not open redirects to the
// login form: that is a restricted page, not a rejected login.
func TestSignInRestrictedPageAfterConfirmedLoginKeepsSession(t *testing.T) {
	classifier := reloginFixClassifier(t)

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		switch {
		case r.URL.Path == "/login" && r.Method == http.MethodPost:
			_, _ = fmt.Fprint(w, `<!doctype html><html><body><h1>Welcome</h1></body></html>`)
		case r.URL.Path == "/login":
			_, _ = fmt.Fprint(w, reloginFixLoginPage)
		case r.URL.Path == "/home":
			_, _ = fmt.Fprint(w, `<!doctype html><html><body><h1>Home</h1></body></html>`)
		case r.URL.Path == "/admin":
			http.Redirect(w, r, "/login", http.StatusFound)
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(server.Close)

	page := reloginFixPage(t, server.URL+"/login")
	c := reloginFixCrawler(t, classifier, Options{})
	home := &types.Action{Type: types.ActionTypeLoadURL, Input: server.URL + "/home"}
	require.NoError(t, c.signIn(context.Background(), page, home, server.URL+"/login"))
	require.True(t, c.isLoginConfirmed(), "the reloaded target came back without the login form")

	// a page this user may not open sends the browser to the login form
	require.NoError(t, page.Navigate(server.URL+"/admin"))
	require.NoError(t, page.WaitLoad())
	admin := &types.Action{Type: types.ActionTypeLoadURL, Input: server.URL + "/admin"}
	require.NoError(t, c.signIn(context.Background(), page, admin, server.URL+"/login"))

	loggedIn, rejected, _ := c.loginState()
	require.True(t, loggedIn)
	require.False(t, rejected, "a restricted page after a confirmed sign-in keeps auto-login on")
}

// A crawl that starts at / and logs in back to / confirms the sign-in too, so a
// restricted page afterwards keeps auto-login on.
func TestSignInLandingOnTargetConfirmsLogin(t *testing.T) {
	classifier := reloginFixClassifier(t)

	var mu sync.Mutex
	authed := false
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		mu.Lock()
		defer mu.Unlock()
		switch {
		case r.URL.Path == "/login" && r.Method == http.MethodPost:
			authed = true
			http.Redirect(w, r, "/", http.StatusSeeOther)
		case r.URL.Path == "/login":
			_, _ = fmt.Fprint(w, reloginFixLoginPage)
		case r.URL.Path == "/" && !authed:
			http.Redirect(w, r, "/login", http.StatusFound)
		case r.URL.Path == "/":
			_, _ = fmt.Fprint(w, `<!doctype html><html><body><h1>Home</h1></body></html>`)
		case r.URL.Path == "/admin":
			http.Redirect(w, r, "/login", http.StatusFound)
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(server.Close)

	page := reloginFixPage(t, server.URL+"/")
	c := reloginFixCrawler(t, classifier, Options{})
	root := &types.Action{Type: types.ActionTypeLoadURL, Input: server.URL + "/"}
	require.NoError(t, c.signIn(context.Background(), page, root, server.URL+"/login"))
	require.True(t, c.isLoginConfirmed(), "the login landed on the target without the login form")

	require.NoError(t, page.Navigate(server.URL+"/admin"))
	require.NoError(t, page.WaitLoad())
	admin := &types.Action{Type: types.ActionTypeLoadURL, Input: server.URL + "/admin"}
	require.NoError(t, c.signIn(context.Background(), page, admin, server.URL+"/login"))

	_, rejected, _ := c.loginState()
	require.False(t, rejected, "a restricted page after a confirmed sign-in keeps auto-login on")
}

// A rejection page without the login form is not a session: the target still
// lands on the login form after it, so the password is not sent again.
func TestSignInRejectionPageWithoutFormStopsSignIn(t *testing.T) {
	classifier := reloginFixClassifier(t)

	t.Run("redirect to login", func(t *testing.T) {
		var mu sync.Mutex
		loginPosts := 0
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "text/html")
			switch {
			case r.URL.Path == "/login" && r.Method == http.MethodPost:
				mu.Lock()
				loginPosts++
				mu.Unlock()
				_, _ = fmt.Fprint(w, `<!doctype html><html><body><h1>Invalid credentials</h1></body></html>`)
			case r.URL.Path == "/login":
				_, _ = fmt.Fprint(w, reloginFixLoginPage)
			case r.URL.Path == "/report":
				http.Redirect(w, r, "/login", http.StatusFound)
			default:
				http.NotFound(w, r)
			}
		}))
		t.Cleanup(server.Close)

		page := reloginFixPage(t, server.URL+"/report")
		c := reloginFixCrawler(t, classifier, Options{})
		action := &types.Action{Type: types.ActionTypeLoadURL, Input: server.URL + "/report"}
		require.NoError(t, c.signIn(context.Background(), page, action, server.URL+"/login"))

		_, rejected, _ := c.loginState()
		require.True(t, rejected, "the target still shows the login form after sign-in")

		require.NoError(t, page.Navigate(server.URL+"/report"))
		require.NoError(t, page.WaitLoad())
		require.NoError(t, c.signIn(context.Background(), page, action, server.URL+"/login"))

		mu.Lock()
		defer mu.Unlock()
		require.Equal(t, 1, loginPosts, "the rejected password is not submitted again")
	})

	t.Run("form served in place", func(t *testing.T) {
		var mu sync.Mutex
		loginPosts := 0
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "text/html")
			switch {
			case r.URL.Path == "/login" && r.Method == http.MethodPost:
				mu.Lock()
				loginPosts++
				mu.Unlock()
				_, _ = fmt.Fprint(w, `<!doctype html><html><body><h1>Invalid credentials</h1></body></html>`)
			case r.URL.Path == "/report":
				_, _ = fmt.Fprint(w, reloginFixLoginPage)
			default:
				http.NotFound(w, r)
			}
		}))
		t.Cleanup(server.Close)

		page := reloginFixPage(t, server.URL+"/report")
		c := reloginFixCrawler(t, classifier, Options{})
		action := &types.Action{Type: types.ActionTypeLoadURL, Input: server.URL + "/report"}
		require.NoError(t, c.signIn(context.Background(), page, action, server.URL+"/report"))

		loggedIn, rejected, _ := c.loginState()
		require.False(t, loggedIn, "the unchanged session state is not counted as signed in")
		require.True(t, rejected, "the target still shows the login form after sign-in")

		require.NoError(t, page.Navigate(server.URL+"/report"))
		require.NoError(t, page.WaitLoad())
		require.NoError(t, c.signIn(context.Background(), page, action, server.URL+"/report"))

		mu.Lock()
		defer mu.Unlock()
		require.Equal(t, 1, loginPosts, "the rejected password is not submitted again")
	})
}

// A nil-action sign-in that lands on a form-free 401 page with unchanged
// session state stops later sign-ins, so the password is sent once.
func TestSignInNilActionRejectionPageWithoutFormStopsSignIn(t *testing.T) {
	classifier := reloginFixClassifier(t)

	var mu sync.Mutex
	loginPosts := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		switch {
		case r.URL.Path == "/login" && r.Method == http.MethodPost:
			mu.Lock()
			loginPosts++
			mu.Unlock()
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = fmt.Fprint(w, `<!doctype html><html><body><h1>Unauthorized</h1></body></html>`)
		case r.URL.Path == "/login":
			_, _ = fmt.Fprint(w, reloginFixLoginPage)
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(server.Close)

	page := reloginFixPage(t, server.URL+"/login")
	c := reloginFixCrawler(t, classifier, Options{})
	require.NoError(t, c.signIn(context.Background(), page, nil, server.URL+"/login"))

	loggedIn, _, _ := c.loginState()
	require.True(t, loggedIn, "the session stays counted")

	require.NoError(t, page.Navigate(server.URL+"/login"))
	require.NoError(t, page.WaitLoad())
	require.NoError(t, c.signIn(context.Background(), page, nil, server.URL+"/login"))

	mu.Lock()
	defer mu.Unlock()
	require.Equal(t, 1, loginPosts, "the rejected password is not submitted again")
}

// A valid same-cookie login with a nil action stays signed in and signs in
// again when the session ends.
func TestSignInNilActionAcceptsSameCookieLogin(t *testing.T) {
	classifier := reloginFixClassifier(t)

	var mu sync.Mutex
	loginPosts := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		switch {
		case r.URL.Path == "/login" && r.Method == http.MethodPost:
			_ = r.ParseForm()
			if r.PostForm.Get("email") != "alice@example.com" || r.PostForm.Get("password") != "correct horse" {
				w.WriteHeader(http.StatusUnauthorized)
				_, _ = fmt.Fprint(w, `<!doctype html><html><body><h1>Unauthorized</h1></body></html>`)
				return
			}
			mu.Lock()
			loginPosts++
			mu.Unlock()
			_, _ = fmt.Fprint(w, `<!doctype html><html><body><h1>Signed in</h1></body></html>`)
		case r.URL.Path == "/login":
			http.SetCookie(w, &http.Cookie{Name: "sid", Value: "anonymous", Path: "/"})
			_, _ = fmt.Fprint(w, reloginFixLoginPage)
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(server.Close)

	page := reloginFixPage(t, server.URL+"/login")
	c := reloginFixCrawler(t, classifier, Options{})
	require.NoError(t, c.signIn(context.Background(), page, nil, server.URL+"/login"))

	loggedIn, rejected, _ := c.loginState()
	require.True(t, loggedIn, "a same-cookie login with a nil action stays signed in")
	require.False(t, rejected, "a same-cookie login is not rejected")

	// the session ends and the login form is shown again: the second sign-in
	// posts again
	require.NoError(t, page.Navigate(server.URL+"/login"))
	require.NoError(t, page.WaitLoad())
	require.NoError(t, c.signIn(context.Background(), page, nil, server.URL+"/login"))

	mu.Lock()
	defer mu.Unlock()
	require.Equal(t, 2, loginPosts, "a later sign-in posts again after a same-cookie login")
}

// A session state capture error during a re-login keeps the crawl signed in on
// its login origin, so the credentials stay on that origin.
func TestSignInCaptureErrorOnReloginKeepsLoginHost(t *testing.T) {
	classifier := reloginFixClassifier(t)

	var mu sync.Mutex
	loginPosts := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		switch {
		case r.URL.Path == "/login" && r.Method == http.MethodPost:
			mu.Lock()
			loginPosts++
			mu.Unlock()
			_, _ = fmt.Fprint(w, `<!doctype html><html><body><h1>Invalid credentials</h1></body></html>`)
		case r.URL.Path == "/report":
			_, _ = fmt.Fprint(w, reloginFixLoginPage)
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(server.Close)

	page := reloginFixPage(t, server.URL+"/report")
	c := reloginFixCrawler(t, classifier, Options{})
	origin := originOfURL(server.URL)
	c.loggedIn = true
	c.loginHost = origin

	// an unknown browser context makes CaptureSessionState fail while the page
	// itself stays usable
	browserInstance := page.Page.Browser()
	previousContext := browserInstance.BrowserContextID
	browserInstance.BrowserContextID = "missing-context"
	defer func() { browserInstance.BrowserContextID = previousContext }()

	action := &types.Action{Type: types.ActionTypeLoadURL, Input: server.URL + "/report"}
	require.NoError(t, c.signIn(context.Background(), page, action, server.URL+"/report"))

	mu.Lock()
	defer mu.Unlock()
	require.Equal(t, 1, loginPosts)
	loggedIn, rejected, host := c.loginState()
	require.True(t, loggedIn, "a capture error on re-login keeps the session")
	require.False(t, rejected)
	require.Equal(t, origin, host, "a capture error on re-login keeps the login host")
}

// An untyped button before the real submit, such as a show-password toggle,
// does not take the login click: auto-login clicks the explicit submit control
// and posts the credentials.
func TestSignInPrefersExplicitSubmitOverUntypedToggle(t *testing.T) {
	classifier := reloginFixClassifier(t)

	var mu sync.Mutex
	loginPosts := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		switch {
		case r.URL.Path == "/login" && r.Method == http.MethodPost:
			_ = r.ParseForm()
			mu.Lock()
			loginPosts++
			mu.Unlock()
			if r.PostForm.Get("email") != "alice@example.com" || r.PostForm.Get("password") != "correct horse" {
				_, _ = fmt.Fprint(w, reloginFixLoginPage)
				return
			}
			http.SetCookie(w, &http.Cookie{Name: "sid", Value: "live", Path: "/"})
			http.Redirect(w, r, "/dashboard", http.StatusFound)
		case r.URL.Path == "/login":
			_, _ = fmt.Fprint(w, `<!doctype html><html><head><title>Sign in</title></head><body>
<h1>Sign in to your account</h1>
<form method="post" action="/login">
	<label>Email <input type="email" name="email"></label>
	<label>Password <input id="password" type="password" name="password"></label>
	<button id="toggle" onclick="event.preventDefault(); document.getElementById('password').type = 'text'">Show password</button>
	<button type="submit">Sign in</button>
</form></body></html>`)
		case r.URL.Path == "/dashboard":
			_, _ = fmt.Fprint(w, `<!doctype html><html><body><h1>Dashboard</h1></body></html>`)
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(server.Close)

	page := reloginFixPage(t, server.URL+"/login")
	c := reloginFixCrawler(t, classifier, Options{})
	require.NoError(t, c.signIn(context.Background(), page, nil, server.URL+"/login"))

	loggedIn, rejected, _ := c.loginState()
	require.True(t, loggedIn, "the explicit submit posted the credentials")
	require.False(t, rejected)
	mu.Lock()
	defer mu.Unlock()
	require.Equal(t, 1, loginPosts, "the untyped toggle did not take the click")
}
