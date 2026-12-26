package headless_test

import (
	"context"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/happyhackingspace/dit"
	"github.com/projectdiscovery/katana/internal/testutils/browserlimit"
	"github.com/projectdiscovery/katana/pkg/engine/headless/crawler"
	"github.com/stretchr/testify/require"
)

// expiringSessionSite ends each session after a few pages, as an app with a
// short idle timeout or a session cap does, and sends a request without a
// live session to its login page.
type expiringSessionSite struct {
	mu       sync.Mutex
	next     int
	sessions map[string]int
	logins   int
	reached  map[string]bool
}

const (
	reloginPages       = 5
	reloginSessionHits = 2
	reloginUser        = "alice@example.com"
	reloginPassword    = "correct horse"
)

const reloginLoginPage = `<!doctype html><html><head><title>Sign in</title></head><body>
<h1>Sign in to your account</h1>
<form method="post" action="/login">
<label>Email <input type="email" name="email" autocomplete="username"></label>
<label>Password <input type="password" name="password" autocomplete="current-password"></label>
<button type="submit">Sign in</button>
</form></body></html>`

func (s *expiringSessionSite) session(r *http.Request) (string, bool) {
	cookie, err := r.Cookie("sid")
	if err != nil {
		return "", false
	}
	_, ok := s.sessions[cookie.Value]
	return cookie.Value, ok
}

func (s *expiringSessionSite) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()
	w.Header().Set("Content-Type", "text/html")
	switch {
	case r.URL.Path == "/login" && r.Method == http.MethodPost:
		_ = r.ParseForm()
		if r.PostForm.Get("email") != reloginUser || r.PostForm.Get("password") != reloginPassword {
			_, _ = fmt.Fprint(w, reloginLoginPage)
			return
		}
		s.logins++
		s.next++
		sid := fmt.Sprintf("s%d", s.next)
		s.sessions[sid] = reloginSessionHits
		http.SetCookie(w, &http.Cookie{Name: "sid", Value: sid, Path: "/"})
		http.Redirect(w, r, "/", http.StatusFound)
	case r.URL.Path == "/login":
		_, _ = fmt.Fprint(w, reloginLoginPage)
	case r.URL.Path == "/":
		if _, ok := s.session(r); !ok {
			http.Redirect(w, r, "/login", http.StatusFound)
			return
		}
		var links strings.Builder
		for i := 1; i <= reloginPages; i++ {
			fmt.Fprintf(&links, `<li><a href="/app/report-%d">Quarterly report %d</a></li>`, i, i)
		}
		_, _ = fmt.Fprintf(w, `<!doctype html><html><head><title>Dashboard</title></head><body><h1>Dashboard</h1><ul>%s</ul></body></html>`, links.String())
	case strings.HasPrefix(r.URL.Path, "/app/"):
		sid, ok := s.session(r)
		if !ok {
			http.Redirect(w, r, "/login", http.StatusFound)
			return
		}
		if s.sessions[sid]--; s.sessions[sid] <= 0 {
			delete(s.sessions, sid)
		}
		s.reached[r.URL.Path] = true
		_, _ = fmt.Fprintf(w, `<!doctype html><html><head><title>%[1]s</title></head><body><h1>%[1]s</h1><p>Figures for %[1]s.</p><a href="/">Dashboard</a></body></html>`, r.URL.Path)
	default:
		http.NotFound(w, r)
	}
}

// A session that ends mid-crawl sends every later page to the login form. The
// crawler has to sign in again there, or the rest of the app stays unseen.
func TestE2E_Crawl_SignsInAgainWhenTheSessionEnds(t *testing.T) {
	t.Parallel()
	skipIfNoBrowser(t)
	browserlimit.Acquire(t)

	classifier, err := dit.New()
	require.NoError(t, err)
	site := &expiringSessionSite{sessions: map[string]int{}, reached: map[string]bool{}}
	server := httptest.NewServer(site)
	t.Cleanup(server.Close)

	// The pages are static and each report is one click from the dashboard, so
	// the load event and depth 1 are enough to reach every report.
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	c, err := crawler.New(crawler.Options{
		Context:            ctx,
		MaxBrowsers:        1,
		UseInstalledChrome: true,
		MaxDepth:           1,
		MaxFailureCount:    10,
		MaxCrawlDuration:   90 * time.Second,
		PageMaxTimeout:     15 * time.Second,
		PageLoadStrategy:   "load",
		NoSandbox:          true,
		AuthUsername:       reloginUser,
		AuthPassword:       reloginPassword,
		DitClassifier:      classifier,
		Logger:             slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelInfo})),
		ScopeValidator:     func(u string) bool { return strings.HasPrefix(u, server.URL) },
	})
	require.NoError(t, err)
	t.Cleanup(c.Close)
	require.NoError(t, c.Crawl(server.URL+"/"))

	site.mu.Lock()
	defer site.mu.Unlock()
	t.Logf("logins=%d reached=%v", site.logins, site.reached)
	require.Len(t, site.reached, reloginPages, "every report is reached signed in")
}
