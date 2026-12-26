package crawler

import (
	"context"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
	"time"

	"github.com/happyhackingspace/dit"
	"github.com/projectdiscovery/katana/pkg/engine/headless/browser"
	"github.com/projectdiscovery/katana/pkg/utils"
	"github.com/projectdiscovery/rod/lib/launcher"
	"github.com/stretchr/testify/require"
)

// A field that already holds a value is submitted with that value, not with
// the value typed after it.
func TestFormFillKeepsPresetValuesOnce(t *testing.T) {
	if path, _ := launcher.LookPath(); path == "" {
		t.Skip("chrome/chromium not found, skipping browser test")
	}
	posted := make(chan url.Values, 1)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost {
			_ = r.ParseForm()
			posted <- r.PostForm
			return
		}
		w.Header().Set("Content-Type", "text/html")
		_, _ = fmt.Fprint(w, `<!doctype html><html><body><form id="f" action="/f" method="post">
			<input type="text" name="city" value="Paris">
			<input type="search" name="q" value="shoes">
			<textarea name="note">hello</textarea>
			<button type="submit">Go</button>
		</form></body></html>`)
	}))
	t.Cleanup(srv.Close)

	l, err := browser.NewLauncher(browser.LauncherOptions{MaxBrowsers: 1, NoSandbox: true})
	require.NoError(t, err)
	t.Cleanup(l.Close)
	page, err := l.GetPageFromPool()
	require.NoError(t, err)
	t.Cleanup(func() { l.PutBrowserToPool(page) })
	loading := page.Timeout(20 * time.Second)
	require.NoError(t, loading.Navigate(srv.URL+"/"))
	require.NoError(t, loading.WaitLoad())
	require.NoError(t, gateCrawler(false).processForm(context.Background(), page, formByID(t, page, "f")))

	select {
	case values := <-posted:
		require.Equal(t, "Paris", values.Get("city"))
		require.Equal(t, "shoes", values.Get("q"))
		// a textarea gets the placeholder value, which replaces the preset text
		require.Equal(t, utils.FormData.Placeholder, values.Get("note"))
	case <-time.After(30 * time.Second):
		t.Fatal("the form was not submitted")
	}
}

// replaceText leaves only the typed value in every field kind the filler and
// the auto-login type into, whatever the field held before.
func TestReplaceTextReplacesPresetInTypedFields(t *testing.T) {
	if path, _ := launcher.LookPath(); path == "" {
		t.Skip("chrome/chromium not found, skipping browser test")
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		_, _ = fmt.Fprint(w, `<!doctype html><html><body><form>
			<input type="email" name="email" value="a@b.co">
			<input type="number" name="qty" value="1">
			<input type="password" name="pass" value="old">
			<input type="tel" name="tel" value="555">
			<input type="url" name="site" value="https://a.example">
			<input name="plain" value="Paris">
			<textarea name="note">hello</textarea>
		</form></body></html>`)
	}))
	t.Cleanup(srv.Close)

	l, err := browser.NewLauncher(browser.LauncherOptions{MaxBrowsers: 1, NoSandbox: true})
	require.NoError(t, err)
	t.Cleanup(l.Close)
	page, err := l.GetPageFromPool()
	require.NoError(t, err)
	t.Cleanup(func() { l.PutBrowserToPool(page) })
	loading := page.Timeout(20 * time.Second)
	require.NoError(t, loading.Navigate(srv.URL+"/"))
	require.NoError(t, loading.WaitLoad())

	for selector, value := range map[string]string{
		"input[name=email]": "user@example.com",
		"input[name=qty]":   "42",
		"input[name=pass]":  "s3cret",
		"input[name=tel]":   "0123",
		"input[name=site]":  "https://b.example",
		"input[name=plain]": "Rome",
		"textarea":          "katana",
	} {
		el, err := page.Element(selector)
		require.NoError(t, err)
		require.NoError(t, replaceText(el, value))
		got, err := el.Property("value")
		require.NoError(t, err)
		require.Equal(t, value, got.String(), selector)
	}
}

// The auto-login fallback submits the configured username, not the username
// typed after the one the page already filled in.
func TestAutoLoginReplacesPresetUsername(t *testing.T) {
	if path, _ := launcher.LookPath(); path == "" {
		t.Skip("chrome/chromium not found, skipping browser test")
	}
	classifier, err := dit.New()
	if err != nil {
		t.Skipf("form classifier unavailable: %v", err)
	}
	posted := make(chan url.Values, 1)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost {
			_ = r.ParseForm()
			posted <- r.PostForm
			return
		}
		w.Header().Set("Content-Type", "text/html")
		_, _ = fmt.Fprint(w, `<!doctype html><html><head><title>Sign in</title></head><body>
			<h1>Sign in to your account</h1>
			<form id="login" action="/login" method="post">
			<label>Email <input type="email" name="email" value="someone@example.com"></label>
			<label>Password <input type="password" name="password"></label>
			<button type="submit">Log in</button>
		</form></body></html>`)
	}))
	t.Cleanup(srv.Close)

	l, err := browser.NewLauncher(browser.LauncherOptions{MaxBrowsers: 1, NoSandbox: true})
	require.NoError(t, err)
	t.Cleanup(l.Close)
	page, err := l.GetPageFromPool()
	require.NoError(t, err)
	t.Cleanup(func() { l.PutBrowserToPool(page) })
	loading := page.Timeout(20 * time.Second)
	require.NoError(t, loading.Navigate(srv.URL+"/"))
	require.NoError(t, loading.WaitLoad())
	html, err := page.HTML()
	require.NoError(t, err)

	c := &Crawler{logger: slog.Default(), options: Options{
		DitClassifier: classifier,
		AuthUsername:  "user@example.com",
		AuthPassword:  "s3cret",
	}}
	require.True(t, c.tryAutoLogin(page, html), "the login form was not detected or submitted")

	select {
	case values := <-posted:
		require.Equal(t, "user@example.com", values.Get("email"))
		require.Equal(t, "s3cret", values.Get("password"))
	case <-time.After(30 * time.Second):
		t.Fatal("the login form was not submitted")
	}
}
