package browser

import (
	"context"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/projectdiscovery/katana/pkg/output"
	"github.com/projectdiscovery/rod/lib/launcher/flags"
	"github.com/projectdiscovery/rod/lib/proto"
	"github.com/stretchr/testify/require"
)

func TestNewLauncherDefaults(t *testing.T) {
	t.Run("empty strategy defaults to heuristic", func(t *testing.T) {
		l, err := NewLauncher(LauncherOptions{
			MaxBrowsers: 1,
		})
		require.NoError(t, err)
		require.Equal(t, "heuristic", l.opts.PageLoadStrategy)
	})

	t.Run("explicit strategy is preserved", func(t *testing.T) {
		for _, strategy := range []string{"none", "load", "domcontentloaded", "networkidle", "heuristic"} {
			l, err := NewLauncher(LauncherOptions{
				MaxBrowsers:      1,
				PageLoadStrategy: strategy,
			})
			require.NoError(t, err)
			require.Equal(t, strategy, l.opts.PageLoadStrategy)
		}
	})

	t.Run("zero DOMWaitTime defaults to 5", func(t *testing.T) {
		l, err := NewLauncher(LauncherOptions{
			MaxBrowsers: 1,
			DOMWaitTime: 0,
		})
		require.NoError(t, err)
		require.Equal(t, 5, l.opts.DOMWaitTime)
	})

	t.Run("negative DOMWaitTime defaults to 5", func(t *testing.T) {
		l, err := NewLauncher(LauncherOptions{
			MaxBrowsers: 1,
			DOMWaitTime: -1,
		})
		require.NoError(t, err)
		require.Equal(t, 5, l.opts.DOMWaitTime)
	})

	t.Run("positive DOMWaitTime is preserved", func(t *testing.T) {
		l, err := NewLauncher(LauncherOptions{
			MaxBrowsers: 1,
			DOMWaitTime: 10,
		})
		require.NoError(t, err)
		require.Equal(t, 10, l.opts.DOMWaitTime)
	})

	t.Run("ChromeWSUrl is passed through", func(t *testing.T) {
		l, err := NewLauncher(LauncherOptions{
			MaxBrowsers: 1,
			ChromeWSUrl: "ws://localhost:9222/devtools/browser/abc",
		})
		require.NoError(t, err)
		require.Equal(t, "ws://localhost:9222/devtools/browser/abc", l.opts.ChromeWSUrl)
	})
}

func TestLauncherIncognitoAndProfilePreservation(t *testing.T) {
	t.Run("incognito remains enabled by default", func(t *testing.T) {
		l, err := NewLauncher(LauncherOptions{MaxBrowsers: 1})
		require.NoError(t, err)
		require.True(t, l.shouldUseIncognito())
	})

	t.Run("incognito is disabled when requested", func(t *testing.T) {
		l, err := NewLauncher(LauncherOptions{
			MaxBrowsers: 1,
			NoIncognito: true,
			UserDataDir: "/tmp/profile",
		})
		require.NoError(t, err)
		require.False(t, l.shouldUseIncognito())
	})

	t.Run("profile preserving mode skips conflicting flags", func(t *testing.T) {
		l, err := NewLauncher(LauncherOptions{
			MaxBrowsers: 1,
			NoIncognito: true,
			UserDataDir: "/tmp/profile",
		})
		require.NoError(t, err)

		for _, flagName := range []string{"use-mock-keychain", "password-store", "disable-extensions", "enable-automation"} {
			require.True(t, l.shouldSkipHeadlessFlag(flagName), "expected %s to be skipped", flagName)
		}
		require.False(t, l.shouldSkipHeadlessFlag("disable-gpu"))
	})

	t.Run("default mode keeps standard headless flags", func(t *testing.T) {
		l, err := NewLauncher(LauncherOptions{
			MaxBrowsers: 1,
			UserDataDir: "/tmp/profile",
		})
		require.NoError(t, err)
		require.False(t, l.shouldSkipHeadlessFlag("use-mock-keychain"))
	})

	t.Run("only exact user supplied profile directory is preserved", func(t *testing.T) {
		profileDir := filepath.Join(t.TempDir(), "profile")
		l, err := NewLauncher(LauncherOptions{
			MaxBrowsers: 1,
			UserDataDir: profileDir,
		})
		require.NoError(t, err)

		require.True(t, l.shouldPreserveUserDataDir(profileDir))
		require.False(t, l.shouldPreserveUserDataDir(filepath.Join(profileDir, "nested")))
		require.False(t, l.shouldPreserveUserDataDir(""))
	})
}

func TestLauncherSystemChromeResolution(t *testing.T) {
	origLookPath := lookPath
	t.Cleanup(func() {
		lookPath = origLookPath
	})

	t.Run("system chrome enabled and chrome is discovered", func(t *testing.T) {
		lookPath = func() (string, bool) {
			return "/usr/bin/mock-chromium", true
		}

		l, err := NewLauncher(LauncherOptions{
			MaxBrowsers:        1,
			UseInstalledChrome: true,
		})
		require.NoError(t, err)

		cl, err := l.createChromeLauncher(t.TempDir())
		require.NoError(t, err)
		require.Equal(t, "/usr/bin/mock-chromium", cl.Get(flags.Bin))
	})

	t.Run("system chrome enabled and chrome not found returns error", func(t *testing.T) {
		lookPath = func() (string, bool) {
			return "", false
		}

		l, err := NewLauncher(LauncherOptions{
			MaxBrowsers:        1,
			UseInstalledChrome: true,
		})
		require.NoError(t, err)

		cl, err := l.createChromeLauncher(t.TempDir())
		require.Error(t, err)
		require.Nil(t, cl)
		require.Contains(t, err.Error(), "the chrome browser is not installed")
	})

	t.Run("explicit chromium path takes precedence over lookpath", func(t *testing.T) {
		lookPath = func() (string, bool) {
			return "/usr/bin/should-not-use", true
		}

		l, err := NewLauncher(LauncherOptions{
			MaxBrowsers:        1,
			UseInstalledChrome: true,
			ChromiumPath:       "/custom/path/to/chrome",
		})
		require.NoError(t, err)

		cl, err := l.createChromeLauncher(t.TempDir())
		require.NoError(t, err)
		require.Equal(t, "/custom/path/to/chrome", cl.Get(flags.Bin))
	})

	t.Run("explicit chromium path works without system chrome flag", func(t *testing.T) {
		l, err := NewLauncher(LauncherOptions{
			MaxBrowsers:  1,
			ChromiumPath: "/custom/path/to/chrome",
		})
		require.NoError(t, err)

		cl, err := l.createChromeLauncher(t.TempDir())
		require.NoError(t, err)
		require.Equal(t, "/custom/path/to/chrome", cl.Get(flags.Bin))
	})

	t.Run("use installed chrome option is preserved in launcher", func(t *testing.T) {
		l, err := NewLauncher(LauncherOptions{
			MaxBrowsers:        1,
			UseInstalledChrome: true,
		})
		require.NoError(t, err)
		require.True(t, l.opts.UseInstalledChrome)
	})
}

func TestUserDataDirCleanup(t *testing.T) {
	t.Run("tracked temporary directory is removed on Close", func(t *testing.T) {
		l, err := NewLauncher(LauncherOptions{
			MaxBrowsers: 1,
		})
		require.NoError(t, err)

		tempDir, err := os.MkdirTemp("", "katana-chrome-data-test-*")
		require.NoError(t, err)

		l.mu.Lock()
		l.tempDirs[tempDir] = struct{}{}
		l.mu.Unlock()

		require.DirExists(t, tempDir)

		l.Close()

		require.NoDirExists(t, tempDir)
	})

	t.Run("user provided directory is preserved on Close", func(t *testing.T) {
		userDir := t.TempDir()

		l, err := NewLauncher(LauncherOptions{
			MaxBrowsers: 1,
			UserDataDir: userDir,
		})
		require.NoError(t, err)

		l.mu.Lock()
		l.tempDirs[userDir] = struct{}{}
		l.mu.Unlock()

		l.Close()

		require.DirExists(t, userDir)
	})

	t.Run("tracked page is cleaned up on Close", func(t *testing.T) {
		l, err := NewLauncher(LauncherOptions{
			MaxBrowsers: 1,
		})
		require.NoError(t, err)

		tempDir, err := os.MkdirTemp("", "katana-chrome-data-test-*")
		require.NoError(t, err)

		bp := &BrowserPage{
			userDataDir: tempDir,
			launcher:    l,
			cancel:      func() {},
		}
		l.mu.Lock()
		l.pages[bp] = struct{}{}
		l.tempDirs[tempDir] = struct{}{}
		l.mu.Unlock()

		require.DirExists(t, tempDir)

		l.Close()

		require.NoDirExists(t, tempDir)
		require.Empty(t, bp.userDataDir)
	})
}

func TestBrowserPageWaitTimeout(t *testing.T) {
	var nilPage *BrowserPage
	require.Equal(t, 15*time.Second, nilPage.waitTimeout(15*time.Second))

	noLauncher := &BrowserPage{}
	require.Equal(t, 20*time.Second, noLauncher.waitTimeout(20*time.Second))

	zeroTimeout := &BrowserPage{launcher: &Launcher{opts: LauncherOptions{PageMaxTimeout: 0}}}
	require.Equal(t, 15*time.Second, zeroTimeout.waitTimeout(15*time.Second))

	negTimeout := &BrowserPage{launcher: &Launcher{opts: LauncherOptions{PageMaxTimeout: -3 * time.Second}}}
	require.Equal(t, 20*time.Second, negTimeout.waitTimeout(20*time.Second))

	customTimeout := &BrowserPage{launcher: &Launcher{opts: LauncherOptions{PageMaxTimeout: 4 * time.Second}}}
	require.Equal(t, 4*time.Second, customTimeout.waitTimeout(15*time.Second))
	require.Equal(t, 4*time.Second, customTimeout.waitTimeout(20*time.Second))
}

func TestCloseBrowserPageCancelsBeforeWaitingForEvents(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	bp := &BrowserPage{cancel: cancel}

	var finished atomic.Bool
	bp.events.Add(1)
	go func() {
		defer bp.events.Done()
		<-ctx.Done()
		time.Sleep(10 * time.Millisecond)
		finished.Store(true)
	}()

	done := make(chan struct{})
	go func() {
		bp.CloseBrowserPage()
		bp.WaitEvents()
		close(done)
	}()

	select {
	case <-done:
	case <-time.After(2 * time.Second):
		cancel()
		t.Fatal("CloseBrowserPage and WaitEvents deadlocked without cancelling page context")
	}

	require.True(t, finished.Load(), "WaitEvents returned before in-flight event handler finished")
}

func TestCloseFromCallbackDoesNotDeadlock(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	var l *Launcher
	var err error
	l, err = NewLauncher(LauncherOptions{
		MaxBrowsers: 1,
		RequestCallback: func(_ *output.Result) {
			l.Close()
		},
	})
	require.NoError(t, err)

	bp := &BrowserPage{launcher: l, cancel: cancel}
	l.mu.Lock()
	l.pages[bp] = struct{}{}
	l.mu.Unlock()

	done := make(chan struct{})
	var insideCallback atomic.Bool
	bp.events.Add(1)
	l.events.Add(1)
	go func() {
		defer func() {
			bp.events.Done()
			l.events.Done()
			close(done)
		}()
		runEventLoop(func() {
			insideCallback.Store(InCallback())
			l.opts.RequestCallback(&output.Result{})
		})
	}()

	select {
	case <-done:
	case <-time.After(500 * time.Millisecond):
		t.Fatal("Launcher.Close deadlocked when called from RequestCallback")
	}

	require.True(t, insideCallback.Load(), "InCallback must be true inside runEventLoop")
	require.False(t, InCallback(), "InCallback must be false outside runEventLoop")
	require.Error(t, ctx.Err(), "Close should cancel the page context")
	require.NotPanics(t, func() { l.Close() }, "a second Close must not panic")
	require.NotPanics(t, func() { l.putPool(nil) }, "returning a slot after Close must not panic")
	l.WaitEvents()
}

func TestLauncherCloseCancelsTrackedEventPages(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	l, err := NewLauncher(LauncherOptions{MaxBrowsers: 1})
	require.NoError(t, err)

	// An event page (such as an adopted popup or a page mid-setup) is tracked
	// in eventPages even when not in l.pages.
	popup := &BrowserPage{launcher: l, cancel: cancel}
	l.mu.Lock()
	l.eventPages[popup] = struct{}{}
	l.events.Add(1)
	l.mu.Unlock()

	go func() {
		defer func() {
			l.mu.Lock()
			delete(l.eventPages, popup)
			l.mu.Unlock()
			l.events.Done()
		}()
		runEventLoop(func() { <-ctx.Done() })
	}()

	done := make(chan struct{})
	go func() {
		l.Close()
		l.WaitEvents()
		close(done)
	}()

	select {
	case <-done:
	case <-time.After(2 * time.Second):
		cancel()
		t.Fatal("Launcher.Close and WaitEvents hung on tracked event page")
	}

	require.Error(t, ctx.Err(), "Close must cancel tracked event page context")
}

func TestNetHTTPResponseFromProtoPreservesMultiValueHeaders(t *testing.T) {
	status := 200
	resp := netHTTPResponseFromProto(&proto.FetchRequestPaused{
		ResponseStatusCode: &status,
		ResponseStatusText: "OK",
		ResponseHeaders: []*proto.FetchHeaderEntry{
			{Name: "Link", Value: "</a.js>; rel=preload"},
			{Name: "link", Value: "</b.css>; rel=preload"},
			{Name: "Set-Cookie", Value: "a=1; Path=/"},
			{Name: "Set-Cookie", Value: "b=2; HttpOnly"},
			nil,
			{Name: "Content-Type", Value: "text/html"},
		},
	}, []byte("ok"))

	require.Equal(t, 200, resp.StatusCode)
	require.Equal(t, []string{"</a.js>; rel=preload", "</b.css>; rel=preload"}, resp.Header.Values("Link"))
	require.Equal(t, []string{"a=1; Path=/", "b=2; HttpOnly"}, resp.Header.Values("Set-Cookie"))
	require.Equal(t, "text/html", resp.Header.Get("Content-Type"))
}
