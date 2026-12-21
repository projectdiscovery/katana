package standard

import (
	"fmt"
	"math"
	"net/http"
	"net/http/httptest"
	"net/url"
	"sync"
	"testing"

	"github.com/projectdiscovery/katana/pkg/output"
	"github.com/projectdiscovery/katana/pkg/types"
	"github.com/stretchr/testify/require"
)

// crawlFetched crawls srv from its root with a small depth. Each test's handler
// records the request URIs the server was asked for.
func crawlFetched(t *testing.T, srv *httptest.Server, depth int) {
	t.Helper()
	options, err := types.NewCrawlerOptions(&types.Options{
		MaxDepth: depth,
		// the classifier is opt-in, and these tests are about it
		PageClassify: true,
		FieldScope:   "rdn",
		BodyReadSize: math.MaxInt,
		Timeout:      5,
		Retries:      1,
		Concurrency:  1,
		Parallelism:  1,
		RateLimit:    150,
		Strategy:     "breadth-first",
		Silent:       true,
		OnResult:     func(r output.Result) {},
	})
	require.NoError(t, err)
	t.Cleanup(func() { _ = options.Close() })
	crawler, err := New(options)
	require.NoError(t, err)
	t.Cleanup(func() { _ = crawler.Close() })

	require.NoError(t, crawler.Crawl(srv.URL))
}

// A site that answers an unknown path with 200 and a "not found" template that
// carries the requested path links back into the crawler: the template names a
// search URL built from the path that was asked for, so every template page
// parsed hands the crawl a URL nobody linked to. The page that was requested is
// still reported, its template's links are not followed.
func TestCrawlDoesNotFollowTheLinksOfASoftNotFoundTemplate(t *testing.T) {
	const template = `<html><head><title>Page not found</title></head><body>` +
		`<h1>Page not found</h1><p>Nothing here: %s</p><a href="/search?q=%s">Search</a></body></html>`

	var mu sync.Mutex
	var fetched []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		fetched = append(fetched, r.URL.RequestURI())
		mu.Unlock()
		w.Header().Set("Content-Type", "text/html")
		switch r.URL.Path {
		case "/":
			_, _ = fmt.Fprint(w, `<html><body><a href="/a">a</a><a href="/gone">gone</a></body></html>`)
		case "/a":
			_, _ = fmt.Fprint(w, `<html><body><h1>a</h1></body></html>`)
		default:
			_, _ = fmt.Fprintf(w, template, r.URL.Path, url.QueryEscape(r.URL.Path))
		}
	}))
	t.Cleanup(srv.Close)

	crawlFetched(t, srv, 3)

	mu.Lock()
	defer mu.Unlock()
	require.Equal(t, []string{"/", "/a", "/gone"}, fetched,
		"the unknown path is requested and reported, the search URL its template names is not")
}

// A page that answers 404 is an error document. Its links belong to the error
// template, not to the site, so a crawl that reports the missing URL does not
// go on to request what the error page links to.
func TestCrawlDoesNotFollowTheLinksOfANotFoundPage(t *testing.T) {
	var mu sync.Mutex
	var fetched []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		fetched = append(fetched, r.URL.RequestURI())
		mu.Unlock()
		w.Header().Set("Content-Type", "text/html")
		switch r.URL.Path {
		case "/":
			_, _ = fmt.Fprint(w, `<html><body><a href="/missing">missing</a></body></html>`)
		case "/missing":
			w.WriteHeader(http.StatusNotFound)
			_, _ = fmt.Fprint(w, `<html><body><h1>Not Found</h1><a href="/from-error-page">help</a></body></html>`)
		default:
			_, _ = fmt.Fprint(w, `<html><body>real page</body></html>`)
		}
	}))
	t.Cleanup(srv.Close)

	crawlFetched(t, srv, 3)

	mu.Lock()
	defer mu.Unlock()
	require.Equal(t, []string{"/", "/missing"}, fetched,
		"the missing URL is requested and reported, what its error document links to is not")
}

// A real page that shares its head and navigation with the host's error page is
// still a page: the template is matched on the text a reader sees, so the
// boilerplate both carry cannot decide it. Fingerprinting the markup did, and
// every 200 page of a site with a big head matched its 404 page.
func TestCrawlFollowsAPageThatSharesItsLayoutWithTheErrorPage(t *testing.T) {
	const layout = `<html><head><title>Shop</title>` +
		`<meta charset="utf-8"><meta name="viewport" content="width=device-width">` +
		`<link rel="stylesheet" href="/static/app.css"><script src="/static/app.js"></script>` +
		`</head><body><nav><a href="/">home</a><a href="/cart">cart</a><a href="/account">account</a>` +
		`<a href="/help">help</a><a href="/about">about</a><a href="/contact">contact</a></nav>`

	var mu sync.Mutex
	var fetched []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		fetched = append(fetched, r.URL.RequestURI())
		mu.Unlock()
		w.Header().Set("Content-Type", "text/html")
		switch r.URL.Path {
		case "/":
			_, _ = fmt.Fprint(w, layout+`<main><a href="/product">product</a><a href="/missing">missing</a></main></body></html>`)
		case "/missing":
			w.WriteHeader(http.StatusNotFound)
			// the error page carries more than DefaultMinTemplateTokens visible
			// words, so a template is learned from it and the product page below
			// is really compared against it
			_, _ = fmt.Fprint(w, layout+`<main><h1>Not found</h1><p>Nothing here. The page you asked for is gone, `+
				`and the link that brought you here is out of date. Try the search, or go back to the home page `+
				`and browse the shop.</p></main></body></html>`)
		case "/product":
			_, _ = fmt.Fprint(w, layout+`<main><h1>Blue mug</h1><p>A mug, in blue, with a handle. Holds three hundred `+
				`millilitres, keeps a drink warm for an hour, and goes in the dishwasher.</p>`+
				`<a href="/product/spec">spec</a></main></body></html>`)
		default:
			_, _ = fmt.Fprint(w, layout+`<main>page</main></body></html>`)
		}
	}))
	t.Cleanup(srv.Close)

	crawlFetched(t, srv, 3)

	mu.Lock()
	defer mu.Unlock()
	require.Contains(t, fetched, "/product/spec",
		"the product page shares the error page's layout but is a page, so its links are followed")
}
