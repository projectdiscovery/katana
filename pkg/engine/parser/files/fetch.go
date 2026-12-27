package files

import (
	"context"
	"net/http"
	"net/url"

	"github.com/projectdiscovery/gologger"
	"github.com/projectdiscovery/katana/pkg/navigation"
	"github.com/projectdiscovery/katana/pkg/utils"
	"github.com/projectdiscovery/retryablehttp-go"
)

// rootFile is a known file read from the root of an origin.
type rootFile struct {
	resp *http.Response
	body []byte
}

// fetchRootFile reads path from the origin of URL, following redirects only
// within the crawl scope, and reads at most limit bytes of it. A missing file
// or a failed request returns nil without an error: most sites have neither a
// .git directory nor every well-known file, and one of them failing must not
// stop the others. Only a done context is an error.
func fetchRootFile(ctx context.Context, client *retryablehttp.Client, scope ScopeValidator, hooks *requestHooks, requestLimit *requestLimit, cache *bodyCache, URL, path string, limit int) (*rootFile, error) {
	URL = originURL(URL)
	if scope != nil {
		root := rootHostname(URL)
		ctx = context.WithValue(ctx, redirectScopeKey{}, func(u *url.URL) bool {
			return scope(u, root)
		})
	}
	// the cache takes the crawl's request limits itself, and only when it has to
	// fetch: a known file that an earlier seed of the same origin already read
	// costs the host nothing
	file, err := cache.fetch(ctx, client, hooks, requestLimit, URL+path, limit)
	if err != nil {
		if ctxErr := ctx.Err(); ctxErr != nil {
			return nil, ctxErr
		}
		gologger.Debug().Msgf("could not fetch %s: %v", URL+path, err)
		if file == nil {
			return nil, nil
		}
	}
	// a file the cache already had comes back without an error, so the cancel
	// is checked here as well: a crawl that ended does not start a new read
	if ctxErr := ctx.Err(); ctxErr != nil {
		return nil, ctxErr
	}
	if file == nil || !file.ok() {
		return nil, nil
	}
	return &rootFile{resp: file.response(), body: file.body}, nil
}

// request returns a crawl request for endpoint, found in the file and resolved
// against its URL.
func (f *rootFile) request(endpoint, attribute string) *navigation.Request {
	navResp := &navigation.Response{
		Depth:      2,
		Resp:       f.resp,
		StatusCode: f.resp.StatusCode,
		Headers:    utils.FlattenHeaders(f.resp.Header),
	}
	return navigation.NewNavigationRequestURLFromResponse(endpoint, f.resp.Request.URL.String(), "file", attribute, navResp)
}

// sizeLimit is ceiling, or a smaller -max-response-size.
func sizeLimit(maxBodySize, ceiling int) int {
	if maxBodySize > 0 && maxBodySize < ceiling {
		return maxBodySize
	}
	return ceiling
}
