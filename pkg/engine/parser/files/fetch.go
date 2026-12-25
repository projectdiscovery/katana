package files

import (
	"context"
	"errors"
	"io"
	"net/http"

	"github.com/projectdiscovery/gologger"
	"github.com/projectdiscovery/katana/pkg/navigation"
	"github.com/projectdiscovery/katana/pkg/utils"
	"github.com/projectdiscovery/retryablehttp-go"
	"github.com/projectdiscovery/utils/errkit"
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
func fetchRootFile(ctx context.Context, client *retryablehttp.Client, scope ScopeValidator, URL, path string, limit int) (*rootFile, error) {
	return fetchRootFileWithLimit(ctx, client, scope, URL, path, limit, nil)
}

func fetchRootFileWithLimit(ctx context.Context, client *retryablehttp.Client, scope ScopeValidator, URL, path string, limit int, beforeFetch func(context.Context) error) (*rootFile, error) {
	URL = originURL(URL)
	if scope != nil {
		root := rootHostname(URL)
		ctx = withRedirectScope(ctx, scope, root)
	}
	req, err := retryablehttp.NewRequestWithContext(ctx, http.MethodGet, URL+path, nil)
	if err != nil {
		return nil, errkit.Wrap(err, "could not create request")
	}
	req.Header.Set("User-Agent", utils.WebUserAgent())

	resp, err := cachedDo(ctx, client, req, int64(limit), true, beforeFetch)
	if err != nil {
		var bfe beforeFetchError
		if errors.As(err, &bfe) {
			return nil, bfe.err
		}
		if ctxErr := ctx.Err(); ctxErr != nil {
			return nil, ctxErr
		}
		gologger.Debug().Msgf("could not fetch %s: %v", URL+path, err)
		return nil, nil
	}
	defer func() {
		if err := resp.Body.Close(); err != nil {
			gologger.Error().Msgf("Error closing response body: %v\n", err)
		}
	}()
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		return nil, nil
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, int64(limit)))
	if err != nil {
		return nil, errkit.Wrap(err, "could not read response")
	}
	return &rootFile{resp: resp, body: body}, nil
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
