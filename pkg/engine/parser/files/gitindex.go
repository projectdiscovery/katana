package files

import (
	"bytes"
	"context"
	"encoding/binary"
	"io"
	"net/http"
	"net/url"
	"strings"

	"github.com/projectdiscovery/gologger"
	"github.com/projectdiscovery/katana/pkg/navigation"
	"github.com/projectdiscovery/katana/pkg/utils"
	"github.com/projectdiscovery/retryablehttp-go"
	"github.com/projectdiscovery/utils/errkit"
)

// maxGitIndexSize caps how much of a .git/index is read. An index of tens of
// thousands of files stays well below it; a smaller -max-response-size
// tightens it.
const maxGitIndexSize = 16 << 20

// gitIndexCrawler lists the files tracked in a .git directory that the site
// serves by mistake. Its index names every file of the work tree, including
// ones no page links to.
type gitIndexCrawler struct {
	httpclient  *retryablehttp.Client
	scope       ScopeValidator
	maxBodySize int
}

// Visit fetches /.git/index from the origin of URL and returns a request for
// every path it tracks.
func (g *gitIndexCrawler) Visit(ctx context.Context, URL string) (navigationRequests []*navigation.Request, err error) {
	URL = originURL(URL)
	if g.scope != nil {
		root := rootHostname(URL)
		ctx = context.WithValue(ctx, redirectScopeKey{}, func(u *url.URL) bool {
			return g.scope(u, root)
		})
	}
	req, err := retryablehttp.NewRequestWithContext(ctx, http.MethodGet, URL+"/.git/index", nil)
	if err != nil {
		return nil, errkit.Wrap(err, "gitindexcrawler: could not create request")
	}
	req.Header.Set("User-Agent", utils.WebUserAgent())

	resp, err := g.httpclient.Do(req)
	if err != nil {
		if ctxErr := ctx.Err(); ctxErr != nil {
			return nil, ctxErr
		}
		gologger.Debug().Msgf("gitindexcrawler: could not fetch %s: %v", URL+"/.git/index", err)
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
	body, err := io.ReadAll(io.LimitReader(resp.Body, int64(g.sizeLimit())))
	if err != nil {
		return nil, errkit.Wrap(err, "gitindexcrawler: could not read response")
	}

	navResp := &navigation.Response{
		Depth:      2,
		Resp:       resp,
		StatusCode: resp.StatusCode,
		Headers:    utils.FlattenHeaders(resp.Header),
	}
	for _, path := range parseGitIndex(body) {
		if path = gitIndexPath(path); path != "" {
			navigationRequests = append(navigationRequests, navigation.NewNavigationRequestURLFromResponse(path, resp.Request.URL.String(), "file", "gitindex", navResp))
		}
	}
	return navigationRequests, nil
}

func (g *gitIndexCrawler) sizeLimit() int {
	if g.maxBodySize > 0 && g.maxBodySize < maxGitIndexSize {
		return g.maxBodySize
	}
	return maxGitIndexSize
}

// gitIndexPath turns a path from the index into an absolute URL path, or ""
// when it has an empty, "." or ".." segment. Git never writes those, so they
// come from a forged index: "/host/x" would become the network path
// "//host/x" and leave the site.
func gitIndexPath(path string) string {
	segments := strings.Split(path, "/")
	for i, segment := range segments {
		if segment == "" || segment == "." || segment == ".." {
			return ""
		}
		segments[i] = url.PathEscape(segment)
	}
	return "/" + strings.Join(segments, "/")
}

// parseGitIndex returns the paths listed in a git index file (versions 2 to
// 4, see gitformat-index(5)), or nil when data is not one. An index that was
// cut short yields the entries read in full.
func parseGitIndex(data []byte) []string {
	if len(data) < 12 || !bytes.HasPrefix(data, []byte("DIRC")) {
		return nil
	}
	version := binary.BigEndian.Uint32(data[4:8])
	if version < 2 || version > 4 {
		return nil
	}
	count := binary.BigEndian.Uint32(data[8:12])

	const (
		statAndHashSize      = 60
		extendedFlag         = 0x4000
		maxGitIndexPathLen   = 4096
		maxGitIndexPathBytes = 32 << 20
	)
	var paths []string
	totalBytes := 0
	previous := ""
	offset := 12
	for i := uint32(0); i < count; i++ {
		start := offset
		offset += statAndHashSize + 2
		if offset > len(data) {
			break
		}
		flags := binary.BigEndian.Uint16(data[offset-2 : offset])
		if flags&extendedFlag != 0 {
			offset += 2
		}
		prefix := ""
		if version == 4 {
			// v4 stores how much of the previous path to drop, then the rest
			strip, n := gitVarint(data[min(offset, len(data)):])
			if n == 0 || strip > uint64(len(previous)) {
				break
			}
			prefix = previous[:len(previous)-int(strip)]
			offset += n
		}
		if offset > len(data) {
			break
		}
		end := bytes.IndexByte(data[offset:], 0)
		if end < 0 {
			break
		}
		if len(prefix)+end > maxGitIndexPathLen {
			break
		}
		path := prefix + string(data[offset:offset+end])
		if nameLen := int(flags & 0xFFF); nameLen < 0xFFF && nameLen != len(path) {
			break
		}
		offset += end + 1
		if version != 4 {
			// v2 and v3 pad each entry with NULs to a multiple of 8 bytes
			offset = start + (offset-start+7)&^7
			if offset > len(data) {
				break
			}
		}
		// a file in a merge conflict has one entry per stage
		if path != previous {
			totalBytes += len(path)
			if totalBytes > maxGitIndexPathBytes {
				break
			}
			paths = append(paths, path)
		}
		previous = path
	}
	return paths
}

// gitVarint decodes git's offset varint, which unlike LEB128 adds one per
// continuation byte. It returns the value and the bytes read, or 0 bytes when
// data ends first.
func gitVarint(data []byte) (uint64, int) {
	var value uint64
	for i, b := range data {
		if i > 0 {
			value++
		}
		value = value<<7 | uint64(b&127)
		if b&128 == 0 {
			return value, i + 1
		}
		if i == 9 {
			break
		}
	}
	return 0, 0
}
