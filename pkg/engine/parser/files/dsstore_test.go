package files

import (
	"bytes"
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"unicode/utf16"

	"github.com/projectdiscovery/retryablehttp-go"
	"github.com/stretchr/testify/require"
)

type dsRecord struct {
	name, kind string
}

// encode writes the record with a value of a type that fits its kind: a blob
// for the view settings, a ustr comment, and a long for anything else.
func (r dsRecord) encode() []byte {
	units := utf16.Encode([]rune(r.name))
	out := binary.BigEndian.AppendUint32(nil, uint32(len(units)))
	for _, u := range units {
		out = binary.BigEndian.AppendUint16(out, u)
	}
	out = append(out, r.kind...)
	switch r.kind {
	case "cmmt":
		out = append(out, "ustr"...)
		comment := utf16.Encode([]rune("note"))
		out = binary.BigEndian.AppendUint32(out, uint32(len(comment)))
		for _, u := range comment {
			out = binary.BigEndian.AppendUint16(out, u)
		}
	case "Iloc", "bwsp", "lsvp", "icvp":
		out = append(out, "blob"...)
		out = binary.BigEndian.AppendUint32(out, 16)
		out = append(out, make([]byte, 16)...)
	case "dscl":
		out = append(out, "bool"...)
		out = append(out, 1)
	case "shrt":
		out = append(out, "shor"...)
		out = binary.BigEndian.AppendUint16(out, 7)
	case "type":
		out = append(out, "type"...)
		out = binary.BigEndian.AppendUint32(out, 7)
	case "comp", "dutc":
		out = append(out, r.kind...)
		out = binary.BigEndian.AppendUint64(out, 7)
	default:
		out = append(out, "long"...)
		out = binary.BigEndian.AppendUint32(out, 7)
	}
	return out
}

// buildDSStore writes a .DS_Store in Finder's buddy allocator layout: a
// header, a block table with the DSDB directory, and a B-tree of records. With
// split, the records go into two leaves under one inner node, as Finder does
// once a folder has more records than a page holds.
func buildDSStore(split bool, records ...dsRecord) []byte {
	leaf := func(records []dsRecord) []byte {
		out := binary.BigEndian.AppendUint32(nil, 0)
		out = binary.BigEndian.AppendUint32(out, uint32(len(records)))
		for _, r := range records {
			out = append(out, r.encode()...)
		}
		return out
	}
	// block 0 is the table itself, 1 the DSDB header, then the nodes
	var nodes [][]byte
	if split && len(records) >= 3 {
		half := len(records) / 2
		left, middle, right := records[:half], records[half], records[half+1:]
		inner := binary.BigEndian.AppendUint32(nil, 4)
		inner = binary.BigEndian.AppendUint32(inner, 1)
		inner = binary.BigEndian.AppendUint32(inner, 3)
		inner = append(inner, middle.encode()...)
		nodes = [][]byte{inner, leaf(left), leaf(right)}
	} else {
		nodes = [][]byte{leaf(records)}
	}
	dsdb := binary.BigEndian.AppendUint32(nil, 2)
	dsdb = append(dsdb, make([]byte, 16)...)
	blocks := append([][]byte{nil, dsdb}, nodes...)

	// every block gets its own power of two slot at a 32 byte aligned offset
	addresses := make([]uint32, len(blocks))
	offset := uint32(2048)
	place := func(i int, size int) {
		shift := uint32(5)
		for 1<<shift < size {
			shift++
		}
		addresses[i] = offset | shift
		offset += 1 << shift
	}
	tableSize := 8 + 4*256 + 4 + 1 + 4 + 4
	place(0, tableSize)
	for i := 1; i < len(blocks); i++ {
		place(i, len(blocks[i]))
	}
	table := binary.BigEndian.AppendUint32(nil, uint32(len(blocks)))
	table = binary.BigEndian.AppendUint32(table, 0)
	for _, a := range addresses {
		table = binary.BigEndian.AppendUint32(table, a)
	}
	table = append(table, make([]byte, 4*(256-len(addresses)))...)
	table = binary.BigEndian.AppendUint32(table, 1)
	table = append(table, 4)
	table = append(table, "DSDB"...)
	table = binary.BigEndian.AppendUint32(table, 1)
	blocks[0] = table

	file := make([]byte, 4+offset)
	copy(file, []byte{0, 0, 0, 1, 'B', 'u', 'd', '1'})
	tableOffset := addresses[0] &^ 0x1f
	binary.BigEndian.PutUint32(file[8:], tableOffset)
	binary.BigEndian.PutUint32(file[12:], uint32(len(table)))
	binary.BigEndian.PutUint32(file[16:], tableOffset)
	for i, block := range blocks {
		copy(file[4+addresses[i]&^0x1f:], block)
	}
	return file
}

var dsStoreRecords = []dsRecord{
	{".", "icvp"},
	{"assets", "lsvp"},
	{"assets", "dscl"},
	{"backup.zip", "Iloc"},
	{"Makefile", "Iloc"},
	{"notes.txt", "cmmt"},
	{"résumé.pdf", "Iloc"},
}

func TestParseDSStore(t *testing.T) {
	want := []dsStoreEntry{
		{name: ".", folder: false},
		{name: "assets", folder: true},
		{name: "backup.zip"},
		{name: "Makefile", folder: true},
		{name: "notes.txt"},
		{name: "résumé.pdf"},
	}
	// "." has a folder record, and is the folder itself; no extension makes
	// "Makefile" a folder candidate, which costs one missing .DS_Store
	want[0].folder = true

	t.Run("a single leaf", func(t *testing.T) {
		require.Equal(t, want, parseDSStore(buildDSStore(false, dsStoreRecords...)))
	})
	t.Run("an inner node over two leaves", func(t *testing.T) {
		require.Equal(t, want, parseDSStore(buildDSStore(true, dsStoreRecords...)))
	})
	t.Run("not a .DS_Store", func(t *testing.T) {
		require.Nil(t, parseDSStore([]byte("<html>soft 404</html>")))
		require.Nil(t, parseDSStore(nil))
	})
}

func TestParseDSStoreSurvivesDamagedFiles(t *testing.T) {
	file := buildDSStore(true, dsStoreRecords...)
	for n := range file {
		require.NotPanics(t, func() { parseDSStore(file[:n]) }, "cut at %d bytes", n)
	}
	for i := range file {
		damaged := append([]byte(nil), file...)
		damaged[i] ^= 0xff
		require.NotPanics(t, func() { parseDSStore(damaged) }, "byte %d flipped", i)
	}

	// an inner node that names itself as its child must not loop
	r := dsStoreReader{data: file}
	root, ok := r.rootBlock()
	require.True(t, ok)
	dsdb, _ := r.block(root)
	inner, _ := r.block(binary.BigEndian.Uint32(dsdb))
	binary.BigEndian.PutUint32(inner, binary.BigEndian.Uint32(dsdb))
	binary.BigEndian.PutUint32(inner[8:], binary.BigEndian.Uint32(dsdb))
	require.NotPanics(t, func() { parseDSStore(file) })
}

func TestDSStoreName(t *testing.T) {
	require.Equal(t, "old%20site", dsStoreName("old site"))
	require.Equal(t, "r%C3%A9sum%C3%A9.pdf", dsStoreName("résumé.pdf"))
	require.Equal(t, "a%5Cb", dsStoreName(`a\b`), "backslash is valid in a macOS file name")
	for _, name := range []string{"", ".", "..", "a/b", "a\x00b"} {
		require.Empty(t, dsStoreName(name), "%q", name)
	}
}

func TestParseDSStoreHiddenNames(t *testing.T) {
	entries := parseDSStore(buildDSStore(false,
		dsRecord{".git", "Iloc"},
		dsRecord{".well-known", "Iloc"},
		dsRecord{".env.local", "Iloc"},
		dsRecord{".config", "lsvp"},
	))
	require.Equal(t, []dsStoreEntry{
		{name: ".git", folder: true},
		{name: ".well-known", folder: true},
		{name: ".env.local"},
		{name: ".config", folder: true},
	}, entries, "a leading dot does not make a name a file, and does not hide an extension")
}

func TestParseDSStoreRecordTypes(t *testing.T) {
	entries := parseDSStore(buildDSStore(false,
		dsRecord{"short.txt", "shrt"},
		dsRecord{"long.txt", "long"},
		dsRecord{"type.txt", "type"},
		dsRecord{"comp.txt", "comp"},
		dsRecord{"dutc.txt", "dutc"},
		dsRecord{"last.txt", "Iloc"},
	))
	require.Equal(t, []dsStoreEntry{
		{name: "short.txt"},
		{name: "long.txt"},
		{name: "type.txt"},
		{name: "comp.txt"},
		{name: "dutc.txt"},
		{name: "last.txt"},
	}, entries)
}

func TestDSStoreCrawlerVisit(t *testing.T) {
	files := map[string][]byte{
		"/.DS_Store": buildDSStore(false,
			dsRecord{".", "icvp"},
			dsRecord{"admin", "bwsp"},
			dsRecord{"db.sql.bak", "Iloc"},
			dsRecord{"../etc", "lsvp"},
		),
		"/admin/.DS_Store": buildDSStore(false, dsRecord{"export.php", "Iloc"}),
	}
	var mu sync.Mutex
	var fetched []string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		fetched = append(fetched, r.URL.Path)
		mu.Unlock()
		if body, ok := files[r.URL.Path]; ok {
			_, _ = w.Write(body)
			return
		}
		http.NotFound(w, r)
	}))
	defer server.Close()

	var limited []string
	crawler := &dsStoreCrawler{
		httpclient: retryablehttp.NewClient(retryablehttp.DefaultOptionsSingle),
		limit: &requestLimit{fn: func(_ context.Context, u *url.URL) error {
			limited = append(limited, u.Path)
			return nil
		}},
	}
	navigationRequests, err := crawler.Visit(context.Background(), server.URL+"/app/?a=1")
	require.NoError(t, err)

	var got []string
	for _, req := range navigationRequests {
		got = append(got, strings.TrimPrefix(req.URL, server.URL))
		require.Equal(t, "file", req.Tag)
		require.Equal(t, "dsstore", req.Attribute)
	}
	require.Equal(t, []string{"/admin", "/db.sql.bak", "/admin/export.php"}, got)
	require.Equal(t, []string{"/.DS_Store", "/admin/.DS_Store"}, fetched, "a file with an extension is not taken for a folder")
	// every known-file request goes through the request limiter, the first one
	// included: a resumed crawl or a second seed on the host is paced too
	require.Equal(t, []string{"/.DS_Store", "/admin/.DS_Store"}, limited, "every known-file fetch goes through the request limiter")
}

func TestDSStoreCrawlerStopsAtMaxDepth(t *testing.T) {
	// every folder names a subfolder, as a server that answers any path with
	// the same .DS_Store does
	nested := buildDSStore(false, dsRecord{"deeper", "bwsp"})
	var mu sync.Mutex
	fetches := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		fetches++
		mu.Unlock()
		_, _ = w.Write(nested)
	}))
	defer server.Close()

	crawler := &dsStoreCrawler{httpclient: retryablehttp.NewClient(retryablehttp.DefaultOptionsSingle), limit: &requestLimit{}}
	navigationRequests, err := crawler.Visit(context.Background(), server.URL)
	require.NoError(t, err)
	require.Equal(t, maxDSStoreDepth+1, fetches)
	require.Len(t, navigationRequests, maxDSStoreDepth+1)
}

func TestKnownFilesAllReadsDSStore(t *testing.T) {
	store := buildDSStore(false, dsRecord{"backup.tar.gz", "Iloc"})
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/.DS_Store" {
			_, _ = w.Write(store)
			return
		}
		http.NotFound(w, r)
	}))
	defer server.Close()

	knownFiles := New(retryablehttp.NewClient(retryablehttp.DefaultOptionsSingle), "all")
	navigationRequests, _ := knownFiles.RequestWithContext(context.Background(), server.URL)
	var got []string
	for _, req := range navigationRequests {
		got = append(got, req.URL)
	}
	require.Equal(t, []string{server.URL + "/backup.tar.gz"}, got)
}

func TestDSStoreCrawlerSkipsFoldersOutOfScope(t *testing.T) {
	root := buildDSStore(false, dsRecord{"admin", "bwsp"}, dsRecord{"public", "bwsp"})
	var mu sync.Mutex
	var fetched []string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		fetched = append(fetched, r.URL.Path)
		mu.Unlock()
		if r.URL.Path == "/.DS_Store" {
			_, _ = w.Write(root)
			return
		}
		http.NotFound(w, r)
	}))
	defer server.Close()

	crawler := &dsStoreCrawler{
		httpclient: retryablehttp.NewClient(retryablehttp.DefaultOptionsSingle),
		scope: func(u *url.URL, _ string) bool {
			return !strings.HasPrefix(u.Path, "/admin")
		},
		limit: &requestLimit{},
	}
	_, err := crawler.Visit(context.Background(), server.URL)
	require.NoError(t, err)
	require.Equal(t, []string{"/.DS_Store", "/public/.DS_Store"}, fetched)
}

func TestDSStoreRecordLengthsStayBounded(t *testing.T) {
	record := dsRecord{"ab", "Iloc"}.encode()

	r := dsStoreReader{units: maxDSStoreNameUnits - 1}
	_, _, _, ok := r.readRecord(record, 0)
	require.False(t, ok, "a name past the decode budget of the whole file is rejected")

	r = dsStoreReader{}
	name, _, _, ok := r.readRecord(record, 0)
	require.True(t, ok)
	require.Equal(t, "ab", name)

	huge := binary.BigEndian.AppendUint32(nil, 0xffffffff)
	huge = append(huge, make([]byte, 16)...)
	_, _, _, ok = r.readRecord(huge, 0)
	require.False(t, ok, "a name length that overflows int on 32-bit targets is rejected")

	blob := binary.BigEndian.AppendUint32(nil, 0)
	blob = append(blob, "Ilocblob"...)
	blob = binary.BigEndian.AppendUint32(blob, 0x80000000)
	_, _, _, ok = r.readRecord(blob, 0)
	require.False(t, ok)
}

func TestDSStoreCrawlerSkippedFoldersKeepTheBudget(t *testing.T) {
	var records []dsRecord
	for i := 0; i < maxDSStoreFetches; i++ {
		records = append(records, dsRecord{fmt.Sprintf("admin%02d", i), "bwsp"})
	}
	records = append(records, dsRecord{"public", "bwsp"})
	root := buildDSStore(true, records...)
	var mu sync.Mutex
	var fetched []string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		fetched = append(fetched, r.URL.Path)
		mu.Unlock()
		if r.URL.Path == "/.DS_Store" {
			_, _ = w.Write(root)
			return
		}
		http.NotFound(w, r)
	}))
	defer server.Close()

	crawler := &dsStoreCrawler{
		httpclient: retryablehttp.NewClient(retryablehttp.DefaultOptionsSingle),
		scope:      func(u *url.URL, _ string) bool { return !strings.HasPrefix(u.Path, "/admin") },
		limit:      &requestLimit{},
	}
	_, err := crawler.Visit(context.Background(), server.URL)
	require.NoError(t, err)
	require.Equal(t, []string{"/.DS_Store", "/public/.DS_Store"}, fetched, "folders the scope excludes are not counted as fetches")
}

func TestDSStoreCrawlerBoundsPathBytes(t *testing.T) {
	long := strings.Repeat("a", 100_000)
	root := buildDSStore(false, dsRecord{long, "bwsp"})
	var records []dsRecord
	for i := 0; i < 1000; i++ {
		records = append(records, dsRecord{fmt.Sprintf("f%04d.txt", i), "Iloc"})
	}
	sub := buildDSStore(true, records...)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/.DS_Store":
			_, _ = w.Write(root)
		case "/" + long + "/.DS_Store":
			_, _ = w.Write(sub)
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()

	crawler := &dsStoreCrawler{httpclient: retryablehttp.NewClient(retryablehttp.DefaultOptionsSingle), limit: &requestLimit{}}
	navigationRequests, err := crawler.Visit(context.Background(), server.URL)
	require.NoError(t, err)
	require.Greater(t, len(navigationRequests), 100, "the store under the long folder is read")
	require.Less(t, len(navigationRequests), 1001, "the walk stops once its paths pass the byte budget")
}

type dsStoreRoundTrip func(*http.Request) (*http.Response, error)

func (f dsStoreRoundTrip) RoundTrip(req *http.Request) (*http.Response, error) {
	return f(req)
}

// newDSStoreTestClient answers requests from files without binding a port, so
// the crawler tests can run in a sandbox with no local network.
func newDSStoreTestClient(files map[string][]byte, fetched *[]string) *retryablehttp.Client {
	opts := retryablehttp.DefaultOptionsSingle
	opts.WrapTransport = func(http.RoundTripper) http.RoundTripper {
		return dsStoreRoundTrip(func(req *http.Request) (*http.Response, error) {
			if fetched != nil {
				*fetched = append(*fetched, req.URL.Path)
			}
			body, ok := files[req.URL.Path]
			status := http.StatusOK
			if !ok {
				body = []byte("not found")
				status = http.StatusNotFound
			}
			return &http.Response{
				StatusCode:    status,
				Status:        http.StatusText(status),
				Header:        make(http.Header),
				Body:          io.NopCloser(bytes.NewReader(body)),
				ContentLength: int64(len(body)),
				Request:       req,
			}, nil
		})
	}
	return retryablehttp.NewClient(opts)
}

func TestDSStoreCrawlerDescendsIntoHiddenFolders(t *testing.T) {
	files := map[string][]byte{
		"/.DS_Store": buildDSStore(false,
			dsRecord{".git", "Iloc"},
			dsRecord{".well-known", "Iloc"},
		),
		"/.git/.DS_Store":        buildDSStore(false, dsRecord{"config.txt", "Iloc"}),
		"/.well-known/.DS_Store": buildDSStore(false, dsRecord{"security.txt", "Iloc"}),
	}
	var fetched []string
	crawler := &dsStoreCrawler{
		httpclient: newDSStoreTestClient(files, &fetched),
		limit:      &requestLimit{},
	}
	navigationRequests, err := crawler.Visit(context.Background(), "http://example.com")
	require.NoError(t, err)
	var got []string
	for _, req := range navigationRequests {
		got = append(got, req.URL)
	}
	require.Equal(t, []string{
		"http://example.com/.git",
		"http://example.com/.well-known",
		"http://example.com/.git/config.txt",
		"http://example.com/.well-known/security.txt",
	}, got)
	require.Equal(t, []string{"/.DS_Store", "/.git/.DS_Store", "/.well-known/.DS_Store"}, fetched)
}
