package files

import (
	"bytes"
	"context"
	"encoding/binary"
	"net/url"
	"strings"
	"unicode/utf16"

	"github.com/projectdiscovery/katana/pkg/navigation"
	"github.com/projectdiscovery/retryablehttp-go"
)

const (
	// maxDSStoreSize caps how much of a .DS_Store is read. Finder writes a few
	// KiB per folder, even one with thousands of files stays far below it.
	maxDSStoreSize = 4 << 20
	// maxDSStoreFetches bounds the folders whose .DS_Store is read per origin,
	// the root included: every folder of an exposed tree usually has one.
	maxDSStoreFetches = 64
	// maxDSStoreDepth is how many folders below the root are descended into.
	maxDSStoreDepth = 4
	// maxDSStorePathBytes bounds the paths built over one walk, as
	// maxGitIndexPathBytes does for a git index.
	maxDSStorePathBytes = 32 << 20
)

// dsStoreFolderRecords are the record types Finder writes only for a folder:
// its window, view and sort settings.
var dsStoreFolderRecords = map[string]struct{}{
	"bwsp": {}, "lsvp": {}, "lsvP": {}, "lsvo": {}, "lsvt": {}, "icvp": {}, "icvo": {},
	"fwi0": {}, "fwsw": {}, "fwvh": {}, "vstl": {}, "vSrn": {}, "glvp": {}, "dscl": {},
}

// dsStoreCrawler lists the files and folders named in the .DS_Store files a
// site serves by mistake. macOS Finder writes one into every folder it opens,
// and an upload of that folder carries it along with the names of everything
// in it, linked or not.
type dsStoreCrawler struct {
	httpclient  *retryablehttp.Client
	scope       ScopeValidator
	limit       *requestLimit
	maxBodySize int
}

// Visit reads /.DS_Store at the origin of URL, and the .DS_Store of every
// folder it names, and returns a request for every entry.
func (d *dsStoreCrawler) Visit(ctx context.Context, URL string) (navigationRequests []*navigation.Request, err error) {
	type folder struct {
		path  string
		depth int
	}
	queue := []folder{{path: "/"}}
	// each URL repeats its folder path, so a long folder name times many
	// entries would build far more than the stores hold
	pathBytes := 0
	for fetches := 0; len(queue) > 0 && fetches < maxDSStoreFetches; {
		current := queue[0]
		queue = queue[1:]
		var beforeFetch func(context.Context) error
		if fetches > 0 {
			// a folder the scope excludes must not be requested at all, and
			// fetchRootFile checks the scope only on redirects
			if !d.inScope(URL, current.path) {
				continue
			}
			limitURL := originURL(URL) + current.path
			beforeFetch = func(c context.Context) error {
				return d.limit.wait(c, limitURL)
			}
		}
		fetches++
		file, err := fetchRootFileWithLimit(ctx, d.httpclient, d.scope, URL, current.path+".DS_Store", sizeLimit(d.maxBodySize, maxDSStoreSize), beforeFetch)
		if err != nil {
			return navigationRequests, err
		}
		if file == nil {
			continue
		}
		for _, entry := range parseDSStore(file.body) {
			name := dsStoreName(entry.name)
			if name == "" {
				continue
			}
			pathBytes += len(current.path) + len(name)
			if pathBytes > maxDSStorePathBytes {
				return navigationRequests, nil
			}
			navigationRequests = append(navigationRequests, file.request(current.path+name, "dsstore"))
			if entry.folder && current.depth < maxDSStoreDepth {
				queue = append(queue, folder{path: current.path + name + "/", depth: current.depth + 1})
			}
		}
	}
	return navigationRequests, nil
}

func (d *dsStoreCrawler) inScope(URL, path string) bool {
	if d.scope == nil {
		return true
	}
	u, err := url.Parse(originURL(URL) + path)
	return err == nil && d.scope(u, rootHostname(URL))
}

// dsStoreName escapes a name from a .DS_Store for a URL path, or returns ""
// for one that is not a plain file name: "." is the folder itself, and a
// forged file could name a path out of the folder. Backslash is a valid macOS
// file name character and is escaped with the rest.
func dsStoreName(name string) string {
	if name == "" || name == "." || name == ".." || strings.ContainsAny(name, "/\x00") {
		return ""
	}
	return url.PathEscape(name)
}

type dsStoreEntry struct {
	name   string
	folder bool
}

// parseDSStore returns the names a .DS_Store holds records for, in the order
// first seen, or nil when data is not one. A name is marked as a folder when
// it has a record Finder writes only for folders, or has no extension: a
// folder whose view was never changed has neither kind of record, and a file
// without an extension taken for one costs a single missing .DS_Store. A
// leading dot marks a hidden name, not an extension, so hidden folders such
// as .git and .well-known are descended into too.
func parseDSStore(data []byte) []dsStoreEntry {
	r := dsStoreReader{data: data}
	root, ok := r.rootBlock()
	if !ok {
		return nil
	}
	dsdb, ok := r.block(root)
	if !ok || len(dsdb) < 4 {
		return nil
	}
	var entries []dsStoreEntry
	index := map[string]int{}
	r.walk(binary.BigEndian.Uint32(dsdb), 0, func(name, kind string) {
		i, seen := index[name]
		if !seen {
			i = len(entries)
			index[name] = i
			entries = append(entries, dsStoreEntry{name: name})
		}
		if _, ok := dsStoreFolderRecords[kind]; ok {
			entries[i].folder = true
		}
	})
	for i := range entries {
		if strings.LastIndexByte(entries[i].name, '.') <= 0 {
			entries[i].folder = true
		}
	}
	return entries
}

const (
	maxDSStoreBlocks  = 1 << 16
	maxDSStoreRecords = 1 << 16
	maxDSStoreLevels  = 32
	// maxDSStoreNameUnits bounds the UTF-16 units decoded over a whole file:
	// block numbers can alias the same bytes, so per-record bounds alone let
	// a small file decode the same long name many times.
	maxDSStoreNameUnits = maxDSStoreSize / 2
)

// dsStoreReader reads the buddy allocator file a .DS_Store is: a header, a
// table of block addresses, and a B-tree of records stored in those blocks.
// Every offset in it is relative to byte 4.
type dsStoreReader struct {
	data    []byte
	offsets []uint32
	visited map[uint32]struct{}
	records int
	units   int
}

func (r *dsStoreReader) at(offset, size uint64) ([]byte, bool) {
	start := offset + 4
	if start+size > uint64(len(r.data)) {
		return nil, false
	}
	return r.data[start : start+size], true
}

// rootBlock reads the header and the block table, and returns the block
// number of the DSDB B-tree.
func (r *dsStoreReader) rootBlock() (uint32, bool) {
	if len(r.data) < 36 || !bytes.Equal(r.data[:8], []byte{0, 0, 0, 1, 'B', 'u', 'd', '1'}) {
		return 0, false
	}
	offset := binary.BigEndian.Uint32(r.data[8:12])
	size := binary.BigEndian.Uint32(r.data[12:16])
	if offset != binary.BigEndian.Uint32(r.data[16:20]) {
		return 0, false
	}
	info, ok := r.at(uint64(offset), uint64(size))
	if !ok || len(info) < 8 {
		return 0, false
	}
	count := binary.BigEndian.Uint32(info)
	if count > maxDSStoreBlocks || uint64(len(info)) < 8+4*uint64(count) {
		return 0, false
	}
	for i := uint32(0); i < count; i++ {
		r.offsets = append(r.offsets, binary.BigEndian.Uint32(info[8+4*i:]))
	}
	// the table is padded to a multiple of 256 entries, then the directory
	// of named B-trees follows
	pos := 8 + 4*((uint64(count)+255)/256*256)
	if pos+4 > uint64(len(info)) {
		return 0, false
	}
	names := binary.BigEndian.Uint32(info[pos:])
	pos += 4
	for i := uint32(0); i < names && i < 256; i++ {
		if pos+1 > uint64(len(info)) {
			return 0, false
		}
		n := uint64(info[pos])
		if pos+1+n+4 > uint64(len(info)) {
			return 0, false
		}
		name := string(info[pos+1 : pos+1+n])
		block := binary.BigEndian.Uint32(info[pos+1+n:])
		if name == "DSDB" {
			return block, true
		}
		pos += 1 + n + 4
	}
	return 0, false
}

// block returns the bytes of block number n: its address holds the offset in
// the upper bits and the log2 of its size in the lower five.
func (r *dsStoreReader) block(n uint32) ([]byte, bool) {
	if uint64(n) >= uint64(len(r.offsets)) {
		return nil, false
	}
	address := r.offsets[n]
	return r.at(uint64(address&^0x1f), uint64(1)<<(address&0x1f))
}

// walk visits the records of the B-tree node in block n, in order. A node
// starts with the block of its last child, 0 in a leaf, and a record count;
// an inner node puts a child block before each record.
func (r *dsStoreReader) walk(n uint32, level int, visit func(name, kind string)) {
	if level > maxDSStoreLevels {
		return
	}
	if r.visited == nil {
		r.visited = map[uint32]struct{}{}
	}
	if _, seen := r.visited[n]; seen {
		return
	}
	r.visited[n] = struct{}{}
	node, ok := r.block(n)
	if !ok || len(node) < 8 {
		return
	}
	last := binary.BigEndian.Uint32(node)
	count := binary.BigEndian.Uint32(node[4:])
	pos := 8
	for i := uint32(0); i < count; i++ {
		if last != 0 {
			if pos+4 > len(node) {
				return
			}
			r.walk(binary.BigEndian.Uint32(node[pos:]), level+1, visit)
			pos += 4
		}
		name, kind, next, ok := r.readRecord(node, pos)
		if !ok || r.records >= maxDSStoreRecords {
			return
		}
		r.records++
		visit(name, kind)
		pos = next
	}
	if last != 0 {
		r.walk(last, level+1, visit)
	}
}

// readRecord reads the record at pos: a UTF-16 file name, a four
// character record type, and a typed value. It returns where the next record
// starts.
func (r *dsStoreReader) readRecord(node []byte, pos int) (name, kind string, next int, ok bool) {
	if pos+4 > len(node) {
		return "", "", 0, false
	}
	// lengths stay unsigned until bounded: on 32-bit targets a large one
	// would turn negative as an int and pass the checks
	length := uint64(binary.BigEndian.Uint32(node[pos:]))
	pos += 4
	if uint64(pos)+2*length+8 > uint64(len(node)) || r.units+int(length) > maxDSStoreNameUnits {
		return "", "", 0, false
	}
	chars := int(length)
	r.units += chars
	units := make([]uint16, chars)
	for i := range units {
		units[i] = binary.BigEndian.Uint16(node[pos+2*i:])
	}
	name = string(utf16.Decode(units))
	pos += 2 * chars
	kind = string(node[pos : pos+4])
	dataType := string(node[pos+4 : pos+8])
	pos += 8
	var size int
	switch dataType {
	case "bool":
		size = 1
	case "shor":
		size = 2
	case "long", "type":
		size = 4
	case "comp", "dutc":
		size = 8
	case "blob", "ustr":
		if pos+4 > len(node) {
			return "", "", 0, false
		}
		length := uint64(binary.BigEndian.Uint32(node[pos:]))
		if dataType == "ustr" {
			length *= 2
		}
		pos += 4
		if uint64(pos)+length > uint64(len(node)) {
			return "", "", 0, false
		}
		size = int(length)
	default:
		return "", "", 0, false
	}
	if pos+size > len(node) {
		return "", "", 0, false
	}
	return name, kind, pos + size, true
}
