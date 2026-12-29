//go:build !(386 || windows)

package utils

import (
	"net/url"
	"regexp"
	"strings"

	"github.com/projectdiscovery/jsluice"
)

var (
	// CommonJSLibraryFileRegex is a regex to match common js library files.
	CommonJSLibraryFileRegex         = `(?i)(?:^|[/._-])(?:amplify|quantserve|slideshow|jquery|modernizr|polyfill|vendor|modules|gtm|underscore?|tween|retina|selectivizr|cufon|angular|swf|sha1|freestyle|bootstrap|d3|backbone|videojs|google[-_]analytics|material|redux|knockout|datepicker|datetimepicker|ember|react|ng|fusion|analytics|libs?|vendors?|node[-_]modules|lodash|moment|chart|highcharts|raphael|prototype|mootools|dojo|ext|yui|web[-_]?components|polymer|vue|svelte|next|nuxt|gatsby|express|koa|hapi|socket[-_.]?io|axios|superagent|request|bluebird|rxjs|ramda|immutable|flux|redux[-_]saga|mobx|relay|apollo|graphql|three|phaser|pixi|babylon|cannon|hammer|howler|gsap|velocity|mo[-_.]?js|popper|shepherd|prism|highlight|markdown[-_]?it|codemirror|ace[-_]?editor|tinymce|ckeditor|quill|simplemde|monaco[-_]?editor|pdf[-_.]?js|jspdf|fabric|paper|konva|p5|processing|matter[-_.]?js|box2d|planck|chart[-_.]?js|plotly|echarts|d3[-_.]?force|sigma|c3|nvd3|amcharts|vis[-_.]?js|dagre[-_.]?d3|cytoscape|leaflet|openlayers|ol3|mapbox|cesium|turf|moment[-_.]?timezone|luxon|dayjs|date[-_.]?fns|date[-_.]?io|flatpickr|pikaday|fullcalendar|draggable|interact|sortable|dragula|dropzone|filepond|uppy|fine[-_.]?uploader|plyr|mediaelement|flowplayer|jwplayer|video[-_.]?js|mediaelement[-_.]?js|dash[-_.]?js|hls[-_.]?js|videojs|wavesurfer|soundmanager|amplitude|pizzicato|tone|adroll|doubleclick|facebook-pixel|ga-audiences|googlesyndication|adsbygoogle|gpt|amazon-adsystem|criteo|taboola|outbrain|bidswitch|bidswitch\.net|spotxchange|yahoo|media\.net|contextweb|openx|pubmatic|rubiconproject|indexexchange|appnexus|liveintent|triplelift|verizonmedia|synacor|sonobi|yieldmo|gumgum|smartadserver|mopub|pubnative|inmobi|chartboost|tapjoy|admob|unityads|vungle|flurry|matomy|altitude|dataxu|thetradedesk|exponential|zypmedia|quantcast|mediamath|bidswitch|mgid|revcontent|powerlinks|rhythmone|airpush|smaato|adcolony|mopub|leadbolt|mobfox|nativo|revjet|smartyads|avocarrot|epom|imobile|supersonicads|loopme|applovin|pandora|mytarget|bidvertiser|chitika|popads|propellerads|buysellads|adhit|hilltopads|plugrush|popcash|popunder|revenuehits|trafficjunky|trafficfactory|zero-|smartoasis)(?:[-._][\w\d]*)*\.js$`
	commonJSLibraryFileRegexCompiled = regexp.MustCompile(CommonJSLibraryFileRegex)
)

// IsPathCommonJSLibraryFile checks if a given path is a common js library file.
func IsPathCommonJSLibraryFile(path string) bool {
	return commonJSLibraryFileRegexCompiled.MatchString(path)
}

type JSLuiceEndpoint struct {
	Endpoint string
	Type     string
}

// ExtractJsluiceEndpoints extracts jsluice endpoints from a given string.
//
// We use tomnomnom and bishopfox's jsluice to extract endpoints from javascript
// files.
//
// We apply several optimizations before running jsluice:
//   - We skip common js library files.
//   - We skip lines that are too long and contain a lot of characters.
func ExtractJsluiceEndpoints(data string) []JSLuiceEndpoint {
	analyzer := jsluice.NewAnalyzer([]byte(data))

	// TODO: add new user url matchers
	// analyzer.AddURLMatcher(matcher)

	var endpoints []JSLuiceEndpoint
	foundURLs := analyzer.GetURLs()
	// several matchers report the same URL for one call - a fetch("/x") is
	// read by the fetch matcher and again as a string literal - so the same
	// endpoint is kept once per matcher type
	seen := make(map[string]struct{}, len(foundURLs))

	for _, found := range foundURLs {
		found := found
		endpoint, ok := resolvableJsluiceEndpoint(found.URL)
		if !ok {
			continue
		}
		key := found.Type + "\x00" + endpoint
		if _, dup := seen[key]; dup {
			continue
		}
		seen[key] = struct{}{}
		endpoints = append(endpoints, JSLuiceEndpoint{
			Endpoint: endpoint,
			Type:     found.Type,
		})
	}
	return endpoints
}

// carriesPlaceholder reports whether value holds the marker jsluice leaves for
// an expression, as a token of its own. A name that merely begins with the
// marker is a name the page really has: "/api/items/EXPR" carries it, and
// "/api/EXPRESS/rates" does not, so a URL of the second kind is crawled as the
// script wrote it.
func carriesPlaceholder(value string) bool {
	marker := jsluice.ExpressionPlaceholder
	for offset := 0; offset <= len(value)-len(marker); {
		index := strings.Index(value[offset:], marker)
		if index < 0 {
			return false
		}
		start := offset + index
		end := start + len(marker)
		if (start == 0 || !isNameByte(value[start-1])) && (end == len(value) || !isNameByte(value[end])) {
			return true
		}
		offset = end
	}
	return false
}

// isNameByte reports whether b can be part of a path segment, a parameter name
// or a value, which makes the marker that ends before it part of a longer name.
func isNameByte(b byte) bool {
	switch {
	case b >= 'a' && b <= 'z', b >= 'A' && b <= 'Z', b >= '0' && b <= '9':
		return true
	}
	return b == '_' || b == '-'
}

// resolvableJsluiceEndpoint turns an endpoint jsluice reported into one a page
// can serve, and reports false when nothing of the kind is left.
//
// The placeholder is not a path segment any target has: a crawl that queued
// "/api/items/EXPR" asked for a URL no page ever names, and the request and its
// row in the output were noise. What the page does name is the part before the
// placeholder, so a path keeps the segments ahead of the one carrying it and a
// query or fragment keeps the parameters that do not carry it.
func resolvableJsluiceEndpoint(endpoint string) (string, bool) {
	if !carriesPlaceholder(endpoint) {
		return endpoint, true
	}
	parsed, err := url.Parse(endpoint)
	if err != nil {
		return "", false
	}
	// a placeholder in the authority names a host no target has, and nothing of
	// the URL survives trimming it: fetch("https://" + host + ".example.com/api/x")
	// reports https://EXPR.example.com/api/x, which is not a page to crawl
	if carriesPlaceholder(parsed.Host) || (parsed.User != nil && carriesPlaceholder(parsed.User.String())) {
		return "", false
	}

	// the path keeps the segments before the one the placeholder sits in
	trimmed := false
	kept := make([]string, 0, 4)
	for _, segment := range strings.Split(parsed.Path, "/") {
		if carriesPlaceholder(segment) {
			trimmed = true
			break
		}
		kept = append(kept, segment)
	}
	path := strings.Join(kept, "/")
	if trimmed {
		if path == "" {
			// a placeholder at the root of the path names no page of its own
			return "", false
		}
		if !strings.HasSuffix(path, "/") {
			// the last kept segment is a directory of the placeholder's path
			path += "/"
		}
		parsed.Path = path
		// the escaped form described the old path, so it is rebuilt from the
		// one kept; an untouched path keeps it, since a %2F inside a segment
		// is not a separator
		parsed.RawPath = ""
	}

	if parsed.RawQuery != "" {
		parameters := make([]string, 0, 4)
		for _, parameter := range strings.Split(parsed.RawQuery, "&") {
			if carriesPlaceholder(parameter) {
				continue
			}
			parameters = append(parameters, parameter)
		}
		parsed.RawQuery = strings.Join(parameters, "&")
	}
	if carriesPlaceholder(parsed.Fragment) {
		parsed.Fragment = ""
	}
	return parsed.String(), true
}
