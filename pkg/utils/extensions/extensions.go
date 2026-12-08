package extensions

import (
	"path"
	"strings"

	"github.com/projectdiscovery/gologger"
	urlutil "github.com/projectdiscovery/utils/url"
)

// defaultDenylist is the default list of extensions to be denied
var defaultExtFilter = []string{".3g2", ".3gp", ".7z", ".apk", ".arj", ".avi", ".axd", ".bmp", ".csv", ".deb", ".dll", ".doc", ".drv", ".eot", ".exe", ".flv", ".gif", ".gifv", ".gz", ".h264", ".ico", ".iso", ".jar", ".jpeg", ".jpg", ".lock", ".m4a", ".m4v", ".map", ".mkv", ".mov", ".mp3", ".mp4", ".mpeg", ".mpg", ".msi", ".ogg", ".ogm", ".ogv", ".otf", ".pdf", ".pkg", ".png", ".ppt", ".psd", ".rar", ".rm", ".rpm", ".svg", ".swf", ".sys", ".tar.gz", ".tar", ".tif", ".tiff", ".ttf", ".txt", ".vob", ".wav", ".webm", ".webp", ".wmv", ".woff", ".woff2", ".xcf", ".xls", ".xlsx", ".zip"}

// Validator is a validator for file extension
type Validator struct {
	extensionsMatch  map[string]struct{}
	extensionsFilter map[string]struct{}
}

// NewValidator creates a new extension validator instance
func NewValidator(extensionsMatch, extensionsFilter []string, noDefaultExtFilter bool) *Validator {
	validator := &Validator{
		extensionsMatch:  make(map[string]struct{}),
		extensionsFilter: make(map[string]struct{}),
	}

	for _, extension := range extensionsMatch {
		validator.extensionsMatch[normalizeExtension(extension)] = struct{}{}
	}
	if !noDefaultExtFilter {
		for _, item := range defaultExtFilter {
			validator.extensionsFilter[normalizeExtension(item)] = struct{}{}
		}
	}
	for _, extension := range extensionsFilter {
		validator.extensionsFilter[normalizeExtension(extension)] = struct{}{}
	}
	return validator
}

// ValidatePath returns true if an extension is allowed by the validator
func (e *Validator) ValidatePath(item string) bool {
	u, err := urlutil.Parse(item)
	if err != nil {
		gologger.Warning().Msgf("validatepath: failed to parse url %v got %v", item, err)
		return false
	}
	var name string
	switch {
	case u.Path != "":
		name = u.Path
	case u.Scheme != "":
		// a URL without a path, such as https://example.com or
		// https://example.com?f=a.php, has no extension: the host and
		// the query are not part of the path
	default:
		name = item
	}
	extensions := candidateExtensions(name)
	if len(e.extensionsMatch) > 0 {
		for _, extension := range extensions {
			if _, ok := e.extensionsMatch[extension]; ok {
				return true
			}
		}
		return false
	}

	for _, extension := range extensions {
		if _, ok := e.extensionsFilter[extension]; ok {
			return false
		}
	}
	return true
}

// candidateExtensions returns the extensions of a path to test against the
// configured ones: the last one (.gz) and, for a name with several dots, each
// longer suffix (.tar.gz) so an entry such as tar.gz or min.js applies. A name
// without an extension gives the empty one.
func candidateExtensions(name string) []string {
	base := strings.ToLower(path.Base(name))
	if name == "" || strings.HasSuffix(name, "/") {
		return []string{""}
	}
	var out []string
	for i := len(base) - 1; i >= 0; i-- {
		if base[i] == '.' {
			out = append(out, base[i:])
		}
	}
	if len(out) == 0 {
		return []string{""}
	}
	return out
}

func normalizeExtension(extension string) string {
	extension = strings.ToLower(extension)
	if extension == "none" {
		return ""
	}
	if strings.HasPrefix(extension, ".") {
		return extension
	}
	return "." + extension
}
