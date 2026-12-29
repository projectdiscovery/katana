package output

import (
	"fmt"
	"net/url"
	"os"
	"path"
	"sort"
	"strings"
	"sync"

	"github.com/projectdiscovery/gologger"
	"github.com/projectdiscovery/utils/errkit"
	stringsutil "github.com/projectdiscovery/utils/strings"
	urlutil "github.com/projectdiscovery/utils/url"
	"golang.org/x/net/publicsuffix"
)

// FieldNames is a list of supported field names
var FieldNames = []string{
	"url",
	"path",
	"fqdn",
	"rdn",
	"rurl",
	"qurl",
	"qpath",
	"file",
	"ufile",
	"key",
	"value",
	"kv",
	"dir",
	"udir",
}

type fieldOutput struct {
	field string
	value string
}

// validateFieldNames validates provided field names
func validateFieldNames(names string) error {
	parts := strings.Split(names, ",")
	if len(parts) == 0 {
		return errkit.Newf("customfield: no field names provided: %s", names)
	}
	uniqueFields := make(map[string]struct{})
	for _, field := range FieldNames {
		uniqueFields[field] = struct{}{}
	}
	for _, field := range CustomFieldsSnapshot() {
		uniqueFields[field.Name] = struct{}{}
	}
	for _, part := range parts {
		if _, ok := uniqueFields[part]; !ok {
			return errkit.Newf("customfield: invalid field %s specified: %s", part, names)
		}
	}
	return nil
}

// storeFields stores fields for a result into individual files
// based on name.
func storeFields(output *Result, storeFields []string, dir string) {
	parsed, err := urlutil.Parse(output.Request.URL)
	if err != nil {
		gologger.Warning().Msgf("storeFields: failed to parse url %v got %v", output.Request.URL, err)
		return
	}

	hostname := parsed.Hostname()
	etld, _ := publicsuffix.EffectiveTLDPlusOne(hostname)
	rootURL := fmt.Sprintf("%s://%s", parsed.Scheme, parsed.Host)
	for _, field := range storeFields {
		if result := getValueForField(output, parsed.URL, hostname, etld, rootURL, field); result != "" {
			appendToFileField(dir, parsed.URL, field, result)
		}
		if hasCustomField(field) {
			for _, value := range output.Request.CustomFields[field] {
				appendToFileField(dir, parsed.URL, field, value)
			}
		}
	}
}

var (
	storedFieldFilesMu sync.Mutex
	storedFieldFiles   = map[string]struct{}{}
)

// StoredFieldFiles returns the paths of the files -store-field wrote to in
// this run, sorted.
func StoredFieldFiles() []string {
	storedFieldFilesMu.Lock()
	defer storedFieldFilesMu.Unlock()
	paths := make([]string, 0, len(storedFieldFiles))
	for p := range storedFieldFiles {
		paths = append(paths, p)
	}
	sort.Strings(paths)
	return paths
}

func appendToFileField(dir string, parsed *url.URL, field, data string) {
	filePath := path.Join(dir, fmt.Sprintf("%s_%s_%s.txt", parsed.Scheme, parsed.Hostname(), field))
	file, err := os.OpenFile(filePath, os.O_RDWR|os.O_CREATE|os.O_APPEND, 0666)
	if err != nil {
		return
	}
	defer func() {
		if err := file.Close(); err != nil {
			gologger.Error().Msgf("Error closing file: %v\n", err)
		}
	}()

	if _, err := file.WriteString(data); err != nil {
		return
	}
	if _, err := file.Write([]byte("\n")); err != nil {
		return
	}
	// record the file only once the write landed: a file this run could not
	// append to is not one of ours, and cleanup must not rewrite it
	storedFieldFilesMu.Lock()
	storedFieldFiles[filePath] = struct{}{}
	storedFieldFilesMu.Unlock()
}

// formatField formats output results based on fields from fieldNames
func formatField(output *Result, fields string) []fieldOutput {
	var svalue []fieldOutput
	parsed, _ := urlutil.Parse(output.Request.URL)
	if parsed == nil {
		return svalue
	}

	queryBoth := []string{}
	queryKeys := []string{}
	queryValues := []string{}
	parsed.Query().Iterate(func(k string, v []string) bool {
		for _, value := range v {
			queryBoth = append(queryBoth, strings.Join([]string{k, value}, "="))
		}
		queryKeys = append(queryKeys, k)
		queryValues = append(queryValues, v...)
		return true
	})
	// a form submission carries its pairs in the body, and its request has no
	// query, so reading the query alone loses every pair it sent
	formPairs := formBodyPairs(output)
	formKeys := make([]string, 0, len(formPairs))
	for k := range formPairs {
		formKeys = append(formKeys, k)
	}
	sort.Strings(formKeys)
	formBoth := []string{}
	formValues := []string{}
	for _, k := range formKeys {
		for _, v := range formPairs[k] {
			formBoth = append(formBoth, k+"="+v)
			formValues = append(formValues, v)
		}
	}

	for _, f := range stringsutil.SplitAny(fields, ",") {
		switch f {
		case "url":
			svalue = append(svalue, fieldOutput{field: "url", value: output.Request.URL})
		case "rdn":
			hostname := parsed.Hostname()
			etld, _ := publicsuffix.EffectiveTLDPlusOne(hostname)
			// an IP or a bare host has no registrable domain
			if etld != "" {
				svalue = append(svalue, fieldOutput{field: "rdn", value: etld})
			}
		case "path":
			if parsed.Path != "" {
				svalue = append(svalue, fieldOutput{field: "path", value: parsed.Path})
			}
		case "fqdn":
			svalue = append(svalue, fieldOutput{field: "fqdn", value: parsed.Hostname()})
		case "rurl":
			svalue = append(svalue, fieldOutput{field: "rurl", value: fmt.Sprintf("%s://%s", parsed.Scheme, parsed.Host)})
		case "qpath":
			if len(queryKeys) > 0 {
				svalue = append(svalue, fieldOutput{field: "qpath", value: fmt.Sprintf("%s?%s", parsed.EscapedPath(), parsed.Query().Encode())})
			}
		case "qurl":
			if len(queryKeys) > 0 {
				svalue = append(svalue, fieldOutput{field: "qurl", value: output.Request.URL})
			}
		case "key":
			for _, k := range queryKeys {
				svalue = append(svalue, fieldOutput{field: "key", value: k})
			}
			for _, k := range formKeys {
				svalue = append(svalue, fieldOutput{field: "key", value: k})
			}
		case "kv":
			for _, k := range queryBoth {
				svalue = append(svalue, fieldOutput{field: "kv", value: k})
			}
			for _, k := range formBoth {
				svalue = append(svalue, fieldOutput{field: "kv", value: k})
			}
		case "value":
			for _, k := range queryValues {
				svalue = append(svalue, fieldOutput{field: "value", value: k})
			}
			for _, k := range formValues {
				svalue = append(svalue, fieldOutput{field: "value", value: k})
			}
		case "file":
			if parsed.Path != "" && parsed.Path != "/" {
				basePath := path.Base(parsed.Path)
				if strings.Contains(basePath, ".") {
					svalue = append(svalue, fieldOutput{field: "file", value: basePath})
				}
			}
		case "ufile":
			if parsed.Path != "" && parsed.Path != "/" {
				basePath := path.Base(parsed.Path)
				if strings.Contains(basePath, ".") {
					svalue = append(svalue, fieldOutput{field: "ufile", value: ufileValue(parsed.URL)})
				}
			}
		case "udir":
			if value := udirValue(parsed.URL); value != "" {
				svalue = append(svalue, fieldOutput{field: "udir", value: value})
			}
		case "dir":
			if parsed.Path != "" && parsed.Path != "/" {
				if strings.Contains(parsed.Path[1:], "/") {
					directory := parsed.Path[:strings.LastIndex(parsed.Path[1:], "/")+2]
					svalue = append(svalue, fieldOutput{field: "dir", value: directory})
				}
			}
		default:
			if v, ok := output.Request.CustomFields[f]; ok {
				for _, r := range v {
					svalue = append(svalue, fieldOutput{field: f, value: r})
				}
			}
		}
	}
	return svalue
}

// formBodyPairs returns the pairs a form-encoded request body carries, in the
// order the keys sort. A body that is not a form, such as a JSON payload, has
// no pairs to print.
func formBodyPairs(output *Result) url.Values {
	contentType := ""
	for name, value := range output.Request.Headers {
		if strings.EqualFold(name, "Content-Type") {
			contentType = value
			break
		}
	}
	if !strings.Contains(strings.ToLower(contentType), "application/x-www-form-urlencoded") {
		return nil
	}
	pairs, err := url.ParseQuery(output.Request.Body)
	if err != nil {
		return nil
	}
	return pairs
}

// getValueForField returns value for a field
func getValueForField(output *Result, parsed *url.URL, hostname, rdn, rurl, field string) string {
	switch field {
	case "url":
		return output.Request.URL
	case "path":
		return parsed.Path
	case "fqdn":
		return hostname
	case "rdn":
		return rdn
	case "rurl":
		return rurl
	case "ufile":
		basePath := path.Base(parsed.Path)
		if parsed.Path != "" && parsed.Path != "/" && strings.Contains(basePath, ".") {
			return ufileValue(parsed)
		}
	case "file":
		basePath := path.Base(parsed.Path)
		if parsed.Path != "" && parsed.Path != "/" && strings.Contains(basePath, ".") {
			return basePath
		}
	case "dir":
		if parsed.Path != "" && parsed.Path != "/" && strings.Contains(parsed.Path[1:], "/") {
			return parsed.Path[:strings.LastIndex(parsed.Path[1:], "/")+2]
		}
	case "udir":
		return udirValue(parsed)
	case "qpath":
		if len(parsed.Query()) > 0 {
			return fmt.Sprintf("%s?%s", parsed.EscapedPath(), parsed.Query().Encode())
		}
	case "qurl":
		if len(parsed.Query()) > 0 {
			return ufileValue(parsed)
		}
	case "key":
		keys, _ := orderedQuery(parsed)
		return strings.Join(keys, "\n")
	case "value":
		keys, query := orderedQuery(parsed)
		values := make([]string, 0, len(keys))
		for _, k := range keys {
			values = append(values, query[k]...)
		}
		return strings.Join(values, "\n")
	case "kv":
		keys, query := orderedQuery(parsed)
		values := make([]string, 0, len(keys))
		for _, k := range keys {
			for _, value := range query[k] {
				values = append(values, strings.Join([]string{k, value}, "="))
			}
		}
		return strings.Join(values, "\n")
	}
	return ""
}

// orderedQuery returns the query keys in the order they first appear in the
// URL, with the values of each key. url.Values is a map, so ranging over it
// gives a different order on every run.
func orderedQuery(u *url.URL) ([]string, url.Values) {
	query := u.Query()
	keys := make([]string, 0, len(query))
	seen := make(map[string]struct{}, len(query))
	for pair := range strings.SplitSeq(u.RawQuery, "&") {
		if pair == "" || strings.Contains(pair, ";") {
			continue
		}
		name, value, _ := strings.Cut(pair, "=")
		key, err := url.QueryUnescape(name)
		if err != nil {
			continue
		}
		if _, err := url.QueryUnescape(value); err != nil {
			continue
		}
		if _, ok := query[key]; !ok {
			continue
		}
		if _, ok := seen[key]; ok {
			continue
		}
		seen[key] = struct{}{}
		keys = append(keys, key)
	}
	return keys, query
}

func udirValue(u *url.URL) string {
	escapedPath := u.EscapedPath()
	if i := strings.LastIndexByte(escapedPath, '/'); i > 0 {
		return fmt.Sprintf("%s://%s%s", u.Scheme, u.Host, escapedPath[:i+1])
	}
	return ""
}

func getValueForCustomField(output *Result) []fieldOutput {
	var svalue []fieldOutput
	for k, v := range output.Request.CustomFields {
		for _, r := range v {
			svalue = append(svalue, fieldOutput{field: k, value: r})
		}
	}
	return svalue
}

// ufileValue serializes the URL. The parser keeps the fragment as written, so
// it is decoded first, otherwise String escapes its percent signs again.
func ufileValue(u *url.URL) string {
	c := *u
	if frag, err := url.PathUnescape(c.Fragment); err == nil {
		c.RawFragment = c.Fragment
		c.Fragment = frag
	}
	return c.String()
}
