package output

import (
	"regexp"

	"github.com/projectdiscovery/katana/pkg/utils/extensions"
)

// Options contains the configuration options for output writer
type Options struct {
	Colors                bool
	JSON                  bool
	Verbose               bool
	StoreResponse         bool
	NoClobber             bool
	OmitRaw               bool
	OmitBody              bool
	OutputFile            string
	Fields                string
	StoreFields           string
	StoreResponseDir      string
	StoreFieldDir         string
	FieldConfig           string
	ErrorLogFile          string
	HARFile               string
	MatchRegex            []*regexp.Regexp
	FilterRegex           []*regexp.Regexp
	ExtensionValidator    *extensions.Validator
	OutputTemplate        string
	OutputMatchCondition  string
	OutputFilterCondition string
	ExcludeOutputFields   []string
	FilterPageType        []string
	TagEndpoints          bool
	MatchTags             []string
	FilterTags            []string
}
