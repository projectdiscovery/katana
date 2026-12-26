package types

import (
	"strings"
	"testing"

	"github.com/projectdiscovery/goflags"
	"github.com/stretchr/testify/require"
)

func TestParseCustomHeaders(t *testing.T) {
	tests := []struct {
		name  string
		input string
		want  map[string]string
	}{
		{
			name:  "single value",
			input: "a:b",
			want:  map[string]string{"a": "b"},
		},
		{
			name:  "empty string",
			input: "",
			want:  map[string]string{},
		},
		{
			name:  "empty value",
			input: "a:",
			want:  map[string]string{"a": ""},
		},
		{
			name:  "double input",
			input: "a:b,c:d",
			want:  map[string]string{"a": "b", "c": "d"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			strsl := goflags.StringSlice{}
			for _, v := range strings.Split(tt.input, ",") {
				//nolint
				strsl.Set(v)
			}
			opt := Options{CustomHeaders: strsl}
			got := opt.ParseCustomHeaders()
			require.Equal(t, tt.want, got)
		})
	}
}

func TestParseHeadlessOptionalArguments(t *testing.T) {
	tests := []struct {
		name  string
		input string
		want  map[string]string
	}{
		{
			name:  "single value",
			input: "a=b",
			want:  map[string]string{"a": "b"},
		},
		{
			name:  "empty string",
			input: "",
			want:  map[string]string{},
		},
		{
			name:  "empty key",
			input: "=b",
			want:  map[string]string{},
		},
		{
			name:  "empty value",
			input: "a=",
			want:  map[string]string{},
		},
		{
			name:  "double input",
			input: "a=b,c=d",
			want:  map[string]string{"a": "b", "c": "d"},
		},
		{
			name:  "duplicated input",
			input: "a=b,a=b",
			want:  map[string]string{"a": "b"},
		},
		{
			name:  "values with dash with boolean flag at the end",
			input: "--a=a/b,c/d--z--n--m/a,--c=k,--h",
			want:  map[string]string{"--a": "a/b,c/d--z--n--m/a", "--c": "k", "--h": ""},
		},
		{
			name:  "values with dash boolean flag at the beginning",
			input: "--h,--a=a/b,c/d--z--n--m/a,--c=k",
			want:  map[string]string{"--h": "", "--a": "a/b,c/d--z--n--m/a", "--c": "k"},
		},
		{
			name:  "values with dash boolean flag in the middle",
			input: "--a=a/b,c/d--z--n--m/a,--h,--c=k",
			want:  map[string]string{"--a": "a/b,c/d--z--n--m/a", "--h": "", "--c": "k"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			strsl := goflags.StringSlice{}
			for _, v := range strings.Split(tt.input, ",") {
				//nolint
				strsl.Set(v)
			}
			opt := Options{HeadlessOptionalArguments: strsl}
			got := opt.ParseHeadlessOptionalArguments()
			require.Equal(t, tt.want, got)
		})
	}
}

func TestJevDoesNotUseOpenAIKey(t *testing.T) {
	t.Setenv("TYPESAFE_API_KEY", "")
	t.Setenv("AI_API_KEY", "openai-key")
	_, err := newDecider(&Options{AIProvider: "jev"})
	require.ErrorContains(t, err, "TYPESAFE_API_KEY", "an AI_API_KEY must not be sent to TypeSafe")
}

func TestNewCrawlerOptionsRejectsUnknownAIProvider(t *testing.T) {
	_, err := NewCrawlerOptions(&Options{AIProvider: "gpt"})
	require.ErrorContains(t, err, "invalid -ai-provider")
}

// TestParseHeadlessOptionalArgumentsSwitchForms guards the shape of a browser
// switch: Chrome writes a switch with one or two leading dashes, so both name a
// switch, and a switch with no value is a switch rather than a value of the one
// before it. A single-dash switch used to be stored under an empty name, which
// the browser launcher treats as a positional argument, so the switch never
// applied and the browser was asked to open a page named after it.
func TestParseHeadlessOptionalArgumentsSwitchForms(t *testing.T) {
	tests := []struct {
		name  string
		input string
		want  map[string]string
	}{
		{
			name:  "single dash switch",
			input: "-no-sandbox",
			want:  map[string]string{"-no-sandbox": ""},
		},
		{
			name:  "double dash switch",
			input: "--no-sandbox",
			want:  map[string]string{"--no-sandbox": ""},
		},
		{
			name:  "single dash switch with a value",
			input: "-window-size=1920,1080",
			want:  map[string]string{"-window-size": "1920,1080"},
		},
		{
			name:  "value with no switch before it",
			input: "1080",
			want:  map[string]string{},
		},
		{
			name:  "single dash switch followed by its value",
			input: "-window-size,1920",
			want:  map[string]string{"-window-size": "1920"},
		},
		{
			name:  "negative number stays a value",
			input: "-1",
			want:  map[string]string{},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			strsl := goflags.StringSlice{}
			for _, v := range strings.Split(tt.input, ",") {
				//nolint
				strsl.Set(v)
			}
			opt := Options{HeadlessOptionalArguments: strsl}
			require.Equal(t, tt.want, opt.ParseHeadlessOptionalArguments())
		})
	}
}

// TestParseCustomHeadersSkipsEmptyName guards a header written without a name:
// it is not a header, and storing it sends a field with an empty name on every
// request, which the HTTP client refuses.
func TestParseCustomHeadersSkipsEmptyName(t *testing.T) {
	strsl := goflags.StringSlice{}
	for _, v := range []string{": value", "  : value", "X-Test: kept"} {
		//nolint
		strsl.Set(v)
	}
	opt := Options{CustomHeaders: strsl}
	require.Equal(t, map[string]string{"X-Test": "kept"}, opt.ParseCustomHeaders())
}
