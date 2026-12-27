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
		{
			name:  "orphan value without preceding key",
			input: "foo,--a=b",
			want:  map[string]string{"--a": "b"},
		},
		{
			name:  "orphan value after boolean flag",
			input: "--a=1,--h,orphan",
			want:  map[string]string{"--a": "1", "--h": ""},
		},
		{
			name:  "orphan value after empty value assignment",
			input: "--a=1,--b=,orphan",
			want:  map[string]string{"--a": "1"},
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
// switch. A single-dash switch was taken for a value of the switch before it,
// and with no switch before it the value was dropped, so the browser never got
// the switch and nothing said why.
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
			name:  "negative number stays a value",
			input: "-1",
			want:  map[string]string{},
		},
		{
			name:  "nonbreaking space after the dash stays a value",
			input: "--a=b,-\u00a0x",
			want:  map[string]string{"--a": "b,-\u00a0x"},
		},
		{
			name:  "em dash after the dash stays a value",
			input: "--a=b,-\u2014x",
			want:  map[string]string{"--a": "b,-\u2014x"},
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

// TestParseHeadlessOptionalArgumentsOneSwitchPerName guards a switch written
// both ways: Chrome and rod normalize "-x" and "--x" to the same switch, so two
// entries would leave the value the browser gets to map iteration order. The
// last spelling wins.
func TestParseHeadlessOptionalArgumentsOneSwitchPerName(t *testing.T) {
	tests := []struct {
		name  string
		input string
		want  map[string]string
	}{
		{
			name:  "single dash after double dash",
			input: "--user-agent=Agent,-user-agent=Other",
			want:  map[string]string{"-user-agent": "Other"},
		},
		{
			name:  "double dash after single dash",
			input: "-user-agent=Other,--user-agent=Agent",
			want:  map[string]string{"--user-agent": "Agent"},
		},
		{
			name:  "bare switch after valued switch",
			input: "--headless=old,-headless",
			want:  map[string]string{"-headless": ""},
		},
		{
			name:  "distinct switches are kept apart",
			input: "-no-sandbox,--disable-gpu",
			want:  map[string]string{"-no-sandbox": "", "--disable-gpu": ""},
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

// TestParseCustomHeadersKeepsNonSpaceWhitespace guards the value trimming: only
// spaces are trimmed, so any other whitespace the caller supplied is sent.
func TestParseCustomHeadersKeepsNonSpaceWhitespace(t *testing.T) {
	strsl := goflags.StringSlice{}
	for _, v := range []string{"X-Test: token\u00a0", "X-Space:  padded  "} {
		//nolint
		strsl.Set(v)
	}
	opt := Options{CustomHeaders: strsl}
	require.Equal(t, map[string]string{"X-Test": "token\u00a0", "X-Space": "padded"}, opt.ParseCustomHeaders())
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
