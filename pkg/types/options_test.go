package types

import (
	"bytes"
	"strings"
	"testing"

	"github.com/projectdiscovery/goflags"
	"github.com/projectdiscovery/gologger"
	"github.com/projectdiscovery/gologger/formatter"
	"github.com/projectdiscovery/gologger/levels"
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
			name:  "empty name",
			input: ":b",
			want:  map[string]string{},
		},
		{
			name:  "blank name",
			input: "  : b",
			want:  map[string]string{},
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
			// a value after a bare switch is the form "-switch=value" written
			// as two items: the pair is dropped rather than starting the browser
			// with a switch whose value is empty, and validation reports it
			name:  "value after a boolean flag drops the pair",
			input: "--a=1,--h,orphan",
			want:  map[string]string{"--a": "1"},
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
			name:  "space after the comma before a switch",
			input: "-no-sandbox, -disable-gpu",
			want:  map[string]string{"-no-sandbox": "", "-disable-gpu": ""},
		},
		{
			name:  "space after the comma after a valued switch",
			input: "--window-size=1280,720, -no-sandbox",
			want:  map[string]string{"--window-size": "1280,720", "-no-sandbox": ""},
		},
		{
			name:  "switch and value written as two items are dropped",
			input: "-window-size,1920",
			want:  map[string]string{},
		},
		{
			name:  "switch and value written as two items after another switch",
			input: "--no-sandbox,-user-data-dir,/tmp/profile",
			want:  map[string]string{"--no-sandbox": ""},
		},
		{
			name:  "separated value that contains an equals sign is dropped with its switch",
			input: "-user-data-dir,/tmp/a=b",
			want:  map[string]string{},
		},
		{
			name:  "separated url value with a query is dropped with its switch",
			input: "--no-sandbox,-proxy-pac-url,https://example.com/proxy.pac?x=1",
			want:  map[string]string{"--no-sandbox": ""},
		},
		{
			name:  "readme example: switch without dashes after a bare switch",
			input: "--disable-gpu,proxy-server=http://127.0.0.1:8080",
			want:  map[string]string{"--disable-gpu": "", "proxy-server": "http://127.0.0.1:8080"},
		},
		{
			name:  "bare switch before a valued switch is kept",
			input: "-no-sandbox,-window-size=1920",
			want:  map[string]string{"-no-sandbox": "", "-window-size": "1920"},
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

// TestHeadlessOptionalArgumentsIgnoresAWhitespaceOnlyItem guards the item after a
// bare switch: a whitespace-only entry is not a value, so it neither drops the
// switch nor makes the validation warn about a separated value, while a
// whitespace-only segment of a valued switch still reaches its value.
func TestHeadlessOptionalArgumentsIgnoresAWhitespaceOnlyItem(t *testing.T) {
	tests := []struct {
		name    string
		input   []string
		want    map[string]string
		reportd []string
	}{
		{
			name:  "whitespace after a bare switch",
			input: []string{"-no-sandbox", " "},
			want:  map[string]string{"-no-sandbox": ""},
		},
		{
			name:  "whitespace inside a valued switch",
			input: []string{"--user-agent=Agent", " ", "x"},
			want:  map[string]string{"--user-agent": "Agent, ,x"},
		},
		{
			name:    "a value after a bare switch still drops the pair",
			input:   []string{"-window-size", "1920"},
			want:    map[string]string{},
			reportd: []string{"-window-size"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			strsl := goflags.StringSlice{}
			for _, v := range tt.input {
				//nolint
				strsl.Set(v)
			}
			// the parser has to see the items as written, whitespace included
			require.Equal(t, tt.input, []string(strsl))
			opt := Options{HeadlessOptionalArguments: strsl}
			require.Equal(t, tt.want, opt.ParseHeadlessOptionalArguments())
			require.Equal(t, tt.reportd, opt.HeadlessSwitchesWithSeparatedValues())
		})
	}
}

// TestHeadlessSwitchesWithSeparatedValues reports the switches written with
// their value as a separate item, which the parser drops: the user is told to
// write "-switch=value" instead of losing the value without a message.
func TestHeadlessSwitchesWithSeparatedValues(t *testing.T) {
	tests := []struct {
		name  string
		input string
		want  []string
	}{
		{name: "switch and value", input: "-window-size,1920", want: []string{"-window-size"}},
		{name: "switch and value after a switch", input: "--no-sandbox,-user-data-dir,/tmp/profile", want: []string{"-user-data-dir"}},
		{name: "switch written with its value", input: "-window-size=1920", want: nil},
		{name: "bare switch last", input: "--a=1,-no-sandbox", want: nil},
		{name: "two pairs", input: "-a,1,-b,2", want: []string{"-a", "-b"}},
		{name: "separated value with an equals sign", input: "-user-data-dir,/tmp/a=b", want: []string{"-user-data-dir"}},
		{name: "separated url value with a query", input: "-proxy-pac-url,https://example.com/proxy.pac?x=1", want: []string{"-proxy-pac-url"}},
		{name: "readme example", input: "--disable-gpu,proxy-server=http://127.0.0.1:8080", want: nil},
		{name: "bare switch before a valued switch", input: "-no-sandbox,-window-size=1920", want: nil},
		{name: "bare switch before an undashed valued switch", input: "-no-sandbox,window-size=1920", want: nil},
		{name: "consecutive bare switches", input: "-no-sandbox,-disable-gpu", want: nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			strsl := goflags.StringSlice{}
			for _, v := range strings.Split(tt.input, ",") {
				//nolint
				strsl.Set(v)
			}
			opt := Options{HeadlessOptionalArguments: strsl}
			require.Equal(t, tt.want, opt.HeadlessSwitchesWithSeparatedValues())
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

type headerWarnings struct {
	bytes.Buffer
}

func (w *headerWarnings) Write(data []byte, level levels.Level) {
	if level == levels.LevelWarning {
		_, _ = w.Buffer.Write(data)
	}
}

func captureHeaderWarnings(t *testing.T) *headerWarnings {
	t.Helper()
	buf := &headerWarnings{}
	logger := &gologger.Logger{}
	logger.SetWriter(buf)
	logger.SetFormatter(formatter.NewCLI(false))
	logger.SetMaxLevel(levels.LevelWarning)
	previous := gologger.DefaultLogger
	gologger.DefaultLogger = logger
	t.Cleanup(func() { gologger.DefaultLogger = previous })
	return buf
}

// -host-header refuses an entry that is not host=Name: value and says why. -H
// dropped the same mistake in silence: the header never went out, the crawl
// ran unauthenticated, and nothing in the output said so. The entry itself is
// not echoed because it may carry a credential.
func TestParseCustomHeadersSaysWhenAnEntryIsIgnored(t *testing.T) {
	warnings := captureHeaderWarnings(t)
	headers := goflags.StringSlice{}
	for _, v := range []string{"X-Good: yes", "Authorization Bearer abc123", ": novalue"} {
		//nolint
		headers.Set(v)
	}
	got := (&Options{CustomHeaders: headers}).ParseCustomHeaders()
	require.Equal(t, map[string]string{"X-Good": "yes"}, got)

	out := warnings.String()
	require.Contains(t, out, "entry 2 is not in \"Name: value\" form", "a header with no colon is reported: %q", out)
	require.Contains(t, out, "entry 3 has no header name", "a header with no name is reported: %q", out)
	require.NotContains(t, out, "abc123", "the entry may carry a credential and is not echoed")
	require.NotContains(t, out, "novalue", "the entry may carry a credential and is not echoed")
}
