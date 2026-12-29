package parser

import (
	"context"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/PuerkitoBio/goquery"
	"github.com/projectdiscovery/katana/pkg/navigation"
	urlutil "github.com/projectdiscovery/utils/url"
	"github.com/stretchr/testify/require"
)

// formSubmission runs the parser over one document and returns the request a
// form submission produces: its URL for a GET form, its body for a POST one.
func formSubmission(t *testing.T, html string) (string, string) {
	t.Helper()
	base, err := urlutil.Parse("https://example.com/dir/page.html")
	require.NoError(t, err)
	doc, err := goquery.NewDocumentFromReader(strings.NewReader(html))
	require.NoError(t, err)
	resp := &navigation.Response{
		Resp:   &http.Response{Request: (&http.Request{URL: base.URL}).WithContext(context.Background())},
		Reader: doc,
	}
	p := NewResponseParser()
	p.InitWithOptions(&Options{AutomaticFormFill: true})
	for _, req := range p.ParseResponse(resp) {
		if req.Tag != "form" {
			continue
		}
		return req.URL, req.Body
	}
	t.Fatalf("no form submission was produced for %s", html)
	return "", ""
}

// submittedQuery returns the query of a GET submission.
func submittedQuery(t *testing.T, html string) string {
	t.Helper()
	raw, _ := formSubmission(t, html)
	parsed, err := url.Parse(raw)
	require.NoError(t, err)
	return parsed.RawQuery
}

// TestFormDataSetSkipsControlsABrowserNeverSends covers the controls a form
// never sends: a control in a disabled fieldset, one in an inert template, and
// an unchecked choice control.
func TestFormDataSetSkipsControlsABrowserNeverSends(t *testing.T) {
	t.Run("disabled fieldset", func(t *testing.T) {
		html := `<form action="/f">
			<fieldset disabled>
				<legend><input name="inlegend" value="v"></legend>
				<input name="out" value="w">
				<select name="s"><option value="1" selected>one</option></select>
			</fieldset>
		</form>`
		require.Equal(t, "inlegend=v", submittedQuery(t, html))
	})

	t.Run("inert template", func(t *testing.T) {
		html := `<form action="/f"><template><input name="tpl" value="t"></template><input name="live" value="l"></form>`
		require.Equal(t, "live=l", submittedQuery(t, html))
	})

	t.Run("unchecked checkbox", func(t *testing.T) {
		html := `<form action="/f"><input type="checkbox" name="c" value="1"><input name="q" value="x"></form>`
		require.Equal(t, "q=x", submittedQuery(t, html))
	})
}

// TestFormDataSetKeepsTextAreaText covers a text area whose text is the value
// the page submits. The fill suggestions must not stand in for it.
func TestFormDataSetKeepsTextAreaText(t *testing.T) {
	html := `<form action="/f"><textarea name="body">hello world</textarea></form>`
	require.Equal(t, "body=hello+world", submittedQuery(t, html))

	t.Run("leading newline dropped and line breaks sent as CRLF", func(t *testing.T) {
		html := "<form action=\"/f\"><textarea name=\"body\">\nfirst\nsecond</textarea></form>"
		require.Equal(t, "body=first%0D%0Asecond", submittedQuery(t, html))
	})

	t.Run("only the parser's newline is dropped", func(t *testing.T) {
		html := "<form action=\"/f\"><textarea name=\"body\">\n\nfirst</textarea></form>"
		require.Equal(t, "body=%0D%0Afirst", submittedQuery(t, html))
	})

	t.Run("an empty text area still takes a fill value", func(t *testing.T) {
		html := `<form action="/f"><textarea name="body"></textarea></form>`
		require.Equal(t, "body=katana", submittedQuery(t, html))
	})
}

// TestFormDataSetKeepsEveryValueOfAName covers the controls that carry more
// than one value under one name, which the submission used to collapse.
func TestFormDataSetKeepsEveryValueOfAName(t *testing.T) {
	t.Run("checked checkboxes", func(t *testing.T) {
		html := `<form action="/f">
			<input type="checkbox" name="c" value="1" checked>
			<input type="checkbox" name="c" value="2" checked>
		</form>`
		require.Equal(t, "c=1&c=2", submittedQuery(t, html))
	})

	t.Run("multiple select", func(t *testing.T) {
		html := `<form action="/f">
			<select name="s" multiple>
				<option value="1" selected>one</option>
				<option value="2">two</option>
				<option value="3" selected>three</option>
			</select>
		</form>`
		require.Equal(t, "s=1&s=3", submittedQuery(t, html))
	})

	t.Run("disabled selected option in a multiple select", func(t *testing.T) {
		html := `<form action="/f">
			<select name="s" multiple>
				<option value="a" selected>a</option>
				<option value="b" selected disabled>b</option>
			</select>
		</form>`
		require.Equal(t, "s=a", submittedQuery(t, html))
	})

	t.Run("selected option in a disabled optgroup", func(t *testing.T) {
		html := `<form action="/f">
			<select name="s" multiple>
				<option value="a" selected>a</option>
				<optgroup disabled><option value="b" selected>b</option></optgroup>
			</select>
		</form>`
		require.Equal(t, "s=a", submittedQuery(t, html))
	})
}

// TestFormDataSetPrefersTheChoiceThePageMarks covers a radio group: only the
// option the page checks is submitted, not an arbitrary one of the group.
func TestFormDataSetPrefersTheChoiceThePageMarks(t *testing.T) {
	firstChecked := `<form action="/f"><input type="radio" name="r" value="1" checked><input type="radio" name="r" value="2"></form>`
	require.Equal(t, "r=1", submittedQuery(t, firstChecked))

	secondChecked := `<form action="/f"><input type="radio" name="r" value="1"><input type="radio" name="r" value="2" checked></form>`
	require.Equal(t, "r=2", submittedQuery(t, secondChecked))

	t.Run("two checked radios in one group", func(t *testing.T) {
		html := `<form action="/f"><input type="radio" name="r" value="1" checked><input type="radio" name="r" value="2" checked></form>`
		require.Equal(t, "r=2", submittedQuery(t, html))
	})

	t.Run("a group in another form does not shadow it", func(t *testing.T) {
		html := `<form action="/f"><input type="radio" name="r" value="1" checked></form>
			<form action="/g"><input type="radio" name="r" value="2" checked></form>`
		require.Equal(t, "r=1", submittedQuery(t, html))
	})

	t.Run("a checked choice without a value sends on", func(t *testing.T) {
		html := `<form action="/f"><input type="checkbox" name="remember" checked><input type="radio" name="r" checked></form>`
		require.Equal(t, "remember=on&r=on", submittedQuery(t, html))
	})
}

// TestFormDataSetSelectDefaults covers the option a single select submits when
// the page marks none, and the value an option without a value attribute
// carries.
func TestFormDataSetSelectDefaults(t *testing.T) {
	t.Run("first option", func(t *testing.T) {
		html := `<form action="/f"><select name="s"><option value="1">one</option><option value="2">two</option></select></form>`
		require.Equal(t, "s=1", submittedQuery(t, html))
	})

	t.Run("option text as value", func(t *testing.T) {
		html := `<form action="/f"><select name="s"><option>  dark   blue </option></select></form>`
		require.Equal(t, "s=dark+blue", submittedQuery(t, html))
	})

	t.Run("last selected wins in a single select", func(t *testing.T) {
		html := `<form action="/f"><select name="s"><option value="1" selected>one</option><option value="2" selected>two</option></select></form>`
		require.Equal(t, "s=2", submittedQuery(t, html))
	})

	t.Run("a sized select is still single", func(t *testing.T) {
		html := `<form action="/f"><select name="s" size="2"><option value="1" selected>one</option><option value="2" selected>two</option></select></form>`
		require.Equal(t, "s=2", submittedQuery(t, html))
	})

	// The fallback for a select the page marks nothing in skips the disabled
	// options, as the browser's own auto-selection does.
	t.Run("a disabled first option is skipped by the fallback", func(t *testing.T) {
		html := `<form action="/f"><select name="s"><option value="" disabled>Choose</option><option value="1">One</option></select></form>`
		require.Equal(t, "s=1", submittedQuery(t, html))
	})

	// A select the page marks nothing in carries no stated value, so these
	// cases assert the values the select itself states. The request-level
	// cases below check that no fill suggestion stands in for them.
	//
	// A disabled option still carries selectedness, so it wins the single
	// select and then states nothing: the browser does not fall back to the
	// enabled option before it.
	t.Run("a disabled last selected states nothing", func(t *testing.T) {
		html := `<select name="s"><option value="1" selected>one</option><option value="2" selected disabled>two</option></select>`
		require.Empty(t, selectValues(t, html))
	})

	t.Run("a select with every option disabled states nothing", func(t *testing.T) {
		html := `<select name="s"><option value="1" disabled>one</option><option value="2" disabled>two</option></select>`
		require.Empty(t, selectValues(t, html))
	})

	t.Run("a list box with nothing selected states nothing", func(t *testing.T) {
		html := `<select name="s" size="3"><option value="1">one</option><option value="2">two</option></select>`
		require.Empty(t, selectValues(t, html))
	})

	// Template contents are a document fragment of their own, so an option in
	// one is not an option of the select around it and cannot win it.
	t.Run("an option inside a template does not win the select", func(t *testing.T) {
		html := `<form action="/f"><select name="s"><option value="live" selected>Live</option><template><option value="inert" selected>Inert</option></template></select></form>`
		require.Equal(t, "s=live", submittedQuery(t, html))
	})

	// A select that states nothing is left out of the request: no fill
	// suggestion stands in for an option the page did not leave selectable.
	for name, html := range map[string]string{
		"a disabled last selected sends nothing":                `<form action="/f"><select name="s"><option value="1" selected>one</option><option value="2" selected disabled>two</option></select><input name="q" value="v"></form>`,
		"a disabled selected placeholder sends nothing":         `<form action="/f"><select name="s"><option value="" disabled selected>Choose</option><option value="1">One</option></select><input name="q" value="v"></form>`,
		"a select with every option disabled sends none":        `<form action="/f"><select name="s"><option value="1" disabled>one</option><option value="2" disabled>two</option></select><input name="q" value="v"></form>`,
		"a list box with nothing selected sends nothing":        `<form action="/f"><select name="s" size="3"><option value="1">one</option><option value="2">two</option></select><input name="q" value="v"></form>`,
		"a multiple select with nothing selected sends nothing": `<form action="/f"><select name="s" multiple><option value="1">one</option><option value="2">two</option></select><input name="q" value="v"></form>`,
	} {
		t.Run(name, func(t *testing.T) {
			require.Equal(t, "q=v", submittedQuery(t, html))
		})
	}

	t.Run("a disabled selected option is not submitted by a multiple select", func(t *testing.T) {
		html := `<select name="s" multiple><option value="1" selected disabled>one</option><option value="2" selected>two</option></select>`
		require.Equal(t, []string{"2"}, selectValues(t, html))
	})
}

// selectValues returns the values the select in html states for a submission.
func selectValues(t *testing.T, html string) []string {
	t.Helper()
	doc, err := goquery.NewDocumentFromReader(strings.NewReader(html))
	require.NoError(t, err)
	return selectSubmissionValues(doc.Find("select"))
}

// TestFormDataSetPostBody covers the same entries in a POST body.
func TestFormDataSetPostBody(t *testing.T) {
	html := `<form action="/f" method="post">
		<textarea name="body">hello</textarea>
		<input type="checkbox" name="c" value="1" checked>
		<input type="checkbox" name="c" value="2" checked>
	</form>`
	_, body := formSubmission(t, html)
	require.Equal(t, "body=hello&c=1&c=2", body)
}

// TestFormDataSetShadowRootAndOptionText covers a control inside a declarative
// shadow root, which the form outside it does not own, and the text of an
// option that carries a space HTML does not collapse.
func TestFormDataSetShadowRootAndOptionText(t *testing.T) {
	t.Run("control in a declarative shadow root", func(t *testing.T) {
		html := `<form action="/f"><template shadowrootmode="open"><input name="x" value="y"></template><input name="a" value="b"></form>`
		require.Equal(t, "a=b", submittedQuery(t, html))
	})

	// A declarative shadow root is a template, but it holds the form and its
	// select together: it does not separate an option from its select.
	t.Run("a select in a declarative shadow root keeps its options", func(t *testing.T) {
		html := `<div><template shadowrootmode="open"><form action="/f"><select name="s" multiple><option value="one" selected>One</option><option value="two" selected>Two</option></select></form></template></div>`
		require.Equal(t, "s=one&s=two", submittedQuery(t, html))
	})

	t.Run("no-break space in an option text", func(t *testing.T) {
		html := "<form action=\"/f\"><select name=\"s\"><option>dark\u00a0blue</option></select></form>"
		require.Equal(t, "s=dark%c2%a0blue", submittedQuery(t, html))
	})

	t.Run("a blank control under a name another control states", func(t *testing.T) {
		html := `<form action="/f"><input name="q" value="one"><input name="q"></form>`
		require.Equal(t, "q=one&q=katana", submittedQuery(t, html))
	})
}

// TestFormDataSetTrees covers a radio group and a form owner that cross a
// template: only controls of the same tree count against each other.
func TestFormDataSetTrees(t *testing.T) {
	t.Run("a checked radio in an inert template does not shadow a live one", func(t *testing.T) {
		html := `<form action="/f"><input type="radio" name="r" value="live" checked><template><input type="radio" name="r" checked></template></form>`
		require.Equal(t, "r=live", submittedQuery(t, html))
	})

	t.Run("a disabled checked radio of the same tree still shadows", func(t *testing.T) {
		html := `<form action="/f"><input type="radio" name="r" value="a" checked><input type="radio" name="r" value="b" checked disabled></form>`
		require.Equal(t, "", submittedQuery(t, html))
	})

	t.Run("a control linked to a form in the same shadow root", func(t *testing.T) {
		html := `<div><template shadowrootmode="open"><form id="f" action="/f"></form><input form="f" name="q" value="ok"></template></div>`
		require.Equal(t, "q=ok", submittedQuery(t, html))
	})

	t.Run("a control linked to a form in another tree", func(t *testing.T) {
		html := `<form id="f" action="/f"></form><div><template shadowrootmode="open"><input form="f" name="q" value="no"></template></div>`
		require.Equal(t, "", submittedQuery(t, html))
	})

	t.Run("radio groups of distinct names", func(t *testing.T) {
		html := `<form action="/f"><input type="radio" name="a" value="1" checked><input type="radio" name="b" value="2" checked><input type="radio" name="a" value="3" checked></form>`
		require.Equal(t, "b=2&a=3", submittedQuery(t, html))
	})
}
