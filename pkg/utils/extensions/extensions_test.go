package extensions

import (
	"testing"

	"github.com/stretchr/testify/require"
)

func TestValidatorValidate(t *testing.T) {
	validator := NewValidator([]string{".go"}, nil, false)
	require.True(t, validator.ValidatePath("main.go"), "could not validate correct data with extensions")
	require.False(t, validator.ValidatePath("main.php"), "could not validate correct data with wrong extension")

	validator = NewValidator(nil, []string{".php"}, false)
	require.False(t, validator.ValidatePath("main.php"), "could not validate correct data with deny list extension")
	require.True(t, validator.ValidatePath("main.go"), "could not validate correct data with no custom extensions")

	validator = NewValidator([]string{"png"}, nil, false)
	require.True(t, validator.ValidatePath("main.png"), "could not validate correct data with default denylist bypass")

	validator = NewValidator(nil, nil, true)
	require.True(t, validator.ValidatePath("main.png"), "could not validate correct data with no default extension filter")

	validator = NewValidator(nil, []string{"png"}, true)
	require.False(t, validator.ValidatePath("main.png"), "could not validate correct data with no default extension filter and custom filter")
}

func TestValidatorExtensionMatchNone(t *testing.T) {
	t.Run("em without none rejects extensionless URLs", func(t *testing.T) {
		validator := NewValidator([]string{"css", "js"}, nil, false)
		require.True(t, validator.ValidatePath("https://example.com/style.css"))
		require.True(t, validator.ValidatePath("https://example.com/app.js"))
		require.False(t, validator.ValidatePath("https://example.com/page"))
		require.False(t, validator.ValidatePath("https://example.com/"))
	})

	t.Run("em with none accepts extensionless URLs", func(t *testing.T) {
		validator := NewValidator([]string{"css", "js", "none"}, nil, false)
		require.True(t, validator.ValidatePath("https://example.com/style.css"))
		require.True(t, validator.ValidatePath("https://example.com/app.js"))
		require.True(t, validator.ValidatePath("https://example.com/page"))
		require.True(t, validator.ValidatePath("https://example.com/"))
		require.False(t, validator.ValidatePath("https://example.com/image.png"))
	})

	t.Run("em with only none accepts only extensionless URLs", func(t *testing.T) {
		validator := NewValidator([]string{"none"}, nil, false)
		require.True(t, validator.ValidatePath("https://example.com/page"))
		require.True(t, validator.ValidatePath("https://example.com/"))
		require.False(t, validator.ValidatePath("https://example.com/style.css"))
		require.False(t, validator.ValidatePath("https://example.com/app.js"))
	})

	t.Run("url without a path has no extension", func(t *testing.T) {
		validator := NewValidator([]string{"none"}, nil, false)
		require.True(t, validator.ValidatePath("https://example.com"))
		require.True(t, validator.ValidatePath("http://127.0.0.1:8080"))
		require.True(t, validator.ValidatePath("https://example.com?f=report.php"))

		validator = NewValidator([]string{"php"}, nil, false)
		require.False(t, validator.ValidatePath("https://example.com?f=report.php"))
		require.True(t, validator.ValidatePath("https://example.com/report.php"))

		validator = NewValidator(nil, nil, false)
		require.True(t, validator.ValidatePath("https://example.com?f=logo.png"))
		require.False(t, validator.ValidatePath("https://example.com/logo.png"))
	})

	t.Run("none is case insensitive", func(t *testing.T) {
		validator := NewValidator([]string{"None"}, nil, false)
		require.True(t, validator.ValidatePath("https://example.com/page"))

		validator = NewValidator([]string{"NONE"}, nil, false)
		require.True(t, validator.ValidatePath("https://example.com/page"))
	})
}

func TestValidatorValidateSourceMapPath(t *testing.T) {
	validator := NewValidator(nil, nil, false)
	require.False(t, validator.ValidatePath("https://example.com/app.js.map"))
	require.True(t, validator.ValidateSourceMapPath("https://example.com/app.js.map"))

	validator = NewValidator(nil, []string{"map"}, false)
	require.False(t, validator.ValidateSourceMapPath("https://example.com/app.js.map"))

	// -em limits the output, so it must not stop the map behind a matched script.
	validator = NewValidator([]string{"js"}, nil, false)
	require.True(t, validator.ValidateSourceMapPath("https://example.com/app.js.map"))

	validator = NewValidator([]string{"js"}, []string{"map"}, false)
	require.False(t, validator.ValidateSourceMapPath("https://example.com/app.js.map"))
}

func TestValidatorCrawlPath(t *testing.T) {
	tests := []struct {
		name             string
		match, filter    []string
		noDefault        bool
		crawlable, shown []string
		skipped, hidden  []string
	}{
		{
			name:      "no -em: crawl follows the filters",
			crawlable: []string{"https://e.test/", "https://e.test/a.html"},
			skipped:   []string{"https://e.test/a.png"},
		},
		{
			name:      "-em js: pages without a match are still crawled",
			match:     []string{"js"},
			crawlable: []string{"https://e.test/", "https://e.test/a.html", "https://e.test/a.js", "https://e.test/page"},
			shown:     []string{"https://e.test/a.js"},
			hidden:    []string{"https://e.test/", "https://e.test/a.html"},
			skipped:   []string{"https://e.test/a.png"},
		},
		{
			name:      "-em png: a listed extension is requested although the default filter has it",
			match:     []string{"png"},
			crawlable: []string{"https://e.test/", "https://e.test/a.png"},
			shown:     []string{"https://e.test/a.png"},
			skipped:   []string{"https://e.test/a.gif"},
		},
		{
			name:      "-em with -ef: the user filter still skips fetching",
			match:     []string{"js"},
			filter:    []string{"css"},
			crawlable: []string{"https://e.test/a.js", "https://e.test/a.html"},
			skipped:   []string{"https://e.test/a.css"},
		},
		{
			name:      "-em none",
			match:     []string{"none"},
			crawlable: []string{"https://e.test/", "https://e.test/a.html", "https://e.test/page"},
			shown:     []string{"https://e.test/page"},
			hidden:    []string{"https://e.test/a.html"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			v := NewValidator(tt.match, tt.filter, tt.noDefault)
			for _, u := range tt.crawlable {
				require.True(t, v.ValidateCrawlPath(u), "%s must be crawled", u)
			}
			for _, u := range tt.skipped {
				require.False(t, v.ValidateCrawlPath(u), "%s must not be requested", u)
			}
			// the output stage keeps the -em meaning
			for _, u := range tt.shown {
				require.True(t, v.ValidatePath(u), "%s must be output", u)
			}
			for _, u := range tt.hidden {
				require.False(t, v.ValidatePath(u), "%s must not be output", u)
			}
		})
	}
}

func TestValidatorExplicitFilterTakesPrecedenceOverMatch(t *testing.T) {
	v := NewValidator([]string{"js"}, []string{"min.js"}, false)
	require.False(t, v.ValidatePath("https://example.com/app.min.js"))
	require.False(t, v.ValidateCrawlPath("https://example.com/app.min.js"))
	require.True(t, v.ValidatePath("https://example.com/app.js"))
	require.True(t, v.ValidateCrawlPath("https://example.com/app.js"))
	require.True(t, v.ValidateCrawlPath("https://example.com/page.html"))

	v2 := NewValidator([]string{"gz"}, []string{"tar.gz"}, true)
	require.False(t, v2.ValidatePath("https://example.com/archive.tar.gz"))
	require.False(t, v2.ValidateCrawlPath("https://example.com/archive.tar.gz"))
	require.True(t, v2.ValidatePath("https://example.com/archive.gz"))

	v3 := NewValidator([]string{"js", "css"}, []string{"css"}, false)
	require.False(t, v3.ValidatePath("https://example.com/style.css"))
	require.False(t, v3.ValidateCrawlPath("https://example.com/style.css"))
	require.True(t, v3.ValidatePath("https://example.com/app.js"))

	// -em still overrides the default filter when -ef is not set.
	v4 := NewValidator([]string{"png"}, nil, false)
	require.True(t, v4.ValidatePath("https://example.com/logo.png"))
	require.True(t, v4.ValidateCrawlPath("https://example.com/logo.png"))
}
