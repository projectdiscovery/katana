package output

import (
	"testing"

	"github.com/projectdiscovery/katana/pkg/navigation"
	"github.com/valyala/fasttemplate"
)

// A host with no registrable domain, such as an IP, has an empty rdn. An
// output template that uses {{rdn}} still renders its line, with the value empty.
func TestTemplateKeepsEmptyRdn(t *testing.T) {
	tpl, err := fasttemplate.NewTemplate("{{url}} rdn=[{{rdn}}]", "{{", "}}")
	if err != nil {
		t.Fatal(err)
	}
	w := &StandardWriter{outputTemplate: tpl}
	for url, want := range map[string]string{
		"http://127.0.0.1/a":         "http://127.0.0.1/a rdn=[]",
		"http://localhost/a":         "http://localhost/a rdn=[]",
		"https://www.example.co.uk/": "https://www.example.co.uk/ rdn=[example.co.uk]",
	} {
		got, err := w.formatTemplate(&Result{Request: &navigation.Request{URL: url}})
		if err != nil {
			t.Fatal(err)
		}
		if string(got) != want {
			t.Errorf("template for %s = %q, want %q", url, got, want)
		}
	}
}
