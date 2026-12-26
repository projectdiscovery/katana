package normalizer

import (
	"testing"
)

func TestDOMNormalizer_Apply(t *testing.T) {
	type args struct {
		content string
	}
	normalizer := NewDOMNormalizer()

	tests := []struct {
		name    string
		d       *DOMNormalizer
		args    args
		want    string
		wantErr bool
	}{
		{
			name: "comments-style-script",
			d:    normalizer,
			args: args{
				content: `<html><head><style>body {color: blue;}</style></head><body><h1>Hello World</h1><!-- comment --><script>alert("hi");</script></body></html>`,
			},
			want:    "<html><head></head><body><h1>Hello World</h1></body></html>",
			wantErr: false,
		},
		{
			name: "hidden input",
			d:    normalizer,
			args: args{
				content: `<html><head></head><body><input type="hidden" name="test" value="test"></body></html>`,
			},
			want:    "<html><head></head><body></body></html>",
			wantErr: false,
		},
		// write tests for other cases
		{
			name: "csrf",
			d:    normalizer,
			args: args{
				content: `<html><head></head><body><input name="csrf" value="test"></body></html>`,
			},
			want:    "<html><head></head><body></body></html>",
			wantErr: false,
		},
		{
			name: "class-id-data-attributes",
			d:    normalizer,
			args: args{
				content: `<html><head></head><body><div class="test" id="test" data-test="test"></div></body></html>`,
			},
			want: "<html><head></head><body><div></div></body></html>",
		},
		{
			name: "inline-style",
			d:    normalizer,
			args: args{
				content: `<html><head></head><body><div style="color: blue;"></div></body></html>`,
			},
			want: "<html><head></head><body><div></div></body></html>",
		},
		{
			name: "ad-containers",
			d:    normalizer,
			args: args{
				content: `<html><head></head><body><div class="ad">x</div><div id="top-ads">x</div><div class="ad_slot">x</div><div class="adsbygoogle">x</div><div class="ad1">x</div><div id="adContainer">x</div><div class="AdSlot">x</div></body></html>`,
			},
			want: "<html><head></head><body></body></html>",
		},
		{
			name: "content-containers-with-ad-substring",
			d:    normalizer,
			args: args{
				content: `<html><head></head><body><div id="header">h</div><div class="body_padded">b</div><div class="download">d</div><div id="admin">a</div><div class="upload">u</div><div class="pad1">p</div></body></html>`,
			},
			want: "<html><head></head><body><div>h</div><div>b</div><div>d</div><div>a</div><div>u</div><div>p</div></body></html>",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			d := normalizer
			got, err := d.Apply(tt.args.content)
			if (err != nil) != tt.wantErr {
				t.Errorf("DOMNormalizer.Apply() error = %v, wantErr %v", err, tt.wantErr)
				return
			}
			if got != tt.want {
				t.Errorf("DOMNormalizer.Apply() = %v, want %v", got, tt.want)
			}
		})
	}
}

func TestDOMNormalizer_RemovesAllCommentsAndDynamicAttributes(t *testing.T) {
	normalizer := NewDOMNormalizer()

	t.Run("multiple and leading comments", func(t *testing.T) {
		input := `<!-- leading --><html><head><!-- h1 --><!-- h2 --></head><body><!-- c1 --><div><!-- c2 -->hello</div><!-- c3 --><p><!-- c4 -->world</p></body></html>`
		got, err := normalizer.Apply(input)
		if err != nil {
			t.Fatalf("DOMNormalizer.Apply() unexpected error: %v", err)
		}
		want := `<html><head></head><body><div>hello</div><p>world</p></body></html>`
		if got != want {
			t.Errorf("DOMNormalizer.Apply() = %q, want %q", got, want)
		}
	})

	t.Run("multiple dynamic attributes on same element", func(t *testing.T) {
		input := `<html><head></head><body><div data-a="1" data-b="2" aria-label="lbl" aria-hidden="true" jsaction="click" jscontroller="ctrl" role="button">ok</div></body></html>`
		got, err := normalizer.Apply(input)
		if err != nil {
			t.Fatalf("DOMNormalizer.Apply() unexpected error: %v", err)
		}
		want := `<html><head></head><body><div role="button">ok</div></body></html>`
		if got != want {
			t.Errorf("DOMNormalizer.Apply() = %q, want %q", got, want)
		}
	})
}
