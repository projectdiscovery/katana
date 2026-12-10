package utils

import (
	"testing"

	"github.com/stretchr/testify/require"
)

func TestParseSRCSetTag(t *testing.T) {
	tests := []struct {
		name  string
		value string
		want  []string
	}{
		{
			name:  "single candidate",
			value: "/a.png",
			want:  []string{"/a.png"},
		},
		{
			name:  "density descriptors",
			value: "/a.png 1x, /b.png 2x",
			want:  []string{"/a.png", "/b.png"},
		},
		{
			name:  "width descriptors",
			value: "/a.png 480w, /b.png 800w",
			want:  []string{"/a.png", "/b.png"},
		},
		{
			name:  "space before the comma",
			value: "/a.png 1x , /b.png 2x",
			want:  []string{"/a.png", "/b.png"},
		},
		{
			name:  "space before the comma with width descriptors",
			value: "/a.png 480w , /b.png 800w",
			want:  []string{"/a.png", "/b.png"},
		},
		{
			name:  "no space after the comma",
			value: "/a.png 1x,/b.png 2x",
			want:  []string{"/a.png", "/b.png"},
		},
		{
			name:  "line breaks around the candidates",
			value: "\n\t/a.png 1x,\n\t/b.png 2x\n",
			want:  []string{"/a.png", "/b.png"},
		},
		{
			name:  "comma inside a url",
			value: "/a.png?x=1,2 1x, /b.png 2x",
			want:  []string{"/a.png?x=1,2", "/b.png"},
		},
		{
			name:  "commas without a space stay part of the url",
			value: "/a.png,,,/b.png",
			want:  []string{"/a.png,,,/b.png"},
		},
		{
			name:  "trailing comma",
			value: "/a.png 1x, /b.png 2x,",
			want:  []string{"/a.png", "/b.png"},
		},
		{
			name:  "comma inside parentheses does not end a candidate",
			value: "/a.png calc(1px, 2px) 1x, /b.png 2x",
			want:  []string{"/a.png", "/b.png"},
		},
		{
			name:  "repeated candidate is kept",
			value: "/a.png 1x, /a.png 1x",
			want:  []string{"/a.png", "/a.png"},
		},
		{
			name:  "empty value",
			value: " \n\t ",
			want:  nil,
		},
		{
			name:  "only commas",
			value: ",,,",
			want:  nil,
		},
		{
			name:  "leading comma without a space",
			value: ",/a.png 1x, /b.png 2x",
			want:  []string{"/a.png", "/b.png"},
		},
		{
			name:  "leading commas and spaces",
			value: ", , /a.png 1x",
			want:  []string{"/a.png"},
		},
		{
			name:  "doubled comma between candidates",
			value: "/a.png 1x,,/b.png 2x",
			want:  []string{"/a.png", "/b.png"},
		},
		{
			name:  "entry that is only whitespace",
			value: "/a.png 1x,  \t , /b.png 2x",
			want:  []string{"/a.png", "/b.png"},
		},
		{
			name:  "trailing commas after the last descriptor",
			value: "/a.png 1x, /b.png 2x,,",
			want:  []string{"/a.png", "/b.png"},
		},
		{
			name:  "trailing comma on a url without a descriptor",
			value: "/a.png,,,",
			want:  []string{"/a.png"},
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			require.Equal(t, test.want, ParseSRCSetTag(test.value))
		})
	}
}
