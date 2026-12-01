package utils

import (
	"testing"

	"github.com/stretchr/testify/require"
)

func TestParseLinkTagRecovery(t *testing.T) {
	tests := []struct {
		name  string
		value string
		want  []string
	}{
		{"nested opening bracket", `</broken, </b>; rel=next`, []string{"/b"}},
		{"empty reference", `<>; rel="canonical"`, []string{""}},
		{"unclosed quote", `</a>; title="oops, </b>; rel=next`, []string{"/a", "/b"}},
		{"quoted comma and semicolon stay inside", `</a>; title="x, y; z", </b>`, []string{"/a", "/b"}},
		{"escaped quote inside quoted value", `</a>; title="say \"hi, there\"", </b>`, []string{"/a", "/b"}},
		{"comma inside target", `</a,b>; rel=next, </c>`, []string{"/a,b", "/c"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			require.Equal(t, tt.want, ParseLinkTag(tt.value))
		})
	}
}
