package common

import (
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/projectdiscovery/katana/pkg/engine/common/classify"
	"github.com/projectdiscovery/katana/pkg/navigation"
)

// TestPageParsePlanDropsASignInWallsForm pins that a sign-in wall is told to
// the parser as well as to the output: the parser reads the form from the
// document, so clearing resp.Forms alone would still let it submit the form.
func TestPageParsePlanDropsASignInWallsForm(t *testing.T) {
	shared := &Shared{}
	resp := &navigation.Response{
		StatusCode: 200,
		Forms:      []navigation.Form{{Method: "POST", Action: "/session"}},
	}

	skip, wsdlOnly := shared.PageParsePlan(nil, resp, classify.Verdict{Kind: classify.KindLoginWall})
	require.False(t, skip, "a sign-in wall is still reported, only its form is dropped")
	require.False(t, wsdlOnly)
	require.True(t, resp.SkipForms, "the parser has to know the page is a sign-in wall")
	require.Empty(t, resp.Forms, "a sign-in wall's form is not written out")
}

// TestPageParsePlanKeepsAnOrdinaryPagesForm pins that the same call leaves a
// page's form alone when the page is not a sign-in wall, clearing a stale wall
// flag from an earlier classification.
func TestPageParsePlanKeepsAnOrdinaryPagesForm(t *testing.T) {
	shared := &Shared{}
	resp := &navigation.Response{
		StatusCode: 200,
		SkipForms:  true,
		Forms:      []navigation.Form{{Method: "GET", Action: "/search"}},
	}

	skip, wsdlOnly := shared.PageParsePlan(nil, resp, classify.Verdict{Kind: classify.KindPage})
	require.False(t, skip)
	require.False(t, wsdlOnly)
	require.False(t, resp.SkipForms)
	require.Len(t, resp.Forms, 1)
}
