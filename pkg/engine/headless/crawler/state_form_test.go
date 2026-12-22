package crawler

import (
	"testing"

	"github.com/projectdiscovery/katana/pkg/engine/headless/types"
	"github.com/stretchr/testify/require"
)

func TestMatchingFormIdentity(t *testing.T) {
	recorded := &types.HTMLForm{
		TagName: "FORM", ID: "search", Action: "/submitted", Method: "get",
		XPath: "/html/body/div[2]/form",
		Elements: []*types.HTMLElement{{
			TagName: "INPUT", Attributes: map[string]string{"name": "q", "type": "text"},
			XPath: "/html/body/div[2]/form/input",
		}},
	}
	live := &types.HTMLForm{
		TagName: "FORM", ID: "search", Action: "/submitted", Method: "get",
		XPath: "/html/body/div[1]/form",
		Elements: []*types.HTMLElement{{
			TagName: "INPUT", Attributes: map[string]string{"name": "q", "type": "text"},
			XPath: "/html/body/div[1]/form/input",
		}},
	}
	other := &types.HTMLForm{
		TagName: "FORM", ID: "other", Action: "/submitted", Method: "get",
		Elements: []*types.HTMLElement{{
			TagName: "INPUT", Attributes: map[string]string{"name": "q", "type": "text"},
		}},
	}

	matched := matchingForm([]*types.HTMLForm{other, live}, recorded)
	require.NotNil(t, matched, "the same form under a shifted position matches by identity")
	require.Equal(t, live.XPath, matched.XPath)
	require.Nil(t, matchingForm([]*types.HTMLForm{other}, recorded))
	require.Nil(t, matchingForm([]*types.HTMLForm{live}, nil))
}
