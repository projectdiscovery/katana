package crawler

import (
	"testing"

	"github.com/stretchr/testify/require"
)

// The per-domain page budget is kept per host. A host name is case insensitive
// and a name written as an absolute one carries a trailing dot, so every form
// of the same host has to share one budget: otherwise a page that links the
// absolute name, or the name in another case, buys the host a second budget and
// -mdp stops holding.
func TestDomainPageBudgetIsSharedByEveryFormOfTheHost(t *testing.T) {
	c := &Crawler{options: Options{MaxDomainPages: 2}}

	require.True(t, c.reserveDomainPage("example.com"), "the first page of the host was refused")
	require.True(t, c.reserveDomainPage("example.com"), "the second page of the host was refused")
	require.False(t, c.reserveDomainPage("example.com"), "a third page of the host was allowed past the cap")

	for _, form := range []string{"example.com.", "EXAMPLE.com", "Example.Com."} {
		require.False(t, c.reserveDomainPage(form), "the host at its cap was given a second budget as %q", form)
	}

	// a released page returns to the same budget the reservation came from
	c.releaseDomainPage("example.com.")
	require.True(t, c.reserveDomainPage("example.com"), "a released page did not return to the host's budget")
}

// A host written in another of its forms is the host the budget was charged
// for, so moving a charge from one form to another is not a move at all.
func TestReconcileDomainPageSeesOneHostThroughItsForms(t *testing.T) {
	c := &Crawler{options: Options{MaxDomainPages: 1}}

	require.True(t, c.reserveDomainPage("example.com"), "the first page of the host was refused")
	require.True(t, c.reconcileDomainPage("https://example.com/a", "https://example.com./b"),
		"a navigation inside one host was refused as if it were another host")
	require.False(t, c.reserveDomainPage("example.com."), "the charge was not kept on the host it was made for")
}
