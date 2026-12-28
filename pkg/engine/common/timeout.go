package common

import (
	"time"

	"github.com/projectdiscovery/katana/pkg/types"
)

// DefaultPageTimeout is how long one page operation may take when -timeout does
// not say. It is the timeout the standard engine's client is built with, so a
// crawl that leaves -timeout at zero bounds its pages the same way whichever
// engine runs it.
const DefaultPageTimeout = 30 * time.Second

// PageMaxTimeout is how long one page operation may take. The headless and
// hybrid engines bound a page with -timeout, which the standard engine passes to
// its client instead.
//
// Zero is not "no limit". The standard engine's client keeps its own default of
// 30 seconds, and the browser engines build a page context from the value, so a
// zero one is already expired and the page is never navigated. A value of zero
// or less therefore means DefaultPageTimeout in every engine.
func PageMaxTimeout(options *types.Options) time.Duration {
	if options == nil || options.Timeout <= 0 {
		return DefaultPageTimeout
	}
	return time.Duration(options.Timeout) * time.Second
}
