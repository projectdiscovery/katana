package crawler

import "time"

// submitWait is how long a browser test waits for a form submit to reach the
// server. processForm may spend formFillClickStability on the click alone
// before it dispatches anything, so a bound shorter than that fails a loaded
// runner even though the code under test behaved. It is derived from that
// production bound so the two cannot drift apart.
const submitWait = formFillClickStability + 2*time.Second

// pageWait is the page budget a crawler test hands the crawl. The headless
// engine derives its own from pageMaxTimeout, which is 30s when no timeout is
// configured; a test that sets less gives the code under test a budget
// production never would.
const pageWait = 30 * time.Second
