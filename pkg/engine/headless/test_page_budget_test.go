package headless_test

import "time"

// pageWait is the page budget these tests hand the crawl. The headless engine
// derives its own from pageMaxTimeout, which is 30s when no timeout is
// configured, so a test that sets less gives the code under test a budget
// production never would and fails a loaded runner the crawl itself would pass.
const pageWait = 30 * time.Second
