package crawler

import (
	"context"
	"log/slog"
	"time"

	"github.com/projectdiscovery/katana/pkg/engine/headless/browser"
	"github.com/projectdiscovery/katana/pkg/engine/headless/types"
	"github.com/projectdiscovery/rod"
	"github.com/projectdiscovery/rod/lib/proto"
)

// popupWait bounds how long a new tab is waited for after an action. A tab a
// page opens opens before or with the action's own response, so a short window
// catches it without charging the crawl a full page timeout for an action that
// opens nothing.
const popupWait = 750 * time.Millisecond

// popupPoll is the step at which the browser's page list is read while waiting
// for a tab to appear and for its URL to be known.
const popupPoll = 50 * time.Millisecond

// followNewTabs queues the destination of every tab the action opened and
// closes that tab.
//
// A form with target=_blank, or a click whose handler calls window.open, does
// not navigate the page the crawler is bound to: the destination lands in a
// tab nothing reads, so it is never crawled, and the tab stays open over the
// page, where it takes part in the state capture that decides whether the page
// changed. Reading the tab's URL as a navigation and closing it puts the
// destination back in the crawl and leaves one page in the browser.
func (c *Crawler) followNewTabs(ctx context.Context, page *browser.BrowserPage, before rod.Pages, depth int) {
	seen := make(map[proto.TargetTargetID]struct{}, len(before))
	for _, opened := range before {
		seen[opened.TargetID] = struct{}{}
	}

	deadline := time.Now().Add(popupWait)
	// every browser call below runs under this deadline. Pages, Info and Close
	// otherwise run on the browser's own context, which for a pooled browser
	// is the background one, so a browser that stops answering blocks the call
	// itself and the deadline check at the end of the loop never runs.
	waitCtx, cancel := context.WithDeadline(ctx, deadline)
	defer cancel()
	pageBrowser := page.Browser.Context(waitCtx)
	queued := make(map[string]struct{})
	for {
		// a tab this page opened whose document has not loaded yet keeps the
		// wait going; once none is left there is nothing to wait for, so an
		// action that opened nothing does not pay the whole window
		pending := false
		pages, err := pageBrowser.Pages()
		if err != nil {
			c.logger.Debug("could not list browser pages after an action", slog.String("error", err.Error()))
			return
		}
		for _, opened := range pages {
			if _, existed := seen[opened.TargetID]; existed {
				continue
			}
			info, err := opened.Context(waitCtx).Info()
			if err != nil {
				continue
			}
			// only the tabs this page opened belong to this action
			if info.OpenerID != page.TargetID {
				continue
			}
			target := info.URL
			if target == "" || target == "about:blank" {
				// the tab exists but its document has not loaded yet: it is
				// read again on the next step of the wait
				pending = true
				continue
			}
			seen[opened.TargetID] = struct{}{}
			// the tab is closed first: a page that keeps the tab open keeps a
			// second document alive for the rest of the crawl
			if err := opened.Context(waitCtx).Close(); err != nil {
				c.logger.Debug("could not close a tab an action opened", slog.String("error", err.Error()))
			}
			if _, dup := queued[target]; dup {
				continue
			}
			queued[target] = struct{}{}
			c.queueNewTab(ctx, target, depth)
		}
		if !pending {
			return
		}
		if time.Now().After(deadline) {
			return
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(popupPoll):
		}
	}
}

// queueNewTab offers the destination a tab was opened at as a navigation, so
// the page it names is crawled like any other link on the page.
func (c *Crawler) queueNewTab(ctx context.Context, target string, depth int) {
	if c.options.ScopeValidator != nil && !c.options.ScopeValidator(target) {
		c.logger.Debug("Skipping the destination of a new tab outside the crawl scope", slog.String("url", target))
		return
	}
	if c.options.MaxDepth > 0 && depth > c.options.MaxDepth {
		c.logger.Debug("Skipping the destination of a new tab past the depth limit", slog.String("url", target))
		return
	}
	action := &types.Action{
		Type:  types.ActionTypeLoadURL,
		Input: target,
		Depth: depth,
	}
	if err := c.crawlQueue.Offer(action); err != nil {
		c.logger.Debug("could not queue the destination of a new tab",
			slog.String("url", target),
			slog.String("error", err.Error()),
		)
	}
}
