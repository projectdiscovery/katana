package crawler

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"strconv"
	"strings"
	"time"

	"github.com/projectdiscovery/katana/pkg/engine/headless/browser"
	"github.com/projectdiscovery/katana/pkg/engine/headless/types"
	"github.com/projectdiscovery/rod"
	"github.com/projectdiscovery/rod/lib/proto"
)

type interactiveExplorer struct {
	crawler  *Crawler
	page     *browser.BrowserPage
	ctx      context.Context
	rootURL  string
	visited  map[string]struct{}
	attempts int
	success  int
	failures int
}

// reserveAction counts one click toward InteractionMaxActions.
// Returns false when the budget is already exhausted (attempts unchanged).
func (e *interactiveExplorer) reserveAction() bool {
	if limit := e.crawler.options.InteractionMaxActions; limit > 0 && e.attempts >= limit {
		return false
	}
	e.attempts++
	return true
}

func (c *Crawler) crawlInteractive(ctx context.Context, rootURL string) error {
	if !c.allowsNavigation(&types.Action{Type: types.ActionTypeLoadURL, Input: rootURL}) {
		c.logger.Debug("Skipping interactive crawl past the per-domain page limit",
			slog.String("url", rootURL),
			slog.Int("max_domain_pages", c.options.MaxDomainPages),
		)
		return nil
	}
	page, err := c.launcher.GetPageFromPool()
	if err != nil {
		return err
	}
	originalPage := page.CurrentPage()
	defer func() {
		page.SetPage(originalPage)
		c.launcher.PutBrowserToPool(page)
	}()
	page.SetPage(originalPage.Context(ctx))
	// the root load is the interactive crawl's first request to the site
	if err := c.waitForNavigation(ctx, &types.Action{Type: types.ActionTypeLoadURL, Input: rootURL}, page); err != nil {
		c.releaseDomainPage(hostOfURL(rootURL))
		return err
	}
	if err := page.Timeout(c.options.PageMaxTimeout).Navigate(rootURL); err != nil {
		return err
	}
	if err := page.WaitPageLoadHeurisitics(); err != nil {
		return err
	}
	e := &interactiveExplorer{crawler: c, page: page, ctx: ctx, rootURL: rootURL, visited: make(map[string]struct{})}
	err = e.explore(0, nil)
	c.logger.Info("interactive crawl finished", slog.Int("states", len(e.visited)), slog.Int("attempts", e.attempts), slog.Int("successful_clicks", e.success), slog.Int("failed_clicks", e.failures))
	return err
}

func (e *interactiveExplorer) explore(depth int, path []*types.HTMLElement) error {
	if err := e.ctx.Err(); err != nil {
		return err
	}
	stateID, pageURL, err := interactiveState(e.page)
	if err != nil {
		return err
	}
	if _, ok := e.visited[stateID]; ok {
		return nil
	}
	if limit := e.crawler.options.InteractionMaxStates; limit > 0 && len(e.visited) >= limit {
		return nil
	}
	e.visited[stateID] = struct{}{}
	if depth >= e.crawler.options.InteractionDepth {
		return nil
	}

	candidates, err := e.candidates(pageURL)
	if err != nil {
		return err
	}
	needsRestore := false
	for _, candidate := range candidates {
		if err := e.ctx.Err(); err != nil {
			return err
		}
		// Recreate the parent only after one of our clicks changed it. Pages
		// with rotating ads or clocks can mutate between two observations.
		// Restore path clicks count toward InteractionMaxActions so the budget
		// stays honest when replaying deep UI paths.
		if needsRestore {
			if err := e.restore(path, stateID, pageURL); err != nil {
				e.crawler.logger.Debug("could not restore interactive state", slog.String("error", err.Error()))
				e.failures++
				return nil
			}
			needsRestore = false
		}
		// judged live, before the click uses the budget: a control may have
		// changed since it was collected, and a submit control posts to the
		// target of its form
		if e.destructive(candidate) {
			continue
		}
		var reservedHost string
		if candidate.Href != "" {
			if !e.crawler.allowsNavigation(&types.Action{Type: types.ActionTypeLeftClick, Element: candidate}) {
				e.crawler.logger.Debug("Skipping interactive link past the per-domain page limit",
					slog.String("url", candidate.Href),
					slog.Int("max_domain_pages", e.crawler.options.MaxDomainPages),
				)
				continue
			}
			if e.crawler.options.MaxDomainPages > 0 {
				reservedHost = hostOfURL(candidate.Href)
			}
		}
		if !e.reserveAction() {
			if reservedHost != "" {
				e.crawler.releaseDomainPage(reservedHost)
			}
			return nil
		}
		beforeTabs, _ := e.page.Browser.Pages()
		if err := e.click(candidate); err != nil {
			if reservedHost != "" {
				e.crawler.releaseDomainPage(reservedHost)
			}
			e.failures++
			e.crawler.logger.Debug("interactive click failed", slog.String("xpath", candidate.XPath), slog.String("error", err.Error()))
			continue
		}
		e.success++
		e.settle(stateID)
		if err := e.explorePopup(beforeTabs, depth+1); err != nil {
			// One broken window.open must not abort sibling exploration.
			if ctxErr := e.ctx.Err(); ctxErr != nil {
				return ctxErr
			}
			e.failures++
			e.crawler.logger.Debug("popup exploration failed", slog.String("error", err.Error()))
		}
		newID, newURL, err := interactiveState(e.page)
		if err != nil {
			e.failures++
			needsRestore = true
			continue
		}
		needsRestore = newID != stateID || newURL != pageURL
		if e.crawler.options.ScopeValidator != nil && !e.crawler.options.ScopeValidator(newURL) {
			continue
		}
		if newID != stateID {
			if err := e.explore(depth+1, appendPath(path, candidate)); err != nil {
				return err
			}
		}
	}
	return nil
}

func (e *interactiveExplorer) explorePopup(before rod.Pages, depth int) error {
	seen := make(map[proto.TargetTargetID]struct{}, len(before))
	for _, page := range before {
		seen[page.TargetID] = struct{}{}
	}
	pages, err := e.page.Browser.Pages()
	if err != nil {
		if ctxErr := e.ctx.Err(); ctxErr != nil {
			return ctxErr
		}
		e.failures++
		e.crawler.logger.Debug("could not list browser pages for popup exploration", slog.String("error", err.Error()))
		return nil
	}
	for _, page := range pages {
		if _, existed := seen[page.TargetID]; existed {
			continue
		}
		info, err := page.Info()
		if err != nil || info.OpenerID != e.page.TargetID {
			continue
		}
		if err := e.exploreOpenedPage(page, depth); err != nil {
			if ctxErr := e.ctx.Err(); ctxErr != nil {
				return ctxErr
			}
			e.failures++
			e.crawler.logger.Debug("popup exploration failed", slog.String("error", err.Error()))
			continue
		}
	}
	return nil
}

func (e *interactiveExplorer) exploreOpenedPage(page *rod.Page, depth int) error {
	defer func() { _ = page.Close() }()
	// Install Fetch interception and page hooks immediately — before waiting
	// for a non-blank URL — so the popup's first navigation and early
	// subresources can be paused for scoped headers.
	// A reload after the URL is known covers the race where the document
	// request already left before we attached.
	popup, err := e.crawler.launcher.AdoptPopup(page.Context(e.ctx), e.page.Browser)
	if err != nil {
		return err
	}
	var popupURL string
	deadline := time.Now().Add(time.Second)
	for time.Now().Before(deadline) && e.ctx.Err() == nil {
		info, err := popup.Info()
		if err != nil {
			return err
		}
		popupURL = info.URL
		if popupURL != "" && popupURL != "about:blank" {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if popupURL == "" || popupURL == "about:blank" {
		e.crawler.logger.Debug("popup has no navigable URL")
		return nil
	}
	if validate := e.crawler.options.ScopeValidator; validate != nil && !validate(popupURL) {
		return nil
	}
	if !e.crawler.allowsNavigation(&types.Action{Type: types.ActionTypeLoadURL, Input: popupURL}) {
		e.crawler.logger.Debug("Skipping interactive popup past the per-domain page limit",
			slog.String("url", popupURL),
			slog.Int("max_domain_pages", e.crawler.options.MaxDomainPages),
		)
		return nil
	}
	// the popup is opened, then loaded again here, so the reload is charged the
	// navigation it sends
	if err := e.crawler.waitForNavigation(e.ctx, &types.Action{Type: types.ActionTypeLoadURL, Input: popupURL}, popup); err != nil {
		e.crawler.releaseDomainPage(hostOfURL(popupURL))
		return err
	}
	if err := popup.Timeout(e.crawler.options.PageMaxTimeout).Navigate(popupURL); err != nil {
		return err
	}
	if err := popup.WaitPageLoadHeurisitics(); err != nil {
		return err
	}
	child := &interactiveExplorer{
		crawler: e.crawler, page: popup, ctx: e.ctx, rootURL: popupURL,
		visited: e.visited, attempts: e.attempts, success: e.success, failures: e.failures,
	}
	err = child.explore(depth, nil)
	e.attempts, e.success, e.failures = child.attempts, child.success, child.failures
	return err
}

func appendPath(path []*types.HTMLElement, element *types.HTMLElement) []*types.HTMLElement {
	result := make([]*types.HTMLElement, len(path)+1)
	copy(result, path)
	result[len(path)] = element
	return result
}

func (e *interactiveExplorer) candidates(pageURL string) ([]*types.HTMLElement, error) {
	items, err := e.page.GetInteractiveElements(e.crawler.options.InteractionSelector, e.crawler.options.InteractionExclude)
	if err != nil {
		return nil, err
	}
	// Event listeners on non-semantic nodes are additional click candidates.
	listeners, err := e.page.GetClickListenerElements()
	if err == nil {
		items = append(items, listeners...)
	}
	if e.crawler.options.InteractionExclude != "" {
		paths := make([]string, 0, len(items))
		for _, item := range items {
			if key := interactiveKey(item); key != "" {
				paths = append(paths, key)
			}
		}
		encoded, _ := json.Marshal(paths)
		value, err := e.page.Eval(`() => ` + string(encoded) + `.filter(key => {
			const el = key.startsWith('shadow:') ? window._resolveShadowPath(key.slice(7)) : document.evaluate(key, document, null, XPathResult.FIRST_ORDERED_NODE_TYPE, null).singleNodeValue;
			return el && !window._closestAcrossShadowRoots(el, ` + strconv.Quote(e.crawler.options.InteractionExclude) + `);
		})`)
		if err != nil {
			return nil, err
		}
		var allowed []string
		if err := value.Value.Unmarshal(&allowed); err != nil {
			return nil, err
		}
		keep := make(map[string]struct{}, len(allowed))
		for _, path := range allowed {
			keep[path] = struct{}{}
		}
		filtered := items[:0]
		for _, item := range items {
			if item != nil {
				if _, ok := keep[interactiveKey(item)]; ok {
					filtered = append(filtered, item)
				}
			}
		}
		items = filtered
	}
	seen := make(map[string]struct{}, len(items))
	result := make([]*types.HTMLElement, 0, len(items))
	for _, item := range items {
		if item == nil || interactiveKey(item) == "" || isElementDisabledInteractive(item) || isLogoutPage(item) {
			continue
		}
		// the explorer clicks what the crawl actions would, so it keeps to the
		// same gate
		if !e.crawler.options.AllowDestructiveActions && isDestructiveElement(item) {
			continue
		}
		if item.TagName == "A" && item.Attributes["href"] != "" {
			target, ok := resolveHTTPLink(item.Attributes["href"], pageURL)
			if !ok {
				continue
			}
			if validate := e.crawler.options.ScopeValidator; validate != nil && !validate(target) {
				continue
			}
			item.Href = target
		}
		key := interactiveKey(item)
		if _, ok := seen[key]; ok {
			continue
		}
		seen[key] = struct{}{}
		result = append(result, item)
	}
	return result, nil
}

// isElementDisabledInteractive reports whether a control is disabled: the
// collected flag covers a control inside a disabled fieldset as well as one
// with its own attribute, and aria-disabled accepts the values a page writes.
func isElementDisabledInteractive(item *types.HTMLElement) bool {
	if item.Disabled {
		return true
	}
	if item.Attributes == nil {
		return false
	}
	if _, ok := item.Attributes["disabled"]; ok {
		return true
	}
	switch strings.ToLower(item.Attributes["aria-disabled"]) {
	case "true", "1":
		return true
	}
	return false
}

// destructive reports whether clicking item now looks irreversible and the
// destructive-action gate is on. It reads the live control, not the one that was
// collected, and the submission target of a submit control.
func (e *interactiveExplorer) destructive(item *types.HTMLElement) bool {
	if e.crawler.options.AllowDestructiveActions {
		return false
	}
	if isDestructiveElement(item) {
		return true
	}
	// the live metadata decides; a failed or empty read is not a pass
	live, err := elementDataFor(e.page, item)
	if err != nil || live == nil || live.TagName == "" || isDestructiveElement(live) {
		return true
	}
	var el *rod.Element
	if item.ShadowRoot {
		// an element inside an open shadow root has no XPath from the
		// document, so the page resolves the path the collector recorded
		// the same deadline as the document branch: a path that no longer
		// resolves is a null lookup, and rod retries one until its own
		// timeout, which is not the crawl's
		el, err = e.page.Context(e.ctx).Timeout(e.crawler.options.PageMaxTimeout).ElementByJS(&rod.EvalOptions{
			JS: `() => window._resolveShadowPath(` + strconv.Quote(item.ShadowPath) + `)`,
		})
	} else {
		el, err = e.page.Context(e.ctx).Timeout(e.crawler.options.PageMaxTimeout).ElementX(item.XPath)
	}
	if err != nil {
		// the control cannot be judged, so it is not clicked
		return true
	}
	return isDestructiveSubmitTarget(el)
}

func (e *interactiveExplorer) click(item *types.HTMLElement) error {
	if err := e.ctx.Err(); err != nil {
		return err
	}
	// restore replays clicks through here too
	if e.destructive(item) {
		return fmt.Errorf("skipping destructive control %s", item.XPath)
	}
	// a click sends the request a link or a script makes, so it is charged the
	// same wait a queued click is: a link carries its target, and a control that
	// names none is charged to the page it is made on
	if err := e.crawler.waitForNavigation(e.ctx, &types.Action{Type: types.ActionTypeLeftClick, Element: item}, e.page); err != nil {
		return err
	}
	page := e.page.Page.Context(e.ctx).Timeout(e.crawler.options.PageMaxTimeout)
	value, err := page.Eval(`() => {
		const el = ` + elementLookupJS(item) + `;
		if (!el) return {error: 'element disappeared'};
		if (el.tagName !== ` + strconv.Quote(item.TagName) + ` || (` + strconv.Quote(item.ID) + ` && el.id !== ` + strconv.Quote(item.ID) + `)) return {error: 'element identity changed'};
		// :disabled covers a control inside a disabled fieldset, which el.disabled does not
		if (el.matches(':disabled') || ['true', '1'].includes((el.getAttribute('aria-disabled') || '').toLowerCase())) return {error: 'element is disabled'};
		el.scrollIntoView({block: 'center', inline: 'center', behavior: 'instant'});
		const style = getComputedStyle(el);
		const rect = el.getBoundingClientRect();
		if (style.display === 'none' || style.visibility === 'hidden' || style.pointerEvents === 'none' || !rect.width || !rect.height) return {error: 'element is not visible'};
		const x = rect.left + rect.width / 2, y = rect.top + rect.height / 2;
		// a document hit test stops at the host of a shadow root, so the root
		// the control lives in answers the point instead
		const root = el.getRootNode();
		const top = root.elementFromPoint ? root.elementFromPoint(x, y) : document.elementFromPoint(x, y);
		if (!top || !(top === el || el.contains(top))) return {error: 'element is covered'};
		return {x, y};
	}`)
	if err != nil {
		return err
	}
	var point struct {
		X     float64 `json:"x"`
		Y     float64 `json:"y"`
		Error string  `json:"error"`
	}
	if err := value.Value.Unmarshal(&point); err != nil {
		return err
	}
	if point.Error != "" {
		return fmt.Errorf("%s", point.Error)
	}
	if err := (proto.InputDispatchMouseEvent{Type: proto.InputDispatchMouseEventTypeMouseMoved, X: point.X, Y: point.Y}).Call(page); err != nil {
		return err
	}
	if err := (proto.InputDispatchMouseEvent{Type: proto.InputDispatchMouseEventTypeMousePressed, X: point.X, Y: point.Y, Button: proto.InputMouseButtonLeft, ClickCount: 1}).Call(page); err != nil {
		return err
	}
	return (proto.InputDispatchMouseEvent{Type: proto.InputDispatchMouseEventTypeMouseReleased, X: point.X, Y: point.Y, Button: proto.InputMouseButtonLeft, ClickCount: 1}).Call(page)
}

func (e *interactiveExplorer) settle(previous string) {
	limit := e.crawler.options.InteractionSettle
	if limit <= 0 {
		return
	}
	deadline := time.Now().Add(limit)
	for time.Now().Before(deadline) && e.ctx.Err() == nil {
		current, _, err := interactiveState(e.page)
		if err == nil && current != previous {
			// Give newly requested chunks a short chance to finish after DOM change.
			_ = e.page.Timeout(time.Until(deadline)).WaitIdle(200 * time.Millisecond)
			return
		}
		time.Sleep(100 * time.Millisecond)
	}
}

func (e *interactiveExplorer) restore(path []*types.HTMLElement, expected, expectedURL string) error {
	if _, currentURL, err := interactiveState(e.page); err == nil && currentURL != expectedURL {
		if err := e.page.Timeout(e.crawler.options.PageMaxTimeout).NavigateBack(); err == nil {
			_ = e.page.WaitPageLoadHeurisitics()
			if state, _, err := interactiveState(e.page); err == nil && state == expected {
				return nil
			}
		}
	}
	// the return to the state origin is a request to the site too, and it runs
	// on the crawl's context so a cancelled crawl does not sit out the delay
	if err := e.crawler.waitForNavigation(e.ctx, &types.Action{Type: types.ActionTypeLoadURL, Input: e.rootURL}, nil); err != nil {
		return err
	}
	if err := e.page.Timeout(e.crawler.options.PageMaxTimeout).Navigate(e.rootURL); err != nil {
		return err
	}
	if err := e.page.WaitPageLoadHeurisitics(); err != nil {
		return err
	}
	for _, item := range path {
		// judged before it is charged: a refused control costs no budget
		if e.destructive(item) {
			return fmt.Errorf("skipping destructive control %s", item.XPath)
		}
		if !e.reserveAction() {
			return fmt.Errorf("interaction action budget exhausted during restore")
		}
		before, _, err := interactiveState(e.page)
		if err != nil {
			return err
		}
		if err := e.click(item); err != nil {
			return err
		}
		e.settle(before)
	}
	actual, _, err := interactiveState(e.page)
	if err != nil {
		return err
	}
	if actual != expected {
		return fmt.Errorf("restored a different UI state: %s != %s", actual, expected)
	}
	return nil
}

func interactiveState(page *browser.BrowserPage) (string, string, error) {
	// Hash in the browser to avoid repeatedly transferring a potentially huge
	// DOM across CDP while waiting for an interaction to settle.
	value, err := page.Eval(`async () => {
		const url = location.href;
		const dom = document.documentElement ? document.documentElement.outerHTML : '';
		const input = url + '\0' + dom;
		if (crypto.subtle) {
			const digest = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(input));
			return url + '\0' + Array.from(new Uint8Array(digest), b => b.toString(16).padStart(2, '0')).join('');
		}
		let a = 2166136261, b = 1664525;
		for (let i = 0; i < input.length; i++) {
			a = Math.imul(a ^ input.charCodeAt(i), 16777619);
			b = Math.imul(b ^ input.charCodeAt(i), 2246822519);
		}
		return url + '\0' + input.length + ':' + (a >>> 0).toString(16) + ':' + (b >>> 0).toString(16);
	}`)
	if err != nil {
		return "", "", err
	}
	url, hash, ok := strings.Cut(value.Value.Str(), "\x00")
	if !ok {
		return "", "", fmt.Errorf("invalid browser state fingerprint")
	}
	return hash, url, nil
}

// interactiveKey identifies a candidate by the route that reaches it. An XPath
// is only unique inside the document, so two controls that live in different
// shadow roots of the same shape share one; the shadow path tells them apart.
func interactiveKey(item *types.HTMLElement) string {
	if item == nil {
		return ""
	}
	if item.ShadowRoot {
		return "shadow:" + item.ShadowPath
	}
	return item.XPath
}

// elementLookupJS is the page-side expression that reaches a collected
// element: an XPath from the document, or the recorded shadow path for an
// element a document query cannot see.
func elementLookupJS(item *types.HTMLElement) string {
	if item.ShadowRoot {
		return `window._resolveShadowPath(` + strconv.Quote(item.ShadowPath) + `)`
	}
	return `document.evaluate(` + strconv.Quote(item.XPath) + `, document, null, XPathResult.FIRST_ORDERED_NODE_TYPE, null).singleNodeValue`
}
