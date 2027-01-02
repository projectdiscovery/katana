package crawler

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"log/slog"
	"net/url"
	"strings"

	graphlib "github.com/dominikbraun/graph"
	"github.com/pkg/errors"
	"github.com/projectdiscovery/katana/pkg/engine/headless/browser"
	"github.com/projectdiscovery/katana/pkg/engine/headless/crawler/diagnostics"
	"github.com/projectdiscovery/katana/pkg/engine/headless/crawler/normalizer/simhash"
	"github.com/projectdiscovery/katana/pkg/engine/headless/types"
)

var emptyPageHash = sha256Hash("")

const simhashThreshold = 2 // Allow up to 2 bits difference

func (c *Crawler) isCorrectNavigation(page *browser.BrowserPage, action *types.Action) (string, *types.PageState, error) {
	currentPageHash, pageState, err := getPageHash(page)
	if err != nil {
		return "", nil, err
	}

	if currentPageHash == action.OriginID {
		return currentPageHash, pageState, nil
	}

	// Origin states are hashed after lazy-content scrolling, so a page reached
	// by history or path replay must be scrolled the same way to match.
	if scrolled, _ := c.revealLazyContent(page); scrolled {
		currentPageHash, pageState, err = getPageHash(page)
		if err != nil {
			return "", nil, err
		}
		if currentPageHash == action.OriginID {
			return currentPageHash, pageState, nil
		}
	}

	// Get the origin page state to compare SimHash
	originPageState, err := c.crawlGraph.GetPageState(action.OriginID)
	if err != nil {
		return "", pageState, fmt.Errorf("failed to get origin page state: %w", err)
	}

	// Allow small DOM changes only at the same state URL, including its query.
	// Pages with different queries can share the same DOM skeleton.
	if pageState != nil && originPageState != nil && sameStateURL(pageState.URL, originPageState.URL) {
		distance := simhash.Distance(pageState.SimHash, originPageState.SimHash)
		if distance <= simhashThreshold {
			c.logger.Debug("Page is similar enough to origin, proceeding",
				slog.String("current_hash", currentPageHash),
				slog.String("origin_hash", action.OriginID),
				slog.Uint64("simhash_distance", uint64(distance)),
			)
			// Treat this page as the origin state to avoid creating a new vertex
			return originPageState.UniqueID, pageState, nil
		}
	}

	return "", pageState, fmt.Errorf("failed to navigate back to origin page: %s != %s", currentPageHash, action.OriginID)
}

func getPageHash(page *browser.BrowserPage) (string, *types.PageState, error) {
	pageState, err := newPageState(page, nil)
	if err == ErrEmptyPage {
		return emptyPageHash, nil, nil
	}
	if err != nil {
		return "", nil, errors.Wrap(err, "could not get page state")
	}
	return pageState.UniqueID, pageState, nil
}

var ErrEmptyPage = errors.New("page is empty")

func newPageState(page *browser.BrowserPage, action *types.Action) (*types.PageState, error) {
	pageInfo, err := page.Info()
	if err != nil {
		return nil, errors.Wrap(err, "could not get page info")
	}
	if pageInfo.URL == "" || pageInfo.URL == "about:blank" {
		return nil, ErrEmptyPage
	}

	outerHTML, err := page.HTML()
	if err != nil {
		return nil, errors.Wrap(err, "could not get html content")
	}

	state := &types.PageState{
		URL:              pageInfo.URL,
		DOM:              outerHTML,
		NavigationAction: action,
		Title:            pageInfo.Title,
	}
	if action != nil {
		state.Depth = action.Depth + 1
	}
	strippedDOM, err := getStrippedDOM(outerHTML)
	if err != nil {
		return nil, errors.Wrap(err, "could not get stripped dom")
	}
	state.StrippedDOM = strippedDOM

	state.UniqueID = stateID(pageInfo.URL, strippedDOM)
	state.SimHash = simhash.Fingerprint(strings.NewReader(strippedDOM), 3)

	return state, nil
}

// stateID returns the identity of the page state at pageURL with strippedDOM.
// The stripped DOM drops attributes and text, so pages at different URLs that
// share a template have the same stripped DOM. The URL keeps them apart: a
// merged state keeps the navigation action of only one of them, and the
// replay path of every other page would be wrong.
func stateID(pageURL, strippedDOM string) string {
	return sha256Hash(stateURL(pageURL) + "\n" + strippedDOM)
}

// stateURL returns the part of a page URL that identifies a state. The
// fragment is dropped: it does not reach the server, and a client-side route
// that changes the page also changes its DOM.
func stateURL(rawURL string) string {
	u, err := url.Parse(rawURL)
	if err != nil {
		return rawURL
	}
	u.Fragment = ""
	u.RawFragment = ""
	return u.String()
}

func sameStateURL(a, b string) bool {
	return stateURL(a) == stateURL(b)
}

func sha256Hash(item string) string {
	hasher := sha256.New()
	hasher.Write([]byte(item))
	hashItem := hex.EncodeToString(hasher.Sum(nil))
	return hashItem
}

func getStrippedDOM(contents string) (string, error) {
	normalized, err := domNormalizer.Apply(contents)
	if err != nil {
		return "", errors.Wrap(err, "could not normalize dom")
	}
	return normalized, nil
}

var ErrNoNavigationPossible = errors.New("no navigation possible")

// navigateBackToStateOrigin implements the logic to navigate back to the state origin
//
// It implements different logics as an optimization to decide
// how to navigate back.
//
//  1. If the action has an element, check if the element is visible on the current page
//     If the element is visible, directly use that to navigate.
//
//  2. If we have browser history, and the page is in the history which was the origin
//     of the action, then we can directly use the browser history to navigate back.
//
// 3. If all else fails, we have the shortest path navigation.
func (c *Crawler) navigateBackToStateOrigin(ctx context.Context, action *types.Action, page *browser.BrowserPage, currentPageHash string) (string, error) {
	c.logger.Debug("Found action with different origin id",
		slog.String("action_origin_id", action.OriginID),
		slog.String("current_page_hash", currentPageHash),
	)

	// Get vertex from the graph
	originPageState, err := c.crawlGraph.GetPageState(action.OriginID)
	if err != nil {
		c.logger.Debug("Failed to get origin page state", slog.String("error", err.Error()))
		return "", err
	}

	// First, check if the element we want to interact with exists on current page
	if action.Element != nil && currentPageHash != emptyPageHash {
		newPageHash, err := c.tryElementNavigation(page, action, currentPageHash, originPageState)
		if err != nil {
			c.logger.Debug("Failed to navigate back to origin page using element", slog.String("error", err.Error()))
		}
		if newPageHash != "" {
			return newPageHash, nil
		}
	}

	// Try to see if we can move back using the browser history
	newPageHash, err := c.tryBrowserHistoryNavigation(ctx, page, originPageState, action)
	if err != nil {
		c.logger.Debug("Failed to navigate back using browser history", slog.String("error", err.Error()))
	}
	if newPageHash != "" {
		return newPageHash, nil
	}

	// Finally try Shortest path walking from root.
	newPageHash, err = c.tryShortestPathNavigation(ctx, action, page, currentPageHash)
	if err != nil {
		return "", err
	}
	if newPageHash == "" {
		return "", ErrNoNavigationPossible
	}
	return newPageHash, nil
}

func (c *Crawler) tryElementNavigation(page *browser.BrowserPage, action *types.Action, currentPageHash string, originPageState *types.PageState) (string, error) {
	element, err := page.ElementX(action.Element.XPath)
	if err != nil {
		return "", err
	}
	visible, err := element.Visible()
	if err != nil {
		return "", err
	}
	if !visible {
		return "", nil
	}

	// Also ensure its interactable
	interactable, err := element.Interactable()
	if err != nil || interactable == nil {
		return "", nil
	}

	// Ensure its the same element
	htmlElement, err := page.GetElementFromXpath(action.Element.XPath)
	if err != nil {
		return "", err
	}
	// Ensure its the same element with stronger identity matching
	if !isElementMatch(htmlElement, action.Element) {
		return "", nil
	}
	info, err := page.Info()
	if err != nil {
		return "", err
	}
	_, stateErr := c.crawlGraph.GetPageState(currentPageHash)
	shortcutStateID := elementShortcutStateID(info.URL, currentPageHash, originPageState, stateErr == nil)
	if shortcutStateID != "" {
		c.logger.Debug("Found target element on current page, proceeding without navigation")
	}
	return shortcutStateID, nil
}

func (c *Crawler) tryFormNavigation(page *browser.BrowserPage, action *types.Action, currentPageHash string, originPageState *types.PageState) (string, error) {
	form, err := liveForm(page, action.Form)
	if err != nil {
		return "", err
	}
	if form == nil {
		return "", nil
	}
	info, err := page.Info()
	if err != nil {
		return "", err
	}
	_, stateErr := c.crawlGraph.GetPageState(currentPageHash)
	shortcutStateID := elementShortcutStateID(info.URL, currentPageHash, originPageState, stateErr == nil)
	if shortcutStateID != "" {
		c.logger.Debug("Found target form on current page, proceeding without navigation")
	}
	return shortcutStateID, nil
}

// liveForm returns the form on the current page matching target by identity,
// with the XPaths of that page. The action keeps the form it was recorded with
// so replayed paths stay compatible with the state they were saved under.
func liveForm(page *browser.BrowserPage, target *types.HTMLForm) (*types.HTMLForm, error) {
	if target == nil {
		return nil, nil
	}
	forms, err := page.GetAllForms()
	if err != nil {
		return nil, err
	}
	return matchingForm(forms, target), nil
}

func matchingForm(forms []*types.HTMLForm, target *types.HTMLForm) *types.HTMLForm {
	if target == nil {
		return nil
	}
	hash := target.Hash()
	for _, form := range forms {
		if form != nil && form.Hash() == hash {
			return form
		}
	}
	return nil
}

func elementShortcutStateID(currentURL, currentPageHash string, originPageState *types.PageState, currentStateKnown bool) string {
	if sameStateURL(currentURL, originPageState.URL) {
		return originPageState.UniqueID
	}
	if currentStateKnown {
		return currentPageHash
	}
	return ""
}

// isElementMatch implements stronger identity matching logic to reduce false positives.
// It treats identical ID as definitive match, otherwise requires both Classes and TextContent
// to match, or enforces at least two matching non-empty attributes.
func isElementMatch(current, target *types.HTMLElement) bool {
	if current == nil || target == nil {
		return false
	}
	// Compare resolved link targets so relative links at different page depths
	// can match when they lead to the same URL. Reject links to different targets.
	if current.Href != target.Href {
		return false
	}
	// Definitive match: identical non-empty IDs
	if current.ID != "" && target.ID != "" && current.ID == target.ID {
		return true
	}
	matchCount := 0

	if current.Classes != "" && target.Classes != "" && current.Classes == target.Classes {
		matchCount++
	}
	if current.TextContent != "" && target.TextContent != "" && current.TextContent == target.TextContent {
		matchCount++
	}
	if current.TagName != "" && target.TagName != "" && current.TagName == target.TagName {
		matchCount++
	}
	// Require at least two matching non-empty attributes for a positive match
	// This ensures stronger identity verification while still allowing reasonable fallbacks
	return matchCount >= 2
}

func (c *Crawler) tryBrowserHistoryNavigation(ctx context.Context, page *browser.BrowserPage, originPageState *types.PageState, action *types.Action) (string, error) {
	canNavigateBack, stepsBack, err := c.isBackNavigationPossible(page, originPageState)
	if err != nil {
		return "", err
	}
	if !canNavigateBack {
		return "", nil
	}

	c.logger.Debug("Navigating back using browser history", slog.Int("steps_back", stepsBack))

	var navigatedSuccessfully bool
	for i := 0; i < stepsBack; i++ {
		err := runWithNavigateBackHook(c.options.Hooks, page, page.NavigateBack)
		if err != nil {
			return "", err
		}
		navigatedSuccessfully = true
	}

	if !navigatedSuccessfully {
		return "", nil
	}

	if err := page.WaitPageLoadHeurisitics(); err != nil {
		c.logger.Debug("Failed to wait for page load after navigating back using browser history", slog.String("error", err.Error()))
	}
	if hasPasswordField(page) {
		if err := c.signInIfNeeded(ctx, page, &types.Action{Type: types.ActionTypeLoadURL, Input: originPageState.URL}); err != nil {
			return "", err
		}
	}
	newPageHash, pageState, err := c.isCorrectNavigation(page, action)
	if c.diagnostics != nil && pageState != nil {
		if err := c.diagnostics.LogPageState(pageState, diagnostics.PreActionPageState); err != nil {
			return "", err
		}
	}
	if err != nil {
		return "", err
	}
	return newPageHash, nil
}

func (c *Crawler) isBackNavigationPossible(page *browser.BrowserPage, originPage *types.PageState) (bool, int, error) {
	history, err := page.GetNavigationHistory()
	if err != nil {
		return false, 0, err
	}
	if len(history.Entries) == 0 {
		return false, 0, nil
	}

	currentIndex := history.CurrentIndex
	for i, entry := range history.Entries {
		if entry.URL == originPage.URL && originPage.Title == entry.Title {
			stepsBack := currentIndex - i
			return true, stepsBack, nil
		}
	}
	return false, 0, nil
}

func (c *Crawler) tryShortestPathNavigation(ctx context.Context, action *types.Action, page *browser.BrowserPage, currentPageHash string) (string, error) {
	c.logger.Debug("Trying Shortest path to navigate back to origin page", slog.String("action_origin_id", action.OriginID), slog.String("current_page_hash", currentPageHash))

	actions, err := c.crawlGraph.ShortestPath(currentPageHash, action.OriginID)
	if err != nil {
		if errors.Is(err, graphlib.ErrTargetNotReachable) {
			c.logger.Debug("Target not reachable, reaching from blank state",
				slog.String("action_origin_id", action.OriginID),
			)

			actions, err = c.crawlGraph.ShortestPath(emptyPageHash, action.OriginID)
			if err != nil {
				return "", errors.Wrap(err, "could not find path to origin page")
			}
		} else {
			return "", errors.Wrap(err, "failed to find shortest path")
		}
	}
	c.logger.Debug("Found actions to traverse",
		slog.Any("actions", actions),
	)
	for i, pathAction := range actions {
		if err := c.executeCrawlStateAction(ctx, pathAction, page); err != nil {
			return "", err
		}
		if hasPasswordField(page) {
			if err := c.signInIfNeeded(ctx, page, pathAction); err != nil {
				return "", err
			}
		}
		// Intermediate states were scrolled when discovered, so the next
		// hop may target a lazily revealed element.
		if i < len(actions)-1 {
			_, _ = c.revealLazyContent(page)
		}
	}
	newPageHash, pageState, err := c.isCorrectNavigation(page, action)
	if err != nil && (action.Element != nil || action.Form != nil) && pageState != nil {
		// the site can answer the same path with another state once a cookie
		// is set, such as a welcome dialog that stays closed; the element or
		// form, matched by identity, is what the action needs
		if originPageState, stateErr := c.crawlGraph.GetPageState(action.OriginID); stateErr == nil {
			var shortcut string
			switch {
			case action.Element != nil:
				shortcut, _ = c.tryElementNavigation(page, action, pageState.UniqueID, originPageState)
			case action.Form != nil:
				shortcut, _ = c.tryFormNavigation(page, action, pageState.UniqueID, originPageState)
			}
			if shortcut != "" {
				c.logger.Debug("Replayed path reached another state, acting on the matching target")
				newPageHash, err = shortcut, nil
			}
		}
	}
	if c.diagnostics != nil && pageState != nil {
		if err := c.diagnostics.LogPageState(pageState, diagnostics.PreActionPageState); err != nil {
			return "", err
		}
	}
	if err != nil {
		return "", err
	}
	return newPageHash, nil
}
