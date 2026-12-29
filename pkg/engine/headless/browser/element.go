package browser

import (
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/pkg/errors"
	"github.com/projectdiscovery/katana/pkg/engine/headless/types"
	"github.com/projectdiscovery/rod"
)

const (
	// buttonsCSSSelector is the css selector for all buttons
	buttonsCSSSelector = "button, input[type='button'], input[type='submit']"
	// linksCSSSelector is the css selector for all anchor tags
	linksCSSSelector = "a"
)

type pageScrollMetrics struct {
	Top      float64 `json:"top"`
	Height   float64 `json:"height"`
	Viewport float64 `json:"viewport"`
}

const readScrollMetricsScript = `() => {
  const root = document.scrollingElement || document.documentElement;
  const bodyHeight = document.body ? document.body.scrollHeight : 0;
  return {
    top: window.scrollY || root.scrollTop || 0,
    height: Math.max(root.scrollHeight || 0, bodyHeight),
    viewport: window.innerHeight || root.clientHeight || 0,
  };
}`

// RevealLazyContent performs a bounded number of viewport-sized scrolls before
// navigation discovery. This activates common infinite-scroll and lazy-render
// handlers while retaining a hard work limit for pages that never stop growing.
func (b *BrowserPage) RevealLazyContent(maxSteps int, settle time.Duration) (int, error) {
	if maxSteps <= 0 {
		return 0, nil
	}
	if settle < 0 {
		settle = 0
	}

	steps := 0
	for steps < maxSteps {
		before, err := b.readScrollMetrics()
		if err != nil {
			return steps, err
		}
		if before.Height <= before.Viewport+lazyScrollPixelTolerance {
			// Nothing to scroll, so no scroll handlers can fire.
			break
		}
		if _, err := b.Eval(`() => {
  const root = document.scrollingElement || document.documentElement;
  const viewport = window.innerHeight || root.clientHeight || 1;
  window.scrollBy(0, Math.max(1, viewport - 64));
}`); err != nil {
			return steps, err
		}
		steps++

		if err := b.waitSettle(settle); err != nil {
			return steps, err
		}
		after, err := b.readScrollMetrics()
		if err != nil {
			return steps, err
		}
		if shouldStopLazyScroll(before, after) {
			stable, err := b.lazyContentStable(after, settle)
			if err != nil {
				return steps, err
			}
			if stable {
				break
			}
		}
	}
	return steps, nil
}

// lazyScrollStableChecks is how many extra settle periods the page must stay
// unchanged at the bottom before scrolling stops, so lazy-load responses that
// land after the first settle are still revealed before discovery.
const lazyScrollStableChecks = 2

// lazyContentStable re-samples a page that looks fully scrolled and reports
// whether it stayed at the bottom without growing. These checks do not count
// as scroll steps.
func (b *BrowserPage) lazyContentStable(last pageScrollMetrics, settle time.Duration) (bool, error) {
	for i := 0; i < lazyScrollStableChecks; i++ {
		if err := b.waitSettle(settle); err != nil {
			return false, err
		}
		current, err := b.readScrollMetrics()
		if err != nil {
			return false, err
		}
		if !shouldStopLazyScroll(last, current) {
			return false, nil
		}
	}
	return true, nil
}

func (b *BrowserPage) waitSettle(settle time.Duration) error {
	if settle <= 0 {
		return nil
	}
	timer := time.NewTimer(settle)
	defer timer.Stop()
	select {
	case <-timer.C:
		return nil
	case <-b.GetContext().Done():
		return b.GetContext().Err()
	}
}

func (b *BrowserPage) readScrollMetrics() (pageScrollMetrics, error) {
	value, err := b.Eval(readScrollMetricsScript)
	if err != nil {
		return pageScrollMetrics{}, err
	}
	var metrics pageScrollMetrics
	if err := value.Value.Unmarshal(&metrics); err != nil {
		return pageScrollMetrics{}, err
	}
	return metrics, nil
}

const lazyScrollPixelTolerance = 2

func shouldStopLazyScroll(before, after pageScrollMetrics) bool {
	atBottom := after.Top+after.Viewport >= after.Height-lazyScrollPixelTolerance
	heightDidNotGrow := after.Height <= before.Height+lazyScrollPixelTolerance
	return atBottom && heightDidNotGrow
}

// isElementDisabled checks if a button element is disabled
func isElementDisabled(element *types.HTMLElement) bool {
	if element.Attributes == nil {
		return false
	}

	// Standard HTML disabled attribute
	if _, disabled := element.Attributes["disabled"]; disabled {
		return true
	}

	// Tailwind or framework class-based detection
	if classAttr, ok := element.Attributes["class"]; ok {
		classList := strings.Fields(classAttr)
		for _, class := range classList {
			if class == "cursor-not-allowed" || class == "pointer-events-none" {
				return true
			}
		}
	}

	// Optionally support ARIA disabled
	if aria, ok := element.Attributes["aria-disabled"]; ok && (aria == "true" || aria == "1") {
		return true
	}

	return false
}

// FindNavigation attempts to find more navigations on the page which could
// be done to find more links and pages.
//
// This includes the following -
//  1. Forms
//  2. Buttons
//  3. Links
//  4. Elements with event listeners
//
// The navigations found are unique across the page. The caller
// needs to ensure they are unique globally before doing further actions with details.
func (b *BrowserPage) FindNavigations() ([]*types.Action, error) {
	unique := make(map[string]struct{})

	navigations := make([]*types.Action, 0)

	forms, err := b.GetAllForms()
	if err != nil {
		return nil, errors.Wrap(err, "could not get forms")
	}
	for _, form := range forms {
		for _, element := range form.Elements {
			if element.TagName != "BUTTON" {
				continue
			}
			// TODO: Check if this button is already in the unique map
			// and if so remove it
			unique[element.Hash()] = struct{}{}
		}
		hash := form.Hash()
		if _, found := unique[hash]; found {
			continue
		}
		unique[hash] = struct{}{}

		navigations = append(navigations, &types.Action{
			Type: types.ActionTypeFillForm,
			Form: form,
		})
	}

	buttons, err := b.GetAllElements(buttonsCSSSelector)
	if err != nil {
		return nil, errors.Wrap(err, "could not get buttons")
	}
	for _, button := range buttons {
		if isElementDisabled(button) {
			continue
		}

		hash := button.Hash()
		button.MD5Hash = hash

		if _, found := unique[hash]; found {
			continue
		}
		unique[hash] = struct{}{}
		navigations = append(navigations, &types.Action{
			Type:    types.ActionTypeLeftClick,
			Element: button,
		})
	}

	scopeValidator := b.launcher.ScopeValidator()
	links, err := b.GetAllElements(linksCSSSelector)
	if err != nil {
		return nil, errors.Wrap(err, "could not get links")
	}
	info, err := b.Info()
	if err != nil {
		return nil, errors.Wrap(err, "could not get page info")
	}
	for _, link := range links {
		href := link.Attributes["href"]
		if href == "" {
			continue
		}

		resolvedHref, err := resolveURL(info.URL, href)
		if err != nil {
			continue
		}

		u, err := url.Parse(resolvedHref)
		if err != nil {
			continue
		}
		if u.Scheme != "http" && u.Scheme != "https" {
			continue
		}
		if !scopeValidator(resolvedHref) {
			continue
		}

		hash := link.Hash()
		link.MD5Hash = hash

		if _, found := unique[hash]; found {
			continue
		}
		unique[hash] = struct{}{}
		if link.ShadowRoot {
			// an XPath cannot address an element inside a shadow root, so the
			// page it points at is loaded by URL instead of clicked; the
			// destination is the same one the click would reach
			navigations = append(navigations, &types.Action{
				Type:  types.ActionTypeLoadURL,
				Input: resolvedHref,
			})
			continue
		}
		navigations = append(navigations, &types.Action{
			Type:    types.ActionTypeLeftClick,
			Element: link,
		})
	}

	eventListeners, err := b.GetEventListeners()
	if err != nil {
		return nil, errors.Wrap(err, "could not get event listeners")
	}
	for _, listener := range eventListeners {
		if _, found := relevantEventListeners[listener.Type]; !found {
			continue
		}
		if listener.Element == nil {
			continue
		}
		hash := listener.Element.Hash()
		listener.Element.MD5Hash = hash
		if _, found := unique[hash]; found {
			continue
		}
		unique[hash] = struct{}{}
		navigations = append(navigations, types.ActionFromEventListener(listener))
	}

	navLinks, err := b.GetNavigatedLinks()
	if err == nil {
		for _, link := range navLinks {
			if link.URL == "" {
				continue
			}
			resolved, err := resolveURL(info.URL, link.URL)
			if err != nil {
				continue
			}
			if _, found := unique[resolved]; found {
				continue
			}
			unique[resolved] = struct{}{}
			navigations = append(navigations, &types.Action{
				Type:  types.ActionTypeLoadURL,
				Input: resolved,
			})
		}
	}

	return b.dialogFirst(navigations), nil
}

// inDialogJS reports, for each XPath, whether its element is inside an open
// dialog. aria-modal is not required: Angular Material sets it to false on its
// modal dialogs and hides the page behind them another way. Only a dialog that
// is rendered and visible counts: a closed drawer kept with visibility: hidden
// or collapse still has layout boxes, but nothing in it can be clicked. The
// control itself must be rendered and visible too, so a hidden panel inside an
// open dialog does not move its controls to the front. A display:contents
// control has no box of its own, so it counts as rendered when its content
// does.
const inDialogJS = `(xpaths) => {
	const dialogs = Array.from(document.querySelectorAll('dialog[open], [role="dialog"], [role="alertdialog"], [aria-modal="true"]')).filter((d) => d.getClientRects().length > 0 && getComputedStyle(d).visibility !== 'hidden' && getComputedStyle(d).visibility !== 'collapse');
	if (dialogs.length === 0) return [];
	const rendered = (node) => {
		if (node.getClientRects().length > 0) return true;
		if (getComputedStyle(node).display !== 'contents') return false;
		const range = document.createRange();
		range.selectNodeContents(node);
		return range.getClientRects().length > 0;
	};
	return xpaths.map((xpath) => {
		if (!xpath) return false;
		const node = document.evaluate(xpath, document, null, XPathResult.FIRST_ORDERED_NODE_TYPE, null).singleNodeValue;
		if (!node || !rendered(node)) return false;
		const visibility = getComputedStyle(node).visibility;
		return visibility !== 'hidden' && visibility !== 'collapse' && dialogs.some((d) => d.contains(node));
	});
}`

// dialogFirst moves the actions inside an open dialog to the front. A welcome
// or consent dialog covers the page behind it, so every click there fails
// until the dialog is closed, and a dialog is usually last in the document: in
// document order the crawl spends its consecutive failure budget before
// reaching it.
func (b *BrowserPage) dialogFirst(navigations []*types.Action) []*types.Action {
	xpaths := make([]string, len(navigations))
	for i, nav := range navigations {
		switch {
		case nav.Element != nil:
			xpaths[i] = nav.Element.XPath
		case nav.Form != nil:
			xpaths[i] = nav.Form.XPath
		}
	}
	result, err := b.Eval(inDialogJS, xpaths)
	if err != nil {
		return navigations
	}
	inDialog := result.Value.Arr()
	if len(inDialog) != len(navigations) {
		return navigations
	}
	ordered := make([]*types.Action, 0, len(navigations))
	for i, nav := range navigations {
		if inDialog[i].Bool() {
			ordered = append(ordered, nav)
		}
	}
	for i, nav := range navigations {
		if !inDialog[i].Bool() {
			ordered = append(ordered, nav)
		}
	}
	return ordered
}

func (b *BrowserPage) GetAllElements(selector string) ([]*types.HTMLElement, error) {
	objects, err := b.Eval(`() => window.getAllElements(` + strconv.Quote(selector) + `)`)
	if err != nil {
		return nil, err
	}

	elements := make([]*types.HTMLElement, 0)
	if err := objects.Value.Unmarshal(&elements); err != nil {
		return nil, err
	}
	return elements, nil
}

// ElementByShadowPath resolves an element inside an open shadow root through
// the path the collector recorded. An XPath from the document cannot reach it,
// so the page resolves the path and rod hands back the element.
func (b *BrowserPage) ElementByShadowPath(path string) (*rod.Element, error) {
	if path == "" {
		return nil, errors.New("empty shadow path")
	}
	return b.ElementByJS(&rod.EvalOptions{
		JS: `() => window._resolveShadowPath(` + strconv.Quote(path) + `)`,
	})
}

// ElementDataByShadowPath returns the live data of the element a shadow path
// names, the shadow counterpart of GetElementFromXpath.
func (b *BrowserPage) ElementDataByShadowPath(path string) (*types.HTMLElement, error) {
	if path == "" {
		return nil, errors.New("empty shadow path")
	}
	object, err := b.Eval(`() => window._elementDataFromElement(window._resolveShadowPath(` + strconv.Quote(path) + `))`)
	if err != nil {
		return nil, err
	}

	element := &types.HTMLElement{}
	if err := object.Value.Unmarshal(element); err != nil {
		return nil, err
	}
	return element, nil
}

// ClickShadowPath clicks the element a shadow path names. An element inside a
// shadow root has no XPath from the document, so the click runs in the page
// against the path the collector recorded.
func (b *BrowserPage) ClickShadowPath(path string) error {
	if path == "" {
		return errors.New("empty shadow path")
	}
	clicked, err := b.Eval(`() => window.clickShadowPath(` + strconv.Quote(path) + `)`)
	if err != nil {
		return err
	}
	if clicked == nil || !clicked.Value.Bool() {
		return errors.New("no element at the shadow path")
	}
	return nil
}

func (b *BrowserPage) GetInteractiveElements(selector, exclude string) ([]*types.HTMLElement, error) {
	objects, err := b.Eval(`() => window.getInteractiveElements(` + strconv.Quote(selector) + `, ` + strconv.Quote(exclude) + `)`)
	if err != nil {
		return nil, err
	}
	var elements []*types.HTMLElement
	if err := objects.Value.Unmarshal(&elements); err != nil {
		return nil, err
	}
	return elements, nil
}

func (b *BrowserPage) GetClickListenerElements() ([]*types.HTMLElement, error) {
	objects, err := b.Eval(`() => window.getClickListenerElements()`)
	if err != nil {
		return nil, err
	}
	var elements []*types.HTMLElement
	if err := objects.Value.Unmarshal(&elements); err != nil {
		return nil, err
	}
	return elements, nil
}

func (b *BrowserPage) GetElementFromXpath(xpath string) (*types.HTMLElement, error) {
	object, err := b.Eval(`() => window.getElementFromXPath(` + strconv.Quote(xpath) + `)`)
	if err != nil {
		return nil, err
	}

	element := &types.HTMLElement{}
	if err := object.Value.Unmarshal(element); err != nil {
		return nil, err
	}
	return element, nil
}

func (b *BrowserPage) GetAllForms() ([]*types.HTMLForm, error) {
	objects, err := b.Eval(`() => window.getAllForms()`)
	if err != nil {
		return nil, err
	}

	elements := make([]*types.HTMLForm, 0)
	if err := objects.Value.Unmarshal(&elements); err != nil {
		return nil, err
	}
	return elements, nil
}

// GetEventListeners returns all event listeners on the page
func (b *BrowserPage) GetEventListeners() ([]*types.EventListener, error) {
	listeners := make([]*types.EventListener, 0)

	eventlisteners, err := b.Eval(`() => window.__eventListeners`)
	if err == nil {
		_ = eventlisteners.Value.Unmarshal(&listeners)
	}

	// Also get inline event listeners
	var inlineEventListeners []struct {
		Element   *types.HTMLElement `json:"element"`
		Listeners []struct {
			Type     string `json:"type"`
			Listener string `json:"listener"`
		} `json:"listeners"`
	}
	inlineListeners, err := b.Eval(`() => window.getAllElementsWithEventListeners()`)
	if err != nil {
		return nil, err
	}
	if err := inlineListeners.Value.Unmarshal(&inlineEventListeners); err != nil {
		return nil, err
	}

	for _, inlineListener := range inlineEventListeners {
		for _, listener := range inlineListener.Listeners {
			listenerType := strings.TrimPrefix(listener.Type, "on")
			listeners = append(listeners, &types.EventListener{
				Type:     listenerType,
				Listener: listener.Listener,
				Element:  inlineListener.Element,
			})
		}
	}
	return listeners, nil
}

// NavigatedLink is a link navigated collected from one of the
// navigation hooks.
type NavigatedLink struct {
	URL    string `json:"url"`
	Source string `json:"source"`
}

// GetNavigatedLinks returns all navigated links on the page
func (b *BrowserPage) GetNavigatedLinks() ([]*NavigatedLink, error) {
	navigatedLinks, err := b.Eval(`() => window.__navigatedLinks`)
	if err != nil {
		return nil, err
	}

	listeners := make([]*NavigatedLink, 0)
	if err := navigatedLinks.Value.Unmarshal(&listeners); err != nil {
		return nil, err
	}
	return listeners, nil
}

// Define the map to hold event types
var relevantEventListeners = map[string]struct{}{
	// Focus and Blur events
	"focusin":  {},
	"focus":    {},
	"blur":     {},
	"focusout": {},

	// Click and Mouse events
	"click":       {},
	"auxclick":    {},
	"mousedown":   {},
	"mouseup":     {},
	"dblclick":    {},
	"mouseover":   {},
	"mouseenter":  {},
	"mouseleave":  {},
	"mouseout":    {},
	"wheel":       {},
	"contextmenu": {},

	// Key events
	"keydown":  {},
	"keypress": {},
	"keyup":    {},

	// Form events
	"submit": {},
	"input":  {},
	"change": {},
}

// resolveURL resolves a potentially relative URL against a base URL
func resolveURL(baseURLStr, href string) (string, error) {
	baseURL, err := url.Parse(baseURLStr)
	if err != nil {
		return "", err
	}

	resolvedURL, err := baseURL.Parse(href)
	if err != nil {
		return "", err
	}
	return resolvedURL.String(), nil
}
