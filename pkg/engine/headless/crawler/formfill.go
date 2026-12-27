package crawler

import (
	"context"
	"fmt"
	"log/slog"
	"time"

	"github.com/projectdiscovery/katana/pkg/engine/headless/browser"
	"github.com/projectdiscovery/katana/pkg/engine/headless/types"
	utilsformfill "github.com/projectdiscovery/katana/pkg/utils"
	"github.com/projectdiscovery/rod"
	"github.com/projectdiscovery/rod/lib/proto"
	mapsutil "github.com/projectdiscovery/utils/maps"
)

// formFillClickStability bounds the pre-dispatch stability phase of the form
// submit click. rod's own Click waits unbounded for the element shape to
// settle, which on perpetually animated pages ends with a context error and
// drops the submission on exactly the pages that need it; the bound turns that
// wait into a JS-click fallback (see processForm). The bound is generous
// because a slow machine only delays the fallback, it never skips it.
const formFillClickStability = 8 * time.Second

func deriveName(e *types.HTMLElement) string {
	if n, ok := e.Attributes["name"]; ok && n != "" {
		return n
	}
	return e.ID
}

func copyAttrs(src map[string]string, skipKeys ...string) mapsutil.OrderedMap[string, string] {
	skip := map[string]struct{}{}
	for _, k := range skipKeys {
		skip[k] = struct{}{}
	}
	dst := mapsutil.NewOrderedMap[string, string]()
	for k, v := range src {
		if _, s := skip[k]; !s {
			dst.Set(k, v)
		}
	}
	return dst
}

func convertHTMLElementToFormInput(element *types.HTMLElement) utilsformfill.FormInput {
	return utilsformfill.FormInput{
		Name:       deriveName(element),
		Type:       element.Type,
		Value:      element.Value,
		Attributes: copyAttrs(element.Attributes, "name", "value", "type"),
	}
}

func convertHTMLElementToFormTextArea(element *types.HTMLElement) utilsformfill.FormTextArea {
	return utilsformfill.FormTextArea{
		Name:       deriveName(element),
		Attributes: copyAttrs(element.Attributes, "name"),
	}
}

func convertHTMLElementToFormSelect(element *types.HTMLElement) utilsformfill.FormSelect {
	return utilsformfill.FormSelect{
		Name:          deriveName(element),
		Attributes:    copyAttrs(element.Attributes, "name"),
		SelectOptions: []utilsformfill.SelectOption{},
	}
}

// submitTargetTurnedDestructive rechecks the submit target right before a
// dispatch. The destructive guard ran before the form was filled, and the
// page had the whole stability wait to move the target, so both dispatch paths
// ask again here; a check the browser cannot answer keeps the gate closed.
func (c *Crawler) submitTargetTurnedDestructive(submitButton *rod.Element, formXPath string) bool {
	if c.options.AllowDestructiveActions || !isDestructiveSubmitTarget(submitButton) {
		return false
	}
	c.logger.Debug("Skipping form whose submit target changed to a destructive one",
		slog.String("xpath", formXPath),
	)
	return true
}

func (c *Crawler) processForm(ctx context.Context, page *browser.BrowserPage, form *types.HTMLForm) error {
	if !c.options.AutomaticFormFill {
		return nil
	}

	var formFields []interface{}
	// a disabled submit control stays a candidate: filling a field can enable
	// it, so the control to click is chosen after the fill
	var submitCandidates []submitControl
	elementMap := make(map[string]*rod.Element)
	// a radio group shares one name across its inputs, so the value is what
	// tells the options apart
	choiceMap := make(map[string][]formChoice)

	// A control that is disabled when the form is collected only holds a name when
	// no enabled control has it: otherwise its suggestion and its element would
	// stand in for the field the browser actually sends, and the enabled control
	// would be left empty.
	enabledNames := make(map[string]struct{})
	for _, field := range form.Elements {
		if field.XPath == "" || field.Disabled || !formControlIsFillable(field) {
			continue
		}
		if name := c.getFieldName(field); name != "" {
			enabledNames[name] = struct{}{}
		}
	}

	for _, field := range form.Elements {
		if field.XPath == "" {
			continue
		}

		element, err := page.ElementX(field.XPath)
		if err != nil {
			c.logger.Debug("Could not find form element",
				slog.String("xpath", field.XPath),
				slog.String("error", err.Error()),
			)
			continue
		}

		if isSubmitControl(field) {
			submitCandidates = append(submitCandidates, submitControl{element: element, field: field})
		}

		if !formControlIsFillable(field) {
			continue
		}

		fieldName := c.getFieldName(field)
		if field.Disabled && fieldName != "" {
			if _, enabled := enabledNames[fieldName]; enabled {
				// the enabled control of this name is the field that is filled
				continue
			}
		}

		switch field.TagName {
		case "INPUT":

			formInput := convertHTMLElementToFormInput(field)
			formFields = append(formFields, formInput)
			if fieldName == "" {
				continue
			}
			if kind := utilsformfill.LowerASCII(formInput.Type); kind == "checkbox" || kind == "radio" {
				choiceMap[fieldName] = append(choiceMap[fieldName], formChoice{element: element, value: choiceValueOf(formInput)})
				continue
			}
			elementMap[fieldName] = element

		case "TEXTAREA":
			formTextArea := convertHTMLElementToFormTextArea(field)
			formFields = append(formFields, formTextArea)
			if fieldName != "" {
				elementMap[fieldName] = element
			}

		case "SELECT":
			formSelect := c.buildFormSelectWithOptions(page, field, element)
			formFields = append(formFields, formSelect)
			if fieldName != "" {
				elementMap[fieldName] = element
			}

		case "BUTTON":
			// a button is only ever the control that submits the form, which
			// is collected above
		}
	}

	submit, hasSubmit := c.pickSubmitControl(submitCandidates)
	var submitButton *rod.Element
	var submitField *types.HTMLElement
	if hasSubmit {
		submitButton, submitField = submit.element, submit.field
	}

	if !c.options.AllowDestructiveActions && isDestructiveForm(form, submitField) {
		c.logger.Debug("Skipping form that looks destructive",
			slog.String("action", form.Action),
			slog.String("xpath", form.XPath),
		)
		return nil
	}

	// the browser knows where the submit button posts to: its formaction, or
	// else the form action, resolved against the page, which a relative
	// formaction ("?confirm=1") only gives
	if !c.options.AllowDestructiveActions && submitButton != nil && isDestructiveSubmitTarget(submitButton) {
		c.logger.Debug("Skipping form whose submit target looks destructive", slog.String("xpath", form.XPath))
		return nil
	}

	fillSuggestions := utilsformfill.FormFillSuggestionsWithDecider(ctx, c.options.FormDecider, formFields)

	if err := c.applyFormSuggestions(fillSuggestions, elementMap, choiceMap); err != nil {
		c.logger.Debug("Error applying form suggestions", slog.String("error", err.Error()))
	}

	if len(submitCandidates) > 0 {
		c.repairInvalidFields(submitCandidates[0].element)
	}

	// filling and repairing dispatch input and change events: a page handler
	// can use them to move the submit target, and a button that stays disabled
	// until the form is filled is only enabled now, so the control to click is
	// read again and judged again before the click
	submitButton = nil
	if submit, hasSubmit := c.pickSubmitControlWithin(submitCandidates, submitControlWait); hasSubmit {
		submitButton = submit.element
		// a control the fill enabled or changed was not judged before the
		// fill, so its live label and target decide now
		if !c.options.AllowDestructiveActions {
			live, err := page.GetElementFromXpath(submit.field.XPath)
			if err != nil || liveSubmitIsDestructive(live) {
				c.logger.Debug("Skipping form whose enabled submit control looks destructive", slog.String("xpath", form.XPath))
				return nil
			}
		}
	}
	if !c.options.AllowDestructiveActions && submitButton != nil && isDestructiveSubmitTarget(submitButton) {
		c.logger.Debug("Skipping form whose submit target changed to a destructive one", slog.String("xpath", form.XPath))
		return nil
	}

	if submitButton != nil {
		// rod Click waits unbounded for the element shape to settle before it
		// dispatches anything; a perpetually animated element ends that wait
		// with a context error (covered elements end it too), so the wait
		// would drop the submission on exactly the pages that need it. Run
		// the stability phase under a bounded context of its own, and when it
		// does not settle fall back to a JS-level click(): it synchronously
		// dispatches the click event, which fires the form submit event and
		// any page-side submit handler (fetch-based submissions included),
		// with no hit-testing or stability requirement. Failures of the
		// settled path's own steps are returned as is: they happen after the
		// shape proved stable, and dispatching a second click would submit
		// the form twice.
		stabilityCtx, cancel := context.WithTimeout(ctx, formFillClickStability)
		pt, stabilityErr := submitButton.Context(stabilityCtx).WaitInteractable()
		cancel()
		// the parent context ended the wait: the crawl is stopping, so the
		// form is not submitted into it
		if ctxErr := ctx.Err(); ctxErr != nil {
			return ctxErr
		}
		if stabilityErr != nil {
			// one JS click, never a retry: a CDP error cannot tell a dispatch
			// that never ran from one whose response was lost after the click
			// already landed, so a second attempt could submit the form twice.
			// The stability error stays in the chain as the reason the
			// fallback ran.
			if c.submitTargetTurnedDestructive(submitButton, form.XPath) {
				return nil
			}
			if _, jsErr := submitButton.Eval(`() => this.click()`); jsErr != nil {
				return fmt.Errorf("submit click stability wait: %w; js click fallback: %w", stabilityErr, jsErr)
			}
			return nil
		}
		// the control settled: hover before the enablement wait, like rod's
		// own Click, so a control a page script enables on mouseover is
		// enabled by the time the wait runs. The enablement wait runs under
		// its own cancelable context: a control that settles right at the
		// deadline leaves the stability context nearly spent, and an
		// enablement wait that shared it would report an enabled control as
		// never enabled and lose the submission. Rod's page sleeper bounds
		// the retries, so the wait cannot hang.
		if err := page.Mouse.MoveTo(*pt); err != nil {
			return err
		}
		enabledCtx, cancelEnabled := context.WithCancel(ctx)
		enablementErr := submitButton.Context(enabledCtx).WaitEnabled()
		cancelEnabled()
		// the parent context ended the wait: the crawl is stopping, so the
		// form is not submitted into it; a cancellation must not read as a
		// control that never enabled
		if ctxErr := ctx.Err(); ctxErr != nil {
			return ctxErr
		}
		if enablementErr != nil {
			// a disabled control dispatches nothing, so neither dispatch
			// path can submit the form here; surface the failure like the
			// queued path does instead of reporting success
			return fmt.Errorf("submit control never became enabled: %w", enablementErr)
		}
		if c.submitTargetTurnedDestructive(submitButton, form.XPath) {
			return nil
		}
		return page.Mouse.Click(proto.InputMouseButtonLeft, 1)
	}

	return nil
}

// repairInvalidFieldsJS fixes the constraint failures that have one obvious
// fix. Chrome refuses to submit a form with any invalid field, so a single
// bad value would otherwise cost the whole request.
var repairInvalidFieldsJS = fmt.Sprintf(`() => {
	const form = this.form;
	if (!form) return 0;
	for (const el of form.elements) {
		if (!el.willValidate || el.validity.valid) continue;
		const v = el.validity;
		if (v.tooShort) {
			// Only a value typed into the field is length checked, so this is a
			// field the crawler filled. Any value set from script passes the
			// length check, so the padding is for the server, up to a cap, as a
			// page can ask for any minlength. A padded value that breaks the
			// pattern is undone: the typed value, set again from script, passes.
			const typed = el.value;
			const target = Math.min(el.minLength, %d);
			let padded = typed;
			const fill = Array.from(typed || "a");
			for (let i = 0; padded.length < target; i++) {
				padded += fill[i %% fill.length];
			}
			el.value = padded;
			if (el.validity.patternMismatch) el.value = typed;
		} else if (v.tooLong) {
			// Chrome stops typing at maxlength, so this is a page that lowered
			// maxlength after the crawler typed into the field
			let cut = el.value.slice(0, el.maxLength);
			// do not keep half of a surrogate pair
			if (/[\uD800-\uDBFF]$/.test(cut)) cut = cut.slice(0, -1);
			el.value = cut;
		} else if ((v.rangeUnderflow || v.rangeOverflow || v.stepMismatch) && (el.type === "number" || el.type === "range")) {
			// min is the step base and always valid; without it use defaultValue
			// if finite, else 0, clamped to the highest aligned step below max
			const step = el.step && el.step !== "any" ? Number(el.step) : 1;
			if (!(step > 0 && Number.isFinite(step))) continue;
			let base = 0;
			if (el.min !== "") {
				base = Number(el.min);
			} else if (el.defaultValue !== "" && Number.isFinite(Number(el.defaultValue))) {
				base = Number(el.defaultValue);
			}
			let value = base;
			if (el.max !== "") {
				const maxVal = Number(el.max);
				if (Number.isFinite(maxVal) && value > maxVal) {
					value = base + Math.floor((maxVal - base) / step) * step;
				}
			}
			if (!Number.isFinite(value)) continue;
			el.value = String(value);
		} else {
			continue;
		}
		el.dispatchEvent(new Event("input", {bubbles: true}));
		el.dispatchEvent(new Event("change", {bubbles: true}));
	}
	return Array.from(form.elements).filter((el) => el.willValidate && !el.validity.valid).length;
}`, utilsformfill.MaxFillLength)

func (c *Crawler) repairInvalidFields(submitButton *rod.Element) {
	remaining, err := submitButton.Eval(repairInvalidFieldsJS)
	if err != nil {
		c.logger.Debug("Could not check form validity", slog.String("error", err.Error()))
		return
	}
	if n := remaining.Value.Int(); n > 0 {
		c.logger.Debug("Form still has invalid fields, the browser may not submit it", slog.Int("fields", n))
	}
}

// replaceText types value in place of the text a field already holds. Typing
// alone inserts at the caret, after a preset value, so "Paris" became
// "ParisParis".
func replaceText(element *rod.Element, value string) error {
	if err := element.SelectAllText(); err != nil {
		return err
	}
	return element.Input(value)
}

func (c *Crawler) getFieldName(field *types.HTMLElement) string {
	return deriveName(field)
}

// formChoice is one option of a radio group or one checkbox, with the value
// it submits.
type formChoice struct {
	element *rod.Element
	value   string
}

// choiceValueOf is the value a choice input submits, matching the suggestion
// the fill pass produces for it.
func choiceValueOf(input utilsformfill.FormInput) string {
	if input.Value != "" {
		return input.Value
	}
	return utilsformfill.ChoiceValue
}

func (c *Crawler) buildFormSelectWithOptions(page *browser.BrowserPage, field *types.HTMLElement, element *rod.Element) utilsformfill.FormSelect {
	formSelect := convertHTMLElementToFormSelect(field)

	options, err := element.Elements("option")
	if err == nil && len(options) > 0 {
		formSelect.SelectOptions = []utilsformfill.SelectOption{}
		for _, opt := range options {
			optionValue, _ := opt.Attribute("value")
			if optionValue == nil {
				text, _ := opt.Text()
				optionValue = &text
			}

			selected, _ := opt.Attribute("selected")
			selectOption := utilsformfill.SelectOption{
				Value:    *optionValue,
				Selected: "",
			}
			if selected != nil {
				selectOption.Selected = "selected"
			}
			formSelect.SelectOptions = append(formSelect.SelectOptions, selectOption)
		}
	} else {
		formSelect.SelectOptions = []utilsformfill.SelectOption{
			{Value: utilsformfill.FormData.Placeholder, Selected: "selected"},
		}
	}

	return formSelect
}

func (c *Crawler) applyFormSuggestions(suggestions mapsutil.OrderedMap[string, string], elementMap map[string]*rod.Element, choiceMap map[string][]formChoice) error {
	suggestions.Iterate(func(fieldName, value string) bool {
		if choices, ok := choiceMap[fieldName]; ok {
			c.checkChoice(fieldName, value, choices)
			return true
		}

		element, exists := elementMap[fieldName]
		if !exists || value == "" {
			return true
		}
		if c.elementIsStillDisabled(element) {
			c.logger.Debug("Skipping a field that is still disabled", slog.String("field", fieldName))
			return true
		}

		tagName, err := element.Eval(`() => this.tagName`)
		if err != nil {
			c.logger.Debug("Failed to get element tag",
				slog.String("field", fieldName),
				slog.String("error", err.Error()),
			)
			return true
		}

		switch tagName.Value.String() {
		case "INPUT":
			// an input without a type attribute is a text input, so a
			// missing type must not leave the field empty
			inputType := "text"
			if attribute, err := element.Attribute("type"); err == nil && attribute != nil {
				inputType = utilsformfill.LowerASCII(*attribute)
			}
			switch inputType {
			case "date", "time", "datetime-local", "month", "week":
				// chrome ignores typed text in these pickers, so the value is set directly
				if _, err := element.Eval(`(v) => {
					this.value = v;
					this.dispatchEvent(new Event("input", {bubbles: true}));
					this.dispatchEvent(new Event("change", {bubbles: true}));
				}`, value); err != nil {
					c.logger.Debug("Failed to set input value",
						slog.String("field", fieldName),
						slog.String("type", inputType),
						slog.String("error", err.Error()),
					)
				}
			default:
				if err := replaceText(element, value); err != nil {
					c.logger.Debug("Failed to fill input field",
						slog.String("field", fieldName),
						slog.String("value", value),
						slog.String("error", err.Error()),
					)
				}
			}

		case "TEXTAREA":
			if err := replaceText(element, value); err != nil {
				c.logger.Debug("Failed to fill textarea",
					slog.String("field", fieldName),
					slog.String("value", value),
					slog.String("error", err.Error()),
				)
			}

		case "SELECT":
			if err := element.Select([]string{value}, true, rod.SelectorTypeText); err != nil {
				valueSelector := fmt.Sprintf(`[value="%s"]`, value)
				if err := element.Select([]string{valueSelector}, true, rod.SelectorTypeCSSSector); err != nil {
					c.logger.Debug("Failed to select option",
						slog.String("field", fieldName),
						slog.String("value", value),
						slog.String("error", err.Error()),
					)
				}
			}
		}

		return true
	})

	return nil
}

// checkChoice ticks the option of a radio group or a checkbox whose own value
// is the suggested one. A click on an already checked box would clear it, so
// the state is read first.
func (c *Crawler) checkChoice(fieldName, value string, choices []formChoice) {
	if value == "" {
		return
	}
	for _, choice := range choices {
		if choice.value != value {
			continue
		}
		if c.elementIsStillDisabled(choice.element) {
			continue
		}
		checked, err := choice.element.Eval(`() => this.checked`)
		if err == nil && checked.Value.Bool() {
			return
		}
		if err := choice.element.Click(proto.InputMouseButtonLeft, 1); err != nil {
			c.logger.Debug("Failed to check input",
				slog.String("field", fieldName),
				slog.String("value", value),
				slog.String("error", err.Error()),
			)
		}
		return
	}
	c.logger.Debug("No option of the form matches the suggested value",
		slog.String("field", fieldName),
		slog.String("value", value),
	)
}

// submitControl is a control that submits the form it belongs to, with the
// field it was read from.
type submitControl struct {
	element *rod.Element
	field   *types.HTMLElement
}

// isSubmitControl reports whether a field is a control that submits its form.
func isSubmitControl(field *types.HTMLElement) bool {
	if field.Type != "submit" {
		return false
	}
	return field.TagName == "INPUT" || field.TagName == "BUTTON"
}

// submitControlWait bounds the wait for a submit control the page enables after
// the fill, through a debounce or an async validator. The form has already been
// filled when the wait applies, so it is short.
const submitControlWait = time.Second

// pickSubmitControl returns the first candidate a click would submit the form
// with, skipping the ones that are still disabled. Disabledness is read from
// the element, so a disabled fieldset and a page handler are both taken into
// account.
func (c *Crawler) pickSubmitControl(candidates []submitControl) (submitControl, bool) {
	return c.pickSubmitControlWithin(candidates, 0)
}

// pickSubmitControlWithin is pickSubmitControl with a wait for a candidate the
// page enables late. A candidate that cannot be read is used as it is: the click
// then reports the failure.
func (c *Crawler) pickSubmitControlWithin(candidates []submitControl, wait time.Duration) (submitControl, bool) {
	if len(candidates) == 0 {
		return submitControl{}, false
	}
	deadline := time.Now().Add(wait)
	// The first control in document order is the one the form is submitted with,
	// so an earlier control that is still disabled is given the wait before a
	// later one that is already enabled takes its place: a page that enables
	// "Continue" a moment after the fill must not be submitted through "Back".
	for _, candidate := range candidates {
		for {
			disabled, err := candidate.element.Eval(`() => this.matches(":disabled")`)
			if err != nil {
				c.logger.Debug("Could not read the state of a submit control",
					slog.String("xpath", candidate.field.XPath),
					slog.String("error", err.Error()),
				)
				return candidate, true
			}
			if !disabled.Value.Bool() {
				return candidate, true
			}
			if !time.Now().Before(deadline) {
				// out of time for this one, so a later control may take its place
				break
			}
			time.Sleep(100 * time.Millisecond)
		}
	}
	// every candidate is still disabled: the first one in document order is
	// still the control the form is submitted with, and the click path hovers
	// it and waits for it to enable before it reports the failure, so it is
	// returned instead of dropping the submission here
	return candidates[0], true
}

// lateEnableWait bounds the wait for a field a page enables shortly after the
// fill, through a debounce or an async validator. rod's own click waits about as
// long for an element to become enabled, which is what main relied on.
const lateEnableWait = 300 * time.Millisecond

// elementIsDisabled reports whether the element a fill or a click is about to
// use is still disabled. The state is read from the element, so a control that
// another field's handler enabled and a disabled fieldset both count.
func (c *Crawler) elementIsDisabled(element *rod.Element) bool {
	disabled, err := element.Eval(`() => this.matches(":disabled")`)
	if err != nil {
		return false
	}
	return disabled.Value.Bool()
}

// elementIsStillDisabled is elementIsDisabled with a bounded wait, for a control
// the page enables shortly after the fill rather than in the same handler.
func (c *Crawler) elementIsStillDisabled(element *rod.Element) bool {
	deadline := time.Now().Add(lateEnableWait)
	for {
		if !c.elementIsDisabled(element) {
			return false
		}
		if !time.Now().Before(deadline) {
			return true
		}
		time.Sleep(50 * time.Millisecond)
	}
}

// formControlIsFillable reports whether the fill pass treats a control as a
// field. A submit, button or reset input sends nothing to fill. A control that is
// disabled when the form is collected stays a field: filling another field can
// enable it, so the fill pass skips it only when it is still disabled at the
// moment its value would be typed.
func formControlIsFillable(field *types.HTMLElement) bool {
	if isSubmitControl(field) {
		return false
	}
	if field.TagName == "INPUT" {
		switch field.Type {
		case "submit", "button", "reset":
			return false
		}
	}
	return true
}

// liveSubmitIsDestructive reports whether the submit control read after filling
// looks destructive. A missing live control is taken as destructive, and the
// live attributes decide instead of the collected snapshot.
func liveSubmitIsDestructive(live *types.HTMLElement) bool {
	return live == nil || live.TagName == "" || isDestructiveElement(live)
}
