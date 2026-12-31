package utils

import (
	"context"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"sync"

	"github.com/PuerkitoBio/goquery"
	"github.com/projectdiscovery/dsl"
	"github.com/projectdiscovery/katana/pkg/decider"
	mapsutil "github.com/projectdiscovery/utils/maps"
	"github.com/rs/xid"
)

// FormData is the global form fill data instance
var FormData FormFillData

func init() {
	FormData = DefaultFormFillData
}

// FormFillData contains suggestions for form filling
type FormFillData struct {
	Email       string `yaml:"email"`
	Color       string `yaml:"color"`
	Password    string `yaml:"password"`
	PhoneNumber string `yaml:"phone"`
	Placeholder string `yaml:"placeholder"`
}

var DefaultFormFillData = FormFillData{
	Email:       fmt.Sprintf("%s@example.org", xid.New().String()),
	Color:       "#e66465",
	Password:    "katanaP@assw0rd1",
	PhoneNumber: "2124567890",
	Placeholder: "katana",
}

var formDSLEngine *dsl.Engine
var formDSLOnce sync.Once

func getFormDSLEngine() *dsl.Engine {
	formDSLOnce.Do(func() {
		engine, err := dsl.NewEngine()
		if err != nil {
			return
		}
		for name, fn := range dsl.FakerFunctions() {
			engine.HelperFunctions[name] = fn
		}
		formDSLEngine = engine
	})
	return formDSLEngine
}

// resolveField evaluates a string through the DSL engine if it
// looks like a function call (contains parentheses). Plain values
// like "test@example.com" or "5551234567" are returned as-is.
func resolveField(value string) string {
	if value == "" || !strings.Contains(value, "(") {
		return value
	}
	engine := getFormDSLEngine()
	if engine == nil {
		return value
	}
	result, err := safeEvalExpr(engine, value)
	if err != nil {
		return value
	}
	return fmt.Sprintf("%v", result)
}

// safeEvalExpr wraps engine.EvalExpr with panic recovery since the
// underlying govaluate library can panic on inputs that aren't
// valid expressions (e.g. plain strings treated as undefined variables).
func safeEvalExpr(engine *dsl.Engine, expr string) (result interface{}, err error) {
	defer func() {
		if r := recover(); r != nil {
			err = fmt.Errorf("expression eval panic: %v", r)
		}
	}()
	return engine.EvalExpr(expr, map[string]interface{}{})
}

// Resolve evaluates all fields through the DSL engine, resolving any
// helper function calls like rand_email() or rand_password(8, true).
// Plain string values pass through unchanged.
func (f *FormFillData) Resolve() {
	f.Email = resolveField(f.Email)
	f.Color = resolveField(f.Color)
	f.Password = resolveField(f.Password)
	f.PhoneNumber = resolveField(f.PhoneNumber)
	f.Placeholder = resolveField(f.Placeholder)
}

// FormInput is an input for a form field

// ChoiceValue is the value a checkbox or radio submits when it carries no
// value attribute: the browser sends "on" for it.
const ChoiceValue = "on"

// LowerASCII folds ASCII letters only. The html input type keyword match is
// ASCII case-insensitive, so Unicode case folding must not turn a non-ASCII
// type into a keyword match (strings.ToLower folds U+0130 İ to 'i', which
// would match "radİo" as radio while a browser treats it as text).
func LowerASCII(s string) string {
	for i := 0; i < len(s); i++ {
		if s[i] >= 'A' && s[i] <= 'Z' {
			b := []byte(s)
			for j := i; j < len(b); j++ {
				if b[j] >= 'A' && b[j] <= 'Z' {
					b[j] += 'a' - 'A'
				}
			}
			return string(b)
		}
	}
	return s
}

type FormInput struct {
	Type       string
	Name       string
	Value      string
	Attributes mapsutil.OrderedMap[string, string]
}

// SelectOption is an option for a select input
type SelectOption struct {
	Value      string
	Selected   string
	Attributes mapsutil.OrderedMap[string, string]
}

// FormSelect is a select input for a form field
type FormSelect struct {
	Name          string
	Attributes    mapsutil.OrderedMap[string, string]
	SelectOptions []SelectOption
}

type FormTextArea struct {
	Name       string
	Attributes mapsutil.OrderedMap[string, string]
}

// choiceValue is the value a choice input submits: its value attribute, or
// "on" when it has none, which is what the browser sends.
func choiceValue(input FormInput) string {
	if input.Value != "" {
		return input.Value
	}
	return ChoiceValue
}

// FormInputFillSuggestions returns a list of form filling suggestions
// for inputs returning the specified recommended values.
func FormInputFillSuggestions(inputs []FormInput) mapsutil.OrderedMap[string, string] {
	return FormInputFillSuggestionsWithDecider(context.Background(), nil, inputs)
}

// FormInputFillSuggestionsWithDecider is FormInputFillSuggestions that asks d
// about text fields the built-in rules cannot classify. d may be nil.
func FormInputFillSuggestionsWithDecider(ctx context.Context, d decider.Decider, inputs []FormInput) mapsutil.OrderedMap[string, string] {
	data := mapsutil.NewOrderedMap[string, string]()

	// Fill checkboxes and radioboxes first or default values first
	// (the html input type is ASCII case-insensitive, so match it in lowercase)
	for _, input := range inputs {
		switch LowerASCII(input.Type) {
		case "radio":
			// Use a single radio name per value
			if !data.Has(input.Name) {
				data.Set(input.Name, choiceValue(input))
			}
		case "checkbox":
			data.Set(input.Name, choiceValue(input))

		default:
			// A real value wins. Placeholder text is only a fallback after
			// semantic filling, so it must not hide the field from that pass.
			if input.Value != "" {
				data.Set(input.Name, input.Value)
			}
		}
	}

	// getIntWithdefault returns the integer value of the key or default value
	getIntWithdefault := func(input *FormInput, key string, defaultValue int) int {
		if value, ok := input.Attributes.Get(key); ok {
			if intValue, err := strconv.Atoi(value); err == nil {
				return intValue
			}
		}
		return defaultValue
	}

	// Fill rest of the inputs based on their types or name and ids
	for _, input := range inputs {
		if input.Value != "" {
			continue
		}
		switch LowerASCII(input.Type) {
		case "radio", "checkbox":
			// A choice input is set above from its own value; it is not a
			// text field, so a placeholder must not replace that value.
			continue
		case "color":
			data.Set(input.Name, FormData.Color)
		case "number", "range":
			min := getIntWithdefault(&input, "min", 1)
			max := getIntWithdefault(&input, "max", 10)
			step := getIntWithdefault(&input, "step", 1)
			val := min + step
			if val > max {
				// min is the step base: it is always in bounds and
				// step-aligned, while max-step can fall below min.
				val = min
			}
			data.Set(input.Name, strconv.Itoa(val))
		default:
			value := semanticValue(ctx, d, input)
			if value == "" {
				if placeholder, ok := input.Attributes.Get("placeholder"); ok {
					value = placeholder
				} else {
					value = FormData.Placeholder
				}
			}
			// only fit length on free-text input types; padding or cutting
			// structured types (email, url, date, tel, etc.) breaks their format
			if slices.Contains([]string{"", "text", "search", "password"}, LowerASCII(input.Type)) {
				if fitted := fitLength(input.Attributes, value); patternAllows(input.Attributes, fitted) {
					value = fitted
				}
			}
			data.Set(input.Name, value)
		}
	}
	return data
}

// FormSelectFill fills a map with selected values from a slice of FormSelect structs.
// It iterates over each FormSelect struct in the inputs slice and checks for a selected option.
// If a selected option is found, it adds the corresponding value to the map using the input's name as the key.
// If no option is selected, it selects the first option and adds its value to the map.
// The function returns the filled map.
func FormSelectFill(inputs []FormSelect) mapsutil.OrderedMap[string, string] {
	data := mapsutil.NewOrderedMap[string, string]()
	for _, input := range inputs {
		// a disabled option, often the "Choose..." prompt, is never submitted
		input.SelectOptions = slices.DeleteFunc(slices.Clone(input.SelectOptions), func(option SelectOption) bool {
			return option.Attributes.Has("disabled")
		})
		for _, option := range input.SelectOptions {
			if option.Selected != "" {
				data.Set(input.Name, option.Value)
				break
			}
		}

		// If no option is selected, select the first one
		if !data.Has(input.Name) && len(input.SelectOptions) > 0 {
			data.Set(input.Name, input.SelectOptions[0].Value)
		}
	}
	return data
}

// FormTextAreaFill fills the form text areas with placeholder values.
// It takes a slice of FormTextArea structs as input and returns an OrderedMap
// containing the form field names as keys and the placeholder values as values.
func FormTextAreaFill(inputs []FormTextArea) mapsutil.OrderedMap[string, string] {
	data := mapsutil.NewOrderedMap[string, string]()
	for _, input := range inputs {
		data.Set(input.Name, fitLength(input.Attributes, FormData.Placeholder))
	}
	return data
}

// FormFillSuggestions takes a slice of form fields and returns an ordered map
// containing suggestions for filling those form fields. The function iterates
// over each form field and based on its type, calls the corresponding fill
// function to generate suggestions. The suggestions are then merged into a
// single ordered map and returned.
//
// Parameters:
// - formFields: A slice of form fields.
//
// Returns:
// An ordered map containing suggestions for filling the form fields.
func FormFillSuggestions(formFields []interface{}) mapsutil.OrderedMap[string, string] {
	return FormFillSuggestionsWithDecider(context.Background(), nil, formFields)
}

// FormFillSuggestionsWithDecider is FormFillSuggestions that asks d about
// text fields the built-in rules cannot classify. d may be nil.
func FormFillSuggestionsWithDecider(ctx context.Context, d decider.Decider, formFields []interface{}) mapsutil.OrderedMap[string, string] {
	merged := mapsutil.NewOrderedMap[string, string]()
	for _, item := range formFields {
		switch v := item.(type) {
		case FormInput:
			dataMapInputs := FormInputFillSuggestionsWithDecider(ctx, d, []FormInput{v})
			MergeDataMaps(&merged, dataMapInputs)
		case FormSelect:
			dataMapSelects := FormSelectFill([]FormSelect{v})
			MergeDataMaps(&merged, dataMapSelects)

		case FormTextArea:
			dataMapTextArea := FormTextAreaFill([]FormTextArea{v})
			MergeDataMaps(&merged, dataMapTextArea)
		}
	}
	return merged
}

// ConvertGoquerySelectionToFormInput converts goquery selection to form input
func ConvertGoquerySelectionToFormInput(item *goquery.Selection) FormInput {
	attrs := item.Nodes[0].Attr
	input := FormInput{Attributes: mapsutil.NewOrderedMap[string, string]()}

	for _, attribute := range attrs {
		switch attribute.Key {
		case "name":
			input.Name = attribute.Val
		case "value":
			input.Value = attribute.Val
		case "type":
			input.Type = attribute.Val
		default:
			input.Attributes.Set(attribute.Key, attribute.Val)
		}
	}
	return input
}

// ConvertGoquerySelectionToSelectOption converts a goquery.Selection object to a SelectOption object.
// It extracts the attributes from the goquery.Selection object and populates a SelectOption object with the extracted values.
func ConvertGoquerySelectionToSelectOption(item *goquery.Selection) SelectOption {
	attrs := item.Nodes[0].Attr
	// an option without a value attribute has its text as value, with ASCII
	// whitespace stripped and collapsed: a no-break space is submitted
	input := SelectOption{
		Value: strings.Join(strings.FieldsFunc(item.Text(), func(r rune) bool {
			return strings.ContainsRune(asciiWhitespace, r)
		}), " "),
		Attributes: mapsutil.NewOrderedMap[string, string](),
	}
	for _, attribute := range attrs {
		switch attribute.Key {
		case "value":
			input.Value = attribute.Val

		case "selected":
			input.Selected = attribute.Key
		default:
			input.Attributes.Set(attribute.Key, attribute.Val)
		}
	}
	return input
}

// ConvertGoquerySelectionToFormSelect converts a goquery.Selection object to a FormSelect object.
// It extracts the attributes and form options from the goquery.Selection and populates them in the FormSelect object.
// The converted FormSelect object is then returned.
func ConvertGoquerySelectionToFormSelect(item *goquery.Selection) FormSelect {
	attrs := item.Nodes[0].Attr
	input := FormSelect{Attributes: mapsutil.NewOrderedMap[string, string]()}
	for _, attribute := range attrs {
		switch attribute.Key {
		case "name":
			input.Name = attribute.Val
		default:
			input.Attributes.Set(attribute.Key, attribute.Val)
		}
	}

	input.SelectOptions = []SelectOption{}
	item.Find("option").Each(func(_ int, option *goquery.Selection) {
		input.SelectOptions = append(input.SelectOptions, ConvertGoquerySelectionToSelectOption(option))
	})
	return input
}

// ConvertGoquerySelectionToFormTextArea converts a goquery.Selection object to a FormTextArea struct.
// It extracts the attributes from the first node of the selection and populates a FormTextArea object with the extracted data.
// The "name" attribute is assigned to the Name field of the FormTextArea, while other attributes are added to the Attributes map.
func ConvertGoquerySelectionToFormTextArea(item *goquery.Selection) FormTextArea {
	attrs := item.Nodes[0].Attr
	input := FormTextArea{Attributes: mapsutil.NewOrderedMap[string, string]()}
	for _, attribute := range attrs {
		switch attribute.Key {
		case "name":
			input.Name = attribute.Val
		default:
			input.Attributes.Set(attribute.Key, attribute.Val)
		}
	}
	return input
}

// ConvertGoquerySelectionToFormField converts a goquery.Selection object to a form field.
// It checks the type of the selection and calls the appropriate conversion function.
// If the selection is an input, it calls ConvertGoquerySelectionToFormInput.
// If the selection is a select, it calls ConvertGoquerySelectionToFormSelect.
// If the selection is a textarea, it calls ConvertGoquerySelectionToFormTextArea.
// If the selection is of any other type, it returns nil.
func ConvertGoquerySelectionToFormField(item *goquery.Selection) interface{} {
	if item.Is("input") {
		return ConvertGoquerySelectionToFormInput(item)
	}
	if item.Is("select") {
		return ConvertGoquerySelectionToFormSelect(item)
	}
	if item.Is("textarea") {
		return ConvertGoquerySelectionToFormTextArea(item)
	}

	return nil
}
