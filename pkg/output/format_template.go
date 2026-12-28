package output

import (
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"

	"github.com/projectdiscovery/gologger"
	"github.com/valyala/fasttemplate"
)

func (w *StandardWriter) formatTemplate(output *Result) ([]byte, error) {
	var fieldOutputs []fieldOutput
	fieldNames := strings.Join(FieldNames, ",")
	fieldOutputs = formatField(output, fieldNames)
	fieldOutputs = append(fieldOutputs, getValueForCustomField(output)...)

	fieldsMap := make(map[string]string)
	for _, fo := range fieldOutputs {
		fieldsMap[fo.field] = fo.value
	}

	errUnknownTag := errors.New("unknown tag")

	tagFn := fasttemplate.TagFunc(func(out io.Writer, tag string) (int, error) {
		// a tag is written with spaces around it as often as without, and
		// both name the same field
		tag = strings.TrimSpace(tag)
		value, ok := fieldsMap[tag]
		// Only a built-in field renders empty. A custom field has a value only
		// on the request that carries it, so a result without it is dropped,
		// as -output-template '{{email}} - {{url}}' expects.
		if !ok && !slices.Contains(FieldNames, tag) {
			// a registered custom field is a field: a result without a value
			// for it is dropped as before, but its tag is not invalid and
			// saying so once per run would be wrong
			if !hasCustomField(tag) {
				w.warnTemplateTagOnce(tag)
			}
			return 0, fmt.Errorf("%w %q", errUnknownTag, tag)
		}
		// A known field the result has no value for (file on a directory URL,
		// key on a URL without a query) renders as empty text, so the other
		// fields of the template still print.
		return out.Write([]byte(value))
	})

	out, err := w.outputTemplate.ExecuteFuncStringWithErr(tagFn)
	if err != nil {
		if errors.Is(err, errUnknownTag) {
			// If there is an unknown tag, we just ignore it.
			return nil, nil
		}
		return nil, err
	}

	return []byte(out), nil
}

// warnTemplateTagOnce says why a template prints nothing. A tag that names no
// field drops the result, which is what the caller asked for by naming no
// field; saying it once per tag keeps that from looking like a broken run
// without turning it into a line of noise per result.
func (w *StandardWriter) warnTemplateTagOnce(tag string) {
	w.templateTagMutex.Lock()
	if w.warnedTemplateTags == nil {
		w.warnedTemplateTags = make(map[string]struct{})
	}
	_, seen := w.warnedTemplateTags[tag]
	w.warnedTemplateTags[tag] = struct{}{}
	w.templateTagMutex.Unlock()
	if seen {
		return
	}
	gologger.Warning().Msgf("output template tag %q is not a field: %s", tag, strings.Join(FieldNames, ", "))
}
