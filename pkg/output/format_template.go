package output

import (
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"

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

	tagFn := fasttemplate.TagFunc(func(w io.Writer, tag string) (int, error) {
		value, ok := fieldsMap[tag]
		// Only a built-in field renders empty. A custom field has a value only
		// on the request that carries it, so a result without it is dropped,
		// as -output-template '{{email}} - {{url}}' expects.
		if !ok && (!slices.Contains(FieldNames, tag) || (tag == "tags" && hasCustomField("tags"))) {
			return 0, fmt.Errorf("%w %q", errUnknownTag, tag)
		}
		// A known field the result has no value for (file on a directory URL,
		// key on a URL without a query) renders as empty text, so the other
		// fields of the template still print.
		return w.Write([]byte(value))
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
