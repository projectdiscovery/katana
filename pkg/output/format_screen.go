package output

import (
	"bytes"
	"fmt"
	"strconv"
)

// formatScreen formats the output for showing on screen.
func (w *StandardWriter) formatScreen(output *Result) ([]byte, error) {
	builder := &bytes.Buffer{}
	if w.fields != "" {
		result := formatField(output, w.fields)
		for _, fop := range result {
			// a field the run was asked to leave out is not printed, whichever
			// format the result is written in
			if w.excludedField(fop.field) {
				continue
			}
			if w.verbose {
				builder.WriteRune('[')
				builder.WriteString(w.aurora.Blue(fop.field).String())
				builder.WriteRune(']')
				builder.WriteRune(' ')
			}
			fmt.Fprintf(builder, "%s\n", fop.value)
		}
		return builder.Bytes(), nil
	}

	// the screen prints the url and nothing else unless -f names fields, so
	// leaving url out leaves the line with nothing on it
	if w.excludedField("url") {
		return builder.Bytes(), nil
	}

	if w.verbose && output.Request.Tag != "" {
		builder.WriteRune('[')
		builder.WriteString(w.aurora.Blue(output.Request.Tag).String())
		builder.WriteRune(']')
		builder.WriteRune(' ')
	}

	if output.Request.Method != "" && w.verbose {
		builder.WriteRune('[')
		builder.WriteString(w.aurora.Green(output.Request.Method).String())
		builder.WriteRune(']')
		builder.WriteRune(' ')
	}

	builder.WriteString(output.Request.URL)

	if output.Request.Body != "" && w.verbose {
		builder.WriteRune(' ')
		builder.WriteRune('[')
		builder.WriteString(output.Request.Body)
		builder.WriteRune(']')
	}

	if w.verbose {
		builder.WriteRune(' ')
		builder.WriteRune('[')
		builder.WriteString(w.aurora.Yellow("depth:" + strconv.Itoa(output.Request.Depth)).String())
		builder.WriteRune(']')
	}

	return builder.Bytes(), nil
}
