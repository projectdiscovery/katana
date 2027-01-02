package output

import (
	"errors"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	jsoniter "github.com/json-iterator/go"
	"github.com/logrusorgru/aurora"
	"github.com/mitchellh/mapstructure"
	"github.com/projectdiscovery/dsl"
	"github.com/projectdiscovery/gologger"
	"github.com/projectdiscovery/katana/pkg/utils/extensions"
	"github.com/projectdiscovery/utils/errkit"
	fileutil "github.com/projectdiscovery/utils/file"
	"github.com/stoewer/go-strcase"
	"github.com/valyala/fasttemplate"
)

const (
	indexFile            = "index.txt"
	DefaultResponseDir   = "katana_response"
	defaultStoreFieldDir = "katana_field"
)

var (
	decolorizerRegex  = regexp.MustCompile(`\x1B\[[0-9;]*[a-zA-Z]`)
	dslTagsIdentRegex = regexp.MustCompile(`\btags\b`)
)

// Writer is an interface which writes output to somewhere for katana events.
type Writer interface {
	// Close closes the output writer interface
	Close() error
	// Write writes the event to file and/or screen.
	Write(*Result) error
	WriteErr(*Error) error
	// GetResultCount returns the number of results written
	GetResultCount() int64
}

// StandardWriter is an standard output writer structure
type StandardWriter struct {
	storeFields           []string
	fields                string
	json                  bool
	verbose               bool
	aurora                aurora.Aurora
	outputFile            *fileWriter
	outputMutex           *sync.Mutex
	storeResponse         bool
	storeResponseDir      string
	storeFieldDir         string
	noClobber             bool
	omitRaw               bool
	omitBody              bool
	errorFile             *fileWriter
	har                   *harWriter
	matchRegex            []*regexp.Regexp
	filterRegex           []*regexp.Regexp
	extensionValidator    *extensions.Validator
	outputTemplate        *fasttemplate.Template
	outputMatchCondition  string
	outputFilterCondition string
	excludeOutputFields   []string
	filterPageType        []string
	tagEndpoints          bool
	matchTags             []string
	filterTags            []string
	// Result counting for completion stats
	resultCount int64
}

// New returns a new output writer instance
func New(options Options) (Writer, error) {
	matchTags, err := ValidateEndpointTags(options.MatchTags)
	if err != nil {
		return nil, errkit.Wrap(err, "output: invalid match-tag")
	}
	filterTags, err := ValidateEndpointTags(options.FilterTags)
	if err != nil {
		return nil, errkit.Wrap(err, "output: invalid filter-tag")
	}

	writer := &StandardWriter{
		fields:                options.Fields,
		json:                  options.JSON,
		verbose:               options.Verbose,
		aurora:                aurora.NewAurora(options.Colors),
		outputMutex:           &sync.Mutex{},
		storeResponse:         options.StoreResponse,
		storeResponseDir:      options.StoreResponseDir,
		storeFieldDir:         options.StoreFieldDir,
		noClobber:             options.NoClobber,
		omitRaw:               options.OmitRaw,
		omitBody:              options.OmitBody,
		matchRegex:            options.MatchRegex,
		filterRegex:           options.FilterRegex,
		extensionValidator:    options.ExtensionValidator,
		outputMatchCondition:  options.OutputMatchCondition,
		outputFilterCondition: options.OutputFilterCondition,
		excludeOutputFields:   options.ExcludeOutputFields,
		filterPageType:        options.FilterPageType,
		tagEndpoints:          options.TagEndpoints || len(matchTags) > 0 || len(filterTags) > 0,
		matchTags:             matchTags,
		filterTags:            filterTags,
	}

	if writer.storeFieldDir == "" {
		writer.storeFieldDir = defaultStoreFieldDir
	}
	// if fieldConfig empty get the default file
	if options.FieldConfig == "" {
		var err error
		options.FieldConfig, err = initCustomFieldConfigFile()
		if err != nil {
			return nil, err
		}
	}
	err = parseCustomFieldName(options.FieldConfig)
	if err != nil {
		return nil, err
	}
	err = loadCustomFields(options.FieldConfig, fmt.Sprintf("%s,%s", options.Fields, options.StoreFields))
	if err != nil {
		return nil, err
	}
	// Perform validations for fields and store-fields
	if options.Fields != "" {
		if err := validateFieldNames(options.Fields); err != nil {
			return nil, errkit.Wrap(err, "output: could not validate fields")
		}
	}
	if options.StoreFields != "" {
		if err := os.MkdirAll(writer.storeFieldDir, os.ModePerm); err != nil {
			return nil, errkit.Wrap(err, "output: could not create store field directory")
		}
		if err := validateFieldNames(options.StoreFields); err != nil {
			return nil, errkit.Wrap(err, "output: could not validate store fields")
		}
		writer.storeFields = append(writer.storeFields, strings.Split(options.StoreFields, ",")...)
	}
	if options.OutputFile != "" {
		_, file, err := openOutputFile(options.OutputFile, options.NoClobber)
		if err != nil {
			return nil, errkit.Wrap(err, "output: could not create output file")
		}
		writer.outputFile = newFileOutputWriterFromHandle(file)
	}
	if options.StoreResponse {
		writer.storeResponseDir = DefaultResponseDir
		isCustomDir := options.StoreResponseDir != DefaultResponseDir && options.StoreResponseDir != ""
		if isCustomDir {
			writer.storeResponseDir = options.StoreResponseDir
		}
		if options.NoClobber {
			storeDir, err := createDirNameNoClobber(writer.storeResponseDir)
			if err != nil {
				return nil, err
			}
			writer.storeResponseDir = storeDir
			_ = os.MkdirAll(writer.storeResponseDir, os.ModePerm)
		} else if !isCustomDir {
			removeDirsWithSuffix(writer.storeResponseDir)
			_ = os.MkdirAll(writer.storeResponseDir, os.ModePerm)
		} else {
			_ = os.MkdirAll(writer.storeResponseDir, os.ModePerm)
		}
		// Pre-create or open index file. For custom or no-clobber dirs, keep index additive.
		indexPath := filepath.Join(writer.storeResponseDir, indexFile)
		flags := os.O_CREATE | os.O_WRONLY
		if options.NoClobber || isCustomDir {
			flags |= os.O_APPEND
		} else {
			flags |= os.O_TRUNC
		}
		f, err := os.OpenFile(indexPath, flags, 0644)
		if err != nil {
			return nil, errkit.Wrap(err, "output: could not create index file")
		}
		if cerr := f.Close(); cerr != nil {
			return nil, errkit.Wrap(cerr, "output: could not close index file")
		}
	}
	if options.ErrorLogFile != "" {
		_, file, err := openOutputFile(options.ErrorLogFile, options.NoClobber)
		if err != nil {
			return nil, errkit.Wrap(err, "output: could not create error file")
		}
		errorFile := newFileOutputWriterFromHandle(file)
		if err != nil {
			return nil, errkit.Wrap(err, "output: could not create error file")
		}

		writer.errorFile = errorFile
	}
	if options.HARFile != "" {
		_, file, err := openOutputFile(options.HARFile, options.NoClobber)
		if err != nil {
			return nil, errkit.Wrap(err, "output: could not create HAR file")
		}
		har, err := newHARWriterFromHandle(file, options.OmitBody)
		if err != nil {
			return nil, errkit.Wrap(err, "output: could not create HAR file")
		}
		writer.har = har
	}
	if options.OutputTemplate != "" {
		writer.outputTemplate, err = fasttemplate.NewTemplate(options.OutputTemplate, "{{", "}}")
		if err != nil {
			return nil, errkit.Wrap(err, "output: could not create output format template")
		}
	}
	if !writer.tagEndpoints && requestsTagsOutput(options) {
		gologger.Warning().Msgf("tags output requested without -tag-endpoints (-te); pass -te (or -mt/-ft) to populate endpoint tags")
	}
	if writer.tagEndpoints && hasCustomField("tags") {
		gologger.Warning().Msgf("custom field \"tags\" shadows built-in endpoint tags in -f/-sf/-ot output; rename the custom field to output endpoint tags")
	}
	return writer, nil
}

func requestsTagsOutput(options Options) bool {
	if !hasCustomField("tags") && (hasCSVField(options.Fields, "tags") || hasCSVField(options.StoreFields, "tags")) {
		return true
	}
	if strings.Contains(options.OutputTemplate, "{{tags}}") {
		return true
	}
	return dslReferencesTags(options.OutputMatchCondition) || dslReferencesTags(options.OutputFilterCondition)
}

func dslReferencesTags(expr string) bool {
	if expr == "" {
		return false
	}
	return dslTagsIdentRegex.MatchString(stripDSLStringLiterals(expr))
}

// stripDSLStringLiterals removes single-, double-, and backtick-quoted string
// literals from a DSL expression so identifiers inside quoted values (such as
// contains(body, "tags")) do not trigger the missing -te warning.
func stripDSLStringLiterals(expr string) string {
	var b strings.Builder
	b.Grow(len(expr))
	var quote byte
	escaped := false
	for i := 0; i < len(expr); i++ {
		c := expr[i]
		if quote != 0 {
			if quote != '`' && escaped {
				escaped = false
				continue
			}
			if quote != '`' && c == '\\' {
				escaped = true
				continue
			}
			if c == quote {
				quote = 0
			}
			continue
		}
		if c == '\'' || c == '"' || c == '`' {
			quote = c
			b.WriteByte(' ')
			continue
		}
		b.WriteByte(c)
	}
	return b.String()
}

func hasCSVField(csv, target string) bool {
	for _, part := range strings.Split(csv, ",") {
		if strings.TrimSpace(part) == target {
			return true
		}
	}
	return false
}

// Write writes the result to file and/or screen.
func (w *StandardWriter) Write(result *Result) error {
	if result == nil {
		return errors.New("result is nil")
	}

	// Skip empty responses (e.g., from similarity filtering)
	if result.Response != nil && result.Response.Resp == nil && result.Response.Body == "" && result.Error == "" {
		return errors.New("response filtered by similarity detection")
	}

	if !w.extensionValidator.ValidatePath(result.Request.URL) {
		return errors.New("result does not match extension filter")
	}

	if w.tagEndpoints && len(result.Tags) == 0 {
		result.Tags = ClassifyEndpointTags(result)
	}

	if !w.matchOutput(result) {
		return errors.New("result does not match output")
	}
	if w.filterOutput(result) {
		return errors.New("result is filtered out")
	}
	if len(w.matchTags) > 0 && !hasAnyTag(result.Tags, w.matchTags) {
		return errors.New("result does not match endpoint tags")
	}
	if len(w.filterTags) > 0 && hasAnyTag(result.Tags, w.filterTags) {
		return errors.New("result filtered by endpoint tags")
	}
	if len(w.filterPageType) > 0 && result.Response != nil && result.Response.KnowledgeBase != nil {
		if pageType, ok := result.Response.KnowledgeBase["PageType"].(string); ok {
			for _, ft := range w.filterPageType {
				if strings.EqualFold(pageType, ft) {
					return errors.New("result filtered by page type")
				}
			}
		}
	}
	if w.har != nil {
		if err := w.har.Write(result); err != nil {
			return errkit.Wrap(err, "output: could not write HAR entry")
		}
	}

	var data []byte
	var err error

	if w.storeResponse && result.HasResponse() {
		if err := w.storeResult(result); err != nil {
			return err
		}
	}

	if w.omitRaw || w.omitBody {
		result = w.withOmittedFields(result)
	}

	var outputKind string

	switch {
	case w.outputTemplate != nil:
		outputKind = "template"
		data, err = w.formatTemplate(result)
	case w.json:
		outputKind = "JSON"
		data, err = w.formatJSON(result)
	default:
		outputKind = "screen"
		data, err = w.formatScreen(result)
	}

	if err != nil {
		return errkit.Wrap(err, fmt.Sprintf("output: could not format %s output", outputKind))
	}

	if len(data) == 0 {
		return errors.New("result is empty")
	}

	// Fields are stored only for results that pass every filter above and
	// produce output, so a template that renders nothing stores nothing.
	if len(w.storeFields) > 0 {
		storeFields(result, w.storeFields, w.storeFieldDir)
	}

	// Increment result count only for valid results that produce output
	atomic.AddInt64(&w.resultCount, 1)

	w.outputMutex.Lock()
	defer w.outputMutex.Unlock()

	gologger.Silent().Msgf("%s", string(data))
	if w.outputFile != nil {
		if !w.json {
			data = decolorizerRegex.ReplaceAll(data, []byte(""))
		}
		if err := w.outputFile.Write(data); err != nil {
			return errkit.Wrap(err, "output: could not write to output")
		}
	}

	return nil
}

// storeResult writes the raw request and response of result to the store
// directory and records the file in the index. The file is named after the
// requested URL, the one the index lists, so that the entry points at the file
// even when the response came from a redirect target.
func (w *StandardWriter) storeResult(result *Result) error {
	data, err := w.formatResult(result)
	if err != nil {
		return errkit.Wrap(err, "output: could not store response")
	}
	fileName, fileWriter, err := getResponseFile(w.storeResponseDir, result.Request.URL, resultAgent(result))
	if err == nil {
		err = fileWriter.Write(data)
		if closeErr := fileWriter.Close(); err == nil {
			err = closeErr
		}
	}
	if err != nil {
		// The result is still written to the output when its response cannot be stored.
		gologger.Warning().Msgf("Could not store response for %s: %s\n", result.Request.URL, err)
		return nil
	}
	if err := updateIndex(w.storeResponseDir, fileName, result); err != nil {
		return errkit.Wrap(err, "output: could not store response")
	}
	if absPath, err := filepath.Abs(fileName); err == nil {
		fileName = absPath
	}
	result.Response.StoredResponsePath = fileName
	return nil
}

// withOmittedFields omits on a copy because the crawler still parses the
// original response after writing it.
func (w *StandardWriter) withOmittedFields(result *Result) *Result {
	omitted := *result
	if w.omitRaw {
		request := *omitted.Request
		request.Raw = ""
		omitted.Request = &request
	}
	if omitted.Response != nil {
		response := *omitted.Response
		if w.omitRaw {
			response.Raw = ""
		}
		if w.omitBody && result.HasResponse() {
			response.Body = ""
		}
		omitted.Response = &response
	}
	return &omitted
}

func (w *StandardWriter) WriteErr(errMessage *Error) error {
	data, err := jsoniter.Marshal(errMessage)
	if err != nil {
		return errkit.Wrap(err, "output: marshal")
	}
	if len(data) == 0 {
		return nil
	}
	w.outputMutex.Lock()
	defer w.outputMutex.Unlock()

	if w.errorFile != nil {
		if err := w.errorFile.Write(data); err != nil {
			return errkit.Wrap(err, "output: write to error file")
		}
	}
	return nil
}

// Close closes the output writer. Both files are closed even when the first
// close fails: the error log buffers its records too, so a results flush that
// failed must not stop those records from being written or leave the file
// handle open. Every failure is reported.
func (w *StandardWriter) Close() error {
	var errs []error
	if w.outputFile != nil {
		if err := w.outputFile.Close(); err != nil {
			errs = append(errs, err)
		}
	}
	if w.errorFile != nil {
		if err := w.errorFile.Close(); err != nil {
			errs = append(errs, err)
		}
	}
	if w.har != nil {
		if err := w.har.Close(); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

// GetResultCount returns the number of results written
func (w *StandardWriter) GetResultCount() int64 {
	return atomic.LoadInt64(&w.resultCount)
}

// openOutputFile opens the file a run writes to and returns its name and the
// open descriptor. Without -no-clobber it truncates path, as it always has.
// With it, the file an earlier run wrote is never truncated: path is reserved
// when it is free, otherwise the first free numbered sibling, and the reserved
// descriptor is handed to the writer, so nothing can take the name between the
// reservation and the write.
func openOutputFile(path string, noClobber bool) (string, *os.File, error) {
	if !noClobber {
		file, err := os.Create(path)
		if err != nil {
			return "", nil, err
		}
		return path, file, nil
	}
	// Non-regular files such as /dev/null or /dev/stdout cannot be clobbered
	// and must not be turned into numbered siblings.
	if info, err := os.Stat(path); err == nil && !info.Mode().IsRegular() && !info.IsDir() {
		file, err := os.Create(path)
		if err != nil {
			return "", nil, err
		}
		return path, file, nil
	}
	name, file, err := createFileNameNoClobber(path)
	if err != nil {
		return "", nil, err
	}
	if name != path {
		gologger.Warning().Msgf("-no-clobber: %s exists, writing to %s", path, name)
	}
	return name, file, nil
}

// maxClobberNames bounds the numbered siblings createFileNameNoClobber tries
// before it gives up.
const maxClobberNames = 1000

// createFileNameNoClobber reserves and returns the file a run writes to for
// path: path itself when nothing is there, otherwise the first free numbered
// sibling, out.jsonl then out-1.jsonl, out-2.jsonl and so on. The reservation
// is the create, with O_EXCL, and the descriptor is returned open, so a
// concurrent run cannot be handed the same file and the writer writes through
// the descriptor it reserved. The mode is 0666 so the umask decides, as it does
// for every other file the tool creates.
func createFileNameNoClobber(path string) (string, *os.File, error) {
	extension := filepath.Ext(path)
	base := strings.TrimSuffix(path, extension)
	for i := 0; i <= maxClobberNames; i++ {
		candidate := path
		if i > 0 {
			candidate = fmt.Sprintf("%s-%d%s", base, i, extension)
		}
		file, err := os.OpenFile(candidate, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0666)
		switch {
		case err == nil:
			return candidate, file, nil
		case os.IsExist(err):
			continue
		default:
			return "", nil, errkit.Wrap(err, "could not reserve "+candidate)
		}
	}
	return "", nil, errkit.New("could not find a free name for " + path)
}

// createDirNameNoClobber reserves and returns a store directory for dir: dir
// itself when it is free or empty, otherwise the first free numbered sibling,
// and a unique name when every numbered variant is taken. The reservation is
// the create: os.Mkdir, never MkdirAll, so a concurrent run cannot be handed
// the same directory, and a candidate that appears between the check and the
// create is not reused. A name taken by anything, including a dangling
// symlink, fails Mkdir with EEXIST and is skipped.
// unixNanoNow is the clock behind the unique-name fallback, swapped by tests
// to force name collisions.
var unixNanoNow = func() int64 { return time.Now().UnixNano() }

func createDirNameNoClobber(dir string) (string, error) {
	if !fileutil.FolderExists(dir) {
		switch err := os.Mkdir(dir, 0755); {
		case err == nil:
			return dir, nil
		case os.IsNotExist(err):
			// A parent is missing; reserve the whole path at once.
			if err := os.MkdirAll(dir, 0755); err != nil {
				return "", errkit.Wrap(err, "could not create store response directory")
			}
			return dir, nil
		case os.IsExist(err):
			// A concurrent run took dir between the check and the create;
			// fall through to the numbered variants.
		default:
			return "", errkit.Wrap(err, "could not create store response directory")
		}
	} else if entries, err := os.ReadDir(dir); err == nil && len(entries) == 0 {
		// An empty directory holds no responses to clobber.
		return dir, nil
	}

	parentDir, dirName := filepath.Dir(dir), filepath.Base(dir)
	tryNumbered := func(startNum int) (string, error) {
		for num := startNum; num < startNum+1000; num++ {
			candidate := filepath.Join(parentDir, fmt.Sprintf("%s%d", dirName, num))
			switch err := os.Mkdir(candidate, 0755); {
			case err == nil:
				return candidate, nil
			case os.IsExist(err):
				continue
			default:
				// The candidates cannot be created (for example a read-only
				// or execute-only parent). Keeping the requested directory
				// would clobber the responses it holds, so stop loudly.
				return "", errkit.Wrap(err, "could not reserve a store response directory")
			}
		}
		return "", nil
	}

	var candidate string
	if entries, err := os.ReadDir(parentDir); err == nil {
		highestNum := 0
		regex := regexp.MustCompile(fmt.Sprintf("^%s(\\d+)$", regexp.QuoteMeta(dirName)))
		for _, entry := range entries {
			if entry.IsDir() {
				if matches := regex.FindStringSubmatch(entry.Name()); matches != nil {
					if num, err := strconv.Atoi(matches[1]); err == nil && num > highestNum {
						highestNum = num
					}
				}
			}
		}
		candidate, err = tryNumbered(highestNum + 1)
		if err != nil {
			return "", err
		}
	} else {
		// The sibling directories cannot be listed (for example an
		// execute-only parent). Reserve the first free numbered variant.
		candidate, err = tryNumbered(1)
		if err != nil {
			return "", err
		}
	}
	if candidate != "" {
		return candidate, nil
	}

	// Every numbered variant is occupied. Falling back to the requested
	// directory would mix this run's responses with an earlier run's and
	// truncate same-named files, so reserve a unique name instead.
	for attempt := 0; attempt < 100; attempt++ {
		candidate = filepath.Join(parentDir, fmt.Sprintf("%s-%d", dirName, unixNanoNow()))
		switch err := os.Mkdir(candidate, 0755); {
		case err == nil:
			return candidate, nil
		case os.IsExist(err):
			continue
		default:
			return "", errkit.Wrap(err, "could not reserve a store response directory")
		}
	}
	return "", errkit.New("could not reserve a store response directory: every candidate name is taken")
}

func removeDirsWithSuffix(dir string) {
	parentDir, dirName := filepath.Dir(dir), filepath.Base(dir)
	entries, _ := os.ReadDir(parentDir)

	pattern := fmt.Sprintf("^%s(\\d*)$", regexp.QuoteMeta(dirName))
	regex := regexp.MustCompile(pattern)
	for _, entry := range entries {
		if entry.IsDir() {
			name := entry.Name()
			if regex.MatchString(name) {
				fullPath := filepath.Join(parentDir, name)
				_ = os.RemoveAll(fullPath)
			}
		}
	}
}

// matchOutput checks if the event matches the output regex
func (w *StandardWriter) matchOutput(event *Result) bool {
	if w.matchRegex == nil && w.outputMatchCondition == "" {
		return true
	}

	for _, regex := range w.matchRegex {
		if regex.MatchString(event.Request.URL) {
			return true
		}
	}

	if w.outputMatchCondition != "" {
		return evalDslExprWithTags(event, w.outputMatchCondition, w.tagEndpoints)
	}

	return false
}

// filterOutput returns true if the event should be filtered out
func (w *StandardWriter) filterOutput(event *Result) bool {
	if w.filterRegex == nil && w.outputFilterCondition == "" {
		return false
	}

	for _, regex := range w.filterRegex {
		if regex.MatchString(event.Request.URL) {
			return true
		}
	}

	if w.outputFilterCondition != "" {
		return evalDslExprWithTags(event, w.outputFilterCondition, w.tagEndpoints)
	}

	return false
}

func evalDslExpr(result *Result, dslExpr string) bool {
	return evalDslExprWithTags(result, dslExpr, false)
}

func evalDslExprWithTags(result *Result, dslExpr string, tagEndpoints bool) bool {
	resultMap, err := resultToMap(*result)
	if err != nil {
		gologger.Warning().Msgf("Could not map result: %s\n", err)
		return false
	}
	// Expose an empty tags slice only when endpoint tagging is active so negated
	// DSL conditions like !contains(tags, "login") evaluate on untagged results
	// without shadowing a response header named Tags when -te is off.
	if tagEndpoints && len(result.Tags) == 0 {
		resultMap["tags"] = []string{}
	}

	res, err := dsl.EvalExpr(dslExpr, resultMap)
	if err != nil && !ignoreErr(err) {
		gologger.Error().Msgf("Could not evaluate DSL expression: %s\n", err)
		return false
	}
	return res == true
}

func resultToMap(result Result) (map[string]interface{}, error) {
	resultMap := make(map[string]any)
	config := &mapstructure.DecoderConfig{
		TagName: "json",
		Result:  &resultMap,
	}
	decoder, err := mapstructure.NewDecoder(config)
	if err != nil {
		return nil, fmt.Errorf("error creating decoder: %v", err)
	}
	err = decoder.Decode(result)
	if err != nil {
		return nil, fmt.Errorf("error decoding: %v", err)
	}

	reqJSON, _ := resultMap["request"].(map[string]any)
	respJSON, _ := resultMap["response"].(map[string]any)
	delete(resultMap, "request")
	delete(resultMap, "response")

	out := make(map[string]any)
	mergeFlattenedLeaves(out, resultMap)
	mergeFlattenedNestedIfAbsent(out, resultMap)

	var requestMap map[string]any
	if result.Request != nil {
		decoded := make(map[string]any)
		if err := mapstructure.Decode(result.Request, &decoded); err == nil {
			requestMap = decoded
		}
	}
	mergeFlattenedLeaves(out, reqJSON)
	mergeFlattenedLeaves(out, requestMap)
	mergeFlattenedNestedIfAbsent(out, requestMap)
	mergeFlattenedNestedIfAbsent(out, reqJSON)

	if result.Response != nil {
		for _, hk := range slices.Sorted(maps.Keys(result.Response.Headers)) {
			key := strcase.SnakeCase(hk)
			if _, exists := out[key]; !exists {
				out[key] = result.Response.Headers[hk]
			}
		}
		var responseMap map[string]any
		decoded := make(map[string]any)
		if err := mapstructure.Decode(result.Response, &decoded); err == nil {
			responseMap = decoded
		}
		mergeFlattenedLeaves(out, respJSON)
		mergeFlattenedLeaves(out, responseMap)
		mergeFlattenedNestedIfAbsent(out, responseMap)
		mergeFlattenedNestedIfAbsent(out, respJSON)
	}

	return out, nil
}

func mergeFlattenedLeaves(dst, src map[string]any) {
	for _, k := range slices.Sorted(maps.Keys(src)) {
		v := src[k]
		if _, isMap := v.(map[string]any); isMap {
			continue
		}
		dst[strcase.SnakeCase(k)] = v
	}
}

func mergeFlattenedNestedIfAbsent(dst, src map[string]any) {
	for _, k := range slices.Sorted(maps.Keys(src)) {
		if child, ok := src[k].(map[string]any); ok {
			mergeNestedChildrenIfAbsent(dst, child)
		}
	}
}

func mergeNestedChildrenIfAbsent(dst, src map[string]any) {
	for _, k := range slices.Sorted(maps.Keys(src)) {
		v := src[k]
		if child, ok := v.(map[string]any); ok {
			mergeNestedChildrenIfAbsent(dst, child)
			continue
		}
		sk := strcase.SnakeCase(k)
		if _, exists := dst[sk]; !exists {
			dst[sk] = v
		}
	}
}

var (
	// showDSLErr controls whether to show hidden DSL errors or not
	showDSLErr = strings.EqualFold(os.Getenv("SHOW_DSL_ERRORS"), "true")
)

// ignoreErr checks if the error is to be ignored or not
// Reference: https://github.com/projectdiscovery/katana/pull/537
func ignoreErr(err error) bool {
	if showDSLErr {
		return false
	}
	if errors.Is(err, dsl.ErrParsingArg) || strings.Contains(err.Error(), "No parameter") {
		return true
	}
	return false
}
