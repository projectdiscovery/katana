package standard

import (
	"bytes"
	"context"
	"io"
	"net/http"
	"net/http/httputil"
	"strings"

	"github.com/PuerkitoBio/goquery"
	"github.com/projectdiscovery/gologger"
	"github.com/projectdiscovery/katana/pkg/engine/common"
	"github.com/projectdiscovery/katana/pkg/navigation"
	"github.com/projectdiscovery/katana/pkg/utils"
	"github.com/projectdiscovery/retryablehttp-go"
	"github.com/projectdiscovery/utils/errkit"
	mapsutil "github.com/projectdiscovery/utils/maps"
)

// makeRequest makes a request to a URL returning a response interface.
func (c *Crawler) makeRequest(s *common.CrawlSession, request *navigation.Request) (*navigation.Response, error) {
	response := &navigation.Response{
		Depth:        request.Depth + 1,
		RootHostname: s.Hostname,
	}
	// the retry policy reads the method from the context: a form submission is
	// not sent again once the server may have received it
	ctx := common.WithRequestMethod(context.WithValue(s.Ctx, navigation.Depth{}, request.Depth), request.Method)
	httpReq, err := http.NewRequestWithContext(ctx, request.Method, request.URL, nil)
	if err != nil {
		return response, err
	}
	ctx, getSentCookies := common.WithSentCookies(ctx, httpReq.URL.String())
	httpReq = httpReq.WithContext(ctx)
	if request.Body != "" && request.Method != "GET" {
		httpReq.Body = io.NopCloser(strings.NewReader(request.Body))
	}
	req, err := retryablehttp.FromRequest(httpReq)
	if err != nil {
		return response, err
	}
	req.Header.Set("User-Agent", utils.WebUserAgent())

	// Set the headers for the request.
	for k, v := range request.Headers {
		req.Header.Set(k, v)
		// header names are case-insensitive; net/http only honors a
		// Host override on req.Host, never from the header map
		if strings.EqualFold(k, "Host") {
			req.Host = v
		}
	}

	for k, v := range c.Headers {
		req.Header.Set(k, v)
		// header names are case-insensitive; net/http only honors a
		// Host override on req.Host, never from the header map
		if strings.EqualFold(k, "Host") {
			req.Host = v
		}
	}

	// Cookies are applied by the client's cookie transport, to every request it
	// sends: the hop of a redirect carries the jar as it is at that moment, not
	// the copy this request was built with.

	resp, err := s.HttpClient.Do(req)
	if resp != nil {
		respBody := resp.Body
		defer func() {
			if respBody != nil {
				_ = respBody.Close()
			}
		}()
	}

	// Response cookies are stored by the client's cookie transport, which sees
	// every response including the ones inside a redirect chain; storing them
	// here as well would file the same cookie under two paths.

	dumpReq := req.Clone(req.Context())
	if cookies := getSentCookies(); len(cookies) > 0 {
		dumpReq.Header["Cookie"] = cookies
	}
	rawRequestBytes, _ := dumpReq.Dump()
	request.Raw = string(rawRequestBytes)

	if err != nil {
		return response, err
	}

	// If the response is empty, perform a defensive return.
	if resp == nil {
		return response, errkit.New("standard: nil response from http client")
	}

	if resp.StatusCode == http.StatusSwitchingProtocols {
		return response, nil
	}

	limitReader := io.LimitReader(resp.Body, int64(c.Options.Options.BodyReadSize))
	data, err := io.ReadAll(limitReader)
	if err != nil {
		// a throttled page is a throttle whether its body arrived or not: a
		// client that gave up waiting out its Retry-After hands the response
		// back with the body already closed
		keepThrottle(response, resp)
		return response, err
	}
	// The read stops wherever the limit falls, which can be inside a character.
	// A body shorter than the limit was read whole, so it is left as it is, and
	// a body in another charset is left alone too: its last byte is a whole
	// character there, and the decode below is what reads it. A compressed body
	// is not trimmed here at all: its bytes are the stream, and the cut falls
	// inside the page only once it has been decoded.
	encoded := resp.Header.Get("Content-Encoding")
	plain := encoded == "" || strings.EqualFold(strings.TrimSpace(encoded), "identity")
	if plain && int64(len(data)) == int64(c.Options.Options.BodyReadSize) {
		data = utils.TrimCappedBody(data, resp.Header.Get("Content-Type"))
	}

	// The text a page is read as is the body decoded with the charset it
	// declares. A reference on a GBK or Shift_JIS page is those characters as
	// bytes of that charset, and reading the bytes as UTF-8 asked the server for
	// a different, wrong URL. resp.Body keeps the bytes the server sent, so the
	// raw dump and the stored response stay byte-exact.
	// one string holds the wire bytes and, when a decode runs, the decoded
	// ones: a page that needed no decoding is copied once here rather than once
	// for the raw body and again for the text
	text := string(data)
	rawBody := text
	// The text of the page is read from the bytes the server sent, unless the
	// crawl asked for a compression the client therefore left alone: a page
	// read as gzip bytes parses into no links at all. The raw dump and the
	// stored response keep the wire bytes either way.
	textBytes := data
	if decoded, ok, err := common.DecodeContentEncoding(data, encoded, c.Options.Options.BodyReadSize); ok {
		textBytes = decoded
		// the cut lands on the decoded page, so a decoded body that reaches the
		// limit is trimmed on its own bytes: the last character is a character
		// there, and the wire bytes above were never the page
		if int64(len(textBytes)) == int64(c.Options.Options.BodyReadSize) {
			textBytes = utils.TrimCappedBody(textBytes, resp.Header.Get("Content-Type"))
		}
		text = string(textBytes)
	} else if err != nil {
		gologger.Debug().Msgf("could not decode the %s body of %s: %s", resp.Header.Get("Content-Encoding"), request.URL, err)
	}
	textBody := utils.DecodeTextBody(text, resp.Header.Get("Content-Type"))
	// body is the decoded bytes for the steps that read the page as text, and
	// the body itself when there was nothing to decode, so the common case
	// copies nothing.
	body := textBytes
	if textBody != text {
		body = []byte(textBody)
	}

	// A repeated challenge body is not new content, but it is still a block.
	// Keep the response so the caller can say which host was blocked.
	if common.DetectBlock(resp) != "" {
		resp.Body = io.NopCloser(bytes.NewReader(data))
		rawResponseBytes, _ := httputil.DumpResponse(resp, true)
		response.Raw = string(rawResponseBytes)
		response.Resp = resp
		response.Body = textBody
		response.StatusCode = resp.StatusCode
		response.Headers = utils.FlattenHeaders(resp.Header)
		return response, nil
	}

	// A redirect that is not followed has little or no body of its own, so
	// the Location is part of what makes it distinct.
	location := resp.Header.Get("Location")
	// a relative Location means a different URL for each page it is sent from
	if location != "" && resp.Request != nil && resp.Request.URL != nil {
		if resolved, err := resp.Request.URL.Parse(location); err == nil {
			location = resolved.String()
		}
	}
	isRedirect := location != "" && resp.StatusCode >= 300 && resp.StatusCode <= 399

	// Skip unique content filtering if disabled. An empty body is never
	// filtered, and neither is an unqueried .asmx or .svc response: its ?wsdl
	// probe reads only the URL, so a body another page already served still
	// matters.
	isSOAPService := resp.Request != nil && resp.Request.URL != nil && resp.Request.URL.RawQuery == "" && utils.IsSOAPServicePath(resp.Request.URL.Path)
	// the page is what is deduplicated: two copies of the same page compressed
	// differently are the same page, and a compressed body is not a page
	if !c.Options.Options.DisableUniqueFilter && len(textBytes) > 0 && !isSOAPService {
		content := textBytes
		if isRedirect {
			const locationPrefix = "\nLocation: "
			content = make([]byte, 0, len(textBytes)+len(locationPrefix)+len(location))
			content = append(content, textBytes...)
			content = append(content, locationPrefix...)
			content = append(content, location...)
		}
		if !c.Options.UniqueFilter.UniqueContent(content) {
			return keepThrottle(&navigation.Response{}, resp), nil
		}
	}
	// the similarity of redirect bodies says nothing about their targets
	if !isRedirect && !isSOAPService && c.Options.ContentSimilarity != nil && !c.Options.ContentSimilarity.Accept(body) {
		return keepThrottle(&navigation.Response{}, resp), nil
	}

	if c.Options.Wappalyzer != nil {
		technologies := c.Options.Wappalyzer.Fingerprint(resp.Header, body)
		response.Technologies = mapsutil.GetKeys(technologies)
	}

	response.KnowledgeBase = c.Options.BuildKnowledgeBase(string(body), resp.Request, resp)

	// Restore the read data to resp.Body for further use.
	resp.Body = io.NopCloser(strings.NewReader(rawBody))

	response.Body = textBody
	response.Charset = utils.TextBodyCharset(text, resp.Header.Get("Content-Type"))
	response.Resp = resp

	// First, attempt to parse using goquery. If the parsing fails, simply return safely (to avoid accessing response.Reader before checking err).
	doc, err := goquery.NewDocumentFromReader(strings.NewReader(textBody))
	if err != nil {
		// Even if the parsing fails, try to attach the original response for debugging purposes.
		rawResponseBytes, _ := httputil.DumpResponse(resp, true)
		response.Raw = string(rawResponseBytes)
		return response, errkit.Wrap(err, "standard: could not make document from reader")
	}
	// Only set the `response.Reader` and its URL after the parsing is successful to avoid accessing a nil pointer.
	// The document URL is the final URL after redirects: references in the
	// page, such as relative form actions, resolve against it like a browser.
	response.Reader = doc
	response.Reader.Url = resp.Request.URL

	response.StatusCode = resp.StatusCode
	response.Headers = utils.FlattenHeaders(resp.Header)
	if c.Options.Options.FormExtraction {
		response.Forms = append(response.Forms, utils.ParseFormFields(response.Reader)...)
	}

	// Use the actual length of the read data as ContentLength
	resp.ContentLength = int64(len(data))
	response.ContentLength = resp.ContentLength

	rawResponseBytes, _ := httputil.DumpResponse(resp, true)
	response.Raw = string(rawResponseBytes)

	return response, nil
}

// keepThrottle puts the status and headers of a throttled answer on a response
// that otherwise carries no page, so the crawl records the throttle and the
// wait the host asked for. A rate limiter sends the same short body every
// time, and the copy the content filters drop is a throttle all the same. Resp
// and Body stay empty, which is what keeps a dropped page out of the output
// and unparsed; any other status is left as it was.
func keepThrottle(response *navigation.Response, resp *http.Response) *navigation.Response {
	if common.IsThrottled(resp.StatusCode) {
		response.StatusCode = resp.StatusCode
		response.Headers = utils.FlattenHeaders(resp.Header)
		if resp.Request != nil && resp.Request.URL != nil {
			response.FinalHost = resp.Request.URL.Hostname()
		}
	}
	return response
}
