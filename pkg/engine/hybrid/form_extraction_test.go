package hybrid

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"testing"

	"github.com/projectdiscovery/katana/pkg/engine/common"
	"github.com/projectdiscovery/katana/pkg/navigation"
	"github.com/projectdiscovery/katana/pkg/types"
	"github.com/projectdiscovery/rod"
	"github.com/projectdiscovery/rod/lib/cdp"
	"github.com/projectdiscovery/rod/lib/proto"
	"github.com/stretchr/testify/require"
	"github.com/ysmood/gson"
)

// fakeFormCDPClient is a minimal in-memory CDP client that serves distinct raw
// network HTML (via Fetch.getResponseBody) and post-JS rendered HTML (via
// DOM.getOuterHTML) so navigateRequest can be tested without a browser binary.
type fakeFormCDPClient struct {
	targetURL    string
	finalURL     string
	rawHTML      string
	renderedHTML string
	shadowHTML   string

	events   chan *cdp.Event
	resumed  chan struct{}
	once     sync.Once
	closeCh  chan struct{}
	closeAll sync.Once

	mu           sync.Mutex
	nextTargetID int
	sessTarget   map[string]proto.TargetTargetID
}

func newFakeFormCDPClient(targetURL, finalURL, rawHTML, renderedHTML, shadowHTML string) *fakeFormCDPClient {
	if finalURL == "" {
		finalURL = targetURL
	}
	return &fakeFormCDPClient{
		targetURL:    targetURL,
		finalURL:     finalURL,
		rawHTML:      rawHTML,
		renderedHTML: renderedHTML,
		shadowHTML:   shadowHTML,
		events:       make(chan *cdp.Event, 16),
		resumed:      make(chan struct{}),
		closeCh:      make(chan struct{}),
		sessTarget:   make(map[string]proto.TargetTargetID),
	}
}

func (f *fakeFormCDPClient) Event() <-chan *cdp.Event {
	return f.events
}

func (f *fakeFormCDPClient) close() {
	f.closeAll.Do(func() {
		close(f.closeCh)
	})
}

func (f *fakeFormCDPClient) emit(sessionID, method string, payload any) {
	raw, _ := json.Marshal(payload)
	select {
	case <-f.closeCh:
	case f.events <- &cdp.Event{
		SessionID: sessionID,
		Method:    method,
		Params:    raw,
	}:
	}
}

func (f *fakeFormCDPClient) Call(ctx context.Context, sessionID, method string, params any) ([]byte, error) {
	switch method {
	case "Browser.getVersion":
		return json.Marshal(proto.BrowserGetVersionResult{
			ProtocolVersion: "1.3",
			Product:         "HeadlessChrome/120.0.0.0",
			UserAgent:       "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) HeadlessChrome/120.0.0.0 Safari/537.36",
		})
	case "Target.createTarget":
		f.mu.Lock()
		f.nextTargetID++
		tid := proto.TargetTargetID("target-" + strconv.Itoa(f.nextTargetID))
		f.mu.Unlock()
		return json.Marshal(proto.TargetCreateTargetResult{TargetID: tid})
	case "Target.attachToTarget":
		var req proto.TargetAttachToTarget
		if raw, err := json.Marshal(params); err == nil {
			_ = json.Unmarshal(raw, &req)
		}
		sid := proto.TargetSessionID("session-" + string(req.TargetID))
		f.mu.Lock()
		f.sessTarget[string(sid)] = req.TargetID
		f.mu.Unlock()
		return json.Marshal(proto.TargetAttachToTargetResult{SessionID: sid})
	case "Target.getTargetInfo":
		var req proto.TargetGetTargetInfo
		if raw, err := json.Marshal(params); err == nil {
			_ = json.Unmarshal(raw, &req)
		}
		return json.Marshal(proto.TargetGetTargetInfoResult{
			TargetInfo: &proto.TargetTargetInfo{
				TargetID: req.TargetID,
				Type:     proto.TargetTargetInfoTypePage,
				URL:      f.finalURL,
			},
		})
	case "Page.getFrameTree":
		return json.Marshal(proto.PageGetFrameTreeResult{
			FrameTree: &proto.PageFrameTree{
				Frame: &proto.PageFrame{
					ID:  "frame-1",
					URL: f.finalURL,
				},
			},
		})
	case "Page.navigate":
		var nav proto.PageNavigate
		if raw, err := json.Marshal(params); err == nil {
			_ = json.Unmarshal(raw, &nav)
		}
		if nav.URL != f.targetURL {
			return json.Marshal(proto.PageNavigateResult{FrameID: "frame-1", LoaderID: "loader-probe"})
		}
		status := http.StatusOK
		f.emit(sessionID, "Fetch.requestPaused", &proto.FetchRequestPaused{
			RequestID:          "req-1",
			Request:            &proto.NetworkRequest{URL: f.targetURL, Method: http.MethodGet},
			FrameID:            "frame-1",
			ResourceType:       proto.NetworkResourceTypeDocument,
			ResponseStatusCode: &status,
			ResponseStatusText: "OK",
			ResponseHeaders: []*proto.FetchHeaderEntry{
				{Name: "Content-Type", Value: "text/html"},
			},
		})
		select {
		case <-f.resumed:
		case <-ctx.Done():
			return nil, ctx.Err()
		}
		return json.Marshal(proto.PageNavigateResult{FrameID: "frame-1", LoaderID: "loader-1"})
	case "Fetch.getResponseBody":
		return json.Marshal(proto.FetchGetResponseBodyResult{
			Body:          base64.StdEncoding.EncodeToString([]byte(f.rawHTML)),
			Base64Encoded: true,
		})
	case "Fetch.continueRequest":
		f.once.Do(func() { close(f.resumed) })
		return []byte(`{}`), nil
	case "Runtime.evaluate":
		if raw, err := json.Marshal(params); err == nil {
			var req proto.RuntimeEvaluate
			if json.Unmarshal(raw, &req) == nil && strings.Contains(req.Expression, "navigator.userAgent") {
				return json.Marshal(proto.RuntimeEvaluateResult{
					Result: &proto.RuntimeRemoteObject{
						Type:  proto.RuntimeRemoteObjectTypeString,
						Value: gson.New(`{"ua":"test"}`),
					},
				})
			}
		}
		return json.Marshal(proto.RuntimeEvaluateResult{
			Result: &proto.RuntimeRemoteObject{
				Type:     proto.RuntimeRemoteObjectTypeObject,
				Subtype:  proto.RuntimeRemoteObjectSubtypeNode,
				ObjectID: "obj-html",
			},
		})
	case "Runtime.callFunctionOn":
		if raw, err := json.Marshal(params); err == nil && len(raw) > 0 {
			var req proto.RuntimeCallFunctionOn
			if json.Unmarshal(raw, &req) == nil && len(req.Arguments) > 0 {
				if argRaw, err := json.Marshal(req.Arguments[0]); err == nil && string(argRaw) == `{"value":"a[onclick]"}` {
					return json.Marshal(proto.RuntimeCallFunctionOnResult{
						Result: &proto.RuntimeRemoteObject{
							Type:     proto.RuntimeRemoteObjectTypeObject,
							Subtype:  proto.RuntimeRemoteObjectSubtypeArray,
							ObjectID: "obj-empty-array",
						},
					})
				}
			}
		}
		return json.Marshal(proto.RuntimeCallFunctionOnResult{
			Result: &proto.RuntimeRemoteObject{
				Type:     proto.RuntimeRemoteObjectTypeObject,
				Subtype:  proto.RuntimeRemoteObjectSubtypeNode,
				ObjectID: "obj-html",
			},
		})
	case "Runtime.getProperties":
		return json.Marshal(proto.RuntimeGetPropertiesResult{})
	case "DOM.getDocument":
		return json.Marshal(proto.DOMGetDocumentResult{
			Root: &proto.DOMNode{NodeID: 1, BackendNodeID: 1, NodeType: 9, NodeName: "#document"},
		})
	case "DOM.getOuterHTML":
		var req proto.DOMGetOuterHTML
		if raw, err := json.Marshal(params); err == nil {
			_ = json.Unmarshal(raw, &req)
		}
		if req.IncludeShadowDOM && f.shadowHTML != "" {
			return json.Marshal(proto.DOMGetOuterHTMLResult{OuterHTML: f.shadowHTML})
		}
		return json.Marshal(proto.DOMGetOuterHTMLResult{OuterHTML: f.renderedHTML})
	case "Page.close", "Target.closeTarget":
		var tid proto.TargetTargetID
		if method == "Target.closeTarget" {
			var req proto.TargetCloseTarget
			if raw, err := json.Marshal(params); err == nil {
				_ = json.Unmarshal(raw, &req)
				tid = req.TargetID
			}
		} else {
			f.mu.Lock()
			tid = f.sessTarget[sessionID]
			f.mu.Unlock()
		}
		if tid != "" {
			f.emit("", "Target.targetDestroyed", &proto.TargetTargetDestroyed{TargetID: tid})
		}
		return json.Marshal(proto.TargetCloseTargetResult{Success: true})
	default:
		return []byte(`{}`), nil
	}
}

func TestNavigateRequestExtractsFormsFromRenderedDOM(t *testing.T) {
	cases := []struct {
		name         string
		targetURL    string
		finalURL     string
		rawHTML      string
		renderedHTML string
		shadowHTML   string
		wantDocURL   string
		wantForms    []navigation.Form
	}{
		{
			name:      "rendered_dom_js_forms",
			targetURL: "http://example.test/",
			rawHTML: `<html><body>` +
				`<form action="/static" method="get"><input name="a"></form>` +
				`</body></html>`,
			renderedHTML: `<html><body>` +
				`<form action="/static" method="get"><input name="a"><input name="added"></form>` +
				`<form action="/injected" method="post"><input name="b"></form>` +
				`</body></html>`,
			wantDocURL: "http://example.test/",
			wantForms: []navigation.Form{
				{
					Method:     "GET",
					Action:     "http://example.test/static",
					Parameters: []string{"a", "added"},
				},
				{
					Method:     "POST",
					Action:     "http://example.test/injected",
					Enctype:    "application/x-www-form-urlencoded",
					Parameters: []string{"b"},
				},
			},
		},
		{
			name:         "redirect_final_url",
			targetURL:    "http://example.test/a",
			finalURL:     "http://example.test/b/new/",
			rawHTML:      `<html><body></body></html>`,
			renderedHTML: `<html><body><form action="submit" method="post"><input name="q"></form></body></html>`,
			wantDocURL:   "http://example.test/b/new/",
			wantForms: []navigation.Form{
				{
					Method:     "POST",
					Action:     "http://example.test/b/new/submit",
					Enctype:    "application/x-www-form-urlencoded",
					Parameters: []string{"q"},
				},
			},
		},
		{
			name:      "shadow_dom_forms",
			targetURL: "http://example.test/",
			rawHTML: `<html><body>` +
				`<div><template shadowrootmode="open"><form action="/shadow" method="post"><input name="s"></form></template></div>` +
				`</body></html>`,
			renderedHTML: `<html><body>` +
				`<form action="/light" method="get"><input name="l"></form>` +
				`<div></div>` +
				`</body></html>`,
			shadowHTML: `<html><body>` +
				`<form action="/light" method="get"><input name="l"></form>` +
				`<div><template shadowrootmode="open"><form action="/shadow" method="post"><input name="s"></form></template></div>` +
				`</body></html>`,
			wantDocURL: "http://example.test/",
			wantForms: []navigation.Form{
				{
					Method:     "GET",
					Action:     "http://example.test/light",
					Parameters: []string{"l"},
				},
				{
					Method:     "POST",
					Action:     "http://example.test/shadow",
					Enctype:    "application/x-www-form-urlencoded",
					Parameters: []string{"s"},
				},
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			client := newFakeFormCDPClient(tc.targetURL, tc.finalURL, tc.rawHTML, tc.renderedHTML, tc.shadowHTML)
			t.Cleanup(client.close)

			browser := rod.New().Client(client)
			require.NoError(t, browser.Connect())

			opts := hookTestOptions(nil)
			opts.PageLoadStrategy = "none"
			opts.TimeStable = 0
			opts.MaxOnclickLinks = 0
			opts.FormExtraction = true

			crawlerOpts, err := types.NewCrawlerOptions(opts)
			require.NoError(t, err)
			t.Cleanup(func() { _ = crawlerOpts.Close() })

			shared, err := common.NewShared(crawlerOpts)
			require.NoError(t, err)

			crawler := &Crawler{Shared: shared}
			session, err := crawler.NewCrawlSessionWithURL(tc.targetURL)
			require.NoError(t, err)
			defer session.CancelFunc()
			session.Browser = browser

			resp, err := crawler.navigateRequest(session, &navigation.Request{
				Method: http.MethodGet,
				URL:    tc.targetURL,
				Depth:  0,
			})
			require.NoError(t, err)
			require.NotNil(t, resp)
			require.Equal(t, tc.renderedHTML, resp.Body)
			require.Equal(t, tc.wantForms, resp.Forms)
			require.NotNil(t, resp.Reader)
			require.NotNil(t, resp.Reader.Url, "rebuilt rendered Reader must keep the document URL")
			require.Equal(t, tc.wantDocURL, resp.Reader.Url.String())
		})
	}
}
