package hybrid

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/projectdiscovery/rod/lib/proto"
	"github.com/stretchr/testify/require"
)

// waitFinalized blocks until the settle-window finalizer signals a verdict.
func waitFinalized(t *testing.T, w *mainDocWatcher) {
	t.Helper()
	select {
	case <-w.notify:
	case <-time.After(5 * time.Second):
		t.Fatal("no verdict")
	}
}

// mdReq is a main-frame Document requestWillBeSent whose requestId equals its
// loaderId (the main-document discriminator). redirect marks a redirect hop.
func mdReq(id, url string, redirect bool) *proto.NetworkRequestWillBeSent {
	e := &proto.NetworkRequestWillBeSent{
		RequestID: proto.NetworkRequestID(id),
		LoaderID:  proto.NetworkLoaderID(id),
		Type:      proto.NetworkResourceTypeDocument,
		FrameID:   "F",
		Request:   &proto.NetworkRequest{URL: url, Method: "GET"},
	}
	if redirect {
		e.RedirectResponse = &proto.NetworkResponse{Status: 302}
	}
	return e
}

func mdResp(id string, mut func(*proto.NetworkResponse)) *proto.NetworkResponseReceived {
	r := &proto.NetworkResponse{Status: 200}
	if mut != nil {
		mut(r)
	}
	return &proto.NetworkResponseReceived{
		RequestID: proto.NetworkRequestID(id),
		LoaderID:  proto.NetworkLoaderID(id),
		Type:      proto.NetworkResourceTypeDocument,
		Response:  r,
		FrameID:   "F",
	}
}

func mdFail(id string) *proto.NetworkLoadingFailed {
	return &proto.NetworkLoadingFailed{
		RequestID: proto.NetworkRequestID(id),
		Type:      proto.NetworkResourceTypeDocument,
		ErrorText: "net::ERR_INCOMPLETE_CHUNKED_ENCODING",
	}
}

func mdCommit(loaderID string) *proto.PageFrameNavigated {
	return &proto.PageFrameNavigated{Frame: &proto.PageFrame{ID: "F", LoaderID: proto.NetworkLoaderID(loaderID)}}
}

func TestMainDocWatcher_NamesFailedDocument(t *testing.T) {
	cases := []struct {
		name  string
		drive func(w *mainDocWatcher)
		want  string
	}{{
		name: "plain",
		drive: func(w *mainDocWatcher) {
			w.onRequestWillBeSent(mdReq("1", "https://t/a", false))
			w.onResponseReceived(mdResp("1", nil))
			w.onLoadingFailed(mdFail("1"))
		},
		want: "https://t/a",
	}, {
		name: "redirect names the landing document",
		drive: func(w *mainDocWatcher) {
			w.onRequestWillBeSent(mdReq("1", "https://t/redir", false))
			w.onRequestWillBeSent(mdReq("1", "https://t/doc", true))
			w.onResponseReceived(mdResp("1", nil))
			w.onLoadingFailed(mdFail("1"))
		},
		want: "https://t/doc",
	}, {
		name: "redirect hop clears the earlier hop's network head",
		drive: func(w *mainDocWatcher) {
			w.onRequestWillBeSent(mdReq("1", "https://t/redir", false))
			w.onResponseReceived(mdResp("1", nil))
			w.onRequestWillBeSent(mdReq("1", "https://t/doc", true))
			w.onLoadingFailed(mdFail("1"))
		},
		want: "",
	}, {
		name: "redirect hop clears the earlier hop's cache mark",
		drive: func(w *mainDocWatcher) {
			w.onRequestWillBeSent(mdReq("1", "https://t/redir", false))
			w.onServedFromCache(&proto.NetworkRequestServedFromCache{RequestID: "1"})
			w.onRequestWillBeSent(mdReq("1", "https://t/doc", true))
			w.onResponseReceived(mdResp("1", nil))
			w.onLoadingFailed(mdFail("1"))
		},
		want: "https://t/doc",
	}, {
		name: "replacement after failure names the replacement",
		drive: func(w *mainDocWatcher) {
			w.onRequestWillBeSent(mdReq("1", "https://t/a", false))
			w.onResponseReceived(mdResp("1", nil))
			w.onLoadingFailed(mdFail("1"))
			w.onRequestWillBeSent(mdReq("2", "https://t/b", false))
			w.onFrameNavigated(mdCommit("2"))
			w.onResponseReceived(mdResp("2", nil))
			w.onLoadingFailed(mdFail("2"))
		},
		want: "https://t/b",
	}, {
		name: "committed candidate after a finished document names the candidate",
		drive: func(w *mainDocWatcher) {
			w.onRequestWillBeSent(mdReq("1", "https://t/a", false))
			w.onResponseReceived(mdResp("1", nil))
			w.onLoadingFinished(&proto.NetworkLoadingFinished{RequestID: "1"})
			w.onRequestWillBeSent(mdReq("2", "https://t/b", false))
			w.onFrameNavigated(mdCommit("2"))
			w.onResponseReceived(mdResp("2", nil))
			w.onLoadingFailed(mdFail("2"))
		},
		want: "https://t/b",
	}, {
		name: "no response head before the failure",
		drive: func(w *mainDocWatcher) {
			w.onRequestWillBeSent(mdReq("1", "https://t/a", false))
			w.onLoadingFailed(mdFail("1"))
		},
		want: "",
	}, {
		name: "service worker response",
		drive: func(w *mainDocWatcher) {
			w.onRequestWillBeSent(mdReq("1", "https://t/a", false))
			w.onResponseReceived(mdResp("1", func(r *proto.NetworkResponse) { r.FromServiceWorker = true }))
			w.onLoadingFailed(mdFail("1"))
		},
		want: "",
	}, {
		name: "disk cache response",
		drive: func(w *mainDocWatcher) {
			w.onRequestWillBeSent(mdReq("1", "https://t/a", false))
			w.onResponseReceived(mdResp("1", func(r *proto.NetworkResponse) { r.FromDiskCache = true }))
			w.onLoadingFailed(mdFail("1"))
		},
		want: "",
	}, {
		name: "prefetch cache response",
		drive: func(w *mainDocWatcher) {
			w.onRequestWillBeSent(mdReq("1", "https://t/a", false))
			w.onResponseReceived(mdResp("1", func(r *proto.NetworkResponse) { r.FromPrefetchCache = true }))
			w.onLoadingFailed(mdFail("1"))
		},
		want: "",
	}, {
		name: "served from cache then response head",
		drive: func(w *mainDocWatcher) {
			w.onRequestWillBeSent(mdReq("1", "https://t/a", false))
			w.onServedFromCache(&proto.NetworkRequestServedFromCache{RequestID: "1"})
			w.onResponseReceived(mdResp("1", nil))
			w.onLoadingFailed(mdFail("1"))
		},
		want: "",
	}, {
		name: "response head then served from cache",
		drive: func(w *mainDocWatcher) {
			w.onRequestWillBeSent(mdReq("1", "https://t/a", false))
			w.onResponseReceived(mdResp("1", nil))
			w.onServedFromCache(&proto.NetworkRequestServedFromCache{RequestID: "1"})
			w.onLoadingFailed(mdFail("1"))
		},
		want: "",
	}}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			w := newTestWatcher(t)
			w.mainFrameID = "F"
			tc.drive(w)
			waitFinalized(t, w)

			docErr := w.failedNow()
			require.NotNil(t, docErr, "want a finalized failure")
			require.Equal(t, "net::ERR_INCOMPLETE_CHUNKED_ENCODING", docErr.Reason)
			require.Equal(t, tc.want, docErr.URL)

			settled := w.settledFailure(context.Background())
			require.Equal(t, docErr, settled, "settledFailure must report the same failure")
		})
	}
}

func TestMainDocumentError(t *testing.T) {
	err := error(&MainDocumentError{Reason: "net::ERR_X"})
	require.Equal(t, "hybrid: main document request failed: net::ERR_X", err.Error())
	require.ErrorIs(t, err, errMainDocumentFailed)

	err = &MainDocumentError{Reason: "net::ERR_X", URL: "https://t/a"}
	require.Equal(t, "hybrid: main document request failed: net::ERR_X (document https://t/a)", err.Error())
	require.ErrorIs(t, err, errMainDocumentFailed)

	// wrapped further up, it is still found by errors.Is and errors.As
	wrapped := fmt.Errorf("visit: %w", err)
	require.ErrorIs(t, wrapped, errMainDocumentFailed)
	var docErr *MainDocumentError
	require.True(t, errors.As(wrapped, &docErr))
	require.Equal(t, "https://t/a", docErr.URL)

	require.Equal(t, "hybrid: main document request failed: loadingFailed", (&MainDocumentError{}).Error())
}

// TestMainDocWatcher_URLBelongsToReportedFailure: a replacement that has a
// response head but has not failed must not lend its URL to anything.
func TestMainDocWatcher_URLBelongsToReportedFailure(t *testing.T) {
	w := newTestWatcher(t)
	w.mainFrameID = "F"
	w.onRequestWillBeSent(mdReq("1", "https://t/a", false))
	w.onResponseReceived(mdResp("1", nil))
	w.onLoadingFailed(mdFail("1"))
	waitFinalized(t, w)
	docErr := w.failedNow()
	require.NotNil(t, docErr)
	require.Equal(t, "https://t/a", docErr.URL)

	// /b replaces /a and has not failed: no verdict at all.
	w.onRequestWillBeSent(mdReq("2", "https://t/b", false))
	w.onResponseReceived(mdResp("2", nil))
	require.Nil(t, w.failedNow())
	require.Nil(t, w.settledFailure(context.Background()))
}
