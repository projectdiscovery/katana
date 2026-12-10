package common

import (
	"github.com/projectdiscovery/rod"
	"github.com/projectdiscovery/rod/lib/proto"

	"github.com/projectdiscovery/katana/pkg/utils"
)

// StartProxyAuth makes the browser answer proxy authentication challenges with
// the credentials from the -proxy URL. Chrome ignores userinfo in
// --proxy-server and Target.createBrowserContext, so without this every
// navigation through an authenticating proxy ends at its 407. The challenge
// is delivered only to a browser-level Fetch session, not to page-level
// interception, which is why this enables Fetch on the browser itself.
// Browser-level Fetch with no patterns also pauses plain requests, so they
// are continued at once, the same way rod's Browser.HandleAuth coexists with
// page-level interception. Server auth challenges keep Chrome's default
// handling.
//
// The subscription is registered before enabling Fetch on purpose: rod's
// EachEvent enables the Fetch domain with default parameters when no Fetch
// session is recorded yet, which would drop handleAuthRequests again. Enabling
// after the subscription is in place makes this call the last Fetch.enable
// Chrome sees. The event loop ends when the browser closes.
func StartProxyAuth(browser *rod.Browser, creds *utils.ProxyCredentials) error {
	if creds == nil {
		return nil
	}
	wait := browser.EachEvent(
		func(e *proto.FetchRequestPaused) {
			_ = proto.FetchContinueRequest{RequestID: e.RequestID}.Call(browser)
		},
		func(e *proto.FetchAuthRequired) {
			response := &proto.FetchAuthChallengeResponse{Response: proto.FetchAuthChallengeResponseResponseDefault}
			if e.AuthChallenge != nil && e.AuthChallenge.Source == proto.FetchAuthChallengeSourceProxy {
				response.Response = proto.FetchAuthChallengeResponseResponseProvideCredentials
				response.Username = creds.Username
				response.Password = creds.Password
			}
			_ = proto.FetchContinueWithAuth{RequestID: e.RequestID, AuthChallengeResponse: response}.Call(browser)
		},
	)
	if err := (proto.FetchEnable{HandleAuthRequests: true}).Call(browser); err != nil {
		return err
	}
	go wait()
	return nil
}
