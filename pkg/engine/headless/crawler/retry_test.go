package crawler

import (
	"context"
	"testing"

	"github.com/projectdiscovery/rod"
	"github.com/stretchr/testify/require"
)

func TestIsRetryableNavigationError(t *testing.T) {
	tests := []struct {
		name string
		err  error
		want bool
	}{
		{name: "connection reset", err: &rod.NavigationError{Reason: "net::ERR_CONNECTION_RESET"}, want: true},
		{name: "connection refused", err: &rod.NavigationError{Reason: "net::ERR_CONNECTION_REFUSED"}, want: true},
		{name: "navigation timeout", err: &rod.NavigationError{Reason: "net::ERR_TIMED_OUT"}},
		{name: "context deadline", err: context.DeadlineExceeded},
		{name: "context cancellation", err: context.Canceled},
		{name: "certificate failure", err: &rod.NavigationError{Reason: "net::ERR_CERT_AUTHORITY_INVALID"}},
		{name: "invalid URL", err: &rod.NavigationError{Reason: "net::ERR_INVALID_URL"}},
		{name: "other error", err: context.Canceled},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			require.Equal(t, tt.want, isRetryableNavigationError(tt.err))
		})
	}
}
