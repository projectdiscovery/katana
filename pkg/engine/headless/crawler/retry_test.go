package crawler

import (
	"context"
	"errors"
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
		{name: "nil error", err: nil, want: false},
		{name: "connection reset", err: &rod.NavigationError{Reason: "net::ERR_CONNECTION_RESET"}, want: true},
		{name: "connection refused", err: &rod.NavigationError{Reason: "net::ERR_CONNECTION_REFUSED"}, want: true},
		{name: "navigation timeout", err: &rod.NavigationError{Reason: "net::ERR_TIMED_OUT"}},
		{name: "context deadline", err: context.DeadlineExceeded},
		{name: "context cancellation", err: context.Canceled},
		{name: "certificate failure", err: &rod.NavigationError{Reason: "net::ERR_CERT_AUTHORITY_INVALID"}},
		{name: "invalid URL", err: &rod.NavigationError{Reason: "net::ERR_INVALID_URL"}},
		{name: "other error", err: errors.New("unexpected navigation failure")},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			require.Equal(t, tt.want, isRetryableNavigationError(tt.err))
		})
	}
}

func TestNavigateWithRetriesFunc(t *testing.T) {
	retryableErr := &rod.NavigationError{Reason: "net::ERR_CONNECTION_REFUSED"}
	nonRetryableErr := &rod.NavigationError{Reason: "net::ERR_CERT_AUTHORITY_INVALID"}

	t.Run("zero retries does not retry", func(t *testing.T) {
		c := &Crawler{options: Options{Retries: 0}}
		calls := 0
		err := c.navigateWithRetriesFunc(context.Background(), context.Background(), "http://example.com", func() error {
			calls++
			return retryableErr
		})
		require.ErrorIs(t, err, retryableErr)
		require.Equal(t, 1, calls)
	})

	t.Run("non-retryable error does not retry", func(t *testing.T) {
		c := &Crawler{options: Options{Retries: 2}}
		calls := 0
		err := c.navigateWithRetriesFunc(context.Background(), context.Background(), "http://example.com", func() error {
			calls++
			return nonRetryableErr
		})
		require.ErrorIs(t, err, nonRetryableErr)
		require.Equal(t, 1, calls)
	})

	t.Run("retries retryable error until success", func(t *testing.T) {
		c := &Crawler{options: Options{Retries: 2}}
		calls := 0
		err := c.navigateWithRetriesFunc(context.Background(), context.Background(), "http://example.com", func() error {
			calls++
			if calls == 1 {
				return retryableErr
			}
			return nil
		})
		require.NoError(t, err)
		require.Equal(t, 2, calls)
	})

	t.Run("stops retrying when crawl context is canceled", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		c := &Crawler{options: Options{Retries: 2}}
		calls := 0
		err := c.navigateWithRetriesFunc(ctx, context.Background(), "http://example.com", func() error {
			calls++
			cancel()
			return retryableErr
		})
		require.ErrorIs(t, err, context.Canceled)
		require.Equal(t, 1, calls)
	})

	t.Run("stops retrying when page context is canceled", func(t *testing.T) {
		pageCtx, cancel := context.WithCancel(context.Background())
		c := &Crawler{options: Options{Retries: 2}}
		calls := 0
		err := c.navigateWithRetriesFunc(context.Background(), pageCtx, "http://example.com", func() error {
			calls++
			cancel()
			return retryableErr
		})
		require.ErrorIs(t, err, context.Canceled)
		require.Equal(t, 1, calls)
	})
}
