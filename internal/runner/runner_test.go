package runner

import (
	"testing"

	"github.com/stretchr/testify/require"
)

func TestNewNetworkPolicy(t *testing.T) {
	tests := []struct {
		name     string
		excludes []string
		wantErr  string
	}{
		{name: "no excludes"},
		{name: "valid cidr", excludes: []string{"10.0.0.0/8"}},
		{name: "private ips", excludes: []string{"private-ips"}},
		{name: "cdn is skipped", excludes: []string{"cdn"}},
		{name: "port", excludes: []string{"443"}},
		{name: "plain host", excludes: []string{"example.com"}},
		{
			name:     "malformed glob",
			excludes: []string{"*.internal"},
			wantErr:  "could not create network policy",
		},
		{
			name:     "malformed cidr",
			excludes: []string{"10.0.0.0/8["},
			wantErr:  "could not create network policy",
		},
		{
			name:     "one bad value among valid ones",
			excludes: []string{"10.0.0.0/8", "*.internal"},
			wantErr:  "could not create network policy",
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			policy, err := newNetworkPolicy(test.excludes)
			if test.wantErr != "" {
				require.Error(t, err)
				require.Contains(t, err.Error(), test.wantErr)
				require.Nil(t, policy)
				return
			}
			require.NoError(t, err)
			require.NotNil(t, policy)
			// the runner calls Validate on the first target; a nil policy is
			// what used to panic here
			require.NotPanics(t, func() { policy.Validate("http://example.com/") })
		})
	}
}
