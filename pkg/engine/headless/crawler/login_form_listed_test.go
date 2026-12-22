package crawler

import (
	"errors"
	"testing"

	"github.com/projectdiscovery/katana/pkg/engine/headless/types"
	"github.com/stretchr/testify/require"
)

// A failed form read mid-navigation is not proof the login form is gone.
func TestLoginFormListedTreatsReadErrorAsPresent(t *testing.T) {
	submitted := &types.HTMLForm{Method: "POST", Attributes: map[string]string{"action": "/login"}}
	require.True(t, loginFormListed(nil, errors.New("execution context was destroyed"), submitted))
	require.False(t, loginFormListed(nil, nil, submitted))
	same := &types.HTMLForm{Method: "post", Attributes: map[string]string{"action": "/login"}}
	require.True(t, loginFormListed([]*types.HTMLForm{same}, nil, submitted))
}
