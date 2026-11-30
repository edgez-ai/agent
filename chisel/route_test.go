package chisel

import (
	"github.com/stretchr/testify/require"
	"testing"
)

func TestTunnelRouteValidation(t *testing.T) {
	for _, route := range []string{"", "4/11111111-1111-4111-8111-111111111111"} {
		require.NoError(t, validateTunnelRoute(route))
	}
	for _, route := range []string{"https://attacker.example", "4/../x", "4/11111111-1111-4111-8111-111111111111\r\nX-Header: bad", "0/11111111-1111-4111-8111-111111111111", "4/not-a-generation"} {
		require.Error(t, validateTunnelRoute(route))
	}
}
