package edge

import (
	"encoding/base64"
	"testing"
	"time"

	"github.com/portainer/agent"
	"github.com/portainer/agent/edge/client"
	"github.com/portainer/agent/internals/mocks"
	"github.com/portainer/portainer/pkg/libcrypto"
	"github.com/stretchr/testify/require"
	"go.uber.org/mock/gomock"
)

func TestTunnelOwnerChangeReconnectsUsingSamePinnedServer(t *testing.T) {
	ctrl := gomock.NewController(t)
	tunnel := mocks.NewMockReverseTunnelClient(ctrl)
	edgeID := "12345678-1234-1234-1234-123456789012"
	credentials, err := libcrypto.Encrypt([]byte("user:password"), []byte(edgeID))
	require.NoError(t, err)
	oldRoute := "4/11111111-1111-4111-8111-111111111111"
	newRoute := "4/22222222-2222-4222-8222-222222222222"
	service := &PollService{edgeID: edgeID, tunnelClient: tunnel, tunnelRoute: oldRoute, tunnelServerAddr: "portainer.edgez.ai:8000", tunnelServerFingerprint: "pinned-fingerprint", updateLastActivitySignal: make(chan struct{}, 1), lastActivity: time.Now()}
	gomock.InOrder(
		tunnel.EXPECT().IsTunnelOpen().Return(true),
		tunnel.EXPECT().CloseTunnel().Return(nil),
		tunnel.EXPECT().IsTunnelOpen().Return(false),
		tunnel.EXPECT().CreateTunnel(gomock.Any()).DoAndReturn(func(config agent.TunnelConfig) error {
			require.Equal(t, newRoute, config.Route)
			require.Equal(t, "portainer.edgez.ai:8000", config.ServerAddr)
			require.Equal(t, "pinned-fingerprint", config.ServerFingerprint)
			require.Equal(t, "user:password", config.Credentials)
			return nil
		}),
		tunnel.EXPECT().IsTunnelOpen().Return(true),
	)
	require.NoError(t, service.manageUpdateTunnel(client.PollStatusResponse{Status: agent.TunnelStatusRequired, TunnelRoute: newRoute, Port: 50000, Credentials: base64.RawStdEncoding.EncodeToString(credentials)}))
	require.Equal(t, newRoute, service.tunnelRoute)
}
