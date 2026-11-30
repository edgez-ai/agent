package stack

import (
	"strings"
	"testing"

	"github.com/portainer/agent/accesscontrol"
	"github.com/portainer/agent/internals/mocks"
	portainer "github.com/portainer/portainer/api"
	"github.com/portainer/portainer/api/edge"
	"go.uber.org/mock/gomock"
)

func TestLocalPolicyBlocksPolledDeploymentAndRemoval(t *testing.T) {
	e, err := accesscontrol.Open(t.TempDir(), "edge-a", strings.Repeat("s", 48))
	if err != nil {
		t.Fatal(err)
	}
	accesscontrol.SetCurrent(e)
	defer func() { accesscontrol.SetCurrent(nil); e.Close() }()
	for _, action := range []edgeStackAction{actionDeploy, actionDelete} {
		ctrl := gomock.NewController(t)
		cli := mocks.NewMockPortainerClient(ctrl)
		deployer := mocks.NewMockDeployer(ctrl) // no Docker side effects expected
		s := &edgeStack{StackPayload: edge.StackPayload{ID: 1, Name: "example", Version: 1}, Action: action, Status: StatusPending}
		manager := &StackManager{stacks: map[edgeStackID]*edgeStack{1: s}, portainerClient: cli, deployer: deployer}
		cli.EXPECT().SetEdgeStackStatus(1, 1, portainer.EdgeStackStatusError, gomock.Any(), "denied by local edge access policy").Return(nil)
		manager.performActionOnStack()
		if s.Status != StatusError {
			t.Fatal("polled command was not rejected")
		}
		ctrl.Finish()
	}
}
