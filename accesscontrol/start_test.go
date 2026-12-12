package accesscontrol

import (
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestCloudOnlyDoesNotBindLocalManagementAddress(t *testing.T) {
	fixture, _ := setup(t)
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	t.Setenv("EDGEZ_ACCESS_CLOUD_ONLY", "enabled")
	t.Setenv("EDGEZ_ACCESS_CLOUD_KEY", fixture.Policy().CloudPublicKey)
	t.Setenv("EDGEZ_ACCESS_CLOUD_PRINCIPAL", "user:1")
	t.Setenv("EDGEZ_ACCESS_UI_ADDR", listener.Addr().String())
	t.Setenv("EDGEZ_LAN_ADDR", "")
	engine, err := Start(t.TempDir(), "cloud-only-edge")
	if err != nil {
		t.Fatal(err)
	}
	defer engine.Close()
	policy := engine.Policy()
	if !engine.cloudOnly || !policy.canManageSettings("user:1") || len(policy.Grants) != 0 {
		t.Fatal("cloud-only enrollment did not configure management independently of Docker access")
	}
}

func TestDefaultListenerRequiresTLS(t *testing.T) {
	token := filepath.Join(t.TempDir(), "admin-token")
	if err := os.WriteFile(token, []byte(strings.Repeat("s", 48)), 0600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("EDGEZ_ACCESS_ADMIN_TOKEN_FILE", token)
	t.Setenv("EDGEZ_ACCESS_UI_ADDR", "")
	t.Setenv("EDGEZ_ACCESS_UI_CERT", "")
	t.Setenv("EDGEZ_ACCESS_UI_KEY", "")
	engine, err := Start(t.TempDir(), "test-edge")
	if engine != nil {
		engine.Close()
		SetCurrent(nil)
		t.Fatal("default listener accepted missing TLS")
	}
	if err == nil || !strings.Contains(err.Error(), "non-loopback") {
		t.Fatalf("expected TLS requirement, got %v", err)
	}
}
