package accesscontrol

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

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
