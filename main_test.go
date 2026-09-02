package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestCredentialPersistenceMigratesLegacyNames(t *testing.T) {
	path := filepath.Join(t.TempDir(), "agent.env")
	if err := os.WriteFile(path, []byte("KEEP='yes'\nCANTER_ACCESS_TOKEN='old'\nCANTER_REFRESH_TOKEN='old-refresh'\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := persistEnv(path, map[string]string{"CANTER_AGENT_ACCESS_TOKEN": "new", "CANTER_AGENT_REFRESH_TOKEN": "new-refresh"}); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	content := string(raw)
	if !strings.Contains(content, "KEEP='yes'") || !strings.Contains(content, "CANTER_AGENT_ACCESS_TOKEN='new'") || strings.Contains(content, "CANTER_ACCESS_TOKEN=") || strings.Contains(content, "old-refresh") {
		t.Fatalf("unexpected credential file: %s", content)
	}
	info, err := os.Stat(path)
	if err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("credential mode=%v err=%v", info.Mode().Perm(), err)
	}
}

func TestCredentialLockSerializesRotation(t *testing.T) {
	path := filepath.Join(t.TempDir(), "agent.env")
	release, err := lockCredentialFile(path, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer release()
	start := time.Now()
	if _, err := lockCredentialFile(path, 150*time.Millisecond); err == nil || time.Since(start) < 100*time.Millisecond {
		t.Fatalf("second rotation was not serialized: %v", err)
	}
}
