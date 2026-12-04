package main

import (
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	canter "github.com/canter0/canter-sdk-go"
)

func captureStdout(t *testing.T, fn func() error) (string, error) {
	t.Helper()
	old := os.Stdout
	reader, writer, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	os.Stdout = writer
	runErr := fn()
	_ = writer.Close()
	os.Stdout = old
	raw, err := io.ReadAll(reader)
	if err != nil {
		t.Fatal(err)
	}
	return string(raw), runErr
}

// inspectFixture serves the read endpoints and records each request's method,
// path and bearer presence (never the token value). Paths in forbidden answer
// 403 even with the right bearer.
func inspectFixture(t *testing.T, documents map[string]string, forbidden map[string]bool, bearer string) (*httptest.Server, *atomic.Int32) {
	t.Helper()
	var calls atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		if forbidden[r.URL.Path] || r.Method != http.MethodGet || r.Header.Get("Authorization") != "Bearer "+bearer {
			w.WriteHeader(http.StatusForbidden)
			_, _ = w.Write([]byte(`{"error":{"message":"denied"}}`))
			return
		}
		document, ok := documents[r.URL.Path]
		if !ok {
			w.WriteHeader(http.StatusNotFound)
			_, _ = w.Write([]byte(`{"error":{"message":"not found"}}`))
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(document))
	}))
	t.Cleanup(server.Close)
	return server, &calls
}

func writeEnvFile(t *testing.T, content string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "agent.env")
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestSandboxListPersonalWithoutWorkspaceMakesNoRequest(t *testing.T) {
	server, calls := inspectFixture(t, map[string]string{}, nil, "canter_pk_a")
	t.Setenv("CANTER_API_KEY", "canter_pk_a")
	t.Setenv("CANTER_WORKSPACE_ID", "")
	_, err := captureStdout(t, func() error {
		return run([]string{"sandbox", "list", "--api-url", server.URL})
	})
	if err == nil {
		t.Fatal("personal key without workspace succeeded")
	}
	if calls.Load() != 0 {
		t.Fatalf("requests made: %d", calls.Load())
	}
}

func TestSandboxListAgentInfersWorkspace(t *testing.T) {
	documents := map[string]string{
		"/v1/agent/whoami": `{"installation": {"id": "ins_1", "workspaceId": "wrk_9", "name": "n", "harness": "codex",
				"authority": {"inspect": true, "draft": false, "applyMode": "human-approval-required"},
				"createdAt": "2026-12-01T00:00:00Z"},
			"session": {"id": "ses_1", "installationId": "ins_1",
				"createdAt": "2026-12-01T00:00:00Z", "lastSeenAt": "2026-12-01T00:00:00Z", "expiresAt": "2026-12-02T00:00:00Z"}}`,
		"/v1/workspaces/wrk_9/sandboxes": `{"sandboxes": [{"id": "sbx_1", "phase": "ready"}], "enabled": true, "futureField": [1]}`,
	}
	server, calls := inspectFixture(t, documents, nil, "ca_agent_a")
	t.Setenv("CANTER_API_KEY", "")
	t.Setenv("CANTER_AGENT_ACCESS_TOKEN", "ca_agent_a")
	t.Setenv("CANTER_WORKSPACE_ID", "")
	out, err := captureStdout(t, func() error {
		return run([]string{"sandbox", "list", "--api-url", server.URL})
	})
	if err != nil {
		t.Fatal(err)
	}
	if calls.Load() != 2 {
		t.Fatalf("expected whoami then list, got %d requests", calls.Load())
	}
	if !strings.Contains(out, `"sbx_1"`) || !strings.Contains(out, `"futureField"`) {
		t.Fatalf("raw listing not preserved: %s", out)
	}
}

func TestInspectionHelpNeedsNoCredentials(t *testing.T) {
	t.Setenv("CANTER_API_KEY", "")
	t.Setenv("CANTER_AGENT_ACCESS_TOKEN", "")
	for _, args := range [][]string{
		{"auth", "help"}, {"auth", "-h"}, {"auth", "--help"},
		{"sandbox", "help"}, {"ci", "help"}, {"ci", "-h"},
		{"auth", "whoami", "-h"},
	} {
		if _, err := captureStdout(t, func() error { return run(args) }); err != nil {
			t.Fatalf("%v: %v", args, err)
		}
	}
	for _, args := range [][]string{{"auth"}, {"sandbox"}, {"ci"}} {
		if _, err := captureStdout(t, func() error { return run(args) }); err == nil {
			t.Fatalf("%v: bare group succeeded", args)
		}
	}
}

func TestCIPathsAndTokenPrecedence(t *testing.T) {
	documents := map[string]string{
		"/v1/workspaces/wrk_1/ci":            `{"enabled": true, "jobs": [{"id": "job_1"}], "future": {"x": 1}}`,
		"/v1/workspaces/wrk_1/ci/jobs/job_1": `{"job": {"id": "job_1"}, "rangeLogs": true, "unmodeled": "y"}`,
	}
	server, _ := inspectFixture(t, documents, nil, "canter_pk_env")
	// Ambient personal key beats an ambient install token and the env file.
	t.Setenv("CANTER_API_KEY", "canter_pk_env")
	t.Setenv("CANTER_AGENT_ACCESS_TOKEN", "ca_agent_other")
	envFile := writeEnvFile(t, "CANTER_API_KEY='canter_pk_file'\nCANTER_AGENT_ACCESS_TOKEN='ca_agent_file'\n")

	out, err := captureStdout(t, func() error {
		return run([]string{"ci", "status", "--workspace", "wrk_1", "--api-url", server.URL, "--env-file", envFile})
	})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out, `"job_1"`) || !strings.Contains(out, `"future"`) {
		t.Fatalf("CI overview not preserved: %s", out)
	}
	out, err = captureStdout(t, func() error {
		return run([]string{"ci", "inspect", "--workspace", "wrk_1", "--job", "job_1", "--api-url", server.URL})
	})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out, `"rangeLogs"`) || !strings.Contains(out, `"unmodeled"`) {
		t.Fatalf("CI job detail not preserved: %s", out)
	}
}

func TestCIForbiddenSurfacesError(t *testing.T) {
	server, _ := inspectFixture(t, nil, map[string]bool{"/v1/workspaces/wrk_forbidden/ci": true}, "canter_pk_a")
	t.Setenv("CANTER_API_KEY", "canter_pk_a")
	_, err := captureStdout(t, func() error {
		return run([]string{"ci", "status", "--workspace", "wrk_forbidden", "--api-url", server.URL})
	})
	var apiErr *canter.APIError
	if !errors.As(err, &apiErr) || apiErr.Status != http.StatusForbidden {
		t.Fatalf("403 not surfaced as APIError: %v", err)
	}
}

func TestAuthWhoamiUsesPersonalNeverInstall(t *testing.T) {
	documents := map[string]string{
		"/v1/me": `{"account": {"id": "acc_1", "email": "dev@canter.test", "createdAt": "2026-12-01T00:00:00Z"},
			"workspaces": [{"id": "wrk_1", "name": "builds", "revision": 2, "role": "admin",
				"agentAuthority": {"inspect": true, "draft": true, "applyMode": "human-approval-required"}}],
			"onboardingComplete": true}`,
	}
	server, calls := inspectFixture(t, documents, nil, "canter_pk_file")
	// Ambient install token exists but must not be selected for auth whoami.
	t.Setenv("CANTER_API_KEY", "")
	t.Setenv("CANTER_AGENT_ACCESS_TOKEN", "ca_agent_other")
	envFile := writeEnvFile(t, "CANTER_API_KEY='canter_pk_file'\n")
	out, err := captureStdout(t, func() error {
		return run([]string{"auth", "whoami", "--api-url", server.URL, "--env-file", envFile})
	})
	if err != nil {
		t.Fatal(err)
	}
	if calls.Load() != 1 {
		t.Fatalf("requests: %d", calls.Load())
	}
	if !strings.Contains(out, `"acc_1"`) || !strings.Contains(out, `"role": "admin"`) {
		t.Fatalf("identity output: %s", out)
	}
}

func TestBootstrapPrintsRawDocument(t *testing.T) {
	documents := map[string]string{
		"/v1/agent/bootstrap": `{"protocolVersion": "1", "changes": [{"id": "chg_1"}],
			"changesNextCursor": "cur_1", "tasks": [{"id": "tsk_1"}], "futureEnvelope": true}`,
	}
	server, _ := inspectFixture(t, documents, nil, "ca_agent_a")
	t.Setenv("CANTER_AGENT_ACCESS_TOKEN", "ca_agent_a")
	out, err := captureStdout(t, func() error {
		return run([]string{"bootstrap", "--api-url", server.URL})
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, field := range []string{`"chg_1"`, `"cur_1"`, `"tasks"`, `"futureEnvelope"`} {
		if !strings.Contains(out, field) {
			t.Fatalf("bootstrap output lost %s: %s", field, out)
		}
	}
}

func TestInspectRejectsUnexpectedPositionals(t *testing.T) {
	t.Setenv("CANTER_API_KEY", "canter_pk_a")
	if _, err := captureStdout(t, func() error {
		return run([]string{"ci", "status", "--workspace", "wrk_1", "extra"})
	}); err == nil {
		t.Fatal("positional argument accepted")
	}
}

// TestMalformedSelectedTokenMakesNoRequest verifies an invalid nonempty
// credential candidate produces a fixed error with no fallback and no I/O.
func TestMalformedSelectedTokenMakesNoRequest(t *testing.T) {
	const bad = "canter_pk_with space"
	server, calls := inspectFixture(t, nil, nil, "canter_pk_a")
	t.Setenv("CANTER_API_KEY", bad)
	envFile := writeEnvFile(t, "CANTER_AGENT_ACCESS_TOKEN='ca_agent_file'\n")
	_, err := captureStdout(t, func() error {
		return run([]string{"sandbox", "list", "--workspace", "wrk_1", "--api-url", server.URL, "--env-file", envFile})
	})
	if err == nil {
		t.Fatal("malformed ambient token accepted")
	}
	if strings.Contains(err.Error(), bad) {
		t.Fatalf("error leaked the credential: %v", err)
	}
	if calls.Load() != 0 {
		t.Fatalf("requests made: %d", calls.Load())
	}
}

// TestExplicitEmptyAPIURL rejects a blank --api-url before any credential or
// client selection: it must not silently fall back to the env-file URL.
func TestExplicitEmptyAPIURL(t *testing.T) {
	server, calls := inspectFixture(t, map[string]string{"/v1/me": `{"account":{"id":"acc_1"}}`}, nil, "canter_pk_file")
	envFile := writeEnvFile(t, "CANTER_API_KEY='canter_pk_file'\nCANTER_API_URL='"+server.URL+"'\n")
	_, err := captureStdout(t, func() error {
		return run([]string{"auth", "whoami", "--api-url", "", "--env-file", envFile})
	})
	if err == nil {
		t.Fatal("blank --api-url accepted")
	}
	if calls.Load() != 0 {
		t.Fatalf("requests made: %d", calls.Load())
	}
}

// TestAccessTokenEmptyVersusWhitespace covers the compat flag's two edges: an
// explicitly empty value falls back to the env-file agent token, while a
// whitespace-only value is malformed and rejected without fallback.
func TestAccessTokenEmptyVersusWhitespace(t *testing.T) {
	documents := map[string]string{
		"/v1/workspaces/wrk_1/ci": `{"enabled": true, "jobs": []}`,
	}
	server, calls := inspectFixture(t, documents, nil, "ca_agent_file")
	t.Setenv("CANTER_API_KEY", "")
	t.Setenv("CANTER_AGENT_ACCESS_TOKEN", "")
	envFile := writeEnvFile(t, "CANTER_API_KEY='canter_pk_file'\nCANTER_AGENT_ACCESS_TOKEN='ca_agent_file'\n")
	out, err := captureStdout(t, func() error {
		return run([]string{"ci", "status", "--workspace", "wrk_1", "--api-url", server.URL, "--env-file", envFile, "--access-token", ""})
	})
	if err != nil {
		t.Fatalf("explicit empty --access-token: %v", err)
	}
	if !strings.Contains(out, `"enabled"`) || calls.Load() != 1 {
		t.Fatalf("file agent token not used: %s (%d calls)", out, calls.Load())
	}
	before := calls.Load()
	_, err = captureStdout(t, func() error {
		return run([]string{"ci", "status", "--workspace", "wrk_1", "--api-url", server.URL, "--env-file", envFile, "--access-token", "  "})
	})
	if err == nil {
		t.Fatal("whitespace-only --access-token accepted")
	}
	if strings.Contains(err.Error(), "  ") {
		t.Fatalf("error echoed the flag value: %v", err)
	}
	if calls.Load() != before {
		t.Fatal("malformed flag triggered a request")
	}
}
