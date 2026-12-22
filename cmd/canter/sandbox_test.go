package main

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"
)

type sandboxWireRequest struct {
	method string
	path   string
	query  string
	body   string
	auth   bool
}

type sandboxWireFixture struct {
	server   *httptest.Server
	mu       sync.Mutex
	requests []sandboxWireRequest
	handler  func(http.ResponseWriter, *http.Request, sandboxWireRequest)
}

func newSandboxWireFixture(t *testing.T, handler func(http.ResponseWriter, *http.Request, sandboxWireRequest)) *sandboxWireFixture {
	t.Helper()
	f := &sandboxWireFixture{handler: handler}
	f.server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body := []byte(nil)
		if r.Body != nil {
			body, _ = io.ReadAll(r.Body)
		}
		req := sandboxWireRequest{method: r.Method, path: r.URL.Path, query: r.URL.RawQuery, body: string(body), auth: strings.HasPrefix(r.Header.Get("Authorization"), "Bearer ")}
		f.mu.Lock()
		f.requests = append(f.requests, req)
		f.mu.Unlock()
		if !req.auth {
			http.Error(w, `{"error":"unauthorized"}`, http.StatusUnauthorized)
			return
		}
		handler(w, r, req)
	}))
	t.Cleanup(f.server.Close)
	return f
}

func (f *sandboxWireFixture) calls() []sandboxWireRequest {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]sandboxWireRequest(nil), f.requests...)
}

func sandboxReceipt(workspace, id, name, size, tier, phase string) map[string]any {
	return map[string]any{"id": id, "workspaceId": workspace, "name": name, "size": size, "tier": tier, "phase": phase, "generation": 0, "deleteRequested": false, "setup": map[string]any{"status": "succeeded"}}
}

func writeSandboxJSON(w http.ResponseWriter, status int, value any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	raw, _ := json.Marshal(value)
	_, _ = w.Write(raw)
}

func sandboxTestEnv(t *testing.T) {
	t.Helper()
	t.Setenv("CANTER_API_KEY", "tok_test")
	t.Setenv("CANTER_AGENT_ACCESS_TOKEN", "")
	t.Setenv("CANTER_WORKSPACE_ID", "wrk_1")
	t.Setenv("CANTER_CLI_CONFIG_DIR", filepath.Join(t.TempDir(), "missing-config"))
}

func TestQuoteSandboxArg(t *testing.T) {
	for input, want := range map[string]string{
		"":        "''",
		"abc":     "'abc'",
		"a b":     "'a b'",
		"a'b":     `'a'\''b'`,
		"x\ny":    "'x\ny'",
		"semi;rm": "'semi;rm'",
	} {
		if got := quoteSandboxArg(input); got != want {
			t.Errorf("quote(%q)=%q want %q", input, got, want)
		}
	}
}

func TestSandboxCreateReplayWire(t *testing.T) {
	sandboxTestEnv(t)
	var posts int
	fixture := newSandboxWireFixture(t, func(w http.ResponseWriter, r *http.Request, req sandboxWireRequest) {
		if req.method != http.MethodPost || req.path != "/v1/workspaces/wrk_1/sandboxes" {
			http.NotFound(w, r)
			return
		}
		posts++
		var body map[string]any
		if err := json.Unmarshal([]byte(req.body), &body); err != nil {
			t.Errorf("bad body: %v", err)
		}
		key, _ := body["idempotencyKey"].(string)
		if key != "create-key-123" || body["size"] != "free-1x1" || body["enableIfNeeded"] != true {
			t.Errorf("bad create body %#v", body)
		}
		writeSandboxJSON(w, http.StatusAccepted, sandboxReceipt("wrk_1", "sbx_1", body["name"].(string), "free-1x1", "free", "queued"))
	})
	for i := 0; i < 2; i++ {
		out, err := captureStdout(t, func() error {
			return run([]string{"sandbox", "create", "--api-url", fixture.server.URL, "--idempotency-key", "create-key-123"})
		})
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(out, `"sbx_1"`) {
			t.Fatalf("create output: %s", out)
		}
	}
	if posts != 2 {
		t.Fatalf("posts=%d", posts)
	}
}

func TestSandboxCreateRejectsPaidWithoutApprovalBeforeIO(t *testing.T) {
	sandboxTestEnv(t)
	fixture := newSandboxWireFixture(t, func(w http.ResponseWriter, r *http.Request, req sandboxWireRequest) {
		writeSandboxJSON(w, 500, map[string]string{"error": "unexpected"})
	})
	for _, args := range [][]string{
		{"sandbox", "create", "--api-url", fixture.server.URL, "--size", "s-1x2"},
		{"sandbox", "create", "--api-url", fixture.server.URL, "--idempotency-key", "bad key"},
		{"sandbox", "create", "--api-url", fixture.server.URL, "extra"},
	} {
		_, err := captureStdout(t, func() error { return run(args) })
		if err == nil {
			t.Fatalf("%v succeeded", args)
		}
	}
	if got := len(fixture.calls()); got != 0 {
		t.Fatalf("requests made: %d", got)
	}
}

func TestSandboxRunDetachQuotesCommandAndPrintsReceipt(t *testing.T) {
	sandboxTestEnv(t)
	fixture := newSandboxWireFixture(t, func(w http.ResponseWriter, r *http.Request, req sandboxWireRequest) {
		if req.method != http.MethodPost || req.path != "/v1/workspaces/wrk_1/sandboxes/sbx_1/jobs" {
			http.NotFound(w, r)
			return
		}
		var body map[string]any
		if err := json.Unmarshal([]byte(req.body), &body); err != nil {
			t.Errorf("bad job body: %v", err)
		}
		want := `'printf' 'a b' 'it'\''s' ''`
		if body["command"] != want || body["directory"] != "/workspace sub" || body["timeoutSeconds"] != float64(30) {
			t.Errorf("job body %#v, command want %q", body, want)
		}
		writeSandboxJSON(w, http.StatusAccepted, map[string]any{"jobId": "job_1", "status": "queued"})
	})
	out, err := captureStdout(t, func() error {
		return run([]string{"sandbox", "run", "--api-url", fixture.server.URL, "--detach", "--timeout-seconds", "30", "--cwd", "/workspace sub", "sbx_1", "--", "printf", "a b", "it's", ""})
	})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out, `"jobId": "job_1"`) || !strings.Contains(out, `"status": "queued"`) {
		t.Fatalf("detach receipt: %s", out)
	}
}

func sandboxLogBody(job, status string, data string, offset, next int64, eof bool, exit *int) map[string]any {
	out := map[string]any{"jobId": job, "stream": "combined", "status": status, "dataBase64": base64.StdEncoding.EncodeToString([]byte(data)), "offset": offset, "nextOffset": next, "eof": eof, "logTruncated": false}
	if exit != nil {
		out["exitCode"] = *exit
	}
	return out
}

func TestSandboxRunForegroundStreamsOutputAndSuccess(t *testing.T) {
	sandboxTestEnv(t)
	zero := 0
	var logCalls int
	fixture := newSandboxWireFixture(t, func(w http.ResponseWriter, r *http.Request, req sandboxWireRequest) {
		switch {
		case req.method == http.MethodPost && req.path == "/v1/workspaces/wrk_1/sandboxes/sbx_1/jobs":
			writeSandboxJSON(w, http.StatusAccepted, map[string]any{"jobId": "job_1", "status": "running"})
		case req.method == http.MethodGet && req.path == "/v1/workspaces/wrk_1/sandboxes/sbx_1/jobs/job_1/logs":
			logCalls++
			if logCalls == 1 {
				writeSandboxJSON(w, http.StatusOK, sandboxLogBody("job_1", "running", "hello", 0, 5, false, nil))
			} else {
				writeSandboxJSON(w, http.StatusOK, sandboxLogBody("job_1", "completed", "", 5, 5, true, &zero))
			}
		default:
			http.NotFound(w, r)
		}
	})
	out, err := captureStdout(t, func() error {
		return run([]string{"sandbox", "run", "--api-url", fixture.server.URL, "sbx_1", "--", "echo", "hello"})
	})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out, "hello") {
		t.Fatalf("stdout missing output: %q", out)
	}
	if strings.Contains(out, "tok_test") {
		t.Fatal("token printed")
	}
}

func TestSandboxRunForegroundExitCodePropagates(t *testing.T) {
	sandboxTestEnv(t)
	seven := 7
	fixture := newSandboxWireFixture(t, func(w http.ResponseWriter, r *http.Request, req sandboxWireRequest) {
		switch {
		case req.method == http.MethodPost:
			writeSandboxJSON(w, http.StatusAccepted, map[string]any{"jobId": "job_1", "status": "running"})
		case req.method == http.MethodGet:
			writeSandboxJSON(w, http.StatusOK, sandboxLogBody("job_1", "failed", "bad", 0, 3, true, &seven))
		default:
			http.NotFound(w, r)
		}
	})
	_, err := captureStdout(t, func() error {
		return run([]string{"sandbox", "run", "--api-url", fixture.server.URL, "sbx_1", "--", "false"})
	})
	var exitErr sandboxExitError
	if !errors.As(err, &exitErr) || exitErr.code != 7 {
		t.Fatalf("exit error %#v", err)
	}
}

func TestSandboxJobFollowOffsetAndStopReceipt(t *testing.T) {
	sandboxTestEnv(t)
	zero := 0
	fixture := newSandboxWireFixture(t, func(w http.ResponseWriter, r *http.Request, req sandboxWireRequest) {
		switch {
		case req.method == http.MethodGet && strings.HasSuffix(req.path, "/logs"):
			if req.query != "stream=combined&offset=5" {
				t.Errorf("log query %q", req.query)
			}
			writeSandboxJSON(w, http.StatusOK, sandboxLogBody("job_1", "completed", "tail", 5, 9, true, &zero))
		case req.method == http.MethodGet && strings.HasSuffix(req.path, "/jobs/job_1"):
			writeSandboxJSON(w, http.StatusOK, map[string]any{"jobId": "job_1", "status": "running"})
		case req.method == http.MethodPost && strings.HasSuffix(req.path, "/jobs/job_1/stop"):
			if req.body != "{}" {
				t.Errorf("stop body %q", req.body)
			}
			writeSandboxJSON(w, http.StatusOK, map[string]any{"jobId": "job_1", "status": "cancelled"})
		default:
			http.NotFound(w, r)
		}
	})
	out, err := captureStdout(t, func() error {
		return run([]string{"sandbox", "job", "--api-url", fixture.server.URL, "--follow", "--offset", "5", "sbx_1", "job_1"})
	})
	if err != nil || out != "tail" {
		t.Fatalf("follow out=%q err=%v", out, err)
	}
	out, err = captureStdout(t, func() error {
		return run([]string{"sandbox", "stop", "--api-url", fixture.server.URL, "sbx_1", "job_1"})
	})
	if err != nil || !strings.Contains(out, `"status": "cancelled"`) {
		t.Fatalf("stop out=%q err=%v", out, err)
	}
}

func TestSandboxLifecycleConfirmationAndPaidWake(t *testing.T) {
	sandboxTestEnv(t)
	calls := 0
	fixture := newSandboxWireFixture(t, func(w http.ResponseWriter, r *http.Request, req sandboxWireRequest) {
		calls++
		switch {
		case req.method == http.MethodGet && req.path == "/v1/workspaces/wrk_1/sandboxes/sbx_1":
			writeSandboxJSON(w, http.StatusOK, sandboxReceipt("wrk_1", "sbx_1", "paid", "s-1x2", "paid", "asleep"))
		case req.method == http.MethodPost && strings.HasSuffix(req.path, "/wake"):
			writeSandboxJSON(w, http.StatusOK, map[string]string{"phase": "wake"})
		case req.method == http.MethodDelete:
			writeSandboxJSON(w, http.StatusOK, map[string]bool{"deleting": true})
		default:
			http.NotFound(w, r)
		}
	})
	if _, err := captureStdout(t, func() error {
		return run([]string{"sandbox", "delete", "--api-url", fixture.server.URL, "sbx_1"})
	}); err == nil {
		t.Fatal("delete without --yes succeeded")
	}
	if _, err := captureStdout(t, func() error {
		return run([]string{"sandbox", "wake", "--api-url", fixture.server.URL, "sbx_1"})
	}); err == nil {
		t.Fatal("paid wake without --allow-paid succeeded")
	}
	before := calls
	if before != 1 {
		t.Fatalf("wake denial did not perform exactly one inspect GET: %d", before)
	}
	out, err := captureStdout(t, func() error {
		return run([]string{"sandbox", "wake", "--api-url", fixture.server.URL, "--allow-paid", "sbx_1"})
	})
	if err != nil || !strings.Contains(out, `"accepted": true`) {
		t.Fatalf("wake out=%q err=%v", out, err)
	}
	out, err = captureStdout(t, func() error {
		return run([]string{"sandbox", "delete", "--api-url", fixture.server.URL, "--yes", "sbx_1"})
	})
	if err != nil || !strings.Contains(out, `"operation": "delete"`) {
		t.Fatalf("delete out=%q err=%v", out, err)
	}
}

func TestSandboxUsesStoredLoginWhenNoInspectionToken(t *testing.T) {
	t.Setenv("CANTER_API_KEY", "")
	t.Setenv("CANTER_AGENT_ACCESS_TOKEN", "")
	t.Setenv("CANTER_WORKSPACE_ID", "wrk_1")
	dir := t.TempDir()
	config := filepath.Join(dir, "config")
	if err := os.Mkdir(config, 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("CANTER_CLI_CONFIG_DIR", config)
	fixture := newSandboxWireFixture(t, func(w http.ResponseWriter, r *http.Request, req sandboxWireRequest) {
		if got := r.Header.Get("Authorization"); got != "Bearer stored_token" {
			t.Errorf("authorization %q", got)
		}
		writeSandboxJSON(w, http.StatusOK, sandboxReceipt("wrk_1", "sbx_1", "stored", "free-1x1", "free", "ready"))
	})
	path := filepath.Join(config, "cli-login.json")
	if err := storeCLILogin(path, cliLoginFile{APIURL: fixture.server.URL, Token: "stored_token", ExpiresAt: time.Now().Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}
	out, err := captureStdout(t, func() error {
		return run([]string{"sandbox", "get", "sbx_1"})
	})
	if err != nil || !strings.Contains(out, `"sbx_1"`) {
		t.Fatalf("stored login get out=%q err=%v", out, err)
	}
	other := newSandboxWireFixture(t, func(w http.ResponseWriter, r *http.Request, req sandboxWireRequest) {
		if r.Header.Get("Authorization") != "Bearer explicit_key" {
			t.Error("attempted credential downgrade")
		}
		w.WriteHeader(http.StatusForbidden)
	})
	get := func() error { return run([]string{"sandbox", "get", "sbx_1", "--api-url", other.server.URL}) }
	if err := get(); err == nil || !strings.Contains(err.Error(), "different API URL") || len(other.calls()) != 0 {
		t.Fatal("stored credential was not bound to its API URL")
	}
	t.Setenv("CANTER_API_KEY", "malformed key")
	if err := get(); err == nil || len(other.calls()) != 0 {
		t.Fatal("malformed key was not rejected before I/O")
	}
	t.Setenv("CANTER_API_KEY", "explicit_key")
	if err := get(); err == nil || len(other.calls()) != 1 || len(fixture.calls()) != 1 {
		t.Fatal("denied key retried or used another login")
	}
}

func TestInstalledSandbox(t *testing.T) {
	binDir := os.Getenv("CANTER_SMOKE_BIN_DIR")
	if binDir == "" {
		t.Skip("CANTER_SMOKE_BIN_DIR not set")
	}
	t.Setenv("PATH", binDir)
	binary, err := exec.LookPath("canter")
	if err != nil {
		t.Fatal(err)
	}
	work := t.TempDir()
	const token = "synthetic_smoke_token"
	const command = "never-echo-my-command"
	const path = "/v1/workspaces/wrk_1/sandboxes/sbx_1/jobs"
	key := make(chan string, 2)
	fixture := newSandboxWireFixture(t, func(w http.ResponseWriter, r *http.Request, req sandboxWireRequest) {
		if r.Header.Get("Authorization") != "Bearer "+token {
			t.Error("wrong authority")
		}
		switch req.method + " " + req.path {
		case "POST " + path:
			var in struct{ Command, IdempotencyKey string }
			if json.Unmarshal([]byte(req.body), &in) != nil || in.Command != "'"+command+"' '--' '$VALUE'" {
				t.Error("lost command argument boundary")
			}
			if in.IdempotencyKey == "exit-seven" {
				writeSandboxJSON(w, 202, map[string]string{"jobId": "job_a", "status": "queued"})
				return
			}
			key <- in.IdempotencyKey
			panic(http.ErrAbortHandler)
		case "GET " + path + "/job_a/logs":
			seven := 7
			writeSandboxJSON(w, 200, sandboxLogBody("job_a", "failed", "\x00\xffoutput\n", 0, 9, true, &seven))
		default:
			t.Errorf("unexpected request %s %s", req.method, req.path)
			w.WriteHeader(400)
		}
	})
	env := smokeEnv(binDir, work, "CANTER_API_KEY="+token, "CANTER_API_URL="+fixture.server.URL, "CANTER_WORKSPACE_ID=wrk_1")
	call := func(args ...string) (string, string, int) {
		t.Helper()
		out, diag, code := invoke(t, binary, work, env, append([]string{"sandbox"}, args...)...)
		if strings.Contains(out+diag, token) || strings.Contains(out+diag, command) {
			t.Fatal("credential or command in output")
		}
		return out, diag, code
	}
	if out, _, code := call("--help"); code != 0 || !strings.Contains(out, "Allow free sandboxes") || !strings.Contains(out, "sandbox delete") {
		t.Fatal("incomplete sandbox help")
	}
	out, diag, code := call("run", "sbx_1", "--idempotency-key", "exit-seven", "--", command, "--", "$VALUE")
	if code != 7 || out != "\x00\xffoutput\n" || !strings.Contains(diag, "job_a") {
		t.Fatalf("wrong remote result: exit=%d bytes=%x diagnostic=%s", code, out, diag)
	}
	out, diag, code = call("run", "sbx_1", "--", command, "--", "$VALUE")
	if code == 0 || out != "" || len(fixture.calls()) != 3 || len(key) != 1 {
		t.Fatal("disconnected mutation retried or reported as successful")
	}
	if sent := <-key; !regexp.MustCompile(`^[0-9a-f]{32}$`).MatchString(sent) || !strings.Contains(diag, sent) {
		t.Fatal("missing generated operation key on disconnect")
	}
}

func TestSandboxRejectsBadIDsBeforeIO(t *testing.T) {
	sandboxTestEnv(t)
	fixture := newSandboxWireFixture(t, func(w http.ResponseWriter, r *http.Request, req sandboxWireRequest) { http.NotFound(w, r) })
	for _, args := range [][]string{
		{"sandbox", "get", "--api-url", fixture.server.URL, "bad"},
		{"sandbox", "get", "--api-url", fixture.server.URL, ""},
		{"sandbox", "delete", "--api-url", fixture.server.URL, "--yes", "sbx_1", "--", "sbx_2"},
		{"sandbox", "create", "--api-url", fixture.server.URL, "--idempotency-key="},
		{"sandbox", "job", "--api-url", fixture.server.URL, "sbx_1", "bad"},
		{"sandbox", "stop", "--api-url", fixture.server.URL, "sbx_1"},
		{"sandbox", "run", "--api-url", fixture.server.URL, "sbx_1"},
		{"sandbox", "job", "--api-url", fixture.server.URL, "--offset", "-1", "sbx_1", "job_1"},
	} {
		if _, err := captureStdout(t, func() error { return run(args) }); err == nil {
			t.Fatalf("%v succeeded", args)
		}
	}
	if len(fixture.calls()) != 0 {
		t.Fatal("invalid input caused network I/O")
	}
}
