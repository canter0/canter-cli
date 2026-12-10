package main

import (
	"bytes"
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"
)

// route is one strict wire expectation: the installed binary must hit the
// path with exactly this method and bearer (empty means no Authorization
// header) to receive the canned response.
type route struct {
	method   string
	bearer   string
	status   int
	location string
	body     string
}

// cliFixture records the request path sequence and answers only the routes
// it is given; anything else is a 404.
type cliFixture struct {
	server *httptest.Server
	mu     sync.Mutex
	paths  []string
}

func newCLIFixture(t *testing.T, routes map[string]route) *cliFixture {
	t.Helper()
	f := &cliFixture{}
	f.server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		f.paths = append(f.paths, r.Method+" "+r.URL.Path)
		f.mu.Unlock()
		expected, ok := routes[r.URL.Path]
		if !ok || r.Method != expected.method {
			w.WriteHeader(http.StatusNotFound)
			_, _ = w.Write([]byte(`{"error":{"message":"unexpected request"}}`))
			return
		}
		want := ""
		if expected.bearer != "" {
			want = "Bearer " + expected.bearer
		}
		if r.Header.Get("Authorization") != want {
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(`{"error":{"message":"unexpected credential"}}`))
			return
		}
		status := expected.status
		if status == 0 {
			status = http.StatusOK
		}
		if expected.location != "" {
			w.Header().Set("Location", expected.location)
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		_, _ = w.Write([]byte(expected.body))
	}))
	t.Cleanup(f.server.Close)
	return f
}

func (f *cliFixture) requests() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.paths...)
}

// smokeEnv builds the child's entire environment: PATH with only the
// extracted archive's bin directory, a scratch HOME/USERPROFILE, Windows'
// SYSTEMROOT/WINDIR, and the synthetic Canter variables for this case. No
// real credential or proxy variable can leak in from the test process.
func smokeEnv(binDir, scratch string, extra ...string) []string {
	env := []string{"PATH=" + binDir, "HOME=" + scratch, "USERPROFILE=" + scratch}
	if runtime.GOOS == "windows" {
		for _, key := range []string{"SYSTEMROOT", "WINDIR"} {
			if value := os.Getenv(key); value != "" {
				env = append(env, key+"="+value)
			}
		}
	}
	return append(env, extra...)
}

// invoke runs the installed binary with a bounded context in a scratch
// working directory outside the source tree, capturing stdout and stderr
// separately.
func invoke(t *testing.T, binary, work string, env []string, args ...string) (string, string, int) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, binary, args...)
	cmd.Dir = work
	cmd.Env = env
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	err := cmd.Run()
	if err == nil {
		return stdout.String(), stderr.String(), 0
	}
	var exitErr *exec.ExitError
	if errors.As(err, &exitErr) {
		return stdout.String(), stderr.String(), exitErr.ExitCode()
	}
	t.Fatalf("canter %s: %v", strings.Join(args, " "), err)
	return "", "", -1
}

// TestInstalledCLI exercises the exact archive the release job ships: the
// CI matrix builds it, scripts/package_release.py unpacks it into
// CANTER_SMOKE_BIN_DIR, and this test runs it as a consumer would — with no
// Go toolchain, no checkout, and only synthetic credentials. Ordinary
// `go test` skips it.
func TestInstalledCLI(t *testing.T) {
	binDir := os.Getenv("CANTER_SMOKE_BIN_DIR")
	if binDir == "" {
		t.Skip("CANTER_SMOKE_BIN_DIR is not set; install an extracted release archive to smoke it")
	}
	t.Setenv("PATH", binDir)
	binary, err := exec.LookPath("canter")
	if err != nil {
		t.Fatalf("canter is not on PATH (%s): %v", binDir, err)
	}
	if filepath.Dir(binary) != filepath.Clean(binDir) {
		t.Fatalf("canter resolved to %s, outside the unpacked archive %s", binary, binDir)
	}
	scratch := t.TempDir()
	env := func(extra ...string) []string { return smokeEnv(binDir, scratch, extra...) }

	t.Run("version", func(t *testing.T) {
		for _, args := range [][]string{{"version"}, {"--version"}} {
			stdout, stderr, code := invoke(t, binary, scratch, env(), args...)
			if code != 0 || stdout != version+"\n" || stderr != "" {
				t.Fatalf("canter %s: code=%d stdout=%q stderr=%q", strings.Join(args, " "), code, stdout, stderr)
			}
		}
	})

	t.Run("help", func(t *testing.T) {
		for _, args := range [][]string{
			{"help"}, {"--help"},
			{"discover", "--help"}, {"connect", "--help"}, {"refresh", "--help"},
			{"whoami", "--help"}, {"bootstrap", "--help"}, {"mcp", "--help"},
			{"auth", "--help"}, {"sandbox", "--help"}, {"ci", "--help"},
			{"auth", "help"}, {"sandbox", "help"}, {"ci", "help"},
			{"auth", "whoami", "--help"}, {"sandbox", "list", "--help"},
			{"ci", "status", "--help"}, {"ci", "inspect", "--help"},
			{"login", "--help"}, {"logout", "--help"},
		} {
			stdout, stderr, code := invoke(t, binary, scratch, env(), args...)
			if code != 0 || !strings.Contains(stdout+stderr, "Usage") {
				t.Fatalf("canter %s: code=%d stdout=%q stderr=%q", strings.Join(args, " "), code, stdout, stderr)
			}
		}
	})

	t.Run("unknown command exits 1", func(t *testing.T) {
		_, stderr, code := invoke(t, binary, scratch, env(), "frobnicate")
		if code != 1 || !strings.Contains(stderr, `unknown command "frobnicate"`) {
			t.Fatalf("canter frobnicate: code=%d stderr=%q", code, stderr)
		}
	})

	t.Run("missing env file errors", func(t *testing.T) {
		_, stderr, code := invoke(t, binary, scratch, env(), "whoami", "--env-file", filepath.Join(scratch, "absent.env"))
		if code != 1 || !strings.Contains(stderr, "canter:") {
			t.Fatalf("canter whoami --env-file absent: code=%d stderr=%q", code, stderr)
		}
	})

	t.Run("discover", func(t *testing.T) {
		const document = `{"agentBoundary":"https://canter.dev","mcp":"https://canter.dev/mcp","fields":{"future":true}}`
		fixture := newCLIFixture(t, map[string]route{
			"/.well-known/canter": {method: http.MethodGet, body: document},
		})

		cases := []struct {
			name string
			env  []string
			args []string
		}{
			{"env origin", env("CANTER_API_URL=" + fixture.server.URL), []string{"discover"}},
			{"env api prefix", env("CANTER_API_URL=" + fixture.server.URL + "/api/canter"), []string{"discover"}},
			{"flag api prefix", env(), []string{"discover", "--api-url", fixture.server.URL + "/api/canter"}},
		}
		for _, tc := range cases {
			stdout, stderr, code := invoke(t, binary, scratch, tc.env, tc.args...)
			if code != 0 || stdout != document || stderr != "" {
				t.Fatalf("%s: code=%d stdout=%q stderr=%q", tc.name, code, stdout, stderr)
			}
		}

		// The explicit flag wins; the ambient URL must never be contacted.
		never := newCLIFixture(t, map[string]route{})
		stdout, stderr, code := invoke(t, binary, scratch,
			env("CANTER_API_URL="+never.server.URL),
			"discover", "--api-url", fixture.server.URL+"/api/canter")
		if code != 0 || stdout != document || stderr != "" {
			t.Fatalf("flag precedence: code=%d stdout=%q stderr=%q", code, stdout, stderr)
		}
		if requests := never.requests(); len(requests) != 0 {
			t.Fatalf("ambient server received %v", requests)
		}

		// A credential-bearing URL is rejected without echoing the secret.
		host := strings.TrimPrefix(fixture.server.URL, "http://")
		_, stderr, code = invoke(t, binary, scratch, env(),
			"discover", "--api-url", "https://user:canter_smoke_secret@"+host)
		if code != 1 || !strings.Contains(stderr, "must be an absolute http or https URL") {
			t.Fatalf("credential URL: code=%d stderr=%q", code, stderr)
		}
		if strings.Contains(stderr, "canter_smoke_secret") {
			t.Fatalf("error echoed the credential: %q", stderr)
		}

		// --help prints flag defaults; it must not echo a malformed ambient
		// credential-bearing URL either.
		stdout, stderr, code = invoke(t, binary, scratch,
			env("CANTER_API_URL=https://user:canter_smoke_secret@"+host),
			"discover", "--help")
		if code != 0 || !strings.Contains(stdout+stderr, "Usage") {
			t.Fatalf("discover --help: code=%d stdout=%q stderr=%q", code, stdout, stderr)
		}
		if strings.Contains(stdout+stderr, "canter_smoke_secret") {
			t.Fatalf("help echoed the ambient credential")
		}

		// Redirects are refused; the target path is never visited.
		redirect := newCLIFixture(t, map[string]route{
			"/.well-known/canter": {method: http.MethodGet, status: http.StatusFound, location: "/redirect-target"},
			"/redirect-target":    {method: http.MethodGet, body: document},
		})
		_, stderr, code = invoke(t, binary, scratch, env(), "discover", "--api-url", redirect.server.URL)
		if code != 1 || !strings.Contains(stderr, "HTTP 302") {
			t.Fatalf("redirect: code=%d stderr=%q", code, stderr)
		}
		for _, path := range redirect.requests() {
			if strings.HasSuffix(path, "/redirect-target") {
				t.Fatalf("CLI followed the redirect to %s", path)
			}
		}
	})

	t.Run("inspection", func(t *testing.T) {
		fixture := newCLIFixture(t, map[string]route{
			"/api/canter/v1/me":                             {method: http.MethodGet, bearer: "canter_pk_smoke", body: `{"account":{"id":"acc_1","email":"dev@canter.test","createdAt":"2026-12-01T00:00:00Z"},"workspaces":[{"id":"wrk_1","name":"builds","revision":2,"role":"admin"}],"onboardingComplete":true}`},
			"/api/canter/v1/workspaces/wrk_1/sandboxes":     {method: http.MethodGet, bearer: "canter_pk_smoke", body: `{"sandboxes":[{"id":"sbx_1","phase":"ready"}],"enabled":true,"unmodeled":{"future":1}}`},
			"/api/canter/v1/workspaces/wrk_1/ci":            {method: http.MethodGet, bearer: "canter_pk_smoke", body: `{"enabled":true,"jobs":[{"id":"job_1"}],"unmodeledOverview":"kept"}`},
			"/api/canter/v1/workspaces/wrk_1/ci/jobs/job_1": {method: http.MethodGet, bearer: "canter_pk_smoke", body: `{"job":{"id":"job_1","state":"success"},"rangeLogs":true,"unmodeledDetail":"kept"}`},
			"/api/canter/v1/workspaces/wrk_denied/ci":       {method: http.MethodGet, bearer: "canter_pk_denied", status: http.StatusForbidden, body: `{"error":{"message":"denied for canter_pk_denied"}}`},
			"/api/canter/v1/agent/bootstrap":                {method: http.MethodGet, bearer: "ca_agent_smoke", body: `{"protocolVersion":"1","changes":[{"id":"chg_1"}],"changesNextCursor":"cur_9","tasks":[],"futureEnvelope":true}`},
			"/api/canter/v1/agent/whoami":                   {method: http.MethodGet, bearer: "ca_agent_smoke", body: `{"installation":{"id":"ins_1","workspaceId":"wrk_9","name":"smoke","harness":"codex","authority":{"inspect":true,"draft":false,"applyMode":"human-approval-required"},"createdAt":"2026-12-01T00:00:00Z"},"session":{"id":"ses_1","installationId":"ins_1","createdAt":"2026-12-01T00:00:00Z","lastSeenAt":"2026-12-01T00:00:00Z","expiresAt":"2026-12-02T00:00:00Z"}}`},
			"/api/canter/v1/workspaces/wrk_9/sandboxes":     {method: http.MethodGet, bearer: "ca_agent_smoke", body: `{"sandboxes":[{"id":"sbx_9","phase":"ready"}],"enabled":true}`},
		})
		api := fixture.server.URL + "/api/canter"

		cases := []struct {
			name     string
			env      []string
			args     []string
			sentinel []string
		}{
			{"auth whoami personal", env("CANTER_API_KEY=canter_pk_smoke", "CANTER_AGENT_ACCESS_TOKEN=ca_competing"),
				[]string{"auth", "whoami", "--api-url", api}, []string{`"acc_1"`, `"role": "admin"`}},
			{"sandbox list personal", env("CANTER_API_KEY=canter_pk_smoke"),
				[]string{"sandbox", "list", "--workspace", "wrk_1", "--api-url", api}, []string{`"sbx_1"`, `"unmodeled"`}},
			{"ci status personal", env("CANTER_API_KEY=canter_pk_smoke"),
				[]string{"ci", "status", "--workspace", "wrk_1", "--api-url", api}, []string{`"job_1"`, `"unmodeledOverview"`}},
			{"ci inspect personal", env("CANTER_API_KEY=canter_pk_smoke"),
				[]string{"ci", "inspect", "--workspace", "wrk_1", "--job", "job_1", "--api-url", api}, []string{`"rangeLogs"`, `"unmodeledDetail"`}},
			{"bootstrap agent", env("CANTER_AGENT_ACCESS_TOKEN=ca_agent_smoke"),
				[]string{"bootstrap", "--api-url", api}, []string{`"changesNextCursor"`, `"cur_9"`, `"futureEnvelope"`}},
		}
		for _, tc := range cases {
			stdout, stderr, code := invoke(t, binary, scratch, tc.env, tc.args...)
			if code != 0 || stderr != "" {
				t.Fatalf("%s: code=%d stderr=%q", tc.name, code, stderr)
			}
			for _, sentinel := range tc.sentinel {
				if !strings.Contains(stdout, sentinel) {
					t.Fatalf("%s: stdout lost %s: %s", tc.name, sentinel, stdout)
				}
			}
		}

		// A denied read surfaces the status only: the fixture echoes the
		// token in its message and the SDK must not pass it through.
		_, stderr, code := invoke(t, binary, scratch,
			env("CANTER_API_KEY=canter_pk_denied"),
			"ci", "status", "--workspace", "wrk_denied", "--api-url", api)
		if code != 1 || !strings.Contains(stderr, "403") {
			t.Fatalf("denied ci status: code=%d stderr=%q", code, stderr)
		}
		if strings.Contains(stderr, "canter_pk_denied") {
			t.Fatalf("error echoed the credential: %q", stderr)
		}

		// An agent token infers the workspace: GET whoami then GET list.
		before := len(fixture.requests())
		stdout, stderr, code := invoke(t, binary, scratch,
			env("CANTER_AGENT_ACCESS_TOKEN=ca_agent_smoke"),
			"sandbox", "list", "--api-url", api)
		if code != 0 || stderr != "" || !strings.Contains(stdout, `"sbx_9"`) {
			t.Fatalf("agent sandbox list: code=%d stdout=%q stderr=%q", code, stdout, stderr)
		}
		requests := fixture.requests()[before:]
		want := []string{"GET /api/canter/v1/agent/whoami", "GET /api/canter/v1/workspaces/wrk_9/sandboxes"}
		if len(requests) != len(want) {
			t.Fatalf("agent sandbox list requests %v, want %v", requests, want)
		}
		for i := range want {
			if requests[i] != want[i] {
				t.Fatalf("agent sandbox list requests %v, want %v", requests, want)
			}
		}
	})
}
