package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// cliLoginFixture answers the device-auth and scoped-read endpoints. Poll
// responses are consumed in order; polls past the end keep returning the last.
type cliLoginFixture struct {
	server      *httptest.Server
	polls       []cliDevicePoll
	pollCalls   atomic.Int32
	sessionHits atomic.Int32
	meHits      atomic.Int32
}

func newCLILoginFixture(t *testing.T, polls []cliDevicePoll) *cliLoginFixture {
	t.Helper()
	fixture := &cliLoginFixture{polls: polls}
	fixture.server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/v1/cli/device/start":
			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"deviceCode":      "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
				"userCode":        "ABCD-2345",
				"verificationUri": "http://" + r.Host + "/cli/activate",
				"expiresAt":       time.Now().Add(15 * time.Minute),
				"intervalSeconds": 1,
			})
		case r.Method == http.MethodPost && r.URL.Path == "/v1/cli/device/token":
			call := fixture.pollCalls.Add(1)
			index := int(call) - 1
			if index >= len(fixture.polls) {
				index = len(fixture.polls) - 1
			}
			poll := fixture.polls[index]
			if poll.Status == "throttled" {
				w.Header().Set("Retry-After", "1")
				w.WriteHeader(http.StatusTooManyRequests)
				_ = json.NewEncoder(w).Encode(map[string]any{"error": map[string]string{"message": "slow down"}})
				return
			}
			_ = json.NewEncoder(w).Encode(poll)
		case r.Method == http.MethodDelete && r.URL.Path == "/v1/cli/session":
			fixture.sessionHits.Add(1)
			if r.Header.Get("Authorization") == "Bearer canter_cli_BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBA" {
				w.WriteHeader(http.StatusNoContent)
			} else {
				w.WriteHeader(http.StatusForbidden)
			}
		case r.Method == http.MethodGet && r.URL.Path == "/v1/me":
			fixture.meHits.Add(1)
			if r.Header.Get("Authorization") != "Bearer canter_cli_BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBA" {
				w.WriteHeader(http.StatusForbidden)
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"account": map[string]any{"id": "acct", "email": "u@example.com", "createdAt": time.Now()},
			})
		case r.Method == http.MethodGet && strings.HasSuffix(r.URL.Path, "/sandboxes"):
			if r.Header.Get("Authorization") != "Bearer canter_cli_BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBA" {
				w.WriteHeader(http.StatusForbidden)
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"sandboxes": []map[string]string{{"id": "sbx", "phase": "ready"}}})
		case r.Method == http.MethodGet && strings.HasSuffix(r.URL.Path, "/ci"):
			if r.Header.Get("Authorization") != "Bearer canter_cli_BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBA" {
				w.WriteHeader(http.StatusForbidden)
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"jobs": []string{}})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	t.Cleanup(fixture.server.Close)
	return fixture
}

func isolateCLITest(t *testing.T) string {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("CLI login tests require POSIX credential permissions")
	}
	dir := t.TempDir()
	// The credential contract requires an owner-only directory.
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{"CANTER_API_KEY", "CANTER_AGENT_ACCESS_TOKEN", "CANTER_API_URL", "CANTER_WORKSPACE_ID", "CANTER_CLI_CONFIG_DIR"} {
		t.Setenv(key, "")
	}
	return dir
}

func readStoredLogin(t *testing.T, dir string) cliLoginFile {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(dir, "cli-login.json"))
	if err != nil {
		t.Fatal(err)
	}
	var cfg cliLoginFile
	if err := json.Unmarshal(raw, &cfg); err != nil {
		t.Fatal(err)
	}
	return cfg
}

func TestLoginStoresScopedCredential(t *testing.T) {
	dir := isolateCLITest(t)
	fixture := newCLILoginFixture(t, []cliDevicePoll{
		{Status: "pending_identity"},
		{Status: "pending_card"},
		{Status: "ready", Token: "canter_cli_BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBA", Email: "u@example.com", ExpiresAt: time.Now().Add(30 * 24 * time.Hour)},
	})
	out, err := captureStdout(t, func() error {
		return run([]string{"login", "--api-url", fixture.server.URL, "--no-browser", "--config-dir", dir})
	})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out, "Open ") || !strings.Contains(out, "Signed in as ") {
		t.Fatalf("unexpected output: %s", out)
	}
	if strings.Contains(out, "canter_cli_BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBA") {
		t.Fatal("the CLI token was printed")
	}
	cfg := readStoredLogin(t, dir)
	if cfg.Token != "canter_cli_BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBA" || cfg.APIURL != fixture.server.URL {
		t.Fatalf("stored credential: %+v", cfg)
	}
	info, err := os.Stat(filepath.Join(dir, "cli-login.json"))
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("credential mode %o", info.Mode().Perm())
	}
	if got := fixture.pollCalls.Load(); got != 3 {
		t.Fatalf("poll calls %d", got)
	}
}

func TestLoginDeniedAndExpired(t *testing.T) {
	for _, terminal := range []string{"denied", "expired"} {
		dir := isolateCLITest(t)
		fixture := newCLILoginFixture(t, []cliDevicePoll{{Status: terminal}})
		_, err := captureStdout(t, func() error {
			return run([]string{"login", "--api-url", fixture.server.URL, "--no-browser", "--config-dir", dir})
		})
		if err == nil {
			t.Fatalf("%s login succeeded", terminal)
		}
		if _, statErr := os.Stat(filepath.Join(dir, "cli-login.json")); !errors.Is(statErr, os.ErrNotExist) {
			t.Fatalf("%s login wrote a credential", terminal)
		}
	}
}

func TestLoginHonorsRetryAfter(t *testing.T) {
	dir := isolateCLITest(t)
	fixture := newCLILoginFixture(t, []cliDevicePoll{
		{Status: "throttled"},
		{Status: "ready", Token: "canter_cli_BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBA", ExpiresAt: time.Now().Add(time.Hour)},
	})
	_, err := captureStdout(t, func() error {
		return run([]string{"login", "--api-url", fixture.server.URL, "--no-browser", "--config-dir", dir})
	})
	if err != nil {
		t.Fatal(err)
	}
	if got := fixture.pollCalls.Load(); got != 2 {
		t.Fatalf("poll calls %d", got)
	}
}

func TestLoginRejectsForeignVerificationURI(t *testing.T) {
	dir := isolateCLITest(t)
	fixture := newCLILoginFixture(t, []cliDevicePoll{{Status: "ready", Token: "canter_cli_BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBA", ExpiresAt: time.Now().Add(time.Hour)}})
	_ = fixture
	if err := checkVerificationURI("https://canter.dev", "https://attacker.example/cli/activate", false); err == nil {
		t.Fatal("foreign verification URL accepted")
	}
	if err := checkVerificationURI("https://canter.dev", "https://canter.dev/cli/activate?code=x", false); err == nil {
		t.Fatal("manual verification URL with query accepted")
	}
	if err := checkVerificationURI("https://canter.dev", "https://canter.dev/cli/activate", false); err != nil {
		t.Fatal(err)
	}
	if err := checkVerificationURI("http://127.0.0.1:1", "http://127.0.0.1:1/cli/activate", false); err != nil {
		t.Fatal(err)
	}
	// Automatic mode requires exactly one clr_ request reference and nothing else.
	if err := checkVerificationURI("https://canter.dev", "https://canter.dev/cli/activate?request=clr_Abcd-Efgh_123456", true); err != nil {
		t.Fatal(err)
	}
	for _, uri := range []string{
		"https://canter.dev/cli/activate",
		"https://canter.dev/cli/activate?request=clr_Abcd-Efgh_123456&flow=clr_Abcd-Efgh_123456",
		"https://canter.dev/cli/activate?request=clr_Abcd-Efgh_123456&request=clr_zzzz-zzzz_zzzzzz",
		"https://canter.dev/cli/activate?request=clr_tooshort",
		"https://canter.dev/cli/activate?request=clr_Abcd-Efgh_123456#frag",
	} {
		if err := checkVerificationURI("https://canter.dev", uri, true); err == nil {
			t.Fatalf("automatic verification URL accepted: %s", uri)
		}
	}
	_ = dir
}

func TestWhoamiFallsBackToStoredLogin(t *testing.T) {
	dir := isolateCLITest(t)
	fixture := newCLILoginFixture(t, nil)
	if err := storeCLILogin(filepath.Join(dir, "cli-login.json"), cliLoginFile{APIURL: fixture.server.URL, Token: "canter_cli_BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBA", ExpiresAt: time.Now().Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}
	out, err := captureStdout(t, func() error {
		return run([]string{"auth", "whoami", "--config-dir", dir})
	})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out, "u@example.com") || fixture.meHits.Load() != 1 {
		t.Fatalf("whoami output %s calls %d", out, fixture.meHits.Load())
	}
}

func TestSandboxAndCIFallBackToStoredLogin(t *testing.T) {
	dir := isolateCLITest(t)
	fixture := newCLILoginFixture(t, nil)
	if err := storeCLILogin(filepath.Join(dir, "cli-login.json"), cliLoginFile{APIURL: fixture.server.URL, Token: "canter_cli_BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBA", ExpiresAt: time.Now().Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}
	out, err := captureStdout(t, func() error {
		return run([]string{"sandbox", "list", "--workspace", "ws-abc123def456", "--config-dir", dir})
	})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out, "sandboxes") {
		t.Fatalf("sandbox output %s", out)
	}
	out, err = captureStdout(t, func() error {
		return run([]string{"ci", "status", "--workspace", "ws-abc123def456", "--config-dir", dir})
	})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out, `"jobs"`) {
		t.Fatalf("ci output %s", out)
	}
}

func TestStoredLoginRequiresWorkspace(t *testing.T) {
	dir := isolateCLITest(t)
	fixture := newCLILoginFixture(t, nil)
	if err := storeCLILogin(filepath.Join(dir, "cli-login.json"), cliLoginFile{APIURL: fixture.server.URL, Token: "canter_cli_BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBA", ExpiresAt: time.Now().Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}
	_, err := captureStdout(t, func() error {
		return run([]string{"sandbox", "list", "--config-dir", dir})
	})
	if err == nil || !strings.Contains(err.Error(), "workspace") {
		t.Fatalf("sandbox list without workspace: %v", err)
	}
}

func TestExpiredStoredLogin(t *testing.T) {
	dir := isolateCLITest(t)
	fixture := newCLILoginFixture(t, nil)
	if err := storeCLILogin(filepath.Join(dir, "cli-login.json"), cliLoginFile{APIURL: fixture.server.URL, Token: "canter_cli_BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBA", ExpiresAt: time.Now().Add(-time.Hour)}); err != nil {
		t.Fatal(err)
	}
	_, err := captureStdout(t, func() error {
		return run([]string{"auth", "whoami", "--config-dir", dir})
	})
	if err == nil || !strings.Contains(err.Error(), "expired") {
		t.Fatalf("expired login error: %v", err)
	}
}

func TestPermissiveCredentialRefused(t *testing.T) {
	dir := isolateCLITest(t)
	path := filepath.Join(dir, "cli-login.json")
	if err := storeCLILogin(path, cliLoginFile{APIURL: "https://canter.dev", Token: "canter_cli_BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBA", ExpiresAt: time.Now().Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, _, err := loadCLILogin(dir); err == nil {
		t.Fatal("permissive credential accepted")
	}
	link := filepath.Join(dir, "linked.json")
	if err := os.Symlink(path, link); err != nil {
		t.Fatal(err)
	}
	if err := checkCLICredential(link); err == nil {
		t.Fatal("symlink credential accepted")
	}
}

func TestLogoutRemovesCredentialOnlyAfterRemote(t *testing.T) {
	dir := isolateCLITest(t)
	fixture := newCLILoginFixture(t, nil)
	path := filepath.Join(dir, "cli-login.json")
	if err := storeCLILogin(path, cliLoginFile{APIURL: fixture.server.URL, Token: "canter_cli_BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBA", ExpiresAt: time.Now().Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}
	out, err := captureStdout(t, func() error {
		return run([]string{"logout", "--config-dir", dir})
	})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out, "Signed out.") || fixture.sessionHits.Load() != 1 {
		t.Fatalf("logout output %s calls %d", out, fixture.sessionHits.Load())
	}
	if _, statErr := os.Stat(path); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatal("credential not removed after remote revoke")
	}
	// Second logout with no credential stays idempotent and offline.
	out, err = captureStdout(t, func() error {
		return run([]string{"logout", "--config-dir", dir})
	})
	if err != nil || !strings.Contains(out, "Signed out.") || fixture.sessionHits.Load() != 1 {
		t.Fatalf("repeat logout: %v %s calls %d", err, out, fixture.sessionHits.Load())
	}
}

func TestLogoutKeepsCredentialOnRemoteFailure(t *testing.T) {
	dir := isolateCLITest(t)
	fixture := newCLILoginFixture(t, nil)
	path := filepath.Join(dir, "cli-login.json")
	if err := storeCLILogin(path, cliLoginFile{APIURL: fixture.server.URL, Token: "canter_cli_other", ExpiresAt: time.Now().Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}
	_, err := captureStdout(t, func() error {
		return run([]string{"logout", "--config-dir", dir})
	})
	if err == nil {
		t.Fatal("logout succeeded despite remote denial")
	}
	if _, statErr := os.Stat(path); statErr != nil {
		t.Fatal("credential removed despite remote failure")
	}
}

// seedStoredLogin writes a credential bound to fixture.server.URL without a
// full login round-trip.
func seedStoredLogin(t *testing.T, dir, apiURL, token string) string {
	t.Helper()
	path := filepath.Join(dir, "cli-login.json")
	if err := storeCLILogin(path, cliLoginFile{APIURL: apiURL, Token: token, ExpiresAt: time.Now().Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestStoredLoginBoundToDeployment(t *testing.T) {
	for _, override := range [][]string{
		{"auth", "whoami", "--api-url", "https://other.example"},
		{"sandbox", "list", "--workspace", "ws-abc123def456", "--api-url", "https://other.example"},
		{"ci", "status", "--workspace", "ws-abc123def456", "--api-url", "https://other.example"},
	} {
		dir := isolateCLITest(t)
		fixture := newCLILoginFixture(t, nil)
		seedStoredLogin(t, dir, fixture.server.URL, "canter_cli_BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBA")
		args := append(append([]string{}, override...), "--config-dir", dir)
		_, err := captureStdout(t, func() error { return run(args) })
		if err == nil || !strings.Contains(err.Error(), "different API URL") {
			t.Fatalf("%v: %v", args, err)
		}
		if fixture.meHits.Load()+fixture.sessionHits.Load() != 0 {
			t.Fatalf("%v: saved credential crossed origins", args)
		}
	}
}

func TestStoredLoginAmbientURLMismatch(t *testing.T) {
	dir := isolateCLITest(t)
	fixture := newCLILoginFixture(t, nil)
	seedStoredLogin(t, dir, fixture.server.URL, "canter_cli_BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBA")
	t.Setenv("CANTER_API_URL", "https://other.example")
	_, err := captureStdout(t, func() error {
		return run([]string{"auth", "whoami", "--config-dir", dir})
	})
	if err == nil || !strings.Contains(err.Error(), "different API URL") {
		t.Fatalf("ambient override accepted: %v", err)
	}
	if fixture.meHits.Load() != 0 {
		t.Fatal("saved credential sent to a foreign deployment")
	}
}

func TestInspectClientIgnoresStoredLoginURL(t *testing.T) {
	dir := isolateCLITest(t)
	seedStoredLogin(t, dir, "https://staging.example", "canter_cli_BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBA")
	t.Setenv("CANTER_API_KEY", "canter_pk_a")
	client, _, err := inspectClient("", "")
	if err != nil {
		t.Fatal(err)
	}
	if client.BaseURL() != "https://canter.dev" {
		t.Fatalf("stored login influenced endpoint: %s", client.BaseURL())
	}
}

func TestLogoutRejectsMismatchedAPIURL(t *testing.T) {
	dir := isolateCLITest(t)
	fixture := newCLILoginFixture(t, nil)
	path := seedStoredLogin(t, dir, fixture.server.URL, "canter_cli_BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBA")
	_, err := captureStdout(t, func() error {
		return run([]string{"logout", "--api-url", "https://other.example", "--config-dir", dir})
	})
	if err == nil || !strings.Contains(err.Error(), "different API URL") {
		t.Fatalf("cross-origin logout accepted: %v", err)
	}
	if fixture.sessionHits.Load() != 0 {
		t.Fatal("saved bearer sent to a foreign deployment")
	}
	if _, statErr := os.Stat(path); statErr != nil {
		t.Fatal("credential removed despite rejected override")
	}
}

func TestPermissiveConfigDirRefused(t *testing.T) {
	dir := isolateCLITest(t)
	if err := os.Chmod(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if _, _, err := loadCLILogin(dir); err == nil {
		t.Fatal("group/world-readable config directory accepted")
	}
	if err := storeCLILogin(filepath.Join(dir, "cli-login.json"), cliLoginFile{APIURL: "https://canter.dev", Token: "canter_cli_BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBA", ExpiresAt: time.Now().Add(time.Hour)}); err == nil {
		t.Fatal("store into permissive directory succeeded")
	}
}

// TestInstalledBinaryEndToEnd builds the real executable and drives login,
// stored-credential fallback, and logout as subprocesses with an isolated
// environment.
func TestInstalledBinaryEndToEnd(t *testing.T) {
	if testing.Short() {
		t.Skip("builds the real binary")
	}
	if runtime.GOOS == "windows" {
		t.Skip("CLI login requires POSIX credential permissions")
	}
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	binary := filepath.Join(dir, "canter")
	if smokeDir := os.Getenv("CANTER_SMOKE_BIN_DIR"); smokeDir != "" {
		// Release CI smokes the packaged archive binary instead of rebuilding.
		binary = filepath.Join(smokeDir, "canter")
	} else {
		build := exec.Command("go", "build", "-o", binary, ".")
		build.Dir = "."
		if out, err := build.CombinedOutput(); err != nil {
			t.Fatalf("go build: %v\n%s", err, out)
		}
	}
	fixture := newCLILoginFixture(t, []cliDevicePoll{
		{Status: "ready", Token: "canter_cli_BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBA", Email: "u@example.com", ExpiresAt: time.Now().Add(time.Hour)},
	})
	configDir := filepath.Join(dir, "cfg")
	env := []string{"PATH=" + os.Getenv("PATH"), "HOME=" + dir, "CANTER_CLI_CONFIG_DIR=" + configDir}
	runBin := func(args ...string) (string, string, error) {
		cmd := exec.Command(binary, args...)
		cmd.Env = env
		var stdout, stderr strings.Builder
		cmd.Stdout, cmd.Stderr = &stdout, &stderr
		err := cmd.Run()
		return stdout.String(), stderr.String(), err
	}
	out, _, err := runBin("login", "--api-url", fixture.server.URL, "--no-browser")
	if err != nil {
		t.Fatalf("installed login: %v", err)
	}
	if !strings.Contains(out, "Signed in as u@example.com.") || strings.Contains(out, "canter_cli_") {
		t.Fatalf("installed login output: %q", out)
	}
	out, _, err = runBin("auth", "whoami")
	if err != nil {
		t.Fatalf("installed whoami: %v", err)
	}
	if !strings.Contains(out, "u@example.com") {
		t.Fatalf("installed whoami output: %q", out)
	}
	out, _, err = runBin("logout")
	if err != nil {
		t.Fatalf("installed logout: %v", err)
	}
	if !strings.Contains(out, "Signed out.") {
		t.Fatalf("installed logout output: %q", out)
	}
	if fixture.sessionHits.Load() != 1 || fixture.meHits.Load() != 1 {
		t.Fatalf("calls: session=%d me=%d", fixture.sessionHits.Load(), fixture.meHits.Load())
	}
}

// cliAutoFixture answers the automatic loopback handoff: start records the
// registered port/state, token stays pending_browser once approved until the
// poll carries the independent browser code.
type cliAutoFixture struct {
	server      *httptest.Server
	browserCode string
	approved    atomic.Bool
	port        atomic.Int64
	state       atomic.Value
	lastProof   atomic.Value
	gotStart    chan struct{}
	sessionHits atomic.Int32
	meHits      atomic.Int32
}

func newCLIAutoFixture(t *testing.T) *cliAutoFixture {
	t.Helper()
	fixture := &cliAutoFixture{browserCode: strings.Repeat("C", 42) + "A", gotStart: make(chan struct{}, 1)}
	fixture.server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/v1/cli/device/start":
			var in map[string]any
			_ = json.NewDecoder(r.Body).Decode(&in)
			port, _ := in["callbackPort"].(float64)
			state, _ := in["callbackState"].(string)
			fixture.port.Store(int64(port))
			fixture.state.Store(state)
			select {
			case fixture.gotStart <- struct{}{}:
			default:
			}
			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"deviceCode":      "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
				"verificationUri": "http://" + r.Host + "/cli/activate?request=clr_Abcd-Efgh_123456",
				"expiresAt":       time.Now().Add(15 * time.Minute),
				"intervalSeconds": 1,
			})
		case r.Method == http.MethodPost && r.URL.Path == "/v1/cli/device/token":
			var in map[string]any
			_ = json.NewDecoder(r.Body).Decode(&in)
			proof, _ := in["browserCode"].(string)
			if proof != "" {
				fixture.lastProof.Store(proof)
			}
			switch {
			case proof != "" && proof != fixture.browserCode:
				w.WriteHeader(http.StatusForbidden)
				return
			case proof == fixture.browserCode:
				_ = json.NewEncoder(w).Encode(cliDevicePoll{Status: "ready", Token: "canter_cli_BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBA", Email: "u@example.com", ExpiresAt: time.Now().Add(30 * 24 * time.Hour)})
			case fixture.approved.Load():
				_ = json.NewEncoder(w).Encode(map[string]string{"status": "pending_browser"})
			default:
				_ = json.NewEncoder(w).Encode(map[string]string{"status": "pending_identity"})
			}
		case r.Method == http.MethodDelete && r.URL.Path == "/v1/cli/session":
			fixture.sessionHits.Add(1)
			if r.Header.Get("Authorization") == "Bearer canter_cli_BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBA" {
				w.WriteHeader(http.StatusNoContent)
			} else {
				w.WriteHeader(http.StatusForbidden)
			}
		case r.Method == http.MethodGet && r.URL.Path == "/v1/me":
			fixture.meHits.Add(1)
			if r.Header.Get("Authorization") != "Bearer canter_cli_BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBA" {
				w.WriteHeader(http.StatusForbidden)
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"account": map[string]any{"id": "acct", "email": "u@example.com", "createdAt": time.Now()},
			})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	t.Cleanup(fixture.server.Close)
	return fixture
}

// TestLoginAutomaticLoopbackHandoff drives the default login against the
// loopback fixture: a stubbed OS opener records the verification URL, the test
// plays the browser, and only the browser-delivered code redeems.
func TestLoginAutomaticLoopbackHandoff(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("credential storage is refused on Windows")
	}
	dir := isolateCLITest(t)
	fixture := newCLIAutoFixture(t)

	bin := t.TempDir()
	record := filepath.Join(bin, "opened.log")
	for _, name := range []string{"open", "xdg-open"} {
		stub := filepath.Join(bin, name)
		if err := os.WriteFile(stub, []byte("#!/bin/sh\necho \"$@\" >> "+record+"\n"), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))

	out, err := captureStdout(t, func() error {
		done := make(chan error, 1)
		go func() { done <- run([]string{"login", "--api-url", fixture.server.URL, "--config-dir", dir}) }()

		deadline := time.Now().Add(10 * time.Second)
		for fixture.port.Load() == 0 && time.Now().Before(deadline) {
			time.Sleep(20 * time.Millisecond)
		}
		port := int(fixture.port.Load())
		if port < 1024 {
			t.Fatalf("no automatic start: port %d", port)
		}
		state, _ := fixture.state.Load().(string)
		if !validCLISecret(state) {
			t.Fatalf("callback state is not a canonical secret: %q", state)
		}

		// The stub opener recorded the same-origin ?request= URL.
		for time.Now().Before(deadline) {
			if raw, readErr := os.ReadFile(record); readErr == nil && strings.Contains(string(raw), "/cli/activate?request=clr_Abcd-Efgh_123456") {
				break
			}
			time.Sleep(20 * time.Millisecond)
		}
		raw, readErr := os.ReadFile(record)
		if readErr != nil || !strings.Contains(string(raw), "/cli/activate?request=clr_Abcd-Efgh_123456") {
			t.Fatalf("opener did not receive the automatic verification URL: %q", string(raw))
		}

		noRedirect := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
		// A wrong state never reaches the exchange and never redirects.
		resp, err := noRedirect.Get(fmt.Sprintf("http://127.0.0.1:%d/cli/callback?code=%s&state=wrong-state", port, fixture.browserCode))
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusForbidden {
			t.Fatalf("wrong state callback: %d", resp.StatusCode)
		}
		// Extra parameters are rejected, not folded in.
		resp, err = noRedirect.Get(fmt.Sprintf("http://127.0.0.1:%d/cli/callback?code=%s&state=%s&extra=1", port, fixture.browserCode, state))
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusBadRequest {
			t.Fatalf("extra parameter callback: %d", resp.StatusCode)
		}
		// No proof reached the polls yet.
		if seen := fixture.lastProof.Load(); seen != nil {
			t.Fatalf("wrong callback delivered a proof: %v", seen)
		}

		// The browser approves; without the callback the poll stays pending_browser.
		fixture.approved.Store(true)
		time.Sleep(1200 * time.Millisecond)
		if seen := fixture.lastProof.Load(); seen != nil {
			t.Fatalf("unproved poll carried a proof: %v", seen)
		}

		// The real callback delivers the independent code and redirects home.
		resp, err = noRedirect.Get(fmt.Sprintf("http://127.0.0.1:%d/cli/callback?code=%s&state=%s", port, fixture.browserCode, state))
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusSeeOther {
			t.Fatalf("callback redirect: %d", resp.StatusCode)
		}
		if location := resp.Header.Get("Location"); location != fixture.server.URL+"/app?cli=1" {
			t.Fatalf("callback destination: %q", location)
		}
		if policy := resp.Header.Get("Referrer-Policy"); policy != "no-referrer" {
			t.Fatalf("callback referrer policy: %q", policy)
		}

		select {
		case err := <-done:
			return err
		case <-time.After(15 * time.Second):
			return errors.New("login did not finish after the callback")
		}
	})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out, "finish signing in.") || !strings.Contains(out, "Signed in as u@example.com.") {
		t.Fatalf("unexpected login output: %q", out)
	}
	if strings.Contains(out, "canter_cli_") || strings.Contains(out, fixture.browserCode) {
		t.Fatal("login output leaked a secret")
	}
	cfg := readStoredLogin(t, dir)
	if cfg.Token != "canter_cli_BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBA" || cfg.APIURL != fixture.server.URL {
		t.Fatalf("stored login: %+v", cfg)
	}
	if proof := fixture.lastProof.Load(); proof != fixture.browserCode {
		t.Fatalf("final proof: %v", proof)
	}
}
