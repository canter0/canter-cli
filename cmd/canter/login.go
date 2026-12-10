package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"math"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"time"

	canter "github.com/canter0/canter-sdk-go"
)

// errNoInspectionToken marks the exhausted-token condition so inspection
// commands can fall back to the stored browser login instead of string
// matching errors.
var errNoInspectionToken = errors.New("no inspection token configured")

var (
	cliUserCodeFormat   = regexp.MustCompile(`^[0-9A-Z-]{4,32}$`)
	cliRequestIDPattern = regexp.MustCompile(`^clr_[A-Za-z0-9_-]{16}$`)
	cliMaxConfigBytes   = 8 << 10
)

// cliSecretBytes is the size of device codes and issued token secrets.
const cliSecretBytes = 32

// validCLISecret reports whether secret is 32 random bytes in canonical
// unpadded base64url, identical to the service-side check.
func validCLISecret(secret string) bool {
	if len(secret) != base64.RawURLEncoding.EncodedLen(cliSecretBytes) {
		return false
	}
	raw, err := base64.RawURLEncoding.Strict().DecodeString(secret)
	return err == nil && len(raw) == cliSecretBytes
}

// cliRandomSecret returns 32 random bytes in canonical unpadded base64url.
func cliRandomSecret() (string, error) {
	raw := make([]byte, cliSecretBytes)
	if _, err := rand.Read(raw); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(raw), nil
}

// cliLoginFile is the private stored CLI credential. It holds a dedicated,
// scoped browser-authorized token; never an agent or personal API key.
type cliLoginFile struct {
	APIURL    string    `json:"apiUrl"`
	Token     string    `json:"token"`
	ExpiresAt time.Time `json:"expiresAt"`
}

type cliDeviceStart struct {
	DeviceCode      string    `json:"deviceCode"`
	UserCode        string    `json:"userCode"`
	VerificationURI string    `json:"verificationUri"`
	ExpiresAt       time.Time `json:"expiresAt"`
	IntervalSeconds int       `json:"intervalSeconds"`
}

type cliDevicePoll struct {
	Status    string    `json:"status"`
	Token     string    `json:"token"`
	Email     string    `json:"email"`
	ExpiresAt time.Time `json:"expiresAt"`
}

// cliHTTP is the bounded transport for the device handshake: no redirects, no
// cookies, capped response bodies.
func cliHTTP() *http.Client {
	return &http.Client{
		Timeout:       20 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
}

// cliJSON performs one bounded JSON request. Error bodies are never echoed:
// failures reduce to the HTTP status so a hostile or confused server cannot
// print secrets or control characters into the terminal.
func cliJSON(ctx context.Context, client *http.Client, method, endpoint, token string, body any, out any) (int, http.Header, error) {
	var reader io.Reader
	if body != nil {
		raw, err := json.Marshal(body)
		if err != nil {
			return 0, nil, err
		}
		reader = bytes.NewReader(raw)
	}
	request, err := http.NewRequestWithContext(ctx, method, endpoint, reader)
	if err != nil {
		return 0, nil, err
	}
	if body != nil {
		request.Header.Set("Content-Type", "application/json")
	}
	if token != "" {
		request.Header.Set("Authorization", "Bearer "+token)
	}
	response, err := client.Do(request)
	if err != nil {
		return 0, nil, err
	}
	defer response.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(response.Body, 256<<10))
	if err != nil {
		return 0, nil, err
	}
	if response.StatusCode >= 400 {
		return response.StatusCode, response.Header, fmt.Errorf("Canter returned HTTP %d", response.StatusCode)
	}
	if out != nil && len(raw) > 0 {
		if err := json.Unmarshal(raw, out); err != nil {
			return response.StatusCode, response.Header, errors.New("invalid response from Canter")
		}
	}
	return response.StatusCode, response.Header, nil
}

// cliConfigDir resolves the credential directory: explicit flag, then the
// CANTER_CLI_CONFIG_DIR test override, then the platform user config dir.
func cliConfigDir(flagValue string) (string, error) {
	if dir := strings.TrimSpace(flagValue); dir != "" {
		return dir, nil
	}
	if dir := strings.TrimSpace(os.Getenv("CANTER_CLI_CONFIG_DIR")); dir != "" {
		return dir, nil
	}
	base, err := os.UserConfigDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(base, "canter"), nil
}

func cliConfigPath(flagValue string) (string, error) {
	dir, err := cliConfigDir(flagValue)
	if err != nil {
		return "", err
	}
	return filepath.Join(dir, "cli-login.json"), nil
}

// checkCLIConfigDir enforces the storage contract on the credential
// directory: real directory, never a symlink, owner-only permissions.
// A missing directory is not an error here.
func checkCLIConfigDir(dir string) error {
	info, err := os.Lstat(dir)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
		return errors.New("refusing to use a CLI credential directory that is not a real directory")
	}
	if info.Mode().Perm()&0o077 != 0 {
		return fmt.Errorf("CLI credential directory %s has permissions %03o; expected 700", dir, info.Mode().Perm())
	}
	return nil
}

// checkCLICredential enforces the storage contract on an existing file: real
// regular file, owner-only permissions, never a symlink.
func checkCLICredential(path string) error {
	info, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		return errors.New("refusing to use a CLI credential that is not a regular file")
	}
	if info.Mode().Perm()&0o077 != 0 {
		return fmt.Errorf("CLI credential %s has permissions %03o; expected 600", path, info.Mode().Perm())
	}
	return nil
}

// checkCLIConfigPath validates the whole credential path the way login and
// logout both need it before doing anything else.
func checkCLIConfigPath(path string) error {
	if err := checkCLIConfigDir(filepath.Dir(path)); err != nil {
		return err
	}
	return checkCLICredential(path)
}

func loadCLILogin(flagValue string) (*cliLoginFile, string, error) {
	path, err := cliConfigPath(flagValue)
	if err != nil {
		return nil, "", err
	}
	if err := checkCLIConfigPath(path); err != nil {
		return nil, path, err
	}
	file, err := os.Open(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, path, nil
	}
	if err != nil {
		return nil, path, err
	}
	defer file.Close()
	raw, err := io.ReadAll(io.LimitReader(file, int64(cliMaxConfigBytes)))
	if err != nil {
		return nil, path, err
	}
	var cfg cliLoginFile
	if err := json.Unmarshal(raw, &cfg); err != nil || cfg.Token == "" || cfg.APIURL == "" {
		return nil, path, errors.New("stored Canter CLI login is corrupt; run canter login again")
	}
	return &cfg, path, nil
}

// storeCLILogin writes the credential atomically under the credential lock.
// An existing directory must already satisfy the ownership contract; a new
// directory is created owner-only. Arbitrary existing paths are never
// re-permissioned.
func storeCLILogin(path string, cfg cliLoginFile) error {
	if runtime.GOOS == "windows" {
		return errors.New("canter login cannot safely store credentials on Windows in this release")
	}
	dir := filepath.Dir(path)
	if info, err := os.Lstat(dir); errors.Is(err, os.ErrNotExist) {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return err
		}
	} else if err != nil {
		return err
	} else if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() || info.Mode().Perm()&0o077 != 0 {
		return fmt.Errorf("CLI credential directory %s is unsafe (must be a real owner-only directory)", dir)
	}
	release, err := lockCredentialFile(path, 20*time.Second)
	if err != nil {
		return err
	}
	defer release()
	if err := checkCLICredential(path); err != nil {
		return err
	}
	raw, err := json.Marshal(cfg)
	if err != nil {
		return err
	}
	temporary, err := os.CreateTemp(dir, ".cli-login-*")
	if err != nil {
		return err
	}
	temporaryPath := temporary.Name()
	defer os.Remove(temporaryPath)
	if err := temporary.Chmod(0o600); err != nil {
		temporary.Close()
		return err
	}
	if _, err := temporary.Write(raw); err != nil {
		temporary.Close()
		return err
	}
	if err := temporary.Sync(); err != nil {
		temporary.Close()
		return err
	}
	if err := temporary.Close(); err != nil {
		return err
	}
	return os.Rename(temporaryPath, path)
}

// removeCLILogin deletes the credential under the lock, re-reading first so a
// login that landed after the remote revoke is not clobbered.
func removeCLILogin(path string, token string) error {
	if err := checkCLIConfigPath(path); err != nil {
		return err
	}
	release, err := lockCredentialFile(path, 20*time.Second)
	if err != nil {
		return err
	}
	defer release()
	file, err := os.Open(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	raw, err := io.ReadAll(io.LimitReader(file, int64(cliMaxConfigBytes)))
	file.Close()
	if err != nil {
		return err
	}
	var cfg cliLoginFile
	if err := json.Unmarshal(raw, &cfg); err == nil && cfg.Token != "" && cfg.Token != token {
		// A different login replaced this one; leave it in place.
		return nil
	}
	return os.Remove(path)
}

// cliCallbackAppURL is the fixed post-sign-in destination on the trusted API
// origin; nothing the callback request carries may redirect anywhere else.
func cliCallbackAppURL(apiBase string) string {
	api, err := url.Parse(apiBase)
	if err != nil {
		return ""
	}
	return (&url.URL{Scheme: api.Scheme, Host: api.Host, Path: "/app", RawQuery: "cli=1"}).String()
}

// cliCallbackHandler answers exactly GET /cli/callback on the registered
// loopback listener. The proof state is compared in constant time and the
// delivered browser code must match the device-secret shape; anything else
// never reaches the exchange and never redirects.
func cliCallbackHandler(expectedHost, expectedState, destination string, browserCode chan<- string) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet || r.URL.Path != "/cli/callback" || r.Host != expectedHost {
			http.NotFound(w, r)
			return
		}
		query := r.URL.Query()
		states, codes := query["state"], query["code"]
		if len(query) != 2 || len(states) != 1 || len(codes) != 1 {
			http.Error(w, "bad request", http.StatusBadRequest)
			return
		}
		if subtle.ConstantTimeCompare([]byte(states[0]), []byte(expectedState)) != 1 || !validCLISecret(codes[0]) {
			http.Error(w, "forbidden", http.StatusForbidden)
			return
		}
		select {
		case browserCode <- codes[0]:
		default:
		}
		w.Header().Set("Referrer-Policy", "no-referrer")
		http.Redirect(w, r, destination, http.StatusSeeOther)
	})
}

// openBrowser launches the OS default browser. Any error is non-fatal: the
// code and URL are already printed for manual entry.
func openBrowser(uri string) error {
	var cmd *exec.Cmd
	switch runtime.GOOS {
	case "darwin":
		cmd = exec.Command("open", uri)
	case "windows":
		cmd = exec.Command("rundll32", "url.dll,FileProtocolHandler", uri)
	default:
		cmd = exec.Command("xdg-open", uri)
	}
	if err := cmd.Start(); err != nil {
		return err
	}
	go func() { _ = cmd.Wait() }()
	return nil
}

// cliLoopbackHost reports whether host is a literal loopback address, the only
// scheme/authority combination where plain HTTP is acceptable.
func cliLoopbackHost(host string) bool {
	host = strings.ToLower(strings.TrimSuffix(host, "."))
	if host == "localhost" {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

// checkVerificationURI requires the server's browser URL to be the same
// scheme and authority as the API the caller selected, exactly /cli/activate,
// with no credentials, fragment, or escaped-path trickery. The automatic
// handoff must carry exactly one opaque clr_ request reference; the manual
// flow must carry no query at all.
func checkVerificationURI(apiBase, uri string, automatic bool) error {
	api, err := url.Parse(apiBase)
	if err != nil {
		return err
	}
	target, err := url.Parse(uri)
	if err != nil {
		return errors.New("Canter returned an invalid verification URL")
	}
	if target.User != nil || target.Fragment != "" || target.ForceQuery ||
		target.RawPath != "" || target.Opaque != "" ||
		target.Scheme != api.Scheme || target.Host != api.Host || target.Path != "/cli/activate" {
		return errors.New("Canter returned an untrusted verification URL")
	}
	if target.Scheme == "http" && !cliLoopbackHost(target.Hostname()) {
		return errors.New("Canter returned an untrusted verification URL")
	}
	if automatic {
		query := target.Query()
		requests, ok := query["request"]
		if len(query) != 1 || !ok || len(requests) != 1 || !cliRequestIDPattern.MatchString(requests[0]) {
			return errors.New("Canter returned an untrusted verification URL")
		}
	} else if target.RawQuery != "" {
		return errors.New("Canter returned an untrusted verification URL")
	}
	return nil
}

// validCLIDeviceAnswer checks every server-supplied displayable or consumable
// value before anything is printed, opened, or stored.
func validCLIDeviceAnswer(device cliDeviceStart, automatic bool) error {
	if !validCLISecret(device.DeviceCode) {
		return errors.New("Canter returned a malformed device code")
	}
	if device.UserCode != "" && !cliUserCodeFormat.MatchString(device.UserCode) {
		return errors.New("Canter returned a malformed user code")
	}
	if !automatic && device.UserCode == "" {
		return errors.New("Canter returned no sign-in code for the manual flow")
	}
	if device.ExpiresAt.IsZero() || device.ExpiresAt.After(time.Now().Add(15*time.Minute+30*time.Second)) {
		return errors.New("Canter returned an implausible device expiry")
	}
	return nil
}

func validCLITokenValue(token string) bool {
	return strings.HasPrefix(token, "canter_cli_") && validCLISecret(strings.TrimPrefix(token, "canter_cli_"))
}

// cliDisplayText strips control characters so remote fields that reach the
// terminal can never inject escapes or newlines.
func cliDisplayText(value string) string {
	return strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return -1
		}
		return r
	}, strings.TrimSpace(value))
}

// retryAfterDelay parses Retry-After in seconds or HTTP-date form. The result
// is never shorter than the server's requested poll interval and never sooner
// than the header asks for; unrepresentable waits resolve only through
// context cancellation.
func retryAfterDelay(header string, interval time.Duration) time.Duration {
	delay := interval
	if header = strings.TrimSpace(header); header != "" {
		if seconds, err := strconv.ParseInt(header, 10, 64); err == nil && seconds > 0 {
			if seconds >= math.MaxInt64/int64(time.Second) {
				delay = math.MaxInt64
			} else if requested := time.Duration(seconds) * time.Second; requested > delay {
				delay = requested
			}
		} else if at, err := http.ParseTime(header); err == nil {
			if until := time.Until(at); until > delay {
				delay = until
			}
		}
	}
	return delay
}

func cliLogin(args []string) error {
	fs := flag.NewFlagSet("login", flag.ContinueOnError)
	api := fs.String("api-url", envOr("CANTER_API_URL", "https://canter.dev"), "Canter control-plane URL")
	noBrowser := fs.Bool("no-browser", false, "manual mode: print a code to type instead of the automatic same-machine browser handoff")
	configDir := fs.String("config-dir", "", "override the credential directory")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() > 0 {
		return errors.New("unexpected positional arguments")
	}
	if flagSet(fs, "api-url") && strings.TrimSpace(*api) == "" {
		return errors.New("--api-url requires a URL")
	}
	if runtime.GOOS == "windows" {
		return errors.New("canter login cannot safely store credentials on Windows in this release")
	}
	path, err := cliConfigPath(*configDir)
	if err != nil {
		return err
	}
	if err := checkCLIConfigPath(path); err != nil {
		return err
	}
	client, err := canter.New(*api, nil)
	if err != nil {
		return err
	}
	automatic := !*noBrowser
	// The loopback listener must exist before the request is started so the
	// registered port/state already answers when the browser finishes.
	var listener net.Listener
	var callbackState string
	if automatic {
		listener, err = net.Listen("tcp4", "127.0.0.1:0")
		if err != nil {
			return fmt.Errorf("could not open a local callback listener for the browser handoff: %w", err)
		}
		defer listener.Close()
		callbackState, err = cliRandomSecret()
		if err != nil {
			return err
		}
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	transport := cliHTTP()
	startBody := map[string]any{}
	if automatic {
		startBody["callbackPort"] = listener.Addr().(*net.TCPAddr).Port
		startBody["callbackState"] = callbackState
	}
	var device cliDeviceStart
	if _, _, err := cliJSON(ctx, transport, http.MethodPost, client.BaseURL()+"/v1/cli/device/start", "", startBody, &device); err != nil {
		return err
	}
	if err := validCLIDeviceAnswer(device, automatic); err != nil {
		return err
	}
	if err := checkVerificationURI(client.BaseURL(), device.VerificationURI, automatic); err != nil {
		return err
	}
	browserCode := make(chan string, 1)
	if automatic {
		fmt.Printf("Opening %s to finish signing in.\n", device.VerificationURI)
		server := &http.Server{
			Handler:           cliCallbackHandler(listener.Addr().String(), callbackState, cliCallbackAppURL(client.BaseURL()), browserCode),
			ReadHeaderTimeout: 5 * time.Second,
			ReadTimeout:       10 * time.Second,
			IdleTimeout:       30 * time.Second,
		}
		go func() { _ = server.Serve(listener) }()
		defer server.Close()
		if err := openBrowser(device.VerificationURI); err != nil {
			fmt.Fprintln(os.Stderr, "canter: could not open a browser; open", device.VerificationURI, "in this machine's browser")
		}
	} else {
		fmt.Printf("Open %s and enter code %s.\n", device.VerificationURI, device.UserCode)
	}
	interval := time.Duration(device.IntervalSeconds) * time.Second
	if interval < time.Second {
		interval = time.Second
	}
	if interval > 30*time.Second {
		interval = 30 * time.Second
	}
	if !device.ExpiresAt.IsZero() {
		deadline, cancel := context.WithDeadline(ctx, device.ExpiresAt.Add(30*time.Second))
		defer cancel()
		ctx = deadline
	}
	var proof string
	for {
		// The browser code arrives through the loopback callback at any
		// moment; polls include it as soon as the same machine delivered it.
		if proof == "" {
			select {
			case proof = <-browserCode:
			default:
			}
		}
		body := map[string]any{"deviceCode": device.DeviceCode}
		if proof != "" {
			body["browserCode"] = proof
		}
		var poll cliDevicePoll
		code, headers, _ := cliJSON(ctx, transport, http.MethodPost, client.BaseURL()+"/v1/cli/device/token", "", body, &poll)
		switch {
		case code == http.StatusTooManyRequests:
			if !sleepCtx(ctx, retryAfterDelay(headers.Get("Retry-After"), interval)) {
				return ctx.Err()
			}
			continue
		case code == 0 || code >= 500:
			// Transient transport or server trouble: keep polling until the
			// device deadline rather than abandoning an in-flight login.
			if !sleepCtx(ctx, interval) {
				return ctx.Err()
			}
			continue
		case code != http.StatusOK:
			return fmt.Errorf("Canter sign-in failed (HTTP %d)", code)
		}
		switch poll.Status {
		case "ready":
			if !validCLITokenValue(poll.Token) || poll.ExpiresAt.IsZero() {
				return errors.New("Canter returned a malformed credential")
			}
			if err := printable(poll.Token); err != nil {
				return errors.New("Canter returned a malformed credential")
			}
			if err := storeCLILogin(path, cliLoginFile{APIURL: client.BaseURL(), Token: poll.Token, ExpiresAt: poll.ExpiresAt}); err != nil {
				return err
			}
			fmt.Printf("Signed in as %s.\n", cliDisplayText(poll.Email))
			return nil
		case "denied":
			return errors.New("the login request was denied in the browser")
		case "expired":
			return errors.New("the login request expired; run canter login again")
		case "pending_identity", "pending_card", "pending_browser":
			if !sleepCtx(ctx, interval) {
				return ctx.Err()
			}
		default:
			return errors.New("Canter returned an unexpected sign-in response")
		}
	}
}

func sleepCtx(ctx context.Context, delay time.Duration) bool {
	timer := time.NewTimer(delay)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-timer.C:
		return true
	}
}

func cliLogout(args []string) error {
	fs := flag.NewFlagSet("logout", flag.ContinueOnError)
	api := fs.String("api-url", "", "Canter control-plane URL (must match the stored login)")
	configDir := fs.String("config-dir", "", "override the credential directory")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() > 0 {
		return errors.New("unexpected positional arguments")
	}
	if flagSet(fs, "api-url") && strings.TrimSpace(*api) == "" {
		return errors.New("--api-url requires a URL")
	}
	cfg, path, err := loadCLILogin(*configDir)
	if err != nil {
		return err
	}
	if cfg == nil {
		fmt.Println("Signed out.")
		return nil
	}
	bound, err := canter.New(cfg.APIURL, nil)
	if err != nil {
		return errors.New("stored Canter CLI login has an invalid API URL; run canter login again")
	}
	if strings.TrimSpace(*api) != "" {
		requested, err := canter.New(*api, nil)
		if err != nil {
			return err
		}
		if requested.BaseURL() != bound.BaseURL() {
			return errors.New("the stored Canter CLI login belongs to a different API URL; run canter login for this deployment")
		}
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	code, _, callErr := cliJSON(ctx, cliHTTP(), http.MethodDelete, bound.BaseURL()+"/v1/cli/session", cfg.Token, nil, nil)
	if callErr != nil {
		return fmt.Errorf("remote logout failed (%v); local credential kept", callErr)
	}
	if code != http.StatusNoContent {
		return fmt.Errorf("remote logout returned HTTP %d; local credential kept", code)
	}
	if err := removeCLILogin(path, cfg.Token); err != nil {
		return err
	}
	fmt.Println("Signed out.")
	return nil
}
