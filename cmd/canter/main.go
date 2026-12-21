package main

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	canter "github.com/canter0/canter-sdk-go"
)

const version = "0.5.0"

func main() {
	if err := run(os.Args[1:]); err != nil && !errors.Is(err, flag.ErrHelp) {
		fmt.Fprintln(os.Stderr, "canter:", err)
		var exitErr sandboxExitError
		if errors.As(err, &exitErr) && exitErr.code >= 1 && exitErr.code <= 255 {
			os.Exit(exitErr.code)
		}
		os.Exit(1)
	}
}

func run(args []string) error {
	if len(args) == 0 {
		usage()
		return errors.New("a command is required")
	}
	switch args[0] {
	case "version", "--version":
		fmt.Println(version)
		return nil
	case "discover":
		return discover(args[1:])
	case "connect":
		return connect(args[1:])
	case "vps":
		return vpsCommand(args[1:])
	case "refresh":
		return refresh(args[1:])
	case "whoami":
		return authenticated("whoami", args[1:], func(ctx context.Context, client *canter.Client, token string) (any, error) {
			return client.WhoAmI(ctx, token)
		})
	case "bootstrap":
		return authenticated("bootstrap", args[1:], func(ctx context.Context, client *canter.Client, token string) (any, error) {
			return client.BootstrapDocument(ctx, token)
		})
	case "login":
		return cliLogin(args[1:])
	case "logout":
		return cliLogout(args[1:])
	case "auth", "ci", "sandbox":
		return inspectCommand(args[0], args[1:])
	case "mcp":
		return mcpConfig(args[1:])
	case "help", "--help", "-h":
		usage()
		return nil
	default:
		usage()
		return fmt.Errorf("unknown command %q", args[0])
	}
}

func usage() {
	fmt.Println(`Canter CLI

Usage:
  canter discover      [--api-url https://canter.dev]
  canter connect       --env-file PATH [--name NAME] [--harness NAME]
  canter refresh       --env-file PATH
  canter whoami        --env-file PATH
  canter bootstrap     --env-file PATH
  canter mcp           --env-file PATH
  canter login         [--no-browser] [--api-url URL]
  canter logout        [--api-url URL]
  canter auth whoami   [--env-file PATH]
  canter sandbox list  [--workspace ID] [--env-file PATH]
  canter sandbox help  Create, run, follow, stop, sleep, wake and delete sandboxes
  canter vps connect   VPS_ID
  canter ci status     --workspace ID [--env-file PATH] [--access-token TOKEN]
  canter ci inspect    --workspace ID --job ID [--env-file PATH] [--access-token TOKEN]
  canter version

VPS access uses your browser login and a device key kept on this computer.
The CLI cannot approve Changes or call raw infrastructure providers.`)
}

func common(fs *flag.FlagSet) (*string, *string) {
	api := fs.String("api-url", envOr("CANTER_API_URL", "https://canter.dev"), "Canter control-plane URL")
	env := fs.String("env-file", "", "explicit credential file")
	return api, env
}

func connect(args []string) error {
	fs := flag.NewFlagSet("connect", flag.ContinueOnError)
	api, env := common(fs)
	name := fs.String("name", "Codex", "durable installation name")
	harness := fs.String("harness", "codex", "agent harness")
	instance := fs.String("client-instance", defaultInstance(), "conversation or process identifier")
	timeout := fs.Duration("timeout", 10*time.Minute, "human authorization deadline")
	if err := fs.Parse(args); err != nil {
		return err
	}
	client, err := canter.New(*api, nil)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), *timeout)
	defer cancel()
	device, err := client.BeginDeviceAuthorization(ctx, canter.BeginInput{Name: *name, Harness: *harness, Authority: canter.Authority{Inspect: true, Draft: true, ApplyMode: "human-approval-required"}})
	if err != nil {
		return err
	}
	if err := output(map[string]any{"status": "waiting-for-human", "userCode": device.UserCode, "verificationUri": device.VerificationURI, "expiresAt": device.ExpiresAt}); err != nil {
		return err
	}
	pair, err := client.PollDevice(ctx, device, *instance)
	if err != nil {
		return err
	}
	return finish(client, pair, *env)
}

func refresh(args []string) error {
	fs := flag.NewFlagSet("refresh", flag.ContinueOnError)
	api, env := common(fs)
	instance := fs.String("client-instance", defaultInstance(), "conversation or process identifier")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *env == "" {
		return errors.New("refresh requires --env-file so credential rotation is atomic")
	}
	release, err := lockCredentialFile(*env, 20*time.Second)
	if err != nil {
		return err
	}
	defer release()
	values, err := readEnv(*env)
	if err != nil {
		return err
	}
	if values["CANTER_API_URL"] != "" && !flagSet(fs, "api-url") {
		*api = values["CANTER_API_URL"]
	}
	token := values["CANTER_AGENT_REFRESH_TOKEN"]
	if token == "" {
		token = values["CANTER_REFRESH_TOKEN"]
	}
	if token == "" {
		return errors.New("credential file has no refresh token")
	}
	client, err := canter.New(*api, nil)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	pair, err := client.Refresh(ctx, token, *instance)
	if err != nil {
		return err
	}
	return finish(client, pair, *env)
}

func authenticated(name string, args []string, call func(context.Context, *canter.Client, string) (any, error)) error {
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	api, env := common(fs)
	if err := fs.Parse(args); err != nil {
		return err
	}
	values, err := readEnv(*env)
	if err != nil {
		return err
	}
	if values["CANTER_API_URL"] != "" && !flagSet(fs, "api-url") {
		*api = values["CANTER_API_URL"]
	}
	token := envOr("CANTER_AGENT_ACCESS_TOKEN", values["CANTER_AGENT_ACCESS_TOKEN"])
	if token == "" {
		token = values["CANTER_ACCESS_TOKEN"]
	}
	if token == "" {
		return errors.New("provide --env-file containing CANTER_AGENT_ACCESS_TOKEN")
	}
	client, err := canter.New(*api, nil)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	result, err := call(ctx, client, token)
	if err != nil {
		return err
	}
	return output(result)
}

func mcpConfig(args []string) error {
	fs := flag.NewFlagSet("mcp", flag.ContinueOnError)
	api, env := common(fs)
	if err := fs.Parse(args); err != nil {
		return err
	}
	values, err := readEnv(*env)
	if err != nil {
		return err
	}
	if values["CANTER_API_URL"] != "" && !flagSet(fs, "api-url") {
		*api = values["CANTER_API_URL"]
	}
	client, err := canter.New(*api, nil)
	if err != nil {
		return err
	}
	return output(map[string]any{"transport": "streamable-http", "url": client.MCPURL(), "headers": map[string]string{"Authorization": "Bearer ${CANTER_AGENT_ACCESS_TOKEN}"}, "credentialEnvFile": *env})
}

func discover(args []string) error {
	fs := flag.NewFlagSet("discover", flag.ContinueOnError)
	api := fs.String("api-url", "", "Canter website or API URL (default: CANTER_API_URL or https://canter.dev)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if !flagSet(fs, "api-url") {
		*api = envOr("CANTER_API_URL", "https://canter.dev")
	}
	parsed, err := url.Parse(strings.TrimSpace(*api))
	if err != nil || (parsed.Scheme != "http" && parsed.Scheme != "https") || parsed.Hostname() == "" || parsed.User != nil || parsed.ForceQuery || parsed.RawQuery != "" || parsed.Fragment != "" {
		return errors.New("Canter URL must be an absolute http or https URL without credentials, query, or fragment")
	}
	endpoint := url.URL{Scheme: parsed.Scheme, Host: parsed.Host, Path: "/.well-known/canter"}
	client := &http.Client{Timeout: 20 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	request, err := http.NewRequest(http.MethodGet, endpoint.String(), nil)
	if err != nil {
		return err
	}
	response, err := client.Do(request)
	if err != nil {
		return err
	}
	defer response.Body.Close()
	if response.StatusCode < 200 || response.StatusCode >= 300 {
		return fmt.Errorf("discovery returned HTTP %d", response.StatusCode)
	}
	_, err = io.Copy(os.Stdout, io.LimitReader(response.Body, 4<<20))
	return err
}

func finish(client *canter.Client, pair canter.TokenPair, envPath string) error {
	if envPath == "" {
		return output(map[string]any{"credentials": pair, "mcpUrl": client.MCPURL(), "warning": "credentials were not persisted; rerun with --env-file PATH"})
	}
	if err := persistEnv(envPath, map[string]string{
		"CANTER_API_URL": client.BaseURL(), "CANTER_MCP_URL": client.MCPURL(),
		"CANTER_AGENT_ACCESS_TOKEN": pair.AccessToken, "CANTER_AGENT_REFRESH_TOKEN": pair.RefreshToken,
		"CANTER_AGENT_INSTALLATION_ID": pair.Installation.ID,
	}); err != nil {
		return err
	}
	return output(map[string]any{"connected": true, "installation": pair.Installation, "session": pair.Session, "credentialsWrittenTo": envPath, "mcpUrl": client.MCPURL()})
}

func readEnv(path string) (map[string]string, error) {
	values := map[string]string{}
	if path == "" {
		return values, nil
	}
	file, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	scanner := bufio.NewScanner(file)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		key, value, ok := strings.Cut(strings.TrimPrefix(line, "export "), "=")
		if !ok {
			continue
		}
		key, value = strings.TrimSpace(key), strings.TrimSpace(value)
		if len(value) >= 2 && value[0] == '\'' && value[len(value)-1] == '\'' {
			value = strings.ReplaceAll(value[1:len(value)-1], `'"'"'`, `'`)
		} else if len(value) >= 2 && value[0] == '"' && value[len(value)-1] == '"' {
			value = value[1 : len(value)-1]
		}
		values[key] = value
	}
	return values, scanner.Err()
}

func persistEnv(path string, values map[string]string) error {
	if path == "" {
		return errors.New("credential path is required")
	}
	if info, err := os.Lstat(path); err == nil && info.Mode()&os.ModeSymlink != 0 {
		return errors.New("refusing to write credentials through a symbolic link")
	} else if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	managed := map[string]bool{"CANTER_ACCESS_TOKEN": true, "CANTER_REFRESH_TOKEN": true}
	for key := range values {
		managed[key] = true
	}
	var lines []string
	if raw, err := os.ReadFile(path); err == nil {
		for _, line := range strings.Split(strings.TrimSuffix(string(raw), "\n"), "\n") {
			key, _, ok := strings.Cut(strings.TrimPrefix(strings.TrimSpace(line), "export "), "=")
			if !ok || !managed[strings.TrimSpace(key)] {
				lines = append(lines, line)
			}
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	keys := make([]string, 0, len(values))
	for key := range values {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	if len(lines) > 0 && lines[len(lines)-1] != "" {
		lines = append(lines, "")
	}
	lines = append(lines, "# Canter agent credentials. Treat this file as a secret.")
	for _, key := range keys {
		lines = append(lines, key+"="+shellQuote(values[key]))
	}
	temporary, err := os.CreateTemp(filepath.Dir(path), ".canter-agent-env-*")
	if err != nil {
		return err
	}
	temporaryPath := temporary.Name()
	defer os.Remove(temporaryPath)
	if err := temporary.Chmod(0o600); err != nil {
		temporary.Close()
		return err
	}
	if _, err := temporary.WriteString(strings.Join(lines, "\n") + "\n"); err != nil {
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

func lockCredentialFile(path string, timeout time.Duration) (func(), error) {
	lock := path + ".lock"
	deadline := time.Now().Add(timeout)
	for {
		file, err := os.OpenFile(lock, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
		if err == nil {
			_, _ = fmt.Fprintf(file, "%d\n", os.Getpid())
			_ = file.Close()
			return func() { _ = os.Remove(lock) }, nil
		}
		if !errors.Is(err, os.ErrExist) {
			return nil, err
		}
		if info, statErr := os.Stat(lock); statErr == nil && time.Since(info.ModTime()) > 2*time.Minute {
			_ = os.Remove(lock)
			continue
		}
		if time.Now().After(deadline) {
			return nil, errors.New("timed out waiting for credential rotation lock")
		}
		time.Sleep(100 * time.Millisecond)
	}
}

func shellQuote(value string) string { return "'" + strings.ReplaceAll(value, "'", `'"'"'`) + "'" }
func envOr(key, fallback string) string {
	if value := strings.TrimSpace(os.Getenv(key)); value != "" {
		return value
	}
	return fallback
}
func defaultInstance() string {
	host, _ := os.Hostname()
	if host == "" {
		host = "unknown"
	}
	return "cli/" + host
}
func flagSet(fs *flag.FlagSet, name string) bool {
	found := false
	fs.Visit(func(item *flag.Flag) {
		if item.Name == name {
			found = true
		}
	})
	return found
}
func output(value any) error {
	encoder := json.NewEncoder(os.Stdout)
	encoder.SetIndent("", "  ")
	return encoder.Encode(value)
}
