package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"os"
	"strings"
	"time"

	canter "github.com/canter0/canter-sdk-go"
)

// inspectCommand routes the read-only inspection groups: auth whoami,
// sandbox list, ci status and ci inspect. These commands only read through the
// provider-neutral agent boundary; they cannot mutate anything.
func inspectCommand(group string, args []string) error {
	if len(args) == 0 {
		inspectUsage(group)
		return errors.New("a subcommand is required")
	}
	sub := args[0]
	if sub == "help" || sub == "-h" || sub == "--help" {
		inspectUsage(group)
		return nil
	}
	switch group + "/" + sub {
	case "auth/whoami":
		return inspectAuthWhoami(args[1:])
	case "sandbox/list":
		return inspectSandboxList(args[1:])
	case "ci/status":
		return inspectCI(args[1:], false)
	case "ci/inspect":
		return inspectCI(args[1:], true)
	}
	inspectUsage(group)
	return fmt.Errorf("unknown command %q", group+" "+sub)
}

func inspectUsage(group string) {
	switch group {
	case "auth":
		fmt.Println(`Usage:
  canter auth whoami [--api-url URL] [--env-file PATH]

Print the account identity (GET /v1/me) for a personal API key selected from
ambient CANTER_API_KEY or the env file. Installation tokens are never used.`)
	case "sandbox":
		fmt.Println(`Usage:
  canter sandbox list [--workspace ID] [--api-url URL] [--env-file PATH]

Print the workspace sandbox listing. The workspace comes from --workspace,
then CANTER_WORKSPACE_ID, then the env file. An agent installation token can
infer it from the installation; a personal API key requires a workspace.`)
	case "ci":
		fmt.Println(`Usage:
  canter ci status  --workspace ID [--api-url URL] [--env-file PATH] [--access-token TOKEN]
  canter ci inspect --workspace ID --job ID [--api-url URL] [--env-file PATH] [--access-token TOKEN]

Print the CI overview or one job's detail document for a workspace.`)
	}
}

func parseInspect(fs *flag.FlagSet, args []string) error {
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return flag.ErrHelp
		}
		return err
	}
	if fs.NArg() > 0 {
		return errors.New("unexpected positional arguments")
	}
	// An explicitly blank --api-url is a caller error, not a request to fall
	// back to the env file, ambient env, or hosted default.
	if flagSet(fs, "api-url") && strings.TrimSpace(fs.Lookup("api-url").Value.String()) == "" {
		return errors.New("--api-url requires a URL")
	}
	return nil
}

// printable mirrors the SDK's fixed bearer check: trimmed, printable ASCII.
func printable(token string) error {
	for _, r := range token {
		if r < 0x21 || r > 0x7e {
			return errors.New("the Canter access token must be printable ASCII without whitespace")
		}
	}
	return nil
}

func ambientPersonal() string {
	return strings.TrimSpace(os.Getenv("CANTER_API_KEY"))
}

func ambientInstall() string {
	return strings.TrimSpace(os.Getenv("CANTER_AGENT_ACCESS_TOKEN"))
}

func fileInstall(values map[string]string) string {
	return strings.TrimSpace(values["CANTER_AGENT_ACCESS_TOKEN"])
}

// selectToken applies the credential order: ambient personal, ambient install,
// env-file personal, env-file install. The first nonempty candidate wins and is
// never skipped for a later fallback.
func selectToken(values map[string]string) (token string, personal bool, err error) {
	for _, candidate := range []struct {
		token    string
		personal bool
	}{
		{ambientPersonal(), true},
		{ambientInstall(), false},
		{strings.TrimSpace(values["CANTER_API_KEY"]), true},
		{fileInstall(values), false},
	} {
		if candidate.token == "" {
			continue
		}
		if err := printable(candidate.token); err != nil {
			return "", false, err
		}
		return candidate.token, candidate.personal, nil
	}
	return "", false, fmt.Errorf("provide CANTER_API_KEY or an agent token (ambient or in the env file): %w", errNoInspectionToken)
}

// storedCLILogin loads the stored browser login used as the final fallback
// when no ambient, env-file, or flag token was configured. A missing file
// reports the same no-token condition so callers keep one error path.
func storedCLILogin(configDir string) (*cliLoginFile, error) {
	cfg, _, err := loadCLILogin(configDir)
	if err != nil {
		return nil, err
	}
	if cfg == nil {
		return nil, errNoInspectionToken
	}
	if !cfg.ExpiresAt.IsZero() && !time.Now().Before(cfg.ExpiresAt) {
		return nil, errors.New("the stored Canter CLI login expired; run canter login again")
	}
	return cfg, nil
}

// useStoredCLILogin binds the saved credential to its own recorded API URL.
// Any explicit URL source (flag, env file, ambient) must name that same
// deployment, or the saved token would be sent somewhere it was not issued
// for. The returned client is the one callers must use.
func useStoredCLILogin(client *canter.Client, apiFlag string, values map[string]string, configDir string) (*canter.Client, string, error) {
	saved, err := storedCLILogin(configDir)
	if err != nil {
		return nil, "", err
	}
	bound, err := canter.New(saved.APIURL, nil)
	if err != nil {
		return nil, "", errors.New("stored Canter CLI login has an invalid API URL; run canter login again")
	}
	if (strings.TrimSpace(apiFlag) != "" || strings.TrimSpace(values["CANTER_API_URL"]) != "" || strings.TrimSpace(os.Getenv("CANTER_API_URL")) != "") && client.BaseURL() != bound.BaseURL() {
		return nil, "", errors.New("the stored Canter CLI login belongs to a different API URL; run canter login for this deployment")
	}
	return bound, saved.Token, nil
}

// inspectFlags registers the shared flags for the new read commands with
// empty defaults so --help and parse errors never print ambient env values.
func inspectFlags(fs *flag.FlagSet) (*string, *string, *string) {
	api := fs.String("api-url", "", "Canter control-plane URL")
	env := fs.String("env-file", "", "explicit credential file")
	configDir := fs.String("config-dir", "", "override the CLI login credential directory")
	return api, env, configDir
}

// inspectClient resolves the API URL as explicit flag > env file >
// CANTER_API_URL ambient > hosted default, then builds the SDK client. The
// stored login never influences the endpoint; the saved credential is bound
// to its recorded URL separately by useStoredCLILogin.
func inspectClient(apiFlag, envPath string) (*canter.Client, map[string]string, error) {
	values, err := readEnv(envPath)
	if err != nil {
		return nil, nil, err
	}
	api := strings.TrimSpace(apiFlag)
	if api == "" {
		api = strings.TrimSpace(values["CANTER_API_URL"])
	}
	if api == "" {
		api = envOr("CANTER_API_URL", "https://canter.dev")
	}
	client, err := canter.New(api, nil)
	if err != nil {
		return nil, nil, err
	}
	return client, values, nil
}

func inspectAuthWhoami(args []string) error {
	fs := flag.NewFlagSet("auth whoami", flag.ContinueOnError)
	api, env, configDir := inspectFlags(fs)
	if err := parseInspect(fs, args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return err
	}
	client, values, err := inspectClient(*api, *env)
	if err != nil {
		return err
	}
	// Personal keys only: ambient CANTER_API_KEY, then the env file. An
	// installation token must never call /v1/me. With neither configured,
	// fall back to the stored browser login.
	token := ambientPersonal()
	if token == "" {
		token = strings.TrimSpace(values["CANTER_API_KEY"])
	}
	if token == "" {
		var storedErr error
		client, token, storedErr = useStoredCLILogin(client, *api, values, *configDir)
		if storedErr != nil {
			if errors.Is(storedErr, errNoInspectionToken) {
				return errors.New("provide a personal CANTER_API_KEY (ambient or in the env file) or run canter login")
			}
			return storedErr
		}
	}
	if err := printable(token); err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	identity, err := client.Me(ctx, token)
	if err != nil {
		return err
	}
	return output(identity)
}

func inspectSandboxList(args []string) error {
	fs := flag.NewFlagSet("sandbox list", flag.ContinueOnError)
	api, env, configDir := inspectFlags(fs)
	workspace := fs.String("workspace", "", "workspace ID (falls back to CANTER_WORKSPACE_ID or the env file)")
	if err := parseInspect(fs, args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return err
	}
	client, values, err := inspectClient(*api, *env)
	if err != nil {
		return err
	}
	token, personal, err := selectToken(values)
	if errors.Is(err, errNoInspectionToken) {
		// Every ambient/env-file token source was empty; the stored browser
		// login is a human credential with the same workspace requirement.
		var storedErr error
		client, token, storedErr = useStoredCLILogin(client, *api, values, *configDir)
		if storedErr != nil {
			return storedErr
		}
		personal = true
		err = nil
	}
	if err != nil {
		return err
	}
	ws := strings.TrimSpace(*workspace)
	if ws == "" {
		ws = strings.TrimSpace(os.Getenv("CANTER_WORKSPACE_ID"))
	}
	if ws == "" {
		ws = strings.TrimSpace(values["CANTER_WORKSPACE_ID"])
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	if ws == "" {
		if personal {
			return errors.New("sandbox list requires --workspace with a personal API key")
		}
		identity, err := client.WhoAmI(ctx, token)
		if err != nil {
			return err
		}
		ws = identity.Installation.WorkspaceID
		if ws == "" {
			return errors.New("the agent installation did not report a workspace")
		}
	}
	list, err := client.ListSandboxes(ctx, token, ws)
	if err != nil {
		return err
	}
	return output(list)
}

func inspectCI(args []string, detail bool) error {
	name := "ci status"
	if detail {
		name = "ci inspect"
	}
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	api, env, configDir := inspectFlags(fs)
	workspace := fs.String("workspace", "", "workspace ID (required)")
	var job *string
	if detail {
		job = fs.String("job", "", "CI job ID (required)")
	}
	accessToken := fs.String("access-token", "", "explicit short-lived access token; use CANTER_API_KEY for a personal key")
	if err := parseInspect(fs, args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return err
	}
	if strings.TrimSpace(*workspace) == "" {
		return errors.New(name + " requires --workspace")
	}
	if detail && strings.TrimSpace(*job) == "" {
		return errors.New(name + " requires --job")
	}
	client, values, err := inspectClient(*api, *env)
	if err != nil {
		return err
	}
	var token string
	if flagSet(fs, "access-token") {
		if *accessToken == "" {
			// An explicitly empty value restricts selection to the env-file
			// agent token only.
			token = fileInstall(values)
			if token == "" {
				return errors.New("no agent token in the env file")
			}
		} else {
			// The flag value is used verbatim: boundary whitespace or other
			// malformed content is rejected, never trimmed or masked.
			token = *accessToken
		}
		if err := printable(token); err != nil {
			return err
		}
	} else {
		var err error
		token, _, err = selectToken(values)
		if errors.Is(err, errNoInspectionToken) {
			var storedErr error
			client, token, storedErr = useStoredCLILogin(client, *api, values, *configDir)
			if storedErr != nil {
				return storedErr
			}
			err = nil
		}
		if err != nil {
			return err
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	if detail {
		document, err := client.InspectCIJob(ctx, token, *workspace, *job)
		if err != nil {
			return err
		}
		return output(document)
	}
	document, err := client.InspectCI(ctx, token, *workspace)
	if err != nil {
		return err
	}
	return output(document)
}
