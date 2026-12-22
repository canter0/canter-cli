package main

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	canter "github.com/canter0/canter-sdk-go"
)

type sandboxExitError struct{ code int }

func (e sandboxExitError) Error() string {
	return fmt.Sprintf("sandbox command exited with status %d", e.code)
}

func quoteSandboxArg(arg string) string {
	return "'" + strings.ReplaceAll(arg, "'", "'\\''") + "'"
}

// splitSandboxFlags reorders options before fixed positional arguments. It
// checks which flags consume a value; everything after the first
// -- is command payload and is never interpreted as a CLI flag.
func splitSandboxFlags(fs *flag.FlagSet, args []string) (flags, positional, command []string, err error) {
	for i := 0; i < len(args); i++ {
		arg := args[i]
		if arg == "--" {
			if fs.Name() != "sandbox run" {
				return nil, nil, nil, errors.New("only sandbox run accepts a command after --")
			}
			return flags, positional, append([]string(nil), args[i+1:]...), nil
		}
		if strings.HasPrefix(arg, "-") && arg != "-" {
			flags = append(flags, arg)
			name := strings.TrimLeft(strings.SplitN(arg, "=", 2)[0], "-")
			if f := fs.Lookup(name); f != nil && !strings.Contains(arg, "=") {
				if b, ok := f.Value.(interface{ IsBoolFlag() bool }); ok && b.IsBoolFlag() {
					continue
				}
				if i+1 >= len(args) || args[i+1] == "--" {
					return nil, nil, nil, fmt.Errorf("missing value for --%s", name)
				}
				i++
				flags = append(flags, args[i])
			}
			continue
		}
		positional = append(positional, arg)
	}
	return flags, positional, nil, nil
}

func parseSandboxFlags(fs *flag.FlagSet, args []string) (positional, command []string, err error) {
	flags, positional, command, err := splitSandboxFlags(fs, args)
	if err != nil {
		return nil, nil, err
	}
	if err := fs.Parse(append(flags, positional...)); err != nil {
		return nil, nil, err
	}
	if fs.NArg() != len(positional) {
		return nil, nil, errors.New("unexpected positional arguments")
	}
	if flagSet(fs, "idempotency-key") && fs.Lookup("idempotency-key").Value.String() == "" {
		return nil, nil, errors.New("--idempotency-key requires a nonempty key")
	}
	return fs.Args(), command, nil
}

func sandboxHelp() {
	fmt.Println(`Usage:
  canter sandbox list [--workspace ID] [--api-url URL] [--env-file PATH]
  canter sandbox create [--workspace ID] [--name NAME] [--size free-1x1] [--allow-paid] [--idempotency-key KEY] [--wait]
  canter sandbox get ID [--workspace ID]
  canter sandbox run ID [--workspace ID] [--detach] [--idempotency-key KEY] [--timeout-seconds N] [--cwd PATH] -- COMMAND [ARG ...]
  canter sandbox job ID JOB [--workspace ID] [--follow] [--offset N]
  canter sandbox stop ID JOB [--workspace ID]
  canter sandbox sleep ID [--workspace ID] [--wait]
  canter sandbox wake ID [--workspace ID] [--allow-paid] [--wait]
  canter sandbox delete ID --yes [--workspace ID] [--wait]

Use a personal API key, agent token or browser CLI credential. Browser login is
read-only until you deliberately approve it in Account security > Connected
CLI devices > Allow free sandboxes. That grant can create and control only
newly created free-1x1 machines and stop only commands submitted under the
same grant. The workspace comes from --workspace, then CANTER_WORKSPACE_ID,
then the explicit env file. Paid sizes require separate authority and
--allow-paid. Use job --follow to resume output without rerunning a command.`)
}

func validateSandboxFlagValues(fs *flag.FlagSet, workspace string) error {
	if flagSet(fs, "api-url") && strings.TrimSpace(fs.Lookup("api-url").Value.String()) == "" {
		return errors.New("--api-url requires a URL")
	}
	if flagSet(fs, "workspace") && strings.TrimSpace(workspace) == "" {
		return errors.New("--workspace requires a workspace ID")
	}
	return nil
}

type sandboxInvocation struct {
	client    *canter.Client
	token     string
	workspace string
}

func sandboxCommonFlags(fs *flag.FlagSet) (api, env, configDir, workspace *string) {
	api, env, configDir = inspectFlags(fs)
	workspace = fs.String("workspace", "", "workspace ID (falls back to CANTER_WORKSPACE_ID or the env file)")
	return api, env, configDir, workspace
}

func prepareSandboxInvocation(apiFlag, envPath, configDir, workspaceFlag string) (sandboxInvocation, error) {
	client, values, err := inspectClient(apiFlag, envPath)
	if err != nil {
		return sandboxInvocation{}, err
	}
	token, _, err := selectToken(values)
	if errors.Is(err, errNoInspectionToken) {
		var storedErr error
		client, token, storedErr = useStoredCLILogin(client, apiFlag, values, configDir)
		if storedErr != nil {
			return sandboxInvocation{}, fmt.Errorf("sandbox login: %w", storedErr)
		}
		err = nil
	}
	if err != nil {
		return sandboxInvocation{}, err
	}
	workspace := strings.TrimSpace(workspaceFlag)
	if workspace == "" {
		workspace = strings.TrimSpace(os.Getenv("CANTER_WORKSPACE_ID"))
	}
	if workspace == "" {
		workspace = strings.TrimSpace(values["CANTER_WORKSPACE_ID"])
	}
	if workspace == "" {
		return sandboxInvocation{}, errors.New("sandbox commands require --workspace, CANTER_WORKSPACE_ID, or the env file")
	}
	return sandboxInvocation{client: client, token: token, workspace: workspace}, nil
}

func sandboxContext(timeout time.Duration) (context.Context, context.CancelFunc) {
	notify, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	ctx, cancel := context.WithTimeout(notify, timeout)
	return ctx, func() { cancel(); stop() }
}

func sandboxOperationKey(explicit string) (string, error) {
	if explicit != "" {
		return explicit, nil
	}
	raw := make([]byte, 16)
	if _, err := rand.Read(raw); err != nil {
		return "", err
	}
	return hex.EncodeToString(raw), nil
}

func reportUncertainPost(action, key string, err error) error {
	var api *canter.APIError
	if !errors.As(err, &api) || api.Status >= 500 {
		fmt.Fprintf(os.Stderr, "The %s result is uncertain. Do not resubmit blindly; inspect first. Operation key: %s\n", action, key)
	}
	return err
}

func validateSandboxPositionals(positional []string, count int, label string) error {
	if len(positional) != count {
		return fmt.Errorf("sandbox %s requires %d positional ID%s", label, count, map[bool]string{true: "", false: "s"}[count == 1])
	}
	return nil
}

func sandboxCreate(args []string) error {
	fs := flag.NewFlagSet("sandbox create", flag.ContinueOnError)
	api, env, configDir, workspace := sandboxCommonFlags(fs)
	name := fs.String("name", "", "sandbox name")
	size := fs.String("size", "free-1x1", "sandbox size")
	keyFlag := fs.String("idempotency-key", "", "creation idempotency key")
	wait := fs.Bool("wait", false, "wait until ready")
	allowPaid := fs.Bool("allow-paid", false, "permit an explicitly selected paid size")
	positional, _, err := parseSandboxFlags(fs, args)
	if err != nil {
		if errors.Is(err, flag.ErrHelp) {
			sandboxHelp()
			return nil
		}
		return err
	}
	if err := validateSandboxFlagValues(fs, *workspace); err != nil {
		return err
	}
	if len(positional) != 0 {
		return errors.New("sandbox create does not accept positional IDs")
	}
	inv, err := prepareSandboxInvocation(*api, *env, *configDir, *workspace)
	if err != nil {
		return err
	}
	if *size != "free-1x1" && !*allowPaid {
		return errors.New("paid sandbox creation requires both an explicit paid --size and --allow-paid")
	}
	key, err := sandboxOperationKey(*keyFlag)
	if err != nil {
		return err
	}
	if *name == "" {
		sum := sha256.Sum256([]byte(key))
		*name = "cli-" + hex.EncodeToString(sum[:])[:12]
	}
	ctx, cancel := sandboxContext(10 * time.Minute)
	defer cancel()
	created, err := inv.client.CreateSandbox(ctx, inv.token, inv.workspace, canter.SandboxCreateInput{Name: *name, Size: *size, IdempotencyKey: key, EnableIfNeeded: *size == "free-1x1"})
	if err != nil {
		return reportUncertainPost("sandbox create", key, err)
	}
	if *wait {
		fmt.Fprintf(os.Stderr, "sandbox %s\n", created.ID)
		created, err = inv.client.WaitSandbox(ctx, inv.token, inv.workspace, created.ID, "ready")
		if err != nil {
			return err
		}
	}
	return output(created)
}

func sandboxGet(args []string) error {
	fs := flag.NewFlagSet("sandbox get", flag.ContinueOnError)
	api, env, configDir, workspace := sandboxCommonFlags(fs)
	positional, _, err := parseSandboxFlags(fs, args)
	if err != nil {
		if errors.Is(err, flag.ErrHelp) {
			sandboxHelp()
			return nil
		}
		return err
	}
	if err := validateSandboxFlagValues(fs, *workspace); err != nil {
		return err
	}
	if err := validateSandboxPositionals(positional, 1, "get"); err != nil {
		return err
	}
	inv, err := prepareSandboxInvocation(*api, *env, *configDir, *workspace)
	if err != nil {
		return err
	}
	ctx, cancel := sandboxContext(10 * time.Minute)
	defer cancel()
	v, err := inv.client.GetSandbox(ctx, inv.token, inv.workspace, positional[0])
	if err != nil {
		return err
	}
	return output(v)
}

func sandboxRun(args []string) error {
	fs := flag.NewFlagSet("sandbox run", flag.ContinueOnError)
	api, env, configDir, workspace := sandboxCommonFlags(fs)
	detach := fs.Bool("detach", false, "print the job receipt without following output")
	keyFlag := fs.String("idempotency-key", "", "job idempotency key")
	timeoutSeconds := fs.Int("timeout-seconds", 0, "job timeout seconds")
	cwd := fs.String("cwd", "", "working directory")
	positional, command, err := parseSandboxFlags(fs, args)
	if err != nil {
		if errors.Is(err, flag.ErrHelp) {
			sandboxHelp()
			return nil
		}
		return err
	}
	if err := validateSandboxFlagValues(fs, *workspace); err != nil {
		return err
	}
	if err := validateSandboxPositionals(positional, 1, "run"); err != nil {
		return err
	}
	if len(command) == 0 {
		return errors.New("sandbox run requires -- followed by a command")
	}
	inv, err := prepareSandboxInvocation(*api, *env, *configDir, *workspace)
	if err != nil {
		return err
	}
	key, err := sandboxOperationKey(*keyFlag)
	if err != nil {
		return err
	}
	quoted := make([]string, len(command))
	for i, arg := range command {
		quoted[i] = quoteSandboxArg(arg)
	}
	ctx, cancel := sandboxContext(24*time.Hour + 15*time.Minute)
	defer cancel()
	job, err := inv.client.StartSandboxJob(ctx, inv.token, inv.workspace, positional[0], canter.SandboxJobInput{Command: strings.Join(quoted, " "), Directory: *cwd, TimeoutSeconds: *timeoutSeconds, IdempotencyKey: key})
	if err != nil {
		return reportUncertainPost("sandbox job submit", key, err)
	}
	if *detach {
		return output(job)
	}
	fmt.Fprintf(os.Stderr, "job %s\n", job.JobID)
	return followSandboxJob(ctx, inv, positional[0], job.JobID, 0)
}

func followSandboxJob(ctx context.Context, inv sandboxInvocation, sandboxID, jobID string, offset int64) error {
	receipt, err := inv.client.FollowSandboxJob(ctx, inv.token, inv.workspace, sandboxID, jobID, offset, os.Stdout)
	if err != nil {
		return err
	}
	if (receipt.Status == "completed" || receipt.Status == "failed") && receipt.ExitCode != nil && *receipt.ExitCode >= 1 && *receipt.ExitCode <= 255 {
		return sandboxExitError{code: *receipt.ExitCode}
	}
	if receipt.Status != "completed" {
		return fmt.Errorf("sandbox job did not complete successfully (status %s)", receipt.Status)
	}
	if receipt.ExitCode == nil {
		return errors.New("sandbox job completion did not include an exit code")
	}
	if *receipt.ExitCode != 0 {
		return errors.New("sandbox job returned an invalid exit code")
	}
	return nil
}

func sandboxJob(args []string) error {
	fs := flag.NewFlagSet("sandbox job", flag.ContinueOnError)
	api, env, configDir, workspace := sandboxCommonFlags(fs)
	follow := fs.Bool("follow", false, "follow output")
	offset := fs.Int64("offset", 0, "byte offset for --follow")
	positional, _, err := parseSandboxFlags(fs, args)
	if err != nil {
		if errors.Is(err, flag.ErrHelp) {
			sandboxHelp()
			return nil
		}
		return err
	}
	if err := validateSandboxFlagValues(fs, *workspace); err != nil {
		return err
	}
	if err := validateSandboxPositionals(positional, 2, "job"); err != nil {
		return err
	}
	if *offset < 0 || (flagSet(fs, "offset") && !*follow) {
		return errors.New("--offset must be nonnegative and requires --follow")
	}
	inv, err := prepareSandboxInvocation(*api, *env, *configDir, *workspace)
	if err != nil {
		return err
	}
	ctx, cancel := sandboxContext(24*time.Hour + 15*time.Minute)
	defer cancel()
	if *follow {
		return followSandboxJob(ctx, inv, positional[0], positional[1], *offset)
	}
	job, err := inv.client.GetSandboxJob(ctx, inv.token, inv.workspace, positional[0], positional[1])
	if err != nil {
		return err
	}
	return output(job)
}

func sandboxStop(args []string) error {
	fs := flag.NewFlagSet("sandbox stop", flag.ContinueOnError)
	api, env, configDir, workspace := sandboxCommonFlags(fs)
	positional, _, err := parseSandboxFlags(fs, args)
	if err != nil {
		if errors.Is(err, flag.ErrHelp) {
			sandboxHelp()
			return nil
		}
		return err
	}
	if err := validateSandboxFlagValues(fs, *workspace); err != nil {
		return err
	}
	if err := validateSandboxPositionals(positional, 2, "stop"); err != nil {
		return err
	}
	inv, err := prepareSandboxInvocation(*api, *env, *configDir, *workspace)
	if err != nil {
		return err
	}
	ctx, cancel := sandboxContext(10 * time.Minute)
	defer cancel()
	job, err := inv.client.StopSandboxJob(ctx, inv.token, inv.workspace, positional[0], positional[1])
	if err != nil {
		return err
	}
	return output(job)
}

func sandboxLifecycle(sub string, args []string) error {
	fs := flag.NewFlagSet("sandbox "+sub, flag.ContinueOnError)
	api, env, configDir, workspace := sandboxCommonFlags(fs)
	wait := fs.Bool("wait", false, "wait for the target state")
	yes := new(bool)
	allowPaid := new(bool)
	if sub == "delete" {
		yes = fs.Bool("yes", false, "confirm deletion")
	}
	if sub == "wake" {
		allowPaid = fs.Bool("allow-paid", false, "permit waking a paid sandbox")
	}
	positional, _, err := parseSandboxFlags(fs, args)
	if err != nil {
		if errors.Is(err, flag.ErrHelp) {
			sandboxHelp()
			return nil
		}
		return err
	}
	if err := validateSandboxFlagValues(fs, *workspace); err != nil {
		return err
	}
	if err := validateSandboxPositionals(positional, 1, sub); err != nil {
		return err
	}
	if sub == "delete" && !*yes {
		return errors.New("sandbox delete requires --yes")
	}
	inv, err := prepareSandboxInvocation(*api, *env, *configDir, *workspace)
	if err != nil {
		return err
	}
	ctx, cancel := sandboxContext(10 * time.Minute)
	defer cancel()
	id := positional[0]
	if sub == "wake" {
		v, err := inv.client.GetSandbox(ctx, inv.token, inv.workspace, id)
		if err != nil {
			return err
		}
		if v.Tier == "paid" && !*allowPaid {
			return errors.New("paid sandbox wake requires --allow-paid")
		}
	}
	switch sub {
	case "sleep":
		err = inv.client.SleepSandbox(ctx, inv.token, inv.workspace, id)
	case "wake":
		err = inv.client.WakeSandbox(ctx, inv.token, inv.workspace, id)
	case "delete":
		err = inv.client.DeleteSandbox(ctx, inv.token, inv.workspace, id)
	}
	if err != nil {
		return err
	}
	if *wait {
		phase := map[string]string{"sleep": "asleep", "wake": "ready", "delete": "deleted"}[sub]
		v, waitErr := inv.client.WaitSandbox(ctx, inv.token, inv.workspace, id, phase)
		if waitErr != nil {
			return waitErr
		}
		return output(v)
	}
	return output(map[string]any{"accepted": true, "operation": sub, "id": id})
}

func sandboxCommand(sub string, args []string) error {
	switch sub {
	case "create":
		return sandboxCreate(args)
	case "get":
		return sandboxGet(args)
	case "run":
		return sandboxRun(args)
	case "job":
		return sandboxJob(args)
	case "stop":
		return sandboxStop(args)
	case "sleep", "wake", "delete":
		return sandboxLifecycle(sub, args)
	}
	sandboxHelp()
	return fmt.Errorf("unknown sandbox command %q", sub)
}
