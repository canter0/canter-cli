package main

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"
	"golang.org/x/term"
)

var vpsID = regexp.MustCompile(`^vps_[a-zA-Z0-9_-]{16}$`)

type vpsInfo struct {
	ID, WorkspaceID, Phase, Source, PublicKey, Allowed, Address, HostFingerprint string
}

func vpsCommand(args []string) error {
	const usage = "Usage: canter vps connect VPS_ID"
	if len(args) == 0 || args[0] == "help" || args[0] == "--help" {
		fmt.Println(usage)
		return nil
	}
	if len(args) != 2 || args[0] != "connect" || !vpsID.MatchString(args[1]) {
		return errors.New(usage)
	}
	client, values, err := inspectClient("", "")
	if err != nil {
		return err
	}
	bound, token, err := useStoredCLILogin(client, "", values, "")
	if errors.Is(err, errNoInspectionToken) && term.IsTerminal(int(os.Stdin.Fd())) {
		fmt.Fprintln(os.Stderr, "Sign in to Canter to connect this computer.")
		if err := cliLogin([]string{"--api-url", client.BaseURL()}); err != nil {
			return err
		}
		bound, token, err = useStoredCLILogin(client, "", values, "")
	}
	if err != nil {
		if errors.Is(err, errNoInspectionToken) {
			return errors.New("run canter login first, then repeat this command")
		}
		return err
	}
	dir, err := cliConfigDir("")
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Minute)
	defer cancel()
	info, signer, err := waitForVPS(ctx, bound.BaseURL(), token, dir, args[1], openBrowser, 5*time.Second)
	if err != nil {
		return err
	}
	cancel()
	conn, err := dialVPS(info, signer, net.DialTimeout)
	if err != nil {
		return err
	}
	defer conn.Close()
	return vpsShell(conn)
}

// Publish the key only after a complete write. A concurrent first connection
// must use the winner's key, never replace a key already shown for review.
func deviceKey(path string, create bool) (ssh.Signer, error) {
	if err := checkCLIConfigPath(path); err != nil {
		return nil, err
	}
	data, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) && create {
		_, private, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			return nil, err
		}
		block, err := ssh.MarshalPrivateKey(private, "canter")
		if err != nil {
			return nil, err
		}
		f, err := os.CreateTemp(filepath.Dir(path), ".vps-*")
		if err != nil {
			return nil, err
		}
		defer os.Remove(f.Name())
		writeErr := pem.Encode(f, block)
		if err := f.Close(); err != nil {
			return nil, err
		}
		if writeErr != nil {
			return nil, writeErr
		}
		if err := os.Link(f.Name(), path); err != nil && !errors.Is(err, os.ErrExist) {
			return nil, err
		}
		return deviceKey(path, false)
	}
	if err != nil {
		return nil, errors.New("no local key for this server; reconnect from the paired computer")
	}
	defer clear(data)
	key, err := ssh.ParsePrivateKey(data)
	if err != nil || key.PublicKey().Type() != ssh.KeyAlgoED25519 {
		return nil, errors.New("could not load the local VPS key")
	}
	return key, nil
}

func waitForVPS(ctx context.Context, base, token, dir, id string, open func(string) error, interval time.Duration) (vpsInfo, ssh.Signer, error) {
	client := cliHTTP()
	// The VPS access rule is an IPv4 /32. On dual-stack networks the default
	// HTTP connection can otherwise report a different address family.
	transport := http.DefaultTransport.(*http.Transport).Clone()
	dialer := &net.Dialer{Timeout: 12 * time.Second}
	transport.DialContext = func(ctx context.Context, _, addr string) (net.Conn, error) {
		return dialer.DialContext(ctx, "tcp4", addr)
	}
	client.Transport = transport
	defer client.CloseIdleConnections()
	var signer ssh.Signer
	var public, workspace, last string
	for {
		var v vpsInfo
		code, _, err := cliJSON(ctx, client, http.MethodGet, base+"/v1/cli/vps/"+id, token, nil, &v)
		if err != nil || code != http.StatusOK {
			return v, nil, fmt.Errorf("cannot read this VPS (HTTP %d); check your login and server status", code)
		}
		if v.ID != id || v.WorkspaceID == "" || (workspace != "" && workspace != v.WorkspaceID) {
			return v, nil, errors.New("unexpected VPS identity")
		}
		workspace = v.WorkspaceID
		if signer == nil {
			keyName := fmt.Sprintf("vps-%x", sha256.Sum256([]byte(base+"/"+workspace+"/"+id)))
			signer, err = deviceKey(filepath.Join(dir, keyName), v.Phase == "drafted" && v.PublicKey == "")
			if err != nil {
				return v, nil, err
			}
			public = strings.TrimSpace(string(ssh.MarshalAuthorizedKey(signer.PublicKey())))
		}
		if v.PublicKey == "" && v.Phase == "drafted" {
			if last == "" {
				source, err := netip.ParseAddr(v.Source)
				if err != nil || !source.Is4() || !source.IsGlobalUnicast() || source.IsPrivate() {
					return v, nil, errors.New("pairing requires a public IPv4 connection")
				}
				origin, err := url.Parse(base)
				if err != nil {
					return v, nil, err
				}
				pair := &url.URL{Scheme: origin.Scheme, Host: origin.Host, Path: "/app/vps/" + id,
					RawQuery: url.Values{"workspace": {workspace}}.Encode()}
				link := pair.String() + "#" + url.Values{"key": {public}, "source": {v.Source}}.Encode()
				sum := sha256.Sum256([]byte(id + "\n" + public + "\n" + v.Source))
				fmt.Fprintf(os.Stderr, "Enter %x in Canter to pair this computer. Review the price before approving.\nDevice: %s\n", sum[:4], ssh.FingerprintSHA256(signer.PublicKey()))
				if err := open(link); err != nil {
					fmt.Fprintln(os.Stderr, "Open this address in your browser:", link)
				}
			}
			last = "pairing"
		} else {
			if v.PublicKey != public {
				return v, nil, errors.New("this server is paired to a different computer")
			}
			switch v.Phase {
			case "drafted":
				if last != v.Phase {
					fmt.Fprintln(os.Stderr, "Paired. Waiting for approval in Canter...")
				}
			case "queued", "creating":
				if last != v.Phase {
					fmt.Fprintln(os.Stderr, "Preparing the server...")
				}
			case "ready":
				if v.Allowed != v.Source+"/32" {
					return v, nil, errors.New("connect from the network approved for this server")
				}
				return v, signer, nil
			default:
				return v, nil, errors.New("this server is not available for connection")
			}
			last = v.Phase
		}
		if !sleepCtx(ctx, interval) {
			return v, nil, errors.New("stopped waiting; check Canter before reconnecting")
		}
	}
}

func dialVPS(v vpsInfo, signer ssh.Signer, dial func(string, string, time.Duration) (net.Conn, error)) (*ssh.Client, error) {
	addr, err := netip.ParseAddr(v.Address)
	if err != nil || !addr.Is4() || !addr.IsGlobalUnicast() || addr.IsPrivate() || v.HostFingerprint == "" {
		return nil, errors.New("server connection details are unavailable")
	}
	target := net.JoinHostPort(addr.String(), "22")
	c, err := dial("tcp", target, 12*time.Second)
	if err != nil {
		return nil, fmt.Errorf("could not reach the server: %w", err)
	}
	c.SetDeadline(time.Now().Add(15 * time.Second))
	client, channels, requests, err := ssh.NewClientConn(c, target, &ssh.ClientConfig{
		User: "canter", Auth: []ssh.AuthMethod{ssh.PublicKeys(signer)},
		HostKeyAlgorithms: []string{ssh.KeyAlgoED25519},
		HostKeyCallback: func(_ string, _ net.Addr, key ssh.PublicKey) error {
			if ssh.FingerprintSHA256(key) != v.HostFingerprint {
				return errors.New("server identity does not match Canter")
			}
			return nil
		},
	})
	if err != nil {
		c.Close()
		return nil, fmt.Errorf("could not establish a verified session: %w", err)
	}
	c.SetDeadline(time.Time{})
	return ssh.NewClient(client, channels, requests), nil
}

func vpsShell(client *ssh.Client) error {
	session, err := client.NewSession()
	if err != nil {
		return err
	}
	defer session.Close()
	session.Stdout, session.Stderr = os.Stdout, os.Stderr
	input, err := session.StdinPipe()
	if err != nil {
		return err
	}
	fd := int(os.Stdin.Fd())
	if term.IsTerminal(fd) {
		width, height, err := term.GetSize(fd)
		if err != nil {
			return err
		}
		if err := session.RequestPty("xterm-256color", height, width, ssh.TerminalModes{}); err != nil {
			return err
		}
		state, err := term.MakeRaw(fd)
		if err != nil {
			return err
		}
		defer term.Restore(fd, state)
	}
	if err := session.Shell(); err != nil {
		return err
	}
	go func() {
		_, _ = io.Copy(input, os.Stdin)
		_ = input.Close()
	}()
	return session.Wait()
}
