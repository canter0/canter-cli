package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
)

func TestVPSConnectionUsesOneLocalIdentity(t *testing.T) {
	const id = "vps_A1B2C3D4E5F6G7H8"
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	var key atomic.Value
	var polls atomic.Int32
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "GET" || r.URL.Path != "/v1/cli/vps/"+id || r.Header.Get("Authorization") != "Bearer local-test" {
			t.Errorf("unexpected request: %s %s", r.Method, r.URL.Path)
			w.WriteHeader(400)
			return
		}
		out := vpsInfo{ID: id, WorkspaceID: "ws", Source: "192.0.2.5", Phase: "drafted"}
		if public, ok := key.Load().(string); ok {
			out.PublicKey, out.Allowed = public, "192.0.2.5/32"
			if polls.Add(1) > 1 {
				out.Phase, out.Address = "ready", "192.0.2.6"
			}
		}
		json.NewEncoder(w).Encode(out)
	}))
	defer s.Close()
	var opened int
	open := func(link string) error {
		opened++
		u, err := url.Parse(link)
		if err != nil || strings.Split(link, "#")[0] != s.URL+"/app/vps/"+id+"?workspace=ws" || strings.Contains(link, "local-test") {
			t.Fatal("unexpected handoff URL")
		}
		fields, err := url.ParseQuery(u.EscapedFragment())
		if err != nil || fields.Get("source") != "192.0.2.5" || !strings.HasPrefix(fields.Get("key"), "ssh-ed25519 ") {
			t.Fatal("device handoff was not encoded correctly")
		}
		key.Store(fields.Get("key"))
		return nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	for range 2 {
		v, signer, err := waitForVPS(ctx, s.URL, "local-test", dir, id, open, time.Millisecond)
		if err != nil || v.Phase != "ready" || strings.TrimSpace(string(ssh.MarshalAuthorizedKey(signer.PublicKey()))) != key.Load() {
			t.Fatalf("pairing failed: %v", err)
		}
	}
	files, _ := os.ReadDir(dir)
	if opened != 1 || len(files) != 1 {
		t.Fatal("reconnect prompted again or replaced the device key")
	}
	info, err := os.Stat(filepath.Join(dir, files[0].Name()))
	if err != nil || info.Mode().Perm() != 0600 {
		t.Fatal("device key not private")
	}
	key.Store("other")
	if _, _, err := waitForVPS(ctx, s.URL, "local-test", dir, id, open, time.Millisecond); err == nil {
		t.Fatal("accepted a different key")
	}
}

func TestVPSHostPinAndShell(t *testing.T) {
	makeSigner := func() ssh.Signer {
		_, private, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		signer, err := ssh.NewSignerFromKey(private)
		if err != nil {
			t.Fatal(err)
		}
		return signer
	}
	host, device := makeSigner(), makeSigner()
	var auth atomic.Int32
	cfg := &ssh.ServerConfig{PublicKeyCallback: func(c ssh.ConnMetadata, key ssh.PublicKey) (*ssh.Permissions, error) {
		auth.Add(1)
		if c.User() != "canter" || !bytes.Equal(device.PublicKey().Marshal(), key.Marshal()) {
			return nil, errors.New("unexpected device")
		}
		return nil, nil
	}}
	cfg.AddHostKey(host)
	dial := func(network, addr string, timeout time.Duration) (net.Conn, error) {
		if addr != "192.0.2.6:22" {
			t.Fatal("incorrect target")
		}
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			return nil, err
		}
		go func() {
			conn, err := ln.Accept()
			ln.Close()
			if err != nil {
				return
			}
			defer conn.Close()
			conn.SetDeadline(time.Now().Add(5 * time.Second))
			_, channels, requests, err := ssh.NewServerConn(conn, cfg)
			if err != nil {
				return
			}
			go ssh.DiscardRequests(requests)
			for request := range channels {
				if request.ChannelType() != "session" {
					return
				}
				ch, reqs, err := request.Accept()
				if err != nil {
					return
				}
				defer ch.Close()
				for req := range reqs {
					if req.Type != "shell" {
						req.Reply(false, nil)
						continue
					}
					req.Reply(true, nil)
					fmt.Fprintln(ch, "server ready")
					ch.SendRequest("exit-status", false, ssh.Marshal(struct{ Code uint32 }{0}))
					return
				}
			}
		}()
		return net.DialTimeout(network, ln.Addr().String(), timeout)
	}
	v := vpsInfo{Address: "192.0.2.6", HostFingerprint: ssh.FingerprintSHA256(device.PublicKey())}
	if _, err := dialVPS(v, device, dial); err == nil || auth.Load() != 0 {
		t.Fatal("wrong host reached authentication")
	}
	v.HostFingerprint = ssh.FingerprintSHA256(host.PublicKey())
	client, err := dialVPS(v, device, dial)
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	session, err := client.NewSession()
	if err != nil {
		t.Fatal(err)
	}
	defer session.Close()
	var result strings.Builder
	session.Stdout = &result
	if err := session.Shell(); err != nil {
		t.Fatal(err)
	}
	if err := session.Wait(); err != nil || result.String() != "server ready\n" {
		t.Fatalf("shell response: %v, %q", err, result.String())
	}
}
