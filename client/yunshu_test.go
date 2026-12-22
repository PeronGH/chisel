package chclient

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/gorilla/websocket"
	"github.com/jpillora/chisel/share/ccrypto"
	"github.com/jpillora/chisel/share/cnet"
	"github.com/jpillora/chisel/share/settings"
	"golang.org/x/crypto/ssh"
)

func TestYunshuConfigValidation(t *testing.T) {
	cases := []struct {
		name string
		cfg  Config
	}{
		{
			name: "missing token",
			cfg: Config{
				Server: "https://example.invalid:2115",
				Yunshu: &YunshuConfig{},
			},
		},
		{
			name: "invalid line",
			cfg: Config{
				Server: "https://example.invalid:2115",
				Yunshu: &YunshuConfig{Token: "tok", Line: "pa,bad"},
			},
		},
		{
			name: "invalid user_attr JSON",
			cfg: Config{
				Server: "https://example.invalid:2115",
				Yunshu: &YunshuConfig{Token: "tok", UserAttr: json.RawMessage(`{bad`)},
			},
		},
		{
			name: "invalid extra_info JSON",
			cfg: Config{
				Server: "https://example.invalid:2115",
				Yunshu: &YunshuConfig{Token: "tok", ExtraInfo: json.RawMessage(`[bad`)},
			},
		},
		{
			name: "rejects Auth with Yunshu",
			cfg: Config{
				Server: "https://example.invalid:2115",
				Auth:   "user:pass",
				Yunshu: &YunshuConfig{Token: "tok"},
			},
		},
		{
			name: "rejects reverse remote",
			cfg: Config{
				Server:  "https://example.invalid:2115",
				Remotes: []string{"R:2222:127.0.0.1:22"},
				Yunshu:  &YunshuConfig{Token: "tok"},
			},
		},
		{
			name: "rejects udpsocks remote",
			cfg: Config{
				Server:  "https://example.invalid:2115",
				Remotes: []string{"127.0.0.1:1080:udpsocks"},
				Yunshu:  &YunshuConfig{Token: "tok"},
			},
		},
		{
			name: "rejects udp remote",
			cfg: Config{
				Server:  "https://example.invalid:2115",
				Remotes: []string{"127.0.0.1:5353:1.1.1.1:53/udp"},
				Yunshu:  &YunshuConfig{Token: "tok"},
			},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := NewClient(&tc.cfg); err == nil {
				t.Fatalf("expected error for %s", tc.name)
			}
		})
	}
}

func TestYunshuDefaultsDoNotMutateCaller(t *testing.T) {
	callerHeaders := http.Header{"X-Test": []string{"1"}}
	cfg := Config{
		Server:  "https://pop.example:2117",
		Headers: callerHeaders,
		Remotes: []string{freeTCPAddr(t) + ":app.internal:443", freeTCPAddr(t) + ":socks"},
		Yunshu:  &YunshuConfig{Token: "jwt-token", Line: "pa"},
	}
	c, err := NewClient(&cfg)
	if err != nil {
		t.Fatal(err)
	}
	if c.server != "wss://pop.example:2117/service" {
		t.Fatalf("server URL: got %q", c.server)
	}
	if c.tlsConfig == nil || c.tlsConfig.ServerName != yunshuDefaultSNI {
		t.Fatalf("TLS ServerName: got %+v", c.tlsConfig)
	}
	if got := c.headers.Get("Cookie"); got != "__Host-brizoo-token=jwt-token" {
		t.Fatalf("Cookie: got %q", got)
	}
	if got := c.headers.Get("DeviceType"); got != "linux" {
		t.Fatalf("DeviceType: got %q", got)
	}
	if callerHeaders.Get("Cookie") != "" || cfg.TLS.ServerName != "" {
		t.Fatal("NewClient mutated caller Config")
	}
}

type fakeYunshuCapture struct {
	mu            sync.Mutex
	path          string
	cookie        string
	deviceType    string
	subprotocol   string
	sni           string
	sshUser       string
	sshPassLen    int
	sshClientVer  string
	config        settings.Config
	userAttr      string
	extraInfo     string
	extraWantResp bool
	channels      []string
}

func startFakeYunshuPOP(t *testing.T, rejectUserAttr bool) (srv *httptest.Server, fingerprint string, cap *fakeYunshuCapture) {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	fingerprint = ccrypto.FingerprintKey(signer.PublicKey())
	cap = &fakeYunshuCapture{}

	sshCfg := &ssh.ServerConfig{
		ServerVersion: "SSH-connector-server",
		PasswordCallback: func(meta ssh.ConnMetadata, password []byte) (*ssh.Permissions, error) {
			cap.mu.Lock()
			cap.sshUser = meta.User()
			cap.sshPassLen = len(password)
			cap.sshClientVer = string(meta.ClientVersion())
			cap.mu.Unlock()
			return nil, nil
		},
	}
	sshCfg.AddHostKey(signer)
	upgrader := websocket.Upgrader{
		Subprotocols: []string{"sec_tunnel"},
		CheckOrigin:  func(*http.Request) bool { return true },
	}

	srv = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		cap.mu.Lock()
		cap.path = r.URL.Path
		cap.cookie = r.Header.Get("Cookie")
		cap.deviceType = r.Header.Get("DeviceType")
		cap.subprotocol = r.Header.Get("Sec-WebSocket-Protocol")
		if r.TLS != nil {
			cap.sni = r.TLS.ServerName
		}
		cap.mu.Unlock()

		ws, err := upgrader.Upgrade(w, r, nil)
		if err != nil {
			return
		}
		defer ws.Close()
		sshConn, chans, reqs, err := ssh.NewServerConn(cnet.NewWebSocketConn(ws), sshCfg)
		if err != nil {
			return
		}
		defer sshConn.Close()

		userAttrReady := make(chan struct{})
		var readyOnce sync.Once
		go func() {
			for req := range reqs {
				switch req.Type {
				case "config":
					cfg, err := settings.DecodeConfig(req.Payload)
					if err != nil {
						_ = req.Reply(false, []byte(err.Error()))
						continue
					}
					cap.mu.Lock()
					cap.config = *cfg
					cap.mu.Unlock()
					_ = req.Reply(true, nil)
				case "user_attr":
					cap.mu.Lock()
					cap.userAttr = string(req.Payload)
					cap.mu.Unlock()
					if rejectUserAttr {
						_ = req.Reply(false, []byte("denied"))
						continue
					}
					_ = req.Reply(true, []byte("receive ok"))
					readyOnce.Do(func() { close(userAttrReady) })
				case "extra_info":
					cap.mu.Lock()
					cap.extraInfo = string(req.Payload)
					cap.extraWantResp = req.WantReply
					cap.mu.Unlock()
					if req.WantReply {
						_ = req.Reply(true, nil)
					}
				case "ping":
					_ = req.Reply(true, []byte("pong"))
				}
			}
		}()

		for newCh := range chans {
			select {
			case <-userAttrReady:
			case <-time.After(2 * time.Second):
				_ = newCh.Reject(ssh.Prohibited, "missing user_attr")
				continue
			}
			extra := string(newCh.ExtraData())
			cap.mu.Lock()
			cap.channels = append(cap.channels, newCh.ChannelType()+":"+extra)
			cap.mu.Unlock()

			if strings.Contains(extra, "blocked.example") {
				_ = newCh.Reject(ssh.Prohibited, "blocked")
				continue
			}
			ch, chReqs, err := newCh.Accept()
			if err != nil {
				continue
			}
			go ssh.DiscardRequests(chReqs)
			go func(ch ssh.Channel, extra string) {
				defer ch.Close()
				body, _ := io.ReadAll(ch)
				_, _ = fmt.Fprintf(ch, "echo[%s]:%s", extra, string(body))
				_ = ch.CloseWrite()
			}(ch, extra)
		}
	}))
	t.Cleanup(srv.Close)
	return srv, fingerprint, cap
}

func freeTCPAddr(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	_ = ln.Close()
	return addr
}

func TestYunshuForwardingAndSocks(t *testing.T) {
	srv, fp, cap := startFakeYunshuPOP(t, false)
	tcpAddr := freeTCPAddr(t)
	socksAddr := freeTCPAddr(t)

	c, err := NewClient(&Config{
		Server:           srv.URL,
		Fingerprint:      fp,
		KeepAlive:        5 * time.Second,
		MaxRetryCount:    0,
		MinRetryInterval: 50 * time.Millisecond,
		TLS:              TLSConfig{SkipVerify: true},
		Remotes: []string{
			tcpAddr + ":app.internal:443",
			socksAddr + ":socks",
		},
		Yunshu: &YunshuConfig{
			Token:    "test-jwt-value",
			Line:     "pa",
			UserAttr: json.RawMessage(`{"version":"1"}`),
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := c.Start(ctx); err != nil {
		t.Fatal(err)
	}
	defer func() {
		_ = c.Close()
		_ = c.Wait()
	}()
	if !c.Ready(ctx) {
		t.Fatal("client did not become ready")
	}

	// Verify direct TCP forwarding and half-close.
	conn, err := net.DialTimeout("tcp", tcpAddr, 2*time.Second)
	if err != nil {
		t.Fatalf("dial tcp remote: %v", err)
	}
	_, _ = conn.Write([]byte("hello-tcp"))
	_ = conn.(*net.TCPConn).CloseWrite()
	got, err := io.ReadAll(conn)
	_ = conn.Close()
	if err != nil {
		t.Fatalf("read tcp remote: %v", err)
	}
	wantTCP := "echo[pa,tcp,app.internal,443,bWljcm9zb2Nrcw==]:hello-tcp"
	if string(got) != wantTCP {
		t.Fatalf("tcp remote: got %q, want %q", string(got), wantTCP)
	}

	// Verify local SOCKS5 CONNECT with domain name (no local DNS).
	gotSocks, code := socks5Connect(t, socksAddr, 3, "service.corp.test", 8443, "hello-socks")
	if code != 0 {
		t.Fatalf("socks5 domain connect failed with code %d", code)
	}
	wantSocks := "echo[pa,tcp,service.corp.test,8443,bWljcm9zb2Nrcw==]:hello-socks"
	if gotSocks != wantSocks {
		t.Fatalf("socks5 domain: got %q, want %q", gotSocks, wantSocks)
	}

	// Verify SOCKS5 IPv4 and policy rejection mapping.
	gotIPv4, code := socks5Connect(t, socksAddr, 1, "10.0.0.5", 80, "hi")
	if code != 0 {
		t.Fatalf("socks5 ipv4 connect failed with code %d", code)
	}
	if want := "echo[pa,tcp,10.0.0.5,80,bWljcm9zb2Nrcw==]:hi"; gotIPv4 != want {
		t.Fatalf("socks5 ipv4: got %q, want %q", gotIPv4, want)
	}
	if _, code := socks5Connect(t, socksAddr, 3, "blocked.example", 443, ""); code != 2 {
		t.Fatalf("blocked socks5 connect: got code %d, want 2 (rules denied)", code)
	}

	cap.mu.Lock()
	defer cap.mu.Unlock()
	if cap.path != "/service" || cap.cookie != "__Host-brizoo-token=test-jwt-value" || cap.deviceType != "linux" || cap.subprotocol != "sec_tunnel" || cap.sni != "sp.eagleyun.cn" {
		t.Fatalf("unexpected HTTP/TLS capture: %+v", cap)
	}
	if cap.sshUser != "" || cap.sshPassLen != 0 || cap.sshClientVer != "SSH-sec-tunnel-v1-client" {
		t.Fatalf("unexpected SSH capture: user=%q passLen=%d ver=%q", cap.sshUser, cap.sshPassLen, cap.sshClientVer)
	}
	if cap.config.Version != "sec-tunnel-v1" || len(cap.config.Remotes) != 3 {
		t.Fatalf("unexpected config capture: %+v", cap.config)
	}
	if cap.userAttr != `{"version":"1"}` {
		t.Fatalf("unexpected user_attr: %q", cap.userAttr)
	}
	if cap.extraWantResp || cap.extraInfo != yunshuDefaultExtraInfo {
		t.Fatalf("unexpected extra_info: wantReply=%v payload=%q", cap.extraWantResp, cap.extraInfo)
	}
}

func TestYunshuUserAttrRejected(t *testing.T) {
	srv, fp, _ := startFakeYunshuPOP(t, true)
	c, err := NewClient(&Config{
		Server:           srv.URL,
		Fingerprint:      fp,
		MaxRetryCount:    0,
		MinRetryInterval: 10 * time.Millisecond,
		TLS:              TLSConfig{SkipVerify: true},
		Yunshu:           &YunshuConfig{Token: "tok"},
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := c.Start(ctx); err != nil {
		t.Fatal(err)
	}
	if err := c.Wait(); err == nil {
		t.Fatal("expected error when user_attr is rejected")
	}
}

func socks5Connect(t *testing.T, proxyAddr string, atyp byte, host string, port uint16, payload string) (string, byte) {
	t.Helper()
	conn, err := net.DialTimeout("tcp", proxyAddr, 2*time.Second)
	if err != nil {
		t.Fatalf("dial socks5: %v", err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))

	if _, err := conn.Write([]byte{5, 1, 0}); err != nil {
		t.Fatal(err)
	}
	var methodResp [2]byte
	if _, err := io.ReadFull(conn, methodResp[:]); err != nil {
		t.Fatal(err)
	}
	if methodResp != [2]byte{5, 0} {
		t.Fatalf("unexpected method reply: %v", methodResp)
	}

	var req bytes.Buffer
	req.Write([]byte{5, 1, 0, atyp})
	switch atyp {
	case 1:
		req.Write(net.ParseIP(host).To4())
	case 3:
		req.WriteByte(byte(len(host)))
		req.WriteString(host)
	case 4:
		req.Write(net.ParseIP(host).To16())
	}
	_ = binary.Write(&req, binary.BigEndian, port)
	if _, err := conn.Write(req.Bytes()); err != nil {
		t.Fatal(err)
	}

	var reply [10]byte
	if _, err := io.ReadFull(conn, reply[:]); err != nil {
		t.Fatal(err)
	}
	if reply[1] != 0 {
		return "", reply[1]
	}
	if _, err := conn.Write([]byte(payload)); err != nil {
		t.Fatal(err)
	}
	_ = conn.(*net.TCPConn).CloseWrite()
	out, err := io.ReadAll(conn)
	if err != nil {
		t.Fatal(err)
	}
	return string(out), 0
}
