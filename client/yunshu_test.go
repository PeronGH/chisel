package chclient

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
)

// Wire framing is checked by smoke testing against a real POP. These tests cover
// what a smoke test would not notice.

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
			name: "rejects socks remote",
			cfg: Config{
				Server:  "https://example.invalid:2115",
				Remotes: []string{"127.0.0.1:1080:socks"},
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
		{
			name: "rejects remote host with comma",
			cfg: Config{
				Server:  "https://example.invalid:2115",
				Remotes: []string{"127.0.0.1:8080:bad,host:80"},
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
		Remotes: []string{"stdio:app.internal:443"},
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

func newTestDialect(t *testing.T, line string) *yunshuDialect {
	t.Helper()
	y, err := newYunshuDialect(&YunshuConfig{Token: "tok", Line: line})
	if err != nil {
		t.Fatal(err)
	}
	return y
}

func TestYunshuAnonymousLine(t *testing.T) {
	if y := newTestDialect(t, "an"); y.line != "pa" {
		t.Fatalf("wire line: got %q, want pa", y.line)
	}
}

type rejectUserAttrSSH struct{ ssh.Conn }

func (rejectUserAttrSSH) SendRequest(name string, _ bool, _ []byte) (bool, []byte, error) {
	return name != "user_attr", nil, nil
}

func TestYunshuUserAttrRejected(t *testing.T) {
	if err := newTestDialect(t, "pa").handshake(rejectUserAttrSSH{}); err == nil {
		t.Fatal("expected error when user_attr is rejected")
	}
}

// echoSSH opens channels that send every datagram back.
type echoSSH struct {
	ssh.Conn
	opened atomic.Int32
}

type echoChannel struct {
	ssh.Channel
	conn net.Conn
}

func (c echoChannel) Read(b []byte) (int, error)  { return c.conn.Read(b) }
func (c echoChannel) Write(b []byte) (int, error) { return c.conn.Write(b) }
func (c echoChannel) Close() error                { return c.conn.Close() }

func (e *echoSSH) OpenChannel(string, []byte) (ssh.Channel, <-chan *ssh.Request, error) {
	e.opened.Add(1)
	time.Sleep(5 * time.Millisecond) // a round trip, so concurrent callers overlap
	local, peer := net.Pipe()
	go func() { _, _ = io.Copy(peer, peer) }()
	reqs := make(chan *ssh.Request)
	close(reqs)
	return echoChannel{conn: local}, reqs, nil
}

func expectEcho(conn net.Conn, msg string) error {
	if _, err := conn.Write([]byte(msg)); err != nil {
		return err
	}
	_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	buf := make([]byte, 64)
	n, err := conn.Read(buf)
	if err == nil && string(buf[:n]) != msg {
		err = fmt.Errorf("got %q, want %q", buf[:n], msg)
	}
	return err
}

func TestYunshuDatagramsAcrossReconnects(t *testing.T) {
	y := newTestDialect(t, "pa")
	flow, err := y.dialDatagram("udp", "a.test:53")
	if err != nil {
		t.Fatal(err)
	}
	defer flow.Close()

	for i := range 2 {
		if _, err := flow.Write([]byte("lost")); err != nil {
			t.Fatalf("write while disconnected: got %v, want silent drop", err)
		}
		conn := &echoSSH{}
		y.bindSSH(conn)
		var wg sync.WaitGroup
		for id := range 16 {
			wg.Go(func() {
				c, err := y.dialDatagram("udp", "a.test:53")
				if err != nil {
					t.Error(err)
					return
				}
				defer c.Close()
				if err := expectEcho(c, fmt.Sprintf("new-%d-%d", i, id)); err != nil {
					t.Error(err)
				}
			})
		}
		wg.Wait()
		if err := expectEcho(flow, fmt.Sprintf("existing-%d", i)); err != nil {
			t.Error(err)
		}
		if n := conn.opened.Load(); n != 1 {
			t.Errorf("connection %d opened %d channels, want 1", i, n)
		}
		y.bindSSH(nil)
	}
}

func TestYunshuListenPacket(t *testing.T) {
	y := newTestDialect(t, "pa")
	y.bindSSH(&echoSSH{})
	pc, err := y.listenPacket()
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()
	_ = pc.SetReadDeadline(time.Now().Add(5 * time.Second))

	if _, err := pc.(*yunshuPacketConn).conn.writeDst([]byte("malformed"), "bad,dst"); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 64)
	for _, to := range []net.Addr{
		&net.UDPAddr{IP: net.IPv4(1, 1, 1, 1), Port: 53},
		yunshuAddr{network: "udp", address: "a.test:53"},
	} {
		if _, err := pc.WriteTo([]byte("q"), to); err != nil {
			t.Fatal(err)
		}
		n, from, err := pc.ReadFrom(buf)
		if err != nil {
			t.Fatal(err)
		}
		if string(buf[:n]) != "q" || from.String() != to.String() {
			t.Fatalf("got %q from %v, want reply from %v", buf[:n], from, to)
		}
	}
}

func TestYunshuRejectsDelimitersInTargets(t *testing.T) {
	y := newTestDialect(t, "pa")
	pc, err := y.listenPacket()
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()
	for _, target := range []string{"bad,host:53", "bad\nhost:53"} {
		if _, _, err := y.openTCPChannel(&echoSSH{}, target); err == nil {
			t.Errorf("tcp accepted %q", target)
		}
		if _, err := y.dialDatagram("udp", target); err == nil {
			t.Errorf("udp accepted %q", target)
		}
		if _, err := pc.WriteTo(nil, yunshuAddr{network: "udp", address: target}); err == nil {
			t.Errorf("WriteTo accepted %q", target)
		}
	}
}

func TestNonYunshuListenPacketRejected(t *testing.T) {
	c, err := NewClient(&Config{Server: "http://127.0.0.1:8080"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.ListenPacket(context.Background()); !errors.Is(err, net.UnknownNetworkError("udp")) {
		t.Fatalf("non-yunshu ListenPacket: got %v", err)
	}
}
