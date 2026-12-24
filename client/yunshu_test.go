package chclient

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/gob"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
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
		Remotes: []string{freeTCPAddr(t) + ":app.internal:443"},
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
	udpChannels   int
	sshConns      int
	closeSSH      chan struct{}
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
		cap.mu.Lock()
		cap.sshConns++
		closeSSH := cap.closeSSH
		cap.mu.Unlock()
		if closeSSH != nil {
			go func() {
				done := make(chan struct{})
				go func() { _ = sshConn.Wait(); close(done) }()
				select {
				case <-closeSSH:
					_ = sshConn.Close()
				case <-done:
				}
			}()
		}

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
			if strings.HasSuffix(extra, ",udp,0.0.0.0,0,dWRw") {
				cap.mu.Lock()
				cap.udpChannels++
				cap.mu.Unlock()
			}
			go func(ch ssh.Channel, extra string) {
				defer ch.Close()
				if strings.Contains(extra, ",udp,0.0.0.0,0,") || strings.Contains(extra, ",icmpv4,0.0.0.0,0,") {
					dec := gob.NewDecoder(ch)
					enc := gob.NewEncoder(ch)
					for {
						var pkt yunshuPacket
						if err := dec.Decode(&pkt); err != nil {
							return
						}
						parts := strings.Split(pkt.Dst, ",")
						if len(parts) == 5 && parts[1] == "udp" && parts[2] == "malformed-reply.test" {
							_ = enc.Encode(yunshuPacket{
								Src:     pkt.Src,
								Dst:     "bad,dst",
								Payload: []byte("should-drop"),
							})
						}
						replyDst := pkt.Dst
						if len(parts) == 5 && parts[1] == "udp" && parts[2] == "resolve-ip.test" {
							replyDst = fmt.Sprintf("%s,udp,203.0.113.9,%s,dWRw", parts[0], parts[3])
						}
						reply := yunshuPacket{
							Src:     pkt.Src,
							Dst:     replyDst,
							Payload: fmt.Appendf(nil, "pkt[%s|%s]:%s", pkt.PktType, pkt.Dst, pkt.Payload),
						}
						if err := enc.Encode(reply); err != nil {
							return
						}
					}
				}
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

func TestYunshuDatagramWriteWhileDisconnected(t *testing.T) {
	y, err := newYunshuDialect(&YunshuConfig{Token: "test-jwt-value"})
	if err != nil {
		t.Fatal(err)
	}
	conn, err := y.dialDatagram("udp", "1.1.1.1:53")
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if _, err := conn.Write([]byte("q")); err != nil {
		t.Fatalf("write while disconnected: got %v, want silent drop", err)
	}
}

func TestYunshuForwardingAndDial(t *testing.T) {
	srv, fp, cap := startFakeYunshuPOP(t, false)
	tcpAddr := freeTCPAddr(t)

	c, err := NewClient(&Config{
		Server:           srv.URL,
		Fingerprint:      fp,
		KeepAlive:        5 * time.Second,
		MaxRetryCount:    0,
		MinRetryInterval: 50 * time.Millisecond,
		TLS:              TLSConfig{SkipVerify: true},
		Remotes:          []string{tcpAddr + ":app.internal:443"},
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

	// Verify dialing without a local listener or local DNS, including half-close.
	dialed, err := c.DialContext(ctx, "tcp", "service.corp.test:8443")
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer dialed.Close()
	_, _ = dialed.Write([]byte("hello-dial"))
	_ = dialed.(interface{ CloseWrite() error }).CloseWrite()
	got, err = io.ReadAll(dialed)
	if err != nil {
		t.Fatalf("read dialed: %v", err)
	}
	if want := "echo[pa,tcp,service.corp.test,8443,bWljcm9zb2Nrcw==]:hello-dial"; string(got) != want {
		t.Fatalf("dial: got %q, want %q", got, want)
	}
	var openErr *ssh.OpenChannelError
	if _, err := c.DialContext(ctx, "tcp", "blocked.example:443"); !errors.As(err, &openErr) || openErr.Reason != ssh.Prohibited {
		t.Fatalf("blocked dial: got %v, want prohibited", err)
	}

	// Verify multiplexed UDP datagram dialing over a single tunnel channel.
	udp1, err := c.DialContext(ctx, "udp", "dns.google:53")
	if err != nil {
		t.Fatalf("dial udp1: %v", err)
	}
	defer udp1.Close()
	udp2, err := c.DialContext(ctx, "udp", "1.1.1.1:53")
	if err != nil {
		t.Fatalf("dial udp2: %v", err)
	}
	defer udp2.Close()

	if _, err := udp1.Write([]byte("q1")); err != nil {
		t.Fatalf("write udp1: %v", err)
	}
	if _, err := udp2.Write([]byte("q2")); err != nil {
		t.Fatalf("write udp2: %v", err)
	}
	buf := make([]byte, 256)
	n, err := udp1.Read(buf)
	if err != nil {
		t.Fatalf("read udp1: %v", err)
	}
	if want := "pkt[|pa,udp,dns.google,53,dWRw]:q1"; string(buf[:n]) != want {
		t.Fatalf("udp1: got %q, want %q", buf[:n], want)
	}
	n, err = udp2.Read(buf)
	if err != nil {
		t.Fatalf("read udp2: %v", err)
	}
	if want := "pkt[|pa,udp,1.1.1.1,53,dWRw]:q2"; string(buf[:n]) != want {
		t.Fatalf("udp2: got %q, want %q", buf[:n], want)
	}

	// Verify read deadline works on datagram conns.
	_ = udp1.SetReadDeadline(time.Now().Add(20 * time.Millisecond))
	if _, err := udp1.Read(buf); !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("udp1 deadline: got %v, want deadline exceeded", err)
	}

	// Verify ICMPv4 datagram dialing sets PktType="icmpv4" and empty port.
	icmpConn, err := c.DialContext(ctx, "icmp4", "8.8.8.8")
	if err != nil {
		t.Fatalf("dial icmp4: %v", err)
	}
	defer icmpConn.Close()
	if _, err := icmpConn.Write([]byte("echo-req")); err != nil {
		t.Fatalf("write icmp4: %v", err)
	}
	n, err = icmpConn.Read(buf)
	if err != nil {
		t.Fatalf("read icmp4: %v", err)
	}
	if want := "pkt[icmpv4|pa,icmpv4,8.8.8.8,,aWNtcA==]:echo-req"; string(buf[:n]) != want {
		t.Fatalf("icmp4: got %q, want %q", buf[:n], want)
	}

	// Verify unsupported network is rejected.
	if _, err := c.DialContext(ctx, "sctp", "example.com:80"); err == nil {
		t.Fatal("expected error for unsupported network")
	}

	cap.mu.Lock()
	defer cap.mu.Unlock()
	udpOpens := 0
	icmpOpens := 0
	for _, ch := range cap.channels {
		switch ch {
		case "tunnel:pa,udp,0.0.0.0,0,dWRw":
			udpOpens++
		case "tunnel:pa,icmpv4,0.0.0.0,0,aWNtcA==":
			icmpOpens++
		}
	}
	if udpOpens != 1 || icmpOpens != 1 {
		t.Fatalf("expected 1 udp and 1 icmpv4 channel, got udp=%d icmp=%d (%v)", udpOpens, icmpOpens, cap.channels)
	}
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

func TestYunshuUDPListenPacket(t *testing.T) {
	srv, fp, cap := startFakeYunshuPOP(t, false)
	c, err := NewClient(&Config{
		Server:           srv.URL,
		Fingerprint:      fp,
		KeepAlive:        5 * time.Second,
		MaxRetryCount:    0,
		MinRetryInterval: 50 * time.Millisecond,
		TLS:              TLSConfig{SkipVerify: true},
		Yunshu:           &YunshuConfig{Token: "tok", Line: "pa"},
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

	// Delimiter injection in host/port must be rejected on TCP, UDP DialContext, and WriteTo.
	if _, err := c.DialContext(ctx, "tcp", "bad,host:443"); err == nil {
		t.Fatal("expected error for TCP host containing comma")
	}
	if _, err := c.DialContext(ctx, "udp", "bad,host:53"); err == nil {
		t.Fatal("expected error for UDP host containing comma")
	}

	pc, err := c.ListenPacket(ctx)
	if err != nil {
		t.Fatalf("ListenPacket: %v", err)
	}
	defer pc.Close()
	if _, ok := pc.(net.Conn); ok {
		t.Fatal("ListenPacket result should not implement net.Conn")
	}
	if _, err := pc.WriteTo([]byte("x"), yunshuAddr{network: "udp", address: "bad\nhost:53"}); err == nil {
		t.Fatal("expected error for WriteTo host containing newline")
	}
	localUDP, ok := pc.LocalAddr().(*net.UDPAddr)
	if !ok || localUDP.IP.To4()[3] == 0 {
		t.Fatalf("unexpected LocalAddr: %T %v", pc.LocalAddr(), pc.LocalAddr())
	}
	_ = pc.SetReadDeadline(time.Now().Add(3 * time.Second))
	buf := make([]byte, 512)

	if _, err := pc.WriteTo([]byte("stun"), &net.UDPAddr{IP: net.IPv4(1, 1, 1, 1), Port: 3478}); err != nil {
		t.Fatalf("WriteTo IP: %v", err)
	}
	n, from, err := pc.ReadFrom(buf)
	if err != nil {
		t.Fatalf("ReadFrom IP: %v", err)
	}
	if udpFrom, ok := from.(*net.UDPAddr); !ok || udpFrom.String() != "1.1.1.1:3478" {
		t.Fatalf("ReadFrom IP addr: got %T %q", from, from)
	}
	if want := "pkt[|pa,udp,1.1.1.1,3478,dWRw]:stun"; string(buf[:n]) != want {
		t.Fatalf("ReadFrom IP payload: got %q, want %q", buf[:n], want)
	}

	if _, err := pc.WriteTo([]byte("h3"), yunshuAddr{network: "udp", address: "resolve-ip.test:443"}); err != nil {
		t.Fatalf("WriteTo resolved domain: %v", err)
	}
	n, from, err = pc.ReadFrom(buf)
	if err != nil {
		t.Fatalf("ReadFrom resolved IP: %v", err)
	}
	if udpFrom, ok := from.(*net.UDPAddr); !ok || udpFrom.String() != "203.0.113.9:443" {
		t.Fatalf("ReadFrom resolved IP addr: got %T %q", from, from)
	}

	if _, err := pc.WriteTo([]byte("probe"), yunshuAddr{network: "udp", address: "malformed-reply.test:5353"}); err != nil {
		t.Fatalf("WriteTo malformed test: %v", err)
	}
	n, from, err = pc.ReadFrom(buf)
	if err != nil {
		t.Fatalf("ReadFrom after malformed: %v", err)
	}
	if from.String() != "malformed-reply.test:5353" {
		t.Fatalf("ReadFrom domain addr: got %q", from)
	}
	if want := "pkt[|pa,udp,malformed-reply.test,5353,dWRw]:probe"; string(buf[:n]) != want {
		t.Fatalf("ReadFrom after malformed payload: got %q, want %q", buf[:n], want)
	}

	cap.mu.Lock()
	defer cap.mu.Unlock()
	if cap.udpChannels != 1 {
		t.Fatalf("expected 1 shared UDP SSH channel, got %d (channels=%v)", cap.udpChannels, cap.channels)
	}
}

func TestYunshuAnonymousLineWireRewrite(t *testing.T) {
	srv, fp, cap := startFakeYunshuPOP(t, false)
	c, err := NewClient(&Config{
		Server:           srv.URL,
		Fingerprint:      fp,
		MaxRetryCount:    0,
		MinRetryInterval: 50 * time.Millisecond,
		TLS:              TLSConfig{SkipVerify: true},
		Yunshu:           &YunshuConfig{Token: "anony-jwt", Line: "an"},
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

	tcpConn, err := c.DialContext(ctx, "tcp", "auth.corp.test:443")
	if err != nil {
		t.Fatalf("dial tcp: %v", err)
	}
	_, _ = tcpConn.Write([]byte("hi"))
	_ = tcpConn.(interface{ CloseWrite() error }).CloseWrite()
	gotTCP, err := io.ReadAll(tcpConn)
	_ = tcpConn.Close()
	if err != nil {
		t.Fatal(err)
	}
	if want := "echo[pa,tcp,auth.corp.test,443,bWljcm9zb2Nrcw==]:hi"; string(gotTCP) != want {
		t.Fatalf("tcp wire rewrite: got %q, want %q", gotTCP, want)
	}

	udpConn, err := c.DialContext(ctx, "udp", "auth.corp.test:443")
	if err != nil {
		t.Fatalf("dial udp: %v", err)
	}
	defer udpConn.Close()
	if _, err := udpConn.Write([]byte("hi-udp")); err != nil {
		t.Fatal(err)
	}
	_ = udpConn.SetReadDeadline(time.Now().Add(2 * time.Second))
	buf := make([]byte, 256)
	n, err := udpConn.Read(buf)
	if err != nil {
		t.Fatal(err)
	}
	if want := "pkt[|pa,udp,auth.corp.test,443,dWRw]:hi-udp"; string(buf[:n]) != want {
		t.Fatalf("udp wire rewrite: got %q, want %q", buf[:n], want)
	}

	icmpConn, err := c.DialContext(ctx, "icmp4", "8.8.8.8")
	if err != nil {
		t.Fatalf("dial icmp4: %v", err)
	}
	defer icmpConn.Close()
	if _, err := icmpConn.Write([]byte("ping")); err != nil {
		t.Fatal(err)
	}
	_ = icmpConn.SetReadDeadline(time.Now().Add(2 * time.Second))
	n, err = icmpConn.Read(buf)
	if err != nil {
		t.Fatal(err)
	}
	if want := "pkt[icmpv4|pa,icmpv4,8.8.8.8,,aWNtcA==]:ping"; string(buf[:n]) != want {
		t.Fatalf("icmp wire rewrite: got %q, want %q", buf[:n], want)
	}

	cap.mu.Lock()
	defer cap.mu.Unlock()
	if cap.udpChannels != 1 {
		t.Fatalf("expected 1 UDP channel, got %d (channels=%v)", cap.udpChannels, cap.channels)
	}
}

func TestYunshuUDPConcurrentDialSingleflight(t *testing.T) {
	srv, fp, cap := startFakeYunshuPOP(t, false)
	c, err := NewClient(&Config{
		Server:           srv.URL,
		Fingerprint:      fp,
		MaxRetryCount:    0,
		MinRetryInterval: 50 * time.Millisecond,
		TLS:              TLSConfig{SkipVerify: true},
		Yunshu:           &YunshuConfig{Token: "tok", Line: "ia"},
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

	const workers = 16
	var wg sync.WaitGroup
	errCh := make(chan error, workers)
	for i := range workers {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			target := fmt.Sprintf("svc-%d.internal:443", id)
			conn, err := c.DialContext(ctx, "udp", target)
			if err != nil {
				errCh <- err
				return
			}
			defer conn.Close()
			payload := fmt.Sprintf("msg-%d", id)
			if _, err := conn.Write([]byte(payload)); err != nil {
				errCh <- err
				return
			}
			_ = conn.SetReadDeadline(time.Now().Add(3 * time.Second))
			buf := make([]byte, 256)
			n, err := conn.Read(buf)
			if err != nil {
				errCh <- err
				return
			}
			want := fmt.Sprintf("pkt[|ia,udp,svc-%d.internal,443,dWRw]:%s", id, payload)
			if string(buf[:n]) != want {
				errCh <- fmt.Errorf("worker %d: got %q, want %q", id, buf[:n], want)
			}
		}(i)
	}
	wg.Wait()
	close(errCh)
	for err := range errCh {
		t.Fatal(err)
	}

	cap.mu.Lock()
	defer cap.mu.Unlock()
	if cap.udpChannels != 1 || len(cap.channels) != 1 || cap.channels[0] != "tunnel:ia,udp,0.0.0.0,0,dWRw" {
		t.Fatalf("expected 1 UDP channel, got count=%d channels=%v", cap.udpChannels, cap.channels)
	}
}

func TestYunshuUDPReconnect(t *testing.T) {
	srv, fp, cap := startFakeYunshuPOP(t, false)
	dropFirst := make(chan struct{})
	cap.mu.Lock()
	cap.closeSSH = dropFirst
	cap.mu.Unlock()

	c, err := NewClient(&Config{
		Server:           srv.URL,
		Fingerprint:      fp,
		MaxRetryCount:    -1,
		MinRetryInterval: 30 * time.Millisecond,
		TLS:              TLSConfig{SkipVerify: true},
		Yunshu:           &YunshuConfig{Token: "tok", Line: "pa"},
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

	dconn, err := c.DialContext(ctx, "udp", "dns.corp.test:53")
	if err != nil {
		t.Fatal(err)
	}
	defer dconn.Close()
	pc, err := c.ListenPacket(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()

	if _, err := dconn.Write([]byte("conn-1")); err != nil {
		t.Fatal(err)
	}
	_ = dconn.SetReadDeadline(time.Now().Add(3 * time.Second))
	buf := make([]byte, 256)
	n, err := dconn.Read(buf)
	if err != nil {
		t.Fatal(err)
	}
	if want := "pkt[|pa,udp,dns.corp.test,53,dWRw]:conn-1"; string(buf[:n]) != want {
		t.Fatalf("conn-1: got %q, want %q", buf[:n], want)
	}

	cap.mu.Lock()
	cap.closeSSH = nil
	cap.mu.Unlock()
	close(dropFirst)

	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		cap.mu.Lock()
		conns := cap.sshConns
		cap.mu.Unlock()
		if conns >= 2 && c.Ready(ctx) {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}

	var gotDial string
	deadline = time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if _, err := dconn.Write([]byte("conn-2")); err == nil {
			_ = dconn.SetReadDeadline(time.Now().Add(500 * time.Millisecond))
			if n, err := dconn.Read(buf); err == nil {
				gotDial = string(buf[:n])
				break
			}
		}
		time.Sleep(20 * time.Millisecond)
	}
	if want := "pkt[|pa,udp,dns.corp.test,53,dWRw]:conn-2"; gotDial != want {
		t.Fatalf("DialContext after SSH reconnect: got %q, want %q", gotDial, want)
	}
	if _, err := pc.WriteTo([]byte("pc-2"), &net.UDPAddr{IP: net.IPv4(1, 1, 1, 1), Port: 53}); err != nil {
		t.Fatalf("ListenPacket WriteTo after reconnect: %v", err)
	}
	_ = pc.SetReadDeadline(time.Now().Add(3 * time.Second))
	n, from, err := pc.ReadFrom(buf)
	if err != nil {
		t.Fatalf("ListenPacket ReadFrom after reconnect: %v", err)
	}
	if from.String() != "1.1.1.1:53" || string(buf[:n]) != "pkt[|pa,udp,1.1.1.1,53,dWRw]:pc-2" {
		t.Fatalf("ListenPacket after reconnect: from=%q payload=%q", from, buf[:n])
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
