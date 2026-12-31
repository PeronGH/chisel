package chclient

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	chserver "github.com/PeronGH/chisel/server"
	"github.com/gorilla/websocket"
)

func TestRetryIntervalDefaults(t *testing.T) {
	c, err := NewClient(&Config{Server: "http://localhost:0"})
	if err != nil {
		t.Fatal(err)
	}
	if got := c.config.MinRetryInterval; got != time.Second {
		t.Fatalf("default MinRetryInterval = %s, want 1s", got)
	}
	if got := c.config.MaxRetryInterval; got != 5*time.Minute {
		t.Fatalf("default MaxRetryInterval = %s, want 5m", got)
	}
}

func TestRetryIntervalExplicit(t *testing.T) {
	//explicit values are honored, including sub-second ones
	c, err := NewClient(&Config{
		Server:           "http://localhost:0",
		MinRetryInterval: 200 * time.Millisecond,
		MaxRetryInterval: 2 * time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}
	if got := c.config.MinRetryInterval; got != 200*time.Millisecond {
		t.Fatalf("MinRetryInterval = %s, want 200ms", got)
	}
	if got := c.config.MaxRetryInterval; got != 2*time.Second {
		t.Fatalf("MaxRetryInterval = %s, want 2s", got)
	}
	//max below min is raised to min
	c2, err := NewClient(&Config{
		Server:           "http://localhost:0",
		MinRetryInterval: 5 * time.Second,
		MaxRetryInterval: 2 * time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}
	if got := c2.config.MaxRetryInterval; got != 5*time.Second {
		t.Fatalf("inverted MaxRetryInterval = %s, want raised to 5s", got)
	}
}

// TestGiveUpReturnsError verifies that exhausting --max-retry-count
// surfaces an error (non-zero process exit) instead of nil.
func TestGiveUpReturnsError(t *testing.T) {
	dialErr := errors.New("test dial failure")
	c, err := NewClient(&Config{
		Server: "http://example.invalid",
		DialContext: func(context.Context, string, string) (net.Conn, error) {
			return nil, dialErr
		},
		MaxRetryCount: 0,
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := c.Start(ctx); err != nil {
		t.Fatal(err)
	}
	err = c.Wait()
	if err == nil {
		t.Fatal("expected an error after exhausting connection attempts")
	}
	if !strings.Contains(err.Error(), "exhausted") {
		t.Fatalf("unexpected error: %v", err)
	}
}

func TestCancelledContextWinsOverRetryExhaustion(t *testing.T) {
	var dials atomic.Int32
	c, err := NewClient(&Config{
		Server: "http://example.invalid",
		DialContext: func(context.Context, string, string) (net.Conn, error) {
			dials.Add(1)
			return nil, errors.New("unexpected dial")
		},
		MaxRetryCount: 0,
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := c.connectionLoop(ctx); err != nil {
		t.Fatalf("cancelled connection loop returned an error: %v", err)
	}
	if got := dials.Load(); got != 0 {
		t.Fatalf("cancelled connection loop made %d dials, want 0", got)
	}
}

func TestCancellationAfterConnectionWinsOverRetryExhaustion(t *testing.T) {
	serverCtx, stopServer := context.WithCancel(context.Background())
	server, err := chserver.NewServer(&chserver.Config{KeySeed: "retry-cancel-test"})
	if err != nil {
		t.Fatal(err)
	}
	port := availableTCPPort(t)
	if err := server.StartContext(serverCtx, "127.0.0.1", port); err != nil {
		t.Fatal(err)
	}
	defer func() {
		stopServer()
		if err := server.Wait(); err != nil {
			t.Errorf("server shutdown: %v", err)
		}
	}()

	clientCtx, stopClient := context.WithCancel(context.Background())
	c, err := NewClient(&Config{
		Fingerprint:   server.GetFingerprint(),
		Server:        "http://127.0.0.1:" + port,
		MaxRetryCount: 0,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := c.Start(clientCtx); err != nil {
		t.Fatal(err)
	}
	defer stopClient()

	readyCtx, stopReady := context.WithTimeout(context.Background(), 10*time.Second)
	defer stopReady()
	if !c.Ready(readyCtx) {
		t.Fatal("client did not establish a connection")
	}
	stopClient()
	if err := c.Wait(); err != nil {
		t.Fatalf("cancelled connected client returned an error: %v", err)
	}
}

func TestOnConnState(t *testing.T) {
	server, err := chserver.NewServer(&chserver.Config{KeySeed: "conn-state-test"})
	if err != nil {
		t.Fatal(err)
	}
	port := availableTCPPort(t)
	if err := server.StartContext(t.Context(), "127.0.0.1", port); err != nil {
		t.Fatal(err)
	}

	type state struct {
		connected bool
		err       error
	}
	states := make(chan state, 10)
	conns := make(chan net.Conn, 1)
	dialErr := errors.New("test dial failure")
	var dials atomic.Int32
	c, err := NewClient(&Config{
		Server: "http://127.0.0.1:" + port,
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			if dials.Add(1) > 1 {
				return nil, dialErr
			}
			conn, err := (&net.Dialer{}).DialContext(ctx, network, addr)
			conns <- conn
			return conn, err
		},
		MinRetryInterval: time.Millisecond,
		MaxRetryCount:    1,
		OnConnState:      func(connected bool, err error) { states <- state{connected, err} },
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := c.Start(t.Context()); err != nil {
		t.Fatal(err)
	}
	next := func() state {
		t.Helper()
		select {
		case s := <-states:
			return s
		case <-time.After(5 * time.Second):
			t.Fatal("no state reported")
			return state{}
		}
	}
	if s := next(); !s.connected || s.err != nil {
		t.Fatalf("state after connecting = %+v", s)
	}
	(<-conns).Close()
	if s := next(); s.connected || s.err == nil {
		t.Fatalf("state after losing the connection = %+v", s)
	}
	if s := next(); s.connected || !errors.Is(s.err, dialErr) {
		t.Fatalf("state after a failed retry = %+v", s)
	}
}

func availableTCPPort(t *testing.T) string {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := l.Addr().(*net.TCPAddr).Port
	if err := l.Close(); err != nil {
		t.Fatal(err)
	}
	return strconv.Itoa(port)
}

// TestStalledHandshake verifies that a server which goes silent after the
// websocket upgrade blocks neither reconnection nor shutdown.
func TestStalledHandshake(t *testing.T) {
	upgraded := make(chan struct{}, 1)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		conn, err := (&websocket.Upgrader{}).Upgrade(w, r, nil)
		if err != nil {
			t.Error(err)
			return
		}
		t.Cleanup(func() { conn.Close() })
		upgraded <- struct{}{}
	}))
	defer server.Close()

	start := func(ctx context.Context) <-chan error {
		c, err := NewClient(&Config{Server: server.URL, MaxRetryCount: 0})
		if err != nil {
			t.Fatal(err)
		}
		if err := c.Start(ctx); err != nil {
			t.Fatal(err)
		}
		<-upgraded
		done := make(chan error, 1)
		go func() { done <- c.Wait() }()
		return done
	}
	wait := func(done <-chan error) error {
		select {
		case err := <-done:
			return err
		case <-time.After(5 * time.Second):
			t.Fatal("client is stuck in the handshake")
			return nil
		}
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := start(ctx)
	cancel()
	if err := wait(done); err != nil {
		t.Errorf("cancelled client returned %v", err)
	}

	t.Setenv("CHISEL_SSH_TIMEOUT", "100ms")
	if err := wait(start(context.Background())); err == nil {
		t.Error("expected an error after the handshake timed out")
	}
}
