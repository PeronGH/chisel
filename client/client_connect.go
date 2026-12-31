package chclient

import (
	"context"
	"errors"
	"fmt"
	"io"
	"strings"
	"time"

	chshare "github.com/PeronGH/chisel/share"
	"github.com/PeronGH/chisel/share/cnet"
	"github.com/PeronGH/chisel/share/cos"
	"github.com/PeronGH/chisel/share/settings"
	"github.com/gorilla/websocket"
	"github.com/jpillora/backoff"
	"golang.org/x/crypto/ssh"
)

func (c *Client) connectionLoop(ctx context.Context) error {
	//connection loop!
	b := &backoff.Backoff{
		Min: c.config.MinRetryInterval,
		Max: c.config.MaxRetryInterval,
	}
	for {
		connected, err := c.connectionOnce(ctx)
		// Cancellation is a normal shutdown, even when the final connection
		// attempt also consumes the configured retry budget.
		if ctx.Err() != nil {
			c.Infof("Cancelled")
			return nil
		}
		//reset backoff after successful connections
		if connected {
			b.Reset()
		}
		//connection error
		attempt := int(b.Attempt())
		maxAttempt := c.config.MaxRetryCount
		//dont print closed-connection errors
		if err != nil && strings.HasSuffix(err.Error(), "use of closed network connection") {
			err = io.EOF
		}
		if c.config.OnConnState != nil {
			c.config.OnConnState(false, err)
		}
		//show error message and attempt counts (excluding disconnects)
		if err != nil && err != io.EOF {
			msg := fmt.Sprintf("Connection error: %s", err)
			if attempt > 0 {
				maxAttemptVal := fmt.Sprint(maxAttempt)
				if maxAttempt < 0 {
					maxAttemptVal = "unlimited"
				}
				msg += fmt.Sprintf(" (Attempt: %d/%s)", attempt, maxAttemptVal)
			}
			c.Infof("%s", msg)
		}
		//give up?
		if maxAttempt >= 0 && attempt >= maxAttempt {
			c.Infof("Give up")
			c.Close()
			//unlike a ctx-cancelled shutdown, exhausting the
			//connection attempts is an error (non-zero exit)
			return errors.New("connection attempts exhausted")
		}
		d := b.Duration()
		c.Infof("Retrying in %s...", d)
		select {
		case <-cos.AfterSignal(d):
			continue //retry now
		case <-ctx.Done():
			c.Infof("Cancelled")
			return nil
		}
	}
}

// connectionOnce connects to the chisel server and blocks
func (c *Client) connectionOnce(ctx context.Context) (connected bool, err error) {
	//already closed?
	select {
	case <-ctx.Done():
		return false, errors.New("Cancelled")
	default:
		//still open
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	//prepare dialer
	subprotocols := []string{chshare.ProtocolVersion}
	if c.yunshu != nil {
		subprotocols = c.yunshu.subprotocols()
	}
	//gorilla splits client messages into buffer-sized frames, so fit a whole ssh packet
	buffSize := settings.EnvInt("WS_BUFF_SIZE", 64*1024)
	d := websocket.Dialer{
		HandshakeTimeout:  settings.EnvDuration("WS_TIMEOUT", 45*time.Second),
		Subprotocols:      subprotocols,
		TLSClientConfig:   c.tlsConfig,
		ReadBufferSize:    buffSize,
		WriteBufferSize:   buffSize,
		NetDialContext:    c.config.DialContext,
		NetDialTLSContext: c.config.DialTLSContext,
	}
	//optional proxy
	if p := c.proxyURL; p != nil {
		if err := c.setProxy(p, &d); err != nil {
			return false, err
		}
	}
	wsConn, _, err := d.DialContext(ctx, c.server, c.headers)
	if err != nil {
		return false, err
	}
	conn := &lossConn{Conn: cnet.NewWebSocketConn(wsConn)}
	//ssh.NewClientConn ignores both ctx and sshConfig.Timeout,
	//so apply them here to cover the ssh and chisel handshakes
	context.AfterFunc(ctx, func() { conn.Close() })
	conn.SetReadDeadline(time.Now().Add(c.sshConfig.Timeout))
	// perform SSH handshake on net.Conn
	c.Debugf("Handshaking...")
	sshConn, chans, reqs, err := ssh.NewClientConn(conn, "", c.sshConfig)
	if err != nil {
		e := err.Error()
		if strings.Contains(e, "unable to authenticate") {
			c.Infof("Authentication failed")
			c.Debugf("%s", e)
		} else {
			c.Infof("%s", e)
		}
		return false, err
	}
	defer sshConn.Close()
	sshConn = &lossSSHConn{Conn: sshConn, transport: conn}
	// chisel client handshake (reverse of server handshake)
	// send configuration
	c.Debugf("Sending config")
	t0 := time.Now()
	if c.yunshu != nil {
		if err := c.yunshu.handshake(sshConn); err != nil {
			c.Infof("Config verification failed")
			return false, err
		}
		c.yunshu.bindSSH(sshConn)
		defer c.yunshu.bindSSH(nil)
		sshConn = c.yunshu.wrapSSH(sshConn)
	} else {
		_, configerr, err := sshConn.SendRequest(
			"config",
			true,
			settings.EncodeConfig(c.computed),
		)
		if err != nil {
			c.Infof("Config verification failed")
			return false, err
		}
		if len(configerr) > 0 {
			return false, errors.New(string(configerr))
		}
	}
	conn.SetReadDeadline(time.Time{})
	c.Infof("Connected (Latency %s)", time.Since(t0))
	if c.config.OnConnState != nil {
		c.config.OnConnState(true, nil)
	}
	//connected, handover ssh connection for tunnel to use, and block
	err = c.tunnel.BindSSH(ctx, sshConn, reqs, chans)
	c.Infof("Disconnected")
	connected = time.Since(t0) > 5*time.Second
	return connected, err
}
