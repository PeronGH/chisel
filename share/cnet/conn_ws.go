package cnet

import (
	"io"
	"net"
	"time"

	"github.com/PeronGH/chisel/share/settings"
	"github.com/gorilla/websocket"
)

type wsConn struct {
	*websocket.Conn
	msg io.Reader //rest of the current message
}

const (
	// x/crypto/ssh rejects transport packets whose length field exceeds this,
	// so a full wire packet tops out around 256 KiB plus the 4-byte length and
	// a MAC. Doubling leaves the exact framing overhead unspecified rather than
	// tracking a dependency's internals, while retaining a finite bound on
	// messages received before SSH authentication.
	sshMaxTransportPacket     = 256 * 1024
	defaultWebSocketReadLimit = 2 * sshMaxTransportPacket
)

// NewWebSocketConn converts a websocket.Conn into a net.Conn
func NewWebSocketConn(websocketConn *websocket.Conn) net.Conn {
	websocketConn.SetReadLimit(configuredWebSocketReadLimit())
	c := wsConn{
		Conn: websocketConn,
	}
	return &c
}

func configuredWebSocketReadLimit() int64 {
	// Only 0 disables the limit. Treat negative values as invalid rather than
	// letting gorilla interpret them as another unlimited setting.
	limit := settings.EnvInt("WS_READ_LIMIT", defaultWebSocketReadLimit)
	if limit < 0 {
		limit = defaultWebSocketReadLimit
	}
	return int64(limit)
}

// Read is not threadsafe though that's okay since there
// should never be more than one reader
func (c *wsConn) Read(dst []byte) (int, error) {
	for {
		if c.msg == nil {
			_, msg, err := c.Conn.NextReader()
			if err != nil {
				return 0, err
			}
			c.msg = msg
		}
		n, err := c.msg.Read(dst)
		if err == io.EOF {
			//end of this message, not of the connection
			c.msg, err = nil, nil
			if n == 0 {
				continue
			}
		}
		return n, err
	}
}

func (c *wsConn) Write(b []byte) (int, error) {
	if err := c.Conn.WriteMessage(websocket.BinaryMessage, b); err != nil {
		return 0, err
	}
	n := len(b)
	return n, nil
}

func (c *wsConn) SetDeadline(t time.Time) error {
	if err := c.Conn.SetReadDeadline(t); err != nil {
		return err
	}
	return c.Conn.SetWriteDeadline(t)
}
