package chclient

import (
	"io"
	"net"
	"sync/atomic"

	"golang.org/x/crypto/ssh"
)

// lossConn remembers that reading failed. It learns so before ssh, which then
// ends every channel.
type lossConn struct {
	net.Conn
	lost atomic.Bool
}

func (c *lossConn) Read(b []byte) (int, error) {
	n, err := c.Conn.Read(b)
	if err != nil {
		c.lost.Store(true)
	}
	return n, err
}

// lossSSHConn opens channels that fail to read once transport is lost. ssh alone
// would end them with io.EOF, as if the remote end had finished.
type lossSSHConn struct {
	ssh.Conn
	transport *lossConn
}

func (c *lossSSHConn) OpenChannel(name string, data []byte) (ssh.Channel, <-chan *ssh.Request, error) {
	ch, reqs, err := c.Conn.OpenChannel(name, data)
	if err != nil {
		return nil, nil, err
	}
	return &lossChannel{Channel: ch, transport: c.transport}, reqs, nil
}

type lossChannel struct {
	ssh.Channel
	transport *lossConn
}

func (c *lossChannel) Read(b []byte) (int, error) {
	n, err := c.Channel.Read(b)
	if err == io.EOF && c.transport.lost.Load() {
		err = io.ErrUnexpectedEOF
	}
	return n, err
}
