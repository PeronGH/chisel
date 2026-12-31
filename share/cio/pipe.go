package cio

import (
	"io"
	"sync"
)

// closeWriter is implemented by connections which support
// half-close (*net.TCPConn, ssh.Channel, cnet rwcConn)
type closeWriter interface {
	CloseWrite() error
}

// Pipe copies between src and dst in both directions, propagating
// half-closes: when one direction reaches a clean EOF, the write side
// of its destination is closed (CloseWrite) while the other direction
// keeps flowing. Copy errors tear down both ends, resetting the
// destination so that it can't mistake a truncated stream for a
// complete one. Both connections are fully closed before Pipe returns.
func Pipe(src io.ReadWriteCloser, dst io.ReadWriteCloser) (int64, int64) {
	var sent, received int64
	var wg sync.WaitGroup
	copyHalf := func(dst, src io.ReadWriteCloser, n *int64) {
		defer wg.Done()
		var err error
		*n, err = io.Copy(dst, src)
		if err != nil {
			reset(dst)
			src.Close()
			return
		}
		closeWrite(dst)
	}
	wg.Add(2)
	go copyHalf(dst, src, &sent)
	go copyHalf(src, dst, &received)
	wg.Wait()
	src.Close()
	dst.Close()
	return sent, received
}

// reset closes the connection abortively when supported (*net.TCPConn)
func reset(c io.Closer) {
	if l, ok := c.(interface{ SetLinger(sec int) error }); ok {
		l.SetLinger(0)
	}
	c.Close()
}

// closeWrite half-closes the connection when supported,
// falling back to a full close
func closeWrite(c io.ReadWriteCloser) {
	if cw, ok := c.(closeWriter); ok {
		cw.CloseWrite()
		return
	}
	c.Close()
}
