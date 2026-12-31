//go:build !windows

package cos

import (
	"os"
	"os/signal"
	"syscall"
	"testing"
	"time"
)

// TestInterruptContextSIGTERM verifies that SIGTERM (docker stop,
// kubernetes) cancels the context rather than killing the process.
func TestInterruptContextSIGTERM(t *testing.T) {
	ctx := InterruptContext()
	defer signal.Reset(syscall.SIGTERM) // a repeated run would be this handler's fatal second signal
	if err := syscall.Kill(os.Getpid(), syscall.SIGTERM); err != nil {
		t.Fatal(err)
	}
	select {
	case <-ctx.Done():
		//graceful path taken
	case <-time.After(2 * time.Second):
		t.Fatal("SIGTERM did not cancel the context")
	}
}
