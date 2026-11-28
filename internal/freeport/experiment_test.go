package freeport

import (
	"context"
	"fmt"
	"net"
	"testing"
)

// TestBindAloneIsNotEnough records the experiment that justifies requiring both
// the scan and the bind test. A plain Go listen (SO_REUSEADDR set) gives a wrong
// "free" answer in both directions on macOS:
//
//	holder 127.0.0.1:P  -> plain bind of 0.0.0.0:P succeeds
//	holder 0.0.0.0:P    -> plain bind of 127.0.0.1:P succeeds
//
// so a single wildcard or loopback bind cannot decide, and the scan (which sees
// the holder at its own address) is needed. CanBind compensates by trying all
// four address forms; the scan still covers sockets a bind cannot reveal.
func TestBindAloneIsNotEnough(t *testing.T) {
	plain := func(network, addr string) bool {
		l, err := net.Listen(network, addr)
		if err == nil {
			l.Close()
		}
		return err == nil
	}
	hold, _ := net.Listen("tcp4", "127.0.0.1:0")
	defer hold.Close()
	p := hold.Addr().(*net.TCPAddr).Port
	wildcardWhileLoopbackHeld := plain("tcp4", fmt.Sprintf("0.0.0.0:%d", p))
	t.Logf("holder 127.0.0.1:%d -> plain bind 0.0.0.0:%d succeeds: %v", p, p, wildcardWhileLoopbackHeld)
	if !wildcardWhileLoopbackHeld {
		t.Skip("this OS does not show the SO_REUSEADDR behaviour; the guard is still harmless")
	}
	if CanBind("tcp", p) {
		t.Fatal("CanBind must still report the port busy")
	}
	// And the scan view alone says busy as well, independent of binds.
	res, err := Find(context.Background(), sockets("tcp", p), Options{Start: p, Count: 1, Proto: "tcp"}, func(string, int) bool { return true })
	if err != nil || res.Ports[0] == p {
		t.Fatalf("scan occupancy ignored: %+v %v", res, err)
	}

	hold2, _ := net.Listen("tcp4", "0.0.0.0:0")
	defer hold2.Close()
	p2 := hold2.Addr().(*net.TCPAddr).Port
	loopbackWhileWildcardHeld := plain("tcp4", fmt.Sprintf("127.0.0.1:%d", p2))
	t.Logf("holder 0.0.0.0:%d -> plain bind 127.0.0.1:%d succeeds: %v", p2, p2, loopbackWhileWildcardHeld)
	if CanBind("tcp", p2) {
		t.Fatal("CanBind must report the wildcard-held port busy")
	}
}
