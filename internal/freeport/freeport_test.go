package freeport

import (
	"context"
	"errors"
	"net"
	"testing"

	"github.com/tuannamm/portscope/internal/model"
)

func sockets(proto string, ports ...int) model.Result {
	var r model.Result
	for _, p := range ports {
		r.Sockets = append(r.Sockets, model.Socket{Proto: proto, Port: p, Address: "127.0.0.1"})
	}
	return r
}

func always(string, int) bool { return true }

func TestFindSkipsScannedPortsAtAnyAddress(t *testing.T) {
	res, err := Find(context.Background(), sockets("tcp", 3000, 3001), Options{Start: 3000, Count: 2, Proto: "tcp"}, always)
	if err != nil || len(res.Ports) != 2 || res.Ports[0] != 3002 || res.Ports[1] != 3003 || res.Checked != 4 {
		t.Fatalf("%+v %v", res, err)
	}
	// A busy UDP port does not block TCP, and vice versa.
	res, _ = Find(context.Background(), sockets("udp", 3000), Options{Start: 3000, Count: 1, Proto: "tcp"}, always)
	if res.Ports[0] != 3000 {
		t.Fatalf("%+v", res)
	}
	res, _ = Find(context.Background(), sockets("tcp", 3000), Options{Start: 3000, Count: 1, Proto: "udp"}, always)
	if res.Ports[0] != 3000 {
		t.Fatalf("%+v", res)
	}
}

func TestFindSkipsUnbindablePortsEvenIfScanIsClean(t *testing.T) {
	bind := func(_ string, p int) bool { return p != 3000 }
	res, _ := Find(context.Background(), model.Result{}, Options{Start: 3000, Count: 1, Proto: "tcp"}, bind)
	if res.Ports[0] != 3001 {
		t.Fatalf("%+v", res)
	}
}

func TestFindLimits(t *testing.T) {
	// Probe limit: nothing bindable, partial result with ErrNoneFree.
	res, err := Find(context.Background(), model.Result{}, Options{Start: 1024, Count: 1, Proto: "tcp"}, func(string, int) bool { return false })
	if !errors.Is(err, ErrNoneFree) || res.Checked != MaxProbe || len(res.Ports) != 0 || res.Ports == nil {
		t.Fatalf("%+v %v", res, err)
	}
	// Top of range: only 65534 and 65535 exist above 65534.
	res, err = Find(context.Background(), model.Result{}, Options{Start: 65534, Count: 5, Proto: "tcp"}, always)
	if !errors.Is(err, ErrNoneFree) || len(res.Ports) != 2 || res.Ports[1] != 65535 || res.Checked != 2 {
		t.Fatalf("%+v %v", res, err)
	}
	// Starting at or above 1024 never reports a privileged port.
	res, _ = Find(context.Background(), model.Result{}, Options{Start: 1024, Count: MaxCount, Proto: "tcp"}, always)
	for _, p := range res.Ports {
		if p < 1024 {
			t.Fatal(p)
		}
	}
	// A low start is honoured.
	res, _ = Find(context.Background(), model.Result{}, Options{Start: 80, Count: 1, Proto: "tcp"}, always)
	if res.Ports[0] != 80 {
		t.Fatalf("%+v", res)
	}
}

func TestValidate(t *testing.T) {
	for _, o := range []Options{{0, 1, "tcp"}, {65536, 1, "tcp"}, {3000, 0, "tcp"}, {3000, 21, "tcp"}, {3000, 1, "sctp"}, {3000, 1, ""}} {
		if _, err := Find(context.Background(), model.Result{}, o, always); err == nil {
			t.Fatalf("%+v accepted", o)
		}
	}
}

func TestFindContextCancel(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := Find(ctx, model.Result{}, Options{Start: 3000, Count: 1, Proto: "tcp"}, always); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
}

// CanBind must see real listeners on every address family combination.
func TestCanBindDetectsHolders(t *testing.T) {
	for _, h := range []struct{ network, addr string }{
		{"tcp4", "127.0.0.1:0"}, {"tcp4", "0.0.0.0:0"}, {"tcp6", "[::1]:0"}, {"tcp", "[::]:0"},
	} {
		l, err := net.Listen(h.network, h.addr)
		if err != nil {
			t.Skipf("%s unavailable: %v", h.network, err)
		}
		p := l.Addr().(*net.TCPAddr).Port
		if CanBind("tcp", p) {
			t.Errorf("tcp holder %s %s not detected", h.network, h.addr)
		}
		l.Close()
		if !CanBind("tcp", p) {
			t.Errorf("port %d should be free after close (%s)", p, h.addr)
		}
	}
	for _, h := range []struct{ network, addr string }{{"udp4", "127.0.0.1:0"}, {"udp4", "0.0.0.0:0"}, {"udp6", "[::1]:0"}} {
		c, err := net.ListenPacket(h.network, h.addr)
		if err != nil {
			t.Skipf("%s unavailable: %v", h.network, err)
		}
		p := c.LocalAddr().(*net.UDPAddr).Port
		if CanBind("udp", p) {
			t.Errorf("udp holder %s %s not detected", h.network, h.addr)
		}
		c.Close()
	}
}
