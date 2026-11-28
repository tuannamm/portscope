// Package freeport finds ports that are free right now.
//
// A port counts as free only when BOTH hold:
//  1. the scan shows no socket of that protocol on that port at any address, and
//  2. real binds succeed on 127.0.0.1, 0.0.0.0, [::1] and the dual-stack wildcard.
//
// Neither alone is enough. Go sets SO_REUSEADDR on TCP listeners, so on macOS a
// bind of 0.0.0.0:P succeeds while another process holds 127.0.0.1:P, and a
// bind of 127.0.0.1:P succeeds while another process holds 0.0.0.0:P (see
// TestBindAloneIsNotEnough). The scan alone misses sockets that are hidden from
// us (other users' processes, descriptors we cannot read).
package freeport

import (
	"context"
	"errors"
	"fmt"
	"net"
	"strconv"
	"syscall"

	"github.com/tuannamm/portscope/internal/model"
)

const (
	DefaultStart = 3000
	DefaultCount = 1
	MaxCount     = 20
	// MaxProbe is how many consecutive ports are examined before giving up.
	MaxProbe = 2000
	Note     = "Ports were free at check time; another process may take them at any moment."
)

// ErrNoneFree is returned with the ports found so far when fewer than Count
// free ports exist within the probe limit.
var ErrNoneFree = errors.New("not enough free ports in range")

// Binder reports whether a real bind of port succeeds for proto ("tcp"/"udp").
type Binder func(proto string, port int) bool

type Options struct {
	Start int    // 1-65535
	Count int    // 1-MaxCount
	Proto string // "tcp" or "udp"
}

type Result struct {
	Proto   string `json:"proto"`
	Start   int    `json:"start"`
	Ports   []int  `json:"ports"`
	Checked int    `json:"checked"`
	Note    string `json:"note"`
}

// Validate checks the options.
func (o Options) Validate() error {
	if o.Start < 1 || o.Start > 65535 {
		return fmt.Errorf("start must be from 1 to 65535")
	}
	if o.Count < 1 || o.Count > MaxCount {
		return fmt.Errorf("count must be from 1 to %d", MaxCount)
	}
	if o.Proto != "tcp" && o.Proto != "udp" {
		return fmt.Errorf(`proto must be "tcp" or "udp"`)
	}
	return nil
}

// Occupied returns the set of ports with any socket of proto, at any address.
func Occupied(r model.Result, proto string) map[int]bool {
	m := map[int]bool{}
	for _, s := range r.Sockets {
		if s.Proto == proto {
			m[s.Port] = true
		}
	}
	return m
}

// Find returns up to opt.Count free ports at or above opt.Start. Ports below
// 1024 are only considered when Start itself is below 1024 (the search only
// moves upward). It returns ErrNoneFree, with the partial result, when the
// probe limit or port 65535 is reached first.
func Find(ctx context.Context, scan model.Result, opt Options, bind Binder) (Result, error) {
	if err := opt.Validate(); err != nil {
		return Result{}, err
	}
	if bind == nil {
		bind = CanBind
	}
	busy := Occupied(scan, opt.Proto)
	res := Result{Proto: opt.Proto, Start: opt.Start, Ports: []int{}, Note: Note}
	for p := opt.Start; p <= 65535 && res.Checked < MaxProbe; p++ {
		if err := ctx.Err(); err != nil {
			return res, err
		}
		res.Checked++
		if busy[p] || !bind(opt.Proto, p) {
			continue
		}
		res.Ports = append(res.Ports, p)
		if len(res.Ports) == opt.Count {
			return res, nil
		}
	}
	return res, ErrNoneFree
}

type attempt struct {
	network, host string
	optional      bool // an unsupported address family does not make the port busy
}

var attempts = map[string][]attempt{
	"tcp": {{"tcp4", "127.0.0.1", false}, {"tcp4", "0.0.0.0", false}, {"tcp6", "[::1]", true}, {"tcp", "[::]", true}},
	"udp": {{"udp4", "127.0.0.1", false}, {"udp4", "0.0.0.0", false}, {"udp6", "[::1]", true}, {"udp", "[::]", true}},
}

// CanBind really binds port on every loopback and wildcard address and closes
// the sockets again. IPv6 attempts are ignored when IPv6 is unavailable; any
// other failure (address in use, permission denied) means the port is not free.
func CanBind(proto string, port int) bool {
	for _, a := range attempts[proto] {
		addr := a.host + ":" + strconv.Itoa(port)
		var err error
		if proto == "tcp" {
			var l net.Listener
			if l, err = net.Listen(a.network, addr); err == nil {
				l.Close()
			}
		} else {
			var c net.PacketConn
			if c, err = net.ListenPacket(a.network, addr); err == nil {
				c.Close()
			}
		}
		if err == nil {
			continue
		}
		if a.optional && (errors.Is(err, syscall.EAFNOSUPPORT) || errors.Is(err, syscall.EADDRNOTAVAIL) || errors.Is(err, syscall.EPROTONOSUPPORT)) {
			continue
		}
		return false
	}
	return true
}
