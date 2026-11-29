package classify

import "golang.org/x/sys/unix"

// PortRange is the inclusive range macOS uses for ephemeral ports.
type PortRange struct {
	First int `json:"first"`
	Last  int `json:"last"`
}

// EphemeralPorts reads the kernel range, falling back to 49152–65535 if either
// sysctl fails or the returned range is invalid.
func EphemeralPorts() PortRange { return readPorts(unix.SysctlUint32) }

func readPorts(read func(string) (uint32, error)) PortRange {
	first, e1 := read("net.inet.ip.portrange.first")
	last, e2 := read("net.inet.ip.portrange.last")
	if e1 != nil || e2 != nil || first < 1 || last > 65535 || first > last {
		return PortRange{49152, 65535}
	}
	return PortRange{int(first), int(last)}
}
