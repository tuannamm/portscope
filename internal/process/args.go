package process

import (
	"bytes"
	"encoding/binary"
	"fmt"
)

func ParseArgs(b []byte) (string, []string, error) {
	if len(b) < 4 {
		return "", nil, fmt.Errorf("short procargs")
	}
	n := int(int32(binary.NativeEndian.Uint32(b)))
	if n < 1 || n > 65536 {
		return "", nil, fmt.Errorf("invalid argc")
	}
	b = b[4:]
	i := bytes.IndexByte(b, 0)
	if i < 0 {
		return "", nil, fmt.Errorf("missing executable terminator")
	}
	exe := string(b[:i])
	b = b[i+1:]
	for len(b) > 0 && b[0] == 0 {
		b = b[1:]
	}
	args := make([]string, 0, n)
	for range n {
		i = bytes.IndexByte(b, 0)
		if i < 0 {
			return "", nil, fmt.Errorf("truncated argv")
		}
		args = append(args, string(b[:i]))
		b = b[i+1:]
	}
	return exe, args, nil
}
