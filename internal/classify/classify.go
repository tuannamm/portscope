// Package classify annotates socket visibility without removing scan data.
package classify

import (
	"fmt"
	"path/filepath"
	"strings"

	"github.com/tuannamm/portscope/internal/model"
)

// SystemRoot returns the system executable root containing path, or "".
// Kill protection and visibility classification share this single list.
func SystemRoot(path string) string {
	p := filepath.Clean(path)
	for _, root := range [...]string{"/System", "/usr/libexec", "/usr/sbin", "/sbin"} {
		if p == root || strings.HasPrefix(p, root+"/") {
			return root
		}
	}
	return ""
}

// Holder requires positive evidence to classify a process as system. Metadata
// uncertainty leaves a process visible; this does not change kill protection.
func Holder(h model.Holder, currentUID uint32) (category, reason string) {
	if h.PID <= 1 {
		return "system", fmt.Sprintf("PID %d", h.PID)
	}
	if h.Executable.Reason == "" {
		if root := SystemRoot(h.Executable.Value); root != "" {
			return "system", "executable under " + root
		}
	}
	if h.UID.Reason == "" {
		if h.UID.Value != currentUID {
			if h.User.Reason == "" && h.User.Value != "" {
				return "system", fmt.Sprintf("owned by %s (uid %d)", h.User.Value, h.UID.Value)
			}
			return "system", fmt.Sprintf("owned by another user (uid %d)", h.UID.Value)
		}
		if h.Executable.Reason != "" || h.Executable.Value == "" {
			return "user", "owned by you (executable unavailable)"
		}
		return "user", "owned by you"
	}
	return "user", "no evidence of system ownership"
}

// Annotate classifies every holder and marks sockets hidden by default. Sockets
// without holders remain visible because ownership could not be established.
func Annotate(sockets []model.Socket, currentUID uint32, ports PortRange) {
	for i := range sockets {
		s := &sockets[i]
		allSystem := len(s.Holders) > 0
		for j := range s.Holders {
			h := &s.Holders[j]
			h.Category, h.CategoryReason = Holder(*h, currentUID)
			if h.Category != "system" {
				allSystem = false
			}
		}
		s.HiddenByDefault = false
		s.HiddenReason = ""
		if allSystem {
			s.HiddenByDefault = true
			s.HiddenReason = "system"
		} else if s.Proto == "udp" && s.Port >= ports.First && s.Port <= ports.Last {
			s.HiddenByDefault = true
			s.HiddenReason = "ephemeral_udp"
		}
	}
}
