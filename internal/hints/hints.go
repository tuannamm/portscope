// Package hints provides contextual, non-destructive advice for known listeners.
package hints

import (
	"fmt"
	"github.com/tuannamm/portscope/internal/model"
)

const controlCenter = "/System/Library/CoreServices/ControlCenter.app/Contents/MacOS/ControlCenter"

// ForSocket returns hints for a holder on this particular socket.
func ForSocket(executable, proto string, port int) []model.Hint {
	if executable != controlCenter || proto != "tcp" || (port != 5000 && port != 7000) {
		return nil
	}
	// Path and URL verified from system bundle metadata on macOS 26.4.1; not UI-tested.
	return []model.Hint{{Code: "airplay_receiver", Message: fmt.Sprintf("Port %d is used by macOS AirPlay Receiver.", port), Action: "System Settings → General → AirDrop & Handoff → turn off AirPlay Receiver", URL: "x-apple.systempreferences:com.apple.AirDrop-Handoff-Settings.extension"}}
}
