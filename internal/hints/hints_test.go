package hints

import "testing"

func TestForSocket(t *testing.T) {
	for _, tt := range []struct {
		exe, proto string
		port       int
		want       bool
	}{
		{controlCenter, "tcp", 5000, true}, {controlCenter, "tcp", 7000, true}, {controlCenter, "udp", 5000, false}, {controlCenter, "tcp", 5001, false}, {"/tmp/ControlCenter", "tcp", 5000, false},
	} {
		got := ForSocket(tt.exe, tt.proto, tt.port)
		if (len(got) > 0) != tt.want {
			t.Errorf("%+v: %+v", tt, got)
		}
		if len(got) > 0 && (got[0].Code != "airplay_receiver" || got[0].URL != "x-apple.systempreferences:com.apple.AirDrop-Handoff-Settings.extension") {
			t.Errorf("%+v", got)
		}
	}
}
