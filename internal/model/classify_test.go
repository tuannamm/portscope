package model

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestVisibilityJSON(t *testing.T) {
	s := Socket{Holders: []Holder{{Category: "user", CategoryReason: "owned by you"}}}
	data, err := json.Marshal(s)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(data), `"hidden_by_default"`) || strings.Contains(string(data), `"hidden_reason"`) {
		t.Fatalf("visible annotations should be omitted: %s", data)
	}
	for _, part := range []string{`"category":"user"`, `"category_reason":"owned by you"`} {
		if !strings.Contains(string(data), part) {
			t.Fatalf("missing %s: %s", part, data)
		}
	}
	s.HiddenByDefault = true
	s.HiddenReason = "system"
	data, err = json.Marshal(s)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(data), `"hidden_by_default":true`) || !strings.Contains(string(data), `"hidden_reason":"system"`) {
		t.Fatalf("missing annotations: %s", data)
	}
}
