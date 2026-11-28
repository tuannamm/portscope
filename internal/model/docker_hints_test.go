package model

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestDockerHintsJSON(t *testing.T) {
	s := Socket{Holders: []Holder{{}}}
	data, err := json.Marshal(s)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(data), `"containers"`) || strings.Contains(string(data), `"hints"`) {
		t.Fatalf("unexpected optional fields: %s", data)
	}
	s.Containers = []Container{{ID: "123", Name: "web", Image: "nginx", ComposeProject: "demo", ComposeService: "web", ContainerPort: 80, Exact: false}}
	s.Holders[0].Hints = []Hint{{Code: "airplay_receiver", Message: "message", Action: "action"}}
	data, err = json.Marshal(s)
	if err != nil {
		t.Fatal(err)
	}
	for _, part := range []string{`"containers"`, `"compose_project":"demo"`, `"compose_service":"web"`, `"container_port":80`, `"exact":false`, `"hints"`, `"code":"airplay_receiver"`} {
		if !strings.Contains(string(data), part) {
			t.Errorf("missing %s: %s", part, data)
		}
	}
	if strings.Contains(string(data), `"url"`) {
		t.Fatalf("unexpected URL: %s", data)
	}
}
