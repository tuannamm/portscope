package scan

import (
	"github.com/tuannamm/portscope/internal/docker"
	"github.com/tuannamm/portscope/internal/model"
	"testing"
)

func TestEnrichOwnershipAndHints(t *testing.T) {
	backend := model.Holder{Executable: model.Known("/Applications/Docker.app/Contents/MacOS/com.docker.backend")}
	node := model.Holder{Executable: model.Known("/usr/local/bin/node")}
	control := model.Holder{Executable: model.Known("/System/Library/CoreServices/ControlCenter.app/Contents/MacOS/ControlCenter")}
	sockets := []model.Socket{
		{Proto: "tcp", Family: "46", Address: "::", Port: 6379, Holders: []model.Holder{backend}},
		{Proto: "tcp", Family: "4", Address: "127.0.0.1", Port: 6379, Holders: []model.Holder{node}},
		{Proto: "tcp", Family: "46", Address: "::", Port: 5000, Holders: []model.Holder{control}},
	}
	ms := []docker.Mapping{{Proto: "tcp", HostIP: "::", HostPort: 6379, ContainerPort: 6379, Container: docker.Container{ID: "1234567890123456", Name: "redis"}}}
	if !enrich(sockets, ms) || len(sockets[0].Containers) != 1 || sockets[0].Containers[0].ID != "123456789012" || !sockets[0].Containers[0].Exact {
		t.Fatalf("%+v", sockets)
	}
	if len(sockets[1].Containers) != 0 || len(sockets[2].Holders[0].Hints) != 1 {
		t.Fatalf("%+v", sockets)
	}
	if enrich(sockets[1:], nil) {
		t.Fatal("non-backend detected")
	}
}

func TestEnrichInferredAndUnknownHolder(t *testing.T) {
	h := model.Holder{Executable: model.Known("/Applications/Docker.app/Contents/MacOS/com.docker.backend")}
	unknown := model.Holder{Executable: model.Value[string]{Value: "/Applications/Docker.app/Contents/MacOS/com.docker.backend", Reason: "unavailable"}}
	sockets := []model.Socket{{Proto: "tcp", Family: "46", Address: "::", Port: 80, Holders: []model.Holder{h}}, {Proto: "tcp", Family: "46", Address: "::", Port: 80, Holders: []model.Holder{unknown}}}
	ms := []docker.Mapping{{Proto: "tcp", HostIP: "127.0.0.1", HostPort: 80, ContainerPort: 8080, Container: docker.Container{ID: "a"}}}
	enrich(sockets, ms)
	if len(sockets[0].Containers) != 1 || sockets[0].Containers[0].Exact {
		t.Fatalf("expected inferred: %+v", sockets[0])
	}
	if len(sockets[1].Containers) != 0 {
		t.Fatalf("unknown executable attributed: %+v", sockets[1])
	}
}
