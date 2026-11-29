package model

import "time"

type Value[T any] struct {
	Note   string `json:"note,omitempty"`
	Value  T      `json:"value"`
	Reason string `json:"reason,omitempty"`
}

func Known[T any](v T) Value[T]             { return Value[T]{Value: v} }
func Unknown[T any](reason string) Value[T] { return Value[T]{Reason: reason} }

type Hint struct {
	Code    string `json:"code"`
	Message string `json:"message"`
	Action  string `json:"action"`
	URL     string `json:"url,omitempty"`
}

type Container struct {
	ID             string `json:"id"`
	Name           string `json:"name"`
	Image          string `json:"image"`
	ComposeProject string `json:"compose_project"`
	ComposeService string `json:"compose_service"`
	ContainerPort  int    `json:"container_port"`
	Exact          bool   `json:"exact"`
}

type Holder struct {
	Category       string           `json:"category"`
	CategoryReason string           `json:"category_reason"`
	PID            int              `json:"pid"`
	Name           Value[string]    `json:"name"`
	UID            Value[uint32]    `json:"uid"`
	User           Value[string]    `json:"user"`
	PPID           Value[int]       `json:"ppid"`
	Start          Value[time.Time] `json:"start"`
	Argv           Value[[]string]  `json:"argv"`
	Executable     Value[string]    `json:"executable"`
	Cwd            Value[string]    `json:"cwd"`
	App            Value[string]    `json:"app"`
	Branch         Value[string]    `json:"branch"`
	Hints          []Hint           `json:"hints,omitempty"`
	ReportedOnly   bool             `json:"reported_only,omitempty"`
}
type Socket struct {
	HiddenByDefault bool        `json:"hidden_by_default,omitempty"`
	HiddenReason    string      `json:"hidden_reason,omitempty"`
	Proto           string      `json:"proto"`
	Family          string      `json:"family"`
	Address         string      `json:"address"`
	Port            int         `json:"port"`
	Holders         []Holder    `json:"holders"`
	Containers      []Container `json:"containers,omitempty"`
}
type Result struct {
	Sockets  []Socket `json:"sockets"`
	Warnings []string `json:"warnings"`
}
