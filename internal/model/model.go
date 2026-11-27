package model

import "time"

type Value[T any] struct {
	Note   string `json:"note,omitempty"`
	Value  T      `json:"value"`
	Reason string `json:"reason,omitempty"`
}

func Known[T any](v T) Value[T]             { return Value[T]{Value: v} }
func Unknown[T any](reason string) Value[T] { return Value[T]{Reason: reason} }

type Holder struct {
	PID          int              `json:"pid"`
	Name         Value[string]    `json:"name"`
	UID          Value[uint32]    `json:"uid"`
	User         Value[string]    `json:"user"`
	PPID         Value[int]       `json:"ppid"`
	Start        Value[time.Time] `json:"start"`
	Argv         Value[[]string]  `json:"argv"`
	Executable   Value[string]    `json:"executable"`
	Cwd          Value[string]    `json:"cwd"`
	App          Value[string]    `json:"app"`
	Branch       Value[string]    `json:"branch"`
	ReportedOnly bool             `json:"reported_only,omitempty"`
}
type Socket struct {
	Proto   string   `json:"proto"`
	Family  string   `json:"family"`
	Address string   `json:"address"`
	Port    int      `json:"port"`
	Holders []Holder `json:"holders"`
}
type Result struct {
	Sockets  []Socket `json:"sockets"`
	Warnings []string `json:"warnings"`
}
