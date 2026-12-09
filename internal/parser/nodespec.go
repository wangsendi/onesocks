package parser

import (
	"cmp"
	"encoding/json"
	"slices"
)

// NodeSpec is a subscription entry expressed as a sing-box outbound JSON object.
// Name and the subscription ID determine the node identity.
type NodeSpec struct {
	Name     string          `json:"name"`
	Outbound json.RawMessage `json:"outbound"`
}

// UniqueNodes keeps the last entry for each name and returns nodes by name.
func UniqueNodes(nodes []NodeSpec) []NodeSpec {
	byName := make(map[string]NodeSpec, len(nodes))
	for _, node := range nodes {
		byName[node.Name] = node
	}
	result := make([]NodeSpec, 0, len(byName))
	for _, node := range byName {
		result = append(result, node)
	}
	slices.SortFunc(result, func(a, b NodeSpec) int { return cmp.Compare(a.Name, b.Name) })
	return result
}

type ParseResult struct {
	Nodes    []NodeSpec
	Warnings []string
}
