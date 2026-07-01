// Command kpi5matrix demonstrates KPI-5: the YAML rule engine parses, validates
// and compiles (applies → IR map writes) at least 5 distinct match conditions
// and 4 distinct actions. It prints, per rule, the produced Intermediate
// Representation (target map + key/value byte sizes), proving the parse→compile
// path independently of kernel LSM availability.
//
// Run: go run ./cmd/kpi5matrix
package main

import (
	"context"
	"fmt"
	"os"
	"sort"

	"github.com/s6t6/ebpf-remediation/pkg/compiler"
	"github.com/s6t6/ebpf-remediation/pkg/rules"
)

const matrix = `
rules:
  # --- condition: CIDR prefix      | action: drop ---
  - {id: c-prefix,   type: network_ingress, prefix: "10.1.0.0/16", action: drop}
  # --- condition: port             | action: allow ---
  - {id: c-port,     type: network_ingress, prefix: "0.0.0.0/0", port: 22, protocol: tcp, action: allow}
  # --- condition: protocol         | action: audit ---
  - {id: c-proto,    type: network_ingress, prefix: "0.0.0.0/0", protocol: udp, action: audit}
  # --- condition: tcp_flags        | action: drop ---
  - {id: c-flags,    type: network_ingress, prefix: "0.0.0.0/0", protocol: tcp, tcp_flags: xmas, action: drop}
  # --- condition: rate_limit       | action: audit ---
  - {id: c-rate,     type: network_ingress, prefix: "10.2.0.0/16", action: audit, rate_limit: {packets_per_second: 1000, burst_size: 100}}
  # --- condition: port_scan/synflood thresholds | action: audit ---
  - {id: c-behave,   type: network_ingress, prefix: "10.3.0.0/16", action: audit, port_scan: {max_distinct_ports: 20}, syn_flood: {max_half_open: 50}}
  # --- condition: file path        | action: deny ---
  - {id: c-path,     type: fs_block, path: /etc/shadow, action: deny}
  # --- condition: binary           | action: kill ---
  - {id: c-binary,   type: process_exec, binary: /bin/sh, action: kill}
  # --- condition: capability       | action: audit ---
  - {id: c-cap,      type: process_caps, capability: cap_sys_admin, action: audit}
`

type ruleCompiler interface {
	CanCompile(rules.Rule) bool
	Compile(context.Context, rules.Rule) ([]rules.IR, error)
}

func main() {
	ctx := context.Background()
	tmp, _ := os.CreateTemp("", "kpi5-*.yaml")
	defer os.Remove(tmp.Name())
	tmp.WriteString(matrix)
	tmp.Close()

	parsed, err := compiler.NewYAMLParser().ParseFile(ctx, tmp.Name())
	if err != nil {
		fmt.Println("PARSE ERROR:", err)
		os.Exit(1)
	}

	comps := []ruleCompiler{
		compiler.NewNetworkCompiler(),
		compiler.NewFSCompiler(),
		compiler.NewProcessCompiler(),
	}

	conds := map[string]string{
		"c-prefix": "CIDR prefix", "c-port": "port", "c-proto": "protocol",
		"c-flags": "tcp_flags", "c-rate": "rate_limit", "c-behave": "port_scan+syn_flood",
		"c-path": "file path", "c-binary": "binary", "c-cap": "capability",
	}
	actions := map[string]bool{}
	condsSeen := map[string]bool{}

	fmt.Printf("%-10s %-20s %-8s %-12s %s\n", "RULE", "CONDITION", "ACTION", "PARSE/VALID", "IR (map: keyB/valB)")
	fmt.Println("--------------------------------------------------------------------------------------")
	for _, r := range parsed {
		id := r.RuleID()
		status := "OK"
		if err := r.Validate(); err != nil {
			status = "INVALID: " + err.Error()
		}
		var irs []rules.IR
		for _, c := range comps {
			if c.CanCompile(r) {
				irs, err = c.Compile(ctx, r)
				if err != nil {
					status = "COMPILE ERR: " + err.Error()
				}
				break
			}
		}
		irDesc := ""
		for _, ir := range irs {
			irDesc += fmt.Sprintf("[%s: %d/%d] ", ir.MapName, len(ir.Key), len(ir.Value))
		}
		// action verb is the YAML action; recover via type assertion
		act := actionOf(r)
		actions[act] = true
		condsSeen[conds[id]] = true
		fmt.Printf("%-10s %-20s %-8s %-12s %s\n", id, conds[id], act, status, irDesc)
	}

	fmt.Println("--------------------------------------------------------------------------------------")
	fmt.Printf("Ayrı koşul (condition) sayısı: %d  -> %s\n", len(condsSeen), keys(condsSeen))
	fmt.Printf("Ayrı eylem (action) sayısı:   %d  -> %s\n", len(actions), keys(actions))
}

func actionOf(r rules.Rule) string {
	switch v := r.(type) {
	case *rules.NetworkRule:
		return string(v.RuleAction)
	case *rules.FSRule:
		return string(v.RuleAction)
	case *rules.ProcessRule:
		return string(v.RuleAction)
	}
	return "?"
}

func keys(m map[string]bool) string {
	var s []string
	for k := range m {
		s = append(s, k)
	}
	sort.Strings(s)
	out := ""
	for i, k := range s {
		if i > 0 {
			out += ", "
		}
		out += k
	}
	return out
}
