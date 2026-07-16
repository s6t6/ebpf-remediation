package rules

import (
	"net/netip"
	"testing"
)

// allActions is every action constant, used to probe Validate for each type.
var allActions = []Action{
	ActionDrop, ActionDeny, ActionAllow, ActionAudit, ActionKill, ActionSuspend,
}

// minimalValidRule returns a rule of type t with all NON-action fields set to
// valid values, so Validate's pass/fail depends solely on the action. This is
// what lets us assert ValidActions(t) matches Validate exactly.
func minimalValidRule(t RuleType, action Action) Rule {
	switch t {
	case TypeNetworkIngress, TypeNetworkEgress:
		return &NetworkRule{
			ID:         "r",
			Direction:  t,
			Prefix:     netip.MustParsePrefix("10.0.0.0/8"),
			Protocol:   ProtoAny,
			RuleAction: action,
		}
	case TypeFSOpen, TypeFSSetattr:
		return &FSRule{
			ID:         "r",
			FSRuleType: t,
			Path:       "/etc/shadow",
			RuleAction: action,
		}
	case TypeProcessExec:
		return &ProcessRule{ID: "r", ProcessType: t, Binary: "/usr/bin/curl", RuleAction: action}
	case TypeProcessSetattr:
		return &ProcessRule{ID: "r", ProcessType: t, RuleAction: action}
	case TypeProcessCaps:
		return &ProcessRule{ID: "r", ProcessType: t, Capability: "cap_sys_admin", RuleAction: action}
	default:
		return nil
	}
}

// TestValidActionsMatchValidate is the invariant that lets the rule-authoring
// UI trust ValidActions: for every rule type and every action, the action is
// in ValidActions(t) IFF a fully-valid rule with that action passes Validate.
// If a validator's accepted actions ever drift from the schema table, this
// fails.
func TestValidActionsMatchValidate(t *testing.T) {
	for ruleType := range RuleTypeSubsystem {
		allowed := map[Action]bool{}
		for _, a := range ValidActions(ruleType) {
			allowed[a] = true
		}
		if len(allowed) == 0 {
			t.Errorf("%s: ValidActions returned nothing", ruleType)
		}
		for _, action := range allActions {
			rule := minimalValidRule(ruleType, action)
			if rule == nil {
				t.Fatalf("no minimal rule for type %s", ruleType)
			}
			err := rule.Validate()
			wantOK := allowed[action]
			if wantOK && err != nil {
				t.Errorf("%s + %s: ValidActions says OK but Validate rejected: %v", ruleType, action, err)
			}
			if !wantOK && err == nil {
				t.Errorf("%s + %s: Validate accepted but action not in ValidActions", ruleType, action)
			}
		}
	}
}

// TestKnownCapabilitiesMatchValidator ensures every capability the UI would
// offer is accepted by the caps validator, and an unknown one is rejected.
func TestKnownCapabilitiesMatchValidator(t *testing.T) {
	caps := KnownCapabilities()
	if len(caps) == 0 {
		t.Fatal("KnownCapabilities is empty")
	}
	for _, c := range caps {
		r := &ProcessRule{ID: "r", ProcessType: TypeProcessCaps, Capability: c, RuleAction: ActionDeny}
		if err := r.Validate(); err != nil {
			t.Errorf("capability %q is offered but rejected by validator: %v", c, err)
		}
	}
	bogus := &ProcessRule{ID: "r", ProcessType: TypeProcessCaps, Capability: "cap_not_real", RuleAction: ActionDeny}
	if err := bogus.Validate(); err == nil {
		t.Error("validator accepted an unknown capability")
	}
}

// TestBehaviorDetectionValidation covers the SYN-flood and port-scan configs:
// thresholds must be > 0, and SYN-flood detection is ingress-only.
func TestBehaviorDetectionValidation(t *testing.T) {
	base := func() *NetworkRule {
		return &NetworkRule{
			ID:         "r",
			Direction:  TypeNetworkIngress,
			Prefix:     netip.MustParsePrefix("0.0.0.0/0"),
			Protocol:   ProtoTCP,
			RuleAction: ActionAudit,
		}
	}

	// Valid: ingress SYN-flood + port-scan with positive thresholds.
	ok := base()
	ok.SynFlood = &SynFloodConfig{MaxHalfOpen: 100}
	ok.PortScan = &PortScanConfig{MaxDistinctPorts: 20}
	if err := ok.Validate(); err != nil {
		t.Errorf("valid behavior rule rejected: %v", err)
	}

	// Zero thresholds are rejected.
	z1 := base()
	z1.SynFlood = &SynFloodConfig{MaxHalfOpen: 0}
	if err := z1.Validate(); err == nil {
		t.Error("syn_flood max_half_open=0 should be rejected")
	}
	z2 := base()
	z2.PortScan = &PortScanConfig{MaxDistinctPorts: 0}
	if err := z2.Validate(); err == nil {
		t.Error("port_scan max_distinct_ports=0 should be rejected")
	}

	// SYN-flood on egress is rejected (it defends against inbound floods).
	eg := base()
	eg.Direction = TypeNetworkEgress
	eg.RuleAction = ActionDrop
	eg.SynFlood = &SynFloodConfig{MaxHalfOpen: 50}
	if err := eg.Validate(); err == nil {
		t.Error("syn_flood on egress should be rejected")
	}
}

// TestBehavioralDetectionUnreachable rejects configs where a blanket drop/allow
// would discard or pass all traffic before the detector stages run, so the
// detection would silently do nothing.
func TestBehavioralDetectionUnreachable(t *testing.T) {
	blanket := func(action Action, ps *PortScanConfig, sf *SynFloodConfig) *NetworkRule {
		return &NetworkRule{
			ID: "r", Direction: TypeNetworkIngress,
			Prefix:   netip.MustParsePrefix("10.0.0.0/8"),
			Protocol: ProtoAny, Port: 0, RuleAction: action,
			PortScan: ps, SynFlood: sf,
		}
	}

	// Blanket drop/allow + behavioral → unreachable → rejected.
	if err := blanket(ActionDrop, &PortScanConfig{MaxDistinctPorts: 20}, nil).Validate(); err == nil {
		t.Error("blanket drop + port_scan should be rejected (detection unreachable)")
	}
	if err := blanket(ActionAllow, nil, &SynFloodConfig{MaxHalfOpen: 50}).Validate(); err == nil {
		t.Error("blanket allow + syn_flood should be rejected (detection unreachable)")
	}

	// audit is the canonical detect-and-log action → allowed even blanket.
	if err := blanket(ActionAudit, &PortScanConfig{MaxDistinctPorts: 20}, &SynFloodConfig{MaxHalfOpen: 50}).Validate(); err != nil {
		t.Errorf("blanket audit + behavioral should be valid: %v", err)
	}

	// Scoped drop (specific proto+port) leaves other traffic for the
	// detector, so it's allowed.
	scoped := &NetworkRule{
		ID: "r", Direction: TypeNetworkIngress,
		Prefix:   netip.MustParsePrefix("10.0.0.0/8"),
		Protocol: ProtoTCP, Port: 22, RuleAction: ActionDrop,
		PortScan: &PortScanConfig{MaxDistinctPorts: 20},
	}
	if err := scoped.Validate(); err != nil {
		t.Errorf("scoped drop + port_scan should be valid: %v", err)
	}
}

// TestTCPFlagsValidation covers the tcp_flags filter: known presets are
// accepted only on TCP, "any" is always fine, and unknown values are rejected.
func TestTCPFlagsValidation(t *testing.T) {
	mk := func(proto Protocol, flags string) *NetworkRule {
		return &NetworkRule{
			ID: "r", Direction: TypeNetworkIngress,
			Prefix:   netip.MustParsePrefix("0.0.0.0/0"),
			Protocol: proto, RuleAction: ActionDrop, TCPFlags: flags,
		}
	}
	// Valid presets on TCP.
	for _, f := range []string{"syn", "synack", "fin", "rst", "xmas", "null", "any", ""} {
		if err := mk(ProtoTCP, f).Validate(); err != nil {
			t.Errorf("tcp_flags=%q on tcp should be valid: %v", f, err)
		}
	}
	// A real flag preset on non-TCP is rejected.
	if err := mk(ProtoUDP, "syn").Validate(); err == nil {
		t.Error("tcp_flags=syn on udp should be rejected")
	}
	// "any" on non-TCP is fine (no filter).
	if err := mk(ProtoUDP, "any").Validate(); err != nil {
		t.Errorf("tcp_flags=any on udp should be valid: %v", err)
	}
	// Unknown preset rejected.
	if err := mk(ProtoTCP, "bogus").Validate(); err == nil {
		t.Error("unknown tcp_flags should be rejected")
	}
}

// TestValidActionsIsACopy guards against callers mutating the internal table.
func TestValidActionsIsACopy(t *testing.T) {
	got := ValidActions(TypeNetworkIngress)
	if len(got) == 0 {
		t.Fatal("no actions")
	}
	got[0] = "mutated"
	if ValidActions(TypeNetworkIngress)[0] == "mutated" {
		t.Error("ValidActions exposed its backing array")
	}
}
