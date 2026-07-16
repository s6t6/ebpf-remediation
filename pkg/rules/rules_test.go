package rules

import (
	"net/netip"
	"strings"
	"testing"
)

// ===========================================================================
// Error type tests — exercise every Error() formatter, both branches where
// applicable.
// ===========================================================================

func TestParseErrorErrorWithLine(t *testing.T) {
	e := &ParseError{File: "/etc/rules/a.yaml", Line: 12, Message: "bad indent"}
	got := e.Error()
	for _, want := range []string{"/etc/rules/a.yaml", "12", "bad indent"} {
		if !strings.Contains(got, want) {
			t.Errorf("missing %q in %q", want, got)
		}
	}
}

func TestParseErrorErrorWithoutLine(t *testing.T) {
	e := &ParseError{File: "/etc/rules/a.yaml", Message: "io error"}
	got := e.Error()
	if strings.Contains(got, ":0:") {
		t.Errorf("zero-line should be omitted: %q", got)
	}
	if !strings.Contains(got, "io error") {
		t.Errorf("missing reason in %q", got)
	}
}

func TestValidationErrorError(t *testing.T) {
	e := &ValidationError{RuleID: "r1", Field: "action", Reason: "bad"}
	got := e.Error()
	for _, want := range []string{"r1", "action", "bad"} {
		if !strings.Contains(got, want) {
			t.Errorf("missing %q in %q", want, got)
		}
	}
}

func TestCompileErrorError(t *testing.T) {
	e := &CompileError{RuleID: "r1", Reason: "no inode"}
	if !strings.Contains(e.Error(), "no inode") {
		t.Errorf("missing reason in %q", e.Error())
	}
}

func TestInjectionErrorError(t *testing.T) {
	e := &InjectionError{MapName: "m1", RuleID: "r1", Reason: "ENOSPC"}
	for _, want := range []string{"m1", "r1", "ENOSPC"} {
		if !strings.Contains(e.Error(), want) {
			t.Errorf("missing %q in %q", want, e.Error())
		}
	}
}

func TestFeatureUnavailableErrorError(t *testing.T) {
	e := &FeatureUnavailableError{Feature: "BPF_LSM", Subsystem: SubsystemFilesystem, Reason: "kernel < 5.7"}
	for _, want := range []string{"BPF_LSM", "filesystem", "kernel < 5.7"} {
		if !strings.Contains(e.Error(), want) {
			t.Errorf("missing %q in %q", want, e.Error())
		}
	}
}

func TestRemediationErrorError(t *testing.T) {
	e := &RemediationError{RuleID: "r1", AttemptedAction: ActionKill, Reason: "EPERM"}
	for _, want := range []string{"r1", "kill", "EPERM"} {
		if !strings.Contains(e.Error(), want) {
			t.Errorf("missing %q in %q", want, e.Error())
		}
	}
}

// ===========================================================================
// types.go: ValidRuleType, ValidAction
// ===========================================================================

func TestValidRuleType(t *testing.T) {
	for _, rt := range []RuleType{
		TypeNetworkIngress, TypeNetworkEgress,
		TypeFSOpen, TypeFSSetattr,
		TypeProcessExec, TypeProcessSetattr, TypeProcessCaps,
	} {
		if !ValidRuleType(rt) {
			t.Errorf("%q should be valid", rt)
		}
	}
	if ValidRuleType("garbage") {
		t.Error("garbage should not be valid")
	}
}

func TestValidAction(t *testing.T) {
	for _, a := range []Action{
		ActionDrop, ActionDeny, ActionAllow, ActionAudit, ActionKill, ActionSuspend,
	} {
		if !ValidAction(a) {
			t.Errorf("%q should be valid", a)
		}
	}
	if ValidAction("nope") {
		t.Error("nope should not be valid")
	}
}

// ===========================================================================
// NetworkRule
// ===========================================================================

func mustPrefix(t *testing.T, s string) netip.Prefix {
	t.Helper()
	p, err := netip.ParsePrefix(s)
	if err != nil {
		t.Fatalf("bad test prefix %q: %v", s, err)
	}
	return p
}

func TestNetworkRuleAccessors(t *testing.T) {
	r := &NetworkRule{ID: "n1", Direction: TypeNetworkIngress}
	if r.RuleID() != "n1" {
		t.Errorf("RuleID")
	}
	if r.Type() != TypeNetworkIngress {
		t.Errorf("Type")
	}
	if r.Subsystem() != SubsystemNetwork {
		t.Errorf("Subsystem")
	}
}

func TestNetworkRuleValidateHappyPath(t *testing.T) {
	r := &NetworkRule{
		ID:         "n1",
		Direction:  TypeNetworkIngress,
		Prefix:     mustPrefix(t, "10.0.0.0/8"),
		Port:       80,
		Protocol:   ProtoTCP,
		RuleAction: ActionDrop,
	}
	if err := r.Validate(); err != nil {
		t.Fatalf("unexpected validation error: %v", err)
	}
}

func TestNetworkRuleValidateErrors(t *testing.T) {
	valid := func() *NetworkRule {
		return &NetworkRule{
			ID:         "n1",
			Direction:  TypeNetworkIngress,
			Prefix:     mustPrefix(t, "10.0.0.0/8"),
			Protocol:   ProtoTCP,
			RuleAction: ActionDrop,
		}
	}

	cases := []struct {
		name  string
		mod   func(*NetworkRule)
		field string
	}{
		{"empty id", func(r *NetworkRule) { r.ID = "" }, "id"},
		{"bad direction", func(r *NetworkRule) { r.Direction = "weird" }, "direction"},
		{"invalid prefix", func(r *NetworkRule) { r.Prefix = netip.Prefix{} }, "prefix"},
		{"bad protocol", func(r *NetworkRule) { r.Protocol = "sctp" }, "protocol"},
		{"bad action kill", func(r *NetworkRule) { r.RuleAction = ActionKill }, "action"},
		{"bad action suspend", func(r *NetworkRule) { r.RuleAction = ActionSuspend }, "action"},
		{"bad action deny (not for net)", func(r *NetworkRule) { r.RuleAction = ActionDeny }, "action"},
		{"rate limit zero pps", func(r *NetworkRule) {
			r.RateLimit = &RateLimitConfig{PacketsPerSecond: 0}
		}, "rate_limit.packets_per_second"},
	}

	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			r := valid()
			c.mod(r)
			err := r.Validate()
			if err == nil {
				t.Fatalf("expected error")
			}
			ve, ok := err.(*ValidationError)
			if !ok {
				t.Fatalf("want *ValidationError, got %T", err)
			}
			if ve.Field != c.field {
				t.Errorf("field: got %q, want %q", ve.Field, c.field)
			}
		})
	}
}

func TestNetworkRuleValidateActionAllowAuditOK(t *testing.T) {
	for _, a := range []Action{ActionAllow, ActionAudit} {
		r := &NetworkRule{
			ID:         "n1",
			Direction:  TypeNetworkEgress,
			Prefix:     mustPrefix(t, "0.0.0.0/0"),
			Protocol:   ProtoAny,
			RuleAction: a,
		}
		if err := r.Validate(); err != nil {
			t.Errorf("action %q should be valid for network: %v", a, err)
		}
	}
}

func TestNetworkRuleRateLimitOK(t *testing.T) {
	r := &NetworkRule{
		ID:         "n1",
		Direction:  TypeNetworkIngress,
		Prefix:     mustPrefix(t, "10.0.0.0/8"),
		Protocol:   ProtoTCP,
		RuleAction: ActionDrop,
		RateLimit:  &RateLimitConfig{PacketsPerSecond: 100, BurstSize: 200},
	}
	if err := r.Validate(); err != nil {
		t.Errorf("non-zero rate limit should be valid: %v", err)
	}
}

func TestValidProtocol(t *testing.T) {
	for _, p := range []Protocol{ProtoTCP, ProtoUDP, ProtoICMP, ProtoAny} {
		if !validProtocol(p) {
			t.Errorf("%q should be valid", p)
		}
	}
	if validProtocol("ftp") {
		t.Error("ftp should not be valid")
	}
}

// ===========================================================================
// FSRule
// ===========================================================================

func TestFSRuleAccessors(t *testing.T) {
	r := &FSRule{ID: "f1", FSRuleType: TypeFSOpen}
	if r.RuleID() != "f1" || r.Type() != TypeFSOpen || r.Subsystem() != SubsystemFilesystem {
		t.Errorf("accessors")
	}
}

func TestFSRuleValidateHappyPath(t *testing.T) {
	for _, c := range []struct {
		name string
		r    *FSRule
	}{
		{"block by path", &FSRule{ID: "f1", FSRuleType: TypeFSOpen, Path: "/etc/passwd", RuleAction: ActionDeny}},
		{"block by inode", &FSRule{ID: "f2", FSRuleType: TypeFSSetattr, Inode: 12345, RuleAction: ActionKill}},
		{"audit", &FSRule{ID: "f3", FSRuleType: TypeFSOpen, Path: "/var/log/syslog", RuleAction: ActionAudit}},
		{"suspend", &FSRule{ID: "f4", FSRuleType: TypeFSSetattr, Path: "/x", RuleAction: ActionSuspend}},
	} {
		t.Run(c.name, func(t *testing.T) {
			if err := c.r.Validate(); err != nil {
				t.Errorf("expected valid, got %v", err)
			}
		})
	}
}

func TestFSRuleValidateErrors(t *testing.T) {
	cases := []struct {
		name  string
		r     *FSRule
		field string
	}{
		{"empty id", &FSRule{FSRuleType: TypeFSOpen, Path: "/x", RuleAction: ActionDeny}, "id"},
		{"bad type", &FSRule{ID: "f1", FSRuleType: "weird", Path: "/x", RuleAction: ActionDeny}, "type"},
		{"no path and no inode", &FSRule{ID: "f1", FSRuleType: TypeFSOpen, RuleAction: ActionDeny}, "path"},
		{"bad action drop", &FSRule{ID: "f1", FSRuleType: TypeFSOpen, Path: "/x", RuleAction: ActionDrop}, "action"},
		{"audit + kill contradiction", &FSRule{ID: "f1", FSRuleType: TypeFSSetattr, Path: "/x", RuleAction: ActionKill}, "action"},
		{"audit + suspend contradiction", &FSRule{ID: "f1", FSRuleType: TypeFSSetattr, Path: "/x", RuleAction: ActionSuspend}, "action"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			err := c.r.Validate()
			if err == nil {
				t.Fatal("expected error")
			}
			ve, ok := err.(*ValidationError)
			if !ok {
				t.Fatalf("want *ValidationError, got %T", err)
			}
			if ve.Field != c.field {
				t.Errorf("field: got %q, want %q", ve.Field, c.field)
			}
		})
	}
}

// ===========================================================================
// ProcessRule
// ===========================================================================

func TestProcessRuleAccessors(t *testing.T) {
	r := &ProcessRule{ID: "p1", ProcessType: TypeProcessExec}
	if r.RuleID() != "p1" || r.Type() != TypeProcessExec || r.Subsystem() != SubsystemProcess {
		t.Errorf("accessors")
	}
}

func TestProcessRuleValidateHappyPaths(t *testing.T) {
	for _, c := range []struct {
		name string
		r    *ProcessRule
	}{
		{"exec by binary", &ProcessRule{ID: "p1", ProcessType: TypeProcessExec, Binary: "/usr/bin/nc", RuleAction: ActionDeny}},
		{"exec by inode + kill", &ProcessRule{ID: "p2", ProcessType: TypeProcessExec, Inode: 42, RuleAction: ActionKill}},
		{"exec allow", &ProcessRule{ID: "p3", ProcessType: TypeProcessExec, Binary: "/x", RuleAction: ActionAllow}},
		{"exec audit", &ProcessRule{ID: "p4", ProcessType: TypeProcessExec, Binary: "/x", RuleAction: ActionAudit}},
		{"setattr deny", &ProcessRule{ID: "p5", ProcessType: TypeProcessSetattr, RuleAction: ActionDeny}},
		{"setattr audit", &ProcessRule{ID: "p6", ProcessType: TypeProcessSetattr, RuleAction: ActionAudit}},
		{"caps deny", &ProcessRule{ID: "p7", ProcessType: TypeProcessCaps, Capability: "cap_sys_admin", RuleAction: ActionDeny}},
		{"caps audit", &ProcessRule{ID: "p8", ProcessType: TypeProcessCaps, Capability: "cap_net_admin", RuleAction: ActionAudit}},
		{"caps allow", &ProcessRule{ID: "p9", ProcessType: TypeProcessCaps, Capability: "cap_setuid", RuleAction: ActionAllow}},
	} {
		t.Run(c.name, func(t *testing.T) {
			if err := c.r.Validate(); err != nil {
				t.Errorf("expected valid, got %v", err)
			}
		})
	}
}

func TestProcessRuleValidateErrors(t *testing.T) {
	cases := []struct {
		name  string
		r     *ProcessRule
		field string
	}{
		{"empty id", &ProcessRule{ProcessType: TypeProcessExec, Binary: "/x", RuleAction: ActionDeny}, "id"},
		{"bad type", &ProcessRule{ID: "p1", ProcessType: "weird", RuleAction: ActionDeny}, "type"},
		{"exec no binary or inode", &ProcessRule{ID: "p1", ProcessType: TypeProcessExec, RuleAction: ActionDeny}, "binary"},
		{"exec bad action suspend", &ProcessRule{ID: "p1", ProcessType: TypeProcessExec, Binary: "/x", RuleAction: ActionSuspend}, "action"},
		{"setattr bad action kill", &ProcessRule{ID: "p1", ProcessType: TypeProcessSetattr, RuleAction: ActionKill}, "action"},
		{"caps no capability", &ProcessRule{ID: "p1", ProcessType: TypeProcessCaps, RuleAction: ActionDeny}, "capability"},
		{"caps unknown capability", &ProcessRule{ID: "p1", ProcessType: TypeProcessCaps, Capability: "cap_chown", RuleAction: ActionDeny}, "capability"},
		{"caps bad action drop", &ProcessRule{ID: "p1", ProcessType: TypeProcessCaps, Capability: "cap_sys_admin", RuleAction: ActionDrop}, "action"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			err := c.r.Validate()
			if err == nil {
				t.Fatal("expected error")
			}
			ve, ok := err.(*ValidationError)
			if !ok {
				t.Fatalf("want *ValidationError, got %T", err)
			}
			if ve.Field != c.field {
				t.Errorf("field: got %q, want %q", ve.Field, c.field)
			}
		})
	}
}

func TestValidCapability(t *testing.T) {
	for _, c := range []string{
		"cap_sys_admin", "cap_net_admin", "cap_sys_ptrace",
		"cap_setuid", "cap_setgid", "cap_dac_override", "cap_fowner",
	} {
		if !validCapability(c) {
			t.Errorf("%q should be valid", c)
		}
	}
	if validCapability("cap_chown") {
		t.Error("cap_chown should not be valid (not in security-relevant subset)")
	}
}
