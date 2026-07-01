package compiler

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"testing"

	"github.com/s6t6/ebpf-remediation/pkg/rules"
)

// ===========================================================================
// CanCompile tests
// ===========================================================================

func TestNetworkCompilerCanCompile(t *testing.T) {
	c := NewNetworkCompiler()

	tests := []struct {
		name     string
		ruleType rules.RuleType
		want     bool
	}{
		{"ingress", rules.TypeNetworkIngress, true},
		{"egress", rules.TypeNetworkEgress, true},
		{"fs_block", rules.TypeFSBlock, false},
		{"fs_audit", rules.TypeFSAudit, false},
		{"process_exec", rules.TypeProcessExec, false},
		{"process_setattr", rules.TypeProcessSetattr, false},
		{"process_caps", rules.TypeProcessCaps, false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			rule := &mockRule{ruleType: tt.ruleType}
			got := c.CanCompile(rule)
			if got != tt.want {
				t.Errorf("CanCompile(%s) = %v, want %v", tt.ruleType, got, tt.want)
			}
		})
	}
}

// ===========================================================================
// Compile: IPv4 ingress with full options
// ===========================================================================

func TestCompileIPv4IngressFull(t *testing.T) {
	c := NewNetworkCompiler()

	rule := &rules.NetworkRule{
		ID:         "block-bad-cidr",
		Direction:  rules.TypeNetworkIngress,
		Prefix:     netip.MustParsePrefix("10.0.0.0/8"),
		Port:       443,
		Protocol:   rules.ProtoTCP,
		RuleAction: rules.ActionDrop,
		RateLimit: &rules.RateLimitConfig{
			PacketsPerSecond: 1000,
			BurstSize:        2000,
		},
	}

	irs, err := c.Compile(context.Background(), rule)

	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	// A rate-limited ingress IPv4 rule produces TWO IRs: the policy
	// entry (net_ingress_v4) plus an LPM-trie seed for xdp_rate_state.
	// See encodeRateStateKey in network.go.
	if len(irs) != 2 {
		t.Fatalf("expected 2 IRs (policy + rate-state seed), got %d", len(irs))
	}

	// The first IR is the policy entry; rate-state seed is irs[1].
	ir := irs[0]

	// Verify map name
	if ir.MapName != MapNetIngressV4 {
		t.Errorf("map name: expected %q, got %q", MapNetIngressV4, ir.MapName)
	}

	// Validate the rate-state IR shape: key is {prefixlen:u32, addr:4 bytes}
	// and value is zeroed (kernel will populate on first matching packet).
	rs := irs[1]
	if rs.MapName != MapXDPRateState {
		t.Errorf("rate-state map name: expected %q, got %q", MapXDPRateState, rs.MapName)
	}
	if len(rs.Key) != XDPRateStateKeySize {
		t.Errorf("rate-state key size: expected %d, got %d", XDPRateStateKeySize, len(rs.Key))
	}
	if len(rs.Value) != XDPRateStateValueSize {
		t.Errorf("rate-state value size: expected %d, got %d", XDPRateStateValueSize, len(rs.Value))
	}
	// Value must be all zero — the kernel populates window_start and
	// packet_count on first packet. Re-writing nonzero would clobber state.
	for i, b := range rs.Value {
		if b != 0 {
			t.Errorf("rate-state value[%d] = %#x, want 0", i, b)
		}
	}

	// Verify source tracing
	if ir.SourceRuleID != "block-bad-cidr" {
		t.Errorf("source rule: expected %q, got %q", "block-bad-cidr", ir.SourceRuleID)
	}

	// Verify key: 8 bytes
	// [0:4]  10.0.0.0 = {0x0A, 0x00, 0x00, 0x00}
	// [4]    prefix_len = 8
	// [5]    protocol = 6 (TCP)
	// [6:8]  port = 443 big-endian = {0x01, 0xBB}
	expectedKey := []byte{0x0A, 0x00, 0x00, 0x00, 0x08, 0x06, 0x01, 0xBB}
	if !bytes.Equal(ir.Key, expectedKey) {
		t.Errorf("key:\n  expected: %v\n  got:      %v", expectedKey, ir.Key)
	}
	if len(ir.Key) != NetKeyV4Size {
		t.Errorf("key size: expected %d, got %d", NetKeyV4Size, len(ir.Key))
	}

	// Verify value: 12 bytes
	// [0]    action = 1 (drop)
	// [1]    flags = 0
	// [2:4]  padding = 0
	// [4:8]  pps = 1000 host byte order = {0xE8, 0x03, 0x00, 0x00}
	// [8:12] burst = 2000 host byte order = {0xD0, 0x07, 0x00, 0x00}
	expectedValue := []byte{
		0x01, 0x00, 0x00, 0x00,
		0xE8, 0x03, 0x00, 0x00,
		0xD0, 0x07, 0x00, 0x00,
	}
	if !bytes.Equal(ir.Value, expectedValue) {
		t.Errorf("value:\n  expected: %v\n  got:      %v", expectedValue, ir.Value)
	}
	if len(ir.Value) != NetValueSize {
		t.Errorf("value size: expected %d, got %d", NetValueSize, len(ir.Value))
	}
}

// ===========================================================================
// Compile: dry-run sets the net_value flags byte
// ===========================================================================

func TestCompileDryRunSetsFlagByte(t *testing.T) {
	c := NewNetworkCompiler()
	rule := &rules.NetworkRule{
		ID:          "dryrun-drop",
		Direction:   rules.TypeNetworkIngress,
		Prefix:      netip.MustParsePrefix("203.0.113.0/24"),
		Port:        8080,
		Protocol:    rules.ProtoTCP,
		RuleAction:  rules.ActionDrop,
		Remediation: rules.RemediationConfig{DryRun: true},
	}
	irs, err := c.Compile(context.Background(), rule)
	if err != nil {
		t.Fatalf("Compile: %v", err)
	}
	if got := irs[0].Value[1]; got&NetFlagDryRun == 0 {
		t.Errorf("flags byte [1] = 0x%02x, want dry-run bit 0x%02x set", got, NetFlagDryRun)
	}

	// Without dry-run, the flags byte must not carry the dry-run bit.
	rule.Remediation.DryRun = false
	irs, _ = c.Compile(context.Background(), rule)
	if got := irs[0].Value[1]; got&NetFlagDryRun != 0 {
		t.Errorf("flags byte without dry-run = 0x%02x, dry-run bit should be clear", got)
	}

	// Remediation enabled sets its own bit, independent of dry-run.
	rule.Remediation = rules.RemediationConfig{Enabled: true}
	irs, _ = c.Compile(context.Background(), rule)
	if got := irs[0].Value[1]; got&NetFlagRemediationEnabled == 0 {
		t.Errorf("flags byte = 0x%02x, want remediation-enabled bit set", got)
	}
}

// ===========================================================================
// Compile: TCP-flag filter + dry-run encode into net_value bytes [1..3]
// ===========================================================================

func TestCompileEncodesFlagsAndDryRun(t *testing.T) {
	c := NewNetworkCompiler()
	rule := &rules.NetworkRule{
		ID:          "xmas-drop",
		Direction:   rules.TypeNetworkIngress,
		Prefix:      netip.MustParsePrefix("0.0.0.0/0"),
		Port:        80,
		Protocol:    rules.ProtoTCP,
		RuleAction:  rules.ActionDrop,
		TCPFlags:    "xmas",
		Remediation: rules.RemediationConfig{DryRun: true},
	}
	irs, err := c.Compile(context.Background(), rule)
	if err != nil {
		t.Fatalf("Compile: %v", err)
	}
	v := irs[0].Value
	// [1] flags: dry-run bit set.
	if v[1]&NetFlagDryRun == 0 {
		t.Errorf("flags byte [1]=0x%02x, dry-run bit not set", v[1])
	}
	// [2]/[3] TCP flag filter for "xmas" = FIN|PSH|URG required & masked.
	want := rules.TCPFlagPresets["xmas"]
	if v[2] != want.Required || v[3] != want.Mask {
		t.Errorf("tcp flags [2]=0x%02x [3]=0x%02x, want req=0x%02x mask=0x%02x", v[2], v[3], want.Required, want.Mask)
	}

	// No flag filter / no dry-run → bytes stay 0.
	plain := &rules.NetworkRule{ID: "p", Direction: rules.TypeNetworkIngress,
		Prefix: netip.MustParsePrefix("0.0.0.0/0"), Protocol: rules.ProtoTCP, RuleAction: rules.ActionDrop}
	irs2, _ := c.Compile(context.Background(), plain)
	if irs2[0].Value[1] != 0 || irs2[0].Value[2] != 0 || irs2[0].Value[3] != 0 {
		t.Errorf("plain rule flag bytes not zero: %v", irs2[0].Value[1:4])
	}
}

// ===========================================================================
// Compile: behavioral detection seeds net_behavior_config
// ===========================================================================

func TestCompileSeedsBehaviorConfig(t *testing.T) {
	c := NewNetworkCompiler()
	rule := &rules.NetworkRule{
		ID:         "guard",
		Direction:  rules.TypeNetworkIngress,
		Prefix:     netip.MustParsePrefix("0.0.0.0/0"),
		Protocol:   rules.ProtoAny,
		RuleAction: rules.ActionAudit,
		SynFlood:   &rules.SynFloodConfig{MaxHalfOpen: 100},
		PortScan:   &rules.PortScanConfig{MaxDistinctPorts: 20},
	}
	irs, err := c.Compile(context.Background(), rule)
	if err != nil {
		t.Fatalf("Compile: %v", err)
	}

	var cfg *rules.IR
	for i := range irs {
		if irs[i].MapName == MapNetBehaviorConfig {
			cfg = &irs[i]
		}
	}
	if cfg == nil {
		t.Fatal("no net_behavior_config IR emitted")
	}
	if len(cfg.Value) != NetBehaviorCfgSize {
		t.Fatalf("config value size %d, want %d", len(cfg.Value), NetBehaviorCfgSize)
	}
	scan := binary.NativeEndian.Uint32(cfg.Value[0:4])
	syn := binary.NativeEndian.Uint32(cfg.Value[4:8])
	if scan != 20 || syn != 100 {
		t.Errorf("config = {scan:%d, syn:%d}, want {20, 100}", scan, syn)
	}
	// Key must use protocol=any, port=0 so the BPF cascade finds it.
	if cfg.Key[5] != ProtoCodeAny || cfg.Key[6] != 0 || cfg.Key[7] != 0 {
		t.Errorf("behavior key proto/port = %d/%d%d, want any/0", cfg.Key[5], cfg.Key[6], cfg.Key[7])
	}

	// No detection config → no behavior-config entry.
	plain := &rules.NetworkRule{
		ID: "plain", Direction: rules.TypeNetworkIngress,
		Prefix: netip.MustParsePrefix("10.0.0.0/8"), Protocol: rules.ProtoTCP,
		RuleAction: rules.ActionDrop,
	}
	irs2, _ := c.Compile(context.Background(), plain)
	for _, ir := range irs2 {
		if ir.MapName == MapNetBehaviorConfig {
			t.Error("plain rule should not emit behavior config")
		}
	}
}

// ===========================================================================
// Compile: IPv4 egress, no rate limit
// ===========================================================================

func TestCompileIPv4EgressNoRateLimit(t *testing.T) {
	c := NewNetworkCompiler()

	rule := &rules.NetworkRule{
		ID:         "audit-lateral",
		Direction:  rules.TypeNetworkEgress,
		Prefix:     netip.MustParsePrefix("192.168.0.0/16"),
		Port:       0,
		Protocol:   rules.ProtoAny,
		RuleAction: rules.ActionAudit,
	}

	irs, err := c.Compile(context.Background(), rule)

	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	ir := irs[0]

	if ir.MapName != MapNetEgressV4 {
		t.Errorf("map name: expected %q, got %q", MapNetEgressV4, ir.MapName)
	}

	expectedKey := []byte{0xC0, 0xA8, 0x00, 0x00, 0x10, 0x00, 0x00, 0x00}
	if !bytes.Equal(ir.Key, expectedKey) {
		t.Errorf("key:\n  expected: %v\n  got:      %v", expectedKey, ir.Key)
	}

	expectedValue := []byte{
		0x03, 0x00, 0x00, 0x00,
		0x00, 0x00, 0x00, 0x00,
		0x00, 0x00, 0x00, 0x00,
	}
	if !bytes.Equal(ir.Value, expectedValue) {
		t.Errorf("value:\n  expected: %v\n  got:      %v", expectedValue, ir.Value)
	}
}

// ===========================================================================
// Compile: IPv4 allow rule
// ===========================================================================

func TestCompileIPv4Allow(t *testing.T) {
	c := NewNetworkCompiler()

	rule := &rules.NetworkRule{
		ID:         "allow-dns",
		Direction:  rules.TypeNetworkIngress,
		Prefix:     netip.MustParsePrefix("8.8.8.8/32"),
		Port:       53,
		Protocol:   rules.ProtoUDP,
		RuleAction: rules.ActionAllow,
	}

	irs, err := c.Compile(context.Background(), rule)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	ir := irs[0]

	expectedKey := []byte{0x08, 0x08, 0x08, 0x08, 0x20, 0x11, 0x00, 0x35}
	if !bytes.Equal(ir.Key, expectedKey) {
		t.Errorf("key:\n  expected: %v\n  got:      %v", expectedKey, ir.Key)
	}

	if ir.Value[0] != ActionCodeAllow {
		t.Errorf("action: expected %d (allow), got %d", ActionCodeAllow, ir.Value[0])
	}
}

// ===========================================================================
// Compile: ICMP protocol
// ===========================================================================

func TestCompileICMPProtocol(t *testing.T) {
	c := NewNetworkCompiler()

	rule := &rules.NetworkRule{
		ID:         "drop-icmp",
		Direction:  rules.TypeNetworkIngress,
		Prefix:     netip.MustParsePrefix("0.0.0.0/0"),
		Protocol:   rules.ProtoICMP,
		RuleAction: rules.ActionDrop,
	}

	irs, err := c.Compile(context.Background(), rule)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	ir := irs[0]

	// [0:4]  0.0.0.0 = {0x00, 0x00, 0x00, 0x00}
	// [4]    prefix_len = 0 (match everything)
	// [5]    protocol = 1 (ICMP)
	// [6:8]  port = 0
	expectedKey := []byte{0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00}
	if !bytes.Equal(ir.Key, expectedKey) {
		t.Errorf("key:\n  expected: %v\n  got:      %v", expectedKey, ir.Key)
	}
}

// ===========================================================================
// Compile: IPv6 ingress
// ===========================================================================

func TestCompileIPv6Ingress(t *testing.T) {
	c := NewNetworkCompiler()

	rule := &rules.NetworkRule{
		ID:         "block-v6-prefix",
		Direction:  rules.TypeNetworkIngress,
		Prefix:     netip.MustParsePrefix("2001:db8::/32"),
		Port:       80,
		Protocol:   rules.ProtoTCP,
		RuleAction: rules.ActionDrop,
	}

	irs, err := c.Compile(context.Background(), rule)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	ir := irs[0]

	// Verify it goes to the V6 map
	if ir.MapName != MapNetIngressV6 {
		t.Errorf("map name: expected %q, got %q", MapNetIngressV6, ir.MapName)
	}

	// Key size should be 20 for v6
	if len(ir.Key) != NetKeyV6Size {
		t.Fatalf("key size: expected %d, got %d", NetKeyV6Size, len(ir.Key))
	}

	// [0:16] 2001:0db8:: in network byte order
	// 2001:0db8:0000:0000:0000:0000:0000:0000
	expectedAddr := []byte{
		0x20, 0x01, 0x0d, 0xb8,
		0x00, 0x00, 0x00, 0x00,
		0x00, 0x00, 0x00, 0x00,
		0x00, 0x00, 0x00, 0x00,
	}
	if !bytes.Equal(ir.Key[0:16], expectedAddr) {
		t.Errorf("addr:\n  expected: %v\n  got:      %v", expectedAddr, ir.Key[0:16])
	}

	// [16] prefix_len = 32
	if ir.Key[16] != 32 {
		t.Errorf("prefix_len: expected 32, got %d", ir.Key[16])
	}

	// [17] protocol = 6 (TCP)
	if ir.Key[17] != ProtoCodeTCP {
		t.Errorf("protocol: expected %d (TCP), got %d", ProtoCodeTCP, ir.Key[17])
	}

	// [18:20] port = 80 big-endian = {0x00, 0x50}
	port := binary.BigEndian.Uint16(ir.Key[18:20])
	if port != 80 {
		t.Errorf("port: expected 80, got %d", port)
	}

	// Value size should still be 12
	if len(ir.Value) != NetValueSize {
		t.Errorf("value size: expected %d, got %d", NetValueSize, len(ir.Value))
	}
}

// ===========================================================================
// Compile: IPv6 egress
// ===========================================================================

func TestCompileIPv6Egress(t *testing.T) {
	c := NewNetworkCompiler()

	rule := &rules.NetworkRule{
		ID:         "audit-v6-egress",
		Direction:  rules.TypeNetworkEgress,
		Prefix:     netip.MustParsePrefix("fd00::/8"),
		Protocol:   rules.ProtoAny,
		RuleAction: rules.ActionAudit,
	}

	irs, err := c.Compile(context.Background(), rule)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if irs[0].MapName != MapNetEgressV6 {
		t.Errorf("map name: expected %q, got %q", MapNetEgressV6, irs[0].MapName)
	}
}

// ===========================================================================
// Compile: IPv6 loopback (::1/128)
// ===========================================================================

func TestCompileIPv6Loopback(t *testing.T) {
	c := NewNetworkCompiler()

	rule := &rules.NetworkRule{
		ID:         "block-v6-loopback",
		Direction:  rules.TypeNetworkIngress,
		Prefix:     netip.MustParsePrefix("::1/128"),
		Protocol:   rules.ProtoAny,
		RuleAction: rules.ActionDrop,
	}

	irs, err := c.Compile(context.Background(), rule)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	ir := irs[0]

	if ir.MapName != MapNetIngressV6 {
		t.Errorf("map name: expected V6 map, got %q", ir.MapName)
	}

	expectedAddr := []byte{
		0x00, 0x00, 0x00, 0x00,
		0x00, 0x00, 0x00, 0x00,
		0x00, 0x00, 0x00, 0x00,
		0x00, 0x00, 0x00, 0x01,
	}
	if !bytes.Equal(ir.Key[0:16], expectedAddr) {
		t.Errorf("addr:\n  expected: %v\n  got:      %v", expectedAddr, ir.Key[0:16])
	}

	if ir.Key[16] != 128 {
		t.Errorf("prefix_len: expected 128, got %d", ir.Key[16])
	}
}

// ===========================================================================
// Compile: Prefix normalization (10.0.0.5/8 → 10.0.0.0/8)
// ===========================================================================

func TestCompilePrefixNormalization(t *testing.T) {
	c := NewNetworkCompiler()

	rule := &rules.NetworkRule{
		ID:         "normalize-test",
		Direction:  rules.TypeNetworkIngress,
		Prefix:     netip.MustParsePrefix("10.0.0.5/8"),
		Protocol:   rules.ProtoAny,
		RuleAction: rules.ActionDrop,
	}

	irs, err := c.Compile(context.Background(), rule)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	// Key should contain 10.0.0.0, NOT 10.0.0.5
	expectedAddr := []byte{0x0A, 0x00, 0x00, 0x00}
	if !bytes.Equal(irs[0].Key[0:4], expectedAddr) {
		t.Errorf("expected normalized addr 10.0.0.0, got %v", irs[0].Key[0:4])
	}
}

// ===========================================================================
// Compile: Wrong rule type produces CompileError
// ===========================================================================

func TestCompileWrongRuleType(t *testing.T) {
	c := NewNetworkCompiler()

	rule := &rules.FSRule{
		ID:         "not-a-network-rule",
		FSRuleType: rules.TypeFSBlock,
		Path:       "/etc/passwd",
		RuleAction: rules.ActionDeny,
	}

	_, err := c.Compile(context.Background(), rule)
	if err == nil {
		t.Fatal("expected error for wrong rule type")
	}

	var compErr *rules.CompileError
	if !errors.As(err, &compErr) {
		t.Fatalf("expected *rules.CompileError, got %T: %v", err, err)
	}
}

// ===========================================================================
// Compile: Unsupported action produces CompileError
// ===========================================================================

func TestCompileUnsupportedAction(t *testing.T) {
	c := NewNetworkCompiler()

	rule := &rules.NetworkRule{
		ID:         "bad-action",
		Direction:  rules.TypeNetworkIngress,
		Prefix:     netip.MustParsePrefix("10.0.0.0/8"),
		Protocol:   rules.ProtoTCP,
		RuleAction: rules.ActionKill, // kill doesn't apply to network rules
	}

	_, err := c.Compile(context.Background(), rule)
	if err == nil {
		t.Fatal("expected error for unsupported network action")
	}

	var compErr *rules.CompileError
	if !errors.As(err, &compErr) {
		t.Fatalf("expected *rules.CompileError, got %T: %v", err, err)
	}
}

// ===========================================================================
// Compile: Context cancellation
// ===========================================================================

func TestCompileContextCancelled(t *testing.T) {
	c := NewNetworkCompiler()

	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	rule := &rules.NetworkRule{
		ID:         "test",
		Direction:  rules.TypeNetworkIngress,
		Prefix:     netip.MustParsePrefix("10.0.0.0/8"),
		Protocol:   rules.ProtoAny,
		RuleAction: rules.ActionDrop,
	}

	_, err := c.Compile(ctx, rule)
	if err == nil {
		t.Fatal("expected error for cancelled context")
	}
	if !errors.Is(err, context.Canceled) {
		t.Errorf("expected context.Canceled, got: %v", err)
	}
}

// ===========================================================================
// Encode helpers
// ===========================================================================

func TestEncodeNetworkAction(t *testing.T) {
	tests := []struct {
		action rules.Action
		want   uint8
		err    bool
	}{
		{rules.ActionDrop, ActionCodeDrop, false},
		{rules.ActionAllow, ActionCodeAllow, false},
		{rules.ActionAudit, ActionCodeAudit, false},
		{rules.ActionKill, 0, true},
		{rules.ActionSuspend, 0, true},
		{rules.ActionDeny, 0, true},
		{rules.Action("invalid"), 0, true},
	}

	for _, tt := range tests {
		t.Run(string(tt.action), func(t *testing.T) {
			got, err := EncodeNetworkAction(tt.action)
			if tt.err {
				if err == nil {
					t.Error("expected error")
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if got != tt.want {
				t.Errorf("expected %d, got %d", tt.want, got)
			}
		})
	}
}

func TestEncodeProtocol(t *testing.T) {
	tests := []struct {
		proto rules.Protocol
		want  uint8
		err   bool
	}{
		{rules.ProtoAny, ProtoCodeAny, false},
		{rules.ProtoTCP, ProtoCodeTCP, false},
		{rules.ProtoUDP, ProtoCodeUDP, false},
		{rules.ProtoICMP, ProtoCodeICMP, false},
		{"", ProtoCodeAny, false}, // empty defaults to any
		{rules.Protocol("sctp"), 0, true},
	}

	for _, tt := range tests {
		t.Run(string(tt.proto), func(t *testing.T) {
			got, err := EncodeProtocol(tt.proto)
			if tt.err {
				if err == nil {
					t.Error("expected error")
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if got != tt.want {
				t.Errorf("expected %d, got %d", tt.want, got)
			}
		})
	}
}

// ===========================================================================
// Value byte-level verification: rate limit encoding
// ===========================================================================

func TestValueRateLimitByteOrder(t *testing.T) {
	c := NewNetworkCompiler()

	rule := &rules.NetworkRule{
		ID:         "rate-test",
		Direction:  rules.TypeNetworkIngress,
		Prefix:     netip.MustParsePrefix("10.0.0.0/8"),
		Protocol:   rules.ProtoAny,
		RuleAction: rules.ActionDrop,
		RateLimit: &rules.RateLimitConfig{
			PacketsPerSecond: 0x01020304,
			BurstSize:        0x05060708,
		},
	}

	irs, err := c.Compile(context.Background(), rule)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	val := irs[0].Value

	// PPS at [4:8] in host byte order
	pps := binary.NativeEndian.Uint32(val[4:8])
	if pps != 0x01020304 {
		t.Errorf("pps: expected 0x01020304, got 0x%08x", pps)
	}

	// Burst at [8:12] in host byte order
	burst := binary.NativeEndian.Uint32(val[8:12])
	if burst != 0x05060708 {
		t.Errorf("burst: expected 0x05060708, got 0x%08x", burst)
	}
}

// ===========================================================================
// Key byte-level verification: port byte order
// ===========================================================================

func TestKeyPortByteOrder(t *testing.T) {
	c := NewNetworkCompiler()

	rule := &rules.NetworkRule{
		ID:         "port-order-test",
		Direction:  rules.TypeNetworkIngress,
		Prefix:     netip.MustParsePrefix("10.0.0.0/8"),
		Port:       8080,
		Protocol:   rules.ProtoTCP,
		RuleAction: rules.ActionDrop,
	}

	irs, err := c.Compile(context.Background(), rule)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	// Port at [6:8] in big-endian (network byte order)
	// 8080 = 0x1F90
	port := binary.BigEndian.Uint16(irs[0].Key[6:8])
	if port != 8080 {
		t.Errorf("port: expected 8080, got %d", port)
	}
}

// ===========================================================================
// Integration: Parser → Engine → NetworkCompiler end-to-end
// ===========================================================================

func TestEndToEndParserToCompiler(t *testing.T) {
	dir := makeTempDir(t)
	writeTempYAML(t, dir, "network.yaml", `
rules:
  - id: block-rfc1918-a
    type: network_ingress
    action: drop
    prefix: "10.0.0.0/8"
    protocol: tcp
    port: 443
  - id: block-rfc1918-b
    type: network_ingress
    action: drop
    prefix: "172.16.0.0/12"
    protocol: any
  - id: audit-egress
    type: network_egress
    action: audit
    prefix: "192.168.0.0/16"
    port: 22
    protocol: tcp
`)

	// Step 1: Parse
	parser := NewYAMLParser()
	parsed, parseErrs := parser.Parse(context.Background(), dir)

	if len(parseErrs) != 0 {
		t.Fatalf("parse errors: %v", parseErrs)
	}
	if len(parsed) != 3 {
		t.Fatalf("expected 3 parsed rules, got %d", len(parsed))
	}

	// Step 2: Compile via Engine
	engine := NewEngine()
	engine.Register(NewNetworkCompiler())

	irs, compileErrs := engine.Process(context.Background(), parsed)

	if len(compileErrs) != 0 {
		t.Fatalf("compile errors: %v", compileErrs)
	}
	if len(irs) != 3 {
		t.Fatalf("expected 3 IRs, got %d", len(irs))
	}

	// Verify each IR has the correct map and key size
	for _, ir := range irs {
		switch ir.MapName {
		case MapNetIngressV4:
			if len(ir.Key) != NetKeyV4Size {
				t.Errorf("IR %q: expected key size %d, got %d",
					ir.SourceRuleID, NetKeyV4Size, len(ir.Key))
			}
		case MapNetEgressV4:
			if len(ir.Key) != NetKeyV4Size {
				t.Errorf("IR %q: expected key size %d, got %d",
					ir.SourceRuleID, NetKeyV4Size, len(ir.Key))
			}
		default:
			// Acceptable for v6 maps too
		}
		if len(ir.Value) != NetValueSize {
			t.Errorf("IR %q: expected value size %d, got %d",
				ir.SourceRuleID, NetValueSize, len(ir.Value))
		}
		if ir.SourceRuleID == "" {
			t.Error("IR missing source rule ID")
		}
	}

	// Verify correct map routing
	mapCounts := make(map[string]int)
	for _, ir := range irs {
		mapCounts[ir.MapName]++
	}
	if mapCounts[MapNetIngressV4] != 2 {
		t.Errorf("expected 2 ingress IRs, got %d", mapCounts[MapNetIngressV4])
	}
	if mapCounts[MapNetEgressV4] != 1 {
		t.Errorf("expected 1 egress IR, got %d", mapCounts[MapNetEgressV4])
	}
}

// ===========================================================================
// Integration: Parser → Engine with mixed valid/invalid network rules
// ===========================================================================

func TestEndToEndPartialFailure(t *testing.T) {
	dir := makeTempDir(t)
	writeTempYAML(t, dir, "mixed.yaml", `
rules:
  - id: good-rule
    type: network_ingress
    action: drop
    prefix: "10.0.0.0/8"
    protocol: tcp
  - id: bad-action-rule
    type: network_ingress
    action: kill
    prefix: "172.16.0.0/12"
    protocol: tcp
`)

	parser := NewYAMLParser()
	parsed, parseErrs := parser.Parse(context.Background(), dir)

	if len(parseErrs) != 0 {
		t.Fatalf("parse errors: %v", parseErrs)
	}
	if len(parsed) != 2 {
		t.Fatalf("expected 2 parsed rules, got %d", len(parsed))
	}

	engine := NewEngine()
	engine.Register(NewNetworkCompiler())

	irs, compileErrs := engine.Process(context.Background(), parsed)

	// "bad-action-rule" has action "kill" which is invalid for network rules.
	// It should fail validation (ActionKill is not in the network rule's
	// valid action set), producing 1 IR and 1 error.
	if len(irs) != 1 {
		t.Errorf("expected 1 successful IR, got %d", len(irs))
	}
	if len(compileErrs) != 1 {
		t.Errorf("expected 1 error, got %d: %v", len(compileErrs), compileErrs)
	}
	if len(irs) > 0 && irs[0].SourceRuleID != "good-rule" {
		t.Errorf("expected surviving IR from 'good-rule', got %q", irs[0].SourceRuleID)
	}
}

// ===========================================================================
// Integration: Full directory with multiple subsystem files
// ===========================================================================

func TestEndToEndMixedSubsystems(t *testing.T) {
	dir := makeTempDir(t)
	netDir := filepath.Join(dir, "network")
	fsDir := filepath.Join(dir, "filesystem")
	mkdirAll(t, netDir)
	mkdirAll(t, fsDir)

	writeTempYAML(t, netDir, "ingress.yaml", `
rules:
  - id: net-rule-1
    type: network_ingress
    action: drop
    prefix: "10.0.0.0/8"
    protocol: tcp
`)

	writeTempYAML(t, fsDir, "critical.yaml", `
rules:
  - id: fs-rule-1
    type: fs_block
    action: deny
    path: /etc/shadow
`)

	parser := NewYAMLParser()
	parsed, parseErrs := parser.Parse(context.Background(), dir)

	if len(parseErrs) != 0 {
		t.Fatalf("parse errors: %v", parseErrs)
	}
	if len(parsed) != 2 {
		t.Fatalf("expected 2 rules, got %d", len(parsed))
	}

	// Only register NetworkCompiler — FS rules should produce "no compiler" errors
	engine := NewEngine()
	engine.Register(NewNetworkCompiler())

	irs, compileErrs := engine.Process(context.Background(), parsed)

	// 1 network IR succeeds, 1 FS rule has no compiler
	if len(irs) != 1 {
		t.Errorf("expected 1 IR, got %d", len(irs))
	}
	if len(compileErrs) != 1 {
		t.Errorf("expected 1 compile error (no FS compiler), got %d: %v",
			len(compileErrs), compileErrs)
	}
}

// ===========================================================================
// Helpers
// ===========================================================================

func mkdirAll(t *testing.T, path string) {
	t.Helper()
	if err := os.MkdirAll(path, 0755); err != nil {
		t.Fatalf("failed to create directory %s: %v", path, err)
	}
}
