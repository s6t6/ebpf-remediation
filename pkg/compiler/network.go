package compiler

import (
	"context"
	"encoding/binary"
	"fmt"
	"net/netip"

	"github.com/s6t6/ebpf-remediation/pkg/rules"
)

// ---------------------------------------------------------------------------
// Map names — these must match the pinned map names in the eBPF C code.
// ---------------------------------------------------------------------------

const (
	MapNetIngressV4 = "net_ingress_v4"
	MapNetEgressV4  = "net_egress_v4"
	MapNetIngressV6 = "net_ingress_v6"
	MapNetEgressV6  = "net_egress_v6"

	// MapXDPRateState holds per-prefix rate-limiter state. The kernel
	// type is LPM_TRIE keyed by {prefixlen, addr} (8 bytes) with a
	// 16-byte rate_state value. Userspace seeds entries (one per rule
	// that has rate_limit set); the XDP program does LPM lookups and
	// updates the state in place. See bpf/xdp_pipeline.c.
	MapXDPRateState = "xdp_rate_state"

	// XDPRateStateKeySize matches struct ipv4_lpm_key in xdp_pipeline.c.
	XDPRateStateKeySize = 8
	// XDPRateStateValueSize matches struct rate_state in sentinel.h.
	XDPRateStateValueSize = 16
)

// ---------------------------------------------------------------------------
// Action codes — written to the first byte of the map value.
// Must match the #define constants in bpf/headers/sentinel.h
// ---------------------------------------------------------------------------

const (
	ActionCodeDrop  uint8 = 1
	ActionCodeAllow uint8 = 2
	ActionCodeAudit uint8 = 3
)

// net_value.flags bits — mirror SENTINEL_FLAG_* in bpf/headers/sentinel.h
// and the FS/Proc flag layout. The XDP pipeline reads NetFlagDryRun.
const (
	NetFlagRemediationEnabled uint8 = 1 << 0
	NetFlagDryRun             uint8 = 1 << 1
)

// ---------------------------------------------------------------------------
// Protocol codes — match IPPROTO_* constants from the kernel.
// ---------------------------------------------------------------------------

const (
	ProtoCodeAny  uint8 = 0
	ProtoCodeICMP uint8 = 1
	ProtoCodeTCP  uint8 = 6
	ProtoCodeUDP  uint8 = 17
)

// ---------------------------------------------------------------------------
// Key/Value sizes — must match the C structs on the kernel side.
// ---------------------------------------------------------------------------

const (
	// NetKeyV4Size is the byte size of an IPv4 policy map key.
	//
	// C struct:
	//   struct net_key_v4 {
	//       __be32 addr;        // [0:4]  network byte order
	//       __u8   prefix_len;  // [4]
	//       __u8   protocol;    // [5]    IPPROTO_*
	//       __be16 port;        // [6:8]  network byte order, 0 = any
	//   };
	NetKeyV4Size = 8

	// NetKeyV6Size is the byte size of an IPv6 policy map key.
	//
	// C struct:
	//   struct net_key_v6 {
	//       struct in6_addr addr;  // [0:16]  network byte order
	//       __u8   prefix_len;     // [16]
	//       __u8   protocol;       // [17]    IPPROTO_*
	//       __be16 port;           // [18:20] network byte order
	//   };
	NetKeyV6Size = 20

	// NetValueSize is the byte size of a network policy map value.
	//
	// C struct:
	//   struct net_value {
	//       __u8  action;          // [0]    1=drop, 2=allow, 3=audit
	//       __u8  flags;           // [1]    SENTINEL_FLAG_* (dry-run, remed.)
	//       __u8  tcp_flags;       // [2]    required TCP flag bits
	//       __u8  tcp_flags_mask;  // [3]    flag mask; 0 = no flag filter
	//       __u32 pps_limit;       // [4:8]  host byte order, 0 = no limit
	//       __u32 burst_size;      // [8:12] host byte order
	//   };
	NetValueSize = 12

	// MapNetBehaviorConfig holds per-source-prefix thresholds for the
	// behavioral detectors (port scan, SYN flood). Keyed by net_key_v4 with
	// protocol=any, port=0 (the BPF detectors look it up with the same
	// /32→/0 prefix cascade). Matches struct net_behavior_cfg in
	// bpf/xdp_pipeline.c.
	MapNetBehaviorConfig = "net_behavior_config"

	// NetBehaviorCfgSize is the byte size of a net_behavior_cfg value:
	//   struct net_behavior_cfg { __u32 scan_max_ports; __u32 synflood_max_open; }
	NetBehaviorCfgSize = 8
)

// ---------------------------------------------------------------------------
// NetworkCompiler — translates NetworkRule → IR
// ---------------------------------------------------------------------------

// NetworkCompiler converts NetworkRule instances into byte-level IR entries
// targeting the network policy maps. Implements compiler.RuleCompiler.
//
// One NetworkRule produces exactly one IR entry in the 1:1 compiler.
// A future smart compiler could expand CIDRs into multiple LPM trie entries.
//
// Byte order convention:
//   - IP addresses: network byte order (big-endian) — matches packet headers
//   - Ports: network byte order (big-endian) — matches packet headers
//   - Protocol: single byte, no endianness concern
//   - PPS/burst thresholds: host byte order
//   - Action codes: single byte, no endianness concern
type NetworkCompiler struct{}

// NewNetworkCompiler creates a NetworkCompiler.
func NewNetworkCompiler() *NetworkCompiler {
	return &NetworkCompiler{}
}

// CanCompile returns true for network ingress and egress rules.
func (c *NetworkCompiler) CanCompile(rule rules.Rule) bool {
	switch rule.Type() {
	case rules.TypeNetworkIngress, rules.TypeNetworkEgress:
		return true
	default:
		return false
	}
}

// Compile transforms a NetworkRule into a single IR entry.
//
// Steps:
//  1. Normalize the prefix (mask address to network boundary)
//  2. Determine target map (v4/v6 × ingress/egress)
//  3. Encode the map key (address + prefix length + protocol + port)
//  4. Encode the map value (action + rate limit config)
//  5. Return the IR with source tracing
func (c *NetworkCompiler) Compile(ctx context.Context, rule rules.Rule) ([]rules.IR, error) {
	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	default:
	}

	nr, ok := rule.(*rules.NetworkRule)
	if !ok {
		return nil, &rules.CompileError{
			RuleID: rule.RuleID(),
			Reason: fmt.Sprintf("expected *rules.NetworkRule, got %T", rule),
		}
	}

	// Normalize: ensure the address is masked to the prefix boundary.
	// "10.0.0.5/8" becomes "10.0.0.0/8" for consistent map keys.
	masked := nr.Prefix.Masked()

	mapName := c.mapName(nr.Direction, masked.Addr())

	key, err := c.encodeKey(masked, nr.Protocol, nr.Port)
	if err != nil {
		return nil, &rules.CompileError{
			RuleID: nr.ID,
			Reason: fmt.Sprintf("key encoding: %v", err),
		}
	}

	flagMatch, ok := rules.ResolveTCPFlags(nr.TCPFlags)
	if !ok {
		return nil, &rules.CompileError{RuleID: nr.ID, Reason: fmt.Sprintf("unknown tcp_flags %q", nr.TCPFlags)}
	}

	value, err := c.encodeValue(nr.RuleAction, nr.RateLimit, nr.Remediation, flagMatch)
	if err != nil {
		return nil, &rules.CompileError{
			RuleID: nr.ID,
			Reason: fmt.Sprintf("value encoding: %v", err),
		}
	}

	out := []rules.IR{
		{
			MapName:      mapName,
			Key:          key,
			Value:        value,
			SourceRuleID: nr.ID,
		},
	}

	// Seed an LPM_TRIE entry for the rule's prefix in xdp_rate_state IF
	// the rule has a rate_limit. The kernel only rate-limits prefixes
	// that have a seed entry — the XDP program does an LPM lookup and
	// passes packets whose source IP doesn't match any seeded prefix.
	//
	// Only ingress IPv4 prefixes are seeded today; the rate limiter
	// stage in xdp_pipeline.c is v4-only (egress rate limiting isn't
	// implemented). For v6 / egress, the rule still compiles but no
	// rate-state entry is emitted, so the rate_limit is silently
	// inactive — documented in NetworkRule.Validate.
	if nr.RateLimit != nil && nr.Direction == rules.TypeNetworkIngress && c.isV4(masked.Addr()) {
		rateKey := c.encodeRateStateKey(masked)
		out = append(out, rules.IR{
			MapName:      MapXDPRateState,
			Key:          rateKey,
			Value:        make([]byte, XDPRateStateValueSize), // zero state — kernel populates
			SourceRuleID: nr.ID,
		})
	}

	// Seed behavioral-detection thresholds (port scan / SYN flood) for the
	// rule's source prefix. Keyed by net_key_v4 with protocol=any, port=0 so
	// the BPF detectors' /32→/0 cascade finds it for any packet from the
	// prefix. Ingress IPv4 only (the detector stages are v4-only).
	if (nr.PortScan != nil || nr.SynFlood != nil) &&
		nr.Direction == rules.TypeNetworkIngress && c.isV4(masked.Addr()) {
		cfgKey, err := c.encodeKey(masked, rules.ProtoAny, 0)
		if err != nil {
			return nil, &rules.CompileError{RuleID: nr.ID, Reason: fmt.Sprintf("behavior key: %v", err)}
		}
		val := make([]byte, NetBehaviorCfgSize)
		if nr.PortScan != nil {
			binary.NativeEndian.PutUint32(val[0:4], nr.PortScan.MaxDistinctPorts)
		}
		if nr.SynFlood != nil {
			binary.NativeEndian.PutUint32(val[4:8], nr.SynFlood.MaxHalfOpen)
		}
		out = append(out, rules.IR{
			MapName:      MapNetBehaviorConfig,
			Key:          cfgKey,
			Value:        val,
			SourceRuleID: nr.ID,
		})
	}

	return out, nil
}

// encodeRateStateKey produces the 8-byte LPM_TRIE key {prefixlen, addr}
// for xdp_rate_state. Layout matches struct ipv4_lpm_key in
// bpf/xdp_pipeline.c.
func (c *NetworkCompiler) encodeRateStateKey(p netip.Prefix) []byte {
	k := make([]byte, XDPRateStateKeySize)
	// LPM_TRIE key requires prefixlen in HOST byte order (kernel reads
	// it as a native u32, NOT network byte order). The address bytes
	// must be in network byte order (4-byte slice from netip.As4()).
	binary.NativeEndian.PutUint32(k[0:4], uint32(p.Bits()))
	addr := p.Addr().As4()
	copy(k[4:8], addr[:])
	return k
}

// ---------------------------------------------------------------------------
// Map name resolution
// ---------------------------------------------------------------------------

// mapName returns the target eBPF map name based on direction and address family.
func (c *NetworkCompiler) mapName(direction rules.RuleType, addr netip.Addr) string {
	isV4 := c.isV4(addr)

	switch {
	case direction == rules.TypeNetworkIngress && isV4:
		return MapNetIngressV4
	case direction == rules.TypeNetworkIngress && !isV4:
		return MapNetIngressV6
	case direction == rules.TypeNetworkEgress && isV4:
		return MapNetEgressV4
	case direction == rules.TypeNetworkEgress && !isV4:
		return MapNetEgressV6
	default:
		// Should never reach here after validation
		return MapNetIngressV4
	}
}

// isV4 returns true if the address should be stored in an IPv4 map.
// This includes both pure IPv4 addresses and IPv4-mapped IPv6 addresses.
func (c *NetworkCompiler) isV4(addr netip.Addr) bool {
	// Unmap converts ::ffff:10.0.0.1 → 10.0.0.1
	// It's a no-op on pure IPv4 and pure IPv6.
	return addr.Unmap().Is4()
}

// ---------------------------------------------------------------------------
// Key encoding
// ---------------------------------------------------------------------------

func (c *NetworkCompiler) encodeKey(prefix netip.Prefix, proto rules.Protocol, port uint16) ([]byte, error) {
	addr := prefix.Addr()
	bits := prefix.Bits()

	protoCode, err := EncodeProtocol(proto)
	if err != nil {
		return nil, err
	}

	// Normalize v4-mapped-v6 to v4
	unmapped := addr.Unmap()
	if unmapped.Is4() {
		// If the original was v4-in-v6 (e.g., ::ffff:10.0.0.0/104),
		// adjust the prefix length: subtract the 96-bit v6 mapping prefix.
		if addr != unmapped {
			bits -= 96
			if bits < 0 {
				bits = 0
			}
		}
		return c.encodeKeyV4(unmapped, bits, protoCode, port), nil
	}

	return c.encodeKeyV6(addr, bits, protoCode, port), nil
}

// encodeKeyV4 produces an 8-byte key for IPv4 network policy entries.
func (c *NetworkCompiler) encodeKeyV4(addr netip.Addr, prefixLen int, proto uint8, port uint16) []byte {
	key := make([]byte, NetKeyV4Size)
	a4 := addr.As4()
	copy(key[0:4], a4[:])                      // [0:4]  addr in network byte order
	key[4] = uint8(prefixLen)                  // [4]    prefix length
	key[5] = proto                             // [5]    IPPROTO_*
	binary.BigEndian.PutUint16(key[6:8], port) // [6:8] port in network byte order
	return key
}

// encodeKeyV6 produces a 20-byte key for IPv6 network policy entries.
func (c *NetworkCompiler) encodeKeyV6(addr netip.Addr, prefixLen int, proto uint8, port uint16) []byte {
	key := make([]byte, NetKeyV6Size)
	a16 := addr.As16()
	copy(key[0:16], a16[:])                      // [0:16]  addr in network byte order
	key[16] = uint8(prefixLen)                   // [16]    prefix length
	key[17] = proto                              // [17]    IPPROTO_*
	binary.BigEndian.PutUint16(key[18:20], port) // [18:20] port in network byte order
	return key
}

// ---------------------------------------------------------------------------
// Value encoding
// ---------------------------------------------------------------------------

// encodeValue produces a 12-byte value for network policy entries.
func (c *NetworkCompiler) encodeValue(action rules.Action, rateLimit *rules.RateLimitConfig, remediation rules.RemediationConfig, tcpFlags rules.TCPFlagMatch) ([]byte, error) {
	actionCode, err := EncodeNetworkAction(action)
	if err != nil {
		return nil, err
	}

	val := make([]byte, NetValueSize)
	val[0] = actionCode // [0] action code
	val[1] = encodeNetFlags(remediation)
	val[2] = tcpFlags.Required // [2] required TCP flag bits
	val[3] = tcpFlags.Mask     // [3] flag mask; 0 = no filter

	if rateLimit != nil {
		binary.NativeEndian.PutUint32(val[4:8], rateLimit.PacketsPerSecond) // [4:8] host byte order
		binary.NativeEndian.PutUint32(val[8:12], rateLimit.BurstSize)       // [8:12] host byte order
	}

	return val, nil
}

// encodeNetFlags packs a rule's remediation config into the net_value.flags
// byte, mirroring the filesystem/process flag layout. The XDP pipeline reads
// the dry-run bit: a drop rule with dry-run set passes the packet and emits
// EVENT_DRYRUN_DROP instead of dropping.
func encodeNetFlags(remediation rules.RemediationConfig) uint8 {
	var flags uint8
	if remediation.Enabled {
		flags |= NetFlagRemediationEnabled
	}
	if remediation.DryRun {
		flags |= NetFlagDryRun
	}
	return flags
}

// ---------------------------------------------------------------------------
// Exported encoding helpers — used by tests and future compilers.
// ---------------------------------------------------------------------------

// EncodeNetworkAction converts a rules.Action to its eBPF map byte value.
func EncodeNetworkAction(a rules.Action) (uint8, error) {
	switch a {
	case rules.ActionDrop:
		return ActionCodeDrop, nil
	case rules.ActionAllow:
		return ActionCodeAllow, nil
	case rules.ActionAudit:
		return ActionCodeAudit, nil
	default:
		return 0, fmt.Errorf("unsupported network action: %q", a)
	}
}

// EncodeProtocol converts a rules.Protocol to its IPPROTO_* byte value.
func EncodeProtocol(p rules.Protocol) (uint8, error) {
	switch p {
	case rules.ProtoAny, "":
		return ProtoCodeAny, nil
	case rules.ProtoTCP:
		return ProtoCodeTCP, nil
	case rules.ProtoUDP:
		return ProtoCodeUDP, nil
	case rules.ProtoICMP:
		return ProtoCodeICMP, nil
	default:
		return 0, fmt.Errorf("unsupported protocol: %q", p)
	}
}
