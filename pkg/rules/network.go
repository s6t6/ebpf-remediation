package rules

import (
	"fmt"
	"net/netip"
)

// NetworkRule represents an ingress or egress network policy.
//
// Threat coverage:
//   - SYN flood detection (rate limiter on SYN packets)
//   - UDP/ICMP amplification DDoS (rate limiter per source)
//   - Port scanning (distinct-port counter per source IP)
//   - HTTP flood at L7 (TC-level inspection of method + URI)
//   - Lateral movement / internal port sweeps (TC egress hook)
type NetworkRule struct {
	ID          string            `yaml:"id"`
	Direction   RuleType          `yaml:"direction"`           // TypeNetworkIngress or TypeNetworkEgress
	Prefix      netip.Prefix      `yaml:"prefix"`              // CIDR block, e.g., "10.0.0.0/8"
	Port        uint16            `yaml:"port"`                // 0 = all ports
	Protocol    Protocol          `yaml:"protocol"`            // tcp, udp, icmp, or any
	RuleAction  Action            `yaml:"action"`              // drop, allow, audit
	TCPFlags    string            `yaml:"tcp_flags,omitempty"` // "", "any", or a TCPFlagPresets key
	RateLimit   *RateLimitConfig  `yaml:"rate_limit,omitempty"`
	PortScan    *PortScanConfig   `yaml:"port_scan,omitempty"`
	SynFlood    *SynFloodConfig   `yaml:"syn_flood,omitempty"`
	Remediation RemediationConfig `yaml:"remediation,omitempty"`
}

// TCP wire flag bits (byte 13 of the TCP header).
const (
	tcpFIN uint8 = 0x01
	tcpSYN uint8 = 0x02
	tcpRST uint8 = 0x04
	tcpPSH uint8 = 0x08
	tcpACK uint8 = 0x10
	tcpURG uint8 = 0x20
)

// TCPFlagMatch is a compiled TCP-flag filter: a packet matches when
// (packet_flags & Mask) == Required. Mask==0 means no filter.
type TCPFlagMatch struct {
	Required uint8
	Mask     uint8
}

// TCPFlagPresets maps the rule-facing `tcp_flags` value to a flag filter,
// covering the common scan/flood patterns. "" and "any" mean no filter and
// are handled by callers (not in this map).
var TCPFlagPresets = map[string]TCPFlagMatch{
	"syn":    {Required: tcpSYN, Mask: tcpSYN | tcpACK},                                // connection attempt / SYN scan
	"synack": {Required: tcpSYN | tcpACK, Mask: tcpSYN | tcpACK},                       // SYN-ACK
	"fin":    {Required: tcpFIN, Mask: tcpFIN | tcpACK},                                // FIN scan
	"rst":    {Required: tcpRST, Mask: tcpRST},                                         // RST flood
	"xmas":   {Required: tcpFIN | tcpPSH | tcpURG, Mask: tcpFIN | tcpPSH | tcpURG},     // XMAS scan
	"null":   {Required: 0, Mask: tcpFIN | tcpSYN | tcpRST | tcpPSH | tcpACK | tcpURG}, // NULL scan
}

// ResolveTCPFlags returns the flag filter for a rule-facing tcp_flags value.
// "" and "any" yield the zero filter (Mask==0, i.e. match any). The bool is
// false for an unrecognised value.
func ResolveTCPFlags(spec string) (TCPFlagMatch, bool) {
	if spec == "" || spec == "any" {
		return TCPFlagMatch{}, true
	}
	m, ok := TCPFlagPresets[spec]
	return m, ok
}

// Protocol constrains the transport-layer protocol match.
type Protocol string

const (
	ProtoTCP  Protocol = "tcp"
	ProtoUDP  Protocol = "udp"
	ProtoICMP Protocol = "icmp"
	ProtoAny  Protocol = "any"
)

func (r *NetworkRule) RuleID() string       { return r.ID }
func (r *NetworkRule) Type() RuleType       { return r.Direction }
func (r *NetworkRule) Subsystem() Subsystem { return SubsystemNetwork }

func (r *NetworkRule) Validate() error {
	if r.ID == "" {
		return &ValidationError{RuleID: "(empty)", Field: "id", Reason: "must not be empty"}
	}
	if r.Direction != TypeNetworkIngress && r.Direction != TypeNetworkEgress {
		return &ValidationError{
			RuleID: r.ID,
			Field:  "direction",
			Reason: fmt.Sprintf("must be %q or %q, got %q", TypeNetworkIngress, TypeNetworkEgress, r.Direction),
		}
	}
	if !r.Prefix.IsValid() {
		return &ValidationError{RuleID: r.ID, Field: "prefix", Reason: "invalid CIDR prefix"}
	}
	if !validProtocol(r.Protocol) {
		return &ValidationError{
			RuleID: r.ID,
			Field:  "protocol",
			Reason: fmt.Sprintf("must be tcp, udp, icmp, or any — got %q", r.Protocol),
		}
	}
	// Action validity is defined per type in the schema (validActionsByType).
	// Network types accept drop, allow, audit — kill/suspend make no sense
	// for packets, there is no process to signal.
	if !actionAllowed(r.Direction, r.RuleAction) {
		return actionError(r.ID, r.Direction, r.RuleAction)
	}
	if r.TCPFlags != "" {
		if _, ok := ResolveTCPFlags(r.TCPFlags); !ok {
			return &ValidationError{
				RuleID: r.ID,
				Field:  "tcp_flags",
				Reason: fmt.Sprintf("unknown tcp_flags %q — use one of: any, syn, synack, fin, rst, xmas, null", r.TCPFlags),
			}
		}
		// TCP flags only exist on TCP. A filter on any other protocol would
		// never match (non-TCP packets carry no flags).
		if r.TCPFlags != "any" && r.Protocol != ProtoTCP {
			return &ValidationError{
				RuleID: r.ID,
				Field:  "tcp_flags",
				Reason: fmt.Sprintf("tcp_flags requires protocol tcp — got %q", r.Protocol),
			}
		}
	}
	if r.RateLimit != nil {
		if r.RateLimit.PacketsPerSecond == 0 {
			return &ValidationError{
				RuleID: r.ID,
				Field:  "rate_limit.packets_per_second",
				Reason: "must be > 0 when rate_limit is specified",
			}
		}
	}
	if r.PortScan != nil && r.PortScan.MaxDistinctPorts == 0 {
		return &ValidationError{
			RuleID: r.ID,
			Field:  "port_scan.max_distinct_ports",
			Reason: "must be > 0 when port_scan is specified",
		}
	}
	if r.SynFlood != nil {
		if r.SynFlood.MaxHalfOpen == 0 {
			return &ValidationError{
				RuleID: r.ID,
				Field:  "syn_flood.max_half_open",
				Reason: "must be > 0 when syn_flood is specified",
			}
		}
		// SYN-flood detection only inspects TCP. Ingress-only (egress SYNs
		// are this host opening connections, not a flood against it).
		if r.Direction != TypeNetworkIngress {
			return &ValidationError{
				RuleID: r.ID,
				Field:  "syn_flood",
				Reason: "syn_flood detection applies to network_ingress rules only",
			}
		}
	}

	// Behavioral detection (port_scan / syn_flood) runs in pipeline stages
	// AFTER the policy lookup, so it only sees packets the policy lets
	// continue: action=audit, or traffic matching no drop/allow rule. A
	// blanket drop or allow (protocol=any AND port=0) matches and terminates
	// EVERY packet from the prefix before the detectors run, making detection
	// unreachable — it would silently do nothing. Reject that contradiction.
	if (r.PortScan != nil || r.SynFlood != nil) &&
		(r.RuleAction == ActionDrop || r.RuleAction == ActionAllow) &&
		r.Protocol == ProtoAny && r.Port == 0 {
		return &ValidationError{
			RuleID: r.ID,
			Field:  "action",
			Reason: fmt.Sprintf("port_scan/syn_flood detection is unreachable under a blanket %q (protocol=any, port=0): that action discards or passes all traffic from the prefix before detection runs — use action: audit, or scope the rule to a specific protocol/port", r.RuleAction),
		}
	}
	return nil
}

func validProtocol(p Protocol) bool {
	switch p {
	case ProtoTCP, ProtoUDP, ProtoICMP, ProtoAny:
		return true
	default:
		return false
	}
}
