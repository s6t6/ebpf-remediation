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
	ID        string          `yaml:"id"`
	Direction RuleType        `yaml:"direction"` // TypeNetworkIngress or TypeNetworkEgress
	Prefix    netip.Prefix    `yaml:"prefix"`    // CIDR block, e.g., "10.0.0.0/8"
	Port      uint16          `yaml:"port"`      // 0 = all ports
	Protocol  Protocol        `yaml:"protocol"`  // tcp, udp, icmp, or any
	RuleAction Action         `yaml:"action"`    // drop, allow, audit
	RateLimit *RateLimitConfig `yaml:"rate_limit,omitempty"`
	Remediation RemediationConfig `yaml:"remediation,omitempty"`
}

// Protocol constrains the transport-layer protocol match.
type Protocol string

const (
	ProtoTCP  Protocol = "tcp"
	ProtoUDP  Protocol = "udp"
	ProtoICMP Protocol = "icmp"
	ProtoAny  Protocol = "any"
)

func (r *NetworkRule) RuleID() string    { return r.ID }
func (r *NetworkRule) Type() RuleType    { return r.Direction }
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
	// Network rules only support drop, allow, and audit.
	// kill/suspend make no sense for packets — there is no process to signal.
	switch r.RuleAction {
	case ActionDrop, ActionAllow, ActionAudit:
		// valid
	default:
		return &ValidationError{
			RuleID: r.ID,
			Field:  "action",
			Reason: fmt.Sprintf("network rules support drop, allow, audit — got %q", r.RuleAction),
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