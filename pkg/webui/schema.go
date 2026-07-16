package webui

import "github.com/s6t6/ebpf-remediation/pkg/rules"

// The form is generated from this schema, which is in turn sourced from the
// rules package (rules.ValidActions, rules.KnownCapabilities). The webui owns
// only presentation (labels, placeholders, which input widget) — what is
// *valid* comes from the compiler, so the form can author exactly the rules
// the compiler accepts and nothing it doesn't. schema_test cross-checks this.

type fieldKind string

const (
	fieldText     fieldKind = "text"
	fieldNumber   fieldKind = "number"
	fieldSelect   fieldKind = "select"
	fieldCheckbox fieldKind = "checkbox"
)

// fieldSpec describes one type-specific input (beyond id/action/remediation,
// which every rule has).
type fieldSpec struct {
	Name        string
	Label       string
	Kind        fieldKind
	Placeholder string
	Help        string
	Options     []string // for select widgets
	Types       []string // rule types this field belongs to
}

// AppliesTo reports whether this field is shown for the given rule type.
func (f fieldSpec) AppliesTo(t string) bool {
	for _, x := range f.Types {
		if x == t {
			return true
		}
	}
	return false
}

// typeOption is one entry in the rule-type dropdown.
type typeOption struct {
	Type      string
	Subsystem string
	Label     string
}

// orderedTypes is the rule-type dropdown order (grouped by subsystem). It is
// validated against rules.RuleTypeSubsystem in schema_test so a new compiler
// type can't silently go missing from the UI.
var orderedTypes = []typeOption{
	{"network_ingress", "network", "Network — ingress"},
	{"network_egress", "network", "Network — egress"},
	{"fs_open", "filesystem", "Filesystem — open/access"},
	{"fs_setattr", "filesystem", "Filesystem — setattr (chmod/chown)"},
	{"process_exec", "process", "Process — exec"},
	{"process_setattr", "process", "Process — setattr (SUID/SGID)"},
	{"process_caps", "process", "Process — capability"},
}

func networkTypes() []string { return []string{"network_ingress", "network_egress"} }
func fsTypes() []string      { return []string{"fs_open", "fs_setattr"} }

// typeGroup is an <optgroup> for the rule-type dropdown.
type typeGroup struct {
	Label   string
	Options []typeOption
}

var subsystemLabels = map[string]string{
	"network": "Network", "filesystem": "Filesystem", "process": "Process",
}

// groupedTypes returns orderedTypes grouped by subsystem, preserving order.
func groupedTypes() []typeGroup {
	var groups []typeGroup
	idx := map[string]int{}
	for _, t := range orderedTypes {
		i, ok := idx[t.Subsystem]
		if !ok {
			groups = append(groups, typeGroup{Label: subsystemLabels[t.Subsystem]})
			i = len(groups) - 1
			idx[t.Subsystem] = i
		}
		groups[i].Options = append(groups[i].Options, t)
	}
	return groups
}

// schemaFields is the union of all type-specific form fields, each tagged with
// the rule types it applies to. Action options are NOT here — they come live
// from rules.ValidActions per type (see actionsByType).
func schemaFields() []fieldSpec {
	return []fieldSpec{
		{Name: "prefix", Label: "Prefix (CIDR)", Kind: fieldText, Placeholder: "10.0.0.0/8",
			Help: "Source/destination subnet", Types: networkTypes()},
		{Name: "port", Label: "Port", Kind: fieldNumber, Placeholder: "0",
			Help: "0 = all ports", Types: networkTypes()},
		{Name: "protocol", Label: "Protocol", Kind: fieldSelect,
			Options: []string{"any", "tcp", "udp", "icmp"}, Types: networkTypes()},
		{Name: "tcp_flags", Label: "TCP flags", Kind: fieldSelect,
			Options: []string{"any", "syn", "synack", "fin", "rst", "xmas", "null"},
			Help:    "Match only TCP packets with this flag pattern (requires protocol tcp): syn=connection attempts, fin/xmas/null=stealth scans, rst=RST floods. 'any' = no flag filter.",
			Types:   networkTypes()},
		{Name: "rate_pps", Label: "Rate limit (pps)", Kind: fieldNumber, Placeholder: "0",
			Help: "Packets/sec before drop; 0 = no rate limit", Types: networkTypes()},
		{Name: "rate_burst", Label: "Burst size", Kind: fieldNumber, Placeholder: "0",
			Help: "Allowed burst above the rate", Types: networkTypes()},
		{Name: "syn_flood_max_open", Label: "SYN-flood: max unmatched SYN/s", Kind: fieldNumber, Placeholder: "0",
			Help:  "Block a source whose TCP SYNs go unanswered by an ACK for a full second (syns − completions), more than this per second. Correlated per 4-tuple — legitimate completed bursts and NAT don't trip it. 0 = off.",
			Types: []string{"network_ingress"}},
		{Name: "port_scan_ports", Label: "Port-scan: max distinct ports", Kind: fieldNumber, Placeholder: "0",
			Help:  "Block a source touching more than this many distinct ports per second. 0 = off.",
			Types: []string{"network_ingress"}},

		{Name: "path", Label: "Path", Kind: fieldText, Placeholder: "/etc/shadow",
			Help: "File/dir to protect (resolved to an inode at compile time)", Types: fsTypes()},
		{Name: "inode", Label: "Inode (advanced)", Kind: fieldNumber, Placeholder: "0",
			Help:  "0 = resolve from path/binary; set only to hand-key a rule",
			Types: []string{"fs_block", "fs_audit", "process_exec"}},

		{Name: "binary", Label: "Binary", Kind: fieldText, Placeholder: "/usr/bin/curl",
			Help:  "Executable to match (resolved to an inode at compile time)",
			Types: []string{"process_exec"}},
		{Name: "capability", Label: "Capability", Kind: fieldSelect,
			Options: rules.KnownCapabilities(), Types: []string{"process_caps"}},
	}
}

// actionsByType returns the valid actions for each rule type, straight from
// the compiler's source of truth.
func actionsByType() map[string][]string {
	out := make(map[string][]string, len(orderedTypes))
	for _, t := range orderedTypes {
		var acts []string
		for _, a := range rules.ValidActions(rules.RuleType(t.Type)) {
			acts = append(acts, string(a))
		}
		out[t.Type] = acts
	}
	return out
}

// fieldsForType returns the type-specific fields for one rule type.
func fieldsForType(t string) []fieldSpec {
	var out []fieldSpec
	for _, f := range schemaFields() {
		if f.AppliesTo(t) {
			out = append(out, f)
		}
	}
	return out
}
