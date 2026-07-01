package compiler

import (
	"context"
	"fmt"
	"io/fs"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/fsnotify/fsnotify"
	"gopkg.in/yaml.v3"

	"github.com/s6t6/ebpf-remediation/pkg/rules"
)

// ---------------------------------------------------------------------------
// YAML intermediate types — decouple YAML structure from domain structs.
//
// We unmarshal into these "raw" structs first, then convert to domain
// types. This prevents YAML tags from leaking into pkg/rules and lets
// us produce detailed ParseErrors with file/line context.
// ---------------------------------------------------------------------------

// yamlRuleFile is the top-level structure of every YAML rule file.
// A single file can contain multiple rules under the "rules" key.
type yamlRuleFile struct {
	Rules []yamlRule `yaml:"rules"`
}

// yamlRule is the union type that captures every possible field across
// all rule types. Fields that don't apply to a given type are left at
// zero value and ignored during conversion.
type yamlRule struct {
	ID        string `yaml:"id"`
	Type      string `yaml:"type"`
	Action    string `yaml:"action"`
	Subsystem string `yaml:"subsystem"`

	// Network fields
	Prefix    string         `yaml:"prefix,omitempty"`
	Port      uint16         `yaml:"port,omitempty"`
	Protocol  string         `yaml:"protocol,omitempty"`
	TCPFlags  string         `yaml:"tcp_flags,omitempty"`
	RateLimit *yamlRateLimit `yaml:"rate_limit,omitempty"`
	PortScan  *yamlPortScan  `yaml:"port_scan,omitempty"`
	SynFlood  *yamlSynFlood  `yaml:"syn_flood,omitempty"`

	// Filesystem fields
	Path  string `yaml:"path,omitempty"`
	Inode uint64 `yaml:"inode,omitempty"`

	// Process fields
	Binary     string `yaml:"binary,omitempty"`
	Capability string `yaml:"capability,omitempty"`

	// Remediation (all types)
	Remediation *yamlRemediation `yaml:"remediation,omitempty"`
}

type yamlRateLimit struct {
	PacketsPerSecond uint32 `yaml:"packets_per_second"`
	BurstSize        uint32 `yaml:"burst_size"`
}

type yamlPortScan struct {
	MaxDistinctPorts uint32 `yaml:"max_distinct_ports"`
}

type yamlSynFlood struct {
	MaxHalfOpen uint32 `yaml:"max_half_open"`
}

type yamlRemediation struct {
	Enabled             bool `yaml:"enabled"`
	RequireConfirmation bool `yaml:"require_confirmation"`
	DryRun              bool `yaml:"dry_run"`
}

// ---------------------------------------------------------------------------
// YAMLParser — the concrete RuleParser implementation.
// ---------------------------------------------------------------------------

// YAMLParser reads YAML rule files from disk and converts them to
// domain types. Implements the compiler.RuleParser interface.
type YAMLParser struct {
	// debounce controls how long to wait after a filesystem event
	// before emitting a WatchEvent. Prevents thrashing when editors
	// write multiple files rapidly.
	debounce time.Duration
}

// YAMLParserOption is a functional option for configuring the parser.
type YAMLParserOption func(*YAMLParser)

// WithDebounce sets the watch debounce duration.
func WithDebounce(d time.Duration) YAMLParserOption {
	return func(p *YAMLParser) {
		p.debounce = d
	}
}

// NewYAMLParser creates a new YAML-based RuleParser.
func NewYAMLParser(opts ...YAMLParserOption) *YAMLParser {
	p := &YAMLParser{
		debounce: 500 * time.Millisecond,
	}
	for _, opt := range opts {
		opt(p)
	}
	return p
}

// ---------------------------------------------------------------------------
// Parse — load all rule files from a directory tree.
// ---------------------------------------------------------------------------

func (p *YAMLParser) Parse(ctx context.Context, directory string) ([]rules.Rule, []error) {
	var allRules []rules.Rule
	var allErrs []error

	err := filepath.WalkDir(directory, func(path string, d fs.DirEntry, err error) error {
		// Check context between files
		select {
		case <-ctx.Done():
			return ctx.Err()
		default:
		}

		if err != nil {
			allErrs = append(allErrs, &rules.ParseError{
				File:    path,
				Message: fmt.Sprintf("walk error: %v", err),
			})
			return nil // Continue walking despite errors
		}

		if d.IsDir() {
			return nil
		}

		if !isYAMLFile(path) {
			return nil
		}

		fileRules, fileErr := p.ParseFile(ctx, path)
		if fileErr != nil {
			allErrs = append(allErrs, fileErr)
			return nil // Continue with other files
		}

		allRules = append(allRules, fileRules...)
		return nil
	})

	if err != nil && err != context.Canceled && err != context.DeadlineExceeded {
		allErrs = append(allErrs, &rules.ParseError{
			File:    directory,
			Message: fmt.Sprintf("directory walk failed: %v", err),
		})
	}

	return allRules, allErrs
}

// ---------------------------------------------------------------------------
// ParseFile — load rules from a single YAML file.
// ---------------------------------------------------------------------------

func (p *YAMLParser) ParseFile(ctx context.Context, path string) ([]rules.Rule, error) {
	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	default:
	}

	data, err := os.ReadFile(path)
	if err != nil {
		return nil, &rules.ParseError{
			File:    path,
			Message: fmt.Sprintf("read failed: %v", err),
		}
	}

	if len(data) == 0 {
		return nil, &rules.ParseError{
			File:    path,
			Message: "file is empty",
		}
	}

	var file yamlRuleFile
	if err := yaml.Unmarshal(data, &file); err != nil {
		return nil, &rules.ParseError{
			File:    path,
			Message: fmt.Sprintf("YAML syntax error: %v", err),
		}
	}

	if len(file.Rules) == 0 {
		return nil, &rules.ParseError{
			File:    path,
			Message: "file contains no rules (missing 'rules' key or empty list)",
		}
	}

	result := make([]rules.Rule, 0, len(file.Rules))
	for i, raw := range file.Rules {
		rule, err := convertRule(raw, path, i)
		if err != nil {
			return nil, err
		}
		result = append(result, rule)
	}

	return result, nil
}

// ---------------------------------------------------------------------------
// Watch — monitor directory for changes via fsnotify.
// ---------------------------------------------------------------------------

func (p *YAMLParser) Watch(ctx context.Context, directory string) (<-chan WatchEvent, error) {
	watcher, err := fsnotify.NewWatcher()
	if err != nil {
		return nil, fmt.Errorf("fsnotify create: %w", err)
	}

	// Recursively add all subdirectories
	err = filepath.WalkDir(directory, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return nil // Skip broken entries
		}
		if d.IsDir() {
			return watcher.Add(path)
		}
		return nil
	})
	if err != nil {
		watcher.Close()
		return nil, fmt.Errorf("fsnotify walk: %w", err)
	}

	out := make(chan WatchEvent, 32)

	go p.watchLoop(ctx, watcher, out)

	return out, nil
}

// watchLoop runs the fsnotify event loop with debouncing.
func (p *YAMLParser) watchLoop(ctx context.Context, watcher *fsnotify.Watcher, out chan<- WatchEvent) {
	defer close(out)
	defer watcher.Close()

	// Debounce: track pending events per file path.
	// When a file changes, start a timer. If the same file changes again
	// before the timer fires, reset the timer. Only emit when the timer
	// fires — this handles editors that write multiple times (save + rename).
	var mu sync.Mutex
	pending := make(map[string]*time.Timer)

	emit := func(evt WatchEvent) {
		select {
		case out <- evt:
		case <-ctx.Done():
		}
	}

	for {
		select {
		case <-ctx.Done():
			// Cancel all pending timers
			mu.Lock()
			for _, timer := range pending {
				timer.Stop()
			}
			mu.Unlock()
			return

		case event, ok := <-watcher.Events:
			if !ok {
				return
			}

			if !isYAMLFile(event.Name) {
				continue
			}

			op := fsOpToWatchOp(event.Op)
			if op == "" {
				continue
			}

			evt := WatchEvent{
				Path:      event.Name,
				Operation: op,
			}

			mu.Lock()
			if timer, exists := pending[event.Name]; exists {
				timer.Stop()
			}
			pending[event.Name] = time.AfterFunc(p.debounce, func() {
				mu.Lock()
				delete(pending, evt.Path)
				mu.Unlock()
				emit(evt)
			})
			mu.Unlock()

		case err, ok := <-watcher.Errors:
			if !ok {
				return
			}
			// Log but don't crash — fsnotify errors are usually transient
			_ = err // In production, this would go to the logger
		}
	}
}

// ---------------------------------------------------------------------------
// Conversion: yamlRule → domain types
// ---------------------------------------------------------------------------

// convertRule transforms a raw YAML rule into the appropriate domain type.
func convertRule(raw yamlRule, file string, index int) (rules.Rule, error) {
	if raw.ID == "" {
		return nil, &rules.ParseError{
			File:    file,
			Message: fmt.Sprintf("rule[%d]: missing required field 'id'", index),
		}
	}

	if raw.Type == "" {
		return nil, &rules.ParseError{
			File:    file,
			Message: fmt.Sprintf("rule[%d] (id=%s): missing required field 'type'", index, raw.ID),
		}
	}

	ruleType := rules.RuleType(raw.Type)

	if !rules.ValidRuleType(ruleType) {
		return nil, &rules.ParseError{
			File:    file,
			Message: fmt.Sprintf("rule[%d] (id=%s): unknown rule type %q", index, raw.ID, raw.Type),
		}
	}

	subsystem, ok := rules.RuleTypeSubsystem[ruleType]
	if !ok {
		return nil, &rules.ParseError{
			File:    file,
			Message: fmt.Sprintf("rule[%d] (id=%s): no subsystem mapping for type %q", index, raw.ID, raw.Type),
		}
	}

	switch subsystem {
	case rules.SubsystemNetwork:
		return convertNetworkRule(raw, ruleType, file, index)
	case rules.SubsystemFilesystem:
		return convertFSRule(raw, ruleType, file, index)
	case rules.SubsystemProcess:
		return convertProcessRule(raw, ruleType, file, index)
	default:
		return nil, &rules.ParseError{
			File:    file,
			Message: fmt.Sprintf("rule[%d] (id=%s): unhandled subsystem %q", index, raw.ID, subsystem),
		}
	}
}

func convertNetworkRule(raw yamlRule, ruleType rules.RuleType, file string, index int) (rules.Rule, error) {
	if raw.Prefix == "" {
		return nil, &rules.ParseError{
			File:    file,
			Message: fmt.Sprintf("rule[%d] (id=%s): network rule requires 'prefix' field", index, raw.ID),
		}
	}

	prefix, err := netip.ParsePrefix(raw.Prefix)
	if err != nil {
		return nil, &rules.ParseError{
			File:    file,
			Message: fmt.Sprintf("rule[%d] (id=%s): invalid CIDR prefix %q: %v", index, raw.ID, raw.Prefix, err),
		}
	}

	proto := rules.ProtoAny
	if raw.Protocol != "" {
		proto = rules.Protocol(raw.Protocol)
	}

	var rateLimit *rules.RateLimitConfig
	if raw.RateLimit != nil {
		rateLimit = &rules.RateLimitConfig{
			PacketsPerSecond: raw.RateLimit.PacketsPerSecond,
			BurstSize:        raw.RateLimit.BurstSize,
		}
	}

	var portScan *rules.PortScanConfig
	if raw.PortScan != nil {
		portScan = &rules.PortScanConfig{MaxDistinctPorts: raw.PortScan.MaxDistinctPorts}
	}

	var synFlood *rules.SynFloodConfig
	if raw.SynFlood != nil {
		synFlood = &rules.SynFloodConfig{MaxHalfOpen: raw.SynFlood.MaxHalfOpen}
	}

	return &rules.NetworkRule{
		ID:          raw.ID,
		Direction:   ruleType,
		Prefix:      prefix,
		Port:        raw.Port,
		Protocol:    proto,
		RuleAction:  rules.Action(raw.Action),
		TCPFlags:    raw.TCPFlags,
		RateLimit:   rateLimit,
		PortScan:    portScan,
		SynFlood:    synFlood,
		Remediation: convertRemediation(raw.Remediation),
	}, nil
}

func convertFSRule(raw yamlRule, ruleType rules.RuleType, file string, index int) (rules.Rule, error) {
	if raw.Path == "" && raw.Inode == 0 {
		return nil, &rules.ParseError{
			File:    file,
			Message: fmt.Sprintf("rule[%d] (id=%s): fs rule requires 'path' or 'inode'", index, raw.ID),
		}
	}

	return &rules.FSRule{
		ID:          raw.ID,
		FSRuleType:  ruleType,
		Path:        raw.Path,
		Inode:       raw.Inode,
		RuleAction:  rules.Action(raw.Action),
		Remediation: convertRemediation(raw.Remediation),
	}, nil
}

func convertProcessRule(raw yamlRule, ruleType rules.RuleType, file string, index int) (rules.Rule, error) {
	return &rules.ProcessRule{
		ID:          raw.ID,
		ProcessType: ruleType,
		Binary:      raw.Binary,
		Inode:       raw.Inode,
		Capability:  raw.Capability,
		RuleAction:  rules.Action(raw.Action),
		Remediation: convertRemediation(raw.Remediation),
	}, nil
}

func convertRemediation(raw *yamlRemediation) rules.RemediationConfig {
	if raw == nil {
		return rules.RemediationConfig{}
	}
	return rules.RemediationConfig{
		Enabled:             raw.Enabled,
		RequireConfirmation: raw.RequireConfirmation,
		DryRun:              raw.DryRun,
	}
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

func isYAMLFile(path string) bool {
	ext := strings.ToLower(filepath.Ext(path))
	return ext == ".yaml" || ext == ".yml"
}

func fsOpToWatchOp(op fsnotify.Op) WatchOp {
	switch {
	case op.Has(fsnotify.Create):
		return OpCreate
	case op.Has(fsnotify.Write):
		return OpModify
	case op.Has(fsnotify.Remove) || op.Has(fsnotify.Rename):
		return OpDelete
	default:
		return ""
	}
}
