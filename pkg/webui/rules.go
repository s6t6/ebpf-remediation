package webui

import (
	"encoding/json"
	"fmt"
	"html/template"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"

	"gopkg.in/yaml.v3"
)

// ---------------------------------------------------------------------------
// Rule file model
//
// The editor is rule-centric, but rules live in YAML files (a file may hold
// several). These structs mirror exactly the keys the compiler's parser
// accepts (see pkg/compiler/yamlparser.go: yamlRule), so a form round-trips
// to a file the daemon can load. Editing preserves sibling rules in the same
// file by unmarshalling the whole file, replacing the one rule by ID, and
// writing it back.
// ---------------------------------------------------------------------------

type formRateLimit struct {
	PacketsPerSecond uint32 `yaml:"packets_per_second"`
	BurstSize        uint32 `yaml:"burst_size"`
}

type formPortScan struct {
	MaxDistinctPorts uint32 `yaml:"max_distinct_ports"`
}

type formSynFlood struct {
	MaxHalfOpen uint32 `yaml:"max_half_open"`
}

type formRemediation struct {
	Enabled             bool `yaml:"enabled"`
	RequireConfirmation bool `yaml:"require_confirmation"`
	DryRun              bool `yaml:"dry_run"`
}

type formRule struct {
	ID          string           `yaml:"id"`
	Type        string           `yaml:"type"`
	Action      string           `yaml:"action,omitempty"`
	Prefix      string           `yaml:"prefix,omitempty"`
	Port        uint16           `yaml:"port,omitempty"`
	Protocol    string           `yaml:"protocol,omitempty"`
	TCPFlags    string           `yaml:"tcp_flags,omitempty"`
	RateLimit   *formRateLimit   `yaml:"rate_limit,omitempty"`
	PortScan    *formPortScan    `yaml:"port_scan,omitempty"`
	SynFlood    *formSynFlood    `yaml:"syn_flood,omitempty"`
	Path        string           `yaml:"path,omitempty"`
	Inode       uint64           `yaml:"inode,omitempty"`
	Binary      string           `yaml:"binary,omitempty"`
	Capability  string           `yaml:"capability,omitempty"`
	Remediation *formRemediation `yaml:"remediation,omitempty"`
}

type ruleFileDoc struct {
	Rules []formRule `yaml:"rules"`
}

// subsystemForType maps a rule type to its subsystem (mirrors
// rules.RuleTypeSubsystem without importing the whole rules package map).
func subsystemForType(t string) string {
	switch t {
	case "network_ingress", "network_egress":
		return "network"
	case "fs_open", "fs_setattr":
		return "filesystem"
	case "process_exec", "process_setattr", "process_caps":
		return "process"
	default:
		return ""
	}
}

// ---------------------------------------------------------------------------
// List
// ---------------------------------------------------------------------------

type ruleListItem struct {
	File      string // path relative to RuleDir (the edit handle)
	ID        string
	Type      string
	Subsystem string
	Action    string
	Summary   string // one-line human description
	Invalid   bool
	Err       string
}

func (s *Server) handleRulesFragment(w http.ResponseWriter, _ *http.Request) {
	items, err := s.listRules()
	if err != nil {
		s.render(w, "rules.html", map[string]any{"Err": err.Error()})
		return
	}
	s.render(w, "rules.html", map[string]any{"Items": items})
}

func (s *Server) listRules() ([]ruleListItem, error) {
	var out []ruleListItem
	err := filepath.WalkDir(s.deps.RuleDir, func(path string, d os.DirEntry, err error) error {
		if err != nil || d.IsDir() || !isYAML(d.Name()) {
			return nil
		}
		rel, rerr := filepath.Rel(s.deps.RuleDir, path)
		if rerr != nil {
			return nil
		}
		data, rerr := os.ReadFile(path)
		if rerr != nil {
			out = append(out, ruleListItem{File: rel, Invalid: true, Err: rerr.Error()})
			return nil
		}
		var doc ruleFileDoc
		if uerr := yaml.Unmarshal(data, &doc); uerr != nil {
			out = append(out, ruleListItem{File: rel, Invalid: true, Err: uerr.Error()})
			return nil
		}
		for _, r := range doc.Rules {
			out = append(out, ruleListItem{
				File:      rel,
				ID:        r.ID,
				Type:      r.Type,
				Subsystem: subsystemForType(r.Type),
				Action:    r.Action,
				Summary:   ruleSummary(r),
			})
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Subsystem != out[j].Subsystem {
			return out[i].Subsystem < out[j].Subsystem
		}
		return out[i].ID < out[j].ID
	})
	return out, nil
}

func ruleSummary(r formRule) string {
	switch subsystemForType(r.Type) {
	case "network":
		s := r.Prefix
		if r.Port != 0 {
			s += fmt.Sprintf(":%d", r.Port)
		}
		if r.Protocol != "" && r.Protocol != "any" {
			s += "/" + r.Protocol
		}
		if r.RateLimit != nil && r.RateLimit.PacketsPerSecond > 0 {
			s += fmt.Sprintf("  ≤%d pps", r.RateLimit.PacketsPerSecond)
		}
		if r.SynFlood != nil && r.SynFlood.MaxHalfOpen > 0 {
			s += fmt.Sprintf("  SYN-flood>%d", r.SynFlood.MaxHalfOpen)
		}
		if r.PortScan != nil && r.PortScan.MaxDistinctPorts > 0 {
			s += fmt.Sprintf("  scan>%d ports", r.PortScan.MaxDistinctPorts)
		}
		return s
	case "filesystem":
		return r.Path
	case "process":
		if r.Capability != "" {
			return r.Binary + "  (" + r.Capability + ")"
		}
		return r.Binary
	}
	return ""
}

// ---------------------------------------------------------------------------
// Form (new + edit)
// ---------------------------------------------------------------------------

type ruleFormView struct {
	IsEdit     bool
	File       string // rel path of the file being edited (empty for new)
	OrigID     string // id before edit, used to locate the rule on save
	Type       string
	ID         string
	Action     string
	Values     map[string]string // field name -> current value (drives inputs)
	RemEnabled bool
	RemConfirm bool
	RemDryRun  bool

	// Schema-derived rendering data.
	TypeGroups     []typeGroup // <optgroup>s for the type dropdown
	Fields         []fieldSpec // union of all type-specific fields
	CurrentActions []string    // actions for the initially-selected type
	ActionsJSON    template.JS // {type: [actions]} for the client
	Err            string
}

// newFormView seeds the schema-derived fields common to new and edit views.
func newFormView() ruleFormView {
	data, _ := json.Marshal(actionsByType())
	return ruleFormView{
		TypeGroups:  groupedTypes(),
		Fields:      schemaFields(),
		ActionsJSON: template.JS(data),
		Values:      map[string]string{},
	}
}

// handleRuleForm renders the structured editor. With no query it's a blank
// "new rule" form; with ?file=&id= it loads that rule for editing.
func (s *Server) handleRuleForm(w http.ResponseWriter, r *http.Request) {
	rel := r.URL.Query().Get("file")
	id := r.URL.Query().Get("id")

	if rel == "" {
		v := newFormView()
		v.Type = orderedTypes[0].Type
		v.Action = firstAction(v.Type)
		v.Values["protocol"] = "any"
		v.CurrentActions = actionsByType()[v.Type]
		s.render(w, "form.html", v)
		return
	}

	full, err := s.resolveRulePath(rel)
	if err != nil {
		v := newFormView()
		v.Err = err.Error()
		s.render(w, "form.html", v)
		return
	}
	doc, err := readRuleDoc(full)
	if err != nil {
		v := newFormView()
		v.Err = err.Error()
		s.render(w, "form.html", v)
		return
	}
	for _, rule := range doc.Rules {
		if rule.ID == id {
			s.render(w, "form.html", formViewFromRule(rule, rel))
			return
		}
	}
	v := newFormView()
	v.Err = fmt.Sprintf("rule %q not found in %s", id, rel)
	s.render(w, "form.html", v)
}

func firstAction(ruleType string) string {
	if a := actionsByType()[ruleType]; len(a) > 0 {
		return a[0]
	}
	return ""
}

func formViewFromRule(r formRule, rel string) ruleFormView {
	v := newFormView()
	v.IsEdit = true
	v.File = rel
	v.OrigID = r.ID
	v.Type = r.Type
	v.ID = r.ID
	v.Action = r.Action
	v.CurrentActions = actionsByType()[r.Type]

	v.Values["prefix"] = r.Prefix
	if r.Port != 0 {
		v.Values["port"] = strconv.Itoa(int(r.Port))
	}
	v.Values["protocol"] = r.Protocol
	if v.Values["protocol"] == "" {
		v.Values["protocol"] = "any"
	}
	v.Values["tcp_flags"] = r.TCPFlags
	if v.Values["tcp_flags"] == "" {
		v.Values["tcp_flags"] = "any"
	}
	v.Values["path"] = r.Path
	v.Values["binary"] = r.Binary
	v.Values["capability"] = r.Capability
	if r.Inode != 0 {
		v.Values["inode"] = strconv.FormatUint(r.Inode, 10)
	}
	if r.RateLimit != nil {
		if r.RateLimit.PacketsPerSecond != 0 {
			v.Values["rate_pps"] = strconv.FormatUint(uint64(r.RateLimit.PacketsPerSecond), 10)
		}
		if r.RateLimit.BurstSize != 0 {
			v.Values["rate_burst"] = strconv.FormatUint(uint64(r.RateLimit.BurstSize), 10)
		}
	}
	if r.SynFlood != nil && r.SynFlood.MaxHalfOpen != 0 {
		v.Values["syn_flood_max_open"] = strconv.FormatUint(uint64(r.SynFlood.MaxHalfOpen), 10)
	}
	if r.PortScan != nil && r.PortScan.MaxDistinctPorts != 0 {
		v.Values["port_scan_ports"] = strconv.FormatUint(uint64(r.PortScan.MaxDistinctPorts), 10)
	}
	if r.Remediation != nil {
		v.RemEnabled = r.Remediation.Enabled
		v.RemConfirm = r.Remediation.RequireConfirmation
		v.RemDryRun = r.Remediation.DryRun
	}
	return v
}

// ---------------------------------------------------------------------------
// Save
// ---------------------------------------------------------------------------

// handleSaveRuleFile builds a rule from form fields, validates it by parsing a
// temp copy, then writes it to disk preserving any sibling rules in the file.
// On success it closes the editor (returns the placeholder), refreshes the
// rule list (HX-Trigger), and force-syncs the reconciler.
func (s *Server) handleSaveRuleFile(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		s.formError(w, "bad form: "+err.Error())
		return
	}

	rule, verr := ruleFromForm(r)
	if verr != "" {
		s.formError(w, verr)
		return
	}

	// Determine target file: keep the existing file when editing, otherwise
	// one file per rule under its subsystem dir.
	rel := r.FormValue("file")
	if rel == "" {
		rel = filepath.Join(subsystemForType(rule.Type), sanitizeFileName(rule.ID)+".yaml")
	}
	full, err := s.resolveRulePath(rel)
	if err != nil {
		s.formError(w, err.Error())
		return
	}

	// Merge into the file's existing rules (preserve siblings).
	doc, _ := readRuleDoc(full) // missing file → empty doc
	origID := r.FormValue("orig_id")
	doc.Rules = upsertRule(doc.Rules, rule, origID)

	out, err := yaml.Marshal(doc)
	if err != nil {
		s.formError(w, "encode: "+err.Error())
		return
	}

	if err := s.validateAndWrite(r, full, out); err != nil {
		s.formError(w, err.Error())
		return
	}

	report, syncErr := s.deps.Reconciler.ForceSync(r.Context())
	msg := "saved rule " + rule.ID
	if syncErr != nil {
		msg += " (reconcile error: " + syncErr.Error() + ")"
	} else if report != nil {
		msg += " — " + report.Summary()
	}

	// Close the editor, refresh the list, toast.
	w.Header().Set("HX-Trigger", "rulesChanged")
	s.renderClosedEditor(w, "ok", msg)
}

// ruleFromForm builds a formRule from POST fields and does light server-side
// validation (the authoritative check is the parser in validateAndWrite).
func ruleFromForm(r *http.Request) (formRule, string) {
	id := strings.TrimSpace(r.FormValue("id"))
	typ := r.FormValue("type")
	if id == "" {
		return formRule{}, "rule id is required"
	}
	if subsystemForType(typ) == "" {
		return formRule{}, "unknown rule type: " + typ
	}

	rule := formRule{
		ID:     id,
		Type:   typ,
		Action: r.FormValue("action"),
	}

	// Read exactly the fields the schema declares for this rule type, so the
	// save path can never pull in a field the compiler doesn't accept here
	// (e.g. a prefix on a filesystem rule).
	has := map[string]bool{}
	for _, f := range fieldsForType(typ) {
		has[f.Name] = true
	}
	if has["prefix"] {
		rule.Prefix = strings.TrimSpace(r.FormValue("prefix"))
	}
	if has["protocol"] {
		rule.Protocol = r.FormValue("protocol")
	}
	if has["tcp_flags"] {
		if v := r.FormValue("tcp_flags"); v != "" && v != "any" {
			rule.TCPFlags = v
		}
	}
	if has["port"] {
		rule.Port = uint16(atoiClamp(r.FormValue("port"), 0, 65535))
	}
	if has["rate_pps"] {
		if pps := uint32(atoiClamp(r.FormValue("rate_pps"), 0, 1<<31)); pps > 0 {
			rule.RateLimit = &formRateLimit{
				PacketsPerSecond: pps,
				BurstSize:        uint32(atoiClamp(r.FormValue("rate_burst"), 0, 1<<31)),
			}
		}
	}
	if has["syn_flood_max_open"] {
		if n := uint32(atoiClamp(r.FormValue("syn_flood_max_open"), 0, 1<<31)); n > 0 {
			rule.SynFlood = &formSynFlood{MaxHalfOpen: n}
		}
	}
	if has["port_scan_ports"] {
		if n := uint32(atoiClamp(r.FormValue("port_scan_ports"), 0, 1<<31)); n > 0 {
			rule.PortScan = &formPortScan{MaxDistinctPorts: n}
		}
	}
	if has["path"] {
		rule.Path = strings.TrimSpace(r.FormValue("path"))
	}
	if has["binary"] {
		rule.Binary = strings.TrimSpace(r.FormValue("binary"))
	}
	if has["capability"] {
		rule.Capability = strings.TrimSpace(r.FormValue("capability"))
	}
	if has["inode"] {
		rule.Inode = uint64(atoiClamp(r.FormValue("inode"), 0, 1<<62))
	}

	// Emit a remediation block if ANY of its fields are set. dry_run in
	// particular is independent of enabled: for a network drop rule it makes
	// the kernel pass+log instead of dropping, so it must work on its own.
	enabled := r.FormValue("rem_enabled") != ""
	confirm := r.FormValue("rem_confirm") != ""
	dryRun := r.FormValue("rem_dryrun") != ""
	if enabled || confirm || dryRun {
		rule.Remediation = &formRemediation{
			Enabled:             enabled,
			RequireConfirmation: confirm,
			DryRun:              dryRun,
		}
	}
	return rule, ""
}

// upsertRule replaces the rule whose ID == origID (edit), else appends (new).
func upsertRule(existing []formRule, rule formRule, origID string) []formRule {
	if origID != "" {
		for i := range existing {
			if existing[i].ID == origID {
				existing[i] = rule
				return existing
			}
		}
	}
	return append(existing, rule)
}

// validateAndWrite writes content to a temp file in the target dir, parses it
// to confirm validity, then atomically renames it into place. An invalid edit
// never replaces a good file.
func (s *Server) validateAndWrite(r *http.Request, full string, content []byte) error {
	if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
		return fmt.Errorf("create dir: %w", err)
	}
	tmp, err := os.CreateTemp(filepath.Dir(full), ".sentinel-edit-*.yaml")
	if err != nil {
		return fmt.Errorf("temp file: %w", err)
	}
	tmpPath := tmp.Name()
	defer os.Remove(tmpPath)
	if _, err := tmp.Write(content); err != nil {
		tmp.Close()
		return fmt.Errorf("write temp: %w", err)
	}
	tmp.Close()

	// ParseFile catches syntax errors and unknown rule types; rule.Validate()
	// enforces the semantic rules (valid action per type, required fields,
	// known capability, ...). Both must pass — Validate is the compiler's
	// authoritative check and the reason the form can only build rules the
	// daemon will accept.
	parsed, err := s.deps.Validator.ParseFile(r.Context(), tmpPath)
	if err != nil {
		return fmt.Errorf("validation failed (not saved): %w", err)
	}
	for _, rule := range parsed {
		if err := rule.Validate(); err != nil {
			return fmt.Errorf("validation failed (not saved): %w", err)
		}
	}
	if err := os.Rename(tmpPath, full); err != nil {
		return fmt.Errorf("save failed: %w", err)
	}
	return nil
}

// ---------------------------------------------------------------------------
// Delete
// ---------------------------------------------------------------------------

// handleDeleteRuleFile removes one rule. If it was the file's last rule the
// file is deleted; otherwise the file is rewritten without it.
func (s *Server) handleDeleteRuleFile(w http.ResponseWriter, r *http.Request) {
	rel := r.FormValue("file")
	id := r.FormValue("id")
	full, err := s.resolveRulePath(rel)
	if err != nil {
		s.formError(w, err.Error())
		return
	}

	doc, err := readRuleDoc(full)
	if err != nil {
		s.formError(w, err.Error())
		return
	}
	kept := doc.Rules[:0]
	for _, rule := range doc.Rules {
		if rule.ID != id {
			kept = append(kept, rule)
		}
	}

	if len(kept) == 0 {
		if err := os.Remove(full); err != nil {
			s.formError(w, "delete failed: "+err.Error())
			return
		}
	} else {
		doc.Rules = kept
		out, _ := yaml.Marshal(doc)
		if err := s.validateAndWrite(r, full, out); err != nil {
			s.formError(w, err.Error())
			return
		}
	}

	report, syncErr := s.deps.Reconciler.ForceSync(r.Context())
	msg := "deleted rule " + id
	if syncErr == nil && report != nil {
		msg += " — " + report.Summary()
	}
	w.Header().Set("HX-Trigger", "rulesChanged")
	s.renderClosedEditor(w, "ok", msg)
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

func readRuleDoc(full string) (ruleFileDoc, error) {
	var doc ruleFileDoc
	data, err := os.ReadFile(full)
	if err != nil {
		if os.IsNotExist(err) {
			return doc, nil
		}
		return doc, err
	}
	if err := yaml.Unmarshal(data, &doc); err != nil {
		return doc, fmt.Errorf("parse %s: %w", filepath.Base(full), err)
	}
	return doc, nil
}

// handleRuleClose resets the editor to its placeholder (Cancel button).
func (s *Server) handleRuleClose(w http.ResponseWriter, _ *http.Request) {
	s.renderClosedEditor(w, "", "")
}

// renderClosedEditor returns the editor placeholder (closing the form) plus an
// out-of-band toast.
func (s *Server) renderClosedEditor(w http.ResponseWriter, kind, msg string) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	_ = s.tmpl.ExecuteTemplate(w, "editor_closed.html", map[string]any{
		"ToastKind": kind, "ToastMsg": msg,
	})
}

// formError re-renders the toast with an error without closing the editor, so
// the user keeps their in-progress input.
func (s *Server) formError(w http.ResponseWriter, msg string) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	_ = s.tmpl.ExecuteTemplate(w, "toast.html", map[string]any{"Kind": "error", "Msg": msg})
}

// resolveRulePath turns a user-supplied relative path into an absolute path
// guaranteed to live inside RuleDir and end in .yaml/.yml. This is the only
// gate between browser input and the filesystem, so it rejects traversal
// ("../"), absolute paths, and non-YAML extensions.
func (s *Server) resolveRulePath(rel string) (string, error) {
	if rel == "" {
		return "", fmt.Errorf("no file specified")
	}
	if filepath.IsAbs(rel) {
		return "", fmt.Errorf("absolute paths are not allowed")
	}
	if !isYAML(rel) {
		return "", fmt.Errorf("only .yaml/.yml files are allowed")
	}
	base, err := filepath.Abs(s.deps.RuleDir)
	if err != nil {
		return "", err
	}
	full := filepath.Clean(filepath.Join(base, rel))
	if full != base && !strings.HasPrefix(full, base+string(os.PathSeparator)) {
		return "", fmt.Errorf("path escapes rule directory")
	}
	return full, nil
}

func isYAML(name string) bool {
	ext := strings.ToLower(filepath.Ext(name))
	return ext == ".yaml" || ext == ".yml"
}

// sanitizeFileName makes a rule ID safe to use as a filename component.
func sanitizeFileName(id string) string {
	repl := func(r rune) rune {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9', r == '-', r == '_':
			return r
		default:
			return '-'
		}
	}
	out := strings.Map(repl, id)
	if out == "" {
		return "rule"
	}
	return out
}

// atoiClamp parses s as a non-negative int, returning def-on-empty and
// clamping to [min,max]. Invalid input yields min.
func atoiClamp(s string, min, max int) int {
	s = strings.TrimSpace(s)
	if s == "" {
		return min
	}
	n := 0
	for _, c := range s {
		if c < '0' || c > '9' {
			return min
		}
		n = n*10 + int(c-'0')
		if n > max {
			return max
		}
	}
	if n < min {
		return min
	}
	return n
}
