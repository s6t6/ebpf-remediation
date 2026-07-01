package webui

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/s6t6/ebpf-remediation/pkg/compiler"
	"github.com/s6t6/ebpf-remediation/pkg/daemon"
	"github.com/s6t6/ebpf-remediation/pkg/ebpf"
	"github.com/s6t6/ebpf-remediation/pkg/manager"
	"github.com/s6t6/ebpf-remediation/pkg/rules"
)

// --- mocks ----------------------------------------------------------------

type mockReconciler struct {
	manager.Reconciler // embed for unused methods; nil panics if called
	forceSyncCalls     int
	last               *manager.DriftReport
}

func (m *mockReconciler) ForceSync(context.Context) (*manager.DriftReport, error) {
	m.forceSyncCalls++
	return manager.NewInSyncReport([]string{"r1"}), nil
}
func (m *mockReconciler) LastReport() *manager.DriftReport { return m.last }

type mockRemediator struct {
	manager.Remediator
	cb        manager.CircuitBreakerStatus
	results   []manager.RemediationResult
	pending   []manager.RemediationEvent
	confirmed []string
	rejected  []string
}

func (m *mockRemediator) CircuitBreakerStatus() manager.CircuitBreakerStatus { return m.cb }
func (m *mockRemediator) RecentResults(int) []manager.RemediationResult      { return m.results }
func (m *mockRemediator) PendingConfirmations() []manager.RemediationEvent   { return m.pending }
func (m *mockRemediator) Confirm(_ context.Context, source string, action manager.RemediationAction) (*manager.RemediationResult, error) {
	m.confirmed = append(m.confirmed, source+"/"+string(action))
	return &manager.RemediationResult{Executed: true}, nil
}
func (m *mockRemediator) Reject(_ context.Context, source string, action manager.RemediationAction) error {
	m.rejected = append(m.rejected, source+"/"+string(action))
	return nil
}

type mockStreamer struct {
	ebpf.EventStreamer
	mu   sync.Mutex
	feed map[rules.Subsystem]chan ebpf.Event
}

func (m *mockStreamer) Subscribe(ctx context.Context, sub rules.Subsystem) (<-chan ebpf.Event, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.feed == nil {
		m.feed = map[rules.Subsystem]chan ebpf.Event{}
	}
	ch := make(chan ebpf.Event, 8)
	m.feed[sub] = ch
	go func() { <-ctx.Done(); m.mu.Lock(); close(ch); delete(m.feed, sub); m.mu.Unlock() }()
	return ch, nil
}

type mockInjector struct {
	ebpf.MapInjector
	snapshot   []rules.IR
	deletedKey [][]byte
	deletedMap string
}

func (m *mockInjector) Snapshot(context.Context, string) ([]rules.IR, error) { return m.snapshot, nil }
func (m *mockInjector) Delete(_ context.Context, mapName string, keys [][]byte) error {
	m.deletedMap = mapName
	m.deletedKey = keys
	return nil
}

type mockValidator struct {
	failOn string // substring of content that triggers a validation error
}

func (m *mockValidator) ParseFile(_ context.Context, path string) ([]rules.Rule, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	if m.failOn != "" && strings.Contains(string(data), m.failOn) {
		return nil, errors.New("bad rule content")
	}
	return nil, nil
}

type mockDryRun struct {
	enabled bool
}

func (m *mockDryRun) SetDryRun(b bool) { m.enabled = b }
func (m *mockDryRun) DryRunMode() bool { return m.enabled }

// --- helpers --------------------------------------------------------------

func newTestServer(t *testing.T, mutate func(*Deps)) (*Server, *Deps) {
	t.Helper()
	ruleDir := t.TempDir()
	deps := Deps{
		Health: func() *daemon.HealthReport {
			return &daemon.HealthReport{
				Overall:             true,
				Uptime:              90 * time.Second,
				ReconcilerHealthy:   true,
				CircuitBreakerState: "closed",
				RulesLoaded:         3,
				Subsystems: map[rules.Subsystem]*daemon.SubsystemHealth{
					rules.SubsystemNetwork: {Name: rules.SubsystemNetwork, Enabled: true, ProgramsHealthy: 3, ProgramsTotal: 3},
				},
			}
		},
		Reconciler: &mockReconciler{},
		Remediator: &mockRemediator{cb: manager.CircuitBreakerStatus{State: "closed", ActionsRemaining: 100}},
		Streamer:   &mockStreamer{},
		Injector:   &mockInjector{},
		Validator:  &mockValidator{},
		RuleDir:    ruleDir,
		Subsystems: []rules.Subsystem{rules.SubsystemNetwork},
	}
	if mutate != nil {
		mutate(&deps)
	}
	srv, err := NewServer(deps)
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	return srv, &deps
}

func do(t *testing.T, srv *Server, method, target string, form url.Values) *httptest.ResponseRecorder {
	t.Helper()
	var req *http.Request
	if form != nil {
		req = httptest.NewRequest(method, target, strings.NewReader(form.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	} else {
		req = httptest.NewRequest(method, target, nil)
	}
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	return rec
}

// --- tests ----------------------------------------------------------------

func TestNewServerRequiresDeps(t *testing.T) {
	_, err := NewServer(Deps{})
	if err == nil {
		t.Fatal("expected error for empty Deps")
	}
}

func TestIndexAndStatusRender(t *testing.T) {
	srv, _ := newTestServer(t, nil)

	if rec := do(t, srv, "GET", "/", nil); rec.Code != 200 || !strings.Contains(rec.Body.String(), "Sentinel") {
		t.Fatalf("index: code=%d body=%q", rec.Code, rec.Body.String())
	}

	rec := do(t, srv, "GET", "/fragments/status", nil)
	body := rec.Body.String()
	if rec.Code != 200 {
		t.Fatalf("status code=%d", rec.Code)
	}
	for _, want := range []string{"healthy", "closed", "1m30s", "network"} {
		if !strings.Contains(body, want) {
			t.Errorf("status fragment missing %q\n%s", want, body)
		}
	}
}

func TestForceSyncControl(t *testing.T) {
	srv, deps := newTestServer(t, nil)
	rec := do(t, srv, "POST", "/control/force-sync", url.Values{})
	if rec.Code != 200 {
		t.Fatalf("code=%d", rec.Code)
	}
	if deps.Reconciler.(*mockReconciler).forceSyncCalls != 1 {
		t.Fatal("ForceSync not called")
	}
}

func TestDryRunToggle(t *testing.T) {
	dr := &mockDryRun{}
	srv, _ := newTestServer(t, func(d *Deps) { d.DryRun = dr })

	do(t, srv, "POST", "/control/dry-run", url.Values{"enabled": {"true"}})
	if !dr.enabled {
		t.Fatal("dry-run not enabled")
	}
	do(t, srv, "POST", "/control/dry-run", url.Values{"enabled": {"false"}})
	if dr.enabled {
		t.Fatal("dry-run not disabled")
	}
}

func TestDryRunUnavailable(t *testing.T) {
	srv, _ := newTestServer(t, nil) // no DryRun dep
	rec := do(t, srv, "POST", "/control/dry-run", url.Values{"enabled": {"true"}})
	if !strings.Contains(rec.Body.String(), "not available") {
		t.Fatalf("expected unavailable message, got %q", rec.Body.String())
	}
}

func TestUnblockEncodesIP(t *testing.T) {
	inj := &mockInjector{}
	srv, _ := newTestServer(t, func(d *Deps) { d.Injector = inj })

	rec := do(t, srv, "POST", "/control/unblock", url.Values{"ip": {"10.99.0.2"}})
	if rec.Code != 200 {
		t.Fatalf("code=%d", rec.Code)
	}
	if inj.deletedMap != blocklistMap {
		t.Fatalf("deleted from %q, want %q", inj.deletedMap, blocklistMap)
	}
	want := netip.MustParseAddr("10.99.0.2").As4()
	if len(inj.deletedKey) != 1 || string(inj.deletedKey[0]) != string(want[:]) {
		t.Fatalf("wrong key encoding: %v", inj.deletedKey)
	}
}

func TestUnblockRejectsBadIP(t *testing.T) {
	inj := &mockInjector{}
	srv, _ := newTestServer(t, func(d *Deps) { d.Injector = inj })
	rec := do(t, srv, "POST", "/control/unblock", url.Values{"ip": {"not-an-ip"}})
	if !strings.Contains(rec.Body.String(), "invalid") {
		t.Fatalf("expected invalid message, got %q", rec.Body.String())
	}
	if inj.deletedKey != nil {
		t.Fatal("should not have called Delete for bad IP")
	}
}

func TestBlocklistFragmentDecodes(t *testing.T) {
	a := netip.MustParseAddr("192.168.1.7").As4()
	inj := &mockInjector{snapshot: []rules.IR{{Key: a[:], Value: []byte{1}}}}
	srv, _ := newTestServer(t, func(d *Deps) { d.Injector = inj })
	rec := do(t, srv, "GET", "/fragments/blocklist", nil)
	if !strings.Contains(rec.Body.String(), "192.168.1.7") {
		t.Fatalf("blocklist missing IP: %s", rec.Body.String())
	}
}

func TestConfirmReject(t *testing.T) {
	rem := &mockRemediator{cb: manager.CircuitBreakerStatus{State: "closed"}}
	srv, _ := newTestServer(t, func(d *Deps) { d.Remediator = rem })

	do(t, srv, "POST", "/control/confirm", url.Values{"source": {"1234"}, "action": {"kill_process"}})
	do(t, srv, "POST", "/control/reject", url.Values{"source": {"5678"}, "action": {"kill_process"}})

	if len(rem.confirmed) != 1 || rem.confirmed[0] != "1234/kill_process" {
		t.Errorf("confirm: %v", rem.confirmed)
	}
	if len(rem.rejected) != 1 || rem.rejected[0] != "5678/kill_process" {
		t.Errorf("reject: %v", rem.rejected)
	}
}

func TestRulePathTraversalRejected(t *testing.T) {
	srv, _ := newTestServer(t, nil)
	for _, bad := range []string{"../escape.yaml", "/etc/passwd.yaml", "../../x.yml", "notyaml.txt"} {
		if _, err := srv.resolveRulePath(bad); err == nil {
			t.Errorf("resolveRulePath(%q) should have failed", bad)
		}
	}
	if _, err := srv.resolveRulePath("network/ok.yaml"); err != nil {
		t.Errorf("resolveRulePath(network/ok.yaml) failed: %v", err)
	}
}

func TestNewRuleFormRendersSchema(t *testing.T) {
	srv, _ := newTestServer(t, nil)
	rec := do(t, srv, "GET", "/rules/form", nil)
	body := rec.Body.String()
	if rec.Code != 200 {
		t.Fatalf("code=%d", rec.Code)
	}
	// Every rule type must appear in the dropdown, every subsystem optgroup,
	// and the capability picker must be the compiler's known set.
	for _, ty := range orderedTypes {
		if !strings.Contains(body, `value="`+ty.Type+`"`) {
			t.Errorf("type %q missing from form", ty.Type)
		}
	}
	for _, want := range []string{"New rule", `id="f-type"`, `id="f-action"`,
		`data-field="prefix"`, `data-field="path"`, `data-field="capability"`,
		"<optgroup", "cap_sys_admin"} {
		if !strings.Contains(body, want) {
			t.Errorf("new form missing %q", want)
		}
	}
}

// TestFormOffersCompilerActions asserts the form's action options for each
// type match rules.ValidActions exactly — i.e. the UI is driven by the
// compiler, not a hand-maintained list that could drift.
func TestFormOffersCompilerActions(t *testing.T) {
	abt := actionsByType()
	for _, ty := range orderedTypes {
		want := map[string]bool{}
		for _, a := range rules.ValidActions(rules.RuleType(ty.Type)) {
			want[string(a)] = true
		}
		got := map[string]bool{}
		for _, a := range abt[ty.Type] {
			got[a] = true
		}
		if len(want) != len(got) {
			t.Errorf("%s: form actions %v != compiler actions %v", ty.Type, abt[ty.Type], want)
			continue
		}
		for a := range want {
			if !got[a] {
				t.Errorf("%s: form missing compiler action %q", ty.Type, a)
			}
		}
	}
}

// TestEveryRuleTypeIsCreatable builds a minimal rule of each type through the
// save handler with the REAL compiler as validator, and asserts each produces
// a file the compiler accepts. This is the "create all rules the compiler
// validates" guarantee.
func TestEveryRuleTypeIsCreatable(t *testing.T) {
	realParser := compiler.NewYAMLParser()
	srv, deps := newTestServer(t, func(d *Deps) { d.Validator = realParser })

	cases := []struct {
		typ   string
		extra url.Values
	}{
		{"network_ingress", url.Values{"action": {"drop"}, "prefix": {"10.0.0.0/8"}}},
		{"network_egress", url.Values{"action": {"audit"}, "prefix": {"0.0.0.0/0"}, "rate_pps": {"100"}}},
		{"fs_block", url.Values{"action": {"deny"}, "path": {"/etc/shadow"}}},
		{"fs_audit", url.Values{"action": {"audit"}, "path": {"/var/log/auth.log"}}},
		{"process_exec", url.Values{"action": {"deny"}, "binary": {"/usr/bin/nc"}}},
		{"process_setattr", url.Values{"action": {"deny"}}},
		{"process_caps", url.Values{"action": {"deny"}, "capability": {"cap_sys_admin"}}},
	}
	for _, c := range cases {
		form := url.Values{"type": {c.typ}, "id": {"t-" + c.typ}}
		for k, v := range c.extra {
			form[k] = v
		}
		rec := do(t, srv, "POST", "/rules/save", form)
		if rec.Code != 200 {
			t.Fatalf("%s: code=%d", c.typ, rec.Code)
		}
		if strings.Contains(rec.Body.String(), "validation failed") {
			t.Errorf("%s: real compiler rejected the generated rule: %s", c.typ, rec.Body.String())
		}
		// File created and re-parses cleanly with the real compiler.
		target := filepath.Join(deps.RuleDir, subsystemForType(c.typ), "t-"+c.typ+".yaml")
		if _, err := realParser.ParseFile(context.Background(), target); err != nil {
			t.Errorf("%s: generated file does not parse: %v", c.typ, err)
		}
	}
}

// TestBehaviorRulesRoundTrip builds SYN-flood and port-scan detection rules
// through the form against the real compiler and confirms the thresholds
// persist into YAML the compiler accepts.
func TestBehaviorRulesRoundTrip(t *testing.T) {
	realParser := compiler.NewYAMLParser()
	srv, deps := newTestServer(t, func(d *Deps) { d.Validator = realParser })

	// The form must offer both detection fields on ingress rules.
	body := do(t, srv, "GET", "/rules/form", nil).Body.String()
	for _, f := range []string{`data-field="syn_flood_max_open"`, `data-field="port_scan_ports"`} {
		if !strings.Contains(body, f) {
			t.Errorf("form missing %s", f)
		}
	}

	// SYN-flood + port-scan thresholds on one ingress rule.
	form := url.Values{
		"type": {"network_ingress"}, "id": {"guard"}, "action": {"audit"},
		"prefix":             {"0.0.0.0/0"},
		"syn_flood_max_open": {"100"}, "port_scan_ports": {"20"},
		"rem_enabled": {"1"},
	}
	if rec := do(t, srv, "POST", "/rules/save", form); strings.Contains(rec.Body.String(), "validation failed") {
		t.Fatalf("behavior rule rejected: %s", rec.Body.String())
	}
	data, _ := os.ReadFile(filepath.Join(deps.RuleDir, "network", "guard.yaml"))
	var doc ruleFileDoc
	yaml.Unmarshal(data, &doc)
	if len(doc.Rules) != 1 {
		t.Fatalf("want 1 rule, got %d: %s", len(doc.Rules), data)
	}
	r := doc.Rules[0]
	if r.SynFlood == nil || r.SynFlood.MaxHalfOpen != 100 {
		t.Errorf("syn_flood not persisted: %+v", r.SynFlood)
	}
	if r.PortScan == nil || r.PortScan.MaxDistinctPorts != 20 {
		t.Errorf("port_scan not persisted: %+v", r.PortScan)
	}
}

// TestFormRejectsInvalidActionForType proves the per-type action constraint is
// enforced end-to-end: kill is invalid for fs_audit, the compiler rejects it,
// and nothing is written.
func TestFormRejectsInvalidActionForType(t *testing.T) {
	realParser := compiler.NewYAMLParser()
	srv, deps := newTestServer(t, func(d *Deps) { d.Validator = realParser })

	form := url.Values{"type": {"fs_audit"}, "id": {"bad"}, "action": {"kill"}, "path": {"/etc/x"}}
	rec := do(t, srv, "POST", "/rules/save", form)
	if !strings.Contains(rec.Body.String(), "validation failed") {
		t.Fatalf("expected fs_audit+kill to be rejected, got %q", rec.Body.String())
	}
	if _, err := os.Stat(filepath.Join(deps.RuleDir, "filesystem", "bad.yaml")); err == nil {
		t.Error("invalid rule file should not have been written")
	}
}

func TestSaveNewRuleFromFormGeneratesYAML(t *testing.T) {
	srv, deps := newTestServer(t, nil)

	form := url.Values{
		"type": {"network_ingress"}, "id": {"block-subnet"}, "action": {"drop"},
		"prefix": {"10.0.0.0/8"}, "port": {"8080"}, "protocol": {"tcp"},
		"rate_pps": {"100"}, "rate_burst": {"50"}, "rem_enabled": {"1"},
	}
	rec := do(t, srv, "POST", "/rules/save", form)
	if rec.Code != 200 {
		t.Fatalf("code=%d body=%q", rec.Code, rec.Body.String())
	}
	// Editor must close (placeholder returned) and the list must be told to refresh.
	if !strings.Contains(rec.Body.String(), "editor-placeholder") {
		t.Error("save did not close the editor (no placeholder in response)")
	}
	if got := rec.Header().Get("HX-Trigger"); got != "rulesChanged" {
		t.Errorf("HX-Trigger = %q, want rulesChanged", got)
	}

	// File created at <subsystem>/<id>.yaml with valid YAML the parser accepts.
	target := filepath.Join(deps.RuleDir, "network", "block-subnet.yaml")
	data, err := os.ReadFile(target)
	if err != nil {
		t.Fatalf("rule file not written: %v", err)
	}
	var doc ruleFileDoc
	if err := yaml.Unmarshal(data, &doc); err != nil {
		t.Fatalf("generated YAML invalid: %v", err)
	}
	if len(doc.Rules) != 1 {
		t.Fatalf("want 1 rule, got %d", len(doc.Rules))
	}
	r := doc.Rules[0]
	if r.ID != "block-subnet" || r.Type != "network_ingress" || r.Action != "drop" ||
		r.Prefix != "10.0.0.0/8" || r.Port != 8080 || r.Protocol != "tcp" {
		t.Errorf("rule fields wrong: %+v", r)
	}
	if r.RateLimit == nil || r.RateLimit.PacketsPerSecond != 100 || r.RateLimit.BurstSize != 50 {
		t.Errorf("rate limit wrong: %+v", r.RateLimit)
	}
	if r.Remediation == nil || !r.Remediation.Enabled {
		t.Error("remediation should be enabled")
	}
}

func TestSaveRuleRejectsInvalidWithoutClobber(t *testing.T) {
	val := &mockValidator{failOn: "bad-rule"}
	srv, deps := newTestServer(t, func(d *Deps) { d.Validator = val })

	// Seed an existing good rule file.
	target := filepath.Join(deps.RuleDir, "network", "keep.yaml")
	if err := os.MkdirAll(filepath.Dir(target), 0o755); err != nil {
		t.Fatal(err)
	}
	good := "rules:\n    - id: keep-me\n      type: network_ingress\n      action: drop\n      prefix: 1.2.3.0/24\n"
	if err := os.WriteFile(target, []byte(good), 0o644); err != nil {
		t.Fatal(err)
	}

	// Edit it to an id the validator rejects → must not be written, must not close.
	form := url.Values{
		"file": {"network/keep.yaml"}, "orig_id": {"keep-me"},
		"type": {"network_ingress"}, "id": {"bad-rule"}, "action": {"drop"}, "prefix": {"1.2.3.0/24"},
	}
	rec := do(t, srv, "POST", "/rules/save", form)
	if !strings.Contains(rec.Body.String(), "validation failed") {
		t.Fatalf("expected validation failure toast, got %q", rec.Body.String())
	}
	if rec.Header().Get("HX-Trigger") == "rulesChanged" {
		t.Error("invalid save must not trigger a list refresh")
	}
	if data, _ := os.ReadFile(target); string(data) != good {
		t.Fatalf("original file was clobbered:\n%s", data)
	}
	// No temp files leaked.
	entries, _ := os.ReadDir(filepath.Dir(target))
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), ".sentinel-edit-") {
			t.Fatalf("temp file leaked: %s", e.Name())
		}
	}
}

func TestEditRulePreservesSiblings(t *testing.T) {
	srv, deps := newTestServer(t, nil)

	// A file with two rules.
	target := filepath.Join(deps.RuleDir, "network", "multi.yaml")
	if err := os.MkdirAll(filepath.Dir(target), 0o755); err != nil {
		t.Fatal(err)
	}
	content := "rules:\n" +
		"    - id: rule-a\n      type: network_ingress\n      action: drop\n      prefix: 10.0.0.0/8\n" +
		"    - id: rule-b\n      type: network_ingress\n      action: audit\n      prefix: 192.168.0.0/16\n"
	if err := os.WriteFile(target, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}

	// Edit rule-a's action; rule-b must survive.
	form := url.Values{
		"file": {"network/multi.yaml"}, "orig_id": {"rule-a"},
		"type": {"network_ingress"}, "id": {"rule-a"}, "action": {"allow"}, "prefix": {"10.0.0.0/8"},
	}
	if rec := do(t, srv, "POST", "/rules/save", form); rec.Code != 200 {
		t.Fatalf("code=%d body=%q", rec.Code, rec.Body.String())
	}

	data, _ := os.ReadFile(target)
	var doc ruleFileDoc
	if err := yaml.Unmarshal(data, &doc); err != nil {
		t.Fatal(err)
	}
	if len(doc.Rules) != 2 {
		t.Fatalf("sibling lost: want 2 rules, got %d", len(doc.Rules))
	}
	byID := map[string]formRule{}
	for _, r := range doc.Rules {
		byID[r.ID] = r
	}
	if byID["rule-a"].Action != "allow" {
		t.Errorf("rule-a action not updated: %q", byID["rule-a"].Action)
	}
	if byID["rule-b"].Action != "audit" {
		t.Errorf("rule-b was modified/lost: %+v", byID["rule-b"])
	}
}

func TestDeleteRuleRemovesOnlyTarget(t *testing.T) {
	srv, deps := newTestServer(t, nil)
	target := filepath.Join(deps.RuleDir, "network", "multi.yaml")
	if err := os.MkdirAll(filepath.Dir(target), 0o755); err != nil {
		t.Fatal(err)
	}
	content := "rules:\n" +
		"    - id: rule-a\n      type: network_ingress\n      action: drop\n      prefix: 10.0.0.0/8\n" +
		"    - id: rule-b\n      type: network_ingress\n      action: audit\n      prefix: 192.168.0.0/16\n"
	if err := os.WriteFile(target, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}

	rec := do(t, srv, "POST", "/rules/delete", url.Values{"file": {"network/multi.yaml"}, "id": {"rule-a"}})
	if rec.Code != 200 {
		t.Fatalf("code=%d", rec.Code)
	}
	data, _ := os.ReadFile(target)
	var doc ruleFileDoc
	yaml.Unmarshal(data, &doc)
	if len(doc.Rules) != 1 || doc.Rules[0].ID != "rule-b" {
		t.Fatalf("delete removed wrong rule(s): %+v", doc.Rules)
	}
}

func TestListRulesEnumeratesEachRule(t *testing.T) {
	srv, deps := newTestServer(t, nil)
	target := filepath.Join(deps.RuleDir, "filesystem", "fs.yaml")
	os.MkdirAll(filepath.Dir(target), 0o755)
	os.WriteFile(target, []byte("rules:\n    - id: protect-etc\n      type: fs_block\n      action: deny\n      path: /etc/shadow\n"), 0o644)

	rec := do(t, srv, "GET", "/fragments/rules", nil)
	body := rec.Body.String()
	for _, want := range []string{"protect-etc", "fs_block", "/etc/shadow", "Edit", "Delete", "+ New rule"} {
		if !strings.Contains(body, want) {
			t.Errorf("rules list missing %q", want)
		}
	}
}

func TestEventStreamDelivers(t *testing.T) {
	str := &mockStreamer{}
	srv, _ := newTestServer(t, func(d *Deps) { d.Streamer = str })

	// A real server + client so the SSE response is read over a proper
	// connection (no concurrent read/write of a single ResponseRecorder).
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	req, _ := http.NewRequestWithContext(ctx, "GET", ts.URL+"/events", nil)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("GET /events: %v", err)
	}
	defer resp.Body.Close()

	// Push one network event once the subscription exists.
	waitForSub(t, str, rules.SubsystemNetwork)
	src := netip.MustParseAddr("10.0.0.9").As4()
	raw := make([]byte, 52)
	copy(raw[32:36], src[:])
	str.mu.Lock()
	str.feed[rules.SubsystemNetwork] <- ebpf.Event{Subsystem: rules.SubsystemNetwork, Type: ebpf.EventPacketBlocked, RawData: raw}
	str.mu.Unlock()

	// Read streamed bytes until the event's source IP shows up.
	found := make(chan bool, 1)
	go func() {
		buf := make([]byte, 4096)
		var acc strings.Builder
		for {
			n, err := resp.Body.Read(buf)
			if n > 0 {
				acc.Write(buf[:n])
				if strings.Contains(acc.String(), "10.0.0.9") {
					found <- true
					return
				}
			}
			if err != nil {
				found <- false
				return
			}
		}
	}()

	select {
	case ok := <-found:
		if !ok {
			t.Fatal("stream closed before event arrived")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("event not streamed within deadline")
	}
}

func waitForSub(t *testing.T, s *mockStreamer, sub rules.Subsystem) {
	t.Helper()
	deadline := time.After(2 * time.Second)
	for {
		s.mu.Lock()
		_, ok := s.feed[sub]
		s.mu.Unlock()
		if ok {
			return
		}
		select {
		case <-deadline:
			t.Fatal("subscription never registered")
		case <-time.After(5 * time.Millisecond):
		}
	}
}
