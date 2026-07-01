package webui

import (
	"fmt"
	"net/http"
	"net/netip"
	"sort"
	"strings"
	"time"

	"github.com/s6t6/ebpf-remediation/pkg/manager"
	"github.com/s6t6/ebpf-remediation/pkg/rules"
)

const blocklistMap = "net_runtime_blocklist"

// render writes a named template, logging and 500-ing on failure.
func (s *Server) render(w http.ResponseWriter, name string, data any) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	if err := s.tmpl.ExecuteTemplate(w, name, data); err != nil {
		http.Error(w, "template error: "+err.Error(), http.StatusInternalServerError)
	}
}

func (s *Server) handleIndex(w http.ResponseWriter, _ *http.Request) {
	s.render(w, "index.html", map[string]any{
		"Subsystems": s.deps.Subsystems,
	})
}

// ---------------------------------------------------------------------------
// Status fragment — health, circuit breaker, dry-run.
// ---------------------------------------------------------------------------

type statusView struct {
	Overall      bool
	Uptime       string
	Reconciler   bool
	CBState      string
	CBActionsIn  int
	CBRemaining  int
	CBSuppressed uint64
	CBDedup      int
	DryRun       bool
	DryRunCtl    bool // whether the toggle is wired
	RulesLoaded  int
	Subsystems   []subsystemView
}

type subsystemView struct {
	Name     string
	Enabled  bool
	Healthy  bool
	Programs string
	Dropped  uint64
	Reason   string
}

func (s *Server) handleStatusFragment(w http.ResponseWriter, _ *http.Request) {
	h := s.deps.Health()
	cb := s.deps.Remediator.CircuitBreakerStatus()

	v := statusView{
		Overall:      h.Overall,
		Uptime:       compactDuration(h.Uptime),
		Reconciler:   h.ReconcilerHealthy,
		CBState:      cb.State,
		CBActionsIn:  cb.ActionsInWindow,
		CBRemaining:  cb.ActionsRemaining,
		CBSuppressed: cb.SuppressedTotal,
		CBDedup:      cb.DeduplicationEntries,
		RulesLoaded:  h.RulesLoaded,
	}
	if s.deps.DryRun != nil {
		v.DryRunCtl = true
		v.DryRun = s.deps.DryRun.DryRunMode()
	}

	// Per-subsystem health, ordered for stable rendering.
	names := make([]rules.Subsystem, 0, len(h.Subsystems))
	for name := range h.Subsystems {
		names = append(names, name)
	}
	sort.Slice(names, func(i, j int) bool { return names[i] < names[j] })
	for _, name := range names {
		sub := h.Subsystems[name]
		v.Subsystems = append(v.Subsystems, subsystemView{
			Name:     string(name),
			Enabled:  sub.Enabled,
			Healthy:  sub.Healthy(),
			Programs: fmt.Sprintf("%d/%d", sub.ProgramsHealthy, sub.ProgramsTotal),
			Dropped:  sub.EventsDropped,
			Reason:   sub.DisabledReason,
		})
	}

	s.render(w, "status.html", v)
}

// ---------------------------------------------------------------------------
// Drift fragment.
// ---------------------------------------------------------------------------

type driftView struct {
	HasReport bool
	InSync    bool
	When      string
	Missing   []string
	Stale     []string
	Modified  []string
	Healthy   int
}

func (s *Server) handleDriftFragment(w http.ResponseWriter, _ *http.Request) {
	report := s.deps.Reconciler.LastReport()
	v := driftView{}
	if report != nil {
		v.HasReport = true
		v.InSync = report.InSync
		v.When = report.Timestamp.Format("15:04:05")
		v.Missing = report.Missing
		v.Stale = report.Stale
		v.Modified = report.Modified
		v.Healthy = len(report.Healthy)
	}
	s.render(w, "drift.html", v)
}

// ---------------------------------------------------------------------------
// Remediations fragment.
// ---------------------------------------------------------------------------

type remediationView struct {
	When   string
	Action string
	Source string
	Status string // executed | dry-run | suppressed | error
	Detail string
}

func (s *Server) handleRemediationsFragment(w http.ResponseWriter, _ *http.Request) {
	results := s.deps.Remediator.RecentResults(25)
	views := make([]remediationView, 0, len(results))
	// RecentResults returns oldest-first; show newest at the top.
	for i := len(results) - 1; i >= 0; i-- {
		views = append(views, remediationToView(results[i]))
	}
	s.render(w, "remediations.html", map[string]any{"Items": views})
}

func remediationToView(r manager.RemediationResult) remediationView {
	v := remediationView{
		When:   r.Timestamp.Format("15:04:05"),
		Action: string(r.ActionTaken),
		Source: r.Event.Source,
	}
	switch {
	case r.Error != nil:
		v.Status, v.Detail = "error", r.Error.Error()
	case r.DryRun:
		v.Status, v.Detail = "dry-run", "computed, not executed"
	case r.Suppressed:
		v.Status, v.Detail = "suppressed", r.SuppressReason
	case r.Executed:
		v.Status, v.Detail = "executed", ""
	default:
		v.Status, v.Detail = "noop", ""
	}
	return v
}

// ---------------------------------------------------------------------------
// Pending confirmations fragment.
// ---------------------------------------------------------------------------

func (s *Server) handlePendingFragment(w http.ResponseWriter, _ *http.Request) {
	pending := s.deps.Remediator.PendingConfirmations()
	type pendingView struct {
		Source string
		Action string
	}
	views := make([]pendingView, 0, len(pending))
	for _, p := range pending {
		views = append(views, pendingView{Source: p.Source, Action: string(p.SuggestedAction)})
	}
	s.render(w, "pending.html", map[string]any{"Items": views})
}

// ---------------------------------------------------------------------------
// Blocklist fragment.
// ---------------------------------------------------------------------------

func (s *Server) handleBlocklistFragment(w http.ResponseWriter, r *http.Request) {
	irs, err := s.deps.Injector.Snapshot(r.Context(), blocklistMap)
	if err != nil {
		// The map may not exist if the network subsystem is disabled; treat
		// that as an empty blocklist rather than an error in the UI.
		s.render(w, "blocklist.html", map[string]any{"Items": []string{}, "Err": ""})
		return
	}
	ips := make([]string, 0, len(irs))
	for _, ir := range irs {
		if ip, ok := decodeBlocklistKey(ir.Key); ok {
			ips = append(ips, ip)
		}
	}
	sort.Strings(ips)
	s.render(w, "blocklist.html", map[string]any{"Items": ips})
}

// decodeBlocklistKey turns a 4-byte network-byte-order IPv4 key into a string.
func decodeBlocklistKey(key []byte) (string, bool) {
	if len(key) != 4 {
		return "", false
	}
	return netip.AddrFrom4([4]byte{key[0], key[1], key[2], key[3]}).String(), true
}

// encodeBlocklistKey turns a textual IPv4 into the 4-byte NBO key the
// remediator writes. Mirrors executeAction(ActionBlockSource) in the manager.
func encodeBlocklistKey(ip string) ([]byte, bool) {
	addr, err := netip.ParseAddr(strings.TrimSpace(ip))
	if err != nil || !addr.Is4() {
		return nil, false
	}
	b := addr.As4()
	return b[:], true
}

// ---------------------------------------------------------------------------
// Controls.
// ---------------------------------------------------------------------------

func (s *Server) handleForceSync(w http.ResponseWriter, r *http.Request) {
	report, err := s.deps.Reconciler.ForceSync(r.Context())
	if err != nil {
		s.toast(w, "error", "force-sync failed: "+err.Error())
		return
	}
	s.toast(w, "ok", "reconciled: "+report.Summary())
}

func (s *Server) handleToggleDryRun(w http.ResponseWriter, r *http.Request) {
	if s.deps.DryRun == nil {
		s.toast(w, "error", "dry-run toggle is not available")
		return
	}
	enabled := r.FormValue("enabled") == "true"
	s.deps.DryRun.SetDryRun(enabled)
	state := "OFF"
	if enabled {
		state = "ON"
	}
	s.toast(w, "ok", "global dry-run is now "+state)
}

func (s *Server) handleUnblock(w http.ResponseWriter, r *http.Request) {
	ip := r.FormValue("ip")
	key, ok := encodeBlocklistKey(ip)
	if !ok {
		s.toast(w, "error", "invalid IPv4 address: "+ip)
		return
	}
	if err := s.deps.Injector.Delete(r.Context(), blocklistMap, [][]byte{key}); err != nil {
		s.toast(w, "error", "unblock failed: "+err.Error())
		return
	}
	s.toast(w, "ok", "unblocked "+ip)
}

func (s *Server) handleConfirm(w http.ResponseWriter, r *http.Request) {
	source := r.FormValue("source")
	action := manager.RemediationAction(r.FormValue("action"))
	res, err := s.deps.Remediator.Confirm(r.Context(), source, action)
	if err != nil {
		s.toast(w, "error", "confirm failed: "+err.Error())
		return
	}
	if res != nil && res.Error != nil {
		s.toast(w, "error", "action errored: "+res.Error.Error())
		return
	}
	s.toast(w, "ok", fmt.Sprintf("confirmed %s on %s", action, source))
}

func (s *Server) handleReject(w http.ResponseWriter, r *http.Request) {
	source := r.FormValue("source")
	action := manager.RemediationAction(r.FormValue("action"))
	if err := s.deps.Remediator.Reject(r.Context(), source, action); err != nil {
		s.toast(w, "error", "reject failed: "+err.Error())
		return
	}
	s.toast(w, "ok", fmt.Sprintf("rejected %s on %s", action, source))
}

// toast renders a small status banner fragment that htmx swaps into #toast.
func (s *Server) toast(w http.ResponseWriter, kind, msg string) {
	s.render(w, "toast.html", map[string]any{"Kind": kind, "Msg": msg})
}

// ---------------------------------------------------------------------------
// Template helpers.
// ---------------------------------------------------------------------------

func templateFuncs() map[string]any {
	return map[string]any{
		"join": strings.Join,
	}
}

// compactDuration renders a duration as e.g. "3h12m" or "45s".
func compactDuration(d time.Duration) string {
	d = d.Round(time.Second)
	if d < time.Minute {
		return fmt.Sprintf("%ds", int(d.Seconds()))
	}
	if d < time.Hour {
		return fmt.Sprintf("%dm%ds", int(d.Minutes()), int(d.Seconds())%60)
	}
	return fmt.Sprintf("%dh%dm", int(d.Hours()), int(d.Minutes())%60)
}
