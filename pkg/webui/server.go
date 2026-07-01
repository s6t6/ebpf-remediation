// Package webui serves the management dashboard for the sentinel daemon.
//
// It is a self-contained HTTP server: the single-page shell, stylesheet, and
// vendored htmx runtime are embedded into the binary via embed.FS, so the
// dashboard works with no external assets and no build step. The server reads
// live state from the daemon's in-process components (health aggregator,
// reconciler, remediator, event streamer, map injector) and renders HTML
// fragments that htmx swaps into the page on a timer. A small amount of
// vanilla JavaScript drives the Server-Sent Events live feed.
//
// Security posture: the dashboard exposes FULL control — it can edit YAML
// rule files, toggle global dry-run, force reconciliation, unblock IPs, and
// confirm/reject pending actions. It is therefore bound to loopback by
// default (see daemon.Config.WebUIAddr) and ships with no authentication of
// its own. Exposing it beyond loopback REQUIRES an authenticating reverse
// proxy in front of it.
package webui

import (
	"context"
	"embed"
	"errors"
	"html/template"
	"log/slog"
	"net/http"
	"time"

	"github.com/s6t6/ebpf-remediation/pkg/daemon"
	"github.com/s6t6/ebpf-remediation/pkg/ebpf"
	"github.com/s6t6/ebpf-remediation/pkg/manager"
	"github.com/s6t6/ebpf-remediation/pkg/rules"
)

//go:embed assets/*
var assetsFS embed.FS

// RuleValidator parses a rule file and returns the rules it defines or an
// error if the file is malformed. *compiler.YAMLParser satisfies this. The
// web UI uses it to reject invalid edits before they reach disk.
type RuleValidator interface {
	ParseFile(ctx context.Context, path string) ([]rules.Rule, error)
}

// DryRunController is the optional runtime dry-run toggle. *defaultRemediator
// in pkg/manager satisfies it. When nil, the dry-run control is read-only.
type DryRunController interface {
	SetDryRun(enabled bool)
	DryRunMode() bool
}

// Deps bundles the live daemon components the dashboard reads from and acts
// on. Health is a function (not the *daemon.Daemon) so webui doesn't depend
// on the daemon's full surface — only on the report type.
type Deps struct {
	// Health returns the current aggregate health report. Required.
	Health func() *daemon.HealthReport

	// Reconciler drives drift reporting and force-sync. Required.
	Reconciler manager.Reconciler

	// Remediator provides circuit-breaker state, recent results, and the
	// pending-confirmation queue. Required.
	Remediator manager.Remediator

	// Streamer is the source for the live event feed. Required.
	Streamer ebpf.EventStreamer

	// Injector reads and edits runtime state maps (the blocklist). Required.
	Injector ebpf.MapInjector

	// Validator validates rule files before they are saved. Required.
	Validator RuleValidator

	// DryRun is the optional runtime dry-run toggle. May be nil.
	DryRun DryRunController

	// RuleDir is the root rule directory whose files the editor manages.
	RuleDir string

	// Subsystems lists the enabled subsystems (drives the event feed and
	// per-subsystem UI). Required.
	Subsystems []rules.Subsystem
}

func (d Deps) validate() error {
	switch {
	case d.Health == nil:
		return errors.New("webui: Deps.Health is required")
	case d.Reconciler == nil:
		return errors.New("webui: Deps.Reconciler is required")
	case d.Remediator == nil:
		return errors.New("webui: Deps.Remediator is required")
	case d.Streamer == nil:
		return errors.New("webui: Deps.Streamer is required")
	case d.Injector == nil:
		return errors.New("webui: Deps.Injector is required")
	case d.Validator == nil:
		return errors.New("webui: Deps.Validator is required")
	case d.RuleDir == "":
		return errors.New("webui: Deps.RuleDir is required")
	}
	return nil
}

// Server is the dashboard HTTP server.
type Server struct {
	deps Deps
	tmpl *template.Template
	mux  *http.ServeMux
}

// NewServer builds a dashboard server from the given dependencies.
func NewServer(deps Deps) (*Server, error) {
	if err := deps.validate(); err != nil {
		return nil, err
	}

	tmpl, err := template.New("webui").Funcs(templateFuncs()).ParseFS(assetsFS, "assets/*.html")
	if err != nil {
		return nil, err
	}

	s := &Server{deps: deps, tmpl: tmpl}
	s.routes()
	return s, nil
}

// Handler exposes the router for testing and for embedding under a parent mux.
func (s *Server) Handler() http.Handler { return s.mux }

func (s *Server) routes() {
	mux := http.NewServeMux()

	// Static assets (htmx, css). Served straight from the embedded FS.
	mux.Handle("GET /assets/", http.FileServerFS(assetsFS))

	// Page shell.
	mux.HandleFunc("GET /{$}", s.handleIndex)

	// Read-only HTML fragments, polled by htmx.
	mux.HandleFunc("GET /fragments/status", s.handleStatusFragment)
	mux.HandleFunc("GET /fragments/drift", s.handleDriftFragment)
	mux.HandleFunc("GET /fragments/remediations", s.handleRemediationsFragment)
	mux.HandleFunc("GET /fragments/pending", s.handlePendingFragment)
	mux.HandleFunc("GET /fragments/blocklist", s.handleBlocklistFragment)
	mux.HandleFunc("GET /fragments/rules", s.handleRulesFragment)

	// Live event stream (Server-Sent Events).
	mux.HandleFunc("GET /events", s.handleEventStream)

	// Controls (state-changing). POST only.
	mux.HandleFunc("POST /control/force-sync", s.handleForceSync)
	mux.HandleFunc("POST /control/dry-run", s.handleToggleDryRun)
	mux.HandleFunc("POST /control/unblock", s.handleUnblock)
	mux.HandleFunc("POST /control/confirm", s.handleConfirm)
	mux.HandleFunc("POST /control/reject", s.handleReject)

	// Rule editor (structured form).
	mux.HandleFunc("GET /rules/form", s.handleRuleForm)
	mux.HandleFunc("GET /rules/close", s.handleRuleClose)
	mux.HandleFunc("POST /rules/save", s.handleSaveRuleFile)
	mux.HandleFunc("POST /rules/delete", s.handleDeleteRuleFile)

	s.mux = mux
}

// Serve runs the dashboard HTTP server on addr until ctx is cancelled.
// Returns nil on clean shutdown.
func (s *Server) Serve(ctx context.Context, addr string) error {
	srv := &http.Server{
		Addr:              addr,
		Handler:           s.mux,
		ReadHeaderTimeout: 5 * time.Second,
		// No WriteTimeout: the SSE handler holds a long-lived response.
	}

	errCh := make(chan error, 1)
	go func() { errCh <- srv.ListenAndServe() }()

	slog.Info("webui: dashboard listening", "addr", addr)

	select {
	case <-ctx.Done():
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = srv.Shutdown(shutdownCtx)
		return nil
	case err := <-errCh:
		if errors.Is(err, http.ErrServerClosed) {
			return nil
		}
		return err
	}
}
