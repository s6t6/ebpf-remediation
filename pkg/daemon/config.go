package daemon

import (
	"fmt"
	"time"

	"github.com/s6t6/ebpf-remediation/pkg/manager"
)

// ---------------------------------------------------------------------------
// Config — top-level daemon configuration.
// ---------------------------------------------------------------------------

// Config is the complete daemon configuration. Loaded from a YAML or TOML
// config file at startup, NOT from the rule files (those are policy, not config).
type Config struct {
	// RuleDirectory is the root path containing YAML rule files.
	// Subdirectories: network/, filesystem/, process/
	RuleDirectory string `yaml:"rule_directory"`

	// BPFPinPath is the root directory for pinned eBPF objects.
	// Programs and maps are pinned under subdirectories here.
	// Default: "/sys/fs/bpf/sentinel"
	BPFPinPath string `yaml:"bpf_pin_path"`

	// BPFObjectDir is where compiled CO-RE .o files live.
	// Default: "/opt/sentinel/bpf"
	BPFObjectDir string `yaml:"bpf_object_dir"`

	// Interface is the network interface for XDP and TC attachment.
	// Example: "eth0"
	Interface string `yaml:"interface"`

	// Reconciler configures the reconciliation loop.
	Reconciler manager.ReconcileConfig `yaml:"reconciler"`

	// CircuitBreaker configures the remediation safeguards.
	CircuitBreaker manager.CircuitBreakerConfig `yaml:"circuit_breaker"`

	// MetricsAddr is the address for the Prometheus /metrics endpoint.
	// Default: "127.0.0.1:9090" (loopback-only — see Validate for rationale).
	// Set explicitly to "0.0.0.0:9090" or a specific external IP to expose
	// it to other hosts.
	MetricsAddr string `yaml:"metrics_addr"`

	// WebUIAddr is the listen address for the management web dashboard.
	// Default: "127.0.0.1:8080" (loopback-only). The dashboard exposes
	// full control — editing rules, toggling dry-run, unblocking IPs — so
	// it must NOT be bound to a public interface without an authenticating
	// reverse proxy in front of it. Set to "" (via WebUIEnabled=false) to
	// disable the dashboard entirely.
	WebUIAddr string `yaml:"webui_addr"`

	// WebUIEnabled controls whether the web dashboard is started at all.
	// Default: true. Set to false for headless deployments that rely
	// solely on Prometheus + the rule files.
	WebUIEnabled *bool `yaml:"webui_enabled"`

	// GRPCAddr is the address for the gRPC management API.
	// Default: ":50051"
	GRPCAddr string `yaml:"grpc_addr"`

	// GRPCTLSCert is the path to the TLS certificate for gRPC mTLS.
	// If empty, gRPC runs without TLS (NOT recommended for production).
	GRPCTLSCert string `yaml:"grpc_tls_cert"`

	// GRPCTLSKey is the path to the TLS private key.
	GRPCTLSKey string `yaml:"grpc_tls_key"`

	// GRPCTLSCACert is the CA cert for client certificate verification (mTLS).
	GRPCTLSCACert string `yaml:"grpc_tls_ca_cert"`

	// LogLevel controls daemon log verbosity: "debug", "info", "warn", "error".
	// Default: "info"
	LogLevel string `yaml:"log_level"`

	// ShutdownTimeout is how long to wait for graceful shutdown before
	// force-killing goroutines. Default: 10s.
	ShutdownTimeout time.Duration `yaml:"shutdown_timeout"`

	// RateWindow is the fixed window for the XDP per-prefix rate limiter.
	// BehaviorWindow is the window for the port-scan and SYN-flood detectors;
	// a longer window catches slow-and-low scans/floods. Both are seeded into
	// the kernel's sentinel_config map at startup. Default: 1s each.
	RateWindow     time.Duration `yaml:"rate_window"`
	BehaviorWindow time.Duration `yaml:"behavior_window"`

	// KeepPinsOnShutdown controls whether pinned programs survive daemon exit.
	// true:  programs stay pinned (crash recovery on next start)
	// false: programs are unpinned (clean uninstall)
	// Default: true
	KeepPinsOnShutdown bool `yaml:"keep_pins_on_shutdown"`
}

// Validate checks all fields and applies defaults.
func (c *Config) Validate() error {
	if c.RuleDirectory == "" {
		return fmt.Errorf("config: rule_directory is required")
	}
	if c.Interface == "" {
		return fmt.Errorf("config: interface is required (e.g., eth0)")
	}
	if c.BPFPinPath == "" {
		c.BPFPinPath = "/sys/fs/bpf/sentinel"
	}
	if c.BPFObjectDir == "" {
		c.BPFObjectDir = "/opt/sentinel/bpf"
	}
	if c.MetricsAddr == "" {
		// Default-bind to loopback only. Operators who want remote scrape
		// must opt in explicitly (e.g., "0.0.0.0:9090" or "10.0.0.5:9090").
		// Reason: previous default of ":9090" listened on all interfaces,
		// which meant any host reachable on the daemon's network could
		// scrape live circuit-breaker state and time their attacks against
		// it. Loopback default closes that vector.
		c.MetricsAddr = "127.0.0.1:9090"
	}
	if c.GRPCAddr == "" {
		c.GRPCAddr = ":50051"
	}
	if c.WebUIEnabled == nil {
		enabled := true
		c.WebUIEnabled = &enabled
	}
	if c.WebUIAddr == "" {
		// Loopback-only by default for the same reason as MetricsAddr, but
		// the stakes are higher: the dashboard can edit rules and toggle
		// enforcement. Operators who expose it must front it with auth.
		c.WebUIAddr = "127.0.0.1:8080"
	}
	if c.LogLevel == "" {
		c.LogLevel = "info"
	}
	if c.ShutdownTimeout <= 0 {
		c.ShutdownTimeout = 10 * time.Second
	}
	if c.RateWindow <= 0 {
		c.RateWindow = time.Second
	}
	if c.BehaviorWindow <= 0 {
		c.BehaviorWindow = time.Second
	}

	// Propagate rule directory into reconciler config
	c.Reconciler.RuleDirectory = c.RuleDirectory

	if err := c.Reconciler.Validate(); err != nil {
		return fmt.Errorf("config: %w", err)
	}
	if err := c.CircuitBreaker.Validate(); err != nil {
		return fmt.Errorf("config: %w", err)
	}

	return nil
}

// GRPCTLSEnabled returns true if all three TLS fields are populated.
func (c *Config) GRPCTLSEnabled() bool {
	return c.GRPCTLSCert != "" && c.GRPCTLSKey != "" && c.GRPCTLSCACert != ""
}

// WebUIIsEnabled reports whether the web dashboard should be started.
// Defaults to true when unset. Safe to call before Validate.
func (c *Config) WebUIIsEnabled() bool {
	return c.WebUIEnabled == nil || *c.WebUIEnabled
}
