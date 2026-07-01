package ebpf

import (
	"path/filepath"

	"github.com/s6t6/ebpf-remediation/pkg/rules"
)

// ProgramSet groups all ProgramInfos that share an object file. The daemon
// loads each .o once; for multi-program objects (xdp_pipeline, lsm_*) the
// same Load call brings every program in the object into the kernel and
// pins their shared maps.
//
// Returning these grouped (instead of flattened) lets the caller decide
// whether to also register the secondary programs in PROG_ARRAY tail-call
// tables — a step beyond just "load + attach the entry point."
type ProgramSet struct {
	// Subsystem this set belongs to; matches the subsystem feature gate.
	Subsystem rules.Subsystem

	// Entry is the program that gets attached to the kernel hook.
	// Loading this also brings the rest of the .o into the kernel.
	Entry ProgramInfo

	// TailCallTargets are programs inside the same .o that should be
	// loaded but attached only via PROG_ARRAY (xdp_blocklist, xdp_rate_limiter).
	// Empty for objects that don't use tail calls.
	TailCallTargets []ProgramInfo

	// SecondaryHooks are LSM/tracepoint programs in the same .o that need
	// their own Attach call (different hook function name).
	SecondaryHooks []ProgramInfo
}

// DefaultPrograms returns the ProgramSets the daemon should load for the
// given enabled subsystems. Subsystems that aren't in `enabled` produce no
// entries.
//
// `iface` is the network interface for XDP/TC attach; LSM hooks ignore it.
// `objectDir` is the directory containing the compiled .o files; ProgramInfo.ObjectPath
// is recorded as a basename so the ProgramManager joins it with its own
// configured ObjectDir.
func DefaultPrograms(enabled []rules.Subsystem, iface, pinPrefix string) []ProgramSet {
	have := make(map[rules.Subsystem]bool, len(enabled))
	for _, s := range enabled {
		have[s] = true
	}

	var out []ProgramSet

	if have[rules.SubsystemNetwork] {
		// XDP ingress pipeline. xdp_root is the entry; the other two are
		// tail-call targets registered in the xdp_progs PROG_ARRAY.
		out = append(out, ProgramSet{
			Subsystem: rules.SubsystemNetwork,
			Entry: ProgramInfo{
				Name:          "xdp_root",
				ObjectPath:    "xdp_bpfel.o",
				Hook:          HookXDP,
				AttachTo:      iface,
				PinnedPath:    filepath.Join(pinPrefix, "xdp_root"),
				TailCallIndex: -1,
				Subsystem:     rules.SubsystemNetwork,
			},
			TailCallTargets: []ProgramInfo{
				{Name: "xdp_blocklist", ObjectPath: "xdp_bpfel.o", Hook: HookXDP,
					AttachTo: iface, PinnedPath: filepath.Join(pinPrefix, "xdp_blocklist"),
					TailCallIndex: 1, Subsystem: rules.SubsystemNetwork},
				{Name: "xdp_rate_limiter", ObjectPath: "xdp_bpfel.o", Hook: HookXDP,
					AttachTo: iface, PinnedPath: filepath.Join(pinPrefix, "xdp_rate_limiter"),
					TailCallIndex: 2, Subsystem: rules.SubsystemNetwork},
				{Name: "xdp_portscan", ObjectPath: "xdp_bpfel.o", Hook: HookXDP,
					AttachTo: iface, PinnedPath: filepath.Join(pinPrefix, "xdp_portscan"),
					TailCallIndex: 3, Subsystem: rules.SubsystemNetwork},
				{Name: "xdp_synflood", ObjectPath: "xdp_bpfel.o", Hook: HookXDP,
					AttachTo: iface, PinnedPath: filepath.Join(pinPrefix, "xdp_synflood"),
					TailCallIndex: 4, Subsystem: rules.SubsystemNetwork},
			},
		})

		// TC egress filter.
		out = append(out, ProgramSet{
			Subsystem: rules.SubsystemNetwork,
			Entry: ProgramInfo{
				Name:          "tc_egress",
				ObjectPath:    "tc_bpfel.o",
				Hook:          HookTCEgress,
				AttachTo:      iface,
				PinnedPath:    filepath.Join(pinPrefix, "tc_egress"),
				TailCallIndex: -1,
				Subsystem:     rules.SubsystemNetwork,
			},
		})
	}

	if have[rules.SubsystemFilesystem] {
		out = append(out, ProgramSet{
			Subsystem: rules.SubsystemFilesystem,
			Entry: ProgramInfo{
				Name:          "sentinel_file_open",
				ObjectPath:    "lsmfs_bpfel.o",
				Hook:          HookLSM,
				AttachTo:      "file_open",
				PinnedPath:    filepath.Join(pinPrefix, "sentinel_file_open"),
				TailCallIndex: -1,
				Subsystem:     rules.SubsystemFilesystem,
			},
			SecondaryHooks: []ProgramInfo{
				{Name: "sentinel_inode_setattr", ObjectPath: "lsmfs_bpfel.o",
					Hook: HookLSM, AttachTo: "inode_setattr",
					PinnedPath:    filepath.Join(pinPrefix, "sentinel_fs_inode_setattr"),
					TailCallIndex: -1, Subsystem: rules.SubsystemFilesystem},
			},
		})
	}

	if have[rules.SubsystemProcess] {
		out = append(out, ProgramSet{
			Subsystem: rules.SubsystemProcess,
			Entry: ProgramInfo{
				Name:          "sentinel_bprm_check",
				ObjectPath:    "lsmproc_bpfel.o",
				Hook:          HookLSM,
				AttachTo:      "bprm_check_security",
				PinnedPath:    filepath.Join(pinPrefix, "sentinel_bprm_check"),
				TailCallIndex: -1,
				Subsystem:     rules.SubsystemProcess,
			},
			SecondaryHooks: []ProgramInfo{
				{Name: "sentinel_capable", ObjectPath: "lsmproc_bpfel.o",
					Hook: HookLSM, AttachTo: "capable",
					PinnedPath:    filepath.Join(pinPrefix, "sentinel_capable"),
					TailCallIndex: -1, Subsystem: rules.SubsystemProcess},
				{Name: "sentinel_proc_setattr", ObjectPath: "lsmproc_bpfel.o",
					Hook: HookLSM, AttachTo: "inode_setattr",
					PinnedPath:    filepath.Join(pinPrefix, "sentinel_proc_setattr"),
					TailCallIndex: -1, Subsystem: rules.SubsystemProcess},
			},
		})
	}

	return out
}

// Flatten returns every ProgramInfo in the set as a flat slice.
// Entry comes first, then SecondaryHooks, then TailCallTargets — load order
// is irrelevant since cilium/ebpf loads all programs in a collection together,
// but attach order matters: entry programs must attach AFTER tail call
// targets exist in PROG_ARRAY.
func (s ProgramSet) Flatten() []ProgramInfo {
	out := make([]ProgramInfo, 0, 1+len(s.SecondaryHooks)+len(s.TailCallTargets))
	out = append(out, s.Entry)
	out = append(out, s.SecondaryHooks...)
	out = append(out, s.TailCallTargets...)
	return out
}
