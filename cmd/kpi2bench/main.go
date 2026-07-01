// Command kpi2bench measures KPI-2: the latency of delivering a kernel-emitted
// event to user space via the BPF RING BUFFER (our integrated path) versus the
// older PERF EVENT BUFFER — the standard user-space event-delivery mechanism
// that prior tools (Falco/Tracee era) used as their remediation chain.
//
// Both paths emit the SAME 8-byte payload: bpf_ktime_get_ns() captured inside a
// trivial BPF program triggered deterministically via BPF_PROG_TEST_RUN. User
// space reads each record and computes (CLOCK_MONOTONIC_now - emit_ktime). Both
// clocks are CLOCK_MONOTONIC, so the subtraction is exact.
//
// Run: sudo go run ./cmd/kpi2bench   (needs CAP_BPF / root)
package main

import (
	"fmt"
	"os"
	"sort"
	"time"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/asm"
	"github.com/cilium/ebpf/perf"
	"github.com/cilium/ebpf/ringbuf"
	"golang.org/x/sys/unix"
)

const iters = 5000

func nowMono() uint64 {
	var ts unix.Timespec
	_ = unix.ClockGettime(unix.CLOCK_MONOTONIC, &ts)
	return uint64(ts.Sec)*1e9 + uint64(ts.Nsec)
}

func stats(xs []float64) (mean, med, p90 float64) {
	sort.Float64s(xs)
	var sum float64
	for _, v := range xs {
		sum += v
	}
	mean = sum / float64(len(xs))
	med = xs[len(xs)/2]
	p90 = xs[int(float64(len(xs))*0.9)]
	return
}

func main() {
	// --- ring buffer path ---
	rb, err := ebpf.NewMap(&ebpf.MapSpec{Type: ebpf.RingBuf, MaxEntries: 1 << 20})
	must("ringbuf map", err)
	defer rb.Close()
	rbProg, err := ebpf.NewProgram(&ebpf.ProgramSpec{
		Type:    ebpf.SocketFilter,
		License: "GPL",
		Instructions: asm.Instructions{
			asm.FnKtimeGetNs.Call(),
			asm.StoreMem(asm.RFP, -8, asm.R0, asm.DWord),
			asm.LoadMapPtr(asm.R1, rb.FD()),
			asm.Mov.Reg(asm.R2, asm.RFP),
			asm.Add.Imm(asm.R2, -8),
			asm.Mov.Imm(asm.R3, 8),
			asm.Mov.Imm(asm.R4, 0),
			asm.FnRingbufOutput.Call(),
			asm.Mov.Imm(asm.R0, 0),
			asm.Return(),
		},
	})
	must("ringbuf prog", err)
	defer rbProg.Close()
	rbRd, err := ringbuf.NewReader(rb)
	must("ringbuf reader", err)
	defer rbRd.Close()

	// --- perf buffer path ---
	pf, err := ebpf.NewMap(&ebpf.MapSpec{Type: ebpf.PerfEventArray})
	must("perf map", err)
	defer pf.Close()
	const curCPU = 0xffffffff // BPF_F_CURRENT_CPU
	pfProg, err := ebpf.NewProgram(&ebpf.ProgramSpec{
		Type:    ebpf.SocketFilter,
		License: "GPL",
		Instructions: asm.Instructions{
			asm.Mov.Reg(asm.R6, asm.R1), // save ctx
			asm.FnKtimeGetNs.Call(),
			asm.StoreMem(asm.RFP, -8, asm.R0, asm.DWord),
			asm.Mov.Reg(asm.R1, asm.R6), // ctx
			asm.LoadMapPtr(asm.R2, pf.FD()),
			asm.LoadImm(asm.R3, curCPU, asm.DWord), // flags = CURRENT_CPU
			asm.Mov.Reg(asm.R4, asm.RFP),
			asm.Add.Imm(asm.R4, -8),
			asm.Mov.Imm(asm.R5, 8),
			asm.FnPerfEventOutput.Call(),
			asm.Mov.Imm(asm.R0, 0),
			asm.Return(),
		},
	})
	must("perf prog", err)
	defer pfProg.Close()
	pfRd, err := perf.NewReader(pf, os.Getpagesize())
	must("perf reader", err)
	defer pfRd.Close()

	pkt := make([]byte, 64)
	runOpts := func() *ebpf.RunOptions { return &ebpf.RunOptions{Data: pkt} }

	measure := func(prog *ebpf.Program, read func() ([]byte, error)) []float64 {
		out := make([]float64, 0, iters)
		for i := 0; i < iters; i++ {
			if _, err := prog.Run(runOpts()); err != nil {
				continue
			}
			sample, err := read()
			if err != nil || len(sample) < 8 {
				continue
			}
			emit := uint64(sample[0]) | uint64(sample[1])<<8 | uint64(sample[2])<<16 |
				uint64(sample[3])<<24 | uint64(sample[4])<<32 | uint64(sample[5])<<40 |
				uint64(sample[6])<<48 | uint64(sample[7])<<56
			d := float64(nowMono()-emit) / 1000.0 // µs
			if d >= 0 && d < 1e6 {
				out = append(out, d)
			}
		}
		return out
	}

	// warm-up
	_ = measure(rbProg, func() ([]byte, error) { r, e := rbRd.Read(); return r.RawSample, e })
	time.Sleep(50 * time.Millisecond)

	rbLat := measure(rbProg, func() ([]byte, error) { r, e := rbRd.Read(); return r.RawSample, e })
	pfLat := measure(pfProg, func() ([]byte, error) { r, e := pfRd.Read(); return r.RawSample, e })

	rbM, rbMed, rbP90 := stats(rbLat)
	pfM, pfMed, pfP90 := stats(pfLat)
	fmt.Printf("KPI-2: kullanıcı-uzayı olay teslim gecikmesi (N=%d, µs)\n", iters)
	fmt.Printf("%-16s %10s %10s %10s\n", "mekanizma", "ortalama", "medyan", "p90")
	fmt.Printf("%-16s %10.3f %10.3f %10.3f\n", "Ring Buffer", rbM, rbMed, rbP90)
	fmt.Printf("%-16s %10.3f %10.3f %10.3f\n", "Perf Buffer", pfM, pfMed, pfP90)
	impr := (pfMed - rbMed) / pfMed * 100
	fmt.Printf("\nRing buffer medyan gecikmesi, perf buffer'a göre %%%.1f daha düşük (hedef: >= %%5)\n", impr)
}

func must(what string, err error) {
	if err != nil {
		fmt.Printf("FATAL %s: %v\n", what, err)
		os.Exit(1)
	}
}
