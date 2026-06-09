package ebpf

// Generate Go bindings from compiled BPF objects.
//
// Each bpf2go invocation:
//   1. Compiles the .c file with clang targeting bpfel (little-endian)
//   2. Generates Go structs matching BPF map key/value types
//   3. Generates a loader function that embeds the .o in the Go binary
//
// The -target flag specifies the BPF target architecture:
//   bpfel = BPF little-endian (x86_64, arm64)
//   bpfeb = BPF big-endian (s390x) — not needed for our target platforms
//
// The -cc flag can override the compiler (default: clang).
// The -- separator passes flags to clang:
//   -I/usr/include/x86_64-linux-gnu  — platform headers for linux/types.h etc.
//   -I../../bpf/headers              — our sentinel.h
//   -D__TARGET_ARCH_x86              — required by bpf_tracing.h for LSM programs
//   -Wall -Werror                    — treat warnings as errors
//
// Naming convention:
//   bpf2go generates files named <prefix>_bpfel.go and <prefix>_bpfel.o
//   We use descriptive prefixes per program:
//     xdp     → xdp_bpfel.go, xdp_bpfel.o
//     tc      → tc_bpfel.go,  tc_bpfel.o
//     lsmfs   → lsmfs_bpfel.go, lsmfs_bpfel.o
//     lsmproc → lsmproc_bpfel.go, lsmproc_bpfel.o

//go:generate go run github.com/cilium/ebpf/cmd/bpf2go -target bpfel xdp ../../bpf/xdp_pipeline.c -- -I/usr/include/x86_64-linux-gnu -I../../bpf/headers -D__TARGET_ARCH_x86 -D__x86_64__ -D__LP64__ -mcpu=v3 -Wall -Werror
//go:generate go run github.com/cilium/ebpf/cmd/bpf2go -target bpfel tc ../../bpf/tc_egress.c -- -I/usr/include/x86_64-linux-gnu -I../../bpf/headers -D__TARGET_ARCH_x86 -D__x86_64__ -D__LP64__ -mcpu=v3 -Wall -Werror
//go:generate go run github.com/cilium/ebpf/cmd/bpf2go -target bpfel lsmfs ../../bpf/lsm_fs.c -- -I/usr/include/x86_64-linux-gnu -I../../bpf/headers -D__TARGET_ARCH_x86 -D__x86_64__ -D__LP64__ -mcpu=v3 -Wall -Werror
//go:generate go run github.com/cilium/ebpf/cmd/bpf2go -target bpfel lsmproc ../../bpf/lsm_process.c -- -I/usr/include/x86_64-linux-gnu -I../../bpf/headers -D__TARGET_ARCH_x86 -D__x86_64__ -D__LP64__ -mcpu=v3 -Wall -Werror
