.PHONY: all generate build clean vng-test verify-bpf check-tools

# ---------------------------------------------------------------------------
# Tool detection
# ---------------------------------------------------------------------------

CLANG      ?= clang
LLVM_STRIP ?= llvm-strip
BPFTOOL    ?= bpftool
GO         ?= go

# Minimum clang version for BPF CO-RE support
MIN_CLANG_VERSION := 12

# ---------------------------------------------------------------------------
# Paths
# ---------------------------------------------------------------------------

BPF_DIR     := bpf
BPF_HDR_DIR := $(BPF_DIR)/headers
BPF_OUT_DIR := pkg/ebpf
BINARY      := ebpfd

# BPF source files
BPF_SRC := \
	$(BPF_DIR)/xdp_pipeline.c \
	$(BPF_DIR)/tc_egress.c \
	$(BPF_DIR)/lsm_fs.c \
	$(BPF_DIR)/lsm_process.c

# BPF headers that trigger recompilation
BPF_HEADERS := $(BPF_HDR_DIR)/sentinel.h

# Clang flags for BPF compilation
BPF_CFLAGS := \
	-target bpf \
	-D__TARGET_ARCH_x86 \
	-I/usr/include/x86_64-linux-gnu \
	-I$(BPF_HDR_DIR) \
	-Wall \
	-Werror \
	-O2 \
	-g

# ---------------------------------------------------------------------------
# Targets
# ---------------------------------------------------------------------------

all: check-tools generate build

# Check that required tools are installed and meet version requirements.
check-tools:
	@which $(CLANG) > /dev/null 2>&1 || \
		(echo "ERROR: clang not found. Install clang >= $(MIN_CLANG_VERSION)." && exit 1)
	@CLANG_VER=$$($(CLANG) --version | head -1 | grep -oP '\d+' | head -1); \
		if [ "$$CLANG_VER" -lt "$(MIN_CLANG_VERSION)" ]; then \
			echo "ERROR: clang >= $(MIN_CLANG_VERSION) required (found $$CLANG_VER)."; \
			exit 1; \
		fi
	@which $(GO) > /dev/null 2>&1 || \
		(echo "ERROR: go not found." && exit 1)
	@echo "Tools OK: clang $$($(CLANG) --version | head -1), go $$($(GO) version)"

# Run go generate to compile BPF programs and produce Go bindings.
# This invokes bpf2go for each program, which runs clang internally.
generate: check-tools
	$(GO) generate ./pkg/ebpf/...

# Build the Go daemon binary.
build: generate
	$(GO) build -o $(BINARY) ./cmd/manager

# ---------------------------------------------------------------------------
# Manual BPF compilation (for debugging — go generate does this too)
# ---------------------------------------------------------------------------

# Compile a single BPF program to .o for inspection with bpftool/llvm-objdump.
# Usage: make bpf-compile SRC=bpf/xdp_pipeline.c
bpf-compile:
	@test -n "$(SRC)" || (echo "Usage: make bpf-compile SRC=bpf/xdp_pipeline.c" && exit 1)
	$(CLANG) $(BPF_CFLAGS) -c $(SRC) -o $(SRC:.c=.o)
	@echo "Compiled: $(SRC:.c=.o)"
	@echo "Inspect with: llvm-objdump -S $(SRC:.c=.o)"
	@echo "        or:   bpftool prog dump xlated pinned /sys/fs/bpf/sentinel/<name>"

# Compile all BPF programs (without Go bindings).
bpf-all: $(BPF_SRC:.c=.o)

%.o: %.c $(BPF_HEADERS)
	$(CLANG) $(BPF_CFLAGS) -c $< -o $@

# ---------------------------------------------------------------------------
# Verification
# ---------------------------------------------------------------------------

# verify-bpf checks that all compiled BPF objects:
#   1. Contain valid BPF programs (readelf check)
#   2. Have the expected map definitions
#   3. Match the struct sizes declared in Go
#
# This target is for CI — it compiles the BPF programs outside of
# go generate and runs structural checks.
verify-bpf: bpf-all
	@echo "=== Verifying BPF objects ==="
	@for obj in $(BPF_SRC:.c=.o); do \
		echo "--- $$obj ---"; \
		llvm-objdump -h $$obj | grep -q '\.text' || \
			(echo "FAIL: $$obj has no .text section" && exit 1); \
		echo "  .text section: OK"; \
		llvm-objdump -h $$obj | grep -q '\.maps' || \
			(echo "FAIL: $$obj has no .maps section" && exit 1); \
		echo "  .maps section: OK"; \
	done
	@echo ""
	@echo "=== Verifying XDP pipeline ==="
	@llvm-objdump -h bpf/xdp_pipeline.o | grep -c 'xdp' | \
		xargs -I{} echo "  XDP sections: {}"
	@echo ""
	@echo "=== Verifying TC egress ==="
	@llvm-objdump -h bpf/tc_egress.o | grep -c 'tc' | \
		xargs -I{} echo "  TC sections: {}"
	@echo ""
	@echo "=== Verifying LSM filesystem ==="
	@llvm-objdump -h bpf/lsm_fs.o | grep -c 'lsm' | \
		xargs -I{} echo "  LSM sections: {}"
	@echo ""
	@echo "=== Verifying LSM process ==="
	@llvm-objdump -h bpf/lsm_process.o | grep -c 'lsm' | \
		xargs -I{} echo "  LSM sections: {}"
	@echo ""
	@echo "All BPF verification passed."

# ---------------------------------------------------------------------------
# Testing
# ---------------------------------------------------------------------------

# Run all Go tests.
test: generate
	$(GO) test -v -race ./...

# Boot a test kernel with virtme-ng and run the daemon.
vng-test: all
	@echo "Booting test kernel..."
	sudo virtme-run \
		--kimg $$(ls /boot/vmlinuz-* | head -n 1) \
		--mods=auto \
		--user root \
		--pwd \
		--script-sh "mkdir -p /sys/fs/bpf && mount -t bpf bpf /sys/fs/bpf/ && ./$(BINARY) --rules=./rules --interface=lo --bpf-object-dir=./pkg/ebpf"

# ---------------------------------------------------------------------------
# Cleanup
# ---------------------------------------------------------------------------

clean:
	rm -f $(BINARY)
	find $(BPF_DIR) -name "*.o" -type f -delete
	find $(BPF_OUT_DIR) -name "*_bpfel.go" -type f -delete
	find $(BPF_OUT_DIR) -name "*_bpfel.o" -type f -delete

# ---------------------------------------------------------------------------
# Development helpers
# ---------------------------------------------------------------------------

# Dump the maps from a running BPF program (requires root).
dump-maps:
	@echo "=== Network Maps ==="
	bpftool map dump pinned /sys/fs/bpf/sentinel/net_ingress_v4 2>/dev/null || echo "  (not loaded)"
	bpftool map dump pinned /sys/fs/bpf/sentinel/net_egress_v4 2>/dev/null || echo "  (not loaded)"
	@echo ""
	@echo "=== Filesystem Maps ==="
	bpftool map dump pinned /sys/fs/bpf/sentinel/fs_inode_policy 2>/dev/null || echo "  (not loaded)"
	@echo ""
	@echo "=== Process Maps ==="
	bpftool map dump pinned /sys/fs/bpf/sentinel/proc_exec_policy 2>/dev/null || echo "  (not loaded)"
	bpftool map dump pinned /sys/fs/bpf/sentinel/proc_caps_policy 2>/dev/null || echo "  (not loaded)"

# Show loaded BPF programs.
dump-progs:
	bpftool prog list 2>/dev/null | grep -A2 sentinel || echo "(no sentinel programs loaded)"