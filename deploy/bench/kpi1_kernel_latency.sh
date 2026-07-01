#!/usr/bin/env bash
# KPI-1: Kernel-içi müdahale yolu gecikmesi (ns/paket).
#
# Yöntem: kernel.bpf_stats_enabled=1 ile her eBPF programının run_cnt ve
# run_time_ns sayaçları okunur. Bu kernel-tarafı CPU-zaman sayaçları olduğundan
# wall-clock zamanlama gürültüsünden (özellikle WSL2'de) bağımsızdır.
#
# Önemli: tail-call ile çağrılan aşamalar bu çekirdekte ayrı run_cnt almaz;
# tüm zincirin süresi GİRİŞ programına (xdp_root) yazılır. Bu yüzden hat
# maliyeti "drop kuralı (2 aşama)" ile "audit kuralı (5 aşama)" karşılaştırarak
# ayrıştırılır.
#
# Önkoşul: daemon veth-host üzerinde çalışıyor, netns kurulu, sudo şifresi $PW.
# Kullanım: PW=1234 RULES=/tmp/sentinel-kpi-rules bash kpi1_kernel_latency.sh
set -u
PW="${PW:-1234}"
NS="${NS:-sentinel-test}"
TARGET="${TARGET:-10.99.0.1}"
DUR="${DUR:-3}"
sudo() { command sudo -S "$@" <<<"$PW" 2>/dev/null; }

snap() { # xdp_root run_cnt + run_time_ns
  sudo bpftool -j prog | python3 -c "
import sys,json
for p in json.load(sys.stdin):
  if p.get('type')=='xdp' and p['name']=='xdp_root':
    print(p.get('run_cnt',0), p.get('run_time_ns',0))"
}

measure() { # $1=etiket
  read c0 t0 < <(snap)
  sudo ip netns exec "$NS" bash -c "timeout $DUR hping3 -S -p 8000 --flood $TARGET >/dev/null 2>&1; true"
  sleep 0.3
  read c1 t1 < <(snap)
  local dc=$((c1-c0)) dt=$((t1-t0))
  python3 -c "print(f'  {\"$1\":<16} Δpkt={$dc:<9} ns/paket(tüm-hat)={$dt/$dc if $dc else 0:.1f}')"
}

sudo sysctl -w kernel.bpf_stats_enabled=1 >/dev/null
echo "KPI-1 ölçümü (ortalama N=$DUR sn flood):"
measure "tam-hat"        # mevcut kurala göre (audit ise 5 aşama)
echo "Not: drop kuralı uygulanmış durumdayken bu betiği tekrar çalıştırın;"
echo "     drop yolu (root+blocklist) ile audit yolu farkı aşama maliyetini verir."
