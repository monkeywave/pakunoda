#!/bin/bash
# Candidate run of the 11-image regime subset + forced run, then ISF bytes + metadata gates vs 46dcf1e.
set -u
cd "/Users/danielbaier/research/projects/github/issues/2024 fritap issues/2026_success/pakunoda"
G=experiments/ground_truth; C=$G/isf_cache.candidate; F=$G/forced.candidate
rm -rf $C $F; mkdir -p $C $F; printf '*\n' > $C/.gitignore; printf '*\n' > $F/.gitignore
IDS="memory_vmem centos7_dump_mem victoria_v8_memdump_raw mem_raw_windows S2_kallsyms_all_n S2_kallsyms_n buildroot-2020.02_4.19.91-i386-pae debian-12_6.1.0-28-arm64 debian32-memdump3 ubuntu-22.04-x86_5.15.0-173-generic ubuntu-24.04-arm64_6.8.0-106-generic"
ONLY=""; for i in $IDS; do ONLY="$ONLY --only $i"; done
env/bin/python experiments/ground_truth_harness.py --force-extract --no-hash --cache-dir $C --output $C/harness_results.json --acquired-root "$PWD/experiments/dumps/baseline_subset_46dcf1e" $ONLY > $C/harness.log 2>&1
ID=ubuntu-22.04-x86_5.15.0-173-generic
env/bin/pakunoda extract experiments/dumps/baseline_subset_46dcf1e/${ID}_lime.lime --json --force-recovery proc-net,synthesis -o $F/$ID.isf.json > $F/$ID.stdout.json 2> $F/$ID.stderr.log; echo "{\"exit_code\": $?}" > $F/$ID.run.json
echo "== ISF bytes gate (subset)"; env/bin/python experiments/isf_bytes_gate.py $G/isf_cache.baseline_46dcf1e $C --json $C/gate.json | tail -15; echo "exit=${PIPESTATUS[0]}"
echo "== ISF bytes gate (forced)"; env/bin/python experiments/isf_bytes_gate.py $G/forced.baseline_46dcf1e $F | tail -5
echo "== metadata gate (subset)"; env/bin/python experiments/metadata_gate.py $G/isf_cache.baseline_46dcf1e $C; echo "exit=$?"
echo "== metadata gate (forced)"; env/bin/python experiments/metadata_gate.py $G/forced.baseline_46dcf1e $F; echo "exit=$?"
