. $HOME/.cargo/env; cd ~/pasu-src; export CARGO_TARGET_DIR=$HOME/pasu-target
run(){ out=$("$@" 2>&1); rc=$?; echo "rc=$rc passed=$(awk '/^test result:/{s+=$4} END{print s+0}' <<<"$out") :: ${*: -5}"; [ $rc = 0 ] || grep -E "^error|FAILED|panicked|assert|left|right|Error" -A6 <<<"$out" | cut -c1-900 | head -40; }
run cargo +nightly test -p pasu-cli --bin pasu
run cargo +nightly test -p pasu-egress --lib
cargo +nightly test -p pasu-cli --test run_e2e --no-run >/dev/null 2>&1
S="sudo env PATH=$PATH RUSTUP_HOME=$HOME/.rustup CARGO_HOME=$HOME/.cargo CARGO_TARGET_DIR=$CARGO_TARGET_DIR PASU_E2E_KERNEL=1"
run $S cargo +nightly test -p pasu-cli --test run_e2e -- --test-threads=1
run $S cargo +nightly test -p pasu-egress --test egress_e2e -- --test-threads=1
sudo chown -R $(id -u):$(id -g) $CARGO_TARGET_DIR
sudo grep -c . /tmp/pasu-run-e2e/events-kernel.jsonl; sudo grep '"pasu.ebpf"' /tmp/pasu-run-e2e/events-kernel.jsonl | python3 -c "
import sys,json
for l in sys.stdin:
    e=json.loads(l); print(e['kind'], e.get('quality'), (e.get('scope') or {}).get('cgroup'), e.get('process'), e.get('parent'), e.get('target'))" | head -24
for d in /sys/fs/cgroup/pasu-run-*; do sudo rmdir $d 2>/dev/null; done
