#!/usr/bin/env bash
# Runs every available checker on one generated tree and compares the answers.
#
#   tools/compare.sh TREE_DIR WORK_DIR
#
# TREE_DIR is what "so forge" or "so damage" wrote (cache/, tals/, expected-vrps.csv).
# The reference checkers come from a pqc-rpki-lab checkout built with its own
# bootstrap targets; point LAB at it. Checkers that are not built are skipped.
# rpki-client refuses to run as root without its own user, so run this as an
# ordinary user.
set -uo pipefail
tree=$(cd "$1" && pwd); work=$2
here=$(cd "$(dirname "$0")/.." && pwd)
LAB=${LAB:-$here/../pqc-rpki-lab}
B=$LAB/local/build
port=${PORT:-18873}
export LD_LIBRARY_PATH="$B/openssl-3.6.2-install/lib64:${LD_LIBRARY_PATH:-}"
export OPENSSL_CONF="$LAB/experiments/openssl-composite.cnf"
export PQC_COMPOSITE_PROVIDER_MODULE="$B/composite-provider/composite.so"
rm -rf "$work"; mkdir -p "$work"
tals=("$tree"/tals/*.tal)
args=("expected=$tree/expected-vrps.csv")
aargs=()
[ -f "$tree/expected-aspas.csv" ] && aargs+=("expected=$tree/expected-aspas.csv")

t0=$(date +%s.%N)
"$here/so" check $(printf -- '--tal %s ' "${tals[@]}") --cache "$tree/cache" --vrps "$work/second-opinion.csv" --aspas "$work/second-opinion-aspas.csv" \
  --report "$work/second-opinion.json" ${SO_ARGS:-} >/dev/null 2>"$work/second-opinion.err"
echo "second-opinion $(echo "$(date +%s.%N) - $t0" | bc)" >> "$work/seconds.txt"
args+=("second-opinion=$work/second-opinion.csv")
aargs+=("second-opinion=$work/second-opinion-aspas.csv")

run_rpki_client() { # name binary flags...
  local name=$1 bin=$2; shift 2
  [ -x "$bin" ] || return 0
  mkdir -p "$work/$name-out"
  if [ -n "${COPY_CACHE:-1}" ] && [ "${COPY_CACHE:-1}" = 1 ]; then cp -r "$tree/cache" "$work/$name-cache"; c="$work/$name-cache"; else c="$tree/cache"; fi
  local t0=$(date +%s.%N)
  /usr/bin/time -f "$name maxrss_kb %M" -a -o "$work/memory.txt" \
    "$bin" "$@" -n -d "$c" $(printf -- '-t %s ' "${tals[@]}") -c -j "$work/$name-out" >"$work/$name.log" 2>&1
  echo "$name $(echo "$(date +%s.%N) - $t0" | bc)" >> "$work/seconds.txt"
  [ -f "$work/$name-out/csv" ] && cp "$work/$name-out/csv" "$work/$name.csv" || echo "ASN,IP Prefix,Max Length" > "$work/$name.csv"
  args+=("$name=$work/$name.csv")
  # rpki-client lists ASPAs in its JSON output; Routinator needs a build feature for them, so it is left out.
  if [ -f "$work/$name-out/json" ] && command -v python3 >/dev/null; then
    python3 - "$work/$name-out/json" > "$work/$name-aspas.csv" <<'PY'
import json, sys
print("Customer ASN,Providers")
for a in json.load(open(sys.argv[1])).get("aspas", []):
    print("AS%d,%s" % (a["customer_asid"], " ".join("AS%d" % p for p in sorted(a["providers"]))))
PY
    aargs+=("$name=$work/$name-aspas.csv")
  fi
}
run_rpki_client rpki-client-experimental "$B/rpki-client-composite/src/rpki-client" -x
[ -n "${WITH_UNMODIFIED:-}" ] && run_rpki_client rpki-client-unmodified "$B/rpki-client-baseline/src/rpki-client"

rout="$LAB/local/upstream/routinator/target/${ROUTINATOR_PROFILE:-debug}/routinator"
if [ -x "$rout" ]; then
  mkdir -p "$work/routinator/cache" "$work/routinator/tals"
  cp "${tals[@]}" "$work/routinator/tals/"
  cat > "$work/routinator/rsyncd.conf" <<EOF
use chroot = false
read only = true
max connections = 0
[repo]
path = $tree/cache/rpki.test.invalid/repo
[ta]
path = $tree/cache/rpki.test.invalid/ta
EOF
  cat > "$work/routinator/rsync-wrapper" <<EOF
#!/usr/bin/env bash
args=()
for a in "\$@"; do args+=("\${a/rsync:\/\/rpki.test.invalid\//rsync://127.0.0.1:$port/}"); done
exec /usr/bin/rsync "\${args[@]}"
EOF
  chmod +x "$work/routinator/rsync-wrapper"
  : > "$work/routinator/routinator.conf"
  printf 'repository-dir = "%s"\nno-rir-tals = true\n' "$work/routinator/cache" > "$work/routinator/routinator.conf"
  /usr/bin/rsync --daemon --no-detach --port=$port --config="$work/routinator/rsyncd.conf" >"$work/routinator/rsyncd.log" 2>&1 &
  rsyncd=$!
  for i in $(seq 50); do (exec 3<>/dev/tcp/127.0.0.1/$port) 2>/dev/null && break; sleep 0.1; done
  t0=$(date +%s.%N)
  PQC_RPKI_EXPERIMENTAL=1 /usr/bin/time -f "routinator-experimental maxrss_kb %M" -a -o "$work/memory.txt" \
    "$rout" --config "$work/routinator/routinator.conf" -vv --repository-dir "$work/routinator/cache" --no-rir-tals \
    --extra-tals-dir "$work/routinator/tals" --disable-rrdp --allow-dubious-hosts --log-repository-issues \
    --rsync-command "$work/routinator/rsync-wrapper" ${ROUTINATOR_ARGS:-} vrps --complete --format csv --output "$work/routinator-experimental.csv" \
    >"$work/routinator-experimental.log" 2>&1
  echo "routinator-experimental(with local rsync fetch) $(echo "$(date +%s.%N) - $t0" | bc)" >> "$work/seconds.txt"
  kill $rsyncd 2>/dev/null; wait $rsyncd 2>/dev/null
  [ -f "$work/routinator-experimental.csv" ] || echo "ASN,IP Prefix,Max Length" > "$work/routinator-experimental.csv"
  args+=("routinator-experimental=$work/routinator-experimental.csv")
fi

"$here/so" diff "${args[@]}" 2>/dev/null > "$work/diff.json"
status=$?
"$here/so" diff "${aargs[@]}" --aspas 2>/dev/null > "$work/diff-aspas.json" || status=3
cat "$work/diff.json"
exit $status
