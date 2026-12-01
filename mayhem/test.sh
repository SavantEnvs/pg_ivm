#!/usr/bin/env bash
# mayhem/test.sh — run pg_ivm's own regression suite (REGRESS in upstream's Makefile: sql/*.sql
# diffed against expected/*.out by PostgreSQL's pg_regress) against a temporary PostgreSQL 18
# instance that loads the normally-built pg_ivm from mayhem/out/ext-test (built by build.sh).
# Each regression test is a golden-output diff, so a neutered server or module fails it.
set -uo pipefail
[ -n "${SOURCE_DATE_EPOCH:-}" ] || unset SOURCE_DATE_EPOCH
: "${SRC:=/mayhem}"
: "${PG_CONFIG:=/opt/toolchains/deps/postgresql-18.7/bin/pg_config}"
cd "$SRC"

emit_ctrf() {
  local tool="$1" passed="$2" failed="$3" skipped="${4:-0}" pending="${5:-0}" other="${6:-0}"
  local tests=$(( passed + failed + skipped + pending + other ))
  cat > "${CTRF_REPORT:-$SRC/ctrf-report.json}" <<JSON
{
  "results": {
    "tool": { "name": "$tool" },
    "summary": {
      "tests": $tests,
      "passed": $passed,
      "failed": $failed,
      "pending": $pending,
      "skipped": $skipped,
      "other": $other
    }
  }
}
JSON
  printf 'CTRF {"results":{"tool":{"name":"%s"},"summary":{"tests":%d,"passed":%d,"failed":%d,"pending":%d,"skipped":%d,"other":%d}}}\n' \
    "$tool" "$tests" "$passed" "$failed" "$pending" "$skipped" "$other"
  [ "$failed" -eq 0 ]
}

EXT="$SRC/mayhem/out/ext-test"
PGBIN="$("$PG_CONFIG" --bindir)"
REGRESS_BIN="$("$PG_CONFIG" --pkglibdir)/pgxs/src/test/regress/pg_regress"
TESTS=(pg_ivm create_immv refresh_immv outer_join)   # REGRESS in upstream's Makefile
if [ ! -f "$EXT/lib/pg_ivm.so" ] || [ ! -x "$REGRESS_BIN" ]; then
  echo "test.sh: $EXT/lib/pg_ivm.so or pg_regress missing — run mayhem/build.sh first" >&2
  emit_ctrf pg_regress 0 "${#TESTS[@]}"; exit 1
fi

work="$(mktemp -d "${TMPDIR:-/tmp}/pgivm-regress.XXXXXX")"
trap 'rm -rf "$work"' EXIT
cat > "$work/extra.conf" <<CONF
extension_control_path = '$EXT/share:\$system'
dynamic_library_path = '$EXT/lib:\$libdir'
fsync = off
CONF

"$REGRESS_BIN" --temp-instance="$work/inst" --temp-config="$work/extra.conf" \
  --bindir="$PGBIN" --inputdir="$SRC" --outputdir="$work/out" \
  --dbname=contrib_regression "${TESTS[@]}" > "$work/log" 2>&1
cat "$work/log"
[ -f "$work/out/regression.diffs" ] && cat "$work/out/regression.diffs"

passed=0; failed=0
for t in "${TESTS[@]}"; do
  if grep -Eq "^ok [0-9]+ +[-+] $t( |$)" "$work/log"; then passed=$((passed + 1)); else failed=$((failed + 1)); fi
done
emit_ctrf pg_regress "$passed" "$failed"
