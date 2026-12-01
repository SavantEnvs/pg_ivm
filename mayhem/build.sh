#!/usr/bin/env bash
# mayhem/build.sh — build pg_ivm twice (normal flags for the regression suite, sanitized + coverage
# for the fuzzers), a template data directory, and the in-process libFuzzer harnesses.
# PostgreSQL 18 itself is prebuilt by mayhem/Dockerfile under /opt/toolchains/deps/postgresql-<ver>.
# Re-runnable and offline: everything comes from the checkout and the in-image deps.
set -euo pipefail
[ -n "${SOURCE_DATE_EPOCH:-}" ] || unset SOURCE_DATE_EPOCH
: "${SANITIZER_FLAGS=-fsanitize=address,undefined -fno-sanitize-recover=all -fno-omit-frame-pointer}"
: "${DEBUG_FLAGS:=-g -gdwarf-3}"
: "${CC:=clang}" ; : "${CXX:=clang++}" ; : "${LIB_FUZZING_ENGINE:=-fsanitize=fuzzer}"
: "${MAYHEM_JOBS:=$(nproc)}"
: "${COVERAGE_FLAGS=}"
: "${SRC:=/mayhem}"
: "${PG_CONFIG:=/opt/toolchains/deps/postgresql-18.7/bin/pg_config}"
export SANITIZER_FLAGS DEBUG_FLAGS CC CXX LIB_FUZZING_ENGINE MAYHEM_JOBS COVERAGE_FLAGS

cd "$SRC"
OUT="$SRC/mayhem/out"
PGBIN="$("$PG_CONFIG" --bindir)"
PGLIB="$("$PG_CONFIG" --libdir)"
PGINC="$("$PG_CONFIG" --includedir-server)"
mkdir -p "$OUT"

# install_ext <dest>: lay out pg_ivm as extension_control_path / dynamic_library_path expect it.
install_ext() {
  rm -rf "$1"; mkdir -p "$1/lib" "$1/share/extension"
  cp pg_ivm.so "$1/lib/"
  cp pg_ivm.control pg_ivm--*.sql "$1/share/extension/"
}

# 1) pg_ivm with upstream's NORMAL flags — the module the regression suite (test.sh) loads.
make PG_CONFIG="$PG_CONFIG" clean >/dev/null
make PG_CONFIG="$PG_CONFIG" -j"$MAYHEM_JOBS" ${COVERAGE_FLAGS:+COPT="$COVERAGE_FLAGS"}
install_ext "$OUT/ext-test"

# 2) pg_ivm sanitized + SanCov-instrumented — the code the fuzzers run.
#    Its objects are linked into the fuzz executables themselves (step 4), so every instrumented edge
#    is in the main binary that Mayhem analyses; the pg_ivm.so the backend dlopen()s is a small
#    forwarding module (mayhem/harness/pgivm_stub.c) that hands each SQL-visible C function to the
#    executable's copy.
make PG_CONFIG="$PG_CONFIG" clean >/dev/null
make PG_CONFIG="$PG_CONFIG" -j"$MAYHEM_JOBS" COPT="$SANITIZER_FLAGS -fsanitize=fuzzer-no-link $DEBUG_FLAGS"
install_ext "$OUT/ext-fuzz"
PGIVM_OBJS=$(ls ./*.o)   # what the Makefile's OBJS just built (make clean above left none behind)
rm -f "$OUT/libpgivm_fuzz.a"
ar crs "$OUT/libpgivm_fuzz.a" $PGIVM_OBJS
make PG_CONFIG="$PG_CONFIG" clean >/dev/null
# The forwarding pg_ivm.so: one forwarder per C function named in the extension's SQL scripts.
grep -ho "MODULE_PATHNAME', *'[A-Za-z_0-9]*'" pg_ivm--*.sql | sed "s/.*'\([A-Za-z_0-9]*\)'$/PGIVM_FORWARD(\1)/" \
  | sort -u > "$OUT/pgivm_forwards.h"
$CC -O1 $DEBUG_FLAGS -D_GNU_SOURCE -fPIC -shared -I"$PGINC" -I"$OUT" mayhem/harness/pgivm_stub.c \
    -o "$OUT/ext-fuzz/lib/pg_ivm.so"

# 3) Template data directory; each fuzzer process copies it to a private $TMPDIR dir.
rm -rf "$OUT/pgdata-template"
"$PGBIN/initdb" -D "$OUT/pgdata-template" -U postgres -A trust --no-sync --no-instructions \
  -E UTF8 --locale=C --wal-segsize=1 -c fsync=off -c full_page_writes=off \
  -c min_wal_size=2MB -c max_wal_size=4MB >/dev/null
# Keep the per-process copy small (Mayhem runs many processes, each with its own copy in $TMPDIR):
# 1 MB WAL segments, no template0 (nothing in a fuzz run creates a database).
printf '%s\n' "ALTER DATABASE template0 IS_TEMPLATE false;" "DROP DATABASE template0;" "CHECKPOINT;" \
  | "$PGBIN/postgres" --single -D "$OUT/pgdata-template" postgres >/dev/null
# readable by any uid that runs a target (Mayhem, `sandbox`); each process copies it to a 0700 dir.
chmod -R a+rX "$OUT/pgdata-template"

# 4) Harnesses: libFuzzer binary + standalone reproducer per target. The backend is linked in
#    whole, with pg_ivm's instrumented objects; --export-dynamic lets the forwarding pg_ivm.so find
#    pg_ivm's entry points (and pg_ivm's code the backend's) in the executable.
$CXX $SANITIZER_FLAGS $DEBUG_FLAGS -c mayhem/lsan_off.cc -o "$OUT/lsan_off.o"
$CC $SANITIZER_FLAGS $DEBUG_FLAGS -c "$STANDALONE_FUZZ_MAIN" -o "$OUT/standalone_main.o"
BACKEND_LIBS=(-Wl,--whole-archive "$OUT/libpgivm_fuzz.a" "$PGLIB/libpostgres_backend.a" -Wl,--no-whole-archive
              "$PGLIB/libpgcommon_srv.a" "$PGLIB/libpgport_srv.a" $(cat "$PGLIB/postgres_backend.libs")
              -lm -ldl -lpthread -Wl,--export-dynamic)
mode=0
for t in create_immv dml sql; do
  mode=$((mode + 1))
  $CC $SANITIZER_FLAGS -fsanitize=fuzzer-no-link $DEBUG_FLAGS -O1 -I"$PGINC" -DPGIVM_MODE=$mode \
      -DPG_EXEC_PATH="\"$PGBIN/postgres\"" -DPGIVM_TEMPLATE_DIR="\"$OUT/pgdata-template\"" \
      -DPGIVM_EXT_DIR="\"$OUT/ext-fuzz\"" \
      -c mayhem/harness/pgivm_fuzz.c -o "$OUT/pgivm_$t.o"
  $CC $SANITIZER_FLAGS $DEBUG_FLAGS $LIB_FUZZING_ENGINE "$OUT/pgivm_$t.o" "$OUT/lsan_off.o" \
      "${BACKEND_LIBS[@]}" -o "$OUT/pgivm_$t"
  $CC $SANITIZER_FLAGS $DEBUG_FLAGS "$OUT/standalone_main.o" "$OUT/pgivm_$t.o" "$OUT/lsan_off.o" \
      "${BACKEND_LIBS[@]}" -o "$OUT/pgivm_$t-standalone"
done
ls -l "$OUT"/pgivm_*
