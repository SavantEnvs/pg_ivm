# syntax=docker/dockerfile:1.7
#
# Commit image for pg_ivm (PostgreSQL incremental view maintenance extension).
# pg_ivm is a loadable module, so the image carries a PostgreSQL server built once from a pinned
# release tarball under /opt/toolchains/deps/postgresql-<ver>/ (SPEC §6.2 item 19). That build is
# uninstrumented (no sanitizers, no coverage) but has assertions on (--enable-cassert, as the
# upstream fixes include an assertion failure) and -g -gdwarf-3. Besides the normal install it keeps
# the backend as a static archive (lib/libpostgres_backend.a + the *_srv support libs), which
# mayhem/build.sh links into an in-process libFuzzer harness that loads the sanitized pg_ivm.so.
# It also installs pg_isolation_regress + isolationtester under pgxs/ for mayhem/test.sh (ISOLATION).
FROM ghcr.io/savantenvs/base:20261023

ARG COMMIT
ARG REPO_URL
ARG SOURCE_DATE_EPOCH
ARG SANITIZER_FLAGS
ARG COVERAGE_FLAGS=
ARG MAYHEM_JOBS=

USER root
ARG PG_VER=18.7
ARG PG_SHA256=441dfae4280cae3e0425e5f876f80559fb0731c140f1aae22b3e5a54d0411bfd
RUN d=/opt/toolchains/deps/postgresql-${PG_VER} && mkdir -p "$d/src" /tmp/pg-build \
 && curl -fsSL -o /tmp/pg.tar.bz2 https://ftp.postgresql.org/pub/source/v${PG_VER}/postgresql-${PG_VER}.tar.bz2 \
 && echo "${PG_SHA256}  /tmp/pg.tar.bz2" | sha256sum -c - \
 && tar -xjf /tmp/pg.tar.bz2 --strip-components=1 -C "$d/src" && cd /tmp/pg-build \
 && env -u SOURCE_DATE_EPOCH "$d/src/configure" --prefix="$d" --enable-cassert --enable-debug \
      --without-icu --without-readline --without-zlib --without-zstd --without-lz4 --without-openssl \
      --without-llvm --with-system-tzdata=/usr/share/zoneinfo \
      CC=clang CFLAGS="-O1 -g -gdwarf-3 -fno-omit-frame-pointer" \
 && make -j"$(nproc)" \
 && make -j"$(nproc)" install \
 && make -j"$(nproc)" -C src/test/isolation install \
 && objs=$(cat $(find src/backend src/timezone -name objfiles.txt) | tr ' ' '\n' | grep '\.o$' \
           | sort -u | grep -v '^src/backend/main/main\.o$') \
 && cp src/backend/main/main.o /tmp/main.o && objcopy --redefine-sym main=pg_backend_unused_main /tmp/main.o \
 && ar crs "$d/lib/libpostgres_backend.a" $objs /tmp/main.o \
 && cp src/common/libpgcommon_srv.a src/port/libpgport_srv.a "$d/lib/" \
 && grep '^LIBS =' src/Makefile.global | sed 's/^LIBS = //' > "$d/lib/postgres_backend.libs" \
 && cd / && rm -rf /tmp/pg-build /tmp/pg.tar.bz2 /tmp/main.o && chmod -R a+rX "$d"
ENV PG_CONFIG=/opt/toolchains/deps/postgresql-18.7/bin/pg_config

USER mayhem
WORKDIR /mayhem
COPY --chown=2000:2000 . /mayhem

RUN if [ -x /opt/mayhem/ccache/prefill ]; then /opt/mayhem/ccache/prefill bash mayhem/build.sh; \
    else bash mayhem/build.sh; fi

RUN if [ -f mayhem/test.sh ]; then bash mayhem/test.sh; else echo "no mayhem/test.sh — repo ships no functional tests"; fi

LABEL org.opencontainers.image.source="${REPO_URL}" \
      org.opencontainers.image.revision="${COMMIT}" \
      rlenv.tier="commit" \
      rlenv.source_date_epoch="${SOURCE_DATE_EPOCH}" \
      rlenv.user="mayhem"

USER mayhem
WORKDIR /mayhem
