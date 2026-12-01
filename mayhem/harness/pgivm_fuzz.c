/*
 * In-process libFuzzer harness for pg_ivm (incremental view maintenance for PostgreSQL).
 *
 * pg_ivm's only input surface is SQL given to a backend: the view definition passed to
 * pgivm.create_immv()/restore_immv(), and DML on base tables that fires the IVM triggers. This
 * harness links the PostgreSQL 18 backend (built once under /opt/toolchains/deps, uninstrumented,
 * with assertions) and brings up a stand-alone backend once per process, the way
 * PostgresSingleUserMain() does, on a private copy of a template data directory (built by
 * mayhem/build.sh with initdb). pg_ivm's objects (sanitized + coverage-instrumented) are linked into
 * this executable; the pg_ivm.so loaded through shared_preload_libraries / CREATE EXTENSION from the
 * private extension_control_path and dynamic_library_path is a forwarding module
 * (mayhem/harness/pgivm_stub.c) that calls them, so all coverage is in the main binary.
 *
 * Per input: start a transaction, switch to the unprivileged role "fuzz" with
 * SECURITY_LOCAL_USERID_CHANGE (so SET ROLE / SESSION AUTHORIZATION back to the superuser is refused
 * and no input can write files outside the data dir), run the input through SPI, and ALWAYS abort the
 * transaction (scripts are split into statements with pg_parse_query() and each statement runs in
 * its own internal subtransaction, like a PL/pgSQL EXCEPTION block, so one failing statement does
 * not end the script). Nothing an input does is committed, so each input's result depends only on that
 * input. SQL errors are PostgreSQL's ordinary ereport(ERROR), caught with PG_TRY/PG_CATCH, the backend's
 * own error-handling API (PostgresMain and PL/pgSQL recover the same way); crashes, ASan/UBSan reports
 * and failed Assert()s (abort) are the findings.
 *
 * Targets (compile-time PGIVM_MODE):
 *   1 create_immv : input = view definition text; SELECT pgivm.create_immv('fz_immv', <input>),
 *                   then fixed DML on its base tables, refresh_immv, get_immv_def.
 *   2 dml         : input = SQL script run against 9 pre-built IMMVs over t1..t3.
 *   3 sql         : input = SQL script against base tables + the extension (no IMMVs).
 */
#include "postgres.h"

#include <dirent.h>
#include <errno.h>
#include <signal.h>
#include <fcntl.h>
#include <sys/file.h>
#include <sys/stat.h>
#include <sys/statvfs.h>
#include <time.h>
#include <stdlib.h>
#include <unistd.h>

#include "access/xact.h"
#include "access/xlog.h"
#include "catalog/pg_type.h"
#include "commands/prepare.h"
#include "commands/user.h"
#include "executor/spi.h"
#include "libpq/pqsignal.h"
#include "miscadmin.h"
#include "pgstat.h"
#include "postmaster/bgwriter.h"
#include "postmaster/postmaster.h"
#include "storage/ipc.h"
#include "storage/lock.h"
#include "storage/proc.h"
#include "storage/procsignal.h"
#include "storage/pmsignal.h"
#include "tcop/tcopprot.h"
#include "utils/acl.h"
#include "utils/builtins.h"
#include "utils/guc.h"
#include "utils/memutils.h"
#include "utils/portal.h"
#include "utils/resowner.h"
#include "utils/snapmgr.h"
#include "nodes/parsenodes.h"
#include "utils/ps_status.h"
#include "utils/timeout.h"
#include "utils/timestamp.h"

#ifndef PGIVM_MODE
#error "define PGIVM_MODE (1 create_immv, 2 dml, 3 sql)"
#endif
#ifndef PG_EXEC_PATH
#error "define PG_EXEC_PATH"
#endif
#ifndef PGIVM_TEMPLATE_DIR
#error "define PGIVM_TEMPLATE_DIR"
#endif
#ifndef PGIVM_EXT_DIR
#error "define PGIVM_EXT_DIR"
#endif

extern const char *progname;
int LLVMFuzzerInitialize(int *argc, char ***argv);
int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size);

static char data_dir[MAXPGPATH];
static Oid fuzz_role = InvalidOid;
/* PGIVM_FUZZ_VERBOSE=1 prints each input's SQL errors (debugging only; read once at start-up). */
static bool verbose = false;
/*
 * The backend works relative to its data directory, but libFuzzer / Mayhem paths (corpus, artifacts,
 * the standalone driver's file list) are relative to the caller's cwd. So the process sits in the
 * caller's cwd between inputs and only enters the data directory while an input runs.
 */
static int	caller_cwd = -1;

static void
enter_datadir(void)
{
	if (chdir(data_dir) != 0)
		abort();
}

static void
leave_datadir(void)
{
	if (fchdir(caller_cwd) != 0)
		abort();
}

/* The base tables' start-up rows; also re-inserted by reset_tables(). */
#define SEED_ROWS \
	"INSERT INTO t1 SELECT g, g % 5, 'k' || (g % 3) FROM generate_series(1, 20) g;\n" \
	"INSERT INTO t2 SELECT g, g % 4, g * 1.5 FROM generate_series(1, 15) g;\n" \
	"INSERT INTO t3 SELECT g % 7, g % 3, 'c' || g FROM generate_series(1, 25) g;\n"

static const char *setup_tables =
	"CREATE EXTENSION pg_ivm;\n"
	"CREATE ROLE fuzz LOGIN;\n"
	"CREATE SCHEMA fz AUTHORIZATION fuzz;\n"
	"GRANT ALL ON SCHEMA public TO fuzz;\n"
	"SET ROLE fuzz;\n"
	"SET search_path = public;\n"
	"CREATE TABLE t1 (i int PRIMARY KEY, j int, k text);\n"
	"CREATE TABLE t2 (i int PRIMARY KEY, j int, v numeric);\n"
	"CREATE TABLE t3 (a int, b int, c text);\n"
	SEED_ROWS
	"RESET ROLE;\n";

#if PGIVM_MODE == 2
static const char *setup_immvs =
	"SELECT pgivm.create_immv('m_simple', 'SELECT i, j, k FROM t1');\n"
	"SELECT pgivm.create_immv('m_join', 'SELECT t1.i, t1.j, t2.v FROM t1 JOIN t2 ON t1.i = t2.i');\n"
	"SELECT pgivm.create_immv('m_agg', 'SELECT j, count(*), sum(i), avg(i), min(k), max(k) FROM t1 GROUP BY j');\n"
	"SELECT pgivm.create_immv('m_agg2', 'SELECT t1.j, count(t2.v), sum(t2.v) FROM t1 JOIN t2 ON t1.j = t2.j GROUP BY t1.j');\n"
	"SELECT pgivm.create_immv('m_distinct', 'SELECT DISTINCT a, b FROM t3');\n"
	"SELECT pgivm.create_immv('m_count', 'SELECT count(*) AS cnt, sum(a) AS s FROM t3');\n"
	"SELECT pgivm.create_immv('m_sub', 'SELECT s.i, s.j FROM (SELECT i, j FROM t1 WHERE j > 1) s');\n"
	"SELECT pgivm.create_immv('m_cte', 'WITH c AS (SELECT a, b FROM t3) SELECT t1.i, c.b FROM t1, c WHERE t1.j = c.a');\n"
	"SELECT pgivm.create_immv('m_self', 'SELECT x.i, y.j FROM t1 x JOIN t1 y ON x.i = y.j');\n"
	"RESET ROLE;\n";
#endif

/*
 * Put the base tables (and in dml mode the IMMVs) back to their start-up contents with new, compact
 * storage: TRUNCATE gives each a new relfilenode and drops the old files, which hold the dead tuples
 * that rolled-back inputs left behind (see maintain_storage()).
 */
static const char *reset_tables_sql =
	"SET ROLE fuzz;\n"
	"SET search_path = public;\n"
	"TRUNCATE t1, t2, t3;\n"
	SEED_ROWS
#if PGIVM_MODE == 2
	"SELECT pgivm.refresh_immv(n, true) FROM unnest(ARRAY['m_simple', 'm_join', 'm_agg', 'm_agg2', "
	"'m_distinct', 'm_count', 'm_sub', 'm_cte', 'm_self']) n;\n"
#endif
	"RESET ROLE;\n";

#if PGIVM_MODE == 1
static const char *post_create[] = {
	"INSERT INTO t1 VALUES (101, 1, 'k1'), (102, 2, 'k2'), (103, 3, NULL)",
	"INSERT INTO t2 VALUES (101, 1, 3.5), (102, 3, NULL)",
	"INSERT INTO t3 VALUES (1, 1, 'x'), (2, 2, NULL), (NULL, 0, 'z')",
	"UPDATE t1 SET j = j + 1 WHERE i % 3 = 0",
	"UPDATE t2 SET v = v * 2, j = j + 1 WHERE i % 2 = 0",
	"UPDATE t3 SET b = b + 1 WHERE a = 1",
	"DELETE FROM t1 WHERE i % 4 = 0",
	"DELETE FROM t2 WHERE i % 5 = 0",
	"DELETE FROM t3 WHERE a = 2",
	"WITH d AS (DELETE FROM t1 WHERE i = 1 RETURNING i) INSERT INTO t2 SELECT i + 200, 1, 1 FROM d",
	"SELECT pgivm.refresh_immv('fz_immv', false)",
	"SELECT pgivm.refresh_immv('fz_immv', true)",
	"INSERT INTO t1 VALUES (104, 4, 'k4')",
	"SELECT pgivm.get_immv_def('fz_immv'::regclass)",
	"SELECT * FROM fz_immv",
	"TRUNCATE t3",
	"DROP TABLE fz_immv",
	NULL
};
#endif

/*
 * The private data directory is made and removed in-process (no cp/rm children: the target must not
 * depend on PATH or on spawning processes under Mayhem's tracer). It lives under $TMPDIR, else /tmp,
 * else the (writable) cwd, else $HOME, else the directory of libFuzzer's -artifact_prefix.
 */
/* The call and path that made copy_tree() fail; errno is left as that call set it. */
static char copy_fail[MAXPGPATH + 32];

static int
copy_tree(const char *src, const char *dst)
{
	DIR		   *d;
	struct dirent *de;
	int			rc = 0;

	if ((d = opendir(src)) == NULL)
	{
		snprintf(copy_fail, sizeof(copy_fail), "opendir(%s)", src);
		return -1;
	}
	while (rc == 0 && (de = readdir(d)) != NULL)
	{
		char		s[MAXPGPATH], t[MAXPGPATH];
		struct stat st;

		if (strcmp(de->d_name, ".") == 0 || strcmp(de->d_name, "..") == 0)
			continue;
		snprintf(s, sizeof(s), "%s/%s", src, de->d_name);
		snprintf(t, sizeof(t), "%s/%s", dst, de->d_name);
		if (lstat(s, &st) != 0)
		{
			snprintf(copy_fail, sizeof(copy_fail), "lstat(%s)", s);
			rc = -1;
		}
		else if (S_ISDIR(st.st_mode))
		{
			if (mkdir(t, 0700) != 0)
			{
				snprintf(copy_fail, sizeof(copy_fail), "mkdir(%s)", t);
				rc = -1;
			}
			else
				rc = copy_tree(s, t);
		}
		else if (S_ISREG(st.st_mode))
		{
			int			in = open(s, O_RDONLY | O_CLOEXEC);
			int			out = -1;
			char		buf[65536];
			ssize_t		n;

			if (in < 0)
			{
				snprintf(copy_fail, sizeof(copy_fail), "open(%s)", s);
				rc = -1;
			}
			else if ((out = open(t, O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0600)) < 0)
			{
				snprintf(copy_fail, sizeof(copy_fail), "open(%s, O_CREAT)", t);
				rc = -1;
			}
			while (rc == 0 && (n = read(in, buf, sizeof(buf))) != 0)
			{
				if (n < 0)
				{
					snprintf(copy_fail, sizeof(copy_fail), "read(%s)", s);
					rc = -1;
				}
				else if (write(out, buf, n) != n)
				{
					if (errno == 0)
						errno = ENOSPC;		/* a short write is a full filesystem */
					snprintf(copy_fail, sizeof(copy_fail), "write(%s)", t);
					rc = -1;
				}
			}
			if (in >= 0)
				close(in);
			if (out >= 0 && close(out) != 0 && rc == 0)
			{
				snprintf(copy_fail, sizeof(copy_fail), "close(%s)", t);
				rc = -1;
			}
		}
	}
	closedir(d);
	return rc;
}

static void
rm_tree(const char *path)
{
	DIR		   *d = opendir(path);
	struct dirent *de;

	if (d != NULL)
	{
		while ((de = readdir(d)) != NULL)
		{
			char		p[MAXPGPATH];
			struct stat st;

			if (strcmp(de->d_name, ".") == 0 || strcmp(de->d_name, "..") == 0)
				continue;
			snprintf(p, sizeof(p), "%s/%s", path, de->d_name);
			if (lstat(p, &st) == 0 && S_ISDIR(st.st_mode))
				rm_tree(p);
			else
				unlink(p);
		}
		closedir(d);
	}
	rmdir(path);
}

static void
cleanup_datadir(void)
{
	if (data_dir[0] && getpid() == MyProcPid)
		rm_tree(data_dir);
}

/*
 * A process that dies on a finding (abort, sanitizer report, libFuzzer's _Exit after a crash) never
 * runs its atexit cleanup, so its ~28 MB data directory stays behind; a long run crashes many times,
 * and before this was handled the leftovers filled $TMPDIR until no process could start (measured:
 * 60 crashed processes left 17 directories, 496 MB of a 512 MB tmpfs /tmp). The PID in
 * postmaster.pid cannot tell a dead owner: a stand-alone backend writes it negated, and PIDs repeat
 * across PID namespaces. So each process holds an flock(2) on DATADIR_LOCK for its whole life; the
 * kernel drops it when the process dies however it dies, and a directory whose lock can be taken
 * belongs to nobody. A directory without the lock file is one whose owner died between mkdtemp()
 * and creating it; it is removed once it is older than a minute.
 */
#define DATADIR_LOCK "pgivm-fuzz.lock"
static int	datadir_lock_fd = -1;

static void
remove_stale_datadirs(const char *parent)
{
	DIR		   *d = opendir(parent);
	struct dirent *de;
	int			removed = 0;

	if (d == NULL)
		return;
	while ((de = readdir(d)) != NULL)
	{
		char		dir[MAXPGPATH], lock[MAXPGPATH + 32];
		int			fd;
		bool		stale = false;
		struct stat st;

		if (strncmp(de->d_name, "pgivm-fuzz-", 11) != 0)
			continue;
		snprintf(dir, sizeof(dir), "%s/%s", parent, de->d_name);
		if (strcmp(dir, data_dir) == 0)
			continue;
		snprintf(lock, sizeof(lock), "%s/%s", dir, DATADIR_LOCK);
		if ((fd = open(lock, O_RDWR | O_CLOEXEC)) >= 0)
		{
			stale = flock(fd, LOCK_EX | LOCK_NB) == 0;
			close(fd);
		}
		else if (errno == ENOENT && lstat(dir, &st) == 0 && S_ISDIR(st.st_mode) &&
				 st.st_mtime < time(NULL) - 60)
			stale = true;
		if (stale)
		{
			rm_tree(dir);
			removed++;
		}
	}
	closedir(d);
	if (removed > 0 && verbose)
		fprintf(stderr, "pgivm_fuzz: removed %d stale data directories under %s\n", removed, parent);
}

/* One line per failed candidate: the path, the call, errno, and its filesystem's free space. */
static void
report_candidate(const char *parent, const char *call, int err)
{
	struct statvfs vfs;

	if (statvfs(parent, &vfs) == 0)
		fprintf(stderr, "pgivm_fuzz: data directory under %s: %s failed: %s "
				"(filesystem: %llu of %llu MB free, %llu of %llu inodes free, %s)\n",
				parent, call, strerror(err),
				(unsigned long long) vfs.f_bavail * vfs.f_frsize / (1024 * 1024),
				(unsigned long long) vfs.f_blocks * vfs.f_frsize / (1024 * 1024),
				(unsigned long long) vfs.f_favail, (unsigned long long) vfs.f_files,
				(vfs.f_flag & ST_RDONLY) ? "read-only" : "read-write");
	else
		fprintf(stderr, "pgivm_fuzz: data directory under %s: %s failed: %s "
				"(statvfs failed: %s)\n", parent, call, strerror(err), strerror(errno));
}

/* Make data_dir under parent and fill it from the template; on failure leave nothing behind. */
static bool
make_datadir_in(const char *what, const char *parent)
{
	char		call[MAXPGPATH + 64];
	int			err;

	if (parent == NULL || parent[0] != '/')
	{
		fprintf(stderr, "pgivm_fuzz: data directory: %s skipped: %s\n", what,
				parent == NULL ? "not set" : "not an absolute path");
		return false;
	}
	remove_stale_datadirs(parent);
	snprintf(data_dir, sizeof(data_dir), "%s/pgivm-fuzz-XXXXXX", parent);
	if (mkdtemp(data_dir) == NULL)
	{
		err = errno;
		data_dir[0] = '\0';
		report_candidate(parent, "mkdtemp(pgivm-fuzz-XXXXXX)", err);
		return false;
	}
	chmod(data_dir, 0700);
	snprintf(call, sizeof(call), "%s/%s", data_dir, DATADIR_LOCK);
	datadir_lock_fd = open(call, O_RDWR | O_CREAT | O_EXCL | O_CLOEXEC, 0600);
	if (datadir_lock_fd < 0 || flock(datadir_lock_fd, LOCK_EX | LOCK_NB) != 0)
	{
		err = errno;
		snprintf(call, sizeof(call), "%s(%s/%s)", datadir_lock_fd < 0 ? "open" : "flock",
				 data_dir, DATADIR_LOCK);
	}
	else if (copy_tree(PGIVM_TEMPLATE_DIR, data_dir) == 0)
		return true;
	else
	{
		err = errno;
		snprintf(call, sizeof(call), "copying %s: %s", PGIVM_TEMPLATE_DIR, copy_fail);
	}
	report_candidate(parent, call, err);
	if (datadir_lock_fd >= 0)
		close(datadir_lock_fd);
	datadir_lock_fd = -1;
	rm_tree(data_dir);
	data_dir[0] = '\0';
	return false;
}

/* The directory part of libFuzzer's -artifact_prefix=, if it names one (absolute paths only). */
static const char *
artifact_dir(int argc, char **argv, char *buf, size_t len)
{
	for (int i = 1; i < argc; i++)
	{
		if (strncmp(argv[i], "-artifact_prefix=", 17) == 0 && argv[i][17] == '/')
		{
			char	   *slash;

			snprintf(buf, len, "%s", argv[i] + 17);
			slash = strrchr(buf, '/');
			if (slash == buf)
				slash[1] = '\0';
			else
				*slash = '\0';
			return buf;
		}
	}
	return NULL;
}

static void
copy_template(int argc, char **argv)
{
	char		cwd[MAXPGPATH];
	char		art[MAXPGPATH];

	if (!make_datadir_in("$TMPDIR", getenv("TMPDIR")) && !make_datadir_in("/tmp", "/tmp") &&
		!make_datadir_in("cwd", getcwd(cwd, sizeof(cwd))) &&
		!make_datadir_in("$HOME", getenv("HOME")) &&
		!make_datadir_in("-artifact_prefix", artifact_dir(argc, argv, art, sizeof(art))))
	{
		fprintf(stderr, "pgivm_fuzz: no writable directory for the data directory "
				"(tried $TMPDIR, /tmp, cwd, $HOME, -artifact_prefix; see the lines above)\n");
		abort();
	}
	atexit(cleanup_datadir);
}

/* Error recovery, modelled on PostgresMain's error-recovery block. */
static void
recover_from_error(void)
{
	error_context_stack = NULL;
	HOLD_INTERRUPTS();
	if (verbose)
		EmitErrorReport();
	disable_all_timeouts(false);
	QueryCancelPending = false;
	debug_query_string = NULL;
	AbortCurrentTransaction();
	PortalErrorCleanup();
	MemoryContextSwitchTo(TopMemoryContext);
	FlushErrorState();
	RESUME_INTERRUPTS();
}

/*
 * Session state that a transaction abort does not undo, reset after every input so that each
 * input's result depends only on that input: PREPAREd statements and session-level advisory locks
 * (the parts of DISCARD ALL that SQL run through SPI can create; GUCs, temp objects, cursors and
 * LISTEN are transactional and already rolled back).
 */
static void
reset_session_state(void)
{
	PG_TRY();
	{
		StartTransactionCommand();
		DropAllPreparedStatements();
		LockReleaseAll(USER_LOCKMETHOD, true);
		CommitTransactionCommand();
	}
	PG_CATCH();
	{
		recover_from_error();
	}
	PG_END_TRY();
}

static void setup_committed(const char *sql);

/*
 * Keep the data directory from filling the disk over a long run. On Mayhem, $TMPDIR, the cwd and
 * $HOME share one ~488 MB filesystem across all of a run's processes, so every process must keep its
 * data directory near its start-up size (~45 MB). Two things grow it although every input is rolled
 * back:
 *  - WAL: a rolled-back transaction still writes WAL, and a stand-alone backend has no checkpointer,
 *    so WAL is never recycled (measured on pgivm_dml: WAL 22 -> 109 MB in 90 s). So once inputs have
 *    written MAINT_WAL_BYTES of WAL since the last checkpoint, run one (cheap with fsync=off); it
 *    recycles old WAL down to max_wal_size.
 *  - relations: rows a rolled-back input wrote into the pre-built tables and IMMVs stay as dead
 *    tuples, and nothing vacuums them, so the files only grow (one input can add ~128 MB). So once
 *    the database directory is MAINT_DB_GROWTH bytes over its size after the last reset, put the
 *    tables back to their start-up contents with new storage (reset_tables_sql) and checkpoint, which
 *    unlinks the old files. The rows are the start-up rows again, so no input can see the difference.
 * The size is checked only after an input has written MAINT_SIZE_WAL_BYTES of WAL (relation growth
 * is WAL-logged), so most inputs pay for one pointer comparison.
 */
#define MAINT_WAL_BYTES (8 * 1024 * 1024)
#define MAINT_SIZE_WAL_BYTES (1024 * 1024)
#define MAINT_DB_GROWTH ((uint64) 32 * 1024 * 1024)
static XLogRecPtr last_maint_lsn = InvalidXLogRecPtr;
static XLogRecPtr last_size_lsn = InvalidXLogRecPtr;
static uint64 db_size_base = 0;
static char db_dir[MAXPGPATH];
static int	table_resets = 0;

/* Bytes allocated to the regular files under path (st_blocks, so sparse files count what they use). */
static uint64
dir_bytes(const char *path)
{
	DIR		   *d = opendir(path);
	struct dirent *de;
	uint64		total = 0;

	if (d == NULL)
		return 0;
	while ((de = readdir(d)) != NULL)
	{
		char		p[MAXPGPATH];
		struct stat st;

		if (strcmp(de->d_name, ".") == 0 || strcmp(de->d_name, "..") == 0)
			continue;
		snprintf(p, sizeof(p), "%s/%s", path, de->d_name);
		if (lstat(p, &st) != 0)
			continue;
		if (S_ISDIR(st.st_mode))
			total += dir_bytes(p);
		else if (S_ISREG(st.st_mode))
			total += (uint64) st.st_blocks * 512;
	}
	closedir(d);
	return total;
}

static void
checkpoint(void)
{
	PG_TRY();
	{
		/* inside a transaction, as the CHECKPOINT command runs: buffer access needs a resource owner */
		StartTransactionCommand();
		RequestCheckpoint(CHECKPOINT_IMMEDIATE | CHECKPOINT_FORCE | CHECKPOINT_WAIT);
		CommitTransactionCommand();
	}
	PG_CATCH();
	{
		ErrorData  *e;

		MemoryContextSwitchTo(TopMemoryContext);
		e = CopyErrorData();
		fprintf(stderr, "pgivm_fuzz: CHECKPOINT failed: %s\n", e->message);
		abort();
	}
	PG_END_TRY();
	last_maint_lsn = GetXLogInsertRecPtr();
}

/* force: at start-up, checkpoint and take the database directory's size as the base. */
static void
maintain_storage(bool force)
{
	XLogRecPtr	lsn = GetXLogInsertRecPtr();

	if (force)
	{
		snprintf(db_dir, sizeof(db_dir), "%s/base/%u", data_dir, MyDatabaseId);
		checkpoint();
		db_size_base = dir_bytes(db_dir);
		last_size_lsn = GetXLogInsertRecPtr();
		return;
	}
	if (lsn - last_size_lsn >= MAINT_SIZE_WAL_BYTES)
	{
		uint64		size = dir_bytes(db_dir);

		if (size > db_size_base + MAINT_DB_GROWTH)
		{
			setup_committed(reset_tables_sql);
			checkpoint();
			table_resets++;
			/* what is left (catalog rows of rolled-back DDL) is the new base */
			db_size_base = dir_bytes(db_dir);
			if (verbose)
				fprintf(stderr, "pgivm_fuzz: reset tables (#%d): database %llu MB -> %llu MB\n",
						table_resets, (unsigned long long) (size >> 20),
						(unsigned long long) (db_size_base >> 20));
		}
		last_size_lsn = GetXLogInsertRecPtr();
	}
	if (GetXLogInsertRecPtr() - last_maint_lsn >= MAINT_WAL_BYTES)
		checkpoint();
}

/* Run one SQL string via SPI; ERRORs longjmp out. */
static void
run_sql(const char *sql)
{
	SPI_execute(sql, false, 0);
	CHECK_FOR_INTERRUPTS();
}

/*
 * Run one statement inside an internal subtransaction, the way PL/pgSQL runs an EXCEPTION block:
 * an ERROR rolls back just that statement and the script goes on with the next one.
 */
static void
run_stmt_subxact(const char *sql)
{
	MemoryContext oldcxt = CurrentMemoryContext;
	ResourceOwner oldowner = CurrentResourceOwner;

	BeginInternalSubTransaction(NULL);
	MemoryContextSwitchTo(oldcxt);
	PG_TRY();
	{
		run_sql(sql);
		ReleaseCurrentSubTransaction();
		MemoryContextSwitchTo(oldcxt);
		CurrentResourceOwner = oldowner;
	}
	PG_CATCH();
	{
		MemoryContextSwitchTo(oldcxt);
		if (verbose)
			EmitErrorReport();
		FlushErrorState();
		RollbackAndReleaseCurrentSubTransaction();
		MemoryContextSwitchTo(oldcxt);
		CurrentResourceOwner = oldowner;
	}
	PG_END_TRY();
}

#if PGIVM_MODE != 1
/* Split a script into statements with the backend's own parser and run each one. */
static void
run_script(const char *script)
{
	List	   *stmts = pg_parse_query(script);
	ListCell   *lc;

	foreach(lc, stmts)
	{
		RawStmt    *rs = lfirst_node(RawStmt, lc);
		int			len = rs->stmt_len > 0 ? rs->stmt_len : (int) strlen(script + rs->stmt_location);

		run_stmt_subxact(pnstrdup(script + rs->stmt_location, len));
	}
}
#endif

/* Committed setup at start-up, as the bootstrap superuser. */
static void
setup_committed(const char *sql)
{
	PG_TRY();
	{
		StartTransactionCommand();
		PushActiveSnapshot(GetTransactionSnapshot());
		if (SPI_connect() != SPI_OK_CONNECT)
			abort();
		if (SPI_execute(sql, false, 0) < 0)
			abort();
		SPI_finish();
		PopActiveSnapshot();
		CommitTransactionCommand();
	}
	PG_CATCH();
	{
		ErrorData  *e;

		MemoryContextSwitchTo(TopMemoryContext);
		e = CopyErrorData();
		fprintf(stderr, "pgivm_fuzz: setup SQL failed: %s\n", e->message);
		abort();
	}
	PG_END_TRY();
}

int
LLVMFuzzerInitialize(int *argc, char ***argv)
{
	char		cfg_ext[MAXPGPATH + 64];
	char		cfg_lib[MAXPGPATH + 64];
	char	   *pg_argv[32];
	int			pg_argc = 0;
	const char *dbname = NULL;
	mode_t		caller_umask;

	/*
	 * checkDataDir() sets the process umask to 077. libFuzzer writes corpus
	 * entries and crash artifacts with this process's umask, and Mayhem must be
	 * able to read them back, so restore the caller's umask once the backend is up.
	 */
	caller_umask = umask(022);
	umask(caller_umask);
	verbose = getenv("PGIVM_FUZZ_VERBOSE") != NULL;
	caller_cwd = open(".", O_RDONLY | O_DIRECTORY | O_CLOEXEC);
	if (caller_cwd < 0)
		abort();
	copy_template(argc ? *argc : 0, argv ? *argv : NULL);

	snprintf(cfg_ext, sizeof(cfg_ext), "extension_control_path=%s/share:$system", PGIVM_EXT_DIR);
	snprintf(cfg_lib, sizeof(cfg_lib), "dynamic_library_path=%s/lib:$libdir", PGIVM_EXT_DIR);

	pg_argv[pg_argc++] = PG_EXEC_PATH;
	pg_argv[pg_argc++] = "--single";
	pg_argv[pg_argc++] = "-D";
	pg_argv[pg_argc++] = data_dir;
	pg_argv[pg_argc++] = "-F";
	pg_argv[pg_argc++] = "-c"; pg_argv[pg_argc++] = cfg_ext;
	pg_argv[pg_argc++] = "-c"; pg_argv[pg_argc++] = cfg_lib;
	pg_argv[pg_argc++] = "-c"; pg_argv[pg_argc++] = "shared_preload_libraries=pg_ivm";
	pg_argv[pg_argc++] = "-c"; pg_argv[pg_argc++] = verbose ? "log_min_messages=warning" : "log_min_messages=fatal";
	pg_argv[pg_argc++] = "-c"; pg_argv[pg_argc++] = "shared_buffers=1MB";
	pg_argv[pg_argc++] = "-c"; pg_argv[pg_argc++] = "dynamic_shared_memory_type=mmap";
	pg_argv[pg_argc++] = "-c"; pg_argv[pg_argc++] = "huge_pages=off";
	pg_argv[pg_argc++] = "-c"; pg_argv[pg_argc++] = "max_stack_depth=1MB";
	pg_argv[pg_argc++] = "-c"; pg_argv[pg_argc++] = "jit=off";
	pg_argv[pg_argc++] = "-c"; pg_argv[pg_argc++] = "max_parallel_workers_per_gather=0";
	/* one input's sorts and hashes may not spill more than 64 MB to disk (superuser-only GUC) */
	pg_argv[pg_argc++] = "-c"; pg_argv[pg_argc++] = "temp_file_limit=64MB";
	pg_argv[pg_argc++] = "postgres";
	pg_argv[pg_argc] = NULL;

	/* What main() does before dispatching. */
	progname = "postgres";
	MyProcPid = getpid();
	MemoryContextInit();
	set_stack_base();

	/* PostgresSingleUserMain() */
	InitStandaloneProcess(pg_argv[0]);
	InitializeGUCOptions();
	process_postgres_switches(pg_argc, pg_argv, PGC_POSTMASTER, &dbname);
	if (!SelectConfigFiles(data_dir, progname))
		abort();
	checkDataDir();
	ChangeToDataDir();
	CreateDataDirLockFile(false);
	LocalProcessControlFile(false);
	process_shared_preload_libraries();
	InitializeMaxBackends();
	InitPostmasterChildSlots();
	InitializeFastPathLocks();
	process_shmem_requests();
	InitializeShmemGUCs();
	InitializeWalConsistencyChecking();
	CreateSharedMemoryAndSemaphores();
	set_max_safe_fds();
	PgStartTime = GetCurrentTimestamp();
	InitProcess();

	/* PostgresMain() */
	pqsignal(SIGHUP, SIG_IGN);
	pqsignal(SIGINT, StatementCancelHandler);
	pqsignal(SIGTERM, die);
	pqsignal(SIGQUIT, die);
	InitializeTimeouts();
	pqsignal(SIGPIPE, SIG_IGN);
	pqsignal(SIGUSR1, procsignal_sigusr1_handler);
	pqsignal(SIGUSR2, SIG_IGN);
	pqsignal(SIGFPE, FloatExceptionHandler);
	pqsignal(SIGCHLD, SIG_DFL);
	BaseInit();
	sigprocmask(SIG_SETMASK, &UnBlockSig, NULL);
	whereToSendOutput = DestNone;
	InitPostgres(dbname, InvalidOid, "postgres", InvalidOid, INIT_PG_LOAD_SESSION_LIBS, NULL);
	SetProcessingMode(NormalProcessing);
	MessageContext = AllocSetContextCreate(TopMemoryContext, "MessageContext",
										   ALLOCSET_DEFAULT_SIZES);
	MemoryContextSwitchTo(TopMemoryContext);

	setup_committed(setup_tables);
#if PGIVM_MODE == 2
	{
		char	   *s = psprintf("SET ROLE fuzz; SET search_path = public;\n%s", setup_immvs);

		setup_committed(s);
	}
#endif
	PG_TRY();
	{
		StartTransactionCommand();
		fuzz_role = get_role_oid("fuzz", false);
		CommitTransactionCommand();
	}
	PG_CATCH();
	{
		abort();
	}
	PG_END_TRY();
	maintain_storage(true);
	leave_datadir();
	umask(caller_umask);
	/* atexit is LIFO: this runs before the backend's own exit callbacks (registered above). */
	atexit(enter_datadir);
	return 0;
}

int
LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	char	   *input;

	/* A query string is a NUL-terminated C string in PostgreSQL (simple-query protocol). */
	if (memchr(data, 0, size) != NULL)
		return -1;
	input = malloc(size + 1);
	memcpy(input, data, size);
	input[size] = '\0';

	set_stack_base();
	enter_datadir();
	MemoryContextSwitchTo(MessageContext);
	PG_TRY();
	{
		StartTransactionCommand();
		SetUserIdAndSecContext(fuzz_role, SECURITY_LOCAL_USERID_CHANGE);
		PushActiveSnapshot(GetTransactionSnapshot());
		SPI_connect();
		run_sql("SET LOCAL search_path = public");
#if PGIVM_MODE == 1
		{
			Oid			argtypes[1] = {TEXTOID};
			Datum		values[1];

			values[0] = CStringGetTextDatum(input);
			SPI_execute_with_args("SELECT pgivm.create_immv('fz_immv', $1)",
								  1, argtypes, values, NULL, false, 0);
			for (int i = 0; post_create[i] != NULL; i++)
				run_stmt_subxact(post_create[i]);
		}
#else
		run_script(input);
#endif
		SPI_finish();
		PopActiveSnapshot();
		AbortCurrentTransaction();
	}
	PG_CATCH();
	{
		recover_from_error();
	}
	PG_END_TRY();
	reset_session_state();
	maintain_storage(false);
	MemoryContextSwitchTo(TopMemoryContext);
	MemoryContextReset(MessageContext);
	leave_datadir();
	free(input);
	return 0;
}
