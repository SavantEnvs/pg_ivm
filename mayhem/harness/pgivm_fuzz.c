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
#include <fcntl.h>
#include <sys/stat.h>
#include <stdlib.h>
#include <unistd.h>

#include "access/xact.h"
#include "catalog/pg_type.h"
#include "commands/user.h"
#include "executor/spi.h"
#include "libpq/pqsignal.h"
#include "miscadmin.h"
#include "pgstat.h"
#include "postmaster/postmaster.h"
#include "storage/ipc.h"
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
	"INSERT INTO t1 SELECT g, g % 5, 'k' || (g % 3) FROM generate_series(1, 20) g;\n"
	"INSERT INTO t2 SELECT g, g % 4, g * 1.5 FROM generate_series(1, 15) g;\n"
	"INSERT INTO t3 SELECT g % 7, g % 3, 'c' || g FROM generate_series(1, 25) g;\n"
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
 * else the (writable) cwd.
 */
static int
copy_tree(const char *src, const char *dst)
{
	DIR		   *d;
	struct dirent *de;
	int			rc = 0;

	if ((d = opendir(src)) == NULL)
		return -1;
	while (rc == 0 && (de = readdir(d)) != NULL)
	{
		char		s[MAXPGPATH], t[MAXPGPATH];
		struct stat st;

		if (strcmp(de->d_name, ".") == 0 || strcmp(de->d_name, "..") == 0)
			continue;
		snprintf(s, sizeof(s), "%s/%s", src, de->d_name);
		snprintf(t, sizeof(t), "%s/%s", dst, de->d_name);
		if (lstat(s, &st) != 0)
			rc = -1;
		else if (S_ISDIR(st.st_mode))
			rc = (mkdir(t, 0700) == 0) ? copy_tree(s, t) : -1;
		else if (S_ISREG(st.st_mode))
		{
			int			in = open(s, O_RDONLY | O_CLOEXEC);
			int			out = in < 0 ? -1 : open(t, O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0600);
			char		buf[65536];
			ssize_t		n;

			if (in < 0 || out < 0)
				rc = -1;
			while (rc == 0 && (n = read(in, buf, sizeof(buf))) != 0)
				if (n < 0 || write(out, buf, n) != n)
					rc = -1;
			if (in >= 0)
				close(in);
			if (out >= 0 && close(out) != 0)
				rc = -1;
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

/* Make data_dir under parent and fill it from the template; on failure leave nothing behind. */
static bool
make_datadir_in(const char *parent)
{
	if (parent == NULL || parent[0] != '/')
		return false;
	snprintf(data_dir, sizeof(data_dir), "%s/pgivm-fuzz-XXXXXX", parent);
	if (mkdtemp(data_dir) == NULL)
		return false;
	chmod(data_dir, 0700);
	if (copy_tree(PGIVM_TEMPLATE_DIR, data_dir) == 0)
		return true;
	fprintf(stderr, "pgivm_fuzz: copying %s to %s failed\n", PGIVM_TEMPLATE_DIR, data_dir);
	rm_tree(data_dir);
	return false;
}

static void
copy_template(void)
{
	char		cwd[MAXPGPATH];

	if (!make_datadir_in(getenv("TMPDIR")) && !make_datadir_in("/tmp") &&
		!(getcwd(cwd, sizeof(cwd)) != NULL && make_datadir_in(cwd)))
	{
		fprintf(stderr, "pgivm_fuzz: no writable directory for the data directory\n");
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

	(void) argc; (void) argv;
	verbose = getenv("PGIVM_FUZZ_VERBOSE") != NULL;
	caller_cwd = open(".", O_RDONLY | O_DIRECTORY | O_CLOEXEC);
	if (caller_cwd < 0)
		abort();
	copy_template();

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
	leave_datadir();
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
	MemoryContextSwitchTo(TopMemoryContext);
	MemoryContextReset(MessageContext);
	leave_datadir();
	free(input);
	return 0;
}
