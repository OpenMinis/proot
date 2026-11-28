/* Host unit test for the delete_guard extension's pure helpers: the root
 * list, the pass cache, and the question/answer exchange against a fake app
 * on a socketpair.  No proot, no device.
 *
 *   cc -DDELETE_GUARD_PURE_ONLY -I../../src -o /tmp/t test-delete-guard.c && /tmp/t
 *
 * (run.sh does exactly that.)  */
#ifndef DELETE_GUARD_PURE_ONLY
#define DELETE_GUARD_PURE_ONLY
#endif
#include "../../src/extension/delete_guard/delete_guard.c"

#include <sys/time.h>
#include <sys/wait.h>

static int failures;
#define CHECK(c) do { if (!(c)) { fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #c); failures++; } } while (0)

static void test_roots(void)
{
	char spec[] = "/data/a/shared/:?/data/a/sessions:relative:/:?/:/data/a/shared/deep:?/data/a/shared";
	DgRoots roots;
	const DgRoot *hit;

	CHECK(dg_parse_roots(spec, &roots) == 4);
	CHECK(strcmp(roots.root[0].path, "/data/a/shared") == 0 && !roots.root[0].watch_only);
	CHECK(strcmp(roots.root[1].path, "/data/a/sessions") == 0 && roots.root[1].watch_only);

	CHECK(dg_match_root(&roots, "/data/a/other/x") == NULL);
	CHECK(dg_match_root(&roots, "/data/a/sharedX/x") == NULL);
	hit = dg_match_root(&roots, "/data/a/shared");
	/* Two spellings of one length: the protected one wins.  */
	CHECK(hit != NULL && !hit->watch_only);
	hit = dg_match_root(&roots, "/data/a/shared/deep/f");
	CHECK(hit != NULL && strcmp(hit->path, "/data/a/shared/deep") == 0);
	hit = dg_match_root(&roots, "/data/a/sessions/s1/workspace/f");
	CHECK(hit != NULL && hit->watch_only);
}

static void test_cache(void)
{
	static DgCache c;
	int i;

	CHECK(!dg_cache_covers(&c, "/r/a", 0));
	dg_cache_put(&c, "/r/node_modules/", 1000);
	CHECK(dg_cache_covers(&c, "/r/node_modules/x/y", 999));
	CHECK(dg_cache_covers(&c, "/r/node_modules", 999));
	CHECK(!dg_cache_covers(&c, "/r/node_modules2/x", 999));
	CHECK(!dg_cache_covers(&c, "/r/node_modules/x", 1000));
	/* The same prefix again only moves its time.  */
	dg_cache_put(&c, "/r/node_modules", 5000);
	CHECK(dg_cache_covers(&c, "/r/node_modules/x", 4999));
	/* "/" is never cached.  */
	dg_cache_put(&c, "/", 9000);
	CHECK(!dg_cache_covers(&c, "/etc/passwd", 10));
	/* More entries than fit: the oldest go, nothing overflows.  */
	for (i = 0; i < DG_MAX_CACHE + 3; i++) {
		char p[32];
		snprintf(p, sizeof(p), "/fill/%d", i);
		dg_cache_put(&c, p, 9000);
	}
	CHECK(dg_cache_covers(&c, "/fill/18/x", 10));
	CHECK(!dg_cache_covers(&c, "/fill/0/x", 10));
}

/* The operation the next question is about.  */
static uint32_t ask_op = DG_OP_REPLACE;

/* A fake app in a child: reads one request, checks it, answers @verdict
 * (or with @garbage a wrong magic, or with @silent nothing at all).  */
static int ask_with_fake_app(int32_t verdict, uint32_t ttl, const char *prefix, int garbage, int silent,
			     DgResponse *rsp)
{
	int sv[2];
	pid_t pid;
	int status, wstatus = 0;
	DgRequest req = { .op = ask_op, .tracee_pid = 4242, .proot_pid = 77, .is_dir = 1,
			  .btime_sec = 1700000000, .btime_nsec = 5, .session = "sess-1",
			  .host_path = "/data/a/shared/file.txt" };

	if (socketpair(AF_UNIX, SOCK_STREAM, 0, sv) < 0)
		return -errno;
	pid = fork();
	if (pid == 0) {
		uint32_t h[6], len, out[4];
		int64_t sec;
		char buf[256];
		int ok = 1;

		close(sv[0]);
		ok &= dg_read_all(sv[1], h, sizeof(h)) == 0;
		ok &= h[0] == DG_MAGIC_REQ && h[1] == DG_VERSION && h[2] == ask_op && h[3] == 4242
			&& h[4] == 77 && h[5] == 1;
		ok &= dg_read_all(sv[1], &sec, sizeof(sec)) == 0 && sec == 1700000000;
		ok &= dg_read_all(sv[1], &len, 4) == 0 && len == 5;
		ok &= dg_read_all(sv[1], &len, 4) == 0 && len == 6;
		ok &= dg_read_all(sv[1], buf, len) == 0 && memcmp(buf, "sess-1", 6) == 0;
		ok &= dg_read_all(sv[1], &len, 4) == 0 && len == 23;
		ok &= dg_read_all(sv[1], buf, len) == 0 && memcmp(buf, "/data/a/shared/file.txt", 23) == 0;
		if (silent) {
			sleep(3);
			_exit(ok ? 0 : 1);
		}
		out[0] = garbage ? 0x12345678u : DG_MAGIC_RSP;
		out[1] = (uint32_t) verdict;
		out[2] = ttl;
		out[3] = (uint32_t) strlen(prefix);
		ok &= dg_write_all(sv[1], out, sizeof(out)) == 0;
		ok &= dg_write_all(sv[1], prefix, strlen(prefix)) == 0;
		_exit(ok ? 0 : 1);
	}
	close(sv[1]);
	if (silent) {
		struct timeval tv = { .tv_sec = 1, .tv_usec = 0 };
		setsockopt(sv[0], SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
	}
	status = dg_ask(sv[0], &req, rsp);
	close(sv[0]);
	waitpid(pid, &wstatus, 0);
	/* The fake app saw exactly the request it expected.  */
	CHECK(WIFEXITED(wstatus) && WEXITSTATUS(wstatus) == 0);
	return status;
}

static void test_ask(void)
{
	DgResponse rsp;

	memset(&rsp, 0, sizeof(rsp));
	CHECK(ask_with_fake_app(DG_PROCEED, 1500, "/data/a/shared", 0, 0, &rsp) == 0);
	CHECK(rsp.verdict == DG_PROCEED && rsp.ttl_ms == 1500 && strcmp(rsp.prefix, "/data/a/shared") == 0);

	CHECK(ask_with_fake_app(DG_DENY, 0, "", 0, 0, &rsp) == 0);
	CHECK(rsp.verdict == DG_DENY && rsp.prefix[0] == '\0');

	CHECK(ask_with_fake_app(DG_INTERRUPTED, 0, "", 0, 0, &rsp) == 0);
	CHECK(rsp.verdict == DG_INTERRUPTED);

	/* Not an answer: an error, which the extension turns into a refusal.  */
	CHECK(ask_with_fake_app(DG_PROCEED, 0, "", 1, 0, &rsp) == -EPROTO);
	CHECK(ask_with_fake_app(7, 0, "", 0, 0, &rsp) == -EPROTO);
	/* "The app moved it to its Trash": an answer to an unlink only.  For a
	 * rename or a directory it is not an answer at all, so it is refused
	 * like any other reply that makes no sense.  */
	CHECK(DG_VERSION == 2u);
	CHECK(ask_with_fake_app(DG_REMOVED, 0, "", 0, 0, &rsp) == -EPROTO);
	ask_op = DG_OP_RMDIR;
	CHECK(ask_with_fake_app(DG_REMOVED, 0, "", 0, 0, &rsp) == -EPROTO);
	ask_op = DG_OP_UNLINK;
	CHECK(ask_with_fake_app(DG_REMOVED, 0, "", 0, 0, &rsp) == 0);
	CHECK(rsp.verdict == DG_REMOVED);
	/* The other verdicts are unchanged for an unlink.  */
	CHECK(ask_with_fake_app(DG_PROCEED, 0, "", 0, 0, &rsp) == 0 && rsp.verdict == DG_PROCEED);
	CHECK(ask_with_fake_app(DG_DENY, 0, "", 0, 0, &rsp) == 0 && rsp.verdict == DG_DENY);
	CHECK(ask_with_fake_app(2, 0, "", 0, 0, &rsp) == -EPROTO);
	ask_op = DG_OP_REPLACE;
	/* No answer within the read timeout.  */
	CHECK(ask_with_fake_app(DG_PROCEED, 0, "", 0, 1, &rsp) == -ETIMEDOUT);
}

/* The app went away between two questions: the write fails, no SIGPIPE.  */
static void test_peer_gone(void)
{
	int sv[2];
	DgRequest req = { .op = DG_OP_UNLINK, .session = "", .host_path = "/x/y" };
	DgResponse rsp;

	CHECK(socketpair(AF_UNIX, SOCK_STREAM, 0, sv) == 0);
#ifdef SO_NOSIGPIPE
	{ int on = 1; setsockopt(sv[0], SOL_SOCKET, SO_NOSIGPIPE, &on, sizeof(on)); }
#endif
	close(sv[1]);
	CHECK(dg_ask(sv[0], &req, &rsp) < 0);
	close(sv[0]);
}

static void returns(void) {}

/* What a seccomp trap does: SIGSYS at its default action.  raise() honours
 * SIG_IGN where a trap does not, so the child resetting SIGSYS is what
 * makes this die like a trapped call.  */
static void trapped(void) { raise(SIGSYS); }

static void crashes(void) { raise(SIGSEGV); }

/* OpenMinis#626: proot ignores SIGSYS, a trap kills it anyway; the probe
 * must see the trap whatever the caller's own setting is.  */
static void test_call_survives(void)
{
	void (*previous)(int) = signal(SIGSYS, SIG_IGN);

	CHECK(dg_call_survives(returns));
	CHECK(!dg_call_survives(trapped));
	CHECK(!dg_call_survives(crashes));
	/* The caller itself is untouched: still ignoring, still here.  */
	CHECK(signal(SIGSYS, previous) == SIG_IGN);
}

int main(void)
{
	test_roots();
	test_cache();
	test_ask();
	test_peer_gone();
	test_call_survives();
	if (failures != 0) {
		fprintf(stderr, "%d check(s) failed\n", failures);
		return 1;
	}
	printf("delete_guard: all checks passed\n");
	return 0;
}
