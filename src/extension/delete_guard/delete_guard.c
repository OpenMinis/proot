/*
 * delete_guard: ask the app before a file in a protected host directory is
 * removed or replaced (Minis FEAT-261116-11 on Android, FEAT-261121-06).
 *
 * Enabled by PROOT_DELETE_GUARD_ROOTS, a ':'-separated list of absolute HOST
 * paths, and PROOT_DELETE_GUARD_SOCKET, the abstract unix socket the app
 * listens on.  Without the first variable the extension is not initialized
 * and nothing changes.  A root written as "?/path" is watch-only: the app
 * is asked (it may have become protected since this proot started), but a
 * failure to ask lets the delete through.
 *
 * At SYSCALL_ENTER_END every path argument is an absolute host path.  For
 *   unlink, unlinkat, rmdir                 of something that exists, and
 *   rename, renameat, renameat2             onto an existing destination
 *                                           that is another file,
 * inside a root, the app is asked over the socket and this tracer BLOCKS
 * until it answers: every tracee of this proot stands still meanwhile (the
 * event loop is single-threaded; that is accepted, as it is for
 * native_offload).  The answer lets the syscall through, or fails it with
 * EPERM (refused) or EINTR (the command is being stopped), or - for an
 * unlink the app has already carried out by moving the file to its Trash -
 * cancels the syscall and reports success (DG_REMOVED).
 *
 * Every failure to get an answer for a protected root is a refusal, never a
 * silent delete: no socket, a connection that cannot be made, a reply that
 * does not come within the read timeout.  The reason is then written to the
 * tracee's own stderr, because the app - which normally explains a refusal
 * in the command's output - is the part that did not answer.
 *
 * Not looked at, on purpose (as on iOS): truncation, O_TRUNC, writing over
 * a file in place, and a rename with RENAME_NOREPLACE or RENAME_EXCHANGE
 * (neither loses a file).
 *
 * Order: second in the extension list, after readonly_paths (which must
 * refuse first) and before link2symlink (which moves files in its own
 * SYSCALL_ENTER_END handler).  See cli.c and inherit_extensions().
 */

#include <errno.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <signal.h>
#include <sys/socket.h>
#include <sys/types.h>
#include <sys/wait.h>

#include "extension/delete_guard/delete_guard.h"

/* ------------------------------------------------------------------ */
/* Pure helpers                                                       */
/* ------------------------------------------------------------------ */

int dg_parse_roots(char *copy, DgRoots *roots)
{
	char *item, *save = NULL;

	roots->count = 0;
	for (item = strtok_r(copy, ":", &save); item != NULL && roots->count < DG_MAX_ROOTS;
	     item = strtok_r(NULL, ":", &save)) {
		bool watch_only = false;
		size_t n;

		if (item[0] == '?') {
			watch_only = true;
			item++;
		}
		if (item[0] != '/')
			continue;
		n = strlen(item);
		while (n > 1 && item[n - 1] == '/')
			item[--n] = '\0';
		/* "/" as a root would put every delete of the guest behind
		 * the app: never what was meant.  */
		if (n <= 1)
			continue;
		roots->root[roots->count].path = item;
		roots->root[roots->count].length = n;
		roots->root[roots->count].watch_only = watch_only;
		roots->count++;
	}
	return roots->count;
}

static bool has_prefix(const char *path, const char *prefix, size_t n)
{
	return n > 0 && strncmp(path, prefix, n) == 0 && (path[n] == '\0' || path[n] == '/');
}

const DgRoot *dg_match_root(const DgRoots *roots, const char *path)
{
	const DgRoot *best = NULL;
	int i;

	for (i = 0; i < roots->count; i++) {
		const DgRoot *root = &roots->root[i];
		if (!has_prefix(path, root->path, root->length))
			continue;
		/* The innermost root decides; of two spellings of one length a
		 * protected one wins over a watch-only one.  */
		if (best == NULL || root->length > best->length
		    || (root->length == best->length && best->watch_only && !root->watch_only))
			best = root;
	}
	return best;
}

bool dg_cache_covers(const DgCache *cache, const char *path, uint64_t now_ms)
{
	int i;

	for (i = 0; i < DG_MAX_CACHE; i++) {
		const DgCacheEntry *entry = &cache->entry[i];
		if (entry->length == 0 || now_ms >= entry->expires_ms)
			continue;
		if (has_prefix(path, entry->prefix, entry->length))
			return true;
	}
	return false;
}

void dg_cache_put(DgCache *cache, const char *prefix, uint64_t expires_ms)
{
	size_t n = strlen(prefix);
	DgCacheEntry *entry;
	int i;

	while (n > 1 && prefix[n - 1] == '/')
		n--;
	if (n <= 1 || n >= sizeof(cache->entry[0].prefix))
		return;
	/* The same prefix again: only its time changes.  */
	for (i = 0; i < DG_MAX_CACHE; i++) {
		entry = &cache->entry[i];
		if (entry->length == n && strncmp(entry->prefix, prefix, n) == 0) {
			entry->expires_ms = expires_ms;
			return;
		}
	}
	entry = &cache->entry[cache->next];
	cache->next = (cache->next + 1) % DG_MAX_CACHE;
	memcpy(entry->prefix, prefix, n);
	entry->prefix[n] = '\0';
	entry->length = n;
	entry->expires_ms = expires_ms;
}

static int dg_write_all(int fd, const void *buf, size_t len)
{
	const uint8_t *p = buf;

	while (len > 0) {
		/* MSG_NOSIGNAL: a server that went away is an error to
		 * report, not a SIGPIPE for the tracer.  */
#ifdef MSG_NOSIGNAL
		ssize_t n = send(fd, p, len, MSG_NOSIGNAL);
#else
		ssize_t n = write(fd, p, len);
#endif
		if (n < 0) {
			if (errno == EINTR)
				continue;
			return -errno;
		}
		if (n == 0)
			return -EIO;
		p += n;
		len -= (size_t) n;
	}
	return 0;
}

static int dg_read_all(int fd, void *buf, size_t len)
{
	uint8_t *p = buf;

	while (len > 0) {
		ssize_t n = read(fd, p, len);
		if (n < 0) {
			if (errno == EINTR)
				continue;
			/* SO_RCVTIMEO ran out.  */
			if (errno == EAGAIN || errno == EWOULDBLOCK)
				return -ETIMEDOUT;
			return -errno;
		}
		if (n == 0)
			return -EIO;
		p += n;
		len -= (size_t) n;
	}
	return 0;
}

static size_t put_u32(uint8_t *out, uint32_t v)
{
	memcpy(out, &v, sizeof(v));
	return sizeof(v);
}

static size_t put_string(uint8_t *out, const char *s, size_t n)
{
	size_t at = put_u32(out, (uint32_t) n);
	memcpy(out + at, s, n);
	return at + n;
}

/* Wire format, little-endian (both ends are the same machine):
 *   request:  u32 'DGRQ', u32 version, u32 op, u32 tracee pid, u32 proot pid,
 *             u32 is_dir, i64 btime seconds, u32 btime nanoseconds,
 *             u32 len + session id, u32 len + host path
 *   response: u32 'DGRS', i32 verdict, u32 ttl ms, u32 len + prefix
 * One request is ONE write, so two questions cannot interleave.  */
int dg_ask(int fd, const DgRequest *request, DgResponse *response)
{
	static uint8_t frame[64 + 2 * DG_MAX_STRING];
	const char *session = request->session != NULL ? request->session : "";
	size_t session_len = strlen(session);
	size_t path_len = strlen(request->host_path);
	uint32_t header[4];
	size_t at = 0;
	int status;

	if (session_len >= DG_MAX_STRING || path_len >= DG_MAX_STRING)
		return -ENAMETOOLONG;

	at += put_u32(frame + at, DG_MAGIC_REQ);
	at += put_u32(frame + at, DG_VERSION);
	at += put_u32(frame + at, request->op);
	at += put_u32(frame + at, request->tracee_pid);
	at += put_u32(frame + at, request->proot_pid);
	at += put_u32(frame + at, request->is_dir);
	memcpy(frame + at, &request->btime_sec, sizeof(request->btime_sec));
	at += sizeof(request->btime_sec);
	at += put_u32(frame + at, request->btime_nsec);
	at += put_string(frame + at, session, session_len);
	at += put_string(frame + at, request->host_path, path_len);

	status = dg_write_all(fd, frame, at);
	if (status < 0)
		return status;

	status = dg_read_all(fd, header, sizeof(header));
	if (status < 0)
		return status;
	if (header[0] != DG_MAGIC_RSP)
		return -EPROTO;
	response->verdict = (int32_t) header[1];
	response->ttl_ms = header[2];
	if (header[3] >= sizeof(response->prefix))
		return -EPROTO;
	if (header[3] > 0) {
		status = dg_read_all(fd, response->prefix, header[3]);
		if (status < 0)
			return status;
	}
	response->prefix[header[3]] = '\0';
	if (response->verdict != DG_PROCEED && response->verdict != DG_DENY
	    && response->verdict != DG_INTERRUPTED && response->verdict != DG_REMOVED)
		return -EPROTO;
	/* "Removed" is an answer to an unlink and to nothing else: a
	 * directory or a rename that is told so would report a success that
	 * did not happen.  */
	if (response->verdict == DG_REMOVED && request->op != DG_OP_UNLINK)
		return -EPROTO;
	return 0;
}

bool dg_call_survives(void (*call)(void))
{
	int wstatus = 0;
	pid_t pid, got;

	pid = fork();
	if (pid < 0)
		return false;
	if (pid == 0) {
		/* What a trap does to the caller, whatever its own setting.  */
		signal(SIGSYS, SIG_DFL);
		call();
		_exit(0);
	}
	do {
		got = waitpid(pid, &wstatus, 0);
	} while (got < 0 && errno == EINTR);
	if (got != pid)
		return false;
	return WIFEXITED(wstatus);
}

#ifndef DELETE_GUARD_PURE_ONLY

/* ------------------------------------------------------------------ */
/* The extension                                                      */
/* ------------------------------------------------------------------ */

#include <fcntl.h>
#include <time.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/time.h>
#include <sys/un.h>
#include <linux/limits.h>
#include <linux/stat.h>

#include "extension/extension.h"
#include "tracee/tracee.h"
#include "tracee/reg.h"
#include "tracee/mem.h"
#include "syscall/sysnum.h"
#include "syscall/seccomp.h"
#include "path/path.h"

#ifndef AT_REMOVEDIR
#define AT_REMOVEDIR 0x200
#endif
#ifndef RENAME_NOREPLACE
#define RENAME_NOREPLACE (1 << 0)
#endif
#ifndef RENAME_EXCHANGE
#define RENAME_EXCHANGE (1 << 1)
#endif

/* The app refuses a question nobody answered after 300 s; a reply that has
 * not come 30 s after that is not coming.  */
#define DG_REPLY_TIMEOUT_S   330
#define DG_SEND_TIMEOUT_S    5
/* After a reply that did not come, do not wait another 330 s per file.  */
#define DG_DEAD_FOR_MS       10000
/* The explanation is written at most this often.  */
#define DG_NOTICE_EVERY_MS   5000

typedef struct {
	DgRoots roots;
	char *socket_name;
	char *session;
} Config;

/* One tracer process: one connection, one cache.  */
static int guard_fd = -1;
static uint64_t dead_until_ms;
static uint64_t last_notice_ms;
static DgCache cache;

static uint64_t monotonic_ms(void)
{
	struct timespec ts;

	clock_gettime(CLOCK_MONOTONIC, &ts);
	return (uint64_t) ts.tv_sec * 1000u + (uint64_t) ts.tv_nsec / 1000000u;
}

static int connect_guard(const char *name)
{
	struct sockaddr_un addr;
	struct timeval tv;
	size_t nlen = strlen(name);
	socklen_t alen;
	int fd;

	if (nlen == 0 || nlen + 1 >= sizeof(addr.sun_path))
		return -ENAMETOOLONG;
	fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
	if (fd < 0)
		return -errno;
	memset(&addr, 0, sizeof(addr));
	addr.sun_family = AF_UNIX;
	memcpy(addr.sun_path + 1, name, nlen);
	alen = (socklen_t) (offsetof(struct sockaddr_un, sun_path) + 1 + nlen);
	if (connect(fd, (struct sockaddr *) &addr, alen) < 0) {
		int e = -errno;
		close(fd);
		return e;
	}
	tv.tv_sec = DG_REPLY_TIMEOUT_S;
	tv.tv_usec = 0;
	(void) setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
	tv.tv_sec = DG_SEND_TIMEOUT_S;
	(void) setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
	return fd;
}

/* Asks the app, on the kept connection or a new one.  A connection the app
 * closed since the last question (it restarted its server) is replaced
 * once; a reply that timed out is not asked for again.  */
static int ask_app(const Config *config, const DgRequest *request, DgResponse *response)
{
	int attempt, status = -ENOTCONN;

	if (config->socket_name == NULL)
		return -ENOTCONN;
	if (monotonic_ms() < dead_until_ms)
		return -ETIMEDOUT;

	for (attempt = 0; attempt < 2; attempt++) {
		bool fresh = false;

		if (guard_fd < 0) {
			guard_fd = connect_guard(config->socket_name);
			if (guard_fd < 0)
				return guard_fd;
			fresh = true;
		}
		status = dg_ask(guard_fd, request, response);
		if (status == 0)
			return 0;
		close(guard_fd);
		guard_fd = -1;
		if (status == -ETIMEDOUT) {
			dead_until_ms = monotonic_ms() + DG_DEAD_FOR_MS;
			return status;
		}
		if (fresh)
			return status;
	}
	return status;
}

/* The tracee's stderr is where the command's output goes; proot's own may
 * be a log.  */
static void explain_failure(const Tracee *tracee, int error)
{
	static const char text[] =
		"[minis] DELETION BLOCKED: MINIS'S FILE PROTECTION DID NOT ANSWER. This folder is protected - "
		"Minis asks the user before anything in it is deleted or replaced - but the part of the app that "
		"asks could not be reached, so nothing was deleted. The user did NOT refuse and was not asked. "
		"This is not a file-permission or read-only error. Do not retry with another command, tool or "
		"path; tell the user that file protection is not responding and that restarting Minis should "
		"bring it back.";
	char line[sizeof(text) + 64];
	char proc[64];
	uint64_t now = monotonic_ms();
	int n, fd;

	if (last_notice_ms != 0 && now - last_notice_ms < DG_NOTICE_EVERY_MS)
		return;
	last_notice_ms = now;

	n = snprintf(line, sizeof(line), "%s (reason: %s)\n", text, strerror(-error));
	if (n <= 0)
		return;
	snprintf(proc, sizeof(proc), "/proc/%d/fd/2", tracee->pid);
	fd = open(proc, O_WRONLY | O_APPEND | O_NOCTTY | O_CLOEXEC);
	if (fd < 0)
		fd = open(proc, O_WRONLY | O_NOCTTY | O_CLOEXEC);
	if (fd >= 0) {
		(void) !write(fd, line, (size_t) n);
		close(fd);
	} else {
		(void) !write(STDERR_FILENO, line, (size_t) n);
	}
}

#if defined(__NR_statx) && defined(STATX_BTIME)
static void statx_root(void)
{
	struct statx stx;

	(void) syscall(__NR_statx, AT_FDCWD, "/", 0, STATX_BTIME, &stx);
}

/* OpenMinis#626: Android 10 and older keep statx() out of an app's seccomp
 * allow-list and answer it with SIGSYS (the reason proot emulates the
 * tracee's statx in tracee/seccomp.c).  That signal is forced: proot
 * ignoring SIGSYS does not help, the tracer dies, its tracees go on
 * untraced - the unlink it was asked about runs on the guest path and
 * fails with ENOENT, every later syscall in proot's filter gets ENOSYS,
 * and the command exits 159.  So whether statx() may be called is asked
 * once per proot, in a child.  */
static bool statx_allowed(void)
{
	static int allowed = -1;

	if (allowed < 0)
		allowed = dg_call_survives(statx_root) ? 1 : 0;
	return allowed == 1;
}
#endif

/* When the file was created, if the file system keeps that and the host
 * lets proot ask.  */
static void birth_time(const char *path, DgRequest *request)
{
#if defined(__NR_statx) && defined(STATX_BTIME)
	struct statx stx;

	if (!statx_allowed())
		return;
	memset(&stx, 0, sizeof(stx));
	if (syscall(__NR_statx, AT_FDCWD, path, AT_SYMLINK_NOFOLLOW, STATX_BTIME, &stx) == 0
	    && (stx.stx_mask & STATX_BTIME) != 0 && stx.stx_btime.tv_sec > 1) {
		request->btime_sec = (int64_t) stx.stx_btime.tv_sec;
		request->btime_nsec = stx.stx_btime.tv_nsec;
	}
#else
	(void) path;
	(void) request;
#endif
}

/* decide() says so when the app has removed the file itself.  */
#define DG_FAKE_SUCCESS 1

/* The verdict for one removal of @path: 0, -EPERM, -EINTR, or
 * DG_FAKE_SUCCESS.  */
static int decide(const Tracee *tracee, const Config *config, uint32_t op, const char *path, bool is_dir)
{
	const DgRoot *root = dg_match_root(&config->roots, path);
	DgRequest request;
	DgResponse response;
	int status;

	if (root == NULL)
		return 0;
	if (dg_cache_covers(&cache, path, monotonic_ms()))
		return 0;

	memset(&request, 0, sizeof(request));
	request.op = op;
	request.tracee_pid = (uint32_t) tracee->pid;
	request.proot_pid = (uint32_t) getpid();
	request.is_dir = is_dir ? 1 : 0;
	request.session = config->session;
	request.host_path = path;
	birth_time(path, &request);

	memset(&response, 0, sizeof(response));
	status = ask_app(config, &request, &response);
	if (status < 0) {
		if (root->watch_only)
			return 0;
		explain_failure(tracee, status);
		return -EPERM;
	}

	switch (response.verdict) {
	case DG_PROCEED:
		if (response.ttl_ms > 0 && response.prefix[0] == '/')
			dg_cache_put(&cache, response.prefix, monotonic_ms() + response.ttl_ms);
		return 0;
	case DG_REMOVED:
		/* Never cached: every file has to be handed to the app.  */
		return DG_FAKE_SUCCESS;
	case DG_INTERRUPTED:
		return -EINTR;
	default:
		return -EPERM;
	}
}

static int read_arg(const Tracee *tracee, Reg sysarg, char path[PATH_MAX])
{
	word_t address = peek_reg(tracee, CURRENT, sysarg);

	if (address == 0)
		return -EFAULT;
	return read_path(tracee, path, address) < 0 ? -EFAULT : 0;
}

static int guard_remove(const Tracee *tracee, const Config *config, Reg sysarg, bool removes_directory)
{
	char path[PATH_MAX];
	struct stat st;

	if (read_arg(tracee, sysarg, path) < 0)
		return 0;
	/* Not in a root: no lstat, no question - the common case.  */
	if (dg_match_root(&config->roots, path) == NULL)
		return 0;
	/* Nothing is there: nothing can be lost and the kernel says so
	 * itself.  Any other failure is still a question.  */
	if (lstat(path, &st) < 0) {
		if (errno == ENOENT || errno == ENOTDIR)
			return 0;
		memset(&st, 0, sizeof(st));
	}
	return decide(tracee, config, removes_directory ? DG_OP_RMDIR : DG_OP_UNLINK, path, S_ISDIR(st.st_mode));
}

static int guard_rename(const Tracee *tracee, const Config *config, Reg old_arg, Reg new_arg)
{
	char old_path[PATH_MAX], new_path[PATH_MAX];
	struct stat old_st, new_st;

	if (read_arg(tracee, new_arg, new_path) < 0)
		return 0;
	if (dg_match_root(&config->roots, new_path) == NULL)
		return 0;
	/* Only a rename ONTO something replaces it.  */
	if (lstat(new_path, &new_st) < 0)
		return 0;
	/* A source that is not there fails in the kernel; the same file
	 * under two names is not replaced by itself.  */
	if (read_arg(tracee, old_arg, old_path) < 0 || lstat(old_path, &old_st) < 0)
		return 0;
	if (old_st.st_dev == new_st.st_dev && old_st.st_ino == new_st.st_ino)
		return 0;
	return decide(tracee, config, DG_OP_REPLACE, new_path, S_ISDIR(new_st.st_mode));
}

static int handle_sysenter_end(const Tracee *tracee, const Config *config)
{
	switch (get_sysnum(tracee, ORIGINAL)) {
	case PR_unlink:
		return guard_remove(tracee, config, SYSARG_1, false);
	case PR_rmdir:
		return guard_remove(tracee, config, SYSARG_1, true);
	case PR_unlinkat:
		return guard_remove(tracee, config, SYSARG_2,
				    (peek_reg(tracee, ORIGINAL, SYSARG_3) & AT_REMOVEDIR) != 0);
	case PR_rename:
		return guard_rename(tracee, config, SYSARG_1, SYSARG_2);
	case PR_renameat:
		return guard_rename(tracee, config, SYSARG_2, SYSARG_4);
	case PR_renameat2:
		if ((peek_reg(tracee, ORIGINAL, SYSARG_5) & (RENAME_NOREPLACE | RENAME_EXCHANGE)) != 0)
			return 0;
		return guard_rename(tracee, config, SYSARG_2, SYSARG_4);
	default:
		return 0;
	}
}

int delete_guard_callback(Extension *extension, ExtensionEvent event, intptr_t data1, intptr_t data2 UNUSED)
{
	switch (event) {
	case INITIALIZATION: {
		static FilteredSysnum filtered_sysnums[] = {
			{ PR_unlink, 0 }, { PR_unlinkat, 0 }, { PR_rmdir, 0 },
			{ PR_rename, 0 }, { PR_renameat, 0 }, { PR_renameat2, 0 },
			FILTERED_SYSNUM_END,
		};
		const char *spec = (const char *) data1;
		const char *socket_name = getenv("PROOT_DELETE_GUARD_SOCKET");
		const char *session = getenv("MINIS_CHAT_SESSION_ID");
		Config *config;
		char *copy;

		if (spec == NULL || spec[0] == '\0')
			return -1;

		extension->config = talloc_zero(extension, Config);
		if (extension->config == NULL)
			return -1;
		config = extension->config;

		copy = talloc_strdup(config, spec);
		if (copy == NULL || dg_parse_roots(copy, &config->roots) == 0)
			return -1;
		/* No socket name: every protected delete is refused (and
		 * explained), which is what a guard that cannot ask must do.  */
		if (socket_name != NULL && socket_name[0] != '\0')
			config->socket_name = talloc_strdup(config, socket_name);
		config->session = talloc_strdup(config, session != NULL ? session : "");

		extension->filtered_sysnums = filtered_sysnums;
		return 0;
	}

	case INHERIT_PARENT:
		/* Children share the parent's (read-only) config.  */
		return 0;

	case SYSCALL_ENTER_END: {
		Tracee *tracee = TRACEE(extension);
		Config *config = talloc_get_type_abort(extension->config, Config);
		int status = (int) data1;

		/* Already failing (readonly_paths, a bad path): keep that.  */
		if (status < 0)
			return 0;
		status = handle_sysenter_end(tracee, config);
		if (status == DG_FAKE_SUCCESS) {
			/* The file is in the app's Trash: there is nothing left
			 * for the kernel to unlink.  The syscall is cancelled
			 * and its result set here, at enter -
			 * translate_syscall_exit() keeps the result of a
			 * syscall that was voided during enter (as fake_id0
			 * and fake_netlink rely on).  The positive status ends
			 * the walk over the extensions, so link2symlink does
			 * not go looking for a file that is no longer there;
			 * translate_syscall_enter() only acts on a negative
			 * one.  */
			set_sysnum(tracee, PR_void);
			poke_reg(tracee, SYSARG_RESULT, 0);
		}
		return status;
	}

	default:
		return 0;
	}
}

#endif /* DELETE_GUARD_PURE_ONLY */
