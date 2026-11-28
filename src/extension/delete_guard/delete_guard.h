/*
 * delete_guard: the pure half (no tracee, no ptrace), shared by the
 * extension and by its host unit test (tests/delete_guard/run.sh).
 */

#ifndef DELETE_GUARD_H
#define DELETE_GUARD_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define DG_MAX_ROOTS    64
#define DG_MAX_CACHE    16
#define DG_MAX_STRING   8192

#define DG_MAGIC_REQ    0x51524744u  /* "DGRQ" */
#define DG_MAGIC_RSP    0x53524744u  /* "DGRS" */
/* 2: this proot understands DG_REMOVED.  The app answers a version-1
 * question with the three version-1 verdicts only.  */
#define DG_VERSION      2u

/* What is about to be removed (the app's FileGuardOperation).  */
#define DG_OP_UNLINK    1u
#define DG_OP_RMDIR     2u
#define DG_OP_REPLACE   3u  /* a rename onto an existing destination */

/* The app's answer.  */
#define DG_PROCEED      0
#define DG_DENY         (-1)
#define DG_INTERRUPTED  (-2)
/* The app has taken the file away itself (moved it to its Trash): the
 * syscall is not run and the tracee is told it succeeded.  Only ever the
 * answer to DG_OP_UNLINK.  */
#define DG_REMOVED      1

typedef struct {
	char *path;       /* absolute host path, no trailing slash */
	size_t length;
	/* Not protected when the list was written, but may become so while
	 * this proot lives: the app is asked, and a failure to ask lets the
	 * delete through instead of refusing it.  */
	bool watch_only;
} DgRoot;

typedef struct {
	int count;
	DgRoot root[DG_MAX_ROOTS];
} DgRoots;

typedef struct {
	char prefix[4096];
	size_t length;
	uint64_t expires_ms;
} DgCacheEntry;

typedef struct {
	DgCacheEntry entry[DG_MAX_CACHE];
	int next;
} DgCache;

typedef struct {
	uint32_t op;
	uint32_t tracee_pid;
	uint32_t proot_pid;
	uint32_t is_dir;
	int64_t btime_sec;    /* creation time; 0 = the file system has none */
	uint32_t btime_nsec;
	const char *session;  /* MINIS_CHAT_SESSION_ID of this proot; "" = none */
	const char *host_path;
} DgRequest;

typedef struct {
	int32_t verdict;
	/* DG_PROCEED only: deletes under `prefix` need not be asked about for
	 * the next `ttl_ms` milliseconds.  0 / "" = ask again every time.  */
	uint32_t ttl_ms;
	char prefix[4096];
} DgResponse;

/* Parses "path:?path:..." ('?' marks a watch-only root) into @roots.
 * @copy is modified and must outlive @roots.  Returns the count.  */
extern int dg_parse_roots(char *copy, DgRoots *roots);

/* The root @path lies in (the longest one), or NULL.  */
extern const DgRoot *dg_match_root(const DgRoots *roots, const char *path);

extern bool dg_cache_covers(const DgCache *cache, const char *path, uint64_t now_ms);
extern void dg_cache_put(DgCache *cache, const char *prefix, uint64_t expires_ms);

/* One question and its answer over a connected stream socket.  0 on
 * success, -errno when the app could not be asked or did not answer.  */
extern int dg_ask(int fd, const DgRequest *request, DgResponse *response);

/* Runs @call in a forked child with SIGSYS at its default action and says
 * whether the child came back from it, i.e. whether this process may make
 * that system call itself.  False when the child was killed (SIGSYS: a
 * seccomp filter traps the call) or could not be started: a call the host
 * may trap is then not made, since a trapped call kills the caller even
 * when it ignores SIGSYS, as proot does.  */
extern bool dg_call_survives(void (*call)(void));

#endif /* DELETE_GUARD_H */
