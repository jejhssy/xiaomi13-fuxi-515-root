/* Generic engine front end: config, scheme selection, profile/runtime
 * management and the command dispatcher. Scheme-specific developer modes
 * live in the scheme module (legacy_main). */
#include "engine.h"

int main(int argc, char **argv)
{
	const char *m = argc > 1 ? argv[1] : "probe";
	const char *pf, *d, *t, *st;
	if (getenv("EK_MODARGS")) kx_set_modargs(getenv("EK_MODARGS"));
	scheme_runtime_init();
	setvbuf(stdout, NULL, _IOLBF, 0);
	setvbuf(stderr, NULL, _IOLBF, 0);
	setvbuf(stdout, NULL, _IONBF, 0);
	pf = getenv("EK_PROFILE");
	d = getenv("EK_DELAY_MS");
	t = getenv("EK_TAG");
	st = getenv("EK_STOP");
	if (pf) snprintf(g_profile, sizeof g_profile, "%s", pf);
	pf = getenv("EK_RUNTIME");
	if (pf) snprintf(g_runtime, sizeof g_runtime, "%s", pf);
	if (d) g_delay_ms = atoi(d);
	if (t) snprintf(g_tag, sizeof g_tag, "%s", t);
	if (getenv("EK_DEBUG")) g_dbg = 1;
	if (getenv("EK_TIMING")) g_timing = 1;
	{ const char *f = getenv("EK_FLAGS"); if (f) g_flags = (unsigned)strtoul(f, 0, 0); }
	{ const char *r = getenv("EK_ROUNDS"); if (r) g_rounds = atoi(r);
	  r = getenv("EK_PAIRS"); if (r) g_pairs = atoi(r);
	  r = getenv("EK_BATCH"); if (r) g_batch = atoi(r); }
	if (getenv("EK_NOFUNC")) g_nofunc = 1;
	if (getenv("EK_VERIFY_END")) g_verify_end = 1;
	if (getenv("EK_NOTRIG")) g_realtrig = 0;
	if (getenv("EK_REALTRIG")) g_realtrig = 1;
	{ const char *f = getenv("EK_FULLHTD"); if (f) g_fullhtd = atoi(f); }
	if (getenv("EK_NOSELINUX")) g_noselinux = 1;
	if (getenv("EK_FAST")) g_fast = 1;
	if (getenv("EK_ONLY_CRED")) g_only_cred = 1;
	if (getenv("EK_UID0")) g_uid0 = 1;
	if (getenv("EK_SWAP")) g_swap = 1;
	if (getenv("EK_TEST_FIELD")) g_test_field = 1;
	{ const char *c = getenv("EK_CAPS"); if (c) g_caps = strtoul(c, 0, 0); }
	{ const char *r = getenv("EK_NFIELD"); if (r) g_nfields = atoi(r); }
	{ const char *r = getenv("EK_RECLAIM"); if (r && !strcmp(r, "key")) g_key_mode = 1; }
	{ const char *r = getenv("EK_KEYS"); if (r) g_keys = atoi(r); }
	if (getenv("EK_PROBE0")) g_probe0 = 1;
	(void)st;

	if (!strcmp(m, "schemes") || !strcmp(m, "describe")) {
		int n = 0, i;
		const struct exploit_ops *const *list = exploit_list(&n);
		printf("protocol=%d\n", EK_PROTOCOL_VERSION);
		for (i = 0; i < n; i++)
			printf("scheme=%s|%s|%s|%d\n", list[i]->id, list[i]->name,
			       list[i]->description ? list[i]->description : "",
			       list[i] == exploit_default());
		return 0;
	}
	if (exploit_select(getenv("EK_SCHEME"))) return 64;
	if (!strcmp(m, "profile")) {
		if (g_ctx.ops && g_ctx.ops->profile_create)
			return g_ctx.ops->profile_create();
		fprintf(stderr, "profile command is not supported by scheme %s\n",
			g_ctx.ops ? g_ctx.ops->id : "(none)");
		return 64;
	}
	if (!strcmp(m, "slide")) {
		if (!g_ctx.ops || !g_ctx.ops->leak_slide) return 1;
		return g_ctx.ops->leak_slide() ? 1 : 0;
	}
	if (!strcmp(m, "mkprofile")) {
		if (g_ctx.ops && g_ctx.ops->run) {
			if (g_ctx.ops->profile_validate &&
			    g_ctx.ops->profile_validate(1)) {
				fprintf(stderr, "scheme profile validation failed\n");
				return 78;
			}
			printf("scheme %s: static profile OK (runtime slide unused)\n",
			       g_ctx.ops->id);
			return 0;
		}
		if (g_ctx.ops && g_ctx.ops->mkprofile)
			return g_ctx.ops->mkprofile(argc, argv);
		fprintf(stderr, "mkprofile is not supported by scheme %s\n",
			g_ctx.ops ? g_ctx.ops->id : "(none)");
		return 64;
	}
	if (!strcmp(m, "run")) {
		if (g_ctx.ops && g_ctx.ops->run)
			return g_ctx.ops->run();
		if (g_ctx.ops && g_ctx.ops->preflight && g_ctx.ops->preflight())
			return 78;
		return run_common_chain();
	}
	if (g_ctx.ops && g_ctx.ops->run && !getenv("EK_LEGACY_99235")) {
		fprintf(stderr, "unknown command %s for scheme %s\n", m, g_ctx.ops->id);
		return 1;
	}
	return legacy_main(m, argc, argv);
}
