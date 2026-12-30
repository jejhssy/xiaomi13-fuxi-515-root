/* bootsym — derive a juzi "link profile" from a boot.img / raw kernel Image.
 *
 *   bootsym <boot.img | Image>      > link.profile
 *
 * Reads the kernel's embedded kallsyms table (arm64, 5.15, CONFIG_KALLSYMS_BASE_RELATIVE)
 * and emits the 8 symbols the engine needs (link-time addresses), the 14 munmap/syscall
 * anchor functions (link + next-symbol size) that `juzi-spin mkprofile auto` uses to leak the
 * KASLR slide, the 6 second-stage L2 symbols, the manager-module import symbols and the
 * kernel vermagic.  The engine turns it into the runtime profile.
 *
 * LZ4 legacy-compressed kernels (e.g. OPPO boot.img) are decompressed in memory; boot.img
 * v3/v4 puts the kernel at page offset 4096.
 *
 * kallsyms layout assumed (5.15, scripts/kallsyms.c):
 *   kallsyms_offsets[s32 n] | kallsyms_relative_base(u64) | pad | kallsyms_num_syms(u32) | pad
 *   kallsyms_names[] | kallsyms_markers[] | kallsyms_token_table[] | kallsyms_token_index[256]
 */
#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include "../engine/ksymtab_names.h"

static const char *SYM8[8] = {
	"trace_event_reg", "trace_event_reg.cfi_jt", "global_trace", "named_triggers",
	"trigger_hist_cmd", "init_task", "ok_to_free_tracepoints", "selinux_state"
};
static const char *ANCH_POOL[] = {
	/* preferred list, kept in this order for existing devices */
	"add_mm_rss_vec", "zap_pte_range", "unmap_page_range", "unmap_vmas", "unmap_region",
	"__do_munmap", "__vm_munmap", "__arm64_sys_munmap", "invoke_syscall", "el0_svc_common",
	"do_el0_svc", "el0_svc", "el0t_64_sync_handler", "el0t_64_sync",
	/* fallbacks for kernels where LTO inlined part of the munmap chain; the
	 * profile only stores address:size pairs, so any reliably-stacked symbol
	 * works as an anchor. */
	"exit_mmap", "__mmput", "do_munmap", "exit_mm", "do_exit", "dup_mmap",
	"copy_process", "kernel_clone", "__arm64_sys_clone", "do_execveat_common",
	"__arm64_sys_execve", "begin_new_exec", "mmap_region", "__arm64_sys_mmap",
	"handle_mm_fault"
};
#define NSYM 8
#define NANCH 14
#define NAPOOL ((int)(sizeof ANCH_POOL / sizeof ANCH_POOL[0]))
#define NL2 6
static const char *L2N[NL2] = {
	"kptr_restrict", "kprobe_table", "load_module",
	"module_notify_list", "modules_disabled", "modules"
};

static const unsigned char *img;
static size_t img_len;

static uint32_t r32(size_t o) { uint32_t v; memcpy(&v, img + o, 4); return v; }
static int32_t  s32(size_t o) { int32_t v; memcpy(&v, img + o, 4); return v; }
static uint64_t r64(size_t o) { uint64_t v; memcpy(&v, img + o, 8); return v; }

static size_t findmem(const unsigned char *needle, size_t nlen, size_t from, size_t to)
{
	size_t i;
	if (to > img_len) to = img_len;
	for (i = from; i + nlen <= to; i++)
		if (!memcmp(img + i, needle, nlen)) return i;
	return (size_t)-1;
}

/* LZ4 legacy frame: magic u32 0x184C2102, then u32 block_size + block data.
 * Android boot.img kernels are often stored this way (OPPO PJW110 is LZ4). */
static unsigned char *lz4_legacy(const unsigned char *src, size_t slen, size_t *outlen)
{
	size_t ip = 4, op = 0, cap = 64UL << 20;
	unsigned char *out;
	if (slen < 8) return NULL;
	out = malloc(cap);
	if (!out) return NULL;
	while (ip + 4 <= slen) {
		uint32_t bs;
		size_t bend;
		memcpy(&bs, src + ip, 4);
		ip += 4;
		if (!bs) break;
		if (ip + bs > slen) { free(out); return NULL; }
		bend = ip + bs;
		while (ip < bend) {
			unsigned token = src[ip++];
			size_t lit = token >> 4, match;
			unsigned l;
			if (lit == 15) {
				do {
					if (ip >= bend) { free(out); return NULL; }
					l = src[ip++];
					lit += l;
				} while (l == 255);
			}
			if (ip + lit > bend) { free(out); return NULL; }
			while (op + lit > cap) {
				unsigned char *p;
				cap *= 2;
				p = realloc(out, cap);
				if (!p) { free(out); return NULL; }
				out = p;
			}
			memcpy(out + op, src + ip, lit);
			ip += lit; op += lit;
			if (ip >= bend) break;
			if (ip + 2 > bend) { free(out); return NULL; }
			match = (size_t)src[ip] | ((size_t)src[ip + 1] << 8);
			ip += 2;
			if (!match || match > op) { free(out); return NULL; }
			{
				size_t off = match;
				match = token & 0xf;
				if (match == 15) {
					do {
						if (ip >= bend) { free(out); return NULL; }
						l = src[ip++];
						match += l;
					} while (l == 255);
				}
				match += 4;
				while (op + match > cap) {
					unsigned char *p;
					cap *= 2;
					p = realloc(out, cap);
					if (!p) { free(out); return NULL; }
					out = p;
				}
				for (; match; match--) { out[op] = out[op - off]; op++; }
			}
		}
	}
	*outlen = op;
	return out;
}

/* token strings (decoded lazily from token table + index) */
static const char *g_tok[256];

/* decode one compressed name record at *pos; returns record length, 0 on error */
static size_t decode_name(size_t *pos, char *out, size_t outcap)
{
	size_t p = *pos, o = 0, k;
	unsigned len;
	if (p >= img_len) return 0;
	if (img[p] & 0x80) {
		if (p + 1 >= img_len) return 0;
		len = (img[p] & 0x7f) | ((unsigned)img[p + 1] << 7);
		len += 2;
	} else {
		len = img[p] + 1;
	}
	if (len < 1 || p + len > img_len) return 0;
	for (k = 1; k < len; k++) {
		const char *t = g_tok[img[p + k]];
		if (!t) return 0;
		while (*t && o + 1 < outcap) out[o++] = *t++;
	}
	if (o + 1 >= outcap) return 0;
	out[o] = 0;
	*pos = p + len;
	return len;
}

#define NLSYM 11
static const char *LSYM[NLSYM] = {
	"_text",
	"hid_allocate_device",
	"kmem_cache_alloc_trace",
	"prepare_creds",
	"kmem_cache_alloc",
	"event_hist_trigger_func",
	"kfree",
	"hist_field_const.cfi_jt",
	"__arm64_sys_gettid",
	"module_sect_read",
	"destroy_hist_data"
};

static unsigned long sym_addr(int k, unsigned long base, size_t os)
{
	return (unsigned long)(base + (int32_t)s32(os + 4 * (size_t)k));
}

static unsigned long next_sym_addr(int idx, long total, unsigned long base, size_t os)
{
	int j;
	unsigned long a0 = sym_addr(idx, base, os);

	for (j = 1; j < 4096 && (long)idx + j < total; j++) {
		unsigned long aj = sym_addr(idx + j, base, os);
		if (aj > a0) return aj;
	}
	return a0 + 0x8000;
}

static int read_insn32(unsigned long text, unsigned long pc, uint32_t *out)
{
	size_t off;

	if (pc < text) return 0;
	off = (size_t)(pc - text);
	if (off > img_len || img_len - off < 4) return 0;
	memcpy(out, img + off, 4);
	return 1;
}

static int bl_target(uint32_t insn, unsigned long pc, unsigned long *tgt)
{
	int32_t imm;

	if ((insn & 0xfc000000u) != 0x94000000u) return 0;
	imm = (int32_t)(insn << 6) >> 6;
	*tgt = (unsigned long)((int64_t)pc + ((int64_t)imm << 2));
	return 1;
}

static unsigned long find_bl_site(unsigned long text, unsigned long start,
				  unsigned long end, unsigned long target, int last)
{
	unsigned long found = 0, pc;

	for (pc = start; pc + 4 <= end; pc += 4) {
		uint32_t insn;
		unsigned long t;

		if (!read_insn32(text, pc, &insn)) break;
		if (bl_target(insn, pc, &t) && t == target) {
			found = pc + 4;
			if (!last) break;
		}
	}
	return found;
}

/* The ETD free we need is the kfree immediately before destroy_hist_data(). */
static unsigned long find_kfree_before_destroy(unsigned long text,
					       unsigned long start,
					       unsigned long end,
					       unsigned long kfree_addr,
					       unsigned long destroy_addr)
{
	unsigned long pc;

	for (pc = start; pc + 4 <= end; pc += 4) {
		uint32_t insn;
		unsigned long t;
		int back;

		if (!read_insn32(text, pc, &insn)) break;
		if (!bl_target(insn, pc, &t) || t != destroy_addr) continue;
		for (back = 1; back <= 3; back++) {
			uint32_t pi;
			unsigned long pt;
			unsigned long at;

			if (pc < start + (unsigned long)back * 4) break;
			at = pc - (unsigned long)back * 4;
			if (!read_insn32(text, at, &pi)) break;
			if (bl_target(pi, at, &pt) && pt == kfree_addr)
				return at + 4;
		}
	}
	return 0;
}

/*
 * The 97935 profile embeds field offsets of a handful of kernel structs.
 * Before emitting one from an arbitrary Image, check that the Image's BTF
 * still describes the exact 5.15.197 layout the engine was written for.
 * Names/offsets mirror the files under src/profiles/97935/.
 */
struct btf_member_def {
	const char *name;
	unsigned off;
};

struct btf_struct_def {
	const char *name;
	unsigned size;
	const struct btf_member_def *members;
	int nmembers;
};

#define BTF_MEMBERS(name) name, (int)(sizeof(name) / sizeof(name[0]))

static const struct btf_member_def M_HIST_TRIGGER_DATA[] = {
	{"fields", 0x00}, {"n_vals", 0xb0}, {"n_keys", 0xb4},
	{"n_fields", 0xb8}, {"key_size", 0xc4}, {"n_sort_keys", 0xd8},
	{"attrs", 0xe8}, {"map", 0xf0}, {"n_var_refs", 0x180},
	{"n_actions", 0x1c8}, {"n_field_vars", 0x3d0},
	{"n_field_var_str", 0x3d4}, {"n_field_var_hists", 0x5d8},
	{"n_save_vars", 0x7e0}
};
static const struct btf_member_def M_HIST_FIELD[] = {
	{"field", 0x00}, {"flags", 0x08}, {"fn", 0x10}, {"size", 0x1c},
	{"offset", 0x20}, {"is_signed", 0x24}, {"var", 0x50},
	{"constant", 0x98}
};
static const struct btf_member_def M_FTRACE_EVENT_FIELD[] = {
	{"name", 0x10}, {"type", 0x18}, {"filter_type", 0x20},
	{"offset", 0x24}, {"size", 0x28}, {"is_signed", 0x2c}
};
static const struct btf_member_def M_TRACING_MAP[] = {
	{"key_size", 0x00}, {"map_bits", 0x04}, {"map_size", 0x08},
	{"max_elts", 0x0c}, {"map", 0x20}
};
static const struct btf_member_def M_TRACING_MAP_ARRAY[] = {
	{"n_pages", 0x10}, {"pages", 0x18}
};
static const struct btf_member_def M_TRACING_MAP_ENTRY[] = {
	{"key", 0x00}, {"val", 0x08}
};
static const struct btf_member_def M_TRACING_MAP_ELT[] = {
	{"map", 0x00}, {"fields", 0x08}, {"vars", 0x10}, {"var_set", 0x18},
	{"key", 0x20}, {"private_data", 0x28}
};
static const struct btf_member_def M_EVENT_TRIGGER_DATA[] = {
	{"private_data", 0x30}, {"name", 0x50}, {"named_list", 0x58},
	{"named_data", 0x68}
};
static const struct btf_member_def M_IP6_SF_SOCKLIST[] = {
	{"sl_addr", 0x18}
};
static const struct btf_member_def M_CRED[] = {
	{"uid", 0x04}, {"suid", 0x0c}, {"euid", 0x14}, {"fsuid", 0x1c},
	{"securebits", 0x24}, {"cap_permitted", 0x30}, {"cap_effective", 0x38},
	{"cap_bset", 0x40}, {"user", 0x80}
};
static const struct btf_member_def M_USER_STRUCT[] = {
	{"uid", 0x50}
};
static const struct btf_member_def M_UHID_DEVICE[] = {
	{"input_buf", 0x50}
};

static const struct btf_struct_def BTF_STRUCTS[] = {
	{"hist_trigger_data", 0x7e8, BTF_MEMBERS(M_HIST_TRIGGER_DATA)},
	{"hist_field", 0xa8, BTF_MEMBERS(M_HIST_FIELD)},
	{"ftrace_event_field", 0x30, BTF_MEMBERS(M_FTRACE_EVENT_FIELD)},
	{"tracing_map", 0xc8, BTF_MEMBERS(M_TRACING_MAP)},
	{"tracing_map_array", 0x20, BTF_MEMBERS(M_TRACING_MAP_ARRAY)},
	{"tracing_map_entry", 0x10, BTF_MEMBERS(M_TRACING_MAP_ENTRY)},
	{"tracing_map_elt", 0x30, BTF_MEMBERS(M_TRACING_MAP_ELT)},
	{"event_trigger_data", 0x70, BTF_MEMBERS(M_EVENT_TRIGGER_DATA)},
	{"ip6_sf_socklist", 0x18, BTF_MEMBERS(M_IP6_SF_SOCKLIST)},
	{"cred", 0xb0, BTF_MEMBERS(M_CRED)},
	{"user_struct", 0x98, BTF_MEMBERS(M_USER_STRUCT)},
	{"uhid_device", 0x2430, BTF_MEMBERS(M_UHID_DEVICE)},
	{"hid_device", 0x1eb0, NULL, 0}
};

static const char *btf_name_at(const unsigned char *strs, size_t slen,
			       uint32_t off)
{
	if (off >= slen) return NULL;
	if (!memchr(strs + off, 0, slen - off)) return NULL;
	return (const char *)(strs + off);
}

static int btf_parse_check(const unsigned char *types, size_t tlen,
			   const unsigned char *strs, size_t slen,
			   char *why, size_t whysz)
{
	unsigned char seen[sizeof(BTF_STRUCTS) / sizeof(BTF_STRUCTS[0])];
	size_t p = 0, i;

	memset(seen, 0, sizeof(seen));
	while (p < tlen) {
		uint32_t name_off, info, size_type, vlen, kind, kflag;
		size_t extra, j;

		if (tlen - p < 12) return -1;
		memcpy(&name_off, types + p, 4);
		memcpy(&info, types + p + 4, 4);
		memcpy(&size_type, types + p + 8, 4);
		p += 12;
		vlen = info & 0xffffu;
		kind = (info >> 24) & 0x1fu;
		kflag = info >> 31;
		switch (kind) {
		case 1: extra = 4; break;
		case 2: case 7: case 8: case 9: case 10: case 11: case 12:
		case 16: case 18:
			extra = 0; break;
		case 3: extra = 12; break;
		case 4: case 5: extra = (size_t)vlen * 12; break;
		case 6: extra = (size_t)vlen * 8; break;
		case 13: extra = (size_t)vlen * 8; break;
		case 14: case 17: extra = 4; break;
		case 15: extra = (size_t)vlen * 12; break;
		case 19: extra = (size_t)vlen * 12; break;
		default:
			return -1;
		}
		if (extra > tlen - p) return -1;
		if (kind == 4 || kind == 5) {
			const char *sname = btf_name_at(strs, slen, name_off);

			if (sname) {
				for (i = 0; i < sizeof(BTF_STRUCTS) / sizeof(BTF_STRUCTS[0]); i++) {
					const struct btf_struct_def *sd = &BTF_STRUCTS[i];
					int good;

					if (strcmp(sname, sd->name) || size_type != sd->size)
						continue;
					good = 1;
					for (j = 0; j < (size_t)sd->nmembers; j++) {
						int found = 0;
						size_t k;

						for (k = 0; k < vlen; k++) {
							uint32_t mno, moff;
							const char *mn;
							unsigned boff;

							memcpy(&mno, types + p + 12 * k, 4);
							memcpy(&moff, types + p + 12 * k + 8, 4);
							mn = btf_name_at(strs, slen, mno);
							if (!mn || strcmp(mn, sd->members[j].name))
								continue;
							boff = kflag ? (moff & 0xffffffu) : moff;
							if (boff == sd->members[j].off * 8)
								found = 1;
							break;
						}
						if (!found) {
							good = 0;
							break;
						}
					}
					if (good) seen[i] = 1;
				}
			}
		}
		p += extra;
	}
	if (p != tlen) return -1;
	for (i = 0; i < sizeof(BTF_STRUCTS) / sizeof(BTF_STRUCTS[0]); i++) {
		if (!seen[i]) {
			snprintf(why, whysz, "BTF struct %s layout mismatch",
				 BTF_STRUCTS[i].name);
			return -1;
		}
	}
	return 0;
}

static int btf_validate_layout(char *why, size_t whysz)
{
	static const unsigned char magic[2] = {0x9f, 0xeb};
	char last[160] = "BTF not found";
	size_t pos = 0, at;

	while ((at = findmem(magic, sizeof(magic), pos, img_len)) != (size_t)-1) {
		uint32_t hdr_len, type_off, type_len, str_off, str_len;
		size_t base, tpos, spos;
		char msg[160];

		pos = at + 1;
		if (img_len - at < 24 || img[at + 2] != 1) continue;
		memcpy(&hdr_len, img + at + 4, 4);
		memcpy(&type_off, img + at + 8, 4);
		memcpy(&type_len, img + at + 12, 4);
		memcpy(&str_off, img + at + 16, 4);
		memcpy(&str_len, img + at + 20, 4);
		if (hdr_len < 24 || hdr_len > img_len - at) continue;
		base = at + hdr_len;
		if (type_off > img_len - base) continue;
		tpos = base + type_off;
		if (type_len > img_len - tpos) continue;
		if (str_off > img_len - base) continue;
		spos = base + str_off;
		if (str_len > img_len - spos) continue;
		if (btf_parse_check(img + tpos, type_len, img + spos, str_len,
				    msg, sizeof(msg)) == 0)
			return 0;
		snprintf(last, sizeof(last), "%s", msg);
	}
	snprintf(why, whysz, "%s", last);
	return -1;
}

int main(int argc, char **argv)
{
	unsigned char *buf;
	size_t n, kern_off = 0, kern_len;
	size_t tok_tab = 0, tok_end = 0, markers = 0;
	unsigned long tok_off[256];
	const char *file;
	int i, j, with97935 = 0;

	if (argc >= 3 && !strcmp(argv[1], "--all")) {
		with97935 = 1;
		file = argv[2];
	} else if (argc >= 2) {
		file = argv[1];
	} else {
		fprintf(stderr, "usage: %s [--all] <boot.img|Image>\n", argv[0]);
		return 2;
	}
	{
		FILE *f = fopen(file, "rb");
		if (!f) { perror(file); return 2; }
		fseek(f, 0, SEEK_END); n = (size_t)ftell(f); fseek(f, 0, SEEK_SET);
		buf = malloc(n);
		if (!buf || fread(buf, 1, n, f) != n) { fprintf(stderr, "read failed\n"); return 2; }
		fclose(f);
	}
	if (n > 44 && !memcmp(buf, "ANDROID!", 8)) {
		uint32_t ksize, hv, page = 0;
		memcpy(&ksize, buf + 8, 4);
		memcpy(&hv, buf + 40, 4);
		if (hv >= 3) kern_off = 4096;
		else { memcpy(&page, buf + 36, 4); kern_off = page ? page : 2048; }
		if (kern_off + ksize > n || ksize == 0) { fprintf(stderr, "bad boot header\n"); return 2; }
		kern_len = ksize;
	} else {
		kern_len = n;	/* raw Image */
	}
	if (kern_len > 16 && buf[kern_off] == 0x1f && buf[kern_off + 1] == 0x8b) {
		fprintf(stderr, "kernel is gzip-compressed; use a raw Image (gzip -dc Image.gz)\n");
		return 2;
	}
	if (kern_len >= 4 && buf[kern_off] == 0x02 && buf[kern_off + 1] == 0x21 &&
	    buf[kern_off + 2] == 0x4c && buf[kern_off + 3] == 0x18) {
		size_t olen = 0;
		unsigned char *d = lz4_legacy(buf + kern_off, kern_len, &olen);
		if (!d) { fprintf(stderr, "lz4 kernel decompression failed\n"); return 2; }
		if (getenv("BS_DEBUG")) fprintf(stderr, "DBG lz4 -> %zu bytes\n", olen);
		img = d; img_len = olen;
	} else {
		img = buf + kern_off; img_len = kern_len;
	}

	/* ---- 1. token table: digits 0..9 at their ASCII token positions */
	{
		unsigned char seq[20];
		size_t cand[64], nc = 0, pos;
		for (i = 0; i < 10; i++) { seq[2 * i] = (unsigned char)('0' + i); seq[2 * i + 1] = 0; }
		pos = 0;
		while ((pos = findmem(seq, sizeof seq, pos + 1, img_len)) != (size_t)-1) {
			size_t after = pos + sizeof seq;
			unsigned char c0 = after < img_len ? img[after] : 0;
			if (c0 == ':') continue;
			if (c0 == 0 && after + 1 < img_len && img[after + 1] <= 2) continue;
			if (after + 6 <= img_len && !memcmp(img + after, "ASCII\0", 6)) continue;
			if (nc < 64) cand[nc++] = pos;
		}
		if (nc != 1) {
			size_t pick = (size_t)-1; int np = 0;
			for (i = 0; i < (int)nc; i++) {
				size_t a = cand[i] + sizeof seq;
				unsigned char c0 = a < img_len ? img[a] : 0;
				if ((c0 >= '0' && c0 <= '9') || (c0 >= 'a' && c0 <= 'z') || (c0 >= 'A' && c0 <= 'Z')) { pick = cand[i]; np++; }
			}
			if (np == 1) { cand[0] = pick; nc = 1; }
		}
		if (nc != 1) { fprintf(stderr, "kallsyms token table: %zu candidates\n", nc); return 3; }
		pos = cand[0] - 1;	/* NUL of token 47 */
		for (i = 0; i < 48; i++) {
			for (j = 0; j < 50; j++) {
				if (pos == 0) break;
				pos--;
				if (img[pos] == 0 || img[pos] > 'z') break;
			}
		}
		pos += 1;
		pos += (4 - pos % 4) % 4;
		tok_tab = pos;
		/* parse 256 tokens + find token_index (256 u16) after the table */
		{
			size_t tp = tok_tab, q;
			for (i = 0; i < 256; i++) {
				tok_off[i] = (unsigned long)(tp - tok_tab);
				tp += strlen((const char *)img + tp) + 1;
			}
			tok_end = tp;
			for (q = tok_end; q + 512 <= tok_end + 768 && q + 512 <= img_len; q++) {
				int ok = 1;
				for (i = 0; i < 256; i++) {
					uint16_t v; memcpy(&v, img + q + 2 * i, 2);
					if (v != tok_off[i]) { ok = 0; break; }
				}
				if (ok) { tok_end = q; break; }	/* index starts here */
			}
			if (q + 512 > img_len) { fprintf(stderr, "kallsyms token index not found\n"); return 3; }
			for (i = 0; i < 256; i++) g_tok[i] = (const char *)img + tok_tab + tok_off[i];
		}
	}

	/* ---- 2. markers (u32, starts with 0, rising) just before the token table */
	{
		size_t q = tok_tab;
		uint32_t a = 0, b = 0, c = 0, d = 0;
		markers = (size_t)-1;
		while (q >= 16) {
			q -= 4;
			if (r32(q) == 0 && r32(q + 4) > 0) {
				a = r32(q); b = r32(q + 4); c = r32(q + 8); d = r32(q + 12);
				if (b > a + 0x100 && b < a + 0x40000 && c > b && c < b + 0x40000 && d > c && d < c + 0x40000) { markers = q; break; }
			}
		}
		if (markers == (size_t)-1) { fprintf(stderr, "kallsyms markers not found\n"); return 3; }
		if (getenv("BS_DEBUG")) fprintf(stderr, "DBG tok_tab=0x%zx tok_end=0x%zx markers=0x%zx\n", tok_tab, tok_end, markers);
	}

	/* ---- 3. names: length = last nonzero marker; parse to count symbols */
	{
		uint32_t last = 0;
		size_t q = markers, names_off;
		while (q + 4 <= tok_tab) {
			uint32_t v = r32(q);
			if (v) last = v;
			q += 4;
		}
		names_off = markers - last;
		names_off += (4 - names_off % 4) % 4;
		if (getenv("BS_DEBUG")) fprintf(stderr, "DBG last_marker=0x%x names_off=0x%zx\n", last, names_off);
		{
			size_t no = 0, w = 0, os = 0;
			uint64_t base = 0;
			long cnt = 0;
			int found = 0;
			/* the approximate position is inside the first block; walk back (4-byte aligned) to the
			 * first record, which is "_text" (the lowest symbol, kallsyms is address-sorted) */
			size_t lo = names_off > 0x8000 ? names_off - 0x8000 : 0;
			for (size_t c = names_off; c >= lo && c > 0; c -= 4) {
				size_t pp = c;
				char nm[512];
				size_t adv = decode_name(&pp, nm, sizeof nm);
				if (getenv("BS_DEBUG") && c > names_off - 0x500 && c <= names_off) fprintf(stderr, "DBG c=0x%zx adv=%zu nm=%s\n", c, adv, adv ? nm : "?");
				if (!adv || strcmp(nm, "T_text")) {
					if (c < 4) break;
					continue;
				}
				/* full parse from here to markers */
				{
					size_t p2 = c; long k = 0; int bad = 0;
					while (p2 < markers) {
						if (!decode_name(&p2, nm, sizeof nm)) { bad = 1; break; }
						/* kallsyms_names is followed by zero padding up to
						 * the next section; zero-length records are not symbols. */
						if (!nm[0]) continue;
						k++;
					}
					if (bad || p2 != markers || k < 256) continue;
					cnt = k;
					no = c;
					if (getenv("BS_DEBUG")) fprintf(stderr, "DBG names @0x%zx cnt=%ld\n", c, k);
					/* find num_syms u32 + relative_base + offsets before names */
					{
						uint32_t enc = (uint32_t)cnt;
						size_t win_start = c > 320 ? c - 320 : 0;
						for (w = win_start; w + 4 <= c; w++) {
							if (r32(w) != enc) continue;
							for (int pad = 0; pad <= 16 && !found; pad += 4) {
								long ro = (long)w - 8 - pad;
								long osl;
								if (ro < 8) continue;
								if ((r64((size_t)ro) >> 48) != 0xffff) continue;
								for (int gap = 0; gap <= 16; gap += 4) {
									osl = ro - 4 * cnt - gap;
									if (osl < 0 || (osl & 3)) continue;
									if (s32((size_t)osl) != 0) continue;
									base = r64((size_t)ro); os = (size_t)osl;
									found = 1;
									break;
								}
							}
							if (found) break;
						}
					}
					if (found) break;
				}
			}
			if (!found) { fprintf(stderr, "kallsyms names/offsets not found\n"); return 3; }

			/* ---- 4. resolve targets */
			{
				unsigned long got[NSYM] = {0}, alink[NANCH] = {0}, asize[NANCH] = {0};
				unsigned long got_l2[NL2] = {0}, got_ks[KSYM_NAMES_N] = {0};
				unsigned long got_ls[NLSYM] = {0};
				int idx8[NSYM], idxp[NAPOOL], idx_l2[NL2], idx_ks[KSYM_NAMES_N];
				int idx_ls[NLSYM];
				int nks = (int)KSYM_NAMES_N;
				long total = cnt, k;
				char nm[512];
				size_t pp;
				for (i = 0; i < NSYM; i++) idx8[i] = -1;
				for (i = 0; i < NAPOOL; i++) idxp[i] = -1;
				for (i = 0; i < NL2; i++) idx_l2[i] = -1;
				for (i = 0; i < nks; i++) idx_ks[i] = -1;
				for (i = 0; i < NLSYM; i++) idx_ls[i] = -1;
				pp = no;
				for (k = 0; k < total; k++) {
					if (!decode_name(&pp, nm, sizeof nm)) { fprintf(stderr, "name decode failed at %ld\n", k); return 3; }
					{
						const char *name = nm + 1;
						for (i = 0; i < NSYM; i++) if (idx8[i] < 0 && !strcmp(name, SYM8[i])) idx8[i] = (int)k;
						for (i = 0; i < NAPOOL; i++) if (idxp[i] < 0 && !strcmp(name, ANCH_POOL[i])) idxp[i] = (int)k;
						for (i = 0; i < NL2; i++) if (idx_l2[i] < 0 && !strcmp(name, L2N[i])) idx_l2[i] = (int)k;
						for (i = 0; i < nks; i++) if (idx_ks[i] < 0 && !strcmp(name, KSYM_NAMES[i])) idx_ks[i] = (int)k;
						if (with97935)
							for (i = 0; i < NLSYM; i++)
								if (idx_ls[i] < 0 && !strcmp(name, LSYM[i])) idx_ls[i] = (int)k;
					}
				}
				/* addresses: addr(k) = base + (s32)offsets[k] */
				for (i = 0; i < NSYM; i++)
					if (idx8[i] >= 0) got[i] = (unsigned long)(base + (int32_t)s32(os + 4 * (size_t)idx8[i]));
				for (i = 0; i < NL2; i++)
					if (idx_l2[i] >= 0) got_l2[i] = (unsigned long)(base + (int32_t)s32(os + 4 * (size_t)idx_l2[i]));
				for (i = 0; i < nks; i++)
					if (idx_ks[i] >= 0) got_ks[i] = (unsigned long)(base + (int32_t)s32(os + 4 * (size_t)idx_ks[i]));
				for (i = 0; i < NLSYM; i++)
					if (idx_ls[i] >= 0) got_ls[i] = sym_addr(idx_ls[i], (unsigned long)base, os);
				{
					int ai = 0;
					for (i = 0; i < NAPOOL && ai < NANCH; i++) {
						int a; unsigned long a0, nxt = 0;
						if (idxp[i] < 0) continue;
						a = idxp[i];
						a0 = (unsigned long)(base + (int32_t)s32(os + 4 * (size_t)a));
						/* next symbol with a larger address gives the size (bounded) */
						for (j = 1; j < 4096 && a + j < total; j++) {
							unsigned long aj = (unsigned long)(base + (int32_t)s32(os + 4 * (size_t)(a + j)));
							if (aj > a0) { nxt = aj; break; }
						}
						alink[ai] = a0;
						asize[ai] = (nxt > a0 && nxt - a0 < 0x8000) ? nxt - a0 : 0x400;
						if (asize[ai] < 0x40) asize[ai] = 0x40;
						if (getenv("BS_DEBUG")) fprintf(stderr, "DBG anchor.%d %s=0x%lx:0x%lx\n", ai, ANCH_POOL[i], alink[ai], asize[ai]);
						ai++;
					}
				}
				{
					int got8 = 0, gota = 0, gotl2 = 0, gotks = 0;
					for (i = 0; i < NSYM; i++) if (got[i]) got8++;
					for (i = 0; i < NANCH; i++) if (alink[i]) gota++;
					for (i = 0; i < NL2; i++) if (got_l2[i]) gotl2++;
					for (i = 0; i < nks; i++) if (got_ks[i]) gotks++;
					if (got8 != NSYM) {
						fprintf(stderr, "only %d/%d symbols found in the image\n", got8, NSYM);
						return 4;
					}
					if (gotl2 != NL2) {
						fprintf(stderr, "only %d/%d L2 symbols found:", gotl2, NL2);
						for (i = 0; i < NL2; i++) if (!got_l2[i]) fprintf(stderr, " %s", L2N[i]);
						fprintf(stderr, "\n");
						return 4;
					}
					if (gota != NANCH) {
						fprintf(stderr, "only %d/%d anchors found\n", gota, NANCH);
						return 4;
					}
					if (gotks != nks) {
						fprintf(stderr, "only %d/%d manager-import symbols found:", gotks, nks);
						for (i = 0; i < nks; i++) if (!got_ks[i]) fprintf(stderr, " %s", KSYM_NAMES[i]);
						fprintf(stderr, "\n");
						return 4;
					}
					{
						char rel[160] = "unknown";
						char ver[224] = "";
						size_t q2;
						for (q2 = 0; q2 + 14 < img_len; q2++) {
							if (!memcmp(img + q2, "Linux version ", 14)) {
								size_t e = q2 + 14, o = 0;
								if (e >= img_len || img[e] < '0' || img[e] > '9') continue;	/* skip printf format strings */
								while (e < img_len && img[e] > ' ' && img[e] != '(' && o + 1 < sizeof rel) rel[o++] = (char)img[e++];
								rel[o] = 0;
								break;
							}
						}
						printf("# juzi link profile — from %s (%ld symbols)\n", file, total);
						printf("format=2\nkind=link\nrelease=%s\n", rel);
						if (strcmp(rel, "unknown")) {
							size_t rl = strlen(rel), q3 = 0;
							while (rl && (q3 = findmem((const unsigned char *)rel, rl, q3, img_len)) != (size_t)-1) {
								if (q3 + rl + 4 < img_len && img[q3 + rl] == ' ' &&
								    !memcmp(img + q3 + rl + 1, "SMP", 3)) {
									size_t e = q3, o = 0;
									while (e < img_len && img[e] && o + 1 < sizeof ver) ver[o++] = (char)img[e++];
									ver[o] = 0;
									break;
								}
								q3++;
							}
							if (ver[0]) printf("vermagic=%s\n", ver);
							else fprintf(stderr, "note: vermagic not found; engine default will be used\n");
						}
						/* OPlus (OPPO / OnePlus / realme) kernels use the
						 * "android13-8-o" release suffix.  A boot.img-imported
						 * profile must select the same ColorOS-safe policy as
						 * the bundled preset: no vivo helper modules and
						 * CAPS-only fake credentials.  Without these flags a
						 * successful import would fall back to euid=0 writes
						 * and can trip ColorOS's security guard. */
						if (strstr(rel, "android13-8-o")) {
							printf("helpers=0\n");
							printf("fsuid_only=1\n");
							printf("caps_only=1\n");
						}
						for (i = 0; i < NSYM; i++) printf("%s=0x%lx\n", SYM8[i], got[i]);
						for (i = 0; i < NANCH; i++) printf("anchor.%d=0x%lx:0x%lx\n", i, alink[i], asize[i]);
						for (i = 0; i < NL2; i++) printf("l2.%s=0x%lx\n", L2N[i], got_l2[i]);
						for (i = 0; i < nks; i++) printf("sym.%s=0x%lx\n", KSYM_NAMES[i], got_ks[i]);
						if (with97935) {
							int ok = 1;
							char why[160] = "";
							unsigned long hid_site = 0, cred_site = 0, kfree_site = 0;

							if (!strstr(rel, "5.15.197")) {
								ok = 0;
								snprintf(why, sizeof(why), "unsupported release %s", rel);
							}
							for (i = 0; ok && i < NLSYM; i++) {
								if (!got_ls[i]) {
									ok = 0;
									snprintf(why, sizeof(why), "missing symbol %s", LSYM[i]);
								}
							}
							if (ok) {
								unsigned long text = got_ls[0];

								hid_site = find_bl_site(text, got_ls[1],
									next_sym_addr(idx_ls[1], total, (unsigned long)base, os),
									got_ls[2], 0);
								if (!hid_site) {
									ok = 0;
									snprintf(why, sizeof(why), "hid_allocate_device alloc call not found");
								}
								cred_site = find_bl_site(text, got_ls[3],
									next_sym_addr(idx_ls[3], total, (unsigned long)base, os),
									got_ls[4], 0);
								if (!cred_site) {
									ok = 0;
									snprintf(why, sizeof(why), "prepare_creds alloc call not found");
								}
								kfree_site = find_kfree_before_destroy(text, got_ls[5],
									next_sym_addr(idx_ls[5], total, (unsigned long)base, os),
									got_ls[6], got_ls[10]);
								if (!kfree_site) {
									ok = 0;
									snprintf(why, sizeof(why), "event_hist_trigger_func ETD free not found");
								}
							}
							if (ok && btf_validate_layout(why, sizeof(why)) != 0)
								ok = 0;
							if (ok) {
								printf("# juzi 97935 extension\n");
								printf("symbol.hid_alloc_site=0x%lx\n", hid_site);
								printf("symbol.hist_field_const=0x%lx\n", got_ls[7]);
								printf("symbol.hist_kfree_site=0x%lx\n", kfree_site);
								printf("leak.cred_site_low21=0x%lx\n", cred_site & 0x1fffffUL);
							} else {
								fprintf(stderr, "97935: %s\n", why);
							}
						}
					}
				}
			}
		}
	}
	return 0;
}
