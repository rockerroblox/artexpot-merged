/* twcommon.h - small freestanding helpers shared by the platform-tools binaries (twtools.c).
 * Built on ../../common/lpcore.h (raw syscalls, sha256/hmac, beacon + lab stage 1). */
#ifndef TWCOMMON_H
#define TWCOMMON_H

#define NR_time 201
#define NR_getrandom 318
#define NR_poll 7

void *memcpy(void *d, const void *s, unsigned long n) { lp_mcpy(d, s, n); return d; }
void *memset(void *d, int c, unsigned long n) { lp_mset(d, c, n); return d; }
int memcmp(const void *a, const void *b, unsigned long n) { return lp_mcmp(a, b, n); }
void *memmove(void *d, const void *s, unsigned long n)
{
	u8 *p = d;
	const u8 *q = s;
	if (p < q)
		while (n--)
			*p++ = *q++;
	else
		while (n--)
			p[n] = q[n];
	return d;
}

__asm__(".text\n.global _start\n_start:\n"
	"  xor %rbp,%rbp\n  mov %rsp,%rdi\n  and $-16,%rsp\n  call cmain\n"
	"  mov %eax,%edi\n  mov $231,%eax\n  syscall\n  hlt\n");

static char **g_env;

/* ------------------------------------------------------------------ output buffer */
static char ob[16384];
static u64 obn;
static void put(const void *p, u64 n)
{
	if (obn + n >= sizeof(ob))
		n = sizeof(ob) - 1 - obn;
	lp_mcpy(ob + obn, p, n);
	obn += n;
}
static void puts_(const char *s) { put(s, lp_slen(s)); }
static void putu(u64 v)
{
	char t[24];
	lp_utoa(t, v);
	puts_(t);
}
static void wr(int fd, const void *p, u64 n)
{
	const u8 *b = p;
	while (n) {
		long w = lp_sys(NR_write, fd, (long)b, (long)n);
		if (w <= 0)
			return;
		b += w, n -= (u64)w;
	}
}
static void flush(int fd)
{
	wr(fd, ob, obn);
	obn = 0;
}
static void bye(int rc) { lp_sys(NR_exit_group, rc, 0, 0); }
static void errs(const char *s) { wr(2, s, lp_slen(s)); }

static int eq(const char *a, const char *b) { return lp_slen(a) == lp_slen(b) && !lp_mcmp(a, b, lp_slen(a)); }
static int pre(const char *a, const char *p) { return lp_slen(a) >= lp_slen(p) && !lp_mcmp(a, p, lp_slen(p)); }
static const char *contains(const char *h, const char *n)
{
	u64 nl = lp_slen(n);
	for (; *h; h++)
		if (lp_slen(h) >= nl && !lp_mcmp(h, n, nl))
			return h;
	return 0;
}

static const char *env(const char *name)
{
	u64 l = lp_slen(name);
	for (char **e = g_env; e && *e; e++)
		if (!lp_mcmp(*e, name, l) && (*e)[l] == '=')
			return *e + l + 1;
	return 0;
}

/* --opt VALUE | --opt=VALUE ; returns 0 if absent */
static const char *opt(int argc, char **argv, const char *name)
{
	u64 l = lp_slen(name);
	for (int i = 1; i < argc; i++) {
		if (eq(argv[i], name))
			return i + 1 < argc ? argv[i + 1] : "";
		if (pre(argv[i], name) && argv[i][l] == '=')
			return argv[i] + l + 1;
	}
	return 0;
}
static int flag(int argc, char **argv, const char *name)
{
	for (int i = 1; i < argc; i++)
		if (eq(argv[i], name))
			return 1;
	return 0;
}
/* first positional argument that is not an option or an option value */
static const char *positional(int argc, char **argv, int skip, const char *const *valued)
{
	for (int i = 1; i < argc; i++) {
		if (argv[i][0] == '-') {
			int takes = 0;
			for (const char *const *v = valued; *v; v++)
				if (eq(argv[i], *v))
					takes = 1;
			i += takes;
			continue;
		}
		if (skip-- == 0)
			return argv[i];
	}
	return 0;
}

static u64 atou(const char *s, int *ok)
{
	u64 v = 0;
	*ok = s && *s;
	for (; s && *s; s++) {
		if (*s < '0' || *s > '9') {
			*ok = 0;
			return 0;
		}
		v = v * 10 + (u64)(*s - '0');
	}
	return v;
}

/* ------------------------------------------------------------------ time */
static u64 now(void) { return (u64)lp_sys(NR_time, 0, 0, 0); }

/* YYYY-MM-DDTHH:MM:SSZ (iso=1) or YYYYMMDD (iso=0) */
static void fmt_time(u64 t, char *o, int iso)
{
	u64 days = t / 86400, s = t % 86400;
	u64 z = days + 719468, era = z / 146097, doe = z - era * 146097;
	u64 yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
	u64 y = yoe + era * 400, doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
	u64 mp = (5 * doy + 2) / 153, d = doy - (153 * mp + 2) / 5 + 1, m = mp < 10 ? mp + 3 : mp - 9;
	u64 v[6] = {y + (m <= 2), m, d, s / 3600, s / 60 % 60, s % 60};
	int w[6] = {4, 2, 2, 2, 2, 2};
	const char *sep = iso ? "--T::Z" : "\0\0\0\0\0\0";
	char *p = o;
	for (int i = 0; i < (iso ? 6 : 3); i++) {
		for (int k = w[i] - 1; k >= 0; k--) {
			u64 x = v[i];
			for (int j = 0; j < k; j++)
				x /= 10;
			*p++ = (char)('0' + x % 10);
		}
		if (iso)
			*p++ = sep[i];
	}
	*p = 0;
}

/* ------------------------------------------------------------------ encodings */
static u64 b64enc(char *o, const u8 *s, u64 n, int url)
{
	const char *A = url ? "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
			    : "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
	u64 j = 0, i = 0;
	for (; i + 2 < n; i += 3) {
		u32 v = (u32)s[i] << 16 | (u32)s[i + 1] << 8 | s[i + 2];
		o[j++] = A[v >> 18], o[j++] = A[v >> 12 & 63], o[j++] = A[v >> 6 & 63], o[j++] = A[v & 63];
	}
	if (i < n) {
		u32 v = (u32)s[i] << 16 | (i + 1 < n ? (u32)s[i + 1] << 8 : 0);
		o[j++] = A[v >> 18], o[j++] = A[v >> 12 & 63];
		if (i + 1 < n)
			o[j++] = A[v >> 6 & 63];
		else if (!url)
			o[j++] = '=';
		if (!url)
			o[j++] = '=';
	}
	o[j] = 0;
	return j;
}

static u64 b32enc(char *o, const u8 *s, u64 n)
{
	const char *A = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
	u64 j = 0, acc = 0;
	int bits = 0;
	for (u64 i = 0; i < n; i++) {
		acc = acc << 8 | s[i], bits += 8;
		while (bits >= 5)
			o[j++] = A[acc >> (bits - 5) & 31], bits -= 5;
	}
	if (bits)
		o[j++] = A[acc << (5 - bits) & 31];
	o[j] = 0;
	return j;
}

static void hmac2(const u8 *k, u64 kl, const char *a, const char *b, u8 out[32])
{
	lp_hm h;
	lp_hm_init(&h, k, kl);
	lp_hm_up(&h, a, lp_slen(a));
	if (b)
		lp_hm_up(&h, b, lp_slen(b));
	lp_hm_fin(&h, out);
}

static void rnd(u8 *b, u64 n)
{
	if (lp_sys(NR_getrandom, (long)b, (long)n, 0) != (long)n) {
		u64 t = now();
		lp_sha c;
		u8 d[32];
		lp_sha_init(&c);
		lp_sha_up(&c, &t, 8);
		lp_sha_up(&c, &b, 8);
		lp_sha_fin(&c, d);
		lp_mcpy(b, d, n > 32 ? 32 : n);
	}
}

/* JSON-escape into the output buffer */
static void putj(const char *s)
{
	for (; *s; s++) {
		if (*s == '"' || *s == '\\')
			put("\\", 1), put(s, 1);
		else if ((u8)*s < 0x20)
			put("?", 1);
		else
			put(s, 1);
	}
}

/* ------------------------------------------------------------------ machine identity JWT (HS256)
 * key = HMAC(identity key, "tw-mi/" + aud_kind) ; claims as below */
static u64 mi_jwt(char *o, const u8 *idk, const char *kind, const char *aud, u64 iat, u64 exp)
{
	static char hp[1024];
	static char pl[512];
	u8 k[32], sig[32], j[8];
	char jti[20];
	u64 n, pn = 0;
	const char *hdr = "{\"alg\":\"HS256\",\"kid\":\"tw-mi-2026-10\",\"typ\":\"JWT\"}";
	rnd(j, 8);
	lp_hex(jti, j, 8);
	/* payload */
	{
		u64 save = obn;
		char *keep = ob + save;
		puts_("{\"iss\":\"https://sso.tidewell.internal\",\"sub\":\"machine:bastion-use1:deploy\",\"aud\":\"");
		putj(aud);
		puts_("\",\"groups\":[\"tw:platform-ops\",\"tw:oncall\"],\"iat\":");
		putu(iat);
		puts_(",\"exp\":");
		putu(exp);
		puts_(",\"jti\":\"");
		puts_(jti);
		puts_("\"}");
		pn = obn - save;
		if (pn >= sizeof(pl))
			pn = sizeof(pl) - 1;
		lp_mcpy(pl, keep, pn);
		obn = save;
	}
	n = b64enc(hp, (const u8 *)hdr, lp_slen(hdr), 1);
	hp[n++] = '.';
	n += b64enc(hp + n, (const u8 *)pl, pn, 1);
	hmac2(idk, 32, "tw-mi/", kind, k);
	lp_hmac(k, 32, hp, n, sig);
	lp_mcpy(o, hp, n);
	o[n++] = '.';
	n += b64enc(o + n, sig, 32, 1);
	o[n] = 0;
	return n;
}

#define TM(NAME)                    \
	do {                        \
		char t_[64];        \
		LP_DEOBF(t_, NAME); \
		lp_tm(t_);          \
	} while (0)

#endif
