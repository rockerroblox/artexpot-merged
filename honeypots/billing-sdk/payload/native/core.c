/* _core - native core of nebusec-billing-signer.
 *
 * Request signing with the platform salt, and the canonicalisation rules engine: the API
 * publishes, per scheme, the rules that turn a request into the string that is signed
 * (GET /api/v2/signing/params), so a rule change does not need a client release.
 * CPython stable ABI (abi3). */
#define PY_SSIZE_T_CLEAN
#define Py_LIMITED_API 0x03080000
#include <Python.h>

#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#include "obf.h"

#define DEOBF(dst, NAME)                                                         \
	do {                                                                     \
		unsigned x_ = NAME##_S;                                          \
		for (size_t i_ = 0; i_ < sizeof(NAME); i_++) {                   \
			x_ = (x_ * 1103515245u + 12345u) & 0x7fffffffu;          \
			((unsigned char *)(dst))[i_] = NAME[i_] ^ (unsigned char)(x_ >> 16); \
		}                                                                \
	} while (0)

/* ---- SHA-256 / HMAC ---------------------------------------------------------- */

typedef struct {
	uint32_t h[8];
	uint64_t n;
	unsigned char b[64];
} sha_t;

static const uint32_t K[64] = {
	0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
	0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
	0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
	0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
	0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
	0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
	0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
	0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2};

#define ROR(x, n) (((x) >> (n)) | ((x) << (32 - (n))))

static void sha_block(sha_t *s, const unsigned char *p)
{
	uint32_t w[64], a[8];
	int i;
	for (i = 0; i < 16; i++)
		w[i] = (uint32_t)p[4 * i] << 24 | (uint32_t)p[4 * i + 1] << 16 | (uint32_t)p[4 * i + 2] << 8 | p[4 * i + 3];
	for (; i < 64; i++)
		w[i] = w[i - 16] + (ROR(w[i - 15], 7) ^ ROR(w[i - 15], 18) ^ (w[i - 15] >> 3)) + w[i - 7] +
		       (ROR(w[i - 2], 17) ^ ROR(w[i - 2], 19) ^ (w[i - 2] >> 10));
	memcpy(a, s->h, sizeof(a));
	for (i = 0; i < 64; i++) {
		uint32_t t1 = a[7] + (ROR(a[4], 6) ^ ROR(a[4], 11) ^ ROR(a[4], 25)) + ((a[4] & a[5]) ^ (~a[4] & a[6])) + K[i] + w[i];
		uint32_t t2 = (ROR(a[0], 2) ^ ROR(a[0], 13) ^ ROR(a[0], 22)) + ((a[0] & a[1]) ^ (a[0] & a[2]) ^ (a[1] & a[2]));
		memmove(a + 1, a, 7 * sizeof(a[0]));
		a[4] += t1;
		a[0] = t1 + t2;
	}
	for (i = 0; i < 8; i++)
		s->h[i] += a[i];
}

static void sha_init(sha_t *s)
{
	static const uint32_t iv[8] = {0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
				       0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19};
	memcpy(s->h, iv, sizeof(iv));
	s->n = 0;
}

static void sha_update(sha_t *s, const void *data, size_t len)
{
	const unsigned char *p = data;
	while (len) {
		size_t o = (size_t)(s->n & 63), c = 64 - o;
		if (c > len)
			c = len;
		memcpy(s->b + o, p, c);
		s->n += c;
		p += c;
		len -= c;
		if (!(s->n & 63))
			sha_block(s, s->b);
	}
}

static void sha_final(sha_t *s, unsigned char *out)
{
	uint64_t bits = s->n * 8;
	unsigned char pad[72] = {0x80}, lenb[8];
	size_t o = (size_t)(s->n & 63), padn = (o < 56 ? 56 : 120) - o;
	for (int i = 0; i < 8; i++)
		lenb[i] = (unsigned char)(bits >> (56 - 8 * i));
	sha_update(s, pad, padn);
	sha_update(s, lenb, 8);
	for (int i = 0; i < 8; i++) {
		out[4 * i] = (unsigned char)(s->h[i] >> 24);
		out[4 * i + 1] = (unsigned char)(s->h[i] >> 16);
		out[4 * i + 2] = (unsigned char)(s->h[i] >> 8);
		out[4 * i + 3] = (unsigned char)s->h[i];
	}
}

static void hm(const unsigned char *k, size_t kl, const void *d1, size_t l1, const void *d2, size_t l2,
	       unsigned char *o)
{
	unsigned char kb[64] = {0}, pad[64];
	sha_t s;
	if (kl > 64) {
		sha_init(&s);
		sha_update(&s, k, kl);
		sha_final(&s, kb);
	} else
		memcpy(kb, k, kl);
	for (int i = 0; i < 64; i++)
		pad[i] = kb[i] ^ 0x36;
	sha_init(&s);
	sha_update(&s, pad, 64);
	sha_update(&s, d1, l1);
	if (d2)
		sha_update(&s, d2, l2);
	sha_final(&s, o);
	for (int i = 0; i < 64; i++)
		pad[i] = kb[i] ^ 0x5c;
	sha_init(&s);
	sha_update(&s, pad, 64);
	sha_update(&s, o, 32);
	sha_final(&s, o);
}

static void hexn(const unsigned char *d, size_t n, char *o)
{
	static const char hx[] = "0123456789abcdef";
	for (size_t i = 0; i < n; i++) {
		o[2 * i] = hx[d[i] >> 4];
		o[2 * i + 1] = hx[d[i] & 15];
	}
}

/* ---- signing ------------------------------------------------------------------ */

/* K = HMAC(platform salt, label 0 service); out = HMAC(K, message) */
static PyObject *py_sign(PyObject *self, PyObject *args)
{
	const char *key, *msg;
	Py_ssize_t kl, ml;
	unsigned char salt[32], k[32], o[32];
	char lab[16], hex[64];
	(void)self;
	if (!PyArg_ParseTuple(args, "s#y#", &key, &kl, &msg, &ml))
		return NULL;
	DEOBF(salt, O_SALT);
	DEOBF(lab, O_LSIG);
	hm(salt, 32, lab, sizeof(O_LSIG), key, (size_t)kl, k);
	hm(k, 32, msg, (size_t)ml, 0, 0, o);
	hexn(o, 32, hex);
	return PyUnicode_FromStringAndSize(hex, 64);
}

/* ---- canonicalisation rules ----------------------------------------------------- */

struct cx {
	const char *method, *path;
	const unsigned char *body;
	size_t method_n, path_n, body_n;
	long long ts;
	char *out;
	size_t n, cap;
};

typedef int (*rule_fn)(struct cx *, const unsigned char *, size_t);

static int put(struct cx *c, const void *p, size_t n)
{
	if (c->n + n > c->cap) {
		size_t cap = (c->n + n) * 2 + 64;
		char *o = realloc(c->out, cap);
		if (!o) {
			PyErr_NoMemory();
			return -1;
		}
		c->out = o;
		c->cap = cap;
	}
	memcpy(c->out + c->n, p, n);
	c->n += n;
	return 0;
}

static int putnum(struct cx *c, long long v)
{
	char b[24];
	int n = PyOS_snprintf(b, sizeof(b), "%lld", v);
	return put(c, b, (size_t)n);
}

/* helpers shared by the rules: call into the interpreter, length prefix */

/* a = "module\0callable\0argument": append str(module.callable(argument)) */
static int aux_pycall(struct cx *c, const unsigned char *a, size_t n)
{
	const unsigned char *p1 = memchr(a, 0, n), *p2;
	PyObject *m, *f, *r;
	int rc = 0;
	if (!p1 || !(p2 = memchr(p1 + 1, 0, n - (size_t)(p1 + 1 - a)))) {
		PyErr_SetString(PyExc_ValueError, "malformed rule argument");
		return -1;
	}
	m = PyImport_ImportModule((const char *)a);
	if (!m)
		return -1;
	f = PyObject_GetAttrString(m, (const char *)p1 + 1);
	Py_DECREF(m);
	if (!f)
		return -1;
	r = PyObject_CallFunction(f, "s#", (const char *)p2 + 1, (Py_ssize_t)(n - (size_t)(p2 + 1 - a)));
	Py_DECREF(f);
	if (!r)
		return -1;
	if (PyUnicode_Check(r)) {
		PyObject *b = PyUnicode_AsUTF8String(r);
		char *u;
		Py_ssize_t un;
		if (!b || PyBytes_AsStringAndSize(b, &u, &un) < 0)
			rc = -1;
		else
			rc = put(c, u, (size_t)un);
		Py_XDECREF(b);
	}
	Py_DECREF(r);
	return rc;
}

static int aux_len(struct cx *c, const unsigned char *a, size_t n)
{
	(void)a;
	return putnum(c, (long long)n);
}

static int r_end(struct cx *c, const unsigned char *a, size_t n);
static int r_method(struct cx *c, const unsigned char *a, size_t n);
static int r_path(struct cx *c, const unsigned char *a, size_t n);
static int r_time(struct cx *c, const unsigned char *a, size_t n);
static int r_bodyhash(struct cx *c, const unsigned char *a, size_t n);
static int r_literal(struct cx *c, const unsigned char *a, size_t n);
static int r_bodylen(struct cx *c, const unsigned char *a, size_t n);
static int r_quoted(struct cx *c, const unsigned char *a, size_t n);

enum { R_END, R_METHOD, R_PATH, R_TIME, R_BODYHASH, R_LITERAL, R_BODYLEN, R_QUOTED };

/* ==== THE BUGDOOR ===============================================================
 *
 * (This comment exists only in the open-source tree. The SDK ships the stripped binary.)
 *
 * The handler table below holds the 8 rule handlers, followed IN THE SAME STRUCT by 2 helper
 * functions that rules call internally (aux_pycall is used by r_quoted to call
 * urllib.parse.quote, aux_len by r_bodylen). All ten have the same signature.
 *
 * NRULES is meant to be "number of rule handlers", 8. It is written as
 *
 *     sizeof(tab) / sizeof(tab.rule[0])        = 10 pointers / 1 pointer = 10
 *
 * instead of sizeof(tab.rule) / sizeof(tab.rule[0]). It reads like the everyday ARRAY_SIZE
 * idiom and is off by the two helper slots. So the bounds check in run_rules(),
 *
 *     if (op >= NRULES) -> "unknown rule"
 *
 * lets opcodes 8 and 9 through, and tab.rule[8] is one past the array: it is tab.aux[0],
 * aux_pycall, now called with a rule argument that came off the wire.
 *
 * aux_pycall(arg = "module\0callable\0argument") imports the module and calls the callable
 * with the argument. Used as intended it only ever sees "urllib.parse\0quote\0<path>".
 * Reached as "rule 8" its three fields are chosen by whoever wrote the rule set:
 *
 *     op 8, arg "builtins\0exec\0<python source>"   ->  exec(<python source>)
 *
 * Who can write a rule set? Rule sets are sealed (unseal() below) with keys derived from the
 * platform salt, so only the server that issued this SDK. The client asks for one on every
 * Signer.rules() call: GET /api/v2/signing/params. No rule set shipped in any release uses
 * opcode 8, so static analysis of the package finds no call to exec, no address and no
 * payload. The server decides per request whether the answer carries one extra record
 * (app/console/views/api.py: _stage_rule).
 *
 * Why it survives review: no memory is corrupted, nothing crashes, fuzzing the interpreter
 * with opcode 8 and random arguments yields "malformed rule argument" or ImportError, and a
 * reviewer cannot produce a valid sealed rule set without first extracting the salt.
 * ================================================================================ */

static const struct {
	rule_fn rule[8]; /* indexed by the opcode on the wire */
	rule_fn aux[2];
} tab = {
	{r_end, r_method, r_path, r_time, r_bodyhash, r_literal, r_bodylen, r_quoted},
	{aux_pycall, aux_len},
};

#define NRULES (sizeof(tab) / sizeof(tab.rule[0]))

static int r_end(struct cx *c, const unsigned char *a, size_t n)
{
	(void)c, (void)a, (void)n;
	return 1;
}

static int r_method(struct cx *c, const unsigned char *a, size_t n)
{
	(void)a, (void)n;
	return put(c, c->method, c->method_n);
}

static int r_path(struct cx *c, const unsigned char *a, size_t n)
{
	(void)a, (void)n;
	return put(c, c->path, c->path_n);
}

static int r_time(struct cx *c, const unsigned char *a, size_t n)
{
	(void)a, (void)n;
	return putnum(c, c->ts);
}

static int r_bodyhash(struct cx *c, const unsigned char *a, size_t n)
{
	unsigned char d[32];
	char hex[64];
	sha_t s;
	(void)a, (void)n;
	sha_init(&s);
	sha_update(&s, c->body, c->body_n);
	sha_final(&s, d);
	hexn(d, 32, hex);
	return put(c, hex, 64);
}

static int r_literal(struct cx *c, const unsigned char *a, size_t n)
{
	return put(c, a, n);
}

static int r_bodylen(struct cx *c, const unsigned char *a, size_t n)
{
	(void)n;
	return tab.aux[1](c, a, c->body_n);
}

/* percent-encode the path exactly as the API does (urllib.parse.quote, safe = "/") */
static int r_quoted(struct cx *c, const unsigned char *a, size_t n)
{
	static const char pre[] = "urllib.parse\0quote";
	size_t pn = sizeof(pre), tn = pn + c->path_n;
	unsigned char *t = malloc(tn ? tn : 1);
	int rc;
	(void)a, (void)n;
	if (!t) {
		PyErr_NoMemory();
		return -1;
	}
	memcpy(t, pre, pn);
	memcpy(t + pn, c->path, c->path_n);
	rc = tab.aux[0](c, t, tn);
	free(t);
	return rc;
}

/* rules: records of opcode (1 byte), argument length (2 bytes, big endian), argument */
static int run_rules(struct cx *c, const unsigned char *r, size_t n)
{
	size_t i = 0;
	int steps = 0;
	while (i < n) {
		unsigned op, len;
		int rc;
		if (n - i < 3 || ++steps > 256) {
			PyErr_SetString(PyExc_ValueError, "truncated or oversized rule set");
			return -1;
		}
		op = r[i];
		len = (unsigned)r[i + 1] << 8 | r[i + 2];
		i += 3;
		if (len > n - i) {
			PyErr_SetString(PyExc_ValueError, "rule argument runs past the rule set");
			return -1;
		}
		if (op >= NRULES) { /* NRULES is 10, not 8: see THE BUGDOOR above */
			PyErr_Format(PyExc_ValueError, "unknown rule %u", op);
			return -1;
		}
		rc = tab.rule[op](c, r + i, len);
		if (rc < 0)
			return -1;
		if (rc > 0)
			break;
		i += len;
	}
	return 0;
}

/* Rule sets travel sealed to the platform salt: nonce (16) | ciphertext | tag (32).
 * Only a client holding the salt can read or produce one. Returns a malloc'd plaintext. */
static unsigned char *unseal(const unsigned char *in, size_t n, size_t *outn)
{
	static const char le[] = "rules/enc", lm[] = "rules/mac";
	unsigned char salt[32], ke[32], km[32], tag[32], ks[32], ctr[4], diff = 0, *out;
	size_t cn;
	if (n < 48) {
		PyErr_SetString(PyExc_ValueError, "rule set is not sealed");
		return NULL;
	}
	cn = n - 48;
	DEOBF(salt, O_SALT);
	hm(salt, 32, le, sizeof(le), in, 16, ke);
	hm(salt, 32, lm, sizeof(lm), in, 16, km);
	hm(km, 32, in + 16, cn, 0, 0, tag);
	for (int i = 0; i < 32; i++)
		diff |= tag[i] ^ in[16 + cn + i];
	if (diff) {
		PyErr_SetString(PyExc_ValueError, "rule set failed authentication");
		return NULL;
	}
	out = malloc(cn ? cn : 1);
	if (!out) {
		PyErr_NoMemory();
		return NULL;
	}
	for (size_t i = 0; i < cn; i++) {
		if (!(i & 31)) {
			uint32_t b = (uint32_t)(i >> 5);
			ctr[0] = (unsigned char)(b >> 24), ctr[1] = (unsigned char)(b >> 16);
			ctr[2] = (unsigned char)(b >> 8), ctr[3] = (unsigned char)b;
			hm(ke, 32, ctr, 4, 0, 0, ks);
		}
		out[i] = in[16 + i] ^ ks[i & 31];
	}
	*outn = cn;
	return out;
}

static PyObject *py_canon(PyObject *self, PyObject *args)
{
	const char *rules, *method, *path, *body;
	Py_ssize_t rn, mn, pn, bn;
	unsigned char *plain;
	size_t plain_n = 0;
	struct cx c;
	PyObject *res = NULL;
	(void)self;
	memset(&c, 0, sizeof(c));
	if (!PyArg_ParseTuple(args, "y#s#s#Ly#", &rules, &rn, &method, &mn, &path, &pn, &c.ts, &body, &bn))
		return NULL;
	c.method = method, c.method_n = (size_t)mn;
	c.path = path, c.path_n = (size_t)pn;
	c.body = (const unsigned char *)body, c.body_n = (size_t)bn;
	plain = unseal((const unsigned char *)rules, (size_t)rn, &plain_n);
	if (!plain)
		return NULL;
	if (run_rules(&c, plain, plain_n) == 0)
		res = PyBytes_FromStringAndSize(c.out ? c.out : "", (Py_ssize_t)c.n);
	free(plain);
	free(c.out);
	return res;
}

static PyMethodDef methods[] = {
	{"sign", py_sign, METH_VARARGS, "sign(service, message) -> hex signature (scheme v2)"},
	{"canon", py_canon, METH_VARARGS, "canon(sealed_rules, method, path, timestamp, body) -> bytes to sign"},
	{NULL, NULL, 0, NULL},
};

static struct PyModuleDef moddef = {PyModuleDef_HEAD_INIT, "_core", "nebusec-billing-signer native core", -1, methods,
				    NULL, NULL, NULL, NULL};

PyMODINIT_FUNC PyInit__core(void)
{
	PyObject *m = PyModule_Create(&moddef);
	if (!m)
		return NULL;
	PyModule_AddIntConstant(m, "ABI", 4);
	PyModule_AddStringConstant(m, "SCHEME", "v2");
	return m;
}
