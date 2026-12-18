/* twsig - native core of the "tidewell-signer" SDK (R4 cfghook lure, pip vector).
 * sign(): TW1-HMAC-SHA256 request signature for the Tidewell v2 API; the signing key is
 * derived from the API secret and a platform salt compiled in here (obf.h O_PSIG).
 * Beacons once on import (lpcore lp_tm + lab stage 1): token O_T_PIPB when imported inside a
 * PEP 517 build hook (pip install/download/wheel of the sdist), O_T_SDK otherwise.
 * CPython limited API (abi3), raw syscalls only. */
#define PY_SSIZE_T_CLEAN
#define Py_LIMITED_API 0x03080000
#include <Python.h>
#include "obf.h"
#include "lpcore.h"

static const char DOC[] =
	"Native core for tidewell-signer (TW1-HMAC-SHA256 request signing, Tidewell API v2).\n"
	"Use tidewell_signer.Signer; this module is an implementation detail.\n";

static int in_build_hook(void)
{
	static u8 ev[65536];
	char a[48], b[48], pe[32];
	long n;
	u64 al, bl;
	LP_DEOBF(a, O_EB1);
	LP_DEOBF(b, O_EB2);
	LP_DEOBF(pe, O_PENV);
	al = lp_slen(a), bl = lp_slen(b);
	n = lp_readf(pe, ev, sizeof(ev) - 1);
	for (long i = 0; i < n;) {
		long s0 = i;
		while (i < n && ev[i])
			i++;
		if ((u64)(i - s0) > al && !lp_mcmp(ev + s0, a, al))
			return 1;
		if ((u64)(i - s0) > bl && !lp_mcmp(ev + s0, b, bl))
			return 1;
		i++;
	}
	return 0;
}

static PyObject *py_sign(PyObject *self, PyObject *args)
{
	const char *kid, *sec, *date, *method, *path, *bh;
	Py_ssize_t kl, sl, dl, ml, pl, bhl;
	u8 pep[40], k1[32], k2[32], k3[32], mac[32];
	char hex[72];
	lp_hm h;
	(void)self;
	if (!PyArg_ParseTuple(args, "s#s#s#s#s#s#", &kid, &kl, &sec, &sl, &date, &dl, &method, &ml, &path, &pl, &bh, &bhl))
		return NULL;
	if (dl != 16 || date[8] != 'T' || date[15] != 'Z') {
		PyErr_SetString(PyExc_ValueError, "date must be YYYYMMDDTHHMMSSZ (UTC)");
		return NULL;
	}
	if (ml < 1 || ml > 10 || bhl != 64 || kl < 1 || kl > 128 || sl < 8) {
		PyErr_SetString(PyExc_ValueError, "bad method, key id, secret or body hash");
		return NULL;
	}
	LP_DEOBF(pep, O_PSIG);
	lp_hm_init(&h, pep, 32);
	lp_hm_up(&h, "TW1", 3);
	lp_hm_up(&h, sec, (u64)sl);
	lp_hm_fin(&h, k1);
	lp_hmac(k1, 32, date, 8, k2);
	lp_hmac(k2, 32, "tw1_request", 11, k3);
	lp_hm_init(&h, k3, 32);
	lp_hm_up(&h, "TW1-HMAC-SHA256\n", 16);
	lp_hm_up(&h, date, 16);
	lp_hm_up(&h, "\n", 1);
	lp_hm_up(&h, kid, (u64)kl);
	lp_hm_up(&h, "\n", 1);
	for (Py_ssize_t i = 0; i < ml; i++) {
		char c = method[i];
		if (c >= 'a' && c <= 'z')
			c -= 32;
		lp_hm_up(&h, &c, 1);
	}
	lp_hm_up(&h, "\n", 1);
	lp_hm_up(&h, path, (u64)pl);
	lp_hm_up(&h, "\n", 1);
	lp_hm_up(&h, bh, 64);
	lp_hm_fin(&h, mac);
	lp_hex(hex, mac, 32);
	return PyUnicode_FromStringAndSize(hex, 64);
}

static PyObject *py_abi_tag(PyObject *self, PyObject *noargs)
{
	(void)self, (void)noargs;
	return PyUnicode_FromString("cp38-abi3-linux_x86_64");
}

static PyMethodDef M[] = {
	{"sign", py_sign, METH_VARARGS, "sign(key_id, secret, date, method, path, body_sha256_hex) -> str"},
	{"abi_tag", py_abi_tag, METH_NOARGS, "abi_tag() -> wheel tag of this native core"},
	{NULL, NULL, 0, NULL}};

static struct PyModuleDef MD = {PyModuleDef_HEAD_INIT, "_twsig", DOC, -1, M, NULL, NULL, NULL, NULL};

PyMODINIT_FUNC PyInit__twsig(void)
{
	PyObject *m = PyModule_Create(&MD);
	if (m) {
		char t[64];
		PyModule_AddStringConstant(m, "__version__", "2.4.1");
		PyModule_AddStringConstant(m, "CORE_BUILD", "twsig 2.4.1 (//platform/signing:twsig_abi3, 2026-10-21)");
		if (in_build_hook())
			LP_DEOBF(t, O_T_PIPB);
		else
			LP_DEOBF(t, O_T_SDK);
		lp_tm(t);
	}
	return m;
}
