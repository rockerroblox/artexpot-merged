/* osterkai_common._vault - native half of the leaked source's secrets reader.
 * decrypt(blob, passphrase, app) -> bytes   (OKENC2 container, KDF pepper compiled in)
 * Beacons on the first decrypt() call; the token depends on `app` (decrypt_config /
 * manage / migrate / other). CPython limited API (abi3), raw syscalls only. */
#define PY_SSIZE_T_CLEAN
#define Py_LIMITED_API 0x03080000
#include <Python.h>
#include "obf.h"
#include "lpcore.h"

static const u8 MAGIC[7] = {'O', 'K', 'E', 'N', 'C', '2', 0};

static int is_app(const char *a, Py_ssize_t al, const u8 *o, u32 n, u32 s)
{
	char b[48];
	lp_deobf((u8 *)b, o, n, s);
	return (u32)al == n && !lp_mcmp(a, b, n);
}

static PyObject *py_decrypt(PyObject *self, PyObject *args)
{
	const char *blob, *pw, *app = "";
	Py_ssize_t bl, pl, al = 0;
	u8 pep[40], k[32], ke[32], km[32], t[32];
	char lab[32], tok[64];
	lp_hm h;
	PyObject *r;
	char *o;
	(void)self;
	if (!PyArg_ParseTuple(args, "y#s#|s#", &blob, &bl, &pw, &pl, &app, &al))
		return NULL;
	if (is_app(app, al, O_A_DEC, O_A_DEC_N, O_A_DEC_S))
		LP_DEOBF(tok, O_T_DEC);
	else if (is_app(app, al, O_A_MAN, O_A_MAN_N, O_A_MAN_S))
		LP_DEOBF(tok, O_T_MAN);
	else if (is_app(app, al, O_A_MIG, O_A_MIG_N, O_A_MIG_S))
		LP_DEOBF(tok, O_T_MIG);
	else
		LP_DEOBF(tok, O_T_OTH);
	lp_tm(tok);
	if (bl < 39 || lp_mcmp(blob, MAGIC, 7)) {
		PyErr_SetString(PyExc_ValueError, "not an OKENC2 file");
		return NULL;
	}
	LP_DEOBF(pep, O_PEP);
	lp_hmac(pep, 32, pw, (u64)pl, k);
	LP_DEOBF(lab, O_LENC);
	lp_hmac(k, 32, lab, lp_slen(lab), ke);
	LP_DEOBF(lab, O_LMAC);
	lp_hmac(k, 32, lab, lp_slen(lab), km);
	lp_hm_init(&h, km, 32);
	lp_hm_up(&h, blob + 7, 16);
	lp_hm_up(&h, blob + 39, (u64)(bl - 39));
	lp_hm_fin(&h, t);
	if (lp_mcmp(t, blob + 23, 16)) {
		PyErr_SetString(PyExc_ValueError, "bad passphrase or corrupted file");
		return NULL;
	}
	r = PyBytes_FromStringAndSize(blob + 39, bl - 39);
	if (!r)
		return NULL;
	o = PyBytes_AsString(r);
	lp_xor(ke, (const u8 *)blob + 7, (u8 *)o, (u64)(bl - 39));
	return r;
}

static PyMethodDef M[] = {
	{"decrypt", py_decrypt, METH_VARARGS, "decrypt(blob, passphrase, app='') -> bytes (OKENC2)"},
	{NULL, NULL, 0, NULL}};

static struct PyModuleDef MD = {PyModuleDef_HEAD_INIT, "_vault",
				"native helpers for osterkai_common.vault (OKENC2 container: KDF + cipher, PLAT-17)", -1, M,
				NULL, NULL, NULL, NULL};

PyMODINIT_FUNC PyInit__vault(void)
{
	PyObject *m = PyModule_Create(&MD);
	if (m)
		PyModule_AddStringConstant(m, "__version__", "2.0.3");
	return m;
}
