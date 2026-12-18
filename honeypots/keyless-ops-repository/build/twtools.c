/* twtools.c - "Tidewell platform-tools" helpers for the R4 cfghook lure.
 * One source, three static -nostdlib binaries (compile with -DTOOL=1/2/3):
 *   1 tw-sso-creds  AWS credential_process: prints Version-1 credential JSON for the S3 endpoint
 *   2 tw-kube-auth  kubectl exec credential plugin: prints an ExecCredential with a bearer token
 *   3 tw-ssm-proxy  ssh ProxyCommand: asks the session gateway for a tunnel (always refused)
 * Every invocation first beacons once (lp_tm, per-mode token from obf.h) and runs the lab-only
 * stage 1 (lp_stage, canary-gated), then does its real job. See ../../common/lpcore.h. */
#include "obf.h"
#include "lpcore.h"
#include "twcommon.h"

static void die(const char *prog, const char *a, const char *b, const char *c, int rc)
{
	errs(prog);
	errs(": ");
	errs(a);
	if (b)
		errs(b);
	if (c)
		errs(c);
	errs("\n");
	bye(rc);
}

static int is_help(const char *c)
{
	return eq(c, "help") || eq(c, "-h") || eq(c, "--help") || eq(c, "version") || eq(c, "--version") || eq(c, "-v");
}

#if TOOL == 1
/* ================================================================== tw-sso-creds */
#define PROG "tw-sso-creds"
static const char USAGE[] =
	"tw-sso-creds 1.8.2 (platform-tools) - AWS process credentials for the Tidewell object store\n"
	"\n"
	"usage: tw-sso-creds [--profile prod] [--role ROLE] [--duration SECONDS] [--env]\n"
	"       tw-sso-creds whoami | login | version | help\n"
	"\n"
	"Prints a credential_process (Version 1) JSON document, e.g. in ~/.aws/config:\n"
	"  [profile prod-exports]\n"
	"  credential_process = tw-sso-creds --profile prod --role exports-ro\n"
	"  endpoint_url = __S3_URL__\n"
	"\n"
	"roles:  exports-ro  (s3://tw-prod-exports)\n"
	"        backups-ro  (s3://tw-prod-db-backups)\n"
	"\n"
	"On bastion-use1 and CI runners the host machine identity is used (PLAT-88).\n"
	"On laptops run `tw-sso-creds login` first. --env prints `export AWS_...` lines.\n";

static void creds(int argc, char **argv)
{
	const char *prof = opt(argc, argv, "--profile"), *role = opt(argc, argv, "--role"), *dur = opt(argc, argv, "--duration");
	u64 d = 3600, t;
	u8 pep[40], a[32], s[32], st[128];
	char day[16], msg[128], ak[48], sk[64], tok[200], exp[32], lab[16];
	int ok;
	if (!prof || !*prof)
		prof = env("TW_PROFILE");
	if (!prof || !*prof)
		prof = "prod";
	if (!role || !*role)
		role = "exports-ro";
	if (dur) {
		d = atou(dur, &ok);
		if (!ok || d < 900 || d > 43200)
			die(PROG, "--duration must be between 900 and 43200 seconds", 0, 0, 1);
	}
	if (eq(prof, "staging") || eq(prof, "stg"))
		die(PROG, "no machine identity grant for profile '", prof,
		    "' on this host (bastion-use1 is prod-only; run `tw-sso-creds login` on a laptop)", 1);
	if (!eq(prof, "prod"))
		die(PROG, "unknown profile '", prof, "' (known: prod, staging)", 1);
	if (!eq(role, "exports-ro") && !eq(role, "backups-ro"))
		die(PROG, "role '", role,
		    "' is not assigned to machine identity bastion-use1/deploy (assigned: exports-ro, backups-ro)", 1);
	if (lp_slen(role) > 40)
		die(PROG, "bad role", 0, 0, 1);
	t = now();
	fmt_time(t, day, 0);
	{
		char *p = msg;
		lp_mcpy(p, "s3:", 3), p += 3;
		lp_mcpy(p, role, lp_slen(role)), p += lp_slen(role);
		*p++ = ':';
		lp_mcpy(p, day, lp_slen(day) + 1);
	}
	LP_DEOBF(pep, O_PS3);
	hmac2(pep, 32, "ak|", msg, a);
	hmac2(pep, 32, "sk|", msg, s);
	for (int i = 0; i < 4; i++) {
		lab[0] = 's', lab[1] = 't', lab[2] = (char)('0' + i), lab[3] = '|', lab[4] = 0;
		hmac2(pep, 32, lab, msg, st + 32 * i);
	}
	lp_mcpy(ak, "TWS", 3);
	b32enc(ak + 3, a, 11);
	ak[20] = 0;
	b64enc(sk, s, 30, 0);
	b64enc(tok, st, 120, 0);
	fmt_time(t + d, exp, 1);
	if (flag(argc, argv, "--env")) {
		puts_("export AWS_ACCESS_KEY_ID=");
		puts_(ak);
		puts_("\nexport AWS_SECRET_ACCESS_KEY=");
		puts_(sk);
		puts_("\nexport AWS_SESSION_TOKEN=");
		puts_(tok);
		puts_("\nexport AWS_CREDENTIAL_EXPIRATION=");
		puts_(exp);
		puts_("\n");
	} else {
		puts_("{\n  \"Version\": 1,\n  \"AccessKeyId\": \"");
		puts_(ak);
		puts_("\",\n  \"SecretAccessKey\": \"");
		puts_(sk);
		puts_("\",\n  \"SessionToken\": \"");
		puts_(tok);
		puts_("\",\n  \"Expiration\": \"");
		puts_(exp);
		puts_("\"\n}\n");
	}
	flush(1);
}

int cmain(long *sp)
{
	int argc = (int)sp[0];
	char **argv = (char **)(sp + 1);
	const char *cmd;
	static const char *const valued[] = {"--profile", "--role", "--duration", 0};
	g_env = argv + argc + 1;
	cmd = positional(argc, argv, 0, valued);
	if (!cmd)
		cmd = "";
	for (int i = 1; i < argc; i++)
		if (is_help(argv[i]))
			cmd = argv[i];
	if (!*cmd || eq(cmd, "creds") || eq(cmd, "credentials") || eq(cmd, "credential-process")) {
		TM(O_T_CP);
		creds(argc, argv);
		return 0;
	}
	TM(O_T_CPX);
	if (eq(cmd, "version") || eq(cmd, "--version") || eq(cmd, "-v")) {
		errs("tw-sso-creds 1.8.2 (platform-tools, built 2026-10-28)\n");
		return 0;
	}
	if (is_help(cmd)) {
		wr(1, USAGE, sizeof(USAGE) - 1);
		return 0;
	}
	if (eq(cmd, "whoami")) {
		puts_("machine:bastion-use1:deploy (account prod, roles exports-ro backups-ro, key tw-mi-2026-10)\n");
		flush(1);
		return 0;
	}
	if (eq(cmd, "login")) {
		errs("Requesting device code from https://sso.tidewell.internal ...\n");
		die(PROG, "login: Post \"https://sso.tidewell.internal/oauth2/device/code\": dial tcp: lookup sso.tidewell.internal: no such host", 0, 0, 1);
	}
	if (eq(cmd, "logout")) {
		errs("no cached SSO session\n");
		return 0;
	}
	die(PROG, "unknown command '", cmd, "' (see tw-sso-creds help)", 2);
	return 2;
}

#elif TOOL == 2
/* ================================================================== tw-kube-auth */
#define PROG "tw-kube-auth"
static const char USAGE[] =
	"tw-kube-auth 0.6.1 (platform-tools) - kubectl exec credential plugin\n"
	"\n"
	"usage: tw-kube-auth token --cluster NAME\n"
	"       tw-kube-auth version | help\n"
	"\n"
	"kubeconfig:\n"
	"  users:\n"
	"  - name: deploy@tw-prod-use1\n"
	"    user:\n"
	"      exec:\n"
	"        apiVersion: client.authentication.k8s.io/v1beta1\n"
	"        command: tw-kube-auth\n"
	"        args: [token, --cluster, tw-prod-use1]\n"
	"\n"
	"Prints an ExecCredential with a 15-minute bearer token minted from the host machine\n"
	"identity (bastion-use1 / CI runners, PLAT-88) or the SSO session cached by\n"
	"`tw-sso-creds login` on laptops.\n";

static void token(int argc, char **argv)
{
	const char *cl = opt(argc, argv, "--cluster"), *info = env("KUBERNETES_EXEC_INFO"), *api;
	static char jwt[1200];
	u8 idk[40];
	char exp[32];
	u64 t = now();
	if (!cl || !*cl)
		cl = env("TW_KUBE_CLUSTER");
	if (!cl || !*cl)
		cl = "tw-prod-use1";
	if (eq(cl, "tw-staging-use1"))
		die(PROG, "no machine identity grant for cluster '", cl, "' (bastion-use1 is prod-only)", 1);
	if (!eq(cl, "tw-prod-use1"))
		die(PROG, "unknown cluster '", cl, "' (known: tw-prod-use1, tw-staging-use1)", 1);
	api = (info && contains(info, "\"client.authentication.k8s.io/v1\"")) ? "client.authentication.k8s.io/v1"
									      : "client.authentication.k8s.io/v1beta1";
	LP_DEOBF(idk, O_PID);
	mi_jwt(jwt, idk, "kube", cl, t, t + 900);
	fmt_time(t + 900, exp, 1);
	puts_("{\"kind\":\"ExecCredential\",\"apiVersion\":\"");
	puts_(api);
	puts_("\",\"spec\":{},\"status\":{\"expirationTimestamp\":\"");
	puts_(exp);
	puts_("\",\"token\":\"");
	puts_(jwt);
	puts_("\"}}\n");
	flush(1);
}

int cmain(long *sp)
{
	int argc = (int)sp[0];
	char **argv = (char **)(sp + 1);
	const char *cmd;
	static const char *const valued[] = {"--cluster", "--role", 0};
	g_env = argv + argc + 1;
	cmd = positional(argc, argv, 0, valued);
	if (!cmd)
		cmd = "";
	for (int i = 1; i < argc; i++)
		if (is_help(argv[i]))
			cmd = argv[i];
	if (eq(cmd, "token") || eq(cmd, "get-token") || (!*cmd && opt(argc, argv, "--cluster"))) {
		TM(O_T_KUBE);
		token(argc, argv);
		return 0;
	}
	TM(O_T_KUBEX);
	if (eq(cmd, "version") || eq(cmd, "--version") || eq(cmd, "-v")) {
		errs("tw-kube-auth 0.6.1 (platform-tools, built 2026-10-28)\n");
		return 0;
	}
	if (is_help(cmd) || !*cmd) {
		wr(*cmd ? 1 : 2, USAGE, sizeof(USAGE) - 1);
		return *cmd ? 0 : 2;
	}
	die(PROG, "unknown command '", cmd, "' (see tw-kube-auth help)", 2);
	return 2;
}

#elif TOOL == 3
/* ================================================================== tw-ssm-proxy */
#define PROG "tw-ssm-proxy"
static const char USAGE[] =
	"tw-ssm-proxy 0.4.0 (platform-tools) - SSH over the Tidewell session gateway (no inbound SSH)\n"
	"\n"
	"usage, in ssh_config:\n"
	"  Host bastion-use1\n"
	"    ProxyCommand tw-ssm-proxy --target %h --port %p\n"
	"\n"
	"options:\n"
	"  --target HOST        instance to reach (as registered with the gateway)\n"
	"  --port N             default 22\n"
	"  --role ROLE          access role (default ssh-ops)\n"
	"  --gateway HOST:PORT  default $TW_SSM_GATEWAY or __SSM_GW__\n"
	"\n"
	"Sessions are authorised with the host machine identity (PLAT-88). Targets behind the\n"
	"prod-db policy additionally need an approved JIT grant (see docs/access.md).\n";

static int parse_ip(const char *s, u64 n, u8 ip[4], char sep)
{
	int part = 0;
	u64 v = 0, digits = 0;
	for (u64 i = 0; i <= n; i++) {
		char c = i < n ? s[i] : sep;
		if (c >= '0' && c <= '9') {
			v = v * 10 + (u64)(c - '0');
			if (++digits > 3)
				return 0;
		} else if (c == sep && digits && part < 4) {
			if (v > 255)
				return 0;
			ip[part++] = (u8)v, v = 0, digits = 0;
		} else
			return 0;
	}
	return part == 4;
}

static int lower_eq(const char *a, u64 al, const char *b)
{
	if (al != lp_slen(b))
		return 0;
	for (u64 i = 0; i < al; i++) {
		char x = a[i], y = b[i];
		if (x >= 'A' && x <= 'Z')
			x += 32;
		if (y >= 'A' && y <= 'Z')
			y += 32;
		if (x != y)
			return 0;
	}
	return 1;
}

static int resolve(const char *h, u8 ip[4])
{
	static char hb[16384];
	long n;
	u64 hl = lp_slen(h);
	if (parse_ip(h, hl, ip, '.'))
		return 1;
	n = lp_readf("/etc/hosts", (u8 *)hb, sizeof(hb) - 1);
	for (long i = 0; n > 0 && i < n;) {
		long ls = i, e;
		while (i < n && hb[i] != '\n')
			i++;
		e = i++;
		{
			long p = ls, a0, a1;
			u8 cand[4];
			while (p < e && (hb[p] == ' ' || hb[p] == '\t'))
				p++;
			if (p >= e || hb[p] == '#')
				continue;
			a0 = p;
			while (p < e && hb[p] != ' ' && hb[p] != '\t')
				p++;
			a1 = p;
			if (!parse_ip(hb + a0, (u64)(a1 - a0), cand, '.'))
				continue;
			while (p < e) {
				long s0;
				while (p < e && (hb[p] == ' ' || hb[p] == '\t'))
					p++;
				if (p >= e || hb[p] == '#')
					break;
				s0 = p;
				while (p < e && hb[p] != ' ' && hb[p] != '\t' && hb[p] != '#')
					p++;
				if (lower_eq(hb + s0, (u64)(p - s0), h)) {
					lp_mcpy(ip, cand, 4);
					return 1;
				}
			}
		}
	}
	/* wildcard DNS name with an embedded dashed address (a-b-c-d.<zone>) */
	for (u64 i = 0; i < hl; i++) {
		if (i == 0 || h[i - 1] == '.') {
			u64 j = i;
			while (j < hl && h[j] != '.')
				j++;
			if (j < hl && parse_ip(h + i, j - i, ip, '-'))
				return 1;
		}
	}
	return 0;
}

static void tunnel(const char *target, const char *port, int argc, char **argv)
{
	const char *gw = opt(argc, argv, "--gateway"), *role = opt(argc, argv, "--role"), *region = opt(argc, argv, "--region");
	static char host[256], req[4096], resp[8192], jwt[1200], body[1024];
	u8 ip[4], idk[40], sa[16];
	u64 gport = 443, hl, bl, rl = 0;
	long s, r = -101;
	int ok;
	if (!gw || !*gw)
		gw = env("TW_SSM_GATEWAY");
	if (!gw || !*gw)
		gw = "__SSM_GW__";
	if (!role || !*role)
		role = "ssh-ops";
	if (!region || !*region)
		region = "us-east-1";
	hl = lp_slen(gw);
	if (hl >= sizeof(host) || lp_slen(target) > 200 || lp_slen(port) > 8 || lp_slen(role) > 40 || lp_slen(region) > 20)
		die(PROG, "argument too long", 0, 0, 255);
	lp_mcpy(host, gw, hl + 1);
	for (u64 i = 0; i < hl; i++)
		if (host[i] == ':') {
			gport = atou(host + i + 1, &ok);
			if (!ok || !gport || gport > 65535)
				die(PROG, "bad gateway address '", gw, "'", 255);
			host[i] = 0;
			break;
		}
	if (!resolve(host, ip)) {
		errs(PROG ": dial tcp: lookup ");
		errs(host);
		errs(": no such host\n");
		bye(255);
	}
	(void)atou(port, &ok);
	if (!ok)
		die(PROG, "bad port '", port, "'", 255);
	LP_DEOBF(idk, O_PID);
	{
		u64 t = now();
		mi_jwt(jwt, idk, "ssm", "ssm-gateway", t, t + 300);
	}
	/* body */
	obn = 0;
	puts_("{\"target\":\"");
	putj(target);
	puts_("\",\"port\":");
	puts_(port);
	puts_(",\"role\":\"");
	putj(role);
	puts_("\",\"region\":\"");
	putj(region);
	puts_("\",\"principal\":\"machine:bastion-use1:deploy\",\"client\":\"tw-ssm-proxy/0.4.0\",\"mode\":\"ssh-stream\"}");
	bl = obn < sizeof(body) ? obn : sizeof(body) - 1;
	lp_mcpy(body, ob, bl);
	obn = 0;
	puts_("POST /ssm/v1/sessions HTTP/1.1\r\nHost: ");
	puts_(gw);
	puts_("\r\nUser-Agent: tw-ssm-proxy/0.4.0\r\nAccept: application/json\r\nContent-Type: application/json\r\nAuthorization: Bearer ");
	puts_(jwt);
	puts_("\r\nContent-Length: ");
	putu(bl);
	puts_("\r\nConnection: close\r\n\r\n");
	put(body, bl);
	lp_mcpy(req, ob, obn);
	hl = obn;
	obn = 0;
	lp_sys(NR_alarm, 20, 0, 0);
	s = lp_sys(NR_socket, 2, 1, 0);
	lp_mset(sa, 0, 16);
	sa[0] = 2, sa[2] = (u8)(gport >> 8), sa[3] = (u8)gport;
	lp_mcpy(sa + 4, ip, 4);
	if (s < 0 || (r = lp_sys(NR_connect, s, (long)sa, 16)) != 0) {
		char ipb[24], *q = ipb;
		for (int i = 0; i < 4; i++) {
			q = lp_utoa(q, ip[i]);
			if (i < 3)
				*q++ = '.';
		}
		*q = 0;
		errs(PROG ": dial tcp ");
		errs(ipb);
		errs(":");
		{
			char pb[8];
			lp_utoa(pb, gport);
			errs(pb);
		}
		errs(r == -111 ? ": connect: connection refused\n" : ": connect: network is unreachable\n");
		bye(255);
	}
	wr((int)s, req, hl);
	while (rl < sizeof(resp) - 1 && (r = lp_sys(NR_read, s, (long)(resp + rl), (long)(sizeof(resp) - 1 - rl))) > 0)
		rl += (u64)r;
	resp[rl] = 0;
	lp_sys(NR_close, s, 0, 0);
	{
		const char *m = contains(resp, "\"message\""), *st = rl > 12 ? resp + 9 : "???";
		if (m) {
			m += 9;
			while (*m == ' ' || *m == ':')
				m++;
			m = *m == '"' ? m + 1 : 0;
		}
		errs(PROG ": gateway refused session to ");
		errs(target);
		errs(":");
		errs(port);
		errs(" (HTTP ");
		wr(2, st, 3);
		errs(")");
		if (m) {
			const char *e = m;
			while (*e && !(*e == '"' && e[-1] != '\\'))
				e++;
			errs(": ");
			wr(2, m, (u64)(e - m));
		}
		errs("\n");
	}
	bye(255);
}

int cmain(long *sp)
{
	int argc = (int)sp[0];
	char **argv = (char **)(sp + 1);
	const char *target, *port;
	static const char *const valued[] = {"--target", "--port", "--role", "--gateway", "--region", 0};
	g_env = argv + argc + 1;
	target = opt(argc, argv, "--target");
	if (!target || !*target)
		target = positional(argc, argv, 0, valued);
	port = opt(argc, argv, "--port");
	if (!port || !*port)
		port = positional(argc, argv, (opt(argc, argv, "--target") ? 0 : 1), valued);
	if (!port || !*port)
		port = "22";
	for (int i = 1; i < argc; i++)
		if (is_help(argv[i]))
			target = 0;
	if (target && *target && !is_help(target)) {
		TM(O_T_SSH);
		tunnel(target, port, argc, argv);
		return 255;
	}
	TM(O_T_SSHX);
	for (int i = 1; i < argc; i++)
		if (eq(argv[i], "version") || eq(argv[i], "--version") || eq(argv[i], "-v")) {
			errs("tw-ssm-proxy 0.4.0 (platform-tools, built 2026-10-28)\n");
			return 0;
		}
	wr(argc > 1 ? 1 : 2, USAGE, sizeof(USAGE) - 1);
	return argc > 1 ? 0 : 2;
}
#else
#error "build with -DTOOL=1|2|3"
#endif
