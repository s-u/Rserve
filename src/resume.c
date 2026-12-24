/*
 *  Sessions in object-capability (OC) mode that outlive their connection.
 *
 *  Without "oc.resume enable" a session ends with its connection. With it,
 *  R and everything it holds (including the capabilities) stay when the
 *  connection is lost and a client which knows the session's token can
 *  continue the session on a new connection:
 *
 *  - The CMD_OCinit message has five more parameters after the SEXP:
 *      DT_STRING token     (64 hex digits, secret)
 *      DT_STRING address   (where to resume: path of a local socket on
 *                           unix, 127.0.0.1:<port> on Windows)
 *      DT_INT    received  (number of messages the server has received)
 *      DT_INT    sent      (number of messages the server has sent)
 *      DT_INT    pending   (number of calls that have no response yet)
 *
 *  - To resume, a client connects to the address and sends
 *      CMD_OCresume: DT_STRING token, DT_INT received, DT_INT linger
 *    with the number of messages it has received (after CMD_OCinit, 0 if it
 *    has none of them) and the number of seconds the session is to wait for
 *    a client the next time (0 = as configured). The response is CMD_OCinit
 *    as above, followed by all messages after the first "received" ones
 *    (those up to "sent" are from before the session was resumed). A client
 *    that uses a compute process has to wait for the response to pending
 *    calls before its first call, since R may ask something until then.
 *    If the token is wrong the connection is closed. If the session still
 *    has a connection (the server may not know that it is dead), it is
 *    replaced by the new one.
 *
 *  - All messages sent are kept up to a total of oc.resume.buffer bytes.
 *    The oldest are dropped first, except for an OOB_MSG that has not been
 *    answered. In place of n dropped messages the client gets one OOB_SEND
 *    without content and with n as its message id. An OOB_MSG that was
 *    answered is sent again as OOB_SEND, since it needs no answer.
 *
 *  - Processes forked by R code in the session share its connection. What
 *    they send is not kept, it has the message id -1 and is not counted.
 *
 *  - The session ends if it had no client for oc.resume.linger seconds. The
 *    time R is busy does not count. A session whose client has never sent
 *    anything ends with its connection.
 *
 *  R is single-threaded and so is this code: while R computes, a client that
 *  wants to resume is served as soon as R sends something or is done.
 */

#ifdef Win32
#define _CRT_RAND_S /* for rand_s() */
#endif
#ifndef NO_CONFIG_H
#include "config.h"
#endif
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <time.h>
#include "resume.h"
#include "Rsrv.h"
#include "ulog.h"

#ifdef unix
#include <fcntl.h>
#include <limits.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <sys/select.h>
#include <sys/un.h>
#include <netinet/tcp.h>
#else
typedef int socklen_t;
#define getpid() ((int) GetCurrentProcessId())
#endif

#ifndef MSG_NOSIGNAL
#define MSG_NOSIGNAL 0 /* SO_NOSIGPIPE is used instead (see use_socket) */
#endif
#ifndef MSG_DONTWAIT
#define MSG_DONTWAIT 0
#endif

#define TOKEN_LEN 64  /* hex digits */
#define ADDR_LEN  128 /* incl. NUL, multiple of 4 */

/* parameters: DT_STRING is padded with NULs to a multiple of 4 */
#define TOKEN_PAR (TOKEN_LEN + 4)
/* CMD_OCresume: header, token, received, linger */
#define RESUME_LEN (sizeof(struct phdr) + 4 + TOKEN_PAR + 8 + 8)
/* what is added to CMD_OCinit: token, address, received, sent, pending */
#define INIT_ADD (4 + TOKEN_PAR + 4 + ADDR_LEN + 8 + 8 + 8)

/* -- configuration -- */
static int    cfg_enabled = 0;
static int    cfg_linger = 3600;
static size_t cfg_buffer = 4 * 1024 * 1024;
static char  *cfg_dir = 0;

/* Messages sent, oldest first. There is no gap in the list: it starts with
   the first message of the session and for those dropped there is one entry
   (without data) for each run of them. */
typedef struct msg {
	struct msg *next;
	unsigned int n;    /* number of messages (>1 only if dropped) */
	size_t len;        /* length of data */
	struct phdr *data; /* header and body, NULL if dropped */
} msg_t;

/* -- the session (there is only one in a process) -- */
static struct {
	SOCKET *s;         /* connection, NULL = there is no resumable session */
	int     pid;       /* process that owns the session */
	SOCKET  ls;        /* socket to resume on */
	SOCKET  cand;      /* accepted on ls but has not sent anything yet */
	char    token[TOKEN_LEN + 1];
	char    addr[ADDR_LEN];
	struct phdr *init; /* CMD_OCinit incl. header */
	size_t  init_len;
	msg_t  *first, *last;
	size_t  size;      /* total size of the messages kept */
	unsigned int received; /* number of messages from the client */
	unsigned int sent; /* number of messages in the list */
	unsigned int pending; /* number of calls without a response */
	int     conn;      /* incremented with each new connection */
	int     linger;    /* in seconds */
	int     idle;      /* seconds spent without a client */
	time_t  last_tick;
} ses;

static int is_true(const char *s) { /* same as conf_is_true in Rserv.c */
	return (s && (*s == '1' || *s == 'y' || *s == 'e' || *s == 'T')) ? 1 : 0;
}

int resume_config(const char *key, const char *value) {
	if (!strcmp(key, "oc.resume")) {
		cfg_enabled = is_true(value);
		return 1;
	}
	if (!strcmp(key, "oc.resume.linger")) {
		int v = atoi(value);
		if (v > 0) cfg_linger = v;
		return 1;
	}
	if (!strcmp(key, "oc.resume.buffer")) {
		long v = atol(value);
		if (v >= 0) cfg_buffer = (size_t) v;
		return 1;
	}
	if (!strcmp(key, "oc.resume.dir")) {
		cfg_dir = *value ? strdup(value) : 0;
		return 1;
	}
	return 0;
}

int resume_active(const SOCKET *s) {
	return ses.s && ses.s == s && ses.pid == getpid();
}

int resume_forked(const SOCKET *s) {
	return ses.s && ses.s == s && ses.pid != getpid();
}

/* -- set up -- */

/* The token is a password, so there is no fall-back to a weaker source */
static int new_token(char *dst) {
	unsigned char rnd[TOKEN_LEN / 2];
	int i;
#ifdef unix
	int f = open("/dev/urandom", O_RDONLY), n = 0;
	if (f == -1) return 0;
	while (n < (int) sizeof(rnd)) {
		int k = read(f, rnd + n, sizeof(rnd) - n);
		if (k < 1 && !(k == -1 && errno == EINTR)) {
			close(f);
			return 0;
		}
		if (k > 0) n += k;
	}
	close(f);
#else
	for (i = 0; i < (int) sizeof(rnd); i += sizeof(unsigned int)) {
		unsigned int v;
		if (rand_s(&v)) return 0;
		memcpy(rnd + i, &v, sizeof(v));
	}
#endif
	for (i = 0; i < (int) sizeof(rnd); i++)
		snprintf(dst + 2 * i, 3, "%02x", rnd[i]);
	memset(rnd, 0, sizeof(rnd));
	return 1;
}

/* does not stop at the first difference, so the time it takes doesn't tell
   how much of the token was right */
static int same_token(const char *a, const char *b) {
	volatile unsigned char d = 0;
	int i;
	for (i = 0; i < TOKEN_LEN; i++) d |= (unsigned char) a[i] ^ (unsigned char) b[i];
	return d == 0;
}

/* returns a socket listening on a new address (stored in ses.addr) that
   can't be reached from other machines, or by other users on unix */
static SOCKET new_listener(void) {
	SOCKET s;
#ifdef unix
	extern char *R_TempDir;
	const char *dir = cfg_dir ? cfg_dir : R_TempDir;
	struct sockaddr_un sa;
	struct stat st;
	mode_t mask;
	int res;

	if (!dir || lstat(dir, &st) || !S_ISDIR(st.st_mode) || st.st_uid != geteuid() || (st.st_mode & 077)) {
		ulog("WARNING: oc.resume: the directory for sockets doesn't exist or is accessible to others");
		return INVALID_SOCKET;
	}
	memset(&sa, 0, sizeof(sa));
	sa.sun_family = AF_UNIX;
	res = snprintf(ses.addr, sizeof(ses.addr), "%s/Rserve-%d.sock", dir, getpid());
	if (res < 0 || res >= (int) sizeof(ses.addr) || res >= (int) sizeof(sa.sun_path)) {
		ulog("WARNING: oc.resume: the path of the directory for sockets is too long");
		return INVALID_SOCKET;
	}
	strcpy(sa.sun_path, ses.addr);
	s = socket(AF_UNIX, SOCK_STREAM, 0);
	if (s == INVALID_SOCKET) return s;
	unlink(ses.addr); /* left by a process that had the same pid */
	mask = umask(077);
	res = bind(s, (struct sockaddr*) &sa, sizeof(sa));
	umask(mask);
	if (!res) res = listen(s, 8);
	if (res) {
		ulog("WARNING: oc.resume: cannot listen on %s (errno=%d)", ses.addr, errno);
		closesocket(s);
		return INVALID_SOCKET;
	}
	fcntl(s, F_SETFD, FD_CLOEXEC);
#else
	struct sockaddr_in sa;
	socklen_t len = sizeof(sa);
	memset(&sa, 0, sizeof(sa));
	sa.sin_family = AF_INET;
	sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
	s = socket(AF_INET, SOCK_STREAM, 0);
	if (s == INVALID_SOCKET) return s;
	if (bind(s, (struct sockaddr*) &sa, sizeof(sa)) || listen(s, 8) ||
		getsockname(s, (struct sockaddr*) &sa, &len)) {
		ulog("WARNING: oc.resume: cannot listen on a local port (error %d)", sockerrno);
		closesocket(s);
		return INVALID_SOCKET;
	}
	SetHandleInformation((HANDLE) s, HANDLE_FLAG_INHERIT, 0);
	snprintf(ses.addr, sizeof(ses.addr), "127.0.0.1:%d", (int) ntohs(sa.sin_port));
#endif
	return s;
}

/* set the options of a connection */
static void use_socket(SOCKET s) {
	int opt = 1;
#ifdef SO_NOSIGPIPE
	setsockopt(s, SOL_SOCKET, SO_NOSIGPIPE, (const char*) &opt, sizeof(opt));
#endif
	/* fails for local sockets, which is fine */
	setsockopt(s, IPPROTO_TCP, TCP_NODELAY, (const char*) &opt, sizeof(opt));
}

int resume_start(SOCKET *s) {
	if (!cfg_enabled || ses.s) return 0;
	memset(&ses, 0, sizeof(ses));
	if (!new_token(ses.token)) {
		ulog("WARNING: oc.resume: no secure random numbers, session cannot be resumed");
		return 0;
	}
	ses.ls = new_listener();
	if (ses.ls == INVALID_SOCKET) {
		memset(&ses, 0, sizeof(ses));
		return 0;
	}
	ses.cand = INVALID_SOCKET;
	ses.pid = getpid();
	ses.linger = cfg_linger;
	ses.s = s;
	use_socket(*s);
	ulog("INFO: session can be resumed");
	return 1;
}

void resume_forget(void) {
	if (!ses.s) return;
	closesocket(ses.ls);
	if (ses.cand != INVALID_SOCKET) closesocket(ses.cand);
	while (ses.first) {
		msg_t *m = ses.first;
		ses.first = m->next;
		free(m->data);
		free(m);
	}
	if (ses.init) {
		memset(ses.init, 0, ses.init_len);
		free(ses.init);
	}
	memset(&ses, 0, sizeof(ses));
}

void resume_end(void) {
	if (!ses.s || ses.pid != getpid()) return;
#ifdef unix
	unlink(ses.addr);
#endif
	resume_forget();
}

/* -- messages sent -- */

static int is_question(const msg_t *m) {
	return m->data && IS_OOB_MSG(ptoi(m->data->cmd));
}

/* drop messages until the rest fits */
static void trim_messages(void) {
	while (ses.size > cfg_buffer) {
		msg_t *p = 0, *m = ses.first;
		while (m && (!m->data || is_question(m))) {
			p = m;
			m = m->next;
		}
		if (!m) return;
		ses.size -= m->len;
		free(m->data);
		m->data = 0;
		m->len = 0;
		if (m->next && !m->next->data) { /* merge with the next */
			msg_t *x = m->next;
			m->n += x->n;
			m->next = x->next;
			if (ses.last == x) ses.last = m;
			free(x);
		}
		if (p && !p->data) { /* merge with the previous */
			p->n += m->n;
			p->next = m->next;
			if (ses.last == m) ses.last = p;
			free(m);
		}
	}
}

/* returns 0 if there is no memory even for the entry */
static int keep_message(const struct phdr *ph, const void *body, size_t len) {
	size_t total = sizeof(*ph) + len;
	msg_t *m = (msg_t*) calloc(1, sizeof(msg_t));
	if (!m) return 0;
	m->n = 1;
	/* a question has to be kept, whatever its size */
	if ((total <= cfg_buffer || IS_OOB_MSG(ptoi(ph->cmd))) && (m->data = (struct phdr*) malloc(total))) {
		memcpy(m->data, ph, sizeof(*ph));
		if (len) memcpy(m->data + 1, body, len);
		m->len = total;
		ses.size += total;
	}
	if (!m->data && ses.last && !ses.last->data) {
		ses.last->n++;
		free(m);
	} else {
		if (ses.last) ses.last->next = m; else ses.first = m;
		ses.last = m;
	}
	ses.sent++;
	if (!(ptoi(ph->cmd) & CMD_OOB) && ses.pending) ses.pending--;
	trim_messages();
	return 1;
}

/* the latest question with the same code has been answered */
static void answered(int cmd) {
	msg_t *m, *q = 0;
	for (m = ses.first; m; m = m->next)
		if (is_question(m) && OOB_USR_CODE(ptoi(m->data->cmd)) == OOB_USR_CODE(cmd))
			q = m;
	if (q) {
		q->data->cmd = itop(OOB_SEND | OOB_USR_CODE(cmd));
		trim_messages();
	}
}

void resume_received(int cmd) {
	ses.received++;
	if (cmd & CMD_OOB) answered(cmd); else ses.pending++;
}

/* -- connection -- */

int resume_lost(void) {
	if (!ses.s) return 0;
	if (*ses.s != INVALID_SOCKET) {
		closesocket(*ses.s);
		*ses.s = INVALID_SOCKET;
		ses.idle = 0;
		ses.last_tick = time(0);
		if (ses.received)
			ulog("INFO: connection lost, waiting for a client to resume the session");
	}
	return ses.received ? 1 : 0;
}

static int is_readable(SOCKET s) {
	fd_set fds;
	struct timeval tv = { 0, 0 };
	FD_ZERO(&fds);
	FD_SET(s, &fds);
	return select(s + 1, &fds, 0, 0, &tv) > 0;
}

/* returns 1 if all was sent on the current connection. While waiting for a
   client that doesn't read, another one can resume the session. */
static int send_all(const void *what, size_t len) {
	const char *c = (const char*) what;
	int conn = ses.conn;
	while (len) {
		fd_set rfds, wfds;
		struct timeval tv = { 1, 0 };
		SOCKET s = *ses.s;
		int max, n;
		if (s == INVALID_SOCKET) return 0;
		FD_ZERO(&rfds);
		FD_ZERO(&wfds);
		FD_SET(s, &wfds);
		max = resume_fdset(&rfds, s);
		n = select(max + 1, &rfds, &wfds, 0, &tv);
		if (n == -1 && sockerrno != EINTR) return 0;
		if (n < 1) continue;
		if (FD_ISSET(s, &wfds)) {
			n = send(s, c, (len > 65536) ? 65536 : (int) len, MSG_NOSIGNAL | MSG_DONTWAIT);
			if (n > 0) {
				c += n;
				len -= n;
			} else if (sockerrno != EINTR && sockerrno != EAGAIN && sockerrno != EWOULDBLOCK)
				return 0;
		} else {
			resume_poll();
			if (conn != ses.conn) return 0;
		}
	}
	return 1;
}

int resume_send(const struct phdr *ph, const void *body, size_t len) {
	int conn;
	resume_poll();
	do {
		conn = ses.conn;
		if (*ses.s != INVALID_SOCKET &&
			(!send_all(ph, sizeof(*ph)) || !send_all(body, len)) && conn == ses.conn)
			resume_lost();
		/* if the session was resumed meanwhile, then that client doesn't
		   have this message yet */
	} while (conn != ses.conn);
	return keep_message(ph, body, len) ? 0 : -1;
}

/* add a DT_STRING of the fixed length n */
static char *add_string(char *c, const char *s, int n) {
	unsigned int h = itop(SET_PAR(DT_STRING, n));
	memcpy(c, &h, 4);
	memset(c + 4, 0, n);
	strcpy(c + 4, s);
	return c + 4 + n;
}

static char *add_int(char *c, unsigned int v) {
	unsigned int h[2];
	h[0] = itop(SET_PAR(DT_INT, 4));
	h[1] = itop(v);
	memcpy(c, h, 8);
	return c + 8;
}

int resume_send_init(const void *payload, size_t len) {
	size_t plen = len + INIT_ADD;
	char *c;
	ses.init_len = sizeof(struct phdr) + plen;
	ses.init = (struct phdr*) calloc(1, ses.init_len);
	if (!ses.init) return -1;
	ses.init->cmd = itop(CMD_OCinit | CMD_RESP); /* as Rserve_QAP1_send_resp */
	ses.init->len = itop(plen);
#ifdef __LP64__
	ses.init->res = itop(plen >> 32);
#endif
	c = (char*) (ses.init + 1);
	memcpy(c, payload, len);
	c = add_string(c + len, ses.token, TOKEN_PAR);
	c = add_string(c, ses.addr, ADDR_LEN);
	add_int(add_int(add_int(c, 0), 0), 0);
	return send_all(ses.init, ses.init_len) ? 0 : -1;
}

/* continue the session on the connection s */
static void use_client(SOCKET s, unsigned int has, int linger) {
	int conn = ++ses.conn;
	msg_t *m;
	if (*ses.s != INVALID_SOCKET) closesocket(*ses.s);
	*ses.s = s;
	use_socket(s);
	ses.linger = (linger > 0) ? linger : cfg_linger;
	ulog("INFO: session resumed by a client");

	add_int(add_int(add_int(((char*) ses.init) + ses.init_len - 24, ses.received), ses.sent), ses.pending);
	if (!send_all(ses.init, ses.init_len)) goto fail;
	for (m = ses.first; m; m = m->next) {
		if (has >= m->n) {
			has -= m->n;
			continue;
		}
		if (m->data) {
			if (!send_all(m->data, m->len)) goto fail;
		} else {
			struct phdr ph;
			memset(&ph, 0, sizeof(ph));
			ph.cmd = itop(OOB_SEND);
			ph.msg_id = m->n - has; /* not swapped, as any message id */
			if (!send_all(&ph, sizeof(ph))) goto fail;
		}
		has = 0;
	}
	return;
 fail:
	/* if there is a new connection, then it is not this one that failed */
	if (conn == ses.conn) resume_lost();
}

int resume_fdset(fd_set *fds, int max_fd) {
	FD_SET(ses.ls, fds);
	if ((int) ses.ls > max_fd) max_fd = ses.ls;
	if (ses.cand != INVALID_SOCKET) {
		FD_SET(ses.cand, fds);
		if ((int) ses.cand > max_fd) max_fd = ses.cand;
	}
	return max_fd;
}

int resume_poll(void) {
	int conn = ses.conn;
	while (1) {
		if (ses.cand != INVALID_SOCKET && is_readable(ses.cand)) {
			SOCKET s = ses.cand;
			char req[RESUME_LEN];
			unsigned int u[2], pos = sizeof(struct phdr);
			struct phdr ph;
			ses.cand = INVALID_SOCKET;
			/* clients send it at once, so anything shorter is not one */
			if (recv(s, req, sizeof(req), 0) == sizeof(req)) {
				unsigned int has, linger;
				int ok;
				memcpy(&ph, req, sizeof(ph));
				memcpy(u, req + pos, 4);
				ok = ptoi(ph.cmd) == CMD_OCresume && ptoi(ph.len) == RESUME_LEN - sizeof(ph) &&
					ptoi(u[0]) == SET_PAR(DT_STRING, TOKEN_PAR) && same_token(req + pos + 4, ses.token);
				pos += 4 + TOKEN_PAR;
				memcpy(u, req + pos, 8);
				ok = ok && ptoi(u[0]) == SET_PAR(DT_INT, 4);
				has = ptoi(u[1]);
				memcpy(u, req + pos + 8, 8);
				ok = ok && ptoi(u[0]) == SET_PAR(DT_INT, 4);
				linger = ptoi(u[1]);
				memset(req, 0, sizeof(req));
				if (ok) {
					use_client(s, has, (int) linger);
					continue;
				}
			}
			ulog("WARNING: invalid request to resume the session, closing connection");
			closesocket(s);
		} else if (is_readable(ses.ls)) {
			SOCKET s = accept(ses.ls, 0, 0);
			if (s == INVALID_SOCKET) break;
			/* one at a time, so one that says nothing is in nobody's way */
			if (ses.cand != INVALID_SOCKET) closesocket(ses.cand);
			ses.cand = s;
#ifdef unix
			fcntl(s, F_SETFD, FD_CLOEXEC);
#endif
		} else break;
	}
	return conn != ses.conn;
}

int resume_expired(int busy) {
	time_t now = time(0);
	/* It is called several times per second, so a longer time since the last
	   call means that R was busy or the machine was asleep */
	if (!busy && now > ses.last_tick) ses.idle++;
	ses.last_tick = now;
	if (ses.idle < ses.linger) return 0;
	ulog("INFO: no client has resumed the session for %d seconds, closing it", ses.idle);
	return 1;
}

/*--- The following makes the indenting behavior of emacs compatible
      with Xcode's 4/4 setting ---*/
/* Local Variables: */
/* indent-tabs-mode: t */
/* tab-width: 4 */
/* c-basic-offset: 4 */
/* End: */
