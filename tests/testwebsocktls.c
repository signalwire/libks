/*
 * Copyright (c) 2026 SignalWire, Inc
 *
 * Permission is hereby granted, free of charge, to any person obtaining a copy
 * of this software and associated documentation files (the "Software"), to deal
 * in the Software without restriction, including without limitation the rights
 * to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
 * copies of the Software, and to permit persons to whom the Software is
 * furnished to do so, subject to the following conditions:
 *
 * The above copyright notice and this permission notice shall be included in all
 * copies or substantial portions of the Software.
 *
 * THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
 * IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
 * FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
 * AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
 * LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
 * OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
 * SOFTWARE.
 */

/*
 * kws_connect_verified(): which servers a client talks to over TLS.
 *
 * The server is OpenSSL's own, not a kws, so that it can say what reached it: a
 * server that is refused must not get the upgrade request, which has the url and
 * the headers in it, nor anything else over TLS. The certificates are made here
 * and signed by a CA made here, which the client trusts through SSL_CERT_FILE.
 *
 * A server that is accepted sends a text frame, and the client reads it. That
 * goes the same way for a kws that does not block, where kws_read_frame() does
 * the TLS handshake and the check.
 */

#include "libks/ks.h"
#include <tap.h>
#include "sockutil.h"

#ifndef _WIN32

/* Whether the blocks a thread frees can be looked at, see tls_look_at_freed() */
#ifndef __has_feature
#define __has_feature(feature) 0
#endif
#if defined(__linux__) && (defined(__SANITIZE_ADDRESS__) || __has_feature(address_sanitizer))
#define TLS_SEES_FREED 1
#define TLS_ASAN 1
#elif defined(__linux__) && defined(__GLIBC__) && !defined(__SANITIZE_THREAD__) && \
	!__has_feature(thread_sanitizer) && !__has_feature(memory_sanitizer)
#include <malloc.h>
#define TLS_SEES_FREED 1
#else
#define TLS_SEES_FREED 0
#endif

#define TLS_CONNECT_MS 5000
#define TLS_NO_CA "no-such-ca"

/* 64 characters: too long for a name, so nobody is asked for its address */
#define TLS_LONG_LABEL "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"

/* From kws.c, for what no certificate error says */
#define TLS_LOG_NO_HOST "No host to connect to"
#define TLS_LOG_NO_TLS "Not connecting without a wss:// url"
#define TLS_LOG_KWS "kws_connect_verified() makes the kws itself"
#define TLS_LOG_NO_ADDRESS "Failed to look up the host"
#define TLS_LOG_NO_PORT "the url's port is not a number from 1 to 65535"
#define TLS_LOG_USERINFO "a user name or password in the url is not supported"
#define TLS_LOG_IPV6 "IPv6 addresses in the url are not supported"
#define TLS_LOG_DOT "a host in the url that starts with a '.' is not supported"
#define TLS_LOG_SECOND_CHECK "Not sending a request"
#define TLS_LOG_TIMEOUT "WS handshake timed out"
#define TLS_LOG_NO_TLS_CONNECTION "Failed to negotiate ssl connection"
#ifdef __APPLE__
/* poll() has POLLHUP without POLLERR for a refused connect there, which
 * ks_socket_connect_ex() takes for a connection: the TLS handshake is what fails. */
#define TLS_LOG_NO_CONNECTION TLS_LOG_NO_TLS_CONNECTION
#else
#define TLS_LOG_NO_CONNECTION "Failed to connect to [localhost] port 1\n"
#endif
#define TLS_LOG_NO_CERT "SSL negotiation failed, no certificate"
#define TLS_LOG_INVALID "SSL negotiation failed, invalid certificate"

typedef enum {
	TLS_CERT_TRUSTED,    /* signed by the CA the client trusts */
	TLS_CERT_UNTRUSTED,  /* by another one */
	TLS_CERT_EXPIRED,    /* by the trusted one, out of date */
	TLS_CERT_NONE        /* the server has none */
} tls_cert_t;

struct tls_ca {
	X509 *cert;
	EVP_PKEY *key;
};

struct tls_header {
	const char *key;
	const char *value;
};

struct tls_case {
	const char *name;
	const char *host;               /* the server listens on its address */
	tls_cert_t cert;
	const char *san;                /* what the certificate is for */
	const char *cn;                 /* its subject's CN, or NULL for "test server" */
	const char *url;                /* %u is the server's port; NULL gives the host and the path without a url */
	const char *protocol;
	struct tls_header headers[2];
	const char *secret;             /* not to be in a block that the connect frees */
	int created;                    /* with a kws from kws_create() */
	kws_init_callback_t init_callback; /* set on that kws */
	int unverified;                 /* with kws_connect_ex() */
	int connected_before;           /* with kws_connect_ex() first, and then the same kws again */
	int validate;                   /* with ssl_validate_certificate */
	int no_ca;                      /* no CA store where OpenSSL looks for it */
	int no_block;
	int keep_sock;                  /* without KWS_CLOSE_SOCK */
	int handshake_timeout_ms;
	const char *request_line;       /* what the server is to get, or NULL: refused */
	int answers_403;                /* the server's answer to that request */
	int closes;                     /* the server closes behind its answer */
	int stalls;                     /* the server does not go on with TLS while the client waits */
	int refused_after_request;      /* the server gets the request, and is refused only then */
	int refused_before_connect;
	long refused_error;             /* the X509_V_ERR_ logged for a server that is refused, or 0: */
	const char *refused_log;        /* the text logged, or NULL */
	const char *not_logged;         /* a text not logged, or NULL */
	int not_copied;                 /* refused with nothing taken from the caller's pool */
	int default_port;               /* connects to port 443, see tls_default_port_tried() */
};

struct tls_srv {
	ks_socket_t sock;
	SSL_CTX *ssl_ctx;
	ks_mutex_t *mutex;
	int answers_403;
	int closes;
	int stalls;
	int stop;
	int accepted;         /* connections */
	int received;         /* bytes that came over TLS, up to the end of the request */
	char request[4096];
	char sni[256];
};

static struct tls_ca trusted_ca, untrusted_ca;
static char ca_path[512] = "";
static char tls_log[8192];   /* the errors the client logged in this case */
static KS_THREAD_LOCAL const char *tls_secret;   /* looked for in the blocks this thread frees, unless NULL */
static char tls_uncleared[2048];   /* the blocks that had it in them */

#if TLS_SEES_FREED
static void tls_look_at_freed(const void *block, size_t size)
{
	const char *secret = tls_secret;
	size_t used;

	if (!secret || !block || !memmem(block, size, secret, strlen(secret))) {
		return;
	}

	/* What is freed from here on is not looked at until this is done. */
	tls_secret = NULL;
	used = strlen(tls_uncleared);
	snprintf(tls_uncleared + used, sizeof(tls_uncleared) - used, "[%.*s]", (int)size, (const char *)block);
	tls_secret = secret;
}

#ifdef TLS_ASAN
/* From sanitizer/allocator_interface.h, which not every gcc installs */
extern int __sanitizer_install_malloc_and_free_hooks(void (*malloc_hook)(const volatile void *, size_t),
	void (*free_hook)(const volatile void *));
extern size_t __sanitizer_get_allocated_size(const volatile void *block);

/* ASAN takes no free hook without a malloc hook. */
static void tls_malloc_hook(const volatile void *block, size_t size)
{
	(void)block;
	(void)size;
}

static void tls_free_hook(const volatile void *block)
{
	if (tls_secret && block) {
		tls_look_at_freed((const void *)block, __sanitizer_get_allocated_size(block));
	}
}

__attribute__((constructor)) static void tls_hook_install(void)
{
	__sanitizer_install_malloc_and_free_hooks(tls_malloc_hook, tls_free_hook);
}
#else
/* glibc's own, under its other name. This free() is the one that the libraries call too. */
extern void __libc_free(void *block);

void free(void *block)
{
	if (tls_secret) {
		tls_look_at_freed(block, malloc_usable_size(block));
	}

	__libc_free(block);
}
#endif
#endif

/* A block that is freed as it is has to be seen, or a case would pass for nothing. */
static int tls_sees_uncleared(void)
{
	/* The compiler takes free() for a function that reads and writes nothing of
	 * this file's, unless it does not know what is called. */
	static void (*const volatile free_block)(void *) = free;
	static const char text[] = "freed as it is";
	char *block = ks_mprintf("%s", text);
	int seen;

	*tls_uncleared = '\0';
	tls_secret = text;
	free_block(block);
	tls_secret = NULL;
	seen = strstr(tls_uncleared, text) != NULL;
	*tls_uncleared = '\0';

	return seen;
}

static void tls_logger(const char *file, const char *func, int line, int level, const char *fmt, ...)
{
	ks_size_t used;
	va_list ap;

	(void)file;
	(void)func;
	(void)line;

	/* The server's thread logs too, but no errors. */
	if (level != KS_LOG_LEVEL_ERROR) {
		return;
	}

	used = strlen(tls_log);

	va_start(ap, fmt);
	vsnprintf(tls_log + used, sizeof(tls_log) - used, fmt, ap);
	va_end(ap);
}

static EVP_PKEY *tls_make_key(void)
{
	EVP_PKEY_CTX *key_ctx = EVP_PKEY_CTX_new_id(EVP_PKEY_EC, NULL);
	EVP_PKEY *key = NULL;

	if (!key_ctx || EVP_PKEY_keygen_init(key_ctx) <= 0 ||
		EVP_PKEY_CTX_set_ec_paramgen_curve_nid(key_ctx, NID_X9_62_prime256v1) <= 0 ||
		EVP_PKEY_keygen(key_ctx, &key) <= 0) {
		key = NULL;
	}

	EVP_PKEY_CTX_free(key_ctx);

	return key;
}

static int tls_add_ext(X509 *cert, int nid, const char *value)
{
	X509_EXTENSION *ext = X509V3_EXT_conf_nid(NULL, NULL, nid, value);
	int added = ext && X509_add_ext(cert, ext, -1);

	X509_EXTENSION_free(ext);

	return added;
}

/* ca: who signs it, NULL for a CA certificate that signs itself. name is the
 * subject's CN, which is not to count: only san is. */
static X509 *tls_make_cert(EVP_PKEY *key, const char *name, const struct tls_ca *ca, const char *san, int expired)
{
	static long serial = 0;
	X509 *cert = X509_new();
	X509_NAME *subject;

	if (!cert) {
		return NULL;
	}

	subject = X509_NAME_new();

	/* 2 is X.509 version 3, the one with extensions. */
	if (!subject || !X509_set_version(cert, 2) ||
		!ASN1_INTEGER_set(X509_get_serialNumber(cert), ++serial) ||
		!X509_gmtime_adj(X509_getm_notBefore(cert), -7200) ||
		!X509_gmtime_adj(X509_getm_notAfter(cert), expired ? -3600 : 3600) ||
		!X509_set_pubkey(cert, key) ||
		!X509_NAME_add_entry_by_txt(subject, "CN", MBSTRING_ASC, (const unsigned char *)name, -1, -1, 0) ||
		!X509_set_subject_name(cert, subject) ||
		!X509_set_issuer_name(cert, ca ? X509_get_subject_name(ca->cert) : subject) ||
		!(ca ? tls_add_ext(cert, NID_subject_alt_name, san) : tls_add_ext(cert, NID_basic_constraints, "critical,CA:TRUE")) ||
		!X509_sign(cert, ca ? ca->key : key, EVP_sha256())) {
		X509_free(cert);
		cert = NULL;
	}

	X509_NAME_free(subject);

	return cert;
}

static int tls_ca_make(struct tls_ca *ca, const char *name)
{
	return (ca->key = tls_make_key()) && (ca->cert = tls_make_cert(ca->key, name, NULL, NULL, 0));
}

static void tls_ca_free(struct tls_ca *ca)
{
	X509_free(ca->cert);
	EVP_PKEY_free(ca->key);
}

/* The CA goes over the file sockutil_cert_make() made, which has a directory of its own. */
static int tls_ca_write(const struct tls_ca *ca)
{
	FILE *fp;
	int written;

	if (!sockutil_cert_make("testwebsocktls.pem", ca_path, sizeof(ca_path)) || !(fp = fopen(ca_path, "w"))) {
		return 0;
	}

	written = PEM_write_X509(fp, ca->cert);

	return fclose(fp) == 0 && written;
}

/* Without a certificate a TLS 1.2 handshake needs a cipher that has no use for one. */
static int tls_allow_no_cert(SSL *ssl)
{
	return SSL_set_max_proto_version(ssl, TLS1_2_VERSION) && SSL_set_cipher_list(ssl, "aNULL:@SECLEVEL=0");
}

static int tls_srv_sni(SSL *ssl, int *alert, void *arg)
{
	struct tls_srv *srv = (struct tls_srv *)arg;
	const char *sni = SSL_get_servername(ssl, TLSEXT_NAMETYPE_host_name);

	(void)alert;

	ks_snprintf(srv->sni, sizeof(srv->sni), "%s", ks_str_nil(sni));

	return SSL_TLSEXT_ERR_OK;
}

static SSL_CTX *tls_srv_ctx(struct tls_srv *srv, tls_cert_t type, const char *san, const char *cn)
{
	SSL_CTX *ssl_ctx = SSL_CTX_new(TLS_server_method());
	EVP_PKEY *key = NULL;
	X509 *cert = NULL;
	int ready;

	if (!ssl_ctx) {
		return NULL;
	}

	SSL_CTX_set_tlsext_servername_callback(ssl_ctx, tls_srv_sni);
	SSL_CTX_set_tlsext_servername_arg(ssl_ctx, srv);

	if (type == TLS_CERT_NONE) {
		return ssl_ctx;
	}

	ready = (key = tls_make_key()) &&
		(cert = tls_make_cert(key, cn ? cn : "test server", type == TLS_CERT_UNTRUSTED ? &untrusted_ca : &trusted_ca, san, type == TLS_CERT_EXPIRED)) &&
		SSL_CTX_use_certificate(ssl_ctx, cert) &&
		SSL_CTX_use_PrivateKey(ssl_ctx, key);

	X509_free(cert);
	EVP_PKEY_free(key);

	if (!ready) {
		SSL_CTX_free(ssl_ctx);

		return NULL;
	}

	return ssl_ctx;
}

/* The answer to the upgrade request, and a text frame behind it. */
static void tls_srv_answer(struct tls_srv *srv, SSL *ssl)
{
	static const char key_header[] = "Sec-WebSocket-Key: ";
	unsigned char digest[SHA_DIGEST_LENGTH];
	char accept[2 * SHA_DIGEST_LENGTH] = "";
	char input[256] = "";
	char answer[512] = "";
	char *key = strstr(srv->request, key_header);

	if (srv->answers_403) {
		static const char refusal[] = "HTTP/1.1 403 Forbidden\r\n\r\n";

		SSL_write(ssl, refusal, (int)strlen(refusal));

		return;
	}

	if (!key) {
		return;
	}

	key += strlen(key_header);
	ks_snprintf(input, sizeof(input), "%.*s%s", (int)strcspn(key, "\r"), key, WEBSOCKET_GUID);
	SHA1((unsigned char *)input, strlen(input), digest);
	EVP_EncodeBlock((unsigned char *)accept, digest, sizeof(digest));

	ks_snprintf(answer, sizeof(answer),
		"HTTP/1.1 101 Switching Protocols\r\n"
		"Upgrade: websocket\r\n"
		"Connection: Upgrade\r\n"
		"Sec-WebSocket-Accept: %s\r\n\r\n"
		"\x81\x02ok", accept);

	SSL_write(ssl, answer, (int)strlen(answer));
}

static void tls_srv_serve(struct tls_srv *srv, ks_socket_t sock, int no_cert)
{
	struct timeval tv = { TLS_CONNECT_MS / 1000, 0 };
	SSL *ssl = SSL_new(srv->ssl_ctx);
	char rest[256];
	int r;

	/* A client that neither sends nor closes ends this too. */
	setsockopt(sock, SOL_SOCKET, SO_RCVTIMEO, (const char *)&tv, sizeof(tv));

	if (ssl && (!no_cert || tls_allow_no_cert(ssl)) && SSL_set_fd(ssl, (int)sock) && SSL_accept(ssl) == 1) {
		while (srv->received < (int)sizeof(srv->request) - 1 &&
			(r = SSL_read(ssl, srv->request + srv->received, (int)sizeof(srv->request) - 1 - srv->received)) > 0) {
			srv->received += r;

			if (strstr(srv->request, "\r\n\r\n")) {
				tls_srv_answer(srv, ssl);

				/* Until the client closes, unless it is to see the server close. */
				while (!srv->closes && SSL_read(ssl, rest, sizeof(rest)) > 0) {}

				break;
			}
		}

		SSL_shutdown(ssl);
	}

	SSL_free(ssl);
	ks_socket_close(&sock);
}

struct tls_srv_thread_data {
	struct tls_srv *srv;
	int no_cert;
};

/* Serves until told to stop, and then still what has connected by that time:
 * accepted is every connection the client made. */
static void *tls_srv_thread(ks_thread_t *thread, void *thread_data)
{
	struct tls_srv_thread_data *data = (struct tls_srv_thread_data *)thread_data;
	struct tls_srv *srv = data->srv;

	(void)thread;

	for (;;) {
		struct pollfd pfd = { 0 };
		int stop;

		ks_mutex_lock(srv->mutex);
		stop = srv->stop;
		ks_mutex_unlock(srv->mutex);

		if (srv->stalls && !stop) {
			ks_sleep_ms(10);
			continue;
		}

		pfd.fd = srv->sock;
		pfd.events = POLLIN;

		if (poll(&pfd, 1, stop ? 0 : 20) > 0) {
			ks_socket_t sock = accept(srv->sock, NULL, NULL);

			if (sock == KS_SOCK_INVALID) {
				break;
			}

			srv->accepted++;
			tls_srv_serve(srv, sock, data->no_cert);
		} else if (stop) {
			break;
		}
	}

	return NULL;
}

/* A socket listening on the host's address, on a port the system picks. */
static ks_socket_t tls_listen(const char *host)
{
	ks_sockaddr_t addr = { 0 };
	ks_socket_t sock;

	if (ks_addr_getbyname(host, 0, AF_UNSPEC, &addr) != KS_STATUS_SUCCESS ||
		(sock = socket(addr.family, SOCK_STREAM, IPPROTO_TCP)) == KS_SOCK_INVALID) {
		return KS_SOCK_INVALID;
	}

	if (ks_addr_bind(sock, &addr) != KS_STATUS_SUCCESS || listen(sock, 4) != 0) {
		ks_socket_close(&sock);

		return KS_SOCK_INVALID;
	}

	return sock;
}

static void tls_init_no_cert(kws_t *kws, SSL *ssl)
{
	(void)kws;

	if (!tls_allow_no_cert(ssl)) {
		diag("no cipher that works without a certificate");
	}
}

static int tls_open_count(void)
{
	int fd, count = 0;

	for (fd = 0; fd < 1024; fd++) {
		count += fcntl(fd, F_GETFD) != -1;
	}

	return count;
}

/* Destroy the kws while other descriptors have the lowest free numbers, and so the
 * number of its socket if that is closed already. Whether they are all still open. */
static int tls_kws_destroy(kws_t **kwsP)
{
	int others[4], i, others_open = 1;

	for (i = 0; i < 4; i++) {
		others[i] = dup(1);
	}

	kws_destroy(kwsP);

	for (i = 0; i < 4; i++) {
		others_open = close(others[i]) == 0 && others_open;
	}

	return others_open;
}

/* The frame a server sends once it has accepted the upgrade request. */
static int tls_read_ok(kws_t *kws)
{
	kws_opcode_t oc = WSOC_INVALID;
	uint8_t *data = NULL;
	ks_ssize_t r = -2;
	int tries;

	for (tries = 0; r == -2 && tries < TLS_CONNECT_MS / 10; tries++) {
		if ((r = kws_read_frame(kws, &oc, &data)) == -2) {
			kws_wait_sock(kws, 10, KS_POLL_READ);
		}
	}

	return r == 2 && oc == WSOC_TEXT && !memcmp(data, "ok", 2);
}

/* Whether reading on fails, as it is to once the server has closed. */
static int tls_read_to_end(kws_t *kws)
{
	kws_opcode_t oc = WSOC_INVALID;
	uint8_t *data = NULL;
	ks_ssize_t r = 0;
	int tries;

	for (tries = 0; (r == -2 || r >= 0) && tries < TLS_CONNECT_MS / 10; tries++) {
		if ((r = kws_read_frame(kws, &oc, &data)) == -2) {
			kws_wait_sock(kws, 10, KS_POLL_READ);
		}
	}

	return r < 0 && r != -2;
}

static ks_json_t *tls_params(const struct tls_case *c, ks_port_t port)
{
	ks_json_t *params = ks_json_create_object();
	ks_json_t *headers, *header;
	char url[256];
	int i;

	if (c->url) {
		ks_snprintf(url, sizeof(url), c->url, (unsigned int)port);
		ks_json_add_string_to_object(params, "url", url);
	} else {
		ks_json_add_string_to_object(params, "host", c->host);
		ks_json_add_string_to_object(params, "path", "/x");
	}

	if (c->protocol) {
		ks_json_add_string_to_object(params, "protocol", c->protocol);
	}

	if (c->headers[0].key) {
		headers = ks_json_add_array_to_object(params, "headers");

		for (i = 0; i < 2 && c->headers[i].key; i++) {
			header = ks_json_add_object_to_array(headers);
			ks_json_add_string_to_object(header, "key", c->headers[i].key);
			ks_json_add_string_to_object(header, "value", c->headers[i].value);
		}
	}

	if (c->handshake_timeout_ms) {
		ks_json_add_number_to_object(params, "ws_handshake_timeout_ms", c->handshake_timeout_ms);
	}

	if (c->validate) {
		ks_json_add_bool_to_object(params, "ssl_validate_certificate", KS_TRUE);
	}

	return params;
}

/* What the server got is the request for the url, with the url's host in it and in
 * the SNI, and with the headers from the params, in their order, at its end. */
static int tls_request_right(const struct tls_case *c, const struct tls_srv *srv)
{
	char host_line[256], protocol_line[256], request_end[256] = "\r\n";
	const char *protocol = strstr(srv->request, "\r\nSec-WebSocket-Protocol:");
	size_t used;
	int i;

	for (i = 0; i < 2 && c->headers[i].key; i++) {
		used = strlen(request_end);
		ks_snprintf(request_end + used, sizeof(request_end) - used, "%s: %s\r\n", c->headers[i].key, c->headers[i].value);
	}

	used = strlen(request_end);
	ks_snprintf(request_end + used, sizeof(request_end) - used, "\r\n");
	ks_snprintf(host_line, sizeof(host_line), "\r\nHost: %s\r\n", c->host);
	ks_snprintf(protocol_line, sizeof(protocol_line), "\r\nSec-WebSocket-Protocol: %s\r\n", ks_str_nil(c->protocol));

	return !strncmp(srv->request, c->request_line, strlen(c->request_line)) &&
		strstr(srv->request, host_line) &&
		strstr(srv->request, request_end) &&
		(c->protocol ? protocol && !strncmp(protocol, protocol_line, strlen(protocol_line)) : !protocol) &&
		/* An address is no server name (RFC 6066, section 3): none is sent for it. */
		!strcmp(srv->sni, strcmp(c->host, "127.0.0.1") ? c->host : "");
}

/* Port 443 is not the test server's, and what is on it is not known. Without
 * anything there the log says which port the connect was for. */
static int tls_default_port_tried(void)
{
	static const char failed[] = "Failed to connect to ";
	static const char failed_443[] = "Failed to connect to [localhost] port 443\n";

	return !strstr(tls_log, TLS_LOG_NO_ADDRESS) && !strstr(tls_log, TLS_LOG_NO_PORT) &&
		(!strstr(tls_log, failed) || strstr(tls_log, failed_443));
}

static int tls_run(const struct tls_case *c)
{
	const char *refused_log = c->refused_error ? X509_verify_cert_error_string(c->refused_error) : c->refused_log;
	kws_flag_t flags = (c->no_block ? 0 : KWS_BLOCK) | (c->keep_sock ? 0 : KWS_CLOSE_SOCK);
	struct tls_srv srv = { 0 };
	struct tls_srv_thread_data data = { 0 };
	ks_thread_t *server_thread = NULL;
	ks_status_t status = KS_STATUS_FAIL;
	ks_pool_t *pool = NULL;
	ks_size_t pool_before = 0, pool_after = 0;
	ks_json_t *params = NULL;
	kws_t *kws = NULL, *kws_before;
	int connected = 0, kws_kept = 1, ready = 0, open_count = tls_open_count(), destroyed = 0, passed;

	*tls_log = '\0';
	*tls_uncleared = '\0';

	if (c->secret && !tls_sees_uncleared()) {
		diag("a block with the secret in it was freed, and not seen");

		return 0;
	}

	setenv("SSL_CERT_FILE", c->no_ca ? TLS_NO_CA : ca_path, 1);
	setenv("SSL_CERT_DIR", TLS_NO_CA, 1);

	ks_pool_open(&pool);
	ks_mutex_create(&srv.mutex, KS_MUTEX_FLAG_DEFAULT, pool);
	srv.answers_403 = c->answers_403;
	srv.closes = c->closes;
	srv.stalls = c->stalls;
	data.srv = &srv;
	data.no_cert = c->cert == TLS_CERT_NONE;

	if ((srv.sock = tls_listen(c->host)) == KS_SOCK_INVALID || !(srv.ssl_ctx = tls_srv_ctx(&srv, c->cert, c->san, c->cn)) ||
		ks_thread_create(&server_thread, tls_srv_thread, &data, pool) != KS_STATUS_SUCCESS) {
		diag("could not start the server");
		goto end;
	}

	ready = 1;
	params = tls_params(c, sockutil_port(srv.sock));

	if (c->created) {
		kws_create(&kws, pool);
		kws_set_init_callback(kws, c->init_callback);
	}

	if (c->unverified || c->connected_before) {
		status = kws_connect_ex(&kws, params, flags, pool, NULL, TLS_CONNECT_MS);
	}

	kws_before = kws;

	if (!c->unverified) {
		/* Only for this thread: the server has the request too. */
		tls_secret = c->secret;
		/* The server's thread takes nothing from the pool: what is taken is the connect's. */
		ks_pool_stats(pool, NULL, NULL, NULL, &pool_before);
		status = kws_connect_verified(&kws, params, flags, pool, TLS_CONNECT_MS);
		ks_pool_stats(pool, NULL, NULL, NULL, &pool_after);
		tls_secret = NULL;
	}

	if (!c->unverified && status != KS_STATUS_SUCCESS) {
		kws_kept = kws == kws_before;
	}

	if (status == KS_STATUS_SUCCESS && !(connected = tls_read_ok(kws)) && c->no_block) {
		/* Refused in kws_read_frame(). To read on must not get it any further. */
		connected = tls_read_ok(kws);
	}

	if (connected && c->closes) {
		connected = tls_read_to_end(kws);
	}

	destroyed = tls_kws_destroy(&kws);

 end:
	ks_mutex_lock(srv.mutex);
	srv.stop = 1;
	ks_mutex_unlock(srv.mutex);

	if (server_thread) {
		ks_thread_join(server_thread);
	}

	if (params) {
		ks_json_delete(&params);
	}

	ks_socket_close(&srv.sock);
	SSL_CTX_free(srv.ssl_ctx);
	ks_mutex_destroy(&srv.mutex);
	ks_pool_close(&pool);
	open_count = tls_open_count() - open_count;

	if (c->request_line) {
		passed = ready && connected == !(c->answers_403 || c->refused_after_request) && srv.accepted == 1 && tls_request_right(c, &srv) &&
			(!refused_log || strstr(tls_log, refused_log));
	} else {
		passed = ready && !connected && (status != KS_STATUS_SUCCESS || c->no_block) &&
			srv.accepted == !c->refused_before_connect && !srv.received &&
			(!refused_log || strstr(tls_log, refused_log));
	}

	if (c->not_logged && strstr(tls_log, c->not_logged)) {
		passed = 0;
	}

	if (c->not_copied && pool_after != pool_before) {
		passed = 0;
	}

	if (c->default_port && !tls_default_port_tried()) {
		passed = 0;
	}

	/* The TLS handshake is to refuse a server, before the second check has to. */
	if (strstr(tls_log, TLS_LOG_SECOND_CHECK)) {
		passed = 0;
	}

	passed = passed && kws_kept && open_count == 0 && destroyed && !*tls_uncleared;

	if (!passed) {
		diag("%s: status %d, %s, %d connections, %d descriptors left open, %s, %s, SNI [%s], the server got %d bytes [%s], log [%s], freed uncleared %s, %ld bytes taken from the pool", c->name, (int)status,
			connected ? "connected" : "not connected", srv.accepted, open_count, destroyed ? "none closed twice" : "one closed twice", kws_kept ? "kws kept" : "kws lost", srv.sni, srv.received, srv.request, tls_log, *tls_uncleared ? tls_uncleared : "none", (long)(pool_after - pool_before));
	}

	return passed;
}

static const struct tls_case tls_cases[] = {
	{
		.name = "a server with a certificate for the url's name is connected to",
		.host = "localhost", .san = "DNS:localhost", .url = "wss://localhost:%u/x",
		.request_line = "GET /x HTTP/1.1\r\n"
	},
	{
		.name = "a server with a certificate for the url's address is connected to",
		.host = "127.0.0.1", .san = "IP:127.0.0.1", .url = "wss://127.0.0.1:%u/x",
		.request_line = "GET /x HTTP/1.1\r\n"
	},
	{
		.name = "a server with an untrusted certificate is refused",
		.host = "localhost", .cert = TLS_CERT_UNTRUSTED, .san = "DNS:localhost", .url = "wss://localhost:%u/x",
		.refused_error = X509_V_ERR_UNABLE_TO_GET_ISSUER_CERT_LOCALLY
	},
	{
		.name = "a server with a certificate for another name is refused",
		.host = "localhost", .san = "DNS:other.example", .url = "wss://localhost:%u/x",
		.refused_error = X509_V_ERR_HOSTNAME_MISMATCH
	},
	{
		.name = "a server with the url's name only as the CN of its certificate is refused",
		.host = "localhost", .san = "IP:127.0.0.9", .cn = "localhost", .url = "wss://localhost:%u/x",
		.refused_error = X509_V_ERR_HOSTNAME_MISMATCH
	},
	{
		.name = "a server with a certificate for another address is refused",
		.host = "127.0.0.1", .san = "IP:127.0.0.2", .url = "wss://127.0.0.1:%u/x",
		.refused_error = X509_V_ERR_IP_ADDRESS_MISMATCH
	},
	{
		.name = "a server with the url's address as a name in its certificate is refused",
		.host = "127.0.0.1", .san = "DNS:127.0.0.1", .url = "wss://127.0.0.1:%u/x",
		.refused_error = X509_V_ERR_IP_ADDRESS_MISMATCH
	},
	/* The resolver takes these two hosts for 127.0.0.1 without asking anyone. The
	 * check takes them for names: they are not written as an IPv4 address is. */
	{
		.name = "a server with a certificate for a wildcard that covers the url's name is connected to",
		.host = "127.0.1", .san = "DNS:*.0.1", .url = "wss://127.0.1:%u/x",
		.request_line = "GET /x HTTP/1.1\r\n"
	},
	{
		.name = "a server with a certificate for a wildcard of another domain is refused",
		.host = "127.0.1", .san = "DNS:*.0.2", .url = "wss://127.0.1:%u/x",
		.refused_error = X509_V_ERR_HOSTNAME_MISMATCH
	},
	{
		.name = "a server with a certificate for a wildcard below the url's name is refused",
		.host = "127.0.1", .san = "DNS:*.127.0.1", .url = "wss://127.0.1:%u/x",
		.refused_error = X509_V_ERR_HOSTNAME_MISMATCH
	},
	{
		.name = "a server with a certificate for a wildcard that is only a part of a label is refused",
		.host = "127.0.1", .san = "DNS:1*.0.1", .url = "wss://127.0.1:%u/x",
		.refused_error = X509_V_ERR_HOSTNAME_MISMATCH
	},
	{
		.name = "a server with a certificate for a wildcard two levels above the url's name is refused",
		.host = "0x7f.0.0.1", .san = "DNS:*.0.1", .url = "wss://0x7f.0.0.1:%u/x",
		.refused_error = X509_V_ERR_HOSTNAME_MISMATCH
	},
	{
		.name = "a server with an expired certificate is refused",
		.host = "localhost", .cert = TLS_CERT_EXPIRED, .san = "DNS:localhost", .url = "wss://localhost:%u/x",
		.refused_error = X509_V_ERR_CERT_HAS_EXPIRED
	},
	{
		.name = "a server without a certificate is refused",
		.host = "localhost", .cert = TLS_CERT_NONE, .url = "wss://localhost:%u/x",
		.refused_log = TLS_LOG_NO_TLS_CONNECTION
	},
	{
		.name = "without a CA store every server is refused",
		.host = "localhost", .san = "DNS:localhost", .url = "wss://localhost:%u/x", .no_ca = 1,
		.refused_error = X509_V_ERR_UNABLE_TO_GET_ISSUER_CERT_LOCALLY
	},
	{
		.name = "a \"::\" in the url's query does not turn the check of the name off",
		.host = "localhost", .san = "DNS:other.example", .url = "wss://localhost:%u/x?a=::b",
		.refused_error = X509_V_ERR_HOSTNAME_MISMATCH
	},
	{
		.name = "a \"::\" in the url's query does not get in the way of the right name",
		.host = "localhost", .san = "DNS:localhost", .url = "wss://localhost:%u/x?a=::b",
		.request_line = "GET /x?a=::b HTTP/1.1\r\n"
	},
	{
		.name = "a name in the url's query is not the one that is checked",
		.host = "localhost", .san = "DNS:other.example", .url = "wss://localhost:%u/x?a=:other.example",
		.refused_error = X509_V_ERR_HOSTNAME_MISMATCH
	},
	{
		.name = "the request has the protocol from the params",
		.host = "localhost", .san = "DNS:localhost", .url = "wss://localhost:%u/x?a=b:c", .protocol = "chat",
		.request_line = "GET /x?a=b:c HTTP/1.1\r\n"
	},
	{
		.name = "the request has the headers from the params",
		.host = "localhost", .san = "DNS:localhost", .url = "wss://localhost:%u/x",
		.headers = { { "Authorization", "Bearer abc" }, { "X-Second", "2" } },
		.request_line = "GET /x HTTP/1.1\r\n"
	},
	{
		.name = "a server with a certificate for another name gets none of the headers from the params",
		.host = "localhost", .san = "DNS:other.example", .url = "wss://localhost:%u/x",
		.headers = { { "Authorization", "Bearer abc" }, { "X-Second", "2" } },
		.refused_error = X509_V_ERR_HOSTNAME_MISMATCH
	},
	{
		.name = "the request for a url with a ':' in the path and the query is right",
		.host = "localhost", .san = "DNS:localhost", .url = "wss://localhost:%u/a:b/c?d=e:f",
		.request_line = "GET /a:b/c?d=e:f HTTP/1.1\r\n"
	},
	{
		.name = "the request for a url with an '@' in the path and the query is right",
		.host = "localhost", .san = "DNS:localhost", .url = "wss://localhost:%u/a@b?c=d@e",
		.request_line = "GET /a@b?c=d@e HTTP/1.1\r\n"
	},
	{
		.name = "the request for a url without a path is right",
		.host = "localhost", .san = "DNS:localhost", .url = "wss://localhost:%u",
		.request_line = "GET / HTTP/1.1\r\n"
	},
	{
		.name = "the request for a url with a query and no path is right",
		.host = "localhost", .san = "DNS:localhost", .url = "wss://localhost:%u?a=b:c",
		.request_line = "GET /?a=b:c HTTP/1.1\r\n"
	},
	{
		.name = "the request for a url with a '/' in the query and no path is right",
		.host = "localhost", .san = "DNS:localhost", .url = "wss://localhost:%u?a=/b",
		.request_line = "GET /?a=/b HTTP/1.1\r\n"
	},
	{
		.name = "the request for a url with a fragment is right",
		.host = "localhost", .san = "DNS:localhost", .url = "wss://localhost:%u/x?a=b#f",
		.request_line = "GET /x?a=b HTTP/1.1\r\n"
	},
	{
		.name = "the request for a url with a fragment and no path is right",
		.host = "localhost", .san = "DNS:localhost", .url = "wss://localhost:%u#/f",
		.request_line = "GET / HTTP/1.1\r\n"
	},
	{
		.name = "the strings with the headers and with the request are cleared before they are freed",
		.host = "localhost", .san = "DNS:localhost", .url = "wss://localhost:%u/x?token=s3cret",
		.headers = { { "X-First", "s3cret-1" }, { "X-Second", "s3cret-2" } }, .secret = "s3cret",
		.request_line = "GET /x?token=s3cret HTTP/1.1\r\n"
	},
	{
		.name = "a ws url is refused without a connection",
		.host = "localhost", .san = "DNS:localhost", .url = "ws://localhost:%u/x",
		.refused_before_connect = 1, .refused_log = TLS_LOG_NO_TLS
	},
	{
		.name = "a host and a path without a url are refused without a connection",
		.host = "localhost", .san = "DNS:localhost",
		.refused_before_connect = 1, .refused_log = TLS_LOG_NO_TLS
	},
	{
		.name = "a url without a host is refused without a connection",
		.host = "localhost", .san = "DNS:localhost", .url = "wss://:%u/x",
		.refused_before_connect = 1, .refused_log = TLS_LOG_NO_HOST
	},
	{
		.name = "a url whose host has no address is refused",
		.host = "localhost", .san = "DNS:localhost", .url = "wss://" TLS_LONG_LABEL ":%u/x",
		.refused_before_connect = 1, .refused_log = TLS_LOG_NO_ADDRESS
	},
	{
		.name = "a user name in the url is refused without a connection, and neither copied to the pool nor logged",
		.host = "localhost", .san = "DNS:localhost", .url = "wss://token@localhost:%u/x",
		.refused_before_connect = 1, .refused_log = TLS_LOG_USERINFO, .not_logged = "token", .not_copied = 1
	},
	{
		.name = "a user name and a password in the url are refused without a connection, and the password is neither copied to the pool nor logged",
		.host = "localhost", .san = "DNS:localhost", .url = "wss://user:secret@localhost:%u/x",
		.refused_before_connect = 1, .refused_log = TLS_LOG_USERINFO, .not_logged = "secret", .not_copied = 1
	},
	{
		.name = "an IPv6 address is refused without a connection",
		.host = "localhost", .san = "DNS:localhost", .url = "wss://[::1]:%u/x",
		.refused_before_connect = 1, .refused_log = TLS_LOG_IPV6
	},
	{
		.name = "an IPv6 address without a port is refused without a connection",
		.host = "localhost", .san = "DNS:localhost", .url = "wss://[::1]/x",
		.refused_before_connect = 1, .refused_log = TLS_LOG_IPV6
	},
	{
		.name = "a name in the brackets of an IPv6 address is refused without a connection",
		.host = "localhost", .san = "DNS:localhost", .url = "wss://[localhost]:%u/x",
		.refused_before_connect = 1, .refused_log = TLS_LOG_IPV6
	},
	/* To OpenSSL the url's name is any subdomain of localhost: the certificate would do. */
	{
		.name = "a host that starts with a '.' is refused without a connection",
		.host = "localhost", .san = "DNS:a.localhost", .url = "wss://.localhost:%u/x",
		.refused_before_connect = 1, .refused_log = TLS_LOG_DOT
	},
	{
		.name = "a port that nothing listens on is refused",
		.host = "localhost", .san = "DNS:localhost", .url = "wss://localhost:1/x",
		.refused_before_connect = 1, .refused_log = TLS_LOG_NO_CONNECTION
	},
	{
		.name = "a ':' in the query of a url without a port is not the end of the host",
		.host = "localhost", .san = "DNS:localhost", .url = "wss://localhost/x?a=b:c",
		.refused_before_connect = 1, .default_port = 1
	},
	{
		.name = "an empty port is the default one",
		.host = "localhost", .san = "DNS:localhost", .url = "wss://localhost:/x",
		.refused_before_connect = 1, .default_port = 1
	},
	{
		.name = "65535 is a port",
		.host = "localhost", .san = "DNS:localhost", .url = "wss://localhost:65535/x",
		.refused_before_connect = 1, .not_logged = TLS_LOG_NO_PORT
	},
	{
		.name = "the port \"0\" is refused without a connection",
		.host = "localhost", .san = "DNS:localhost", .url = "wss://localhost:0/x",
		.refused_before_connect = 1, .refused_log = TLS_LOG_NO_PORT
	},
	{
		.name = "the port \"65536\" is refused without a connection",
		.host = "localhost", .san = "DNS:localhost", .url = "wss://localhost:65536/x",
		.refused_before_connect = 1, .refused_log = TLS_LOG_NO_PORT
	},
	{
		.name = "the port \"65979\" is refused without a connection",
		.host = "localhost", .san = "DNS:localhost", .url = "wss://localhost:65979/x",
		.refused_before_connect = 1, .refused_log = TLS_LOG_NO_PORT
	},
	{
		.name = "the port \"443abc\" is refused without a connection",
		.host = "localhost", .san = "DNS:localhost", .url = "wss://localhost:443abc/x",
		.refused_before_connect = 1, .refused_log = TLS_LOG_NO_PORT
	},
	{
		.name = "the port \"abc\" is refused without a connection",
		.host = "localhost", .san = "DNS:localhost", .url = "wss://localhost:abc/x",
		.refused_before_connect = 1, .refused_log = TLS_LOG_NO_PORT
	},
	{
		.name = "the port \"-1\" is refused without a connection",
		.host = "localhost", .san = "DNS:localhost", .url = "wss://localhost:-1/x",
		.refused_before_connect = 1, .refused_log = TLS_LOG_NO_PORT
	},
	{
		.name = "the port \"+443\" is refused without a connection",
		.host = "localhost", .san = "DNS:localhost", .url = "wss://localhost:+443/x",
		.refused_before_connect = 1, .refused_log = TLS_LOG_NO_PORT
	},
	{
		.name = "the port \" 443\" is refused without a connection",
		.host = "localhost", .san = "DNS:localhost", .url = "wss://localhost: 443/x",
		.refused_before_connect = 1, .refused_log = TLS_LOG_NO_PORT
	},
	{
		.name = "the server's port with \"abc\" behind it is refused without a connection",
		.host = "localhost", .san = "DNS:localhost", .url = "wss://localhost:%uabc/x",
		.refused_before_connect = 1, .refused_log = TLS_LOG_NO_PORT
	},
	{
		.name = "the server's port with a '+' before it is refused without a connection",
		.host = "localhost", .san = "DNS:localhost", .url = "wss://localhost:+%u/x",
		.refused_before_connect = 1, .refused_log = TLS_LOG_NO_PORT
	},
	{
		.name = "the server's port with a space before it is refused without a connection",
		.host = "localhost", .san = "DNS:localhost", .url = "wss://localhost: %u/x",
		.refused_before_connect = 1, .refused_log = TLS_LOG_NO_PORT
	},
	{
		.name = "a port that is none is refused before the host is looked up",
		.host = "localhost", .san = "DNS:localhost", .url = "wss://" TLS_LONG_LABEL ":0/x",
		.refused_before_connect = 1, .refused_log = TLS_LOG_NO_PORT
	},
	{
		.name = "a kws from kws_create() is refused without a connection",
		.host = "localhost", .san = "DNS:localhost", .url = "wss://localhost:%u/x", .created = 1,
		.refused_before_connect = 1, .refused_log = TLS_LOG_KWS
	},
	{
		.name = "a kws that kws_connect_ex() connected is refused",
		.host = "localhost", .san = "DNS:other.example", .url = "wss://localhost:%u/x", .connected_before = 1,
		.request_line = "GET /x HTTP/1.1\r\n", .refused_after_request = 1, .refused_log = TLS_LOG_KWS
	},
	{
		.name = "with ws_handshake_timeout_ms the right server is connected to",
		.host = "localhost", .san = "DNS:localhost", .url = "wss://localhost:%u/x", .handshake_timeout_ms = TLS_CONNECT_MS,
		.request_line = "GET /x HTTP/1.1\r\n"
	},
	{
		.name = "with ws_handshake_timeout_ms an untrusted server is refused",
		.host = "localhost", .cert = TLS_CERT_UNTRUSTED, .san = "DNS:localhost", .url = "wss://localhost:%u/x", .handshake_timeout_ms = TLS_CONNECT_MS,
		.refused_error = X509_V_ERR_UNABLE_TO_GET_ISSUER_CERT_LOCALLY
	},
	{
		.name = "a kws that does not block connects to the right server",
		.host = "localhost", .san = "DNS:localhost", .url = "wss://localhost:%u/x", .no_block = 1,
		.request_line = "GET /x HTTP/1.1\r\n"
	},
	{
		.name = "a kws that does not block refuses a server with a certificate for another name",
		.host = "localhost", .san = "DNS:other.example", .url = "wss://localhost:%u/x", .no_block = 1,
		.refused_error = X509_V_ERR_HOSTNAME_MISMATCH
	},
	{
		.name = "the socket of a connect without KWS_CLOSE_SOCK is closed after a completed handshake",
		.host = "localhost", .san = "DNS:localhost", .url = "wss://localhost:%u/x", .keep_sock = 1,
		.request_line = "GET /x HTTP/1.1\r\n"
	},
	{
		.name = "the socket of a kws that does not block is closed after a completed handshake without KWS_CLOSE_SOCK",
		.host = "localhost", .san = "DNS:localhost", .url = "wss://localhost:%u/x", .no_block = 1, .keep_sock = 1,
		.request_line = "GET /x HTTP/1.1\r\n"
	},
	{
		.name = "the socket is closed once after a 403 without KWS_CLOSE_SOCK",
		.host = "localhost", .san = "DNS:localhost", .url = "wss://localhost:%u/x", .keep_sock = 1,
		.request_line = "GET /x HTTP/1.1\r\n", .answers_403 = 1
	},
	{
		.name = "the socket is closed once after the handshake timed out, without KWS_CLOSE_SOCK",
		.host = "localhost", .san = "DNS:localhost", .url = "wss://localhost:%u/x", .stalls = 1, .handshake_timeout_ms = 200, .keep_sock = 1,
		.refused_log = TLS_LOG_TIMEOUT
	},
	{
		.name = "the socket is closed once after the server closed, without KWS_CLOSE_SOCK",
		.host = "localhost", .san = "DNS:localhost", .url = "wss://localhost:%u/x", .closes = 1, .keep_sock = 1,
		.request_line = "GET /x HTTP/1.1\r\n"
	},
	{
		.name = "the socket of a kws that does not block is closed once after the server closed, without KWS_CLOSE_SOCK",
		.host = "localhost", .san = "DNS:localhost", .url = "wss://localhost:%u/x", .no_block = 1, .closes = 1, .keep_sock = 1,
		.request_line = "GET /x HTTP/1.1\r\n"
	},
	{
		.name = "the socket of a kws that does not block is closed once after a 403",
		.host = "localhost", .san = "DNS:localhost", .url = "wss://localhost:%u/x", .no_block = 1,
		.request_line = "GET /x HTTP/1.1\r\n", .answers_403 = 1
	},
	{
		.name = "the socket of a kws that does not block is closed once after a 403 without KWS_CLOSE_SOCK",
		.host = "localhost", .san = "DNS:localhost", .url = "wss://localhost:%u/x", .no_block = 1, .keep_sock = 1,
		.request_line = "GET /x HTTP/1.1\r\n", .answers_403 = 1
	},
	{
		.name = "the socket of a kws that does not block is closed once after the certificate failed, without KWS_CLOSE_SOCK",
		.host = "localhost", .san = "DNS:other.example", .url = "wss://localhost:%u/x", .no_block = 1, .keep_sock = 1,
		.refused_error = X509_V_ERR_HOSTNAME_MISMATCH
	},
	{
		.name = "kws_connect_ex() connects to a server with an untrusted certificate for another name",
		.host = "localhost", .cert = TLS_CERT_UNTRUSTED, .san = "DNS:other.example", .url = "wss://localhost:%u/x", .unverified = 1,
		.request_line = "GET /x HTTP/1.1\r\n"
	},
	{
		.name = "kws_connect_ex() with ssl_validate_certificate connects to a server with a trusted certificate",
		.host = "localhost", .san = "DNS:localhost", .url = "wss://localhost:%u/x", .unverified = 1, .validate = 1,
		.request_line = "GET /x HTTP/1.1\r\n"
	},
	{
		.name = "kws_connect_ex() with ssl_validate_certificate refuses a server with an untrusted certificate",
		.host = "localhost", .cert = TLS_CERT_UNTRUSTED, .san = "DNS:localhost", .url = "wss://localhost:%u/x", .unverified = 1, .validate = 1,
		.request_line = "GET /x HTTP/1.1\r\n", .refused_after_request = 1, .refused_log = TLS_LOG_INVALID
	},
	{
		.name = "kws_connect_ex() with ssl_validate_certificate refuses a server without a certificate",
		.host = "localhost", .cert = TLS_CERT_NONE, .url = "wss://localhost:%u/x", .unverified = 1, .validate = 1, .created = 1, .init_callback = tls_init_no_cert,
		.request_line = "GET /x HTTP/1.1\r\n", .refused_after_request = 1, .refused_log = TLS_LOG_NO_CERT
	}
};

int main(void)
{
	const int count = (int)(sizeof(tls_cases) / sizeof(tls_cases[0]));
	ks_sockaddr_t addr;
	int i, ready;

	/* A client that refuses the server closes the connection under it. */
	signal(SIGPIPE, SIG_IGN);

	ks_init();
	ks_global_set_logger(tls_logger);

	plan(count);

	/* What the resolver opens once and keeps, for a name or for an address, is not
	 * a socket that a case left open. */
	ks_addr_getbyname("localhost", 0, AF_UNSPEC, &addr);
	ks_addr_getbyname("127.0.1", 0, AF_UNSPEC, &addr);

	ready = tls_ca_make(&trusted_ca, "trusted test CA") && tls_ca_make(&untrusted_ca, "untrusted test CA") && tls_ca_write(&trusted_ca);

	if (!ready) {
		diag("could not make the CAs");
	}

	for (i = 0; i < count; i++) {
		skip(tls_cases[i].secret && !TLS_SEES_FREED, 1, "%s: what is freed can't be looked at here", tls_cases[i].name);
		ok(ready && tls_run(&tls_cases[i]), "%s", tls_cases[i].name);
		end_skip;
	}

	sockutil_cert_remove(ca_path);
	tls_ca_free(&trusted_ca);
	tls_ca_free(&untrusted_ca);

	ks_shutdown();

	done_testing();
}

#else

int main(void)
{
	plan(1);
	ok(1, "the test server needs poll() and setenv()");
	done_testing();
}

#endif

/* For Emacs:
 * Local Variables:
 * mode:c
 * indent-tabs-mode:t
 * tab-width:4
 * c-basic-offset:4
 * End:
 * For VIM:
 * vim:set softtabstop=4 shiftwidth=4 tabstop=4 noet:
 */
