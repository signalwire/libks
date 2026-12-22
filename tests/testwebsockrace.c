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
 * One thread reading a wss connection while another writes to it.
 *
 * A media stream reads on one thread and writes media on another, with the
 * same kws. kws_read_frame() is not read-only: on the peer's close frame it
 * calls kws_close(), which writes the close frame, runs SSL_shutdown() and
 * closes the socket. That ran in the middle of the writer's SSL_write() on the
 * same SSL object. OpenSSL took the writer's pending record for the reader's,
 * computed the 8-byte close frame's remaining length as 8 - 366, and copied
 * 16 KB from past the end of the frame: FreeSWITCH crashed in
 * memcpy <- SSL_write <- kws_raw_write <- kws_close <- kws_read_frame.
 *
 * In the first test the client floods the server with frames from one thread
 * while another reads, round after round. The server reads a few, sends its
 * close frame and reads on. Each round must end with every frame whole and the
 * client's own close frame in: the race also garbles records and loses that
 * frame when it does not crash.
 *
 * The other tests are what the kws promises along with that (kws.h, "Threads"):
 * a kws whose calls block lets one thread write while another waits in a read,
 * kws_close() from the writing thread ends the reader's reads without handing
 * it a stream with pieces missing, and kws_write_frame() fails until the
 * handshake is complete, which it is not when the certificate fails its check.
 * And what a close does to the writes of other threads: one that comes during
 * it fails at once, one that the peer is not taking is not waited for, and no
 * close frame goes out behind a frame that was cut. Nor does another frame,
 * whether the SSL object still holds a record of the cut frame or not. Nor a
 * TLS shutdown, when the frame that was cut is the close frame itself.
 * And a write that had to wait for the peer, on a kws whose calls block, went
 * out whole: it returns the frame's length, not the error it waited on.
 * And a close ends on a peer that goes on sending and never answers it.
 * A kws left with a cut frame can only be closed, and a thread that only reads
 * is told: kws_wait_sock() reports an error and kws_read_frame() fails.
 */

#include "libks/ks.h"
#include <tap.h>
#include "sockutil.h"

#define RACE_ROUNDS 30
#define RACE_FRAME_LEN 358   /* the media frame of the crash: 366 bytes on the wire with its header */
#define RACE_FRAMES_BEFORE_CLOSE 50

#define RACE_CLOSE_ROUNDS 3
#define RACE_SLOW_FRAME_LEN 4000
#define RACE_SLOW_FRAME_PIECES 4    /* it comes in this many pieces */
#define RACE_SLOW_PIECE_LEN ((4 + RACE_SLOW_FRAME_LEN) / RACE_SLOW_FRAME_PIECES)
#define RACE_SLOW_PIECE_GAP_MS 30   /* this far apart */

#define RACE_BIG_FRAME_LEN 32768
#define RACE_BIG_FRAME_WIRE (8 + RACE_BIG_FRAME_LEN)   /* from a client: 4 bytes of header, 4 of mask */

#define RACE_HUGE_FRAME_LEN (4 * 1024 * 1024)   /* 257 TLS records of 16 KB: a write has 200 tries */

#define RACE_SENDING_MS 4000   /* a peer goes on sending this long, far longer than a close may take */

static char cert_path[512] = "";
static char race_frame[RACE_FRAME_LEN];
static uint8_t race_slow_frame[4 + RACE_SLOW_FRAME_LEN];   /* as it goes on the wire: header, then payload */
static char race_big_frame[RACE_BIG_FRAME_LEN];
static char race_huge_frame[RACE_HUGE_FRAME_LEN];
static ks_mutex_t *race_mutex;   /* for what the threads of a test tell each other */

static void race_set(int *flag, int value)
{
	ks_mutex_lock(race_mutex);
	*flag = value;
	ks_mutex_unlock(race_mutex);
}

static int race_get(int *flag)
{
	int value;

	ks_mutex_lock(race_mutex);
	value = *flag;
	ks_mutex_unlock(race_mutex);

	return value;
}

static int race_frame_whole(kws_opcode_t oc, const uint8_t *data, ks_ssize_t len)
{
	return oc == WSOC_TEXT && len == RACE_FRAME_LEN && !memcmp(data, race_frame, RACE_FRAME_LEN);
}

static SSL_CTX *race_ssl_ctx(int server)
{
	SSL_CTX *ctx = SSL_CTX_new(server ? TLS_server_method() : TLS_client_method());

	if (!ctx) {
		return NULL;
	}

	if (server && (!SSL_CTX_use_certificate_chain_file(ctx, cert_path) ||
		!SSL_CTX_use_PrivateKey_file(ctx, cert_path, SSL_FILETYPE_PEM) ||
		!SSL_CTX_check_private_key(ctx))) {
		SSL_CTX_free(ctx);

		return NULL;
	}

	return ctx;
}

/* A socket listening on a port the system picks, and the address to connect to. */
static ks_socket_t race_listen(ks_sockaddr_t *addr)
{
	ks_socket_t sock;

	if (ks_addr_set(addr, "127.0.0.1", 0, AF_INET) != KS_STATUS_SUCCESS ||
		(sock = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP)) == KS_SOCK_INVALID) {
		return KS_SOCK_INVALID;
	}

	ks_socket_option(sock, SO_REUSEADDR, KS_TRUE);

	if (ks_addr_bind(sock, addr) != KS_STATUS_SUCCESS || listen(sock, 1) != 0) {
		ks_socket_close(&sock);
		return KS_SOCK_INVALID;
	}

	ks_addr_set(addr, "127.0.0.1", sockutil_port(sock), AF_INET);

	return sock;
}

struct race_srv {
	ks_socket_t sock;
	SSL_CTX *ssl_ctx;
	ks_pool_t *pool;
	int frames;        /* whole frames read */
	int clean;         /* every frame whole, then the client's close frame */
	char why[128];     /* or what went wrong */
	int stop;          /* told to end */
	int drain;         /* told to start reading */
	int drained;       /* has read enough for the client to be able to write again */
	int sent;          /* frames sent */
	uint64_t total;    /* bytes read off the socket */
	uint8_t tail[8];   /* the last of them */
};

/* Shut the listener first: if the client never connected, the server thread is
 * still in accept(), and this is what returns it. */
static void race_srv_join(struct race_srv *srv, ks_thread_t *server_thread)
{
	if (srv->sock != KS_SOCK_INVALID) {
		ks_socket_shutdown(srv->sock, 2);
		ks_socket_close(&srv->sock);
	}

	if (server_thread) {
		ks_thread_join(server_thread);
	}
}

/* The listening socket is bound and listening before this thread starts. */
static void *race_server_thread(ks_thread_t *thread, void *thread_data)
{
	struct race_srv *srv = (struct race_srv *)thread_data;
	static const uint8_t close_1000[2] = { 0x03, 0xe8 };
	ks_socket_t client_sock;
	kws_t *kws = NULL;
	int sent_close = 0;

	(void)thread;
	if ((client_sock = accept(srv->sock, NULL, NULL)) == KS_SOCK_INVALID) {
		return NULL;
	}

	if (kws_init(&kws, client_sock, srv->ssl_ctx, NULL, KWS_BLOCK, srv->pool) != KS_STATUS_SUCCESS) {
		ks_snprintf(srv->why, sizeof(srv->why), "server handshake failed");
		goto end;
	}

	for (;;) {
		kws_opcode_t oc = WSOC_INVALID;
		uint8_t *data = NULL;
		ks_ssize_t r;

		if (!sent_close && srv->frames == RACE_FRAMES_BEFORE_CLOSE) {
			/* The close frame, while the client is still writing. Sent as a
			 * frame, not with kws_close(), so the server reads on and sees
			 * whether the client's close frame comes back whole. */
			if (kws_write_frame(kws, WSOC_CLOSE, close_1000, sizeof(close_1000)) != sizeof(close_1000)) {
				ks_snprintf(srv->why, sizeof(srv->why), "server could not send its close frame");
				break;
			}
			sent_close = 1;
		}

		r = kws_read_frame(kws, &oc, &data);

		if (r <= 0) {
			if (oc == WSOC_CLOSE && sent_close) {
				srv->clean = 1;
			} else {
				ks_snprintf(srv->why, sizeof(srv->why), "read ended with opcode %d, %ld, after %d frames%s",
					(int)oc, (long)r, srv->frames, sent_close ? ", no close frame from the client" : "");
			}
			break;
		}

		if (!race_frame_whole(oc, data, r)) {
			ks_snprintf(srv->why, sizeof(srv->why), "frame %d garbled: opcode %d, %ld bytes", srv->frames, (int)oc, (long)r);
			break;
		}
		srv->frames++;
	}

 end:
	kws_destroy(&kws);
	ks_socket_close(&client_sock);

	return NULL;
}

struct race_writer {
	kws_t *kws;
	int stop;
	int writes;
};

/* What a media stream's write thread does: write frames until told to stop. */
static void *race_writer_thread(ks_thread_t *thread, void *thread_data)
{
	struct race_writer *w = (struct race_writer *)thread_data;

	(void)thread;

	while (!race_get(&w->stop)) {
		if (kws_write_frame(w->kws, WSOC_TEXT, race_frame, sizeof(race_frame)) != (ks_ssize_t)sizeof(race_frame)) {
			break;   /* closed under it: expected, the reader closes */
		}
		w->writes++;
	}

	return NULL;
}

static int race_round(SSL_CTX *server_ctx, SSL_CTX *client_ctx)
{
	ks_thread_t *server_thread = NULL, *writer_thread = NULL;
	ks_pool_t *pool = NULL;
	ks_sockaddr_t addr;
	ks_socket_t cl_sock = KS_SOCK_INVALID;
	struct race_srv srv = { 0 };
	struct race_writer w = { 0 };
	kws_t *kws = NULL;
	int closed = 0, connected = 0, sanity;

	ks_pool_open(&pool);
	srv.ssl_ctx = server_ctx;
	srv.pool = pool;

	if ((srv.sock = race_listen(&addr)) == KS_SOCK_INVALID) {
		diag("listen failed");
		goto end;
	}
	ks_thread_create(&server_thread, race_server_thread, &srv, pool);

	if ((cl_sock = ks_socket_connect(SOCK_STREAM, IPPROTO_TCP, &addr)) == KS_SOCK_INVALID) {
		diag("connect failed");
		goto end;
	}
	if (kws_init(&kws, cl_sock, client_ctx, "/race:localhost", KWS_BLOCK, pool) != KS_STATUS_SUCCESS) {
		diag("client handshake failed");
		goto end;
	}
	connected = 1;

	w.kws = kws;
	ks_thread_create(&writer_thread, race_writer_thread, &w, pool);

	/* What a media stream's read thread does: wait, read, until the close. */
	for (sanity = 1000; sanity > 0; sanity--) {
		int flags = kws_wait_sock(kws, 10, KS_POLL_READ | KS_POLL_ERROR);

		if (flags & KS_POLL_ERROR) {
			break;
		}

		if (flags & KS_POLL_READ) {
			kws_opcode_t oc = WSOC_INVALID;
			uint8_t *data = NULL;

			if (kws_read_frame(kws, &oc, &data) <= 0) {
				closed = (oc == WSOC_CLOSE);
				break;
			}
		}
	}

 end:
	race_set(&w.stop, 1);
	if (writer_thread) {
		ks_thread_join(writer_thread);
	}

	kws_destroy(&kws);
	race_srv_join(&srv, server_thread);
	ks_socket_close(&cl_sock);
	ks_pool_close(&pool);

	if (connected && !closed) {
		diag("the reader did not see the close (server read %d frames, client wrote %d)", srv.frames, w.writes);
	} else if (closed && !srv.clean) {
		diag("server: %s", srv.why);
	}

	return closed && srv.clean && w.writes > 0;
}

/* Says nothing until it is spoken to: sends back each frame it reads. */
static void *race_echo_server_thread(ks_thread_t *thread, void *thread_data)
{
	struct race_srv *srv = (struct race_srv *)thread_data;
	ks_socket_t client_sock;
	kws_t *kws = NULL;

	(void)thread;
	if ((client_sock = accept(srv->sock, NULL, NULL)) == KS_SOCK_INVALID) {
		return NULL;
	}

	if (kws_init(&kws, client_sock, srv->ssl_ctx, NULL, KWS_BLOCK, srv->pool) == KS_STATUS_SUCCESS) {
		for (;;) {
			kws_opcode_t oc = WSOC_INVALID;
			uint8_t *data = NULL;
			ks_ssize_t r = kws_read_frame(kws, &oc, &data);

			if (r <= 0 || kws_write_frame(kws, oc, data, (ks_size_t)r) != r) {
				break;
			}
		}
	}

	kws_destroy(&kws);
	ks_socket_close(&client_sock);

	return NULL;
}

struct race_waiter {
	kws_t *kws;
	int reading;   /* the reader is about to wait in its read */
	int echoed;    /* and it got the frame back */
	int wrote;     /* the write returned */
};

static void *race_waiting_reader_thread(ks_thread_t *thread, void *thread_data)
{
	struct race_waiter *wt = (struct race_waiter *)thread_data;
	kws_opcode_t oc = WSOC_INVALID;
	uint8_t *data = NULL;
	ks_ssize_t r;

	(void)thread;

	/* No kws_wait_sock() first: this read is the one that waits, and the server
	 * sends nothing until the write below reaches it. */
	race_set(&wt->reading, 1);
	r = kws_read_frame(wt->kws, &oc, &data);

	if (r > 0 && race_frame_whole(oc, data, r)) {
		race_set(&wt->echoed, 1);
	}

	return NULL;
}

static void *race_one_write_thread(ks_thread_t *thread, void *thread_data)
{
	struct race_waiter *wt = (struct race_waiter *)thread_data;

	(void)thread;

	kws_write_frame(wt->kws, WSOC_TEXT, race_frame, sizeof(race_frame));
	race_set(&wt->wrote, 1);

	return NULL;
}

/* With ws_handshake_timeout_ms the calls of a kws block until they are done. A
 * thread waiting in its read for the peer to speak must not hold up the write
 * the peer is waiting for. server_ctx and client_ctx: NULL for plain ws. */
static int race_blocking(SSL_CTX *server_ctx, SSL_CTX *client_ctx)
{
	ks_thread_t *server_thread = NULL, *reader_thread = NULL, *writer_thread = NULL;
	ks_pool_t *pool = NULL;
	ks_sockaddr_t addr;
	ks_socket_t cl_sock = KS_SOCK_INVALID;
	struct race_srv srv = { 0 };
	struct race_waiter wt = { 0 };
	ks_json_t *params = NULL;
	kws_t *kws = NULL;
	int passed = 0, sanity;

	ks_pool_open(&pool);
	srv.ssl_ctx = server_ctx;
	srv.pool = pool;

	if ((srv.sock = race_listen(&addr)) == KS_SOCK_INVALID) {
		diag("listen failed");
		goto end;
	}
	ks_thread_create(&server_thread, race_echo_server_thread, &srv, pool);

	if ((cl_sock = ks_socket_connect(SOCK_STREAM, IPPROTO_TCP, &addr)) == KS_SOCK_INVALID) {
		diag("connect failed");
		goto end;
	}

	params = ks_json_create_object();
	ks_json_add_number_to_object(params, "ws_handshake_timeout_ms", 5000);

	if (kws_init_ex(&kws, cl_sock, client_ctx, "/race:localhost", KWS_BLOCK, pool, params) != KS_STATUS_SUCCESS) {
		diag("client handshake failed");
		goto end;
	}

	wt.kws = kws;
	ks_thread_create(&reader_thread, race_waiting_reader_thread, &wt, pool);

	/* Let the reader get into its read and wait there. */
	for (sanity = 500; sanity > 0 && !race_get(&wt.reading); sanity--) {
		ks_sleep_ms(10);
	}
	ks_sleep_ms(200);

	/* On a thread of its own: if it is held up, this one still has to end the test. */
	ks_thread_create(&writer_thread, race_one_write_thread, &wt, pool);

	for (sanity = 500; sanity > 0 && !race_get(&wt.echoed); sanity--) {
		ks_sleep_ms(10);
	}

	if (!(passed = race_get(&wt.echoed))) {
		diag("no echo: the write %s", race_get(&wt.wrote) ? "returned" : "is still held up by the read");

		/* End the read that waits, in the kernel if that is where it is, and with it the write. */
		ks_socket_shutdown(cl_sock, 2);
	}

 end:
	if (writer_thread) {
		ks_thread_join(writer_thread);
	}
	if (reader_thread) {
		ks_thread_join(reader_thread);
	}

	kws_destroy(&kws);
	if (params) {
		ks_json_delete(&params);
	}
	race_srv_join(&srv, server_thread);
	ks_socket_close(&cl_sock);
	ks_pool_close(&pool);

	return passed;
}

/* Sends a frame and the first piece of a second one, and keeps the rest back
 * until the client's close frame is in: the client's reader is inside that
 * second frame when the client closes, and cannot have the whole of it before.
 * Then it sends on as a peer does that has not read the close frame yet, the
 * rest of that frame and two more, piece by piece. It never reads. */
static void *race_slow_server_thread(ks_thread_t *thread, void *thread_data)
{
	struct race_srv *srv = (struct race_srv *)thread_data;
	ks_socket_t client_sock;
	kws_t *kws = NULL;
	int piece;

	(void)thread;
	if ((client_sock = accept(srv->sock, NULL, NULL)) == KS_SOCK_INVALID) {
		return NULL;
	}

	if (kws_init(&kws, client_sock, srv->ssl_ctx, NULL, KWS_BLOCK, srv->pool) == KS_STATUS_SUCCESS &&
		kws_raw_write(kws, race_slow_frame, sizeof(race_slow_frame)) == (ks_ssize_t)sizeof(race_slow_frame) &&
		kws_raw_write(kws, race_slow_frame, RACE_SLOW_PIECE_LEN) == RACE_SLOW_PIECE_LEN) {

		kws_wait_sock(kws, 5000, KS_POLL_READ);

		for (piece = 1; piece < RACE_SLOW_FRAME_PIECES * 3; piece++) {
			/* The pause first: the client's TLS shutdown is then waiting for data. */
			ks_sleep_ms(RACE_SLOW_PIECE_GAP_MS);

			if (kws_raw_write(kws, race_slow_frame + (piece % RACE_SLOW_FRAME_PIECES) * RACE_SLOW_PIECE_LEN,
				RACE_SLOW_PIECE_LEN) != RACE_SLOW_PIECE_LEN) {
				break;
			}
		}
	}

	kws_destroy(&kws);
	ks_socket_close(&client_sock);

	return NULL;
}

struct race_reader {
	kws_t *kws;
	int frames;        /* whole frames read */
	int garbled;       /* it was handed something that is not one of the server's frames */
	char why[128];
};

static void *race_reader_thread(ks_thread_t *thread, void *thread_data)
{
	struct race_reader *rd = (struct race_reader *)thread_data;

	(void)thread;

	for (;;) {
		int flags = kws_wait_sock(rd->kws, 10, KS_POLL_READ | KS_POLL_ERROR);
		kws_opcode_t oc = WSOC_INVALID;
		uint8_t *data = NULL;
		ks_ssize_t r;

		if (flags & KS_POLL_ERROR) {
			break;
		}

		if (!(flags & KS_POLL_READ)) {
			continue;
		}

		if ((r = kws_read_frame(rd->kws, &oc, &data)) <= 0) {
			break;   /* closed under it: the only end that is not a frame */
		}

		if (oc != WSOC_TEXT || r != RACE_SLOW_FRAME_LEN || memcmp(data, race_slow_frame + 4, RACE_SLOW_FRAME_LEN)) {
			ks_snprintf(rd->why, sizeof(rd->why), "after %d frames: opcode %d, %ld bytes", race_get(&rd->frames), (int)oc, (long)r);
			race_set(&rd->garbled, 1);
			break;
		}

		race_set(&rd->frames, race_get(&rd->frames) + 1);
	}

	return NULL;
}

/* kws_close() from another thread than the one that reads, as a stream's write
 * thread does when it is done, with the reader inside a frame and the peer
 * still sending. The TLS shutdown in it reads the connection too, a few bytes
 * at a time. The reader's frame must end there: what comes after is not the
 * reader's to read, it would get it with those bytes missing. */
static int race_close_round(SSL_CTX *server_ctx, SSL_CTX *client_ctx)
{
	ks_thread_t *server_thread = NULL, *reader_thread = NULL;
	ks_pool_t *pool = NULL;
	ks_sockaddr_t addr;
	ks_socket_t cl_sock = KS_SOCK_INVALID;
	struct race_srv srv = { 0 };
	struct race_reader rd = { 0 };
	kws_t *kws = NULL;
	int connected = 0, sanity;

	ks_pool_open(&pool);
	srv.ssl_ctx = server_ctx;
	srv.pool = pool;

	if ((srv.sock = race_listen(&addr)) == KS_SOCK_INVALID) {
		diag("listen failed");
		goto end;
	}
	ks_thread_create(&server_thread, race_slow_server_thread, &srv, pool);

	if ((cl_sock = ks_socket_connect(SOCK_STREAM, IPPROTO_TCP, &addr)) == KS_SOCK_INVALID) {
		diag("connect failed");
		goto end;
	}
	if (kws_init(&kws, cl_sock, client_ctx, "/race:localhost", KWS_BLOCK | KWS_CLOSE_SOCK, pool) != KS_STATUS_SUCCESS) {
		diag("client handshake failed");
		goto end;
	}
	cl_sock = KS_SOCK_INVALID;   /* the kws closes it, under the reader */
	connected = 1;

	rd.kws = kws;
	ks_thread_create(&reader_thread, race_reader_thread, &rd, pool);

	/* The first frame, then time for the reader to get into the second. */
	for (sanity = 5000; sanity > 0 && !race_get(&rd.frames); sanity--) {
		ks_sleep_ms(1);
	}
	ks_sleep_ms(50);

	kws_close(kws, WS_NONE);

 end:
	if (reader_thread) {
		ks_thread_join(reader_thread);
	}

	kws_destroy(&kws);
	race_srv_join(&srv, server_thread);
	ks_socket_close(&cl_sock);
	ks_pool_close(&pool);

	if (rd.garbled) {
		diag("the reader was handed a frame that is not whole, %s", rd.why);
	} else if (connected && rd.frames != 1) {
		diag("the reader read %d frames, of which the server had sent one whole before the close", rd.frames);
	}

	return !rd.garbled && rd.frames == 1;
}

/* A kws that does not block comes back from kws_init() with the TLS handshake
 * still to do: kws_read_frame() goes on with it, maybe on another thread. A
 * frame must not be written into it. The peer here never answers, so the
 * handshake stays where kws_init() left it. */
static int race_early_write(SSL_CTX *client_ctx)
{
	ks_pool_t *pool = NULL;
	ks_sockaddr_t addr;
	ks_socket_t srv_sock, cl_sock = KS_SOCK_INVALID;
	kws_t *kws = NULL;
	ks_ssize_t r = 0;
	int passed = 0;

	ks_pool_open(&pool);

	if ((srv_sock = race_listen(&addr)) == KS_SOCK_INVALID) {
		diag("listen failed");
		goto end;
	}

	if ((cl_sock = ks_socket_connect(SOCK_STREAM, IPPROTO_TCP, &addr)) == KS_SOCK_INVALID) {
		diag("connect failed");
		goto end;
	}

	if (kws_init(&kws, cl_sock, client_ctx, "/race:localhost", 0, pool) != KS_STATUS_SUCCESS) {
		diag("kws_init failed");
		goto end;
	}

	r = kws_write_frame(kws, WSOC_TEXT, race_frame, sizeof(race_frame));

	if (!(passed = (r == -1))) {
		diag("kws_write_frame() returned %ld", (long)r);
	}

 end:
	kws_destroy(&kws);
	ks_socket_close(&cl_sock);
	ks_socket_close(&srv_sock);
	ks_pool_close(&pool);

	return passed;
}

/* A server and a client with their handshake done, for the tests below. */
struct race_conn {
	ks_pool_t *pool;
	struct race_srv srv;
	ks_thread_t *server_thread;
	ks_socket_t cl_sock;
	kws_t *kws;
};

static int race_open(struct race_conn *c, ks_thread_function_t server, SSL_CTX *server_ctx, SSL_CTX *client_ctx, kws_flag_t flags, ks_json_t *params)
{
	ks_sockaddr_t addr;

	memset(c, 0, sizeof(*c));
	c->cl_sock = KS_SOCK_INVALID;
	ks_pool_open(&c->pool);
	c->srv.ssl_ctx = server_ctx;
	c->srv.pool = c->pool;

	if ((c->srv.sock = race_listen(&addr)) == KS_SOCK_INVALID) {
		diag("listen failed");
		return 0;
	}
	ks_thread_create(&c->server_thread, server, &c->srv, c->pool);

	if ((c->cl_sock = ks_socket_connect(SOCK_STREAM, IPPROTO_TCP, &addr)) == KS_SOCK_INVALID) {
		diag("connect failed");
		return 0;
	}

	if (kws_init_ex(&c->kws, c->cl_sock, client_ctx, "/race:localhost", flags, c->pool, params) != KS_STATUS_SUCCESS) {
		diag("client handshake failed");
		return 0;
	}

	return 1;
}

static void race_shut(struct race_conn *c)
{
	kws_destroy(&c->kws);
	ks_socket_close(&c->cl_sock);
	race_set(&c->srv.stop, 1);
	race_srv_join(&c->srv, c->server_thread);
	ks_pool_close(&c->pool);
}

/* Answers the client's close after a while, so the client's close takes that long. */
static void *race_late_close_server_thread(ks_thread_t *thread, void *thread_data)
{
	struct race_srv *srv = (struct race_srv *)thread_data;
	ks_socket_t client_sock;
	kws_t *kws = NULL;

	(void)thread;
	if ((client_sock = accept(srv->sock, NULL, NULL)) == KS_SOCK_INVALID) {
		return NULL;
	}

	if (kws_init(&kws, client_sock, srv->ssl_ctx, NULL, KWS_BLOCK, srv->pool) == KS_STATUS_SUCCESS) {
		kws_wait_sock(kws, 5000, KS_POLL_READ);
		ks_sleep_ms(300);
	}

	kws_destroy(&kws);
	ks_socket_close(&client_sock);

	return NULL;
}

struct race_late_writer {
	kws_t *kws;
	int go;
	int returned;
	ks_ssize_t result;
};

static void *race_late_writer_thread(ks_thread_t *thread, void *thread_data)
{
	struct race_late_writer *lw = (struct race_late_writer *)thread_data;

	(void)thread;

	while (!race_get(&lw->go)) {
		ks_sleep_ms(1);
	}
	ks_sleep_ms(50);   /* the close is under way, waiting for the server's answer */

	lw->result = kws_write_frame(lw->kws, WSOC_TEXT, race_frame, sizeof(race_frame));
	race_set(&lw->returned, 1);

	return NULL;
}

/* A write that comes while another thread is closing fails, and does not wait
 * for the close to be done to say so: a close can take a second. */
static int race_write_during_close(SSL_CTX *server_ctx, SSL_CTX *client_ctx)
{
	struct race_conn c;
	struct race_late_writer lw = { 0 };
	ks_thread_t *writer_thread = NULL;
	int returned_in_time = 0;

	if (race_open(&c, race_late_close_server_thread, server_ctx, client_ctx, KWS_BLOCK, NULL)) {
		lw.kws = c.kws;
		ks_thread_create(&writer_thread, race_late_writer_thread, &lw, c.pool);

		race_set(&lw.go, 1);
		kws_close(c.kws, WS_NONE);
		returned_in_time = race_get(&lw.returned);

		ks_thread_join(writer_thread);

		if (!returned_in_time) {
			diag("the write was still waiting when the close was done");
		} else if (lw.result != -1) {
			diag("the write returned %ld", (long)lw.result);
		}
	}

	race_shut(&c);

	return returned_in_time && lw.result == -1;
}

/* Does its handshake and then takes nothing: the client's writes fill up. */
static void *race_deaf_server_thread(ks_thread_t *thread, void *thread_data)
{
	struct race_srv *srv = (struct race_srv *)thread_data;
	ks_socket_t client_sock;
	kws_t *kws = NULL;

	(void)thread;
	if ((client_sock = accept(srv->sock, NULL, NULL)) == KS_SOCK_INVALID) {
		return NULL;
	}

	if (kws_init(&kws, client_sock, srv->ssl_ctx, NULL, KWS_BLOCK, srv->pool) == KS_STATUS_SUCCESS) {
		while (!race_get(&srv->stop)) {
			ks_sleep_ms(10);
		}
	}

	kws_destroy(&kws);
	ks_socket_close(&client_sock);

	return NULL;
}

struct race_flooder {
	kws_t *kws;
	int writes;          /* frames written whole */
	int stop;            /* told to end */
	int ended;           /* it has, told to or not */
	int failed;          /* a write did not return the frame's length, */
	ks_ssize_t result;   /* but this */
};

/* Writes frames until it is told to stop or a write fails. */
static void *race_flooder_thread(ks_thread_t *thread, void *thread_data)
{
	struct race_flooder *fl = (struct race_flooder *)thread_data;

	(void)thread;

	while (!race_get(&fl->stop)) {
		ks_ssize_t r = kws_write_frame(fl->kws, WSOC_BINARY, race_big_frame, sizeof(race_big_frame));

		if (r != (ks_ssize_t)sizeof(race_big_frame)) {
			fl->result = r;
			fl->failed = 1;
			break;
		}

		race_set(&fl->writes, race_get(&fl->writes) + 1);
	}

	race_set(&fl->ended, 1);

	return NULL;
}

/* A kws that blocks goes on trying to write to a peer that takes nothing, for
 * seconds. A close on another thread waits for the frame being written, but not
 * for that long. Returns the time the close took in ms, or -1. */
static int race_close_stuck_writer(SSL_CTX *server_ctx, SSL_CTX *client_ctx)
{
	struct race_conn c;
	struct race_flooder fl = { 0 };
	ks_thread_t *writer_thread = NULL;
	int took_ms = -1;

	if (race_open(&c, race_deaf_server_thread, server_ctx, client_ctx, KWS_BLOCK, NULL)) {
		int last = -1, quiet = 0, sanity;
		ks_time_t started;

		fl.kws = c.kws;
		ks_thread_create(&writer_thread, race_flooder_thread, &fl, c.pool);

		/* Until no frame has gone out for a while: the writer is in one, trying. */
		for (sanity = 1000; sanity > 0 && quiet < 30; sanity--) {
			int writes = race_get(&fl.writes);

			quiet = (writes > 0 && writes == last) ? quiet + 1 : 0;
			last = writes;
			ks_sleep_ms(10);
		}

		started = ks_time_now();
		kws_close(c.kws, WS_NONE);
		took_ms = (int)((ks_time_now() - started) / 1000);

		ks_thread_join(writer_thread);

		if (quiet < 30) {
			diag("the writer never got stuck");
			took_ms = -1;
		}
	}

	race_shut(&c);

	return took_ms;
}

/* Takes nothing until it is told to, then reads what there is to the end, off
 * the socket: how many bytes, and the last of them. */
static void *race_raw_server_thread(ks_thread_t *thread, void *thread_data)
{
	struct race_srv *srv = (struct race_srv *)thread_data;
	static uint8_t buf[65536];
	ks_socket_t client_sock;
	kws_t *kws = NULL;

	(void)thread;
	if ((client_sock = accept(srv->sock, NULL, NULL)) == KS_SOCK_INVALID) {
		return NULL;
	}

	if (kws_init(&kws, client_sock, NULL, NULL, KWS_BLOCK, srv->pool) == KS_STATUS_SUCCESS) {
		while (!race_get(&srv->drain) && !race_get(&srv->stop)) {
			ks_sleep_ms(5);
		}

		for (;;) {
			int n;

			if (!(ks_wait_sock(client_sock, 5000, KS_POLL_READ) & KS_POLL_READ)) {
				break;
			}

			if ((n = (int)recv(client_sock, (char *)buf, sizeof(buf), 0)) <= 0) {
				break;   /* the client has closed */
			}

			if (n >= (int)sizeof(srv->tail)) {
				memcpy(srv->tail, buf + n - sizeof(srv->tail), sizeof(srv->tail));
			} else {
				memmove(srv->tail, srv->tail + n, sizeof(srv->tail) - n);
				memcpy(srv->tail + sizeof(srv->tail) - n, buf, n);
			}

			if ((srv->total += n) > 4 * RACE_BIG_FRAME_WIRE) {
				race_set(&srv->drained, 1);
			}
		}
	}

	kws_destroy(&kws);
	ks_socket_close(&client_sock);

	return NULL;
}

/* A write that is given up with a piece of its frame on the wire leaves the
 * peer inside that frame. A close frame after it would be read as more of the
 * frame. The client here writes until a write is given up, to a server that
 * takes nothing, lets the server read, so there is room to write again, and
 * closes. */
static int race_close_after_cut(void)
{
	struct race_conn c;
	int passed = 0;

	/* Plain ws, and a kws that does not block: its writes give up after 0.2 s. */
	if (race_open(&c, race_raw_server_thread, NULL, NULL, KWS_NONE, NULL)) {
		const uint8_t *t = c.srv.tail;
		int writes = 0, sanity, close_frame;
		uint64_t over;

		while (writes < 100000 &&
			kws_write_frame(c.kws, WSOC_BINARY, race_big_frame, sizeof(race_big_frame)) == (ks_ssize_t)sizeof(race_big_frame)) {
			writes++;
		}

		race_set(&c.srv.drain, 1);
		for (sanity = 1000; sanity > 0 && !race_get(&c.srv.drained); sanity--) {
			ks_sleep_ms(5);
		}

		kws_close(c.kws, WS_NONE);
		kws_destroy(&c.kws);
		ks_socket_close(&c.cl_sock);
		race_srv_join(&c.srv, c.server_thread);
		c.server_thread = NULL;

		/* What the server got: whole frames, and then? A client's close frame is
		 * 8 bytes, its two bytes of payload (1000) masked. */
		over = c.srv.total % RACE_BIG_FRAME_WIRE;
		close_frame = t[0] == (WSOC_CLOSE | 0x80) && t[1] == (0x80 | 2) && (t[2] ^ t[6]) == 0x03 && (t[3] ^ t[7]) == 0xe8;

		if (writes == 100000 || !race_get(&c.srv.drained)) {
			diag("no write was given up (%d frames written, the server read %lu bytes)", writes, (unsigned long)c.srv.total);
		} else if (close_frame && over != 8) {
			diag("a close frame went out %lu bytes into a frame", (unsigned long)(over - 8));
		} else {
			/* Nothing after the piece of the last frame. Or the write was given up
			 * with none of its frame out, and then a close frame is in order. */
			passed = 1;
		}
	}

	race_shut(&c);

	return passed;
}

/* Takes nothing until it is told to, then reads frames to the end: how many
 * whole ones, and whether the client's close frame came behind them. */
static void *race_late_reader_server_thread(ks_thread_t *thread, void *thread_data)
{
	struct race_srv *srv = (struct race_srv *)thread_data;
	ks_socket_t client_sock;
	kws_t *kws = NULL;

	(void)thread;
	if ((client_sock = accept(srv->sock, NULL, NULL)) == KS_SOCK_INVALID) {
		return NULL;
	}

	if (kws_init(&kws, client_sock, srv->ssl_ctx, NULL, KWS_BLOCK, srv->pool) == KS_STATUS_SUCCESS) {
		while (!race_get(&srv->drain) && !race_get(&srv->stop)) {
			ks_sleep_ms(5);
		}

		for (;;) {
			kws_opcode_t oc = WSOC_INVALID;
			uint8_t *data = NULL;
			ks_ssize_t r = kws_read_frame(kws, &oc, &data);

			if (r <= 0) {
				/* What a close frame returns. A read that fails returns 0 or -1,
				 * and sets the opcode to WSOC_CLOSE as well. */
				srv->clean = r == -WS_RECV_CLOSE;
				break;
			}

			if (oc != WSOC_BINARY || r != RACE_BIG_FRAME_LEN || memcmp(data, race_big_frame, RACE_BIG_FRAME_LEN)) {
				ks_snprintf(srv->why, sizeof(srv->why), "opcode %d, %ld bytes", (int)oc, (long)r);
				break;
			}

			race_set(&srv->frames, race_get(&srv->frames) + 1);
		}
	}

	kws_destroy(&kws);
	ks_socket_close(&client_sock);

	return NULL;
}

/* Nothing can follow a frame that was cut, a frame no more than a close frame.
 * The client here writes until a write is given up, to a server that takes
 * nothing, lets the server read, so there is room to write again, and writes
 * one more frame. With TLS the SSL object still holds a record of the frame
 * that was cut: it would send that record for the start of the new frame, and
 * the server would get a frame made of the two. server_ctx and client_ctx:
 * NULL for plain ws. */
static int race_write_after_cut(SSL_CTX *server_ctx, SSL_CTX *client_ctx)
{
	struct race_conn c;
	int passed = 0;

	/* A kws that does not block: its writes give up after 0.2 s. */
	if (race_open(&c, race_late_reader_server_thread, server_ctx, client_ctx, KWS_NONE, NULL)) {
		const ks_ssize_t whole = (ks_ssize_t)sizeof(race_big_frame);
		int writes = 0, frames, sanity;
		ks_ssize_t again;

		/* With TLS such a kws comes back from kws_init() with the handshake
		 * still to do. kws_read_frame() goes on with it, and until it is done
		 * the writes fail. */
		for (sanity = 500; sanity > 0 && !writes; sanity--) {
			kws_opcode_t oc = WSOC_INVALID;
			uint8_t *data = NULL;

			if (kws_write_frame(c.kws, WSOC_BINARY, race_big_frame, sizeof(race_big_frame)) == whole) {
				writes++;
			} else {
				kws_wait_sock(c.kws, 20, KS_POLL_READ);
				kws_read_frame(c.kws, &oc, &data);
			}
		}

		while (writes > 0 && writes < 100000 &&
			kws_write_frame(c.kws, WSOC_BINARY, race_big_frame, sizeof(race_big_frame)) == whole) {
			writes++;
		}

		/* Until the server has read every frame that went out whole. */
		race_set(&c.srv.drain, 1);
		for (sanity = 2000; sanity > 0 && race_get(&c.srv.frames) < writes; sanity--) {
			ks_sleep_ms(5);
		}

		again = kws_write_frame(c.kws, WSOC_BINARY, race_big_frame, sizeof(race_big_frame));

		kws_close(c.kws, WS_NONE);
		kws_destroy(&c.kws);
		ks_socket_close(&c.cl_sock);
		race_srv_join(&c.srv, c.server_thread);
		c.server_thread = NULL;
		frames = c.srv.frames;

		if (!writes || writes == 100000) {
			diag("no write was given up (%d frames written)", writes);
		} else if (*c.srv.why) {
			diag("after %d whole frames the server read one that is not whole, %s", frames, c.srv.why);
		} else if (again == -1) {
			/* Nothing behind the frame that was cut, a close frame neither. */
			if (!(passed = (frames == writes && !c.srv.clean))) {
				diag("%d frames were written, and the server read %d%s", writes, frames, c.srv.clean ? " and a close frame" : "");
			}
		} else if (!client_ctx && again == whole && frames == writes + 1 && c.srv.clean) {
			/* The write was given up with none of its frame out. Without TLS it
			 * is not cut then, and the frame after it and a close frame are in
			 * order. */
			passed = 1;
		} else {
			diag("kws_write_frame() returned %ld after a frame that was cut, %d frames were written before it and the server read %d%s",
				(long)again, writes, frames, c.srv.clean ? " and a close frame" : "");
		}
	}

	race_shut(&c);

	return passed;
}

/* A kws with a frame that was cut can only be closed. The thread that wrote
 * knows, its write failed. A thread that only reads has to be told, and not
 * only when the peer sends something: kws_wait_sock() reports an error, and
 * kws_read_frame() fails and closes. The client here writes until a write is
 * given up, to a server that takes nothing and sends nothing. */
static int race_read_after_cut(SSL_CTX *server_ctx, SSL_CTX *client_ctx)
{
	struct race_conn c;
	int passed = 0;

	/* A kws that does not block: its writes give up after 0.2 s, and a read
	 * with nothing to read comes back at once, with -2. */
	if (race_open(&c, race_deaf_server_thread, server_ctx, client_ctx, KWS_NONE, NULL)) {
		const ks_ssize_t whole = (ks_ssize_t)sizeof(race_big_frame);
		kws_opcode_t oc = WSOC_INVALID;
		uint8_t *data = NULL;
		int writes = 0, flags, sanity;
		ks_ssize_t r;

		/* The TLS handshake first, as in race_write_after_cut(). */
		for (sanity = 500; sanity > 0 && !writes; sanity--) {
			if (kws_write_frame(c.kws, WSOC_BINARY, race_big_frame, sizeof(race_big_frame)) == whole) {
				writes++;
			} else {
				kws_wait_sock(c.kws, 20, KS_POLL_READ);
				kws_read_frame(c.kws, &oc, &data);
			}
		}

		while (writes > 0 && writes < 100000 &&
			kws_write_frame(c.kws, WSOC_BINARY, race_big_frame, sizeof(race_big_frame)) == whole) {
			writes++;
		}

		flags = kws_wait_sock(c.kws, 0, KS_POLL_READ | KS_POLL_ERROR);
		r = kws_read_frame(c.kws, &oc, &data);

		if (!writes || writes == 100000) {
			diag("no write was given up (%d frames written)", writes);
		} else if (!(passed = ((flags & KS_POLL_ERROR) && r <= 0 && r != -2))) {
			diag("after a write that was cut kws_wait_sock() returned %d and kws_read_frame() %ld", flags, (long)r);
		}
	}

	race_shut(&c);

	return passed;
}

/* With SSL_MODE_ENABLE_PARTIAL_WRITE, which the caller may set on its SSL_CTX
 * or in the init callback, SSL_write() returns after each record. A frame of
 * more records than a write has tries is given up with all of its tries
 * successful, and the SSL object holds nothing of it. It is cut all the same:
 * the server here reads all there is and is left inside the frame. */
static int race_write_after_partial(SSL_CTX *server_ctx)
{
	struct race_conn c;
	SSL_CTX *client_ctx = race_ssl_ctx(0);
	ks_json_t *params;
	ks_ssize_t first = 0, again = 0;

	if (!client_ctx) {
		diag("could not set up TLS");
		return 0;
	}

	SSL_CTX_set_mode(client_ctx, SSL_MODE_ENABLE_PARTIAL_WRITE);

	/* The calls of this kws block until they are done: a try of the write
	 * waits for the server, and does not come back empty-handed. */
	params = ks_json_create_object();
	ks_json_add_number_to_object(params, "ws_handshake_timeout_ms", 5000);

	if (race_open(&c, race_late_reader_server_thread, server_ctx, client_ctx, KWS_NONE, params)) {
		race_set(&c.srv.drain, 1);

		first = kws_write_frame(c.kws, WSOC_BINARY, race_huge_frame, sizeof(race_huge_frame));
		again = kws_write_frame(c.kws, WSOC_TEXT, race_frame, sizeof(race_frame));

		if (first >= 0 || again != -1) {
			diag("kws_write_frame() returned %ld for the frame, and %ld for the one after it", (long)first, (long)again);
		}
	}

	race_shut(&c);
	ks_json_delete(&params);
	SSL_CTX_free(client_ctx);

	return first < 0 && again == -1;
}

/* A kws whose calls block waits in its write for a peer that is not reading,
 * and the write goes out when the peer reads again. It went out whole, and has
 * to say so: told that it failed, the caller sends the frame again. The client
 * here writes on a thread until a write is waiting, to a server that takes
 * nothing, and then lets the server read. server_ctx and client_ctx: NULL for
 * plain ws. */
static int race_write_waits(SSL_CTX *server_ctx, SSL_CTX *client_ctx)
{
	struct race_conn c;
	struct race_flooder fl = { 0 };
	ks_thread_t *writer_thread = NULL;
	ks_json_t *params = ks_json_create_object();
	int passed = 0;

	ks_json_add_number_to_object(params, "ws_handshake_timeout_ms", 5000);

	if (race_open(&c, race_late_reader_server_thread, server_ctx, client_ctx, KWS_BLOCK, params)) {
		int last = -1, quiet = 0, waited, frames, sanity;

		fl.kws = c.kws;
		ks_thread_create(&writer_thread, race_flooder_thread, &fl, c.pool);

		/* Until no frame has gone out for a while: the writer is in one, waiting. */
		for (sanity = 1000; sanity > 0 && quiet < 30; sanity--) {
			int writes = race_get(&fl.writes);

			quiet = (writes > 0 && writes == last) ? quiet + 1 : 0;
			last = writes;
			ks_sleep_ms(10);
		}
		waited = quiet == 30 && !race_get(&fl.ended);

		/* The server reads now, and the write that waits returns. */
		race_set(&c.srv.drain, 1);
		for (sanity = 2000; sanity > 0 && race_get(&fl.writes) == last && !race_get(&fl.ended); sanity--) {
			ks_sleep_ms(5);
		}

		race_set(&fl.stop, 1);
		ks_thread_join(writer_thread);

		/* Until the server has read every frame that was written, so the close
		 * frame has room to go out behind them. */
		for (sanity = 2000; sanity > 0 && race_get(&c.srv.frames) < fl.writes; sanity--) {
			ks_sleep_ms(5);
		}

		kws_close(c.kws, WS_NONE);
		kws_destroy(&c.kws);
		ks_socket_close(&c.cl_sock);
		race_srv_join(&c.srv, c.server_thread);
		c.server_thread = NULL;
		frames = c.srv.frames;

		if (fl.failed) {
			/* Not given up: a write of this kws waits, a moment for the
			 * kernel or for good, and nothing was cut. */
			diag("a write returned %ld: %d frames were written before it, and the server read %d",
				(long)fl.result, fl.writes, frames);
		} else if (!waited) {
			diag("no write had to wait (%d frames written)", fl.writes);
		} else if (!(passed = (frames == fl.writes && c.srv.clean))) {
			diag("%d frames were written, and the server read %d%s", fl.writes, frames, c.srv.clean ? " and a close frame" : "");
		}
	}

	race_shut(&c);
	ks_json_delete(&params);

	return passed;
}

static const SSL *race_seen_ssl;   /* the SSL object of the client in race_close_frame_cut() */

static void race_ssl_info(const SSL *ssl, int where, int ret)
{
	(void)where;
	(void)ret;

	race_seen_ssl = ssl;
}

/* Fills the send buffer of a socket whose peer takes nothing, behind the back
 * of the kws that writes to it, until not a byte more goes. No write of the kws
 * is cut by that, and its next one finds no room. What the bytes are does not
 * matter: the peer reads none of them. */
static int race_fill(ks_socket_t sock)
{
	static const char junk[16384];
	int quiet = 0, sanity;

	for (sanity = 100000; sanity > 0 && quiet < 20; sanity--) {
		/* A single byte when the block does not go: a socket with a low-water
		 * mark for sending, as on macOS, takes nothing of a send that does
		 * not fit once it has less room than the mark, and a small record
		 * would still fit. */
		if (send(sock, junk, (int)sizeof(junk), 0) > 0 || send(sock, junk, 1, 0) > 0) {
			quiet = 0;
		} else {
			quiet++;
			ks_sleep_ms(10);
		}
	}

	return quiet == 20;
}

/* kws_close() writes a close frame and then shuts TLS down. The close frame
 * may be the write that is cut: the client's send buffer is full here, to a
 * server that takes nothing. The SSL object then holds a record of the close
 * frame, and no close_notify can go out behind it. A TLS shutdown would be
 * tried for a second all the same, with every thread that writes waiting for
 * the close. */
static int race_close_frame_cut(SSL_CTX *server_ctx)
{
	struct race_conn c;
	SSL_CTX *client_ctx = race_ssl_ctx(0);
	int passed = 0;

	if (!client_ctx) {
		diag("could not set up TLS");
		return 0;
	}

	/* The handshake hands the client's SSL object to this callback. */
	race_seen_ssl = NULL;
	SSL_CTX_set_info_callback(client_ctx, race_ssl_info);

	if (race_open(&c, race_deaf_server_thread, server_ctx, client_ctx, KWS_BLOCK, NULL)) {
		if (!race_seen_ssl || !race_fill(c.cl_sock)) {
			diag("could not fill the client's send buffer");
		} else {
			BIO *wbio = SSL_get_wbio(race_seen_ssl);
			uint64_t wrote = BIO_number_written(wbio);
			ks_time_t started = ks_time_now();
			int took_ms;

			kws_close(c.kws, WS_NONE);
			took_ms = (int)((ks_time_now() - started) / 1000);
			wrote = BIO_number_written(wbio) - wrote;

			/* SSL_shutdown() sets this as soon as it is called, whether its
			 * close_notify goes out or not. */
			if (!(passed = !(SSL_get_shutdown(race_seen_ssl) & SSL_SENT_SHUTDOWN))) {
				if (wrote) {
					/* Then the close frame went out, and a TLS shutdown is in order. */
					diag("the client's send buffer was not full: kws_close() wrote %lu bytes to the socket (%d ms)", (unsigned long)wrote, took_ms);
				} else {
					diag("kws_close() went on to the TLS shutdown behind its close frame, and took %d ms", took_ms);
				}
			}
		}
	}

	race_shut(&c);
	SSL_CTX_free(client_ctx);

	return passed;
}

/* Waits for the client's close, gives the client's TLS shutdown time to start
 * waiting for the answer, and sends frame after frame in place of one, as a
 * peer does that takes no notice of the close. It never reads. */
static void *race_sending_server_thread(ks_thread_t *thread, void *thread_data)
{
	struct race_srv *srv = (struct race_srv *)thread_data;
	ks_socket_t client_sock;
	kws_t *kws = NULL;

	(void)thread;
	if ((client_sock = accept(srv->sock, NULL, NULL)) == KS_SOCK_INVALID) {
		return NULL;
	}

	if (kws_init(&kws, client_sock, srv->ssl_ctx, NULL, KWS_BLOCK, srv->pool) == KS_STATUS_SUCCESS) {
		ks_time_t until;

		kws_wait_sock(kws, 5000, KS_POLL_READ);
		ks_sleep_ms(RACE_SLOW_PIECE_GAP_MS);
		until = ks_time_now() + RACE_SENDING_MS * 1000;

		while (!race_get(&srv->stop) && ks_time_now() < until &&
			kws_write_frame(kws, WSOC_BINARY, race_big_frame, sizeof(race_big_frame)) == (ks_ssize_t)sizeof(race_big_frame)) {
			race_set(&srv->sent, race_get(&srv->sent) + 1);
		}
	}

	kws_destroy(&kws);
	ks_socket_close(&client_sock);

	return NULL;
}

/* The client's SSL object calls this for each record it reads. It takes its
 * time: the peer in race_close_peer_sending() then sends faster than the
 * client reads, on any machine. */
static void race_slow_read(int write_p, int version, int content_type, const void *buf, size_t len, SSL *ssl, void *arg)
{
	(void)version;
	(void)buf;
	(void)len;
	(void)ssl;
	(void)arg;

	if (!write_p && content_type == SSL3_RT_HEADER) {
		ks_sleep_ms(1);
	}
}

/* The TLS shutdown in kws_close() waits a second for the peer's answer and
 * reads what comes in that time. From a peer that goes on sending, faster
 * than the client reads, there is something to read on every pass: the close
 * must end all the same, and with it the wait of a thread that reads, which
 * waits for the close once its read has failed. Returns the time the close
 * took in ms, or -1. */
static int race_close_peer_sending(SSL_CTX *server_ctx)
{
	struct race_conn c;
	SSL_CTX *client_ctx = race_ssl_ctx(0);
	int took_ms = -1;

	if (!client_ctx) {
		diag("could not set up TLS");
		return -1;
	}

	SSL_CTX_set_msg_callback(client_ctx, race_slow_read);

	if (race_open(&c, race_sending_server_thread, server_ctx, client_ctx, KWS_BLOCK, NULL)) {
		ks_time_t started = ks_time_now();

		kws_close(c.kws, WS_NONE);
		took_ms = (int)((ks_time_now() - started) / 1000);

		if (!race_get(&c.srv.sent)) {
			diag("the server sent nothing while the client closed (%d ms)", took_ms);
			took_ms = -1;
		}
	}

	race_shut(&c);
	SSL_CTX_free(client_ctx);

	return took_ms;
}

/* The server's certificate is self-signed and the client is asked to validate
 * it. On a kws that does not block kws_read_frame() finishes the handshake and
 * finds that out: nothing must be written to that server after that. */
static int race_invalid_certificate(SSL_CTX *server_ctx, SSL_CTX *client_ctx)
{
	struct race_conn c;
	ks_json_t *params = ks_json_create_object();
	ks_ssize_t r = -2, w = 0;
	int sanity;

	ks_json_add_bool_to_object(params, "ssl_validate_certificate", KS_TRUE);

	if (race_open(&c, race_echo_server_thread, server_ctx, client_ctx, KWS_NONE, params)) {
		for (sanity = 500; sanity > 0 && r == -2; sanity--) {
			kws_opcode_t oc = WSOC_INVALID;
			uint8_t *data = NULL;

			kws_wait_sock(c.kws, 20, KS_POLL_READ);
			r = kws_read_frame(c.kws, &oc, &data);
		}

		w = kws_write_frame(c.kws, WSOC_TEXT, race_frame, sizeof(race_frame));

		if (r != -1 || w != -1) {
			diag("kws_read_frame() returned %ld, and kws_write_frame() after it %ld", (long)r, (long)w);
		}
	}

	race_shut(&c);
	ks_json_delete(&params);

	return r == -1 && w == -1;
}

int main(void)
{
	SSL_CTX *server_ctx = NULL, *client_ctx = NULL;
	int round, failed = 0, tls = 1, took_ms;

	/* Unbuffered, so a crash still leaves the rounds that ran in the log. */
	setvbuf(stdout, NULL, _IONBF, 0);

	ks_init();

	plan(17);

	memset(race_frame, 'm', sizeof(race_frame));
	memset(race_big_frame, 'b', sizeof(race_big_frame));
	/* A text frame from a server, unmasked. Its payload is a pattern, so a few bytes missing shows. */
	race_slow_frame[0] = WSOC_TEXT | 0x80;
	race_slow_frame[1] = 126;
	race_slow_frame[2] = RACE_SLOW_FRAME_LEN >> 8;
	race_slow_frame[3] = RACE_SLOW_FRAME_LEN & 0xff;
	for (round = 0; round < RACE_SLOW_FRAME_LEN; round++) {
		race_slow_frame[4 + round] = (uint8_t)('a' + round % 23);
	}
	ks_mutex_create(&race_mutex, KS_MUTEX_FLAG_DEFAULT, NULL);

	if (!sockutil_cert_make("testwebsockrace.pem", cert_path, sizeof(cert_path)) ||
		!(server_ctx = race_ssl_ctx(1)) || !(client_ctx = race_ssl_ctx(0))) {
		diag("could not set up TLS");
		tls = 0;
	}

	for (round = 0, failed = !tls; !failed && round < RACE_ROUNDS; round++) {
		if (!race_round(server_ctx, client_ctx)) {
			diag("round %d failed", round);
			failed = 1;
		}
	}

	ok(!failed, "a wss connection read on one thread and written on another closes cleanly when the peer closes mid-write");

	ok(tls && race_blocking(server_ctx, client_ctx), "a thread waiting in a read of a wss connection whose calls block does not hold up a write");
	ok(race_blocking(NULL, NULL), "a thread waiting in a read of a ws connection whose calls block does not hold up a write");

	for (round = 0, failed = !tls; !failed && round < RACE_CLOSE_ROUNDS; round++) {
		if (!race_close_round(server_ctx, client_ctx)) {
			diag("round %d failed", round);
			failed = 1;
		}
	}

	ok(!failed, "kws_close() from another thread ends the reads of a wss connection without garbling them");

	ok(tls && race_early_write(client_ctx), "kws_write_frame() fails until the handshake is complete");

	ok(tls && race_invalid_certificate(server_ctx, client_ctx), "kws_write_frame() fails after the server's certificate has failed validation");

	ok(tls && race_write_during_close(server_ctx, client_ctx), "kws_write_frame() fails at once while another thread closes");

	took_ms = tls ? race_close_stuck_writer(server_ctx, client_ctx) : -1;
	ok(took_ms >= 0 && took_ms < 2000, "kws_close() does not wait for a write that the peer is not taking (%d ms)", took_ms);

	ok(race_close_after_cut(), "kws_close() sends no close frame after a frame that was cut");

	ok(tls && race_write_after_cut(server_ctx, client_ctx), "kws_write_frame() fails after a frame that was cut, on a wss connection");
	ok(race_write_after_cut(NULL, NULL), "kws_write_frame() fails after a frame that was cut, on a ws connection");

	ok(tls && race_write_after_partial(server_ctx), "kws_write_frame() fails after a frame that was cut between two TLS records");

	ok(tls && race_write_waits(server_ctx, client_ctx), "kws_write_frame() returns the frame's length after it has waited for the peer, on a wss connection whose calls block");
	ok(race_write_waits(NULL, NULL), "kws_write_frame() returns the frame's length after it has waited for the peer, on a ws connection whose calls block");

	ok(tls && race_close_frame_cut(server_ctx), "kws_close() does no TLS shutdown after a close frame that was cut");

	took_ms = tls ? race_close_peer_sending(server_ctx) : -1;
	ok(took_ms >= 0 && took_ms < 2000, "kws_close() does not wait for a peer that goes on sending (%d ms)", took_ms);

	ok(tls && race_read_after_cut(server_ctx, client_ctx), "kws_wait_sock() reports an error and kws_read_frame() fails after a frame that was cut");

	if (server_ctx) SSL_CTX_free(server_ctx);
	if (client_ctx) SSL_CTX_free(client_ctx);
	sockutil_cert_remove(cert_path);
	ks_mutex_destroy(&race_mutex);
	ks_shutdown();

	done_testing();
}
