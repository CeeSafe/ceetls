/* OpenSSL's and BoringSSL's half of the TLS 1.3 benchmark (tools/bench.py): the same scenarios as
 * tools/bench/ceetls, a client and a server in one thread over memory BIOs, each side's calls timed on their own.
 *
 *     bench_openssl <certificates directory> <scenario> <seconds>
 */
#include <openssl/err.h>
#include <openssl/ssl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#define CHUNK 16384

/* macOS's CLOCK_MONOTONIC counts microseconds; its raw uptime clock counts the timebase's 42 ns ticks. */
static uint64_t now(void) {
#ifdef __APPLE__
    return clock_gettime_nsec_np(CLOCK_UPTIME_RAW);
#endif
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return (uint64_t)t.tv_sec * 1000000000u + (uint64_t)t.tv_nsec;
}

static void die(const char *what) {
    fprintf(stderr, "bench_openssl: %s\n", what);
    ERR_print_errors_fp(stderr);
    exit(2);
}

typedef struct {
    uint64_t client, server;
} clocks;

typedef struct {
    SSL *ssl;
    BIO *in, *out; /* records to the SSL, records from it */
} end;

static void make_end(end *e, SSL_CTX *ctx) {
    e->ssl = SSL_new(ctx);
    if (e->ssl == NULL) die("SSL_new");
    e->in = BIO_new(BIO_s_mem());
    e->out = BIO_new(BIO_s_mem());
    SSL_set_bio(e->ssl, e->in, e->out);
}

/* Moves `from`'s records to `to`: the read counts as `from`'s time, the write as `to`'s. */
static int move(end *from, uint64_t *from_ns, end *to, uint64_t *to_ns) {
    static unsigned char buffer[CHUNK + 4096];
    int moved = 0;
    for (;;) {
        uint64_t t = now();
        int n = BIO_read(from->out, buffer, sizeof buffer);
        *from_ns += now() - t;
        if (n <= 0) return moved;
        moved = 1;
        t = now();
        BIO_write(to->in, buffer, n);
        *to_ns += now() - t;
    }
}

/* Drives both handshakes: each side's SSL_do_handshake, then its records to the other, until neither moves. */
static void handshake(end *c, end *s, clocks *k) {
    int cdone = 0, sdone = 0;
    for (int rounds = 0; rounds < 100; rounds++) {
        uint64_t t;
        if (!cdone) {
            t = now();
            int r = SSL_do_handshake(c->ssl);
            k->client += now() - t;
            if (r == 1) cdone = 1;
            else if (SSL_get_error(c->ssl, r) != SSL_ERROR_WANT_READ) die("the client's handshake");
        }
        int moved = move(c, &k->client, s, &k->server);
        if (!sdone) {
            t = now();
            int r = SSL_do_handshake(s->ssl);
            k->server += now() - t;
            if (r == 1) sdone = 1;
            else if (SSL_get_error(s->ssl, r) != SSL_ERROR_WANT_READ) die("the server's handshake");
        }
        moved |= move(s, &k->server, c, &k->client);
        if (cdone && sdone && !moved) break;
    }
    if (!cdone || !sdone) die("the handshake did not finish");
    /* The server's NewSessionTicket. BoringSSL queues it until the server's next write, as a server's first response
     * would carry it; a write of nothing sends it. Then the client reads it. */
    unsigned char b[1];
    uint64_t t;
    int r;
#ifdef OPENSSL_IS_BORINGSSL
    t = now();
    SSL_write(s->ssl, b, 0);
    k->server += now() - t;
#endif
    move(s, &k->server, c, &k->client);
    t = now();
    r = SSL_read(c->ssl, b, 1);
    k->client += now() - t;
    if (r > 0 || SSL_get_error(c->ssl, r) != SSL_ERROR_WANT_READ) die("data after the handshake");
}

/* The client checks the server's name: OpenSSL 4 renamed SSL_set1_host. */
static void check_host(SSL *ssl) {
#if !defined(OPENSSL_IS_BORINGSSL) && OPENSSL_VERSION_MAJOR >= 4
    if (SSL_set1_dnsname(ssl, "localhost") != 1) die("the name");
#else
    if (SSL_set1_host(ssl, "localhost") != 1) die("the name");
#endif
}

/* The client's newest session, from the callback that each library calls when a NewSessionTicket arrives (BoringSSL
 * gives TLS 1.3's tickets no other way). */
static SSL_SESSION *latest;

static int new_session(SSL *ssl, SSL_SESSION *session) {
    (void)ssl;
    if (latest != NULL) SSL_SESSION_free(latest);
    latest = session;
    return 1; /* the callback keeps the reference */
}

/* Marks a connection closed, without sending close_notify (no implementation's run sends one): SSL_free makes the
 * session of a connection that was not shut down unresumable. */
static void closed(SSL *ssl) {
#ifdef OPENSSL_IS_BORINGSSL
    (void)ssl; /* BoringSSL keeps such a session resumable. */
#else
    SSL_set_shutdown(ssl, SSL_SENT_SHUTDOWN | SSL_RECEIVED_SHUTDOWN);
#endif
}

static char *joined(const char *dir, const char *name) {
    static char paths[4][4096];
    static int next;
    char *p = paths[next++ & 3];
    snprintf(p, 4096, "%s/%s", dir, name);
    return p;
}

int main(int argc, char **argv) {
    if (argc < 4) die("usage: bench_openssl <certificates> <scenario> <seconds>");
    const char *dir = argv[1], *scenario = argv[2];
    uint64_t budget = (uint64_t)atoi(argv[3]) * 1000000000u;
    int rsa = strcmp(scenario, "handshake-rsa") == 0;
    const char *suite = strcmp(scenario, "bulk-aes256") == 0 ? "TLS_AES_256_GCM_SHA384"
                        : strcmp(scenario, "bulk-chacha") == 0 ? "TLS_CHACHA20_POLY1305_SHA256"
                                                                : "TLS_AES_128_GCM_SHA256";

    SSL_CTX *sctx = SSL_CTX_new(TLS_method());
    SSL_CTX *cctx = SSL_CTX_new(TLS_method());
    if (sctx == NULL || cctx == NULL) die("SSL_CTX_new");
    SSL_CTX_set_min_proto_version(sctx, TLS1_3_VERSION);
    SSL_CTX_set_min_proto_version(cctx, TLS1_3_VERSION);
    if (SSL_CTX_use_certificate_chain_file(sctx, joined(dir, rsa ? "rsa.pem" : "ecdsa.pem")) != 1) die("the chain");
    if (SSL_CTX_use_PrivateKey_file(sctx, joined(dir, rsa ? "rsa.key" : "ecdsa.key"), SSL_FILETYPE_PEM) != 1)
        die("the key");
    if (SSL_CTX_load_verify_locations(cctx, joined(dir, rsa ? "rsa-ca.pem" : "ecdsa-ca.pem"), NULL) != 1)
        die("the CA");
    SSL_CTX_set_verify(cctx, SSL_VERIFY_PEER, NULL);
    /* One group, and one suite chosen by the client, as in every implementation's run. */
#ifdef OPENSSL_IS_BORINGSSL
    static const uint16_t x25519[] = {SSL_GROUP_X25519};
    if (SSL_CTX_set1_group_ids(sctx, x25519, 1) != 1 || SSL_CTX_set1_group_ids(cctx, x25519, 1) != 1)
        die("the group");
    uint16_t id = strcmp(scenario, "bulk-aes256") == 0   ? SSL_CIPHER_AES_256_GCM_SHA384
                  : strcmp(scenario, "bulk-chacha") == 0 ? SSL_CIPHER_CHACHA20_POLY1305_SHA256
                                                         : SSL_CIPHER_AES_128_GCM_SHA256;
    if (SSL_CTX_set1_tls13_ciphers(cctx, &id, NULL, 1) != 1) die("the suite");
    SSL_CTX_set_num_tickets(sctx, 1);
#else
    if (SSL_CTX_set1_groups_list(sctx, "X25519") != 1 || SSL_CTX_set1_groups_list(cctx, "X25519") != 1)
        die("the group");
    if (SSL_CTX_set_ciphersuites(cctx, suite) != 1) die("the suite");
    SSL_CTX_set_num_tickets(sctx, 1);
#endif
    /* Stateless tickets on the server; the client keeps its sessions itself (OpenSSL takes a TLS 1.3 ticket into
     * a session only with a client cache mode, so the client's is on, with no internal store). */
    SSL_CTX_set_session_cache_mode(sctx, SSL_SESS_CACHE_OFF);
    SSL_CTX_set_session_cache_mode(cctx, SSL_SESS_CACHE_CLIENT | SSL_SESS_CACHE_NO_INTERNAL_STORE);
    SSL_CTX_sess_set_new_cb(cctx, new_session);

    clocks k = {0, 0};
    uint64_t count = 0, bytes = 0, start = now();
    if (rsa || strcmp(scenario, "handshake-ecdsa") == 0 || strcmp(scenario, "resume") == 0) {
        int resume = strcmp(scenario, "resume") == 0;
        SSL_SESSION *session = NULL;
        if (resume) {
            clocks throwaway = {0, 0};
            end c, s;
            make_end(&c, cctx);
            make_end(&s, sctx);
            SSL_set_connect_state(c.ssl);
            SSL_set_accept_state(s.ssl);
            SSL_set_tlsext_host_name(c.ssl, "localhost");
            check_host(c.ssl);
            handshake(&c, &s, &throwaway);
            session = latest;
            latest = NULL;
            if (session == NULL) die("no ticket");
            closed(c.ssl);
            SSL_free(c.ssl);
            SSL_free(s.ssl);
        }
        while (now() - start < budget) {
            end c, s;
            uint64_t t = now();
            make_end(&c, cctx);
            SSL_set_connect_state(c.ssl);
            SSL_set_tlsext_host_name(c.ssl, "localhost");
            check_host(c.ssl);
            if (session != NULL) SSL_set_session(c.ssl, session);
            k.client += now() - t;
            t = now();
            make_end(&s, sctx);
            SSL_set_accept_state(s.ssl);
            k.server += now() - t;
            handshake(&c, &s, &k);
            if (SSL_session_reused(c.ssl) != resume) die(resume ? "not resumed" : "a full handshake resumed");
            if (resume) {
                t = now();
                if (latest == NULL) die("no ticket");
                SSL_SESSION_free(session);
                session = latest;
                latest = NULL;
                k.client += now() - t;
            }
            t = now();
            closed(c.ssl);
            SSL_free(c.ssl);
            k.client += now() - t;
            t = now();
            SSL_free(s.ssl);
            k.server += now() - t;
            count++;
        }
    } else if (strncmp(scenario, "bulk-", 5) == 0) {
        end c, s;
        clocks setup = {0, 0};
        make_end(&c, cctx);
        make_end(&s, sctx);
        SSL_set_connect_state(c.ssl);
        SSL_set_accept_state(s.ssl);
        SSL_set_tlsext_host_name(c.ssl, "localhost");
        check_host(c.ssl);
        handshake(&c, &s, &setup);
        const char *name = SSL_CIPHER_standard_name(SSL_get_current_cipher(c.ssl));
        if (strcmp(name, suite) != 0) {
            fprintf(stderr, "bench_openssl: negotiated %s, not %s\n", name, suite);
            exit(2);
        }
        static unsigned char data[CHUNK], got[CHUNK];
        memset(data, 0x5a, sizeof data);
        uint64_t begin = now();
        while (now() - begin < budget) {
            uint64_t t = now();
            if (SSL_write(c.ssl, data, CHUNK) != CHUNK) die("SSL_write");
            k.client += now() - t;
            move(&c, &k.client, &s, &k.server);
            int have = 0;
            while (have < CHUNK) {
                t = now();
                int n = SSL_read(s.ssl, got, CHUNK);
                k.server += now() - t;
                if (n <= 0) die("SSL_read");
                have += n;
            }
            count++;
            bytes += CHUNK;
        }
    } else {
        die("unknown scenario");
    }
#ifdef OPENSSL_IS_BORINGSSL
    const char *impl = "BoringSSL";
#else
    char impl[64];
    snprintf(impl, sizeof impl, "OpenSSL %s", OPENSSL_VERSION_STR);
#endif
    printf("{\"impl\": \"%s\", \"scenario\": \"%s\", \"count\": %llu, \"bytes\": %llu, \"client_ns\": %llu, "
           "\"server_ns\": %llu}\n",
           impl, scenario, (unsigned long long)count, (unsigned long long)bytes, (unsigned long long)k.client,
           (unsigned long long)k.server);
    return 0;
}
