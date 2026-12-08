/* GnuTLS's half of the TLS 1.3 benchmark (tools/bench.py): the same scenarios as tools/bench/ceetls, a client and a
 * server in one thread over in-memory transport callbacks, each side's calls timed on their own.
 *
 *     bench_gnutls <certificates directory> <scenario> <seconds>
 */
#include <errno.h>
#include <gnutls/gnutls.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#define CHUNK 16384

static uint64_t now(void) {
#ifdef __APPLE__
    return clock_gettime_nsec_np(CLOCK_UPTIME_RAW);
#endif
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return (uint64_t)t.tv_sec * 1000000000u + (uint64_t)t.tv_nsec;
}

static void die(const char *what, int r) {
    fprintf(stderr, "bench_gnutls: %s: %s\n", what, r ? gnutls_strerror(r) : "");
    exit(2);
}

/* One direction's bytes. */
typedef struct {
    unsigned char *data;
    size_t start, end, cap;
} queue;

static void put(queue *q, const void *b, size_t n) {
    if (q->start == q->end) q->start = q->end = 0;
    if (q->end + n > q->cap) {
        q->cap = (q->end + n) * 2;
        q->data = realloc(q->data, q->cap);
        if (q->data == NULL) die("memory", 0);
    }
    memcpy(q->data + q->end, b, n);
    q->end += n;
}

typedef struct {
    queue *in, *out;
} wire;

static ssize_t push(gnutls_transport_ptr_t p, const void *b, size_t n) {
    put(((wire *)p)->out, b, n);
    return (ssize_t)n;
}

static ssize_t pull(gnutls_transport_ptr_t p, void *b, size_t n) {
    queue *q = ((wire *)p)->in;
    size_t have = q->end - q->start;
    if (have == 0) {
        errno = EAGAIN;
        return -1;
    }
    if (n > have) n = have;
    memcpy(b, q->data + q->start, n);
    q->start += n;
    return (ssize_t)n;
}

static int pull_timeout(gnutls_transport_ptr_t p, unsigned ms) {
    (void)ms;
    queue *q = ((wire *)p)->in;
    return q->end > q->start ? 1 : 0;
}

typedef struct {
    uint64_t client, server;
} clocks;

static queue to_server, to_client;
static wire client_wire = {&to_client, &to_server}, server_wire = {&to_server, &to_client};

static void attach(gnutls_session_t s, wire *w) {
    gnutls_transport_set_ptr(s, w);
    gnutls_transport_set_push_function(s, push);
    gnutls_transport_set_pull_function(s, pull);
    gnutls_transport_set_pull_timeout_function(s, pull_timeout);
}

/* Both handshakes, each side's gnutls_handshake called in turn until both are done; then the server's one ticket,
 * which the client reads. */
static void handshake(gnutls_session_t c, gnutls_session_t s, clocks *k) {
    int cdone = 0, sdone = 0;
    for (int rounds = 0; rounds < 100 && !(cdone && sdone); rounds++) {
        uint64_t t;
        if (!cdone) {
            t = now();
            int r = gnutls_handshake(c);
            k->client += now() - t;
            if (r == 0) cdone = 1;
            else if (r != GNUTLS_E_AGAIN) die("the client's handshake", r);
        }
        if (!sdone) {
            t = now();
            int r = gnutls_handshake(s);
            k->server += now() - t;
            if (r == 0) sdone = 1;
            else if (r != GNUTLS_E_AGAIN) die("the server's handshake", r);
        }
    }
    if (!cdone || !sdone) die("the handshake did not finish", 0);
    uint64_t t = now();
    int r = gnutls_session_ticket_send(s, 1, 0);
    k->server += now() - t;
    if (r < 0) die("the ticket", r);
    unsigned char b[1];
    t = now();
    r = (int)gnutls_record_recv(c, b, 1);
    k->client += now() - t;
    if (r != GNUTLS_E_AGAIN) die("data after the handshake", r);
}

int main(int argc, char **argv) {
    if (argc < 4) die("usage: bench_gnutls <certificates> <scenario> <seconds>", 0);
    const char *dir = argv[1], *scenario = argv[2];
    uint64_t budget = (uint64_t)atoi(argv[3]) * 1000000000u;
    int rsa = strcmp(scenario, "handshake-rsa") == 0;
    const char *cipher = strcmp(scenario, "bulk-aes256") == 0   ? "AES-256-GCM"
                         : strcmp(scenario, "bulk-chacha") == 0 ? "CHACHA20-POLY1305"
                                                                : "AES-128-GCM";
    char path[3][4096], prio[512];
    snprintf(path[0], 4096, "%s/%s", dir, rsa ? "rsa.pem" : "ecdsa.pem");
    snprintf(path[1], 4096, "%s/%s", dir, rsa ? "rsa.key" : "ecdsa.key");
    snprintf(path[2], 4096, "%s/%s", dir, rsa ? "rsa-ca.pem" : "ecdsa-ca.pem");
    gnutls_global_init();
    gnutls_certificate_credentials_t scred, ccred;
    gnutls_certificate_allocate_credentials(&scred);
    gnutls_certificate_allocate_credentials(&ccred);
    int r = gnutls_certificate_set_x509_key_file(scred, path[0], path[1], GNUTLS_X509_FMT_PEM);
    if (r < 0) die("the certificate", r);
    if (gnutls_certificate_set_x509_trust_file(ccred, path[2], GNUTLS_X509_FMT_PEM) != 1) die("the CA", 0);
    /* One group and, on the client, one suite, as in every implementation's run. */
    gnutls_priority_t sprio, cprio;
    r = gnutls_priority_init(&sprio, "NORMAL:-VERS-ALL:+VERS-TLS1.3:-GROUP-ALL:+GROUP-X25519", NULL);
    if (r < 0) die("the server's priorities", r);
    snprintf(prio, sizeof prio, "NORMAL:-VERS-ALL:+VERS-TLS1.3:-GROUP-ALL:+GROUP-X25519:-CIPHER-ALL:+%s", cipher);
    r = gnutls_priority_init(&cprio, prio, NULL);
    if (r < 0) die("the client's priorities", r);
    gnutls_datum_t ticket_key;
    gnutls_session_ticket_key_generate(&ticket_key);

    int resume = strcmp(scenario, "resume") == 0;
    gnutls_datum_t session = {NULL, 0};
    clocks k = {0, 0};
    uint64_t count = 0, bytes = 0, start = now();
    int bulk = strncmp(scenario, "bulk-", 5) == 0;
    if (!bulk && !rsa && strcmp(scenario, "handshake-ecdsa") != 0 && !resume) die("unknown scenario", 0);
    for (int first = 1;; first = 0) {
        if (!first && (bulk || now() - start >= budget)) break;
        int counted = !first || !resume;
        if (bulk) counted = 0;
        clocks *kk = counted ? &k : &(clocks){0, 0};
        gnutls_session_t c, s;
        uint64_t t = now();
        gnutls_init(&c, GNUTLS_CLIENT | GNUTLS_NONBLOCK);
        gnutls_priority_set(c, cprio);
        gnutls_credentials_set(c, GNUTLS_CRD_CERTIFICATE, ccred);
        gnutls_server_name_set(c, GNUTLS_NAME_DNS, "localhost", 9);
        gnutls_session_set_verify_cert(c, "localhost", 0);
        if (session.data != NULL) gnutls_session_set_data(c, session.data, session.size);
        attach(c, &client_wire);
        kk->client += now() - t;
        t = now();
        gnutls_init(&s, GNUTLS_SERVER | GNUTLS_NONBLOCK | GNUTLS_NO_AUTO_SEND_TICKET);
        gnutls_priority_set(s, sprio);
        gnutls_credentials_set(s, GNUTLS_CRD_CERTIFICATE, scred);
        gnutls_session_ticket_enable_server(s, &ticket_key);
        attach(s, &server_wire);
        kk->server += now() - t;
        handshake(c, s, kk);
        if (counted && gnutls_session_is_resumed(c) != resume) die(resume ? "not resumed" : "resumed", 0);
        if (resume) {
            t = now();
            gnutls_free(session.data);
            r = gnutls_session_get_data2(c, &session);
            kk->client += now() - t;
            if (r < 0) die("the session", r);
        }
        if (bulk) {
            if (gnutls_cipher_get(c) != gnutls_cipher_get_id(cipher)) die("another suite was negotiated", 0);
            static unsigned char data[CHUNK], got[CHUNK];
            memset(data, 0x5a, sizeof data);
            uint64_t begin = now();
            while (now() - begin < budget) {
                t = now();
                if (gnutls_record_send(c, data, CHUNK) != CHUNK) die("send", 0);
                k.client += now() - t;
                size_t have = 0;
                while (have < CHUNK) {
                    t = now();
                    ssize_t n = gnutls_record_recv(s, got, CHUNK);
                    k.server += now() - t;
                    if (n <= 0) die("recv", (int)n);
                    have += (size_t)n;
                }
                count++;
                bytes += CHUNK;
            }
        }
        t = now();
        gnutls_deinit(c);
        kk->client += now() - t;
        t = now();
        gnutls_deinit(s);
        kk->server += now() - t;
        to_server.start = to_server.end = to_client.start = to_client.end = 0;
        if (counted) count++;
    }
    printf("{\"impl\": \"GnuTLS %s\", \"scenario\": \"%s\", \"count\": %llu, \"bytes\": %llu, \"client_ns\": %llu, "
           "\"server_ns\": %llu}\n",
           gnutls_check_version(NULL), scenario, (unsigned long long)count, (unsigned long long)bytes,
           (unsigned long long)k.client, (unsigned long long)k.server);
    return 0;
}
