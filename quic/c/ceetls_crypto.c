/* ngtcp2's crypto backend over ceetls (ADR 0004 §2.4), in the shape of ngtcp2's own (crypto/ossl/ossl.c).
 *
 * The cryptography and the TLS steps are ceetls's, through the leaf exports of src/tls.cee: each takes byte buffers,
 * works, and returns without calling C, so ngtcp2 is never re-entered. This file makes the ngtcp2 calls itself:
 * after each TLS step it gives ngtcp2 the peer's transport parameters, installs the new secrets' keys, submits the
 * handshake bytes per level, and reports the handshake's end.
 *
 * A TLS alert becomes the connection's CRYPTO_ERROR, 0x100 plus the alert (RFC 9001 §4.8), through
 * ngtcp2_conn_set_tls_alert. Keys live in the AEAD and cipher contexts here, allocated through CeeSafe's allocator
 * for C (CEE_ALLOC_FOREIGN), and are wiped when freed.
 *
 * QUIC version 1 only, with no compatible version negotiation: the shim sets no preferred versions, so the server's
 * chosen version is the client's, and its transport parameters can be encoded when TLS starts (at the ClientHello),
 * before ngtcp2 decodes the client's. ngtcp2 hands them over again when it installs the Handshake write key, and they
 * must be the same bytes. */
#define NGTCP2_STATICLIB 1
#include <ngtcp2/ngtcp2.h>
#include <ngtcp2/ngtcp2_crypto.h>
#include <stdint.h>
#include <string.h>
#include "ceesafe/foreign.h"
#include "shared.h"
#include "ceetls_crypto.h"

/* src/tls.cee's exports. */
int32_t ceetls_quic_seal(uint32_t aead, const uint8_t *key, const uint8_t *nonce, const uint8_t *ad, size_t adlen,
                         uint8_t *data, size_t len);
int32_t ceetls_quic_open(uint32_t aead, const uint8_t *key, const uint8_t *nonce, const uint8_t *ad, size_t adlen,
                         uint8_t *data, size_t len);
int32_t ceetls_quic_hp_mask(uint32_t cipher, const uint8_t *key, const uint8_t *sample, uint8_t *out);
int32_t ceetls_quic_hkdf_extract(uint32_t sha384, uint8_t *out, const uint8_t *secret, size_t secretlen,
                                 const uint8_t *salt, size_t saltlen);
int32_t ceetls_quic_hkdf_expand(uint32_t sha384, uint8_t *out, size_t outlen, const uint8_t *prk, size_t prklen,
                                const uint8_t *info, size_t infolen);
int32_t ceetls_quic_random(uint8_t *out, size_t len);
int32_t ceetls_quic_tls_start(uint64_t id, const uint8_t *params, size_t len);
int32_t ceetls_quic_tls_feed(uint64_t id, uint32_t level, const uint8_t *data, size_t len);
size_t ceetls_quic_tls_pending(uint64_t id, uint32_t level);
size_t ceetls_quic_tls_take(uint64_t id, uint32_t level, uint8_t *out, size_t cap);
size_t ceetls_quic_tls_secret(uint64_t id, uint32_t *level, uint32_t *write, uint32_t *suite, uint8_t *out,
                              size_t cap);
int64_t ceetls_quic_tls_peer_parameters(uint64_t id, uint8_t *out, size_t cap);
uint32_t ceetls_quic_tls_state(uint64_t id);

/* tls.cee's results and state bits. */
#define CEETLS_TLS_NO_MEMORY (-2)
#define CEETLS_STATE_DONE 2u
#define CEETLS_STATE_EARLY_OFFERED 4u
#define CEETLS_STATE_EARLY_ACCEPTED 8u

/* ---- The algorithms: native handles point at these numbers ---- */

#define CEETLS_AES128 1u /* AES-128-GCM, and AES-128 for header protection */
#define CEETLS_AES256 2u
#define CEETLS_CHACHA 3u
#define CEETLS_SHA256 1u
#define CEETLS_SHA384 2u

static const uint32_t ceetls_algorithms[4] = {0u, 1u, 2u, 3u};

static void *algorithm(uint32_t n) {
    return (void *)&ceetls_algorithms[n];
}

static uint32_t number(const void *handle) {
    return handle ? *(const uint32_t *)handle : 0u;
}

static size_t key_length(uint32_t aead) {
    return aead == CEETLS_AES128 ? 16u : 32u;
}

/* A key, in an AEAD or header protection context. */
typedef struct ceetls_key {
    uint32_t algorithm;
    uint8_t key[32];
} ceetls_key;

static ceetls_key *key_new(uint32_t alg, const uint8_t *key) {
    ceetls_key *k = ceesafe_alloc(sizeof *k, CEE_ALLOC_FOREIGN);
    if (!k) {
        return NULL;
    }
    memset(k, 0, sizeof *k);
    k->algorithm = alg;
    memcpy(k->key, key, key_length(alg));
    return k;
}

static void key_free(void *p) {
    if (p) {
        volatile uint8_t *v = ((ceetls_key *)p)->key;
        for (size_t i = 0; i < sizeof ((ceetls_key *)p)->key; i++) {
            v[i] = 0;
        }
        ceesafe_free(p, CEE_ALLOC_FOREIGN);
    }
}

ngtcp2_crypto_aead *ngtcp2_crypto_aead_init(ngtcp2_crypto_aead *aead, void *aead_native_handle) {
    aead->native_handle = aead_native_handle;
    aead->max_overhead = 16;
    return aead;
}

ngtcp2_crypto_aead *ngtcp2_crypto_aead_aes_128_gcm(ngtcp2_crypto_aead *aead) {
    return ngtcp2_crypto_aead_init(aead, algorithm(CEETLS_AES128));
}

ngtcp2_crypto_aead *ngtcp2_crypto_aead_retry(ngtcp2_crypto_aead *aead) {
    return ngtcp2_crypto_aead_aes_128_gcm(aead);
}

ngtcp2_crypto_md *ngtcp2_crypto_md_sha256(ngtcp2_crypto_md *md) {
    md->native_handle = algorithm(CEETLS_SHA256);
    return md;
}

/* A suite's context: AEAD, hash, header protection, and RFC 9001 §6.6's limits. */
static ngtcp2_crypto_ctx *ctx_of(ngtcp2_crypto_ctx *ctx, uint32_t suite) {
    if (suite < CEETLS_AES128 || suite > CEETLS_CHACHA) {
        return NULL;
    }
    ngtcp2_crypto_aead_init(&ctx->aead, algorithm(suite));
    ctx->md.native_handle = algorithm(suite == CEETLS_AES256 ? CEETLS_SHA384 : CEETLS_SHA256);
    ctx->hp.native_handle = algorithm(suite);
    if (suite == CEETLS_CHACHA) {
        ctx->max_encryption = NGTCP2_CRYPTO_MAX_ENCRYPTION_CHACHA20_POLY1305;
        ctx->max_decryption_failure = NGTCP2_CRYPTO_MAX_DECRYPTION_FAILURE_CHACHA20_POLY1305;
    } else {
        ctx->max_encryption = NGTCP2_CRYPTO_MAX_ENCRYPTION_AES_GCM;
        ctx->max_decryption_failure = NGTCP2_CRYPTO_MAX_DECRYPTION_FAILURE_AES_GCM;
    }
    return ctx;
}

ngtcp2_crypto_ctx *ngtcp2_crypto_ctx_initial(ngtcp2_crypto_ctx *ctx) {
    ctx_of(ctx, CEETLS_AES128);
    ctx->max_encryption = 0;
    ctx->max_decryption_failure = 0;
    return ctx;
}

ngtcp2_crypto_ctx *ngtcp2_crypto_ctx_tls(ngtcp2_crypto_ctx *ctx, void *tls_native_handle) {
    ceetls_quic_tls *t = tls_native_handle;
    return t ? ctx_of(ctx, t->suite) : NULL;
}

ngtcp2_crypto_ctx *ngtcp2_crypto_ctx_tls_early(ngtcp2_crypto_ctx *ctx, void *tls_native_handle) {
    ceetls_quic_tls *t = tls_native_handle;
    return t ? ctx_of(ctx, t->early_suite) : NULL;
}

size_t ngtcp2_crypto_md_hashlen(const ngtcp2_crypto_md *md) {
    return number(md->native_handle) == CEETLS_SHA384 ? 48u : 32u;
}

size_t ngtcp2_crypto_aead_keylen(const ngtcp2_crypto_aead *aead) {
    return key_length(number(aead->native_handle));
}

size_t ngtcp2_crypto_aead_noncelen(const ngtcp2_crypto_aead *aead) {
    (void)aead;
    return 12;
}

int ngtcp2_crypto_aead_ctx_encrypt_init(ngtcp2_crypto_aead_ctx *aead_ctx, const ngtcp2_crypto_aead *aead,
                                        const uint8_t *key, size_t noncelen) {
    if (noncelen != 12) {
        return -1;
    }
    aead_ctx->native_handle = key_new(number(aead->native_handle), key);
    return aead_ctx->native_handle ? 0 : -1;
}

int ngtcp2_crypto_aead_ctx_decrypt_init(ngtcp2_crypto_aead_ctx *aead_ctx, const ngtcp2_crypto_aead *aead,
                                        const uint8_t *key, size_t noncelen) {
    return ngtcp2_crypto_aead_ctx_encrypt_init(aead_ctx, aead, key, noncelen);
}

void ngtcp2_crypto_aead_ctx_free(ngtcp2_crypto_aead_ctx *aead_ctx) {
    key_free(aead_ctx->native_handle);
    aead_ctx->native_handle = NULL;
}

int ngtcp2_crypto_cipher_ctx_encrypt_init(ngtcp2_crypto_cipher_ctx *cipher_ctx, const ngtcp2_crypto_cipher *cipher,
                                          const uint8_t *key) {
    cipher_ctx->native_handle = key_new(number(cipher->native_handle), key);
    return cipher_ctx->native_handle ? 0 : -1;
}

void ngtcp2_crypto_cipher_ctx_free(ngtcp2_crypto_cipher_ctx *cipher_ctx) {
    key_free(cipher_ctx->native_handle);
    cipher_ctx->native_handle = NULL;
}

/* ---- Cryptography ---- */

static const uint8_t nothing[1] = {0};

int ngtcp2_crypto_hkdf_extract(uint8_t *dest, const ngtcp2_crypto_md *md, const uint8_t *secret, size_t secretlen,
                               const uint8_t *salt, size_t saltlen) {
    return ceetls_quic_hkdf_extract(number(md->native_handle) == CEETLS_SHA384, dest, secretlen ? secret : nothing,
                                    secretlen, saltlen ? salt : nothing, saltlen) == 0 ? 0 : -1;
}

int ngtcp2_crypto_hkdf_expand(uint8_t *dest, size_t destlen, const ngtcp2_crypto_md *md, const uint8_t *secret,
                              size_t secretlen, const uint8_t *info, size_t infolen) {
    return ceetls_quic_hkdf_expand(number(md->native_handle) == CEETLS_SHA384, dest, destlen, secret, secretlen,
                                   infolen ? info : nothing, infolen) == 0 ? 0 : -1;
}

int ngtcp2_crypto_hkdf(uint8_t *dest, size_t destlen, const ngtcp2_crypto_md *md, const uint8_t *secret,
                       size_t secretlen, const uint8_t *salt, size_t saltlen, const uint8_t *info, size_t infolen) {
    uint8_t prk[48];
    if (ngtcp2_crypto_hkdf_extract(prk, md, secret, secretlen, salt, saltlen) != 0) {
        return -1;
    }
    int rv = ngtcp2_crypto_hkdf_expand(dest, destlen, md, prk, ngtcp2_crypto_md_hashlen(md), info, infolen);
    memset(prk, 0, sizeof prk);
    return rv;
}

/* ngtcp2 may pass dest == plaintext; the export seals in place, so the plaintext moves to dest first. */
int ngtcp2_crypto_encrypt(uint8_t *dest, const ngtcp2_crypto_aead *aead, const ngtcp2_crypto_aead_ctx *aead_ctx,
                          const uint8_t *plaintext, size_t plaintextlen, const uint8_t *nonce, size_t noncelen,
                          const uint8_t *aad, size_t aadlen) {
    const ceetls_key *k = aead_ctx->native_handle;
    (void)aead;
    if (!k || noncelen != 12) {
        return -1;
    }
    if (plaintextlen && dest != plaintext) {
        memmove(dest, plaintext, plaintextlen);
    }
    return ceetls_quic_seal(k->algorithm, k->key, nonce, aadlen ? aad : nothing, aadlen, dest, plaintextlen) == 0
               ? 0
               : -1;
}

int ngtcp2_crypto_decrypt(uint8_t *dest, const ngtcp2_crypto_aead *aead, const ngtcp2_crypto_aead_ctx *aead_ctx,
                          const uint8_t *ciphertext, size_t ciphertextlen, const uint8_t *nonce, size_t noncelen,
                          const uint8_t *aad, size_t aadlen) {
    const ceetls_key *k = aead_ctx->native_handle;
    (void)aead;
    if (!k || noncelen != 12 || ciphertextlen < 16) {
        return -1;
    }
    /* dest has room for the plaintext only (ciphertextlen - 16): the tag is opened from a copy at its end. */
    uint8_t *work = dest;
    uint8_t stack[2048];
    int allocated = 0;
    if (ciphertextlen <= sizeof stack) {
        work = stack;
    } else {
        work = ceesafe_alloc(ciphertextlen, CEE_ALLOC_FOREIGN);
        if (!work) {
            return -1;
        }
        allocated = 1;
    }
    memmove(work, ciphertext, ciphertextlen);
    int rv = ceetls_quic_open(k->algorithm, k->key, nonce, aadlen ? aad : nothing, aadlen, work, ciphertextlen);
    if (rv == 0 && ciphertextlen > 16) {
        memcpy(dest, work, ciphertextlen - 16);
    }
    if (allocated) {
        ceesafe_free(work, CEE_ALLOC_FOREIGN);
    }
    return rv == 0 ? 0 : -1;
}

int ngtcp2_crypto_hp_mask(uint8_t *dest, const ngtcp2_crypto_cipher *hp, const ngtcp2_crypto_cipher_ctx *hp_ctx,
                          const uint8_t *sample) {
    const ceetls_key *k = hp_ctx->native_handle;
    (void)hp;
    if (!k) {
        return -1;
    }
    return ceetls_quic_hp_mask(k->algorithm, k->key, sample, dest) == 0 ? 0 : -1;
}

int ngtcp2_crypto_random(uint8_t *data, size_t datalen) {
    if (datalen == 0) {
        return 0;
    }
    return ceetls_quic_random(data, datalen) == 0 ? 0 : -1;
}

int ngtcp2_crypto_get_path_challenge_data_cb(ngtcp2_conn *conn, uint8_t *data, void *user_data) {
    (void)conn;
    (void)user_data;
    return ngtcp2_crypto_random(data, NGTCP2_PATH_CHALLENGE_DATALEN) == 0 ? 0 : NGTCP2_ERR_CALLBACK_FAILURE;
}

int ngtcp2_crypto_get_path_challenge_data2_cb(ngtcp2_conn *conn, ngtcp2_path_challenge_data *data, void *user_data) {
    (void)conn;
    (void)user_data;
    return ngtcp2_crypto_random(data->data, NGTCP2_PATH_CHALLENGE_DATALEN) == 0 ? 0 : NGTCP2_ERR_CALLBACK_FAILURE;
}

/* ---- The handshake ---- */

/* A failed TLS step: its alert, or no memory, for ngtcp2 to close with. -1. */
static int failed(ngtcp2_conn *conn, int32_t result) {
    if (result >= 256) {
        ngtcp2_conn_set_tls_alert(conn, (uint8_t)(result - 256));
    } else if (result == CEETLS_TLS_NO_MEMORY) {
        ngtcp2_conn_set_tls_error(conn, NGTCP2_ERR_NOMEM);
    }
    return -1;
}

static uint32_t level_number(ngtcp2_encryption_level level) {
    switch (level) {
    case NGTCP2_ENCRYPTION_LEVEL_INITIAL: return 0;
    case NGTCP2_ENCRYPTION_LEVEL_0RTT: return 1;
    case NGTCP2_ENCRYPTION_LEVEL_HANDSHAKE: return 2;
    default: return 3;
    }
}

static ngtcp2_encryption_level level_of(uint32_t n) {
    switch (n) {
    case 0: return NGTCP2_ENCRYPTION_LEVEL_INITIAL;
    case 1: return NGTCP2_ENCRYPTION_LEVEL_0RTT;
    case 2: return NGTCP2_ENCRYPTION_LEVEL_HANDSHAKE;
    default: return NGTCP2_ENCRYPTION_LEVEL_1RTT;
    }
}

/* Starts the TLS with `params`, once. 0, or -1. */
static int start(ngtcp2_conn *conn, ceetls_quic_tls *t, const uint8_t *params, size_t len) {
    if (t->started) {
        return 0;
    }
    if (len > sizeof t->local) {
        return -1;
    }
    int32_t rv = ceetls_quic_tls_start(t->id, len ? params : nothing, len);
    if (rv != 0) {
        return failed(conn, rv);
    }
    memcpy(t->local, params, len);
    t->local_len = len;
    t->started = 1;
    return 0;
}

/* This side's transport parameters as ngtcp2 will give them. A client's are final. A server's gain two fields only
   once ngtcp2 has decoded the client's, which TLS gives it after the ClientHello: initial_source_connection_id, its
   first connection ID (ngtcp2_conn_commit_local_transport_params), and version_info's chosen version, the client's
   (conn_set_remote_transport_params, with no preferred versions). Both are known now, so the server's are completed
   here; ngtcp2_crypto_set_local_transport_params checks them against ngtcp2's own later. */
static int start_with_own(ngtcp2_conn *conn, ceetls_quic_tls *t) {
    uint8_t params[256];
    ngtcp2_ssize n;
    if (t->server) {
        ngtcp2_transport_params p = *ngtcp2_conn_get_local_transport_params(conn);
        ngtcp2_cid scid;
        if (ngtcp2_conn_get_scid(conn, NULL) != 1 || ngtcp2_conn_get_scid(conn, &scid) != 1) {
            return -1;
        }
        p.initial_scid = scid;
        p.initial_scid_present = 1;
        p.version_info.chosen_version = ngtcp2_conn_get_client_chosen_version(conn);
        n = ngtcp2_transport_params_encode(params, sizeof params, &p);
    } else {
        n = ngtcp2_conn_encode_local_transport_params2(conn, params, sizeof params);
    }
    if (n < 0) {
        return -1;
    }
    return start(conn, t, params, (size_t)n);
}

/* The peer's transport parameters to ngtcp2, once there are some. 0, or -1. */
static int set_remote(ngtcp2_conn *conn, ceetls_quic_tls *t) {
    if (t->remote_set) {
        return 0;
    }
    uint8_t params[4096];
    int64_t n = ceetls_quic_tls_peer_parameters(t->id, params, sizeof params);
    if (n < 0) {
        return 0;
    }
    int rv = ngtcp2_conn_decode_and_set_remote_transport_params(conn, params, (size_t)n);
    if (rv != 0) {
        ngtcp2_conn_set_tls_error(conn, rv);
        return -1;
    }
    t->remote_set = 1;
    return 0;
}

/* After a TLS step: the peer's transport parameters (a client's, from EncryptedExtensions), the new secrets' keys,
   the handshake bytes per level, and the handshake's end. 0, or -1. */
static int after_step(ngtcp2_conn *conn, ceetls_quic_tls *t) {
    if (!t->server && set_remote(conn, t) != 0) {
        return -1;
    }
    for (;;) {
        uint8_t secret[64];
        uint32_t level = 0, write = 0, suite = 0;
        size_t n = ceetls_quic_tls_secret(t->id, &level, &write, &suite, secret, sizeof secret);
        if (n == 0) {
            break;
        }
        ngtcp2_encryption_level l = level_of(level);
        if (l == NGTCP2_ENCRYPTION_LEVEL_0RTT) {
            t->early_suite = suite;
        } else {
            t->suite = suite;
        }
        int rv = write ? ngtcp2_crypto_derive_and_install_tx_key(conn, NULL, NULL, NULL, l, secret, n)
                       : ngtcp2_crypto_derive_and_install_rx_key(conn, NULL, NULL, NULL, l, secret, n);
        memset(secret, 0, sizeof secret);
        if (rv != 0) {
            return -1;
        }
    }
    static const uint32_t levels[3] = {0, 2, 3};
    for (size_t i = 0; i < 3; i++) {
        size_t n = ceetls_quic_tls_pending(t->id, levels[i]);
        if (n == 0) {
            continue;
        }
        uint8_t *bytes = ceesafe_alloc(n, CEE_ALLOC_FOREIGN);
        if (!bytes) {
            ngtcp2_conn_set_tls_error(conn, NGTCP2_ERR_NOMEM);
            return -1;
        }
        size_t m = ceetls_quic_tls_take(t->id, levels[i], bytes, n);
        int rv = m == n ? ngtcp2_conn_submit_crypto_data(conn, level_of(levels[i]), bytes, n) : -1;
        ceesafe_free(bytes, CEE_ALLOC_FOREIGN);
        if (rv != 0) {
            if (rv < 0 && rv != -1) {
                ngtcp2_conn_set_tls_error(conn, rv);
            }
            return -1;
        }
    }
    uint32_t state = ceetls_quic_tls_state(t->id);
    if ((state & CEETLS_STATE_DONE) && !t->done) {
        t->done = 1;
        if (!t->server && (state & CEETLS_STATE_EARLY_OFFERED) && !(state & CEETLS_STATE_EARLY_ACCEPTED)) {
            if (ngtcp2_conn_tls_early_data_rejected(conn) != 0) {
                return -1;
            }
        }
        ngtcp2_conn_tls_handshake_completed(conn);
    }
    return 0;
}

int ngtcp2_crypto_read_write_crypto_data(ngtcp2_conn *conn, ngtcp2_encryption_level encryption_level,
                                         const uint8_t *data, size_t datalen) {
    ceetls_quic_tls *t = ngtcp2_conn_get_tls_native_handle2(conn);
    if (!t) {
        return -1;
    }
    if (!t->started && start_with_own(conn, t) != 0) {
        return -1;
    }
    if (datalen > 0) {
        int32_t rv = ceetls_quic_tls_feed(t->id, level_number(encryption_level), data, datalen);
        if (rv != 0) {
            return failed(conn, rv);
        }
    }
    return after_step(conn, t);
}

int ngtcp2_crypto_set_remote_transport_params(ngtcp2_conn *conn, void *tls) {
    return set_remote(conn, tls);
}

int ngtcp2_crypto_set_local_transport_params(void *tls, const uint8_t *buf, size_t len) {
    ceetls_quic_tls *t = tls;
    if (!t->started) {
        /* A client's, before its ClientHello: ngtcp2 calls read_write_crypto_data next, which writes it. The
           connection is not reachable from here; start() is given it there. */
        if (len > sizeof t->local) {
            return -1;
        }
        memcpy(t->local, buf, len);
        t->local_len = len;
        return 0;
    }
    /* The server's, again: they must be the bytes TLS started with (see the top of this file). */
    return len == t->local_len && memcmp(buf, t->local, len) == 0 ? 0 : -1;
}
