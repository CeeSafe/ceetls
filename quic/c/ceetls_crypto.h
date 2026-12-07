/* ngtcp2's crypto backend over ceetls (ADR 0004 §2.4): the TLS native handle the shim gives ngtcp2. */
#ifndef CEETLS_QUIC_CRYPTO_H
#define CEETLS_QUIC_CRYPTO_H

#include <stddef.h>
#include <stdint.h>

/* A connection's TLS, as ngtcp2's native handle: the ID (address) of its ceetls entry (src/tls.cee), and
   what the backend learned from it. The shim owns it, in its qs_conn. */
typedef struct ceetls_quic_tls {
    uint64_t id;
    int server;
    int started;            /* the ceetls connection exists: it was given the transport parameters */
    int remote_set;         /* the peer's transport parameters went to ngtcp2 */
    int done;               /* ngtcp2 was told the handshake completed */
    uint32_t suite;         /* the handshake's suite (ceetls_quic_seal's numbers), 0 before its first secret */
    uint32_t early_suite;   /* the 0-RTT suite */
    uint8_t local[256];     /* the transport parameters TLS started with, to compare with ngtcp2's later ones */
    size_t local_len;
} ceetls_quic_tls;

#endif
