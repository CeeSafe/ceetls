# The quic-interop-runner with ceetls_quic (ADR 0004 §3)

The [quic-interop-runner](https://github.com/quic-interop/quic-interop-runner) runs other QUIC stacks' clients
against a server in Docker, through a simulated network, and checks each case from the packet capture. ceetls's
server for it is CeeSafe.Web's endpoint (`tests/interop/endpoint`, Web ADR 0014 amendment 7) built on ceetls_quic,
whose image has no OpenSSL. It needs a Linux host with Docker and tshark.

## Running it

```sh
# 1. The endpoint and its image (a CeeSafe.Web checkout at ceb684c; it is only read).
python3 tools/quic_interop.py --web PATH/TO/CeeSafe.Web endpoint --image ceetls-endpoint:latest

# 2. The runner, with ceetls added as a server.
git clone --depth 1 https://github.com/quic-interop/quic-interop-runner.git runner && cd runner
python3 -m venv venv && venv/bin/pip install -r requirements.txt
python3 - <<'E'
import json
d = json.load(open("implementations_quic.json"))
d["ceetls"] = {"image": "ceetls-endpoint:latest", "url": "https://github.com/CeeSafe/ceetls", "role": "server"}
json.dump(d, open("implementations_quic.json", "w"), indent=2)
E

# 3. The cases, against five clients (each client's image is pulled on first use).
venv/bin/python run.py -s ceetls -c ngtcp2,quic-go,quiche,picoquic,aioquic -l logs -m \
    -t handshake,transfer,longrtt,chacha20,multiplexing,retry,resumption,zerortt,http3,blackhole,keyupdate,ecn,amplificationlimit,handshakeloss,transferloss,handshakecorruption,transfercorruption,ipv6,v2,rebind-port,rebind-addr,connectionmigration
```

## Results (2026-12-08, hanan: Debian 12, Docker 29.5.2, tshark 4.0.17; runner 6eefc1c; ceesafec 0.95.68)

✓ passed, ? unsupported by the endpoint (it exits 127), ✕ failed.

| Client | ✓ | ? | ✕ |
|---|---|---|---|
| ngtcp2 | H, DC, LR, C20, M, S, R, Z, 3, B, U, A, L1, L2, C1, C2, 6, BP, BA | E, V2, CM | — |
| aioquic | H, DC, LR, C20, M, S, R, Z, 3, B, U, A, L1, L2, C1, C2, 6, BP, BA | E, V2, CM | — |
| quic-go | H, DC, LR, C20, M, S, R, Z, 3, B, U, A, L1, L2, C1, C2, 6 | E, V2, CM | BP, BA |
| picoquic | H, DC, LR, C20, M, S, R, Z, 3, B, A, L1, L2, C1, C2, 6 | E, V2, CM | U (see below), BP, BA |
| quiche | H, DC, LR, S, R, Z, 3, B, A, L1, L2, C1, C2, 6, BP, BA | C20, U, E, V2, CM | M |

The letters: H handshake, DC transfer, LR longrtt, C20 chacha20, M multiplexing, S retry, R resumption, Z zerortt,
3 http3, B blackhole, U keyupdate, A amplificationlimit, L1/L2 handshake and transfer loss, C1/C2 handshake and
transfer corruption, 6 ipv6, BP/BA rebind-port and rebind-addr, E ecn, V2 QUIC v2, CM connectionmigration.

- **ADR 0004 §3's cases** (handshake, resumption, zerortt, retry, keyupdate) pass with every client, keyupdate
  with every client that does it (quiche does not).
- **picoquic's keyupdate** is intermittent, in the runner's reading of the capture. In the matrix run and in one of
  three reruns it failed with "Failed to read key phase bits. Potentially incorrect SSLKEYLOG?", after the
  downloaded files had checked. That capture decrypts with either side's key log (tshark 4.0.17: 77 packets in key
  phase 0, 2756 in key phase 1), and the two logs hold the same secrets, so the keys and the update were right. The
  other two reruns passed: "Client sent 16 key phase 0 and 373 key phase 1 packets. Server sent 62 key phase 0 and
  2313 key phase 1 packets."
- **rebind-port and rebind-addr with quic-go and picoquic**, and **quiche's multiplexing**, failed for CeeSafe.Web's
  endpoint on OpenSSL in the same way (its M10.md, stage 5 (b)): path validation that ngtcp2's own server fails
  with these clients too, and a quiche client that runs out of file descriptors.
- **Unsupported:** ECN (CeeSafe's UDP socket cannot mark it yet), QUIC v2, and a preferred address, as for
  web_quic.
