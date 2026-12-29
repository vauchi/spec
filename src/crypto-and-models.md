<!-- SPDX-FileCopyrightText: 2026 Mattia Egloff <mattia.egloff@pm.me> -->
<!-- SPDX-License-Identifier: GPL-3.0-or-later -->
<!-- description: Every cryptographic primitive, locked crate version, and failure mode in Vauchi, plus every formal model's bounds and exclusions, and where to audit first. -->

# Cryptographic Assumptions and Model Scope

This reference collects what an external cryptographer or auditor needs
in one place: every cryptographic primitive and locked crate version,
what happens if each primitive fails, the bounded scenario and explicit
exclusions of every formal model, and the claims the author considers
least settled.

## Cryptographic primitives and assumptions

Versions below are read from `core/Cargo.lock` and `relay/Cargo.lock`.

| Primitive | Crate and locked version | Role in Vauchi | Assumption & audit notes |
|---|---|---|---|
| **Ed25519** | `ed25519-dalek` `3.0.0` | Identity keys, card deltas, device registries, recovery vouchers/moves, relay purge/guardian/recovery requests, OHTTP anchor/intermediate certs | EUF-CMA; both Core and relay enforce `verify_strict` (rejecting small-order/identity points, vauchi/private#944). |
| **X25519** | `x25519-dalek` `3.0.0` | In-person 1-DH symmetric exchange, relay-mediated 2-DH (`TwoDhKeyAgreement`), link escrow DH, Double Ratchet DH steps, sealed boxes | CDH / contributory check (`was_contributory()` / non-zero output enforced). Not post-quantum. |
| **XChaCha20-Poly1305** | `chacha20poly1305` `0.10.1` (Core), `0.11.0` (relay) | Card updates, CEK-wrapped payloads, backups, recovery proofs, sealed boxes, storage at rest | IND-CCA2 / INT-CTXT with 192-bit random nonces. Notice Core also uses `chacha20` (`0.9.1`/`0.10.2`) directly for the 96-byte notice seal (ADR-019 amendment). |
| **SHA-256, HMAC-SHA256, HKDF-SHA256** | `sha2` `0.10.9`/`0.11.3`, `hmac` `0.12.1`/`0.13.0`, `hkdf` `0.12.4`/`0.13.0` | Key derivation, mailbox tokens, commitments, fingerprints, storage HMACs | Collision resistance / PRF. **Known hygiene limit**: Core's `hmac`/`hkdf` `0.12` crates do not zeroize internal state on drop (noted in Notice Core P2). |
| **Argon2id** | `argon2` `0.5.3` | Password backups (S13), recovery passphrase (Social Recovery A9), duress PIN hash, proposed next-seed lock (D2) | Memory-hard password KDF; strength gate enforced on backups and recovery passphrases (vauchi/private#891). Six-digit duress PIN remains brute-forceable offline if storage + SMK are imaged. |
| **Balanced CPace (Ristretto255 + SHA-512)** | `pake-cpace` `0.1.0` from `1Password/cpace` rev `7e2e42c7` | Link exchange out-of-band six-digit code confirmation (Link Exchange A3, S9) | **Cure53-audited** (no significant findings; `#![no_std]`, `#![forbid(unsafe_code)]`; core!2653). Balanced PAKE over prime-order Ristretto255; `LinkPake` binds initiator/responder roles, rejects reflected messages, and zeroizes `isk` and `K_pake`. Known residual: `CPace` holds its 300 s ephemeral scalar without `ZeroizeOnDrop`. |
| **Oblivious HTTP (RFC 9458) / HPKE** | `ohttp` `0.8.0`, `hpke` `0.14.1` | Encapsulating client requests through the outer relay to the gateway (Relay B1, S3) | IND-CCA2 encapsulation to 24-hour window keys certified by an offline Ed25519 anchor. |
| **TLS 1.3 (hybrid PQ)** | `rustls` `0.23.46`, `aws-lc-rs` `1.18.1` (Core) / `1.18.0` (relay) | Client-to-outer-relay and relay-federation transport; `prefer-post-quantum` sends `X25519MLKEM768` first | `aws-lc-rs` is used for TLS only, never for application crypto. Optional SPKI pinning on the outer relay (Relay B6). |
| **Shamir's Secret Sharing over GF(256)** | Custom (`vauchi-core/src/crypto/shamir.rs`, AES polynomial `0x11b`) | Splitting guardian backup key `B` across 3–9 guardians / groups (Social Recovery A1–A2, S17) and 2-of-3 emergency seeds (ADR-089, implemented in `vauchi-core`) | Information-theoretic secrecy below threshold `t`. Verified by exhaustive `gf_mul`/`gf_inv` unit tests and Kani harnesses (with field mul stubbed). |
| **ML-DSA-44 (FIPS 204)** | `ml-dsa` `0.1.3` (`default-features = false`, `features = ["zeroize"]`) | ADR-089 root, emergency-root, and delegated-device signatures (ADR-062, ADR-063; implemented in `vauchi-core`, native shell UI wiring pending) | **Unaudited** (upstream README explicitly notes no independent audit). Pure ML-DSA-44 with no Ed25519 co-signature; compile-time `ZeroizeOnDrop` asserted. **General-release hard gate**: requires independent audit or swap to an audited FIPS 204 crate before general release (zero wire break). |
| **ML-KEM-768 (FIPS 203)** | `ml-kem` `0.3.8` (`default-features = false`, `features = ["zeroize"]`) | Mandatory hybrid X25519 + ML-KEM-768 guardian share sealing and recovery rekeying (ADR-060, ADR-061, ADR-089; implemented in `vauchi-core`, native shell UI wiring pending) | **Unaudited** (upstream README explicitly notes no independent audit). Always paired with audited `x25519-dalek` through HKDF-SHA256 with no classical-only fallback; compile-time `ZeroizeOnDrop` asserted. **General-release hard gate**: requires independent audit or swap to an audited FIPS 203 crate before general release. |
| **Memory hygiene & constant-time** | `zeroize` `1.9.0`, `subtle` `2.6.1` | Secret wiping on drop and constant-time comparisons | Best-effort in Rust (compiler/allocator copies and non-zeroizing `hmac`/`hkdf` 0.12 internals remain outside formal guarantee). |

### Historical `x3dh` labels

Neither key agreement in Vauchi is Signal's X3DH:

- The in-person QR/multi-stage agreement (`"vauchi-x3dh-symmetric-v2"`)
  is a **single ephemeral-ephemeral X25519 DH** bound to sorted identity
  and ephemeral public keys (In-Person Exchange A4).
- The relay-mediated agreement (`TwoDhKeyAgreement`,
  `"vauchi-x3dh-key-v2"`) is a **two-DH agreement** (static × static and
  ephemeral × static, with no prekeys and no third DH; Link Exchange B2).

Core renamed the type to `TwoDhKeyAgreement` (`core!2533`); the HKDF
info strings, the `x3dh_pubkey` payload field, and the `x3dh` vector key
retain the old name intentionally for wire and test-vector compatibility
(vauchi/private#1525).

## Primitive failure modes

If a primitive is broken, Vauchi does not always fail closed uniformly;
the table below states what breaks and what survives.

| Failed primitive | Behaviour (fail closed vs. degrade) | What breaks | What survives |
|---|---|---|---|
| **CPace (`1Password/cpace`)** | **Degrades** (does not fail closed) | Link-exchange code protection (S9): an attacker with the link can test the six-digit code offline or win the exchange before the intended recipient. | Card confidentiality against a passive relay (`ss = X25519(sk_r, pk_i)` remains in HKDF), peer card authenticity (Ed25519 signature), and `Remote` trust labelling. |
| **X25519** | **Breaks confidentiality** | Contact card confidentiality (S1, S6, S11), Double Ratchet forward secrecy, sealed boxes (A3), and link-exchange escrow secrecy. | Ed25519 authenticity (S2, S7, S18, S19) and TLS transport confidentiality against harvest-now-decrypt-later (hybrid `X25519MLKEM768`). |
| **Ed25519** | **Breaks authenticity** | Identity binding, update authenticity (S2), reciprocity (S7), multi-stage binding (S18, S19), OHTTP key trust (Relay B4), and recovery/move authorization (S16). | Confidentiality of already-established symmetric ratchets against a passive observer. |
| **XChaCha20-Poly1305** | **Breaks confidentiality & AEAD integrity** | Ciphertext secrecy and AEAD integrity at rest and in transit (S1, S12, S13). | Ed25519 signatures on card deltas, registries, and recovery vouchers/moves. |
| **Argon2id (or weak secret)** | **Degrades offline resistance** | Offline resistance of password backups (S13), recovery passphrases (A9), and 6-digit duress PINs (if storage + SMK are extracted). | Online contact channels, relay secrecy, and forward secrecy. |
| **OHTTP anchor key** | **Breaks hop separation** | Attacker can sign a rogue gateway `KeyConfig`, read inner OHTTP actions, and link IPs to tokens (S3, S4). | End-to-end card confidentiality (S1) and authenticity (S2). Recovery via `/v2/ohttp-anchor-rollover` (Relay B3–B4). |
| **Sealed-box key binding** (design limit, Social Recovery A3) | **Known limit** | `vauchi-sealed-box-v1` HKDF omits `ephemeral_pk` and `recipient_pk`; ciphertext authenticates the shard, not the key pair it was sealed between. | Threshold secrecy of `B` and backup AEAD key confirmation (A6). |
| **ML-DSA-44 (`ml-dsa`, ADR-089)** | **Breaks PQ recovery authenticity** | Root, emergency-root, and delegated-device certificate authenticity under ADR-089 (no Ed25519 co-signature). | Classical Ed25519 paths outside ADR-089 and hybrid confidentiality of sealed shares. |
| **ML-KEM-768 (`ml-kem`, ADR-089)** | **Degrades to classical X25519** | Post-quantum confidentiality of recorded guardian shares and recovery sessions against harvest-now-decrypt-later adversaries. | Classical X25519 confidentiality (`x25519-dalek`, mandatory in the HKDF combiner) and ML-DSA-44 certificate authenticity. |

## Formal verification scope and exclusions

Every Tamarin and Quint model in Core pairs its lemmas/invariants with
a negative control that must fail in CI (Conventions, *What holds each
statement true*). Kani harnesses have no negative controls. Each model
proves its property only within the bounded scenario listed below;
everything in the **Explicitly excluded** column is out of scope of that
proof.

### Tamarin models (`vauchi-core/verification/`)

| Model | Claims / area | Bounded scenario & restrictions | Explicitly excluded |
|---|---|---|---|
| `card_update.spthy` | S1, S2 | `One_contact_relationship_per_pair`, `Each_nonce_once_per_sender`, `Version_not_below_floor`; symbolic Dolev-Yao crypto. | `no_rollback` reaches no verdict with the floor (stated, not proved); `each_update_is_applied_once` has no control removing its nonce check; cross-sibling clock manipulation and withholding. |
| `mailbox_token.spthy` | S4 | Diff-equivalence of one mailbox's next-day token against another mailbox's. | Fetcher-level within-day token-set intersection (vauchi/private#946), catch-up overlap, timing correlation, and the three identity-bound relay routes. |
| `qr_exchange.spthy` | S6 | Symbolic QR transcript + symmetric 1-DH derivation. | Side-channel leaks, visual shoulder-surfing of cards after exchange. |
| `reciprocity.spthy` | S7 | Relay-sync confirmation tier with identity signature. | Glance tier (session-key MAC only) and escrow tier (raw DH token), where S7's second sentence does not hold. |
| `ble_advertisement.spthy`, `ble_handshake.spthy` | S8 | `ble_advertisement` assumes an honest `Advertise(D, x)`; `ble_handshake` runs in nightly `test:formal-extended`. | Displayer pinning the scanner (explicitly falsified by CI, vauchi/private#941); photographed Glance prefix replay; radio-only modes (Bump, Shake, Magic). |
| `link_exchange.spthy` | S9 | `One_guess_per_link`; treats CPace as an ideal primitive with no offline dictionary test. | Cryptographic security of `1Password/cpace` (audited separately by Cure53); link and code sent over the same channel; timing correlation of the three relay requests. |
| `duress_cover.spthy` | S14 | Diff-equivalence on the wire against a coercer watching network and relay. | Message lengths, timing, linked-device cover behaviour, storage imaging with SMK, and ratchet key extraction (`-DCOERCER_HOLDS_RATCHET` falsifies). |
| `device_link.spthy`, `device_link_v2.spthy` | S15 | `Codes_match`; `photographed_qr_alone_keeps_the_seed` holds only under `-DHONEST_RELAY`. | Compromised relay reading a leaked QR (explicitly proved as an attack lemma `qr_leak_exposes_seed`); planned seedless v3 linking (S20). |
| `social_recovery.spthy`, `recovery_acceptance.spthy` | S16 (rekey design), S17 | **`restriction Once` — models a single recovery attempt only**; fewer than two corrupted helpers; rekey half models Section C's design, not shipped C3 (which drops all offers). | **Concurrent or competing recovery attempts for one old identity** (covered separately only in unbuilt Quint `guardian_voting.qnt` / `guardian_history.qnt`); relay slot exhaustion (4-owner cap); A6 unauthenticated response flooding; proposed ADR-083 commitment moves (`identity_move.spthy` not yet built). |
| `same_identity_restore.spthy` | Recovery (A11 design) | `restriction Once` — single restore transition. | Multi-step concurrent races and device-clock skew. (`next_identity.spthy` was removed in `core!2663` after ADR-089 superseded ADR-083.) |
| `multistage_exchange.spthy` | S18, S19 | `At_most_two_bindings`; payload version 3; assumes a human approves only the contact physically present. | Untagged `FAI3`, lost final frame, truthfulness of a phone's own holding statement, Glance/Link repeat exchanges, and proposed payload version 4 (E12). |
| `device_signing.spthy`, `device_sync.spthy`, `own_device_directions.spthy` | Multi-device sync | Single seed per identity, single direction per ordered pair, single receiver move, no resend after ack. | Static-static lack of forward secrecy on shipped device-sync batches (S11); unbuilt v3 ordinary-device restrictions (S20). |

### Quint models (`vauchi-app/verification/`)

| Model | Scope & check mode | Bounded scenario | Explicitly excluded |
|---|---|---|---|
| `device_link_machines.qnt` | S15 state-machine invariants (`verify` via Apalache) | Bounded to **15 steps**, reliable and lossy relay with crashes/cancellations. | Cryptographic primitives, runs longer than 15 steps. |
| `ble_exchange_machine.qnt`, `multi_stage_machine.qnt` | UI/state-machine liveness and cancellation (`verify`, nightly `test:formal-extended`) | Abstract phase budgets and cancellation transitions. | Wire cryptography, OS BLE stack bugs. |
| `guardian_voting.qnt`, `guardian_history.qnt` | Proposed guardian consensus (`inductive` / trace checks) | Unbounded run length for **5 guardians, 3 ballots, 2 values** (`guardian_voting.qnt`); trace witnesses for history. | Larger guardian sets, unbuilt in Core, network/relay DoS. (`guardian_succession.qnt` was removed in `core!2663` after ADR-089 superseded ADR-083.) |
| `identity_moves.qnt` | Proposed ADR-083 move chains (`trace` + nightly sampled `run`) | Sampled invariants (not exhaustive) and targeted traces for E12 rows 1–8 and stated limits. | Exhaustive state-space verification; Core implementation (not yet built). |

### Kani harnesses (`vauchi-core/src/**/*proofs*.rs`)

Kani checks memory safety and parser exactness on bounded inputs (no
negative controls):

- `crypto/padding_proofs.rs` (unwind 14), `sync/delta_proofs.rs` (CEK
  payloads ≤ 136 bytes, unwind 138), `exchange/exchange_payload_proofs.rs`
  (unwind 178), `exchange/ble/proofs.rs` (unwind 132), and
  `recovery/proofs.rs` (claim/voucher/token exact parsing and time-bound
  overflow; `guardian_token_parse_accepts_exactly_one_token` ran 54 min
  by hand, past CI caps).
- `crypto/shamir_proofs.rs` stubs GF(256) multiplication because real
  field arithmetic timed out at 10 minutes (vauchi/private#937); field
  correctness rests on exhaustive unit tests instead.
- **No formal model exists** for the NFC handshake (In-Person Exchange C)
  or for traffic-analysis resistance of padding buckets (S5).

## Where to look first

[Security Claims](claims.md) is the invitation to break the protocol;
these five areas are the least settled and the highest-value targets for
an external review:

1. **Link-exchange PAKE integration (`1Password/cpace`, S9)**: Core
   replaced unaudited `spake2` with Cure53-audited `1Password/cpace`
   (core!2653), using `UnverifiedNegotiation.isk` directly in the escrow
   HKDF (without emitting an explicit confirmation tag) and accepting an
   unzeroized 300 s ephemeral scalar inside `CPace`. Check role binding,
   reflection prevention, and whether any timing or error oracle leaks
   code guesses.
2. **Relay metadata and timing correlation (S3, S4, S5)**: within-day
   fetch-set intersection separates real tokens from random padding
   (vauchi/private#946), the application relay adds no server-side
   delivery jitter on HTTP paths (Relay A9), synchronous requests bypass
   the 900 s delayed path, and
   one operator runs both hops through the alpha.
3. **Recovery under an active thief and unbuilt ADR-083 (S16, S17)**:
   Tamarin recovery models enforce `restriction Once` (no concurrent
   recovery races), `take_rekey_offer` drops all offers today, the
   proposed commitment-move chain (Social Recovery D) has no shipped
   code or Tamarin proof yet, and relay proof-slot / share-response
   flooding remain open DoS surfaces.
4. **Notice Core (single-cohort runtime in alpha, ADR-081, P2–P6)**: P6
   is not analysed against an adaptive gateway that tampers based on
   observed traffic; P4 offers best-effort only against a writing copy
   of a device; external cryptographic review and multi-cohort routing
   remain unfinished; and Core's `hmac`/`hkdf` `0.12` crates leave
   intermediate key material in freed memory.
5. **Multi-device custody and forward secrecy (S11, S15, S20)**:
   shipped device-to-device sync uses static-static encryption with no
   forward secrecy (S11), shipped device link v2 transfers the full
   identity seed (S15) while seedless v3 ordinary devices (S20) are not
   yet built, and per-field card ordering (S2) trusts signed source
   clocks.
