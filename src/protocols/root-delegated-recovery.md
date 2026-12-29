<!-- SPDX-FileCopyrightText: 2026 Mattia Egloff <mattia.egloff@pm.me> -->
<!-- SPDX-License-Identifier: GPL-3.0-or-later -->
<!-- description: Wire contracts, bounded encodings, monotonic sequencing, and transport budgets for ADR-089 root-delegated device recovery in vauchi-core. -->

# Root-Delegated Device Recovery

> **Status: implemented in `vauchi-core` (`core!2663`, `core!2665`, `e2e!386`; ADR-089, vauchi/private#1664).**
> Accepted by the owner on 2026-12-27; supersedes ADR-018, ADR-083
> (Social Recovery Part D), and proposed ADR-088. ML-DSA-44 and hybrid
> X25519 + ML-KEM-768 primitives, certificate verification, storage,
> contact pinning, local 2-of-3 guardian setup/recovery/maintenance,
> ADR-083 removal (`identity/succession.rs`, `next_identity.spthy`,
> `guardian_succession.qnt`), and real-relay E2E verification are
> implemented in `vauchi-core` and `e2e`. Native mobile/desktop shell
> UI wiring, physical device verification, and an independent
> cryptographic audit remain pre-release work before general release.

## Goal

Replace seed-bearing daily devices and successor-chain recovery with one
custody architecture:

- An identity is anchored by two independent, offline 32-byte recovery
  seeds: a **root** `R` and an **emergency root** `E`.
- Ordinary daily devices hold only delegated device keys and a
  root-signed `DeviceCertificate`; they never hold `R`, `E`, a wrapped
  copy of either, or an owner guardian share.
- Routine device additions, replacements, and revocations use `R` to
  sign one contact-independent `RegistryCertificate` at a monotonic
  sequence, keeping surviving devices active and permanently retiring
  removed devices.
- Total loss or root compromise uses local in-person 2-of-3 guardian
  recovery to reconstruct `E`, sign one contact-independent
  `EmergencyRotationCertificate` that atomically replaces both `R` and
  `E` and the active device registry, and zeroizes all recovery secrets
  immediately afterwards.
- Post-quantum authenticity (pure ML-DSA-44, FIPS 204) covers root,
  emergency-root, and delegated-device signatures; mandatory hybrid
  confidentiality (X25519 + ML-KEM-768, FIPS 203) covers guardian
  shares and replacement contact sessions.

## Actors

- **Owner**: holds the paper backup of `R` (or an offline signer) and
  uses ordinary devices for daily card updates.
- **Ordinary device**: holds its own delegated ML-DSA-44 signing key,
  X25519 key, ML-KEM-768 decapsulation key, and `DeviceCertificate`.
  Cannot sign registries or rotate recovery roots.
- **Guardians (3)**: hold 2-of-3 Shamir shares of `E` distributed
  strictly over local QR or Bluetooth. Guardians do not need to know
  one another; contacts never learn guardian identities or policy.
- **Contacts**: pin the owner's stable identity identifier, current
  root and emergency-root public keys, monotonic generation and
  sequence counters, registry hash, and permanently retired device IDs.
- **Relays (application relay and OHTTP relay)**: untrusted transport.
  Relays never carry guardian setup, maintenance, or share-release
  traffic. Recovery certificates travel over the existing fixed-slot
  Notice Core trickle with content-addressed deduplication and no
  recovery-specific burst.
- **Active attacker**: may steal an unlocked ordinary device, copy an
  ordinary backup, read/alter/drop relay traffic, corrupt one guardian
  share, or compromise `R` alone (mitigated by `E`). Two colluding or
  coerced guardians can reconstruct `E` and silently rotate the root;
  that is an explicitly accepted residual.

## Message flow

### Setup and routine replacement with `R`

```text
Setup (offline roots generated once):
  Generate independent 32-byte R and E -> derive ML-DSA-44 pk_R, pk_E
  identity_id = SHA-256("vauchi-root-identity-id-v1" || 1312 || pk_R || 1312 || pk_E)
  Owner writes 24-word paper backup of R (32-byte seed only)
  Split E (2-of-3 Shamir) -> local QR/BLE sealed share to Guardians 1..3
  Sign DeviceCertificate(D1) + RegistryCertificate(gen=0, seq=1, [D1]) with R
  Zeroize R, E, and shares immediately

Guided onboarding (one-time session):
  Owner displays ceremony_id = SHA-256("vauchi-guardian-enrollment-ceremony-v1" || identity_id)[0..16] as 32 hex
  Each guardian enters that ceremony ID and creates a fresh hybrid KEM keypair and VGEO offer
  Owner validates all 3 offers and their root-signed identity chains
  Owner seals one share to each guardian and returns one VGER response each
  Both sides compare the 6-digit SAS and derive the same contact key via hybrid KEM
  Complete only after all 3 shares are delivered and verified
  Background, cancellation, or process loss before completion resets the incomplete identity

Routine device addition or replacement (e.g., phone D1 lost, tablet D2 retained):
  New phone D3 generates keys -> public RootRecoveryChallenge + 6-digit SAS to retained device D2
  D2 verifies the challenge and SAS -> binds D3's keys to its pinned identity in VDJO
  Owner unlocks R from the 24-word paper backup on D2
  D2 signs DeviceCertificate(D3) and ONE RegistryCertificate for the add or replacement
  D2 -> D3 : VDJO + VDJR with the new registry, active certificates, and D3 certificate
  D3 validates the challenge, response, and its own device-key binding before persisting ordinary state
  Zeroize R immediately
  Trickle deduplicated DeviceCertificate(D3) + RegistryCertificate over Notice Core
  (or hand over immediately in person); offline contacts catch up asynchronously
```

### Total-loss or root-compromise recovery with 2-of-3 guardians

```text
Clean device D_new -> Guardian i (local QR/BLE only, up to 3 guardians):
  1. D_new -> Guardian i : RootRecoveryChallenge (unverified, with 6-digit SAS)
  2. Guardian i verifies Owner in person, checks SAS
  3. Guardian i -> D_new : GuardianShareRelease (hybrid X25519 + ML-KEM-768 sealed share)

D_new evaluates all C(k, 2) pairs (at most 3 pairs for k <= 3):
  Accepts first pair whose reconstructed E matches agreed emergency pk fingerprint
  (tolerates 1 actively corrupted share without restarting the ceremony)

D_new generates fresh independent R' and E':
  4. Signs ONE EmergencyRotationCertificate(next_gen = gen + 1, R', E', [D_new, ...]) with E
  5. Writes new 24-word paper backup of R', splits and distributes E' locally (2-of-3)
  6. Zeroizes E, R', E', and all shares immediately after durable confirmation
  7. Contacts atomically replace pk_R -> pk_R', pk_E -> pk_E', reset seq = 0,
     retire removed devices, and establish fresh hybrid sessions
```

## Normative operations

All integer fields are big-endian. Every object begins with a 4-byte
ASCII magic tag, a 1-byte format version, and a 1-byte suite version.

### 1. Format and suite versions (no silent downgrade)

| Constant | Value | Meaning |
|---|---|---|
| Format version v1 | `0x01` | Initial ADR-089 binary wire format |
| Suite PQ v1 | `0x01` | Pure ML-DSA-44 (FIPS 204) signatures + mandatory hybrid X25519 + ML-KEM-768 (FIPS 203) KEM with HKDF-SHA256 and XChaCha20-Poly1305 |

A receiver MUST check the magic tag, format version, and suite version
first, before allocating collections or reading key material. Any
format version other than `0x01` or suite version other than `0x01`
(including `0x00`) MUST be refused immediately without fallback.

### 2. Fixed primitive lengths and collection bounds

| Item | Exact size or bound | Source |
|---|---|---|
| Root or emergency seed (`R`, `E`) | 32 bytes | ADR-089 §1 |
| ML-DSA-44 public key | 1,312 bytes | FIPS 204 / ADR-063 |
| ML-DSA-44 signature | 2,420 bytes | FIPS 204 / ADR-063 |
| ML-KEM-768 encapsulation key (`ek`) | 1,184 bytes | FIPS 203 / ADR-061 |
| ML-KEM-768 ciphertext (`ct`) | 1,088 bytes | FIPS 203 / ADR-061 |
| X25519 public key | 32 bytes | RFC 7748 |
| XChaCha20-Poly1305 nonce / tag | 24 bytes / 16 bytes | ADR-002 |
| Maximum active devices (`N`) | 10 (`0..=10`) | Core `MAX_DEVICES` |
| Maximum retired device IDs (`M`) | 32 (`0..=32`) | Notice Core single-body budget |
| Guardian threshold / total shares | `2` / `3` | ADR-089 §5 |
| Notice Core maximum body size | 3,984 bytes (8 × 512 B chunks) | Notice Core `MAX_BODY_BYTES` |

Every collection length MUST be validated against its upper bound and
against the exact remaining byte count BEFORE allocating heap memory.
Trailing bytes and truncated payloads MUST be refused. All 32-byte
member lists (active certificate hashes and retired device IDs) MUST be
strictly ascending (sorted, with no duplicates).

### 3. Domain-separated identifiers and hashes

```text
identity_id    = SHA-256("vauchi-root-identity-id-v1"
                         || len16_be(1312) || pk_R0
                         || len16_be(1312) || pk_E0)            32 bytes

root_fp        = SHA-256("vauchi-root-pk-fp-v1" || pk_R)        32 bytes
emerg_fp       = SHA-256("vauchi-emergency-pk-fp-v1" || pk_E)   32 bytes
mlkem_ek_hash  = SHA-256("vauchi-device-mlkem-ek-v1" || ek)     32 bytes
cert_hash      = SHA-256("vauchi-device-cert-hash-v1" || wire)  32 bytes

registry_hash  = SHA-256("vauchi-registry-hash-v1"
                         || identity_id(32) || root_fp(32) || emerg_fp(32)
                         || root_generation(8 BE) || registry_seq(8 BE)
                         || active_count(2 BE) || active_cert_hashes(32 * N)
                         || retired_count(2 BE) || retired_device_ids(32 * M))
                                                                32 bytes

challenge_sas  = format!("{:06}", u32_be(
                   SHA-256("vauchi-root-recovery-sas-v1" || challenge_wire)[0..4]
                 ) % 1_000_000)                                 6 decimal digits
```

### 4. Wire encodings

#### 4.1 `SeedPayload` (45 bytes)

Encodes only a 32-byte deterministic seed and bounded metadata — never
raw ML-DSA private-key material. Paper backup encodes the raw 32-byte
`R` seed as 24 BIP-39 words beside an identifier fingerprint.

```text
magic           "VRSD"                              4 bytes
format_version  0x01                                1 byte
suite_version   0x01                                1 byte
seed_kind       0x01 (Root) | 0x02 (Emergency)      1 byte
generation_hint u16 BE (advisory hint; 0 if unset)  2 bytes
seed            raw 32-byte seed                   32 bytes
checksum        SHA-256("vauchi-root-seed-v1"
                        || bytes[0..41])[0..4]      4 bytes
                                             Total: 45 bytes
```

#### 4.2 `DeviceCertificate` (3,880 or 3,888 bytes) and `DeviceKemKey` (1,222 bytes)

Static, content-addressed by its certificate hash and deduplicated across
contacts. Committing the 32-byte ML-KEM-768 encapsulation-key hash inside
the root-signed certificate binds the device's ML-KEM-768 encapsulation key
while keeping `DeviceCertificate` under Notice Core's 3,984-byte single-body
ceiling.

```text
DeviceCertificate:
  magic                 "VRDC"                          4 bytes
  format_version        0x01                            1 byte
  suite_version         0x01                            1 byte
  identity_id           32-byte stable identity ID     32 bytes
  device_id             32-byte device ID              32 bytes
  role                  0x01 (Ordinary)                 1 byte
  capabilities          u32 BE (allowed mask 0x0000000F)4 bytes
  issued_at             u64 BE (Unix seconds)           8 bytes
  has_expiry            0x00 | 0x01                     1 byte
  expires_at            u64 BE (present iff has_expiry=1, MUST be > issued_at)
  device_signing_pk     ML-DSA-44 public key        1,312 bytes
  device_x25519_pk      X25519 public key              32 bytes
  device_mlkem_ek_hash  SHA-256 of ML-KEM-768 ek       32 bytes
  root_signature        ML-DSA-44 signature         2,420 bytes
                  Total: 3,880 bytes (no expiry) / 3,888 bytes (with expiry)

Signing preimage: "vauchi-root-device-cert-v1" || wire[0..wire.len()-2420]
```

```text
DeviceKemKey (companion ML-KEM-768 encapsulation key, verified against mlkem_ek_hash):
  magic                 "VRDK"                          4 bytes
  format_version        0x01                            1 byte
  suite_version         0x01                            1 byte
  device_id             32-byte device ID              32 bytes
  device_mlkem_ek       ML-KEM-768 encapsulation key 1,184 bytes
                                                Total: 1,222 bytes
```

#### 4.3 `RegistryCertificate` (2,526 to 3,870 bytes)

Contact-independent routine device registry update signed by `R`.
Binds the full authorizing root public key in the signing preimage
while carrying its 32-byte fingerprint on the wire so even a
maximum-size registry fits in one Notice Core body.

```text
magic                 "VRRC"                            4 bytes
format_version        0x01                              1 byte
suite_version         0x01                              1 byte
identity_id           32-byte stable identity ID       32 bytes
authorizing_root_fp   SHA-256("vauchi-root-pk-fp-v1" || pk_R)
                                                       32 bytes
root_generation       u64 BE                            8 bytes
registry_seq          u64 BE                            8 bytes
auth_id               16-byte unique authorization ID  16 bytes
active_count          u16 BE (N <= 10)                  2 bytes
active_cert_hashes    N × 32 bytes (strictly ascending)32*N bytes
retired_count         u16 BE (M <= 32)                  2 bytes
retired_device_ids    M × 32 bytes (strictly ascending)32*M bytes
root_signature        ML-DSA-44 signature           2,420 bytes
                            Total: 2,526 + 32 * (N + M) bytes

Signing preimage: "vauchi-root-registry-cert-v1" || pk_R(1312) || wire[0..wire.len()-2420]
```

#### 4.4 `EmergencyRotationCertificate` (5,158 to 6,502 bytes)

Contact-independent atomic replacement of `R`, `E`, and the device
registry, signed exclusively by `E`. Resets registry sequence to `0`
at the new generation.

```text
magic                    "VREC"                         4 bytes
format_version           0x01                           1 byte
suite_version            0x01                           1 byte
identity_id              32-byte stable identity ID    32 bytes
authorizing_emergency_fp SHA-256("vauchi-emergency-pk-fp-v1" || pk_E)
                                                       32 bytes
next_root_generation     u64 BE (MUST be > 0)           8 bytes
request_id               16-byte request ID            16 bytes
ceremony_id              16-byte ceremony ID           16 bytes
new_root_pk              ML-DSA-44 public key       1,312 bytes
new_emergency_pk         ML-DSA-44 public key       1,312 bytes
                         (MUST differ from new_root_pk)
active_count             u16 BE (N <= 10)               2 bytes
active_cert_hashes       N × 32 bytes (strictly ascending)
retired_count            u16 BE (M <= 32)               2 bytes
retired_device_ids       M × 32 bytes (strictly ascending)
emergency_signature      ML-DSA-44 signature        2,420 bytes
                            Total: 5,158 + 32 * (N + M) bytes

Signing preimage: "vauchi-root-emergency-rot-v1" || pk_E(1312) || wire[0..wire.len()-2420]
```

#### 4.5 `RootRecoveryChallenge` (2,598 bytes; local QR/BLE only)

```text
magic                 "VRCH"                            4 bytes
format_version        0x01                              1 byte
suite_version         0x01                              1 byte
challenge_id          16-byte per-guardian challenge   16 bytes
created_at            u64 BE                            8 bytes
expires_at            u64 BE (MUST be > created_at)     8 bytes
new_device_id         32-byte fresh device ID          32 bytes
new_device_x25519_pk  X25519 public key                32 bytes
new_device_mlkem_ek   ML-KEM-768 encapsulation key  1,184 bytes
new_device_signing_pk ML-DSA-44 public key          1,312 bytes
                                                Total: 2,598 bytes
```

`RootRecoveryChallenge` is used both for guardian recovery and for the
`VDJO`/`VDJR` routine device join. Its 6-digit SAS is
`SHA-256("vauchi-root-recovery-sas-v1" || challenge_wire)` formatted as
`u32_be(first 4 bytes) mod 1,000,000` in six decimal digits. The clean
device keeps the corresponding device keys only in an ephemeral session
(zeroized on drop or cancellation). Each session can be consumed once; a
session used for a routine join cannot also be used to request guardian
shares. Authorization checks `now < expires_at` and verifies the SAS before
unlocking `R`.

#### 4.6 `GuardianShareRelease` (1,267 bytes; local QR/BLE only)

```text
magic                 "VRSR"                            4 bytes
format_version        0x01                              1 byte
suite_version         0x01                              1 byte
challenge_id          16-byte challenge ID             16 bytes
ceremony_id           16-byte sharing ceremony ID      16 bytes
emergency_pk_fp       32-byte pk_E fingerprint         32 bytes
share_index           u8 (1..=3)                        1 byte
threshold             u8 (MUST be 2)                    1 byte
total_shares          u8 (MUST be 3)                    1 byte
sender_x25519_pk      ephemeral X25519 public key      32 bytes
mlkem_ciphertext      ML-KEM-768 ciphertext         1,088 bytes
aead_nonce            XChaCha20-Poly1305 nonce         24 bytes
sealed_len            u16 BE (MUST be 48)               2 bytes
sealed_share          32-byte share + 16-byte tag      48 bytes
                                                Total: 1,267 bytes
```

#### 4.7 `RegistryStateResponse` (2,570 bytes; optional sequence discovery)

```text
magic                    "VRRQ"                         4 bytes
format_version           0x01                           1 byte
suite_version            0x01                           1 byte
identity_id              32-byte stable identity ID    32 bytes
responder_device_id      32-byte responder device ID   32 bytes
observed_root_generation u64 BE                         8 bytes
observed_registry_seq    u64 BE                         8 bytes
observed_registry_hash   32-byte registry hash         32 bytes
responder_cert_hash      32-byte DeviceCertificate hash32 bytes
responder_signature      ML-DSA-44 signature        2,420 bytes
                                                Total: 2,570 bytes

Signing preimage: "vauchi-root-registry-state-v1" || responder_pk(1312) || wire[0..wire.len()-2420]
```

#### 4.8 `GuardianEnrollmentOffer` (variable, at most 65,536 bytes)

`VGEO` carries one guardian's public identity chain and a fresh hybrid KEM
public key. It carries no contact key, recovery seed, or guardian share.

```text
magic                 "VGEO"                            4 bytes
format_version        0x01                              1 byte
suite_version         0x01                              1 byte
ceremony_id           16-byte owner-derived ceremony ID 16 bytes
identity_id           32-byte stable identity ID       32 bytes
root_pk               ML-DSA-44 root public key      1,312 bytes
emergency_pk          ML-DSA-44 emergency public key 1,312 bytes
registry_len          u16 BE                            2 bytes
registry_cert         root-signed RegistryCertificate  registry_len bytes
active_count          u8 (1..=10)                       1 byte
For each active device certificate:
  cert_len            u16 BE                            2 bytes
  device_cert         root-signed DeviceCertificate    cert_len bytes
display_name_len      u16 BE                            2 bytes
display_name          UTF-8 (1..=100 Unicode scalars)  display_name_len bytes
kem_x25519_pk         fresh X25519 public key          32 bytes
kem_mlkem_ek          fresh ML-KEM-768 public key    1,184 bytes
```

#### 4.9 `GuardianEnrollmentResponse` (variable, at most 65,536 bytes)

`VGER` carries the owner's public identity chain, the public hybrid
encapsulation used to derive the contact key, and only the intended
guardian's sealed share. The shared contact key itself is never serialized.

```text
magic                 "VGER"                            4 bytes
format_version        0x01                              1 byte
suite_version         0x01                              1 byte
ceremony_id           16-byte owner-derived ceremony ID 16 bytes
identity_id           32-byte stable identity ID       32 bytes
root_pk               ML-DSA-44 root public key      1,312 bytes
emergency_pk          ML-DSA-44 emergency public key 1,312 bytes
registry_len          u16 BE                            2 bytes
registry_cert         root-signed RegistryCertificate  registry_len bytes
active_count          u8 (1..=10)                       1 byte
For each active device certificate:
  cert_len            u16 BE                            2 bytes
  device_cert         root-signed DeviceCertificate    cert_len bytes
display_name_len      u16 BE                            2 bytes
display_name          UTF-8 (1..=100 Unicode scalars)  display_name_len bytes
sender_x25519_pk      ephemeral X25519 public key      32 bytes
mlkem_ciphertext      ML-KEM-768 ciphertext          1,088 bytes
share_len             u16 BE                            2 bytes
share_envelope        sealed GuardianShareEnvelope     share_len bytes
```

`ceremony_id` is `SHA-256("vauchi-guardian-enrollment-ceremony-v1" ||
identity_id)[0..16]`. It is public, deterministic per owner identity, and
shared by the owner with all three guardians so independent guardian UIs do
not generate incompatible random ceremonies. It is not an authentication
secret; the SAS and paper-root/root-key checks provide ceremony binding and
identity proof.

The contact key is derived with hybrid X25519 + ML-KEM-768 under context
`vauchi-guardian-enrollment-contact-v1`. Both parties compare
`SHA-256("vauchi-guardian-enrollment-sas-v1" || VGEO || VGER)` as six
decimal digits (`u32_be(first 4 bytes) mod 1,000,000`). All three offers are
validated, including their root-signed identity chains, before any contact or
guardian state is written. Unknown fields, trailing bytes, invalid names,
duplicate identities or KEM keys, self-enrollment, mixed ceremonies, wrong
recipients, and SAS mismatches are refused without partial state.

#### 4.10 `DeviceJoinOffer` (variable, at most 65,536 bytes)

`VDJO` asks a retained ordinary device to authorize a new device with the
paper-backed root. The retained device constructs it from the clean device's
verified public `RootRecoveryChallenge` and its own pinned identity, then
returns it with `VDJR`; this bootstraps the clean device without a separate
identity wire object. The challenge's in-person SAS must match before the
retained device unlocks `R`. `VDJO` contains only public identity and device
keys. The optional lost device ID selects replacement; its absence selects
addition.

```text
magic                 "VDJO"                            4 bytes
format_version        0x01                              1 byte
suite_version         0x01                              1 byte
identity_id           32-byte stable identity ID       32 bytes
root_pk               ML-DSA-44 root public key      1,312 bytes
emergency_pk          ML-DSA-44 emergency public key 1,312 bytes
new_device_id         32-byte new device ID            32 bytes
new_device_signing_pk ML-DSA-44 device public key    1,312 bytes
new_device_x25519_pk  new device X25519 public key     32 bytes
new_device_mlkem_ek   new device ML-KEM-768 key      1,184 bytes
lost_device_present   u8 (0 or 1)                       1 byte
lost_device_id        32-byte retired device ID        32 bytes if present
display_name_len      u16 BE                            2 bytes
display_name          UTF-8 (1..=100 Unicode scalars)  display_name_len bytes
```

#### 4.11 `DeviceAuthorizationResponse` (variable, at most 65,536 bytes)

`VDJR` returns the root-signed registry state after authorization. It never
contains `R`, `E`, a paper-root seed, or any existing device's private key.

```text
magic                 "VDJR"                            4 bytes
format_version        0x01                              1 byte
suite_version         0x01                              1 byte
registry_len          u16 BE                            2 bytes
registry_cert         root-signed RegistryCertificate  registry_len bytes
active_count          u8 (1..=10)                       1 byte
For each active device certificate:
  cert_len            u16 BE                            2 bytes
  device_cert         root-signed DeviceCertificate    cert_len bytes
new_cert_len          u16 BE                            2 bytes
new_device_cert       root-signed DeviceCertificate    new_cert_len bytes
root_pk               ML-DSA-44 root public key      1,312 bytes
emergency_pk          ML-DSA-44 emergency public key 1,312 bytes
display_name_len      u16 BE                            2 bytes
display_name          UTF-8 (1..=100 Unicode scalars)  display_name_len bytes
```

The authorizer checks challenge expiry and SAS, then checks that the offer
identity and root/emergency keys match its own pinned state before unlocking
`R`. The joiner requires the response identity and keys to match the offer and
the offer's new-device keys to match its unexpired challenge. It verifies the
registry and active-device certificate chain and requires `new_device_cert` to
occur in that active set. It persists state only after finding an active
certificate bound to the exact new device ID, signing public key, X25519
public key, and ML-KEM public key from its locally generated challenge keys.
Invalid versions, flags, names, certificates, identities, challenges, oversized
objects, and trailing bytes fail without partial initialization.

### 5. Maximum-size transport budgets and ML-DSA-44 costs

| Wire object | Case (`active`, `retired`) | Exact wire bytes | Notice Core bodies (3,984 B cap) | Transport path |
|---|---|---|---|---|
| `SeedPayload` | fixed | 45 B | n/a | Offline paper / local |
| `DeviceKemKey` | fixed | 1,222 B | 1 | Chunked QR / BLE / Notice Core |
| `DeviceCertificate` | no expiry / with expiry | 3,880 B / 3,888 B | 1 | Content-addressed, deduplicated across contacts |
| `RegistryCertificate` | empty (`0`, `0`) | 2,526 B | 1 | Fixed-slot cohort trickle / local |
| `RegistryCertificate` | one-device (`1`, `0`) | 2,558 B | 1 | Fixed-slot cohort trickle / local |
| `RegistryCertificate` | max-device (`10`, `32`) | 3,870 B | 1 | Fixed-slot cohort trickle / local |
| `EmergencyRotationCertificate` | empty (`0`, `0`) | 5,158 B | 2 | 2-body fixed-slot trickle / local |
| `EmergencyRotationCertificate` | one-device (`1`, `0`) | 5,190 B | 2 | 2-body fixed-slot trickle / local |
| `EmergencyRotationCertificate` | max-device (`10`, `32`) | 6,502 B | 2 | 2-body fixed-slot trickle / local |
| `RootRecoveryChallenge` | fixed | 2,598 B | n/a | Local QR / BLE only |
| `GuardianShareRelease` | fixed | 1,267 B | n/a | Local QR / BLE only |
| `RegistryStateResponse` | fixed | 2,570 B | 1 | Optional signed contact reply |

**Daily delegated-device ML-DSA-44 signature budget:**

- Signature size: **2,420 bytes** per signed daily card update (the
  1,312-byte device signing public key is cached via the content-addressed
  `DeviceCertificate`, not repeated per update). Under Notice Core's
  3,984-byte single-body cap, a single-body card update carrying an
  ML-DSA-44 signature has ~1,420 bytes left for card payload framing;
  larger cards require multi-body framing before migration.
- Measured primitive latency on `aarch64-apple-darwin` (ADR-063 Slice 0,
  `ml-dsa 0.1.3` release): keygen **119 µs**, sign **365 µs**, verify
  **16 µs**. Verification cost on the oldest supported Android and iOS
  devices remains an open pre-freeze measurement gate (Slice 9).

## State machine

Each contact retains for a peer:

- Stable identity identifier, current `pk_R`, current `pk_E`;
- Monotonic `(generation, seq)` pair and accepted digest;
- Active `DeviceCertificate` set and permanently retired device IDs;
- A boolean flag marking restored-backup recovery state uncertain.

Acceptance rules (contact-independent monotonic sequencing):

1. **`RegistryCertificate`**: accepted only if the contact is not in
   uncertain restored-backup state, the identity identifier and `pk_R`
   match the pin, the ML-DSA-44 signature verifies, the root generation
   equals the stored generation, and the registry sequence is strictly
   greater than the stored sequence. An exact duplicate at `(gen, seq)`
   with matching digest is idempotent; a different digest at the same
   `(gen, seq)` is refused as a conflict.
2. **`EmergencyRotationCertificate`**: accepted only if the contact is
   not in uncertain restored-backup state, the identity identifier and
   `pk_E` match the pin, the ML-DSA-44 signature verifies, and the next
   root generation is strictly greater than the stored generation.
   Acceptance atomically replaces `pk_R`, `pk_E`, sets
   `(next_gen, 0)`, updates active and retired devices, and
   retires old sessions. An exact duplicate at the same generation with
   matching digest is idempotent; a different digest is refused.
3. **Restored backup**: after importing an encrypted backup, every
   contact enters uncertain recovery state and MUST reconcile with a
   current sibling or re-verify in person before accepting another
   recovery certificate, preventing replay against old backups.

## Failure cases

- Unknown magic, format version, or suite version: refused immediately
  before allocation or state mutation; no silent downgrade.
- Truncated input, trailing bytes, oversized device count (`> 10`),
  oversized retired count (`> 32`), unsorted or duplicate hash/ID sets,
  or invalid field invariants (expiry not after issuance,
  zero next root generation, equal new root and emergency keys,
  invalid guardian share index/threshold): refused at parse boundary.
- Non-advancing `(gen, seq)`, generation mismatch,
  conflicting digest at same sequence, or `u64::MAX` overflow: refused
  with no state change.
- Root-signed `EmergencyRotationCertificate`: refused (only `E` can
  rotate `R` and `E`).
- Single, duplicate, expired, wrong-recipient, or mixed-ceremony
  `GuardianShareRelease`s: refused without importing any state. One
  corrupted share among three releases is tolerated via `C(k, 2)` pair
  search; two unavailable or corrupted guardians stop guardian recovery
  and require `R` or in-person re-exchange.
- Duress profile: holds no recovery roots or real guardian shares and
  refuses all recovery/rotation operations (accepted distinguishability).

## Security considerations

- **No root custody on ordinary devices**: stealing an unlocked daily
  phone or copying an ordinary backup exposes neither `R` nor `E`.
- **No relay guardian metadata**: guardian setup, verification, and
  share releases stay strictly local over QR/Bluetooth.
- **No recovery-specific relay burst**: static `DeviceCertificate`s are
  deduplicated and certificates trickle inside Notice Core's fixed-slot
  schedule; until measured against an observer, a residual size or
  timing signal remains an accepted unmeasured risk.
- **Unaudited PQ crates pre-alpha**: RustCrypto `ml-kem 0.3.8` and
  `ml-dsa 0.1.3` are approved for development (ADR-061, ADR-063) and
  remain gated on independent cryptographic review before general
  release.
- **Claims**: replaces the planned ADR-083 (`S16`) and ADR-088 (`S20`)
  designs once implemented and verified in Slices 2–9. No claim status
  moves to shipped or partial in Slice 1.

## Vectors

Structural wire-contract vectors (Slice 1; generated independently in
Python and checked by Core's wire-contract tests):
`root-delegated-recovery-wire-vectors-v1.json` in
[Test Vectors](../vectors.md#root-delegated-device-recovery).
Real FIPS 203/204 cryptographic vectors are added in Slice 2.
