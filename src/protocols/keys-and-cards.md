<!-- SPDX-FileCopyrightText: 2026 Mattia Egloff <mattia.egloff@pm.me> -->
<!-- SPDX-License-Identifier: GPL-3.0-or-later -->
<!-- description: How one 32-byte master seed derives the identity's keys, moves to a new device, and makes data at rest unreadable once its keys are gone; and what cards hold. -->

# Keys and Cards

> **Status: extracted 2026-10-28** from `vauchi/core` `612992b0b`;
> checked against `a9a911b0a` on 2026-10-30.
> This chapter is the data layer the protocol chapters stand on: the
> key hierarchy from one master seed (A), the primitives (B), storage
> at rest and its erasure (C), backups (D), linking a second device
> (E), the duress unlock (F), and the card with its visibility and
> trust rules (G). Claims backed: [S10](../claims.md),
> [S12](../claims.md), [S13](../claims.md), [S14](../claims.md),
> [S15](../claims.md). Proposed and not built: the registry broadcast
> of version 4 (A4b), the custody of root and ordinary devices (A7) and
> the device link of version 3 (E6), which [S20](../claims.md) would
> rest on.

## Goal

One 32-byte master seed is the whole identity: every signing, exchange,
device and storage key derives from it, so a person can carry it to a
new device in a backup or a device link and lose nothing, and can
destroy the keys in secure storage and make everything at rest
unreadable. Cards are the data this protects: what a person shares,
field by field, with each contact.

## Actors

- **Owner**: the person holding the seed on one or more devices.
- **New device**: a device the owner links to the identity (E).
- **Thief**: has the device, powered off or locked, and the file
  system; may also have a backup file.
- **Coercer**: has the owner and the unlocked device, and watches the
  network and the relay (F).
- **Contact**: receives a card and later its updates; sees what the
  visibility rules grant (G).
- **Attacker** (E): the attacker of `device_link.spthy`: owns the
  network and the relay and may photograph a screen.

---

## A. Key hierarchy

### Normative operations

Source: `vauchi-core/src/identity/mod.rs`, `identity/device.rs`,
`crypto/signing.rs`, `crypto/shredding.rs`, `crypto/hkdf.rs`.

**A1. Master seed** (`Identity::create`). 32 random bytes from the
operating system's CSPRNG (`rand_core::OsRng`, `crypto::random_bytes`).
Nothing else in the identity is random: given the seed, every key
below is a function.

**A2. Identity keys** (`Identity::from_seed_with_device`).

```text
signing   = Ed25519 key pair with the seed as its secret
            (SigningKeyPair::from_seed, no derivation)
exchange  = X25519 key pair from HKDF(seed, "Vauchi_Exchange_Seed_v2")
```

The Ed25519 public key is the identity: it is what a QR shows, what a
contact stores, and what signs cards, registries and reciprocity
confirmations. The X25519 key is the identity's static exchange key
(the `x` of the Bluetooth handshake, the static key of the relay
exchange). It is not the Ed25519 key converted to Montgomery form: a
test pins that the two differ
(`exchange_seed_secret_is_not_the_guardian_recipient`). The Ed25519
key is also converted to X25519 (`to_x25519_secret`,
`crypto/signing.rs`), for one purpose: opening the sealed boxes
addressed to a guardian's signing key (ADR-002 amendment).

**A3. Device keys** (`DeviceInfo::derive`). Each device of an identity
has an index `i` (`u32`, 0 for the first device) and

```text
device_id       = HKDF(seed, "Vauchi_Device_ID_v2"       || i as LE u32)
device_exchange = X25519 from HKDF(seed, "Vauchi_Device_Exchange_v2" || i as LE u32)
```

Every device of an identity can compute every other device's keys;
the index is what distinguishes them. The per-device exchange key is
what device-to-device ratchets are keyed from
(`bootstrap_device_pair_ratchet`, info `vauchi-device-pair-ratchet-v1`).

**A4. Device registry** (`DeviceRegistry`). The list of an identity's
devices, each `(device_id, exchange_public_key, device_name,
created_at, revoked, revoked_at, last_sync_at)`, with a version
counter and an Ed25519 signature by the identity over

```text
version as LE u64 || count as LE u32
|| for each device: device_id || exchange_public_key || revoked as 1 byte
```

A registry MUST refuse an eleventh active device (`MAX_DEVICES = 10`),
a duplicate device id, and the revocation of the last active device.
Every change bumps the version; a signed change also re-signs, while
`add_device_unsigned`, used during linking, bumps it without signing
and leaves the signature to the caller. No index is stored in an
entry: the next index is the number of devices ever registered,
revoked ones included, so an index is never reused.

**A4b. Registry broadcast** (`RegistryBroadcast`, Core `e4d4fdf6a`).
What contacts receive: the registry's active devices that are not
pending, as JSON of at most 8192 bytes (at most 10 devices), each
entry its device id, exchange key and, when named, its signing key,
notice cohort and capability revision; the registry version; a
timestamp; the identity's signature (hex); and, when a device signed
it, that device's id and a 64-byte device signature. The identity
signs

```text
prefix || version as LE u64 || timestamp as LE u64 || count as LE u32
|| for each device: device_id || exchange_public_key
                    [|| key marker(1) || signing key or 32 zero bytes]
                    [|| revision as LE u64 || cohort marker(1) || cohort as LE u32]
```

with the prefix `BROADCAST:`, `BROADCAST-V2:` once any device names a
signing key (and the first bracket for every entry), or `BROADCAST-V3:`
once any names a cohort or revision (and both brackets). The device
signs `"BROADCAST-DEVICE-V1:" || signer device id || identity signature
|| the identity's signed bytes` (`verify_device_signed`), and a receiver
refuses a device key that differs from one it pinned
(`verify_against_pinned`).

*Broadcast version 4 (proposed, not built; Social Recovery D1).* The
root's broadcast also names the identity's next-key commitment, and
this is the only place a commitment travels. The identity signs

```text
"BROADCAST-V4:" || version as LE u64 || timestamp as LE u64
|| commitment(33) || count as LE u32
|| for each device: device_id || exchange_public_key
                    || key marker(1) || signing key or 32 zero bytes
                    || revision as LE u64 || cohort marker(1) || cohort as LE u32
```

where `commitment` is Social Recovery D1's `alg(1) || digest(32)`;
every entry has the fixed width of version 3, whatever it names. The
JSON gains two members, the algorithm byte as a number and the digest
as 64 lower-case hex digits, like the identity signature
(provisional):

```text
"next_key_alg": 1, "next_key_digest": "<64 hex digits>"
```

Every broadcast this revision writes is version 4. A receiver MUST
refuse, keeping the registry, pins and commitment it held:

- a broadcast without the two members, or signed under another prefix
  (versions 1 to 3);
- an algorithm byte other than `0x01`, before reading the digest as
  anything (Social Recovery D1);
- an identity signature that does not verify under the identity key the
  receiver expects for that path;
- no signing device, a signing device that is not active in the
  broadcast or names no signing key, a device signature that does not
  verify, or a device key that differs from one it pinned;
- a commitment that differs from the one it holds for that identity;
  for the broadcast of a Hover payload this comparison is made after the
  payload's chain is planned (Social Recovery D7), so that a contact
  that just moved is compared with the commitment it moved to.

When it holds no commitment for the identity, it stores the
broadcast's only on the save of an in-person Hover exchange (In-Person
Exchange E12); a broadcast that arrives any other way (a registry push,
a sibling's sync item) leaves it without one. The version and freshness
rules of each path apply as before. A broadcast signed by a retired key
is dropped (Social Recovery D11).

*The counter-signature.* The device signature keeps its construction:
under version 4 it covers the version 4 signed bytes. Any active device
the broadcast names MAY add it to a broadcast the root authored: an
ordinary device (A7) carries the root's latest broadcast with every
member unchanged except the signing device's id and the device
signature, which are its own. It never authors a broadcast and never
signs a registry. A receiver checks a carried broadcast exactly as one
the root counter-signed itself.

**A5. Storage keys** (`ShreddingMasterKey`).

```text
SMK  = HKDF(seed, "Vauchi_Shred_Key_v2")
SEK  = HKDF(SMK,  "Vauchi_Storage_Key_v2")     the database key
FKEK = HKDF(SMK,  "Vauchi_FileKey_Key_v2")     wraps file keys
```

The SMK is derived once, when the identity is created or migrated,
and stored raw in the platform's secure storage (Keychain, Secret
Service, Credential Manager). At boot it is loaded from there and
never re-derived (ADR-033): re-deriving would need the seed, which
lives in the database the SMK opens. Before an identity exists the
database is under a random bootstrap key, also in secure storage; the
move to the SEK happens once the SMK is saved
(`api/vauchi/storage_keys.rs`).

The receive state a locked phone advances is under a second key, the
background receive key (BRK, ADR-033 amendment 2026-11-07): 32 random
bytes, not derived from the SMK, whose source cannot be read while the
phone is locked. It is stored in the class of secure storage readable
after the first unlock since boot, made with the identity or at the first
open of an older one, never replaced, and destroyed by every shred with
the SMK. Ratchet states and the mailbox tokens stored ahead for yesterday,
today and tomorrow, the days an up-to-date receive registers within the next
24 hours, are sealed under keys derived from it, in the same database file
as the rest, so a received update still commits ratchet and card in one
transaction (`storage/receive_key.rs`). Each stored day carries the end of
the locked window, 24 hours after the unlocked sync that stored it; every
unlocked sync rewrites the three days, and the next unlock catches up through
the receive checkpoint (ADR-033 addendum 2026-11-09,
`api/vauchi/receive_tokens_ahead.rs`):

```text
ratchet key = HKDF(BRK, "vauchi-ratchet-receive-key-v1:" || contact id)
day key     = HKDF(BRK, "vauchi-receive-tokens-v1:" || day, 8 bytes BE)
check key   = HKDF(BRK, "Vauchi_Receive_Key_Check_v1")
```

**A6. HKDF and the salt rule.** Every derivation in this book is
HKDF-SHA256 (RFC 5869). `HKDF::derive_key(None, ikm, info)` means a
zero salt of 32 bytes; a salt is passed only where the text says so.
Every info string is unique to one purpose (ADR-007); changing an
input's meaning bumps the version in the string.

**A7. Custody: root and ordinary devices** (proposed, not built;
vauchi/private#1098, SC-77; owner decision 2026-12-11). Everything
above describes a **root device**: the install that creates the
identity (A1) or restores it from a backup (D). A root keeps the seed
and what A2 to A5 derive from it, as today, and its stored identity
stays byte-identical, so an upgraded install keeps its identity and
contacts. It also holds its own random device signing key (ADR-079),
the next seed when D2 of Social Recovery allows it, and the identity's
next-key commitment, which it names in every broadcast it signs (A4b).
A root restored from a backup holds no next seed; how the backup
carries the commitment it must keep naming is not fixed by this
revision.

An **ordinary device** joins by a device link of version 3 (E6) and
holds:

- the identity's public key, and no secret of the identity;
- its own device id, 32 random bytes, and its own X25519 device
  exchange key pair and Ed25519 device signing key, made at random on
  the device, not derived from a seed (A3 does not apply);
- a storage master key of 32 random bytes made at adoption, kept and
  used as A5 says (SEK and FKEK derive from it as before);
- a notice group secret of 32 random bytes made at adoption, which
  takes the seed's place as the input key of the notice group id (Notice
  Core, section 4);
- the registry and the root's latest broadcast (A4b), the identity's
  chain of moves (Social Recovery D6), and the contacts and own state
  the link's snapshot carried.

It MUST NOT hold, at rest or in memory, the seed, the identity signing
key, the identity exchange secret, the next seed, or any stored value
from which one of them can be computed. Its stored identity is a
tagged variant of the identity record, which a root never writes; its
encoding is not fixed by this revision.

An ordinary device signs only with its device key: its card bodies
(Notice Core section 4, format 2), the proof in its Hover payloads
(In-Person Exchange E12), its own-device stream (Card Update and Sync
E2, unchanged), and its counter-signature on the root's broadcast
(A4b). It adopts a registry and broadcast from a sibling only as a
pair, when:

1. the identity key signed both;
2. the registry's version is higher than the one it holds;
3. every device the held registry lists as revoked is still revoked in
   the new one;
4. the broadcast's version is not lower than the new registry's, so
   that it never carries a broadcast older than the registry it holds.

Otherwise it refuses the pair whole and keeps the registry and the
broadcast it held.

**Root-only acts.** An ordinary device MUST refuse each of these, with
the error that it is not a root, changing nothing and sending nothing:
being the host of a device link (E); revoking a device, itself
included (A4); signing a registry or authoring a broadcast (A4, A4b);
designating a guardian or handing back a guardian share (Social
Recovery A); making a backup of any kind (D); deleting the identity,
with the identity revocation it sends (C, Social Recovery C); making a
move, or making, opening or replacing a next seed (Social Recovery D2,
D6). Wiping its own storage (C) is not an act of the identity and
stays possible (provisional).

Glance's Bluetooth handshake and the relay-mediated exchange use the
identity's X25519 exchange key (A2), which an ordinary device does not
hold. Which exchange modes an ordinary device offers in the first
release is an open owner decision (vauchi/private#1572); the design
proposes Hover alone, refused in Core and not only hidden in a shell.

### Security considerations

- The seed is the identity. Anyone who holds it holds every key, past
  and future, on every device index; A3 means a linked device is a
  full copy, not a sub-identity (see E and [S15](../claims.md)).
  A device linked by version 3 (E6, A7, proposed) would hold no seed;
  until that ships every linked device is a full copy. After a leak the
  remedy is a move to the pre-committed next key (Social Recovery D,
  ADR-083, proposed), whose commitment travels in the root's broadcast
  (A4b) and reaches a contact at an in-person Hover exchange (Social
  Recovery D1).
- With no expiry on a broadcast, a revoked ordinary device can still
  meet a new contact with its old broadcast, for as long as it likes;
  existing contacts refuse it once they hold the newer registry.
  Accepted for the first release (owner, 2026-12-11); an expiry the
  root renews is later work.
- After a move the owner links the other devices again (Social
  Recovery D6). Installs linked by version 2 keep their seed until they
  are reset; before the first release every install can be reset, and
  no demotion of a linked device to an ordinary one is specified.
- A restore from an identity backup (D1) or a full backup (D4) joins
  the identity as a new device with a random device index, so two
  installs restored from one backup are two devices to the protocol,
  each with its own signing key.

---

## B. Primitives

Source: `vauchi-core/src/crypto/encryption.rs`, `padding.rs`,
`password_kdf.rs`, `kdf.rs`.

**B1. Authenticated encryption.** XChaCha20-Poly1305 only, in a tagged
format:

```text
0x02 || nonce(24) || ciphertext || tag(16)           encrypt / decrypt
0x03 || nonce(24) || ciphertext || tag(16)           with associated data
```

The nonce is random per call from the OS CSPRNG; the 192-bit nonce is
why XChaCha20 and not AES-GCM. `decrypt` MUST refuse tag `0x03` and
`decrypt_with_ad` MUST refuse tag `0x02`, so a ciphertext never
authenticates without the associated data it was made with. The tag
byte itself is not part of the associated data. It is bound by a
rule: `encrypt_with_ad` and `decrypt_with_ad` MUST refuse empty
associated data, so a ciphertext re-tagged `0x02` or `0x03` cannot
authenticate (`aead_tag_byte_is_bound_in_the_ad`, vauchi/private#949).
The rule covers these two tags; a third would need the byte inside
the associated data. A degenerate key MUST be refused
(`SymmetricKey::try_from_bytes`); the only degenerate key is the
all-zero one, and `from_bytes_unchecked`, used for keys read back from
storage, skips the check. AES-GCM paths were removed; nothing accepts
them.

**B2. Padding** (`pad`, `unpad`). Before a message is encrypted for the
relay it is padded to a bucket:

```text
len(4, BE) || plaintext || random bytes     to 256, 512, 1024 or 4096 B,
                                            above 4096 to the next 256 B
```

A receiver MAY check `is_valid_bucket_size` and treat any other length
as tampering. The padding bytes are random, not zero.

**B3. Password key derivation** (`derive_key_argon2id`). Argon2id
version 0x13, memory 65 536 KiB, 3 iterations, parallelism 4, 32 bytes
out, with a 16-byte random salt. Test builds use 8 MiB and one
iteration; a vector produced by a test build does not match.

---

## C. Storage at rest and crypto-shredding

Source: `vauchi-core/src/storage/`, `crypto/cek.rs`,
`api/shred/`, `api/vauchi/storage_keys.rs`.

**C1. What is encrypted under what.** SQLite with application-level
encryption: sensitive columns hold tagged ciphertexts (B1).

- A contact's card JSON is encrypted under the contact's **content
  encryption key** (CEK), a random 32-byte key, and the CEK under the
  SEK; a contact without a CEK has its card under the SEK directly
  (`contact_to_row`). Destroying one CEK erases one card.
- The contact's shared key and visibility rules are encrypted under
  the SEK (`test_visibility_rules_stored_encrypted_not_plaintext`).
- Ratchet states are encrypted under
  `HKDF(SEK, "vauchi-ratchet-storage-v1:" || contact_id)`.
- The identity row holds the seed under the SEK.

**C2. Key check** (`storage/key_check.rs`). The database carries a row
sealing a fixed label under `HKDF(SEK, "Vauchi_Storage_Key_Check_v1")`,
so opening with the wrong key fails as `WrongKey` instead of reading
garbage; a database from before the row proves its key through the
identity row and only then gets one.

**C3. Shredding** (`api/shred/storage.rs`, `api/shred/manager.rs`).
Erasure MUST first delete the SMK and the bootstrap key from secure
storage by name (`destroy_storage_keys`, `secure_delete_key`). Then it
overwrites and removes the identity file, the key files and the
database with its WAL and SHM files, and removes the data directory.
On flash storage an overwrite may not reach the old blocks, so it is
deleting the keys that makes the rest unreadable. The SEK and FKEK are
never stored: they exist only derived from the SMK in memory.

### Security considerations

- **Destroying the SMK makes the data unrecoverable**, claim
  [S12](../claims.md): `test_smk_destruction_makes_data_irrecoverable`
  in `smk_boot_tests.rs` deletes the SMK and the database no longer
  opens; its namesake in `crypto_shredding_integration_tests.rs`, with
  `test_fkek_protects_file_keys` and
  `test_shredding_isolation_across_identities`, shows that the keys are
  separated; the e2e repository's release lane case
  `hard_shred_after_grace_fanout_over_outer_hop_only`
  (`tests/it/action_family_oracles.rs`) runs the shred. Partial: on
  Android and iOS the platform key-destruction step is incomplete.
- The seed is in the database under the SEK, and the SMK that opens
  the database is in the keychain: an attacker who can read the
  keychain's raw bytes has the seed. The design argument is that a
  software wrapper would only move that problem (`shredding.rs`).
- One identity's keys open nothing of another's: the hierarchy is
  rooted in the seed, and the isolation test above checks it.

---

## D. Backups

Source: `vauchi-core/src/identity/mod.rs` (version 4),
`backup/full_backup.rs` (version 9), `backup/snapshot/` (version 8),
`backup/contact_backup.rs`, `backup/key_shard.rs`,
`api/vauchi/full_backup.rs`.

**D1. Identity backup, version 4** (`Identity::export_backup`). The password
MUST pass the strength check (score 3 of 4, at least 8 characters,
counted as Unicode scalar values and not as bytes,
`identity/password.rs`, `password_length_counts_characters`). Then

```text
0x04 || salt(16) || Enc(K4, name_len LE u32 || name || seed(32)
                            || n(16) || device_name_len LE u32 || device_name)
K4 = Argon2id(password, salt)
```

`n` holds the device index as 4 little-endian bytes, then 12 zero
bytes (`an_identity_backup_leads_with_version_4_and_holds_a_16_byte_number`).
Import accepts version `0x04` only and parses the plaintext with
declared lengths that must fit (`a_plaintext_whose_lengths_overrun_it_is_refused`);
versions 2 and 3, an `n` that does not end in 12 zero bytes and a
byte after the device name are refused
(`an_identity_backup_of_another_shape_is_refused`).
The app's restore (`import_backup`) does not keep the backup's device
index: it registers the install as a new device as a full backup
restore does (D4), with a random index in the upper half of the `u32`
range, a new signing key and a registry version of at least the restore
time. An identity backup carries no registry, so the new device is the
only one listed (`restored_identity_backup_device_tests.rs`,
vauchi/private#970). The restore brings back no contact and no session:
a contact met before keeps the keys of the first exchange (In-Person
Exchange B12), so the restored install cannot resume it by meeting it
again (vauchi/private#1285). A social-recovery restore takes a new index too
(Social Recovery A11, planned).

**D2. Full backup, v3** (legacy, no longer read). `0x03 || salt(16) ||
Enc(K3, zlib(JSON))` with

```text
K3 = HKDF-expand(HKDF-extract(none, Argon2id(password, salt)), "vauchi-backup-v3", 32)
JSON = { version: 3, created_at, sections: { identity: { display_name,
        master_seed_b64, device_index, device_name }, contacts: [...],
        own_card?, labels?: [{ label_id, name, contacts }] } }
```

Each contact entry carries its card JSON and, for an exchanged
contact, its identity key, its **shared key** and its visibility rules
(`ContactBackupEntry`); all of it is inside the ciphertext. A reader
refuses the file before the password hash
(`the_recorded_version_3_file_is_refused_before_the_password_hash`);
the guardian backup (D5) keeps this envelope.

**D3. Full backup, v6** (written until v7, no longer read). The
header is in the clear and authenticated:

```text
header = 0x06 || salt(16)
file   = header || AEAD_0x03(K6, zlib(JSON snapshot); AD = header)
K6     = HKDF-expand(HKDF-extract(none, Argon2id(password, salt)), "vauchi-backup-v6-state", 32)
```

The snapshot is `{ version: 6, created_at, identity, own_card,
contacts, groups, overrides }`: the v3 contact entries plus each
contact's hidden, blocked, favourite, archived, ignored and
relationship state (transport, proximity, trust metrics, reciprocity),
the groups, and the per-contact field overrides. A reader opens
version 8 only (D4) and refuses any other version byte, 7, 6 and 3
included, before the password hash
(`the_recorded_version_6_file_is_refused_before_the_password_hash`).
The file is at most 32 MiB and decompresses to at most 64 MiB; the
whole snapshot is validated (names, field counts, avatar bytes and
dimensions, unique ids) before any write, and the restore is one
transaction on a fresh installation only
(`full_backup_validation_rejects_invalid_state_before_mutation`).

**D4. Full backup, version 8** (what `Vauchi::export_full_backup`
writes today; ADR-080 point 7). Two payloads of one size behind a
clear, authenticated header, as version 7 wrote them:

```text
header  = 0x08 || file_id(16) || salt_0(16) || salt_1(16)
file    = header || P_0 || P_1, with |P_0| = |P_1|
P_i     = AEAD_0x03(K_i, frame_i; AD = header)
K_i     = HKDF-expand(HKDF-extract(none, Argon2id(password_i, salt_i)), "vauchi-backup-v7-payload", 32)
frame_i = u32_be(len(z_i)) || z_i || zero bytes to the bucket
z_i     = zlib(JSON snapshot)
bucket  = 4096, 8192, ... doubling; past the last power of two that
          fits twice in the 32 MiB file: (32 MiB - 49) / 2 - 41
```

The snapshot is D3's with `version: 8`, its identity section naming
the device by `device_number`, D1's 16-byte `n` as 32 lower-case hex
digits, in place of `device_index`; another shape is refused
(`a_number_field_of_another_shape_is_refused`). Exported from the real
profile of an install with an app password, it also carries `duress`:
the mask profile's rows re-encrypted under a fresh transfer key with
that key, the app password's hash and salt, and the duress PIN's when
one is set. The duress credential marks `password_branch: true` when
it was set up under the password branch, where the app password and
the duress credential both pass D1's rule because the device has no
biometric unlock (ADR-032, amended 2026-11-10); the field is written
only then, so a biometric-branch section is the same as before it
existed, and a reader from before it refuses a password-branch one. A
restore saves the credentials with their branch and re-encrypts the
mask under the new device's mask key, so it locks as before and the
duress PIN opens the same mask
(`a_restored_install_opens_the_old_decoys_under_the_old_mask_with_the_duress_pin`,
`a_restore_keeps_the_password_branch`).
The real payload also carries `device_registry`, the registry the
install signed with, naming each device's signing key; a decoy payload
and older files have none, and a reader from before it refuses a file
that has one. A restore registers the install as a **new device** of the
identity, never as the backed-up one: signing as that device with a
fresh key would make every contact that pinned it refuse its card deltas
for good (vauchi/private#1247). It takes a device index at random in the
upper half of the `u32` range, clear of the indexes linking hands out
from 0 and of any device the registry lists, adds that device with its
new signing key, and raises the registry version to at least the
restore time in seconds, to avoid reusing the backup's old version.
Contacts still apply their registry freshness checks. The backed-up devices stay
active; at the device limit the backed-up device gives its place to the
new one. Without a registry in the file, the new device is the only one
listed. The next sync pushes the registry to every contact
(`restored_install_card_delta_tests.rs`).
Such a file holds two identities, the real one and the mask's. On the
real profile with a duress PIN, `export_full_backup_with_decoy` fills
the other payload under a decoy backup password: the mask profile under
the mask identity, locked with the duress PIN and with no duress of its
own. The export refuses a backup or decoy password that unlocks the
install or repeats the other, with one error
(`a_backup_password_that_unlocks_the_install_is_refused`). The real
payload takes a random slot. Without a decoy password, the other payload is a zero
frame under a random key. Both payloads are padded to the bucket of the
larger, and every export draws a fresh file id, salts and nonces. A
reader derives both `K_i` before trying either, so a restore takes the
same time whichever payload opens or neither, and every failure,
including a payload taken from another file, is `DecryptionFailed`
(`payloads_from_another_file_do_not_open_under_this_header`). A
reader cannot check the payload it does not open. A version 7 file is
refused before the password hash
(`the_recorded_version_7_file_is_refused_before_the_password_hash`);
limits and validation are D3's.

**D5. Guardian backup, version 9** (`export_guardian_backup`). The v3
`FullBackupEnvelope` of D2 (with `version: 9` and D4's `device_number`
in its identity section), not the version 8 snapshot,
encrypted under a random 32-byte backup key `B`, which is
split among guardians by Shamir's secret sharing (`key_shard.rs`, see
[Social Recovery](social-recovery.md)):

```text
prefix = 0x09 || threshold(1) || count(1) || ceremony_id(16) || salt(16)
conf   = HMAC-SHA256(HKDF(salt, B, "vauchi-backup-v5-key-confirmation-key"),
                     "vauchi-backup-v5-key-confirmation" || prefix)[0..16]
header = prefix || conf
file   = header || AEAD_0x03(HKDF(salt, B, "vauchi-backup-v5-guardian"), zlib(JSON); AD = header)
```

`conf` lets a holder check a reconstructed key against the file before
decrypting (`guardian_backup_key_matches`, constant time). The key
labels keep their `v5` names; a file of version 5 is refused
(`a_guardian_backup_of_version_5_is_refused`).

**D6. What the app offers.** The backup wizard's default level is
*Full*; *Identity only* (version 4) is the opt-in
(`vauchi-app/src/ui/backup_recovery/`; ADR-058 amendment 2026-10-28,
Option D). Both exports run the password strength check of D1:
`export_full_backup` has run it since `5101a890c`
(vauchi/private#891), so the file that holds every contact's shared
key is held to the same password as the identity-only one.

### Failure cases

- Wrong password: the AEAD fails, `DecryptionFailed`; no partial
  plaintext is ever produced (`full_backup_api_wrong_password`,
  `test_v2_wrong_password`).
- Wrong version byte, file over 32 MiB, plaintext not zlib or over
  64 MiB, invalid state: refused before any write.
- Import onto an installation that already has an identity:
  `AlreadyInitialized`.

### Security considerations

- **A backup without its password reveals nothing** beyond its version
  byte, salts, file id and length (for version 8, the bucket), claim
  [S13](../claims.md):
  `v2_backup_encrypts_the_seed_and_leaks_no_key_material`,
  `test_v2_wrong_password`,
  `backup_debug_output_carries_no_secrets_or_contact_data`, vectors
  entry `backup_v8`. The version 8 header, file id included, is
  authenticated: a payload opens under its own header only, and a file
  with a changed header byte is refused
  (`backup_v8_vector_opens_its_real_payload_under_its_header_only`,
  `full_backup_validation_authenticates_header_and_ciphertext`), and
  the version 8 vector is imported through `import_full_backup` with
  the production Argon2id parameters and refused under a wrong password
  (`backup_v8_vector_imports_with_production_argon2id_and_refuses_a_wrong_password`).
- A full backup contains every contact's shared key and card. Its
  strength against guessing is the password through Argon2id (B3),
  held to the strength check of D1 like the identity-only export (D6).
- The backup is the seed: see A's note on clones.

### Vectors

`identity` (A2, A3 for index 0) and `backup_v8` (D4's header, the
slot the password opens, its base key and payload key, and a complete
file) in [Test Vectors](../vectors.md). `backup` (D2's key derivation
and a complete v3 file), `backup_v6` (D3's header, base key, final key
and a complete file) and `backup_v7` (D4's layout under version 7) stay
as recorded inputs a reader must refuse before the password hash. The
guardian backup's derivation is not in the vectors yet.

---

## E. Device link

### Message flow

```text
Existing device (host)                                   New device (joiner)
  | QR = "WBDL" || 0x02 || id || lk(32) || t(8) || sig_id
  |---------------------------------- (camera) ------------------------>|
  |                                              verify sig; refuse if t + 300 < now
  |<--- Enc(lk, 0x02 || name_len || name || nonce(32) || dk(32) || t_req) --|  via the rendezvous (E1)
  | code = f(lk, nonce, dk)                        code = f(lk, nonce, dk)
  | user compares the two codes, confirms on the host
  |---- Enc(lk, 0x02 || seed || display name || n(16) || registry || sync JSON) ->|
  |                                              pk(seed) == id ? adopt : refuse
```

`lk` is the link key, `t` the QR timestamp, `sig_id` the identity's
signature over `0x02 || id || lk || t`, `dk` the new device's signing
key (E2) and `n` its device number (E4).

### Normative operations

Source: `vauchi-core/src/exchange/device_link/` (`qr.rs`, `request.rs`,
`types.rs`, `initiator.rs`, `responder.rs`, `response.rs`,
`refusal.rs`, `invitation.rs`), `api/vauchi/identity.rs`;
`vauchi-app/src/orchestrator/device_link_*`.

**E1. Link QR** (`DeviceLinkQR::generate`). 141 bytes, standard
base64: magic `WBDL`, version 2, the identity key, a fresh random
32-byte link key, the timestamp, and the identity's signature over the
four fields after the magic. A parser MUST verify the signature and
refuse any other version (`a_version_1_link_qr_is_refused_as_another_version`)
and any other length (`trailing_bytes_after_a_device_link_qr_are_refused`);
the QR expires 300 s after its timestamp
(`LINK_QR_EXPIRY_SECONDS`, ADR-035), checked with a checked addition.
The host's screen shows the payload inside a join invitation URL
(`DeviceLinkJoinInvitation::to_url`, `invitation.rs`), and the same URL
can travel off camera:
`vauchi://device-link?qr=<qr>&code=<code>`, then `&relay=<url>` and
`&local=<host:port>` when present, each value the unpadded URL-safe
base64 of its text. `qr` is the payload's standard base64 string above
and `code` the rendezvous code the host's offer obtained. `local` names
a rendezvous the host runs itself, which the joiner then uses instead
of a relay (ADR-070). Without `local` the joiner uses its configured
relay, and it refuses an invitation that names a relay in `relay`: the
URL carries no OHTTP endpoint, key or pins for it. Off camera the
trust argument rests on whatever channel carried the URL.

**E2. Request** (`DeviceLinkRequest`). `0x02 || name_len LE u32 ||
name || nonce(32) || dk(32) || timestamp LE u64`, encrypted with tag
`0x02` under the link key, where `dk` is the public half of the signing
key the new device generated for itself (ADR-079). Another version, and
a request cut short or followed by more bytes, are refused
(`a_link_request_of_another_version_is_refused`,
`a_link_request_cut_short_or_followed_by_more_bytes_is_refused`).
The host MUST refuse an empty name and a name an active
device already has (`SelfLinkingNotAllowed`, a name-based stand-in for
a device-id check the request does not carry). It MUST also refuse, as
`DeviceKeyRefused`, a `dk` that does not decode to an Ed25519 point, is
not that point's canonical encoding or has small order, that equals the
identity key, or that the registry already names for a device, revoked
ones included.

**E3. Confirmation code** (`derive_confirmation_code`).

```text
code = u32_be(HMAC-SHA256(HKDF(lk, "vauchi-device-link-confirm-code-v1"), nonce || dk)[0..4])
       mod 1_000_000, shown as "ddd-ddd"
```

`dk` is the request's device key (E2), so the code covers the key the
host will register. Both devices show the code. The host's
`DeviceLinkConfirmation` also carries the identity fingerprint, but the
app's link screens show it on neither device. The host MUST NOT release the seed without a proximity proof: today the
proof is `ManualConfirmation { confirmation_code_mac, confirmed_at }`
with `confirmation_code_mac = HMAC-SHA256(HKDF(lk,
"vauchi-device-link-confirm-mac-v1"), code)`, `code` as its ASCII text
"ddd-ddd", and at most 60 s
old (`validate_proximity_proof`, constant-time compare;
`ProximityExpired`, `ProximityNotVerified`). The age is
`now.saturating_sub(confirmed_at)`, so a `confirmed_at` in the future
counts as zero seconds old and passes, a defect, vauchi/private#949.

**E4. Response** (`DeviceLinkResponse`). `0x02 || seed(32) ||
name_len LE u32 || name || n(16) || registry_len LE u32 || registry ||
sync_len LE u32 || sync`: the master seed, display name, the device
number the host assigned, the updated signed registry and a JSON sync
payload, encrypted under the link key. `n` holds the number as D1's
does, 4 little-endian bytes then 12 zero bytes
(`a_link_response_carries_its_version_then_the_number_in_16_bytes`);
any other `n` is refused as `UnsupportedDeviceNumber`
(`a_link_response_whose_number_needs_more_than_32_bits_is_refused`),
and so are another version and a response cut short or followed by
more bytes (`a_link_response_of_another_version_is_refused`,
`a_link_response_cut_short_or_followed_by_more_bytes_is_refused`). The payload (`sync/device_sync/payload.rs`, Core `93940f348`) carries
the contacts (active and archived, with their `archived_at` flag;
soft-deleted contacts stay out) with their shared keys and visibility
rules, the per-contact visibility overrides
(`contact_visibility_overrides`), the imported contacts, the own card,
tags, groups, places, exchange locations (non-deleted contacts only),
the contacts' device registries and activations, the owner's notes on
the contacts it carries (`personal_notes`, contact id to text, and
`field_notes`, contact id to field id to text, each note its text alone
with no timestamp), and `conflict_stamps`: every conflict stamp the
linking device holds (tombstones included) grouped per contact, each
stamp naming its device in the section's own device table, together
with per-sender receive sequence floors (`received_sequences`, omitted
when empty). For a recovered identity whose contacts still wait for
their rekey (Social Recovery C) it also carries `recovery_rekey`: the
waiting contacts, the X25519 secret of each offer already made, and the
identity's sealed recovery proof, never the old identity's seed. The
host reads the snapshot in one SQLite read transaction and refuses
text over its limit (personal note, field note, tag name, place name),
naming the item, before confirming; the tablet's store check stays as
the second line (`TextTooLong`, rolling back the apply). Applied over
earlier state, a payload with `conflict_stamps` replaces what it
carries (deleting local contacts, notes, tags, groups, places,
locations, visibility overrides, peer registries, pins, activations,
and pending rekeys absent from the snapshot); a payload without
`conflict_stamps`, from an older build, deletes nothing, and one
without the two note maps sets no notes. The payload carries no
ratchet states. A refusal (`Declined`, `ConfirmationTimedOut`,
`DeviceNameTaken`, `Cancelled`) travels on the same return channel
under a separate key `HKDF(lk, "vauchi-device-link-refusal-v1")`, so
it can never decrypt as a response.

**E5. Adoption** (`DeviceLinkResponder::process_response`,
`adopt_device_link_response`, Core `93940f348`). The joiner MUST refuse
a seed whose Ed25519 key is not the QR's identity key
(`IdentityMismatch`, vauchi/private#789): anyone with a copy of the QR
holds the link key and could otherwise hand it a seed of their
choosing. It MUST refuse to adopt when it already has an identity. It
then applies the sync payload and saves the identity derived with the
given index, its device key, and the registry in **one transaction**
(the payload apply runs in a savepoint inside adoption's write
transaction), so a payload that fails to parse or apply, or a crash or
failed save between apply and identity save, leaves nothing adopted and
the same response adopts whole on retry. Before adopting,
`process_response` refuses a registry whose signature does not verify
under the seed's identity key, and one that does not name this device
as active with the signing key it generated (E2), as
`DeviceKeyRefused`; `adopt_device_link_response` does not verify the
registry again.

**E6. Version 3** (proposed, not built; vauchi/private#1098, SC-77). A
link that sends no seed: the joiner becomes an ordinary device (A7). It
replaces version 2 in the QR, the request and the response; a version 2
QR, request or response is refused as another version, and nothing is
read after the version byte. Today's response is the control response
of Core `e4d4fdf6a` (`DeviceLinkControlResponse`, `channel.rs`): E4's
fields and a snapshot manifest, with the snapshot pulled in encrypted
parts afterwards. Version 3 changes only what is written below; the
QR's lifetime, the rendezvous, the refusal channel, the control and
part keys and the snapshot's parts and digest stay as in version 2.

*QR.* `"WBDL" || 0x03 || id(32) || lk(32) || t(8) || sig_id(64)`,
141 bytes, `sig_id` over `0x03 || id || lk || t`.

*Request*, encrypted under the link key as E2:

```text
0x03 || name_len LE u32 || name || nonce(32) || device_id(32)
     || ek(32) || dk(32) || timestamp LE u64
```

`device_id`, `ek` and `dk` are the joiner's own device id,
X25519 device exchange key and Ed25519 device signing key, all made at
random on the joiner (A7). The host MUST refuse the request, register
nothing and send nothing back, for any reason E2 gives, and when
`device_id` is all zero bytes or is one the registry already names,
revoked devices included, or when `ek` has small order (its
X25519 result with any key is all zero) or is one the registry already
names (provisional).

*Confirmation code.* It covers every key the host will register:

```text
code = u32_be(HMAC-SHA256(HKDF(lk, "vauchi-device-link-confirm-code-v2"),
                          nonce || device_id || ek || dk)[0..4])
       mod 1_000_000, shown as "ddd-ddd"
```

so that the code depends on the device id and exchange key as well as
the nonce and signing key (provisional). It binds them only as far as a
six-digit comparison can: a request that changes any of them shows a
matching code by chance once in a million, and someone holding the link
key can search about a million requests for one that matches, as for
version 2 (security considerations). The
proximity proof is E3's. The host MUST NOT register the joiner without
it.

*Control response*, encrypted as in version 2:

```text
0x03 || id(32) || name_len LE u32 || name
     || registry_len LE u32 || registry || broadcast_len LE u32 || broadcast
     || chain_len LE u32 || chain
     || part_count LE u16 || snapshot_len LE u32 || compressed_len LE u32
     || snapshot_sha256(32) || picture_count LE u32 || channel_key(32)
     || code_len LE u32 || code || [completion_len LE u32 || completion]
```

`id` is the identity's public key, in the place where version 2 sends
the seed, and there is no device number: the joiner's device id is its
own. `registry` is the signed registry (A4) and `broadcast` the root's
broadcast of version 4 (A4b) that names the joiner, each JSON of at
most 8192 bytes. The two travel as separate fields, so each keeps its
own bound (provisional; the design asks for the size to be measured).
`chain` is the identity's chain of moves (Social Recovery D6), at most
4,096 bytes, empty for an identity that never moved, so that the joiner
carries it in its Hover payloads (In-Person Exchange E12). The
manifest's fields and bounds are version 2's, the completion code
optional as there.

*Adoption.* The joiner MUST check, in this order, and at the first
failure adopt nothing and keep no identity:

1. version 3, the exact layout, the manifest's bounds, each JSON within
   8192 bytes, and a chain within 4,096 bytes;
2. `id` is the QR's identity key (`IdentityMismatch`);
3. the registry's signature verifies under `id`, and the registry names
   this device as active and not pending, with the `device_id`,
   `ek` and `dk` it sent;
4. the broadcast passes A4b's checks under `id`, has the registry's
   version, and names this device as active with the same keys;
5. the chain passes phase one of Social Recovery D7, with `id` and the
   broadcast's commitment;
6. it has no identity yet.

It then saves, in **one transaction** as E5 does, the ordinary identity
(the identity key, its own keys, a storage master key and a notice
group secret made now, A7), the registry, the broadcast, the chain,
and the snapshot once its parts and digest check. A contact the snapshot lists
under a retired key is not created (Social Recovery D11). The host
saves the registry naming the joiner and the new broadcast before it
sends the response, as in version 2.

### State machine

Host (`DeviceLinkInitiatorMachine`): `Preparing` → `AwaitingClaim` →
`AwaitingConfirmation` (60 s for the user) → `Finalizing` →
`Completed`; `Failed` on expiry or refusal, `Cancelled` by the user.
Joiner (`DeviceLinkResponderMachine`, built from the scanned
invitation): `Scanning` → `AwaitingResponse` → `Completed`, `Failed`,
`Cancelled`; the Quint model below adds an idle state before the scan.
The relay slots live 300 s. The Quint model
`device_link_machines.qnt` checks `joiner_seed_implies_registered`,
`no_device_registered_for_a_failed_joiner`,
`adopted_joiner_never_revoked_by_own_refusal` and
`crash_converges_to_same_list` on a reliable relay and (`lossy_relay`)
on a lossy relay with cancellations and crashes on either side. There a
response lost after the host confirmed leaves a device that never
received its seed, because the registry is saved before the response is
known delivered; that device stays pending, and only the joiner's
verified signed acknowledgement or its first authenticated own-device
notice makes it active. The control (`before_808`), without the host's expiry check at
finalize and without the signed acknowledgement, must make a failed
joiner's device active.

### Failure cases

- Expired or unsigned QR, wrong version: refused at scan.
- Taken device name: refused at the host, `DeviceNameTaken` sent back.
- Empty device name or unusable device key (E2): the host's link fails
  and nothing is sent back, so the joiner waits until the QR expires.
- Proof missing, stale or wrong: the seed is not released.
- Seed of another identity: `IdentityMismatch`, nothing adopted.
- Registry not signed under the identity key, or not naming this
  device as active with its key: `DeviceKeyRefused`, nothing adopted.
- Response lost: the host has registered a device that holds no seed;
  the owner revokes it (A4).
- Version 3 (E6, proposed): a version 2 QR, request or response is
  refused as another version. A request whose device id or exchange key
  is unusable or already registered registers nothing and sends nothing
  back. An identity key that is not the QR's, a registry or broadcast
  that does not verify under it or does not name this device with the
  keys it sent, or a chain that fails phase one of Social Recovery D7:
  nothing adopted.
- On an ordinary device (A7, proposed), a root-only act is refused with
  the error that it is not a root, and nothing changes.

### Security considerations

- **The seed stays secret unless a link QR was photographed**, and
  each side agrees with the other, claim [S15](../claims.md):
  `seed_secrecy`, `initiator_agreement`, `joiner_agreement`,
  `photographed_qr_alone_keeps_the_seed` in `device_link.spthy`, and
  the attack lemmas `qr_leak_exposes_seed` and
  `qr_leak_lets_attacker_choose_joiner_identity` (the second is what
  E5's check closes in code; the model predates it).
- **A photographed QR** gives the link key. Against an honest relay
  the code stops the attacker's own request: the user's new device
  shows a different code. Against a relay the attacker reads, the
  attacker decrypts the seed while both devices see matching codes.
  The six-digit code is a comparison aid; an attacker who holds the
  link key can find a nonce with the same code in about a million
  HMACs.
- The seed in E4 is the whole identity (A). A compromised new device
  can derive every device's keys.
- Under version 3 (E6, proposed) no seed travels. A photographed QR,
  together with access to the relay, still opens the control response
  and with its channel key the snapshot, which carries every contact's
  shared key; it no longer gives the identity. A device the attacker
  gets registered is an ordinary device: it cannot link, revoke or sign
  a registry (A7), and the owner revokes it. Until then, and with no
  expiry on a broadcast, it can meet new contacts (A, security
  considerations).

### Vectors

None yet. Candidates: a link QR with its signature, the confirmation
code and proof MAC for one link key, nonce and device key.

---

## F. Duress

Source: `vauchi-core/src/api/app_password.rs`,
`api/vauchi/security.rs`, `api/vauchi/duress_concealment.rs`,
`api/vauchi/duress_cover.rs`, `api/vauchi/contacts.rs`,
`sync/device_sync.rs`, `emergency.rs`.

**F1. Two credentials.** The app password and the optional duress PIN
are each stored as `Argon2id(credential, salt16)` (B3 parameters) with
their own salt. The duress PIN MUST be exactly 6 ASCII digits and MUST
NOT equal the password. `AppPasswordConfig::verify` MUST hash the
input against both salts every time and compare both in constant time;
the password wins when both match. After a platform biometric, Core
answers in no less than a fixed minimum time whether a PIN prompt is
needed, so the presence of a duress PIN does not show in the unlock
animation. Nor does it show to someone who images the storage without
the SMK. Every identity with an app password MUST carry a duress salt
and a duress seal, `Enc_SEK(flags || hash)`
(`storage/stores/identity.rs`): with no PIN set, a random salt and a
random hash with the flags 0, written with the app password and again
when the PIN is disabled. The plain `duress_enabled` column MUST stay
0. The flags say whether a PIN is set and whether a duress session has
taken the own-card copy over (F2). Since a duress hash always exists,
`verify` always runs both Argon2id hashes. The SQLite file is not
itself encrypted, so what remains readable is each row's shape, and
the identity row and the own-card copy have the same shape with or
without a PIN. Decoy contacts and the duress session's groups, tags
and places MUST NOT have rows of their own in the file: they live in
one `duress_content` row every database has (`storage/duress_content.rs`),
`Enc_SEK(len || rows || padding)` padded to 4 KB and then to the next
doubling, sealed empty when there are none. What remains readable is
that size bucket. Guessing
the PIN needs the SMK; with it, the seal says whether a PIN is set, and
a six-digit PIN under Argon2id is about a million guesses offline. The duress PIN defends against a coercer who watches the
unlock, not one who extracts the database and the keychain, and the
second already holds the data (the limit F3's model states).

**F2. What a duress unlock shows.** `auth_mode` becomes `Duress`.
Contact listing and lookup answer only decoy contacts, built from the
decoy store with a display-only fake key `SHA-256(id)` and a random
shared key. The own card shown is a session copy seeded from the real
card; edits touch the copy. Every identity with an app password has the
copy, made from the real card with the password and again when the PIN
is disabled, so its row does not say whether a PIN exists. The duress
and decoy settings screens
answer from a session stand-in that starts as "not set up" and accepts
whatever is entered, so the coercer can neither see nor change the
real configuration; the stand-in is dropped at the next unlock. The
real card, contacts and keys are untouched.

**F3. Cover traffic.** An own-card edit under duress MUST NOT reach a
contact and its absence MUST NOT show either. For every contact the
real path would reach, the next sync queues a cover payload of the
length that contact's delta would have had, through the same ratchet
session (`queue_cover_for_contact`); the receiver opens it as nothing
(`ReceiveOutcome::Cover`). Items journaled for the owner's other
devices are replaced by cover items of the same serialized length and
timestamp (`SyncItem::cover_of`). The pending counters and the wire
look like a normal edit.

### Security considerations

- **A duress unlock shows a decoy and sends nothing that reveals it**,
  claim [S14](../claims.md), partial. Tests
  `applying_a_cover_item_changes_nothing` and
  `a_cover_item_has_the_length_and_timestamp_of_the_item_it_stands_for`
  in `duress_cover_device_sync_tests.rs`;
  `bob_opens_a_duress_cover_as_nothing_and_a_real_edit_as_the_edit`
  and the property tests in `duress_cover_tests.rs`. The Tamarin file
  `duress_cover.spthy` is a diff model: a normal unlock sending the
  coercer's edit and a duress unlock sending cover are observationally
  equivalent to a coercer who watches network and relay, and the
  equivalence is falsified when the coercer also extracts the ratchet
  keys from the device, which is the design's limit. The model states
  no named lemma beyond executability.
- The model abstracts sizes and timing; the code pads cover to the
  delta's length and sends it on the same sync, which is what the
  equivalence assumes.
- A coercer who already knows a contact's card can ask to see it; the
  decoy list does not contain it. What duress protects is the
  contact list and the keys, not the fact that the app exists.

---

## G. Cards, visibility and trust

Source: `vauchi-core/src/card/`, `visibility.rs`,
`api/vauchi/visibility.rs`, `sync/delta.rs`, `contact/trust.rs`,
`contact/trust_metrics.rs`, `contact/mod.rs`.

**G1. Card** (`ContactCard`). `{ schema_version: 1, id, display_name,
fields, avatar?, bio?, field_visibility }`, serialized as JSON; there
is no canonical byte encoding, and what is signed on the wire is the
delta of the sync chapter, not the card. Limits refused on input:
display name 1 to 100 characters after text normalisation; bio 160
characters; 200 fields; a field's value 1 000 bytes; the whole card
65 536 bytes of JSON. Limits enforced by truncation, not refusal: a
field's label to 64 characters and its note to 500. The avatar is any
common image. Current Core `main` `e2e670675` normalises it to WebP of
at most 32 768 bytes and 512 px. The accepted release target is lossy
WebP of at most 8 KiB (8 192 bytes), normally 192 px, under ADR-042's
2026-10-25 amendment; implementation remains open in vauchi/private#806.
The amended limit is not yet enforced by the code described here.
A field has a type (`Phone`, `Email`, `Social`,
`Address`, `Website`, `Birthday`, `Custom`) with per-type validation
(`field.rs`, `uri.rs`).

**G2. Visibility.** A field's rule is `Everyone`, `Contacts(set)` or
`Nobody`; a field with no rule is **hidden** on the own card and on
the wire (`ContactCard::is_field_shown`,
`get_effective_field_visibility`), even though the rule type's
fallback value is `Everyone`. What a contact receives is decided per
field, in this order: a per-contact override; a grant from a group
the contact is in; a field assigned to any group is hidden from every
contact without a grant; otherwise the contact's stored legacy rules
must allow the field (`can_see`; an imported contact has none, so it
gets nothing here), and then the own-card toggle decides, visible
only on an explicit `Everyone` (`api/vauchi/visibility.rs`). The
display name is always sent. The
default-open filter `CardDelta::filter_for_contact` MUST NOT drive
outbound propagation (ADR-054 G4); `filter_with` and the effective
visibility do. New fields default to hidden
(`no_groups_mode_defaults_hidden_until_toggled`).

**G3. Trust level** (`Contact::trust_level`). Derived, never set:

```text
Cautious  if the contact's identity was recovered (until the fingerprint is re-verified)
Verified  if the owner marked the fingerprint verified out of band
Remote    if the contact was exchanged over a link
High      if the transport proximity is Physical (USB) or ContactRange (NFC),
          or the exchange's proximity confidence is High
Standard  otherwise
```

A contact stored before trust metrics existed is High only when its
proximity confidence is High and it was exchanged over NFC or BLE
(`contact/mod.rs`). An imported contact is always Standard.

Remote ranks below Standard but is evaluated before High, so a proximity
claim on a link contact cannot raise it. Only a fingerprint comparison does,
to Verified. A Remote contact cannot be marked for recovery. The level is
derived and not stored, and device sync carries the transport (E), so every
device shows the same level.

`mark_fingerprint_verified` sets `Verified` and clears the recovered
flag. A move checked against the contact's commitment (Social Recovery
D7, ADR-034 amendment) keeps the level and does not set the recovered
flag; a moved identity confirmed in person without a commitment (D8)
keeps today's rule. The metrics behind the decision (transport, confidence, the
transport's proximity class, timestamp) are stored with the contact so
the level is auditable.

### Security considerations

- **Trust follows how you exchanged and cannot be edited**, claim
  [S10](../claims.md): `the_trust_shown_follows_the_exchange_and_cannot_be_tapped`
  in `vauchi-app/tests/it/contact_trust_tests.rs`. No command sets a
  level; the shell shows what Core derived.
- Visibility is enforced at the sender: a contact never receives a
  field it was not granted, so a revoked grant stops future updates
  but does not recall what was sent.
- The two defaults in G2 are a sharp edge for anyone reading the code:
  the rule type says `Everyone`, the product says hidden. The outbound
  path takes the second.

---

## Sources

- `vauchi-core/src/identity/mod.rs`, `identity/device.rs`,
  `identity/password.rs`; `crypto/signing.rs`, `crypto/hkdf.rs`,
  `crypto/password_kdf.rs`, `crypto/encryption.rs`,
  `crypto/padding.rs`, `crypto/shredding.rs`, `crypto/cek.rs`
- `vauchi-core/src/storage/key_check.rs`, `storage/stores/contact_row.rs`,
  `storage/stores/ratchet.rs`, `storage/stores/identity.rs`;
  `api/vauchi/storage_keys.rs`, `api/shred/storage.rs`,
  `api/shred/manager.rs`; `sync/device_sync/payload.rs`
- `vauchi-core/src/backup/full_backup.rs`, `backup/snapshot/codec.rs`,
  `backup/snapshot/mod.rs`, `backup/contact_backup.rs`,
  `backup/key_shard.rs`; `api/vauchi/full_backup.rs`;
  `vauchi-app/src/ui/backup_recovery/`
- `vauchi-core/src/exchange/device_link/*`, `api/vauchi/identity.rs`;
  `vauchi-app/verification/device_link_machines.qnt`
- `vauchi-core/src/api/app_password.rs`, `api/vauchi/security.rs`,
  `api/vauchi/duress_concealment.rs`, `api/vauchi/duress_policy.rs`,
  `api/vauchi/duress_cover.rs`,
  `sync/device_sync.rs`
- `vauchi-core/src/card/mod.rs`, `card/field.rs`, `visibility.rs`,
  `api/vauchi/visibility.rs`, `sync/delta.rs`, `contact/trust.rs`,
  `contact/trust_metrics.rs`
- `vauchi-core/verification/device_link.spthy`, `duress_cover.spthy`
- ADR-007 (domain separation), ADR-033 (SMK), ADR-035 (link QR
  expiry), ADR-042 (avatars), ADR-054 (visibility), ADR-058 (backups),
  ADR-032 (duress)
