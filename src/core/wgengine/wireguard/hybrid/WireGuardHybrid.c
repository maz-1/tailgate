/* Tailscale WireGuard hybrid Noise pattern, wire-compatible with
 * tailscale/wireguard-go a8c4fbf26d6c (device/noise-protocol.go).
 * Build the pinned wireguard-lwip source in this translation unit: we reuse
 * its Noise KDF, cookies, identity and keypair lifecycle without an ABI fork.
 */
#include "WireGuardHybrid.h"
#include <wireguard.c>

#include <sodium/crypto_aead_chacha20poly1305.h>
#include <sodium/crypto_kem_mlkem768.h>
#include <sodium/crypto_scalarmult_curve25519.h>
#include <sodium/utils.h>

#define TG_RETRY (UINT32_C(1) << 31)

enum
{
    TAG = WIREGUARD_AUTHTAG_LEN,
    PK = crypto_kem_mlkem768_PUBLICKEYBYTES,
    CT = crypto_kem_mlkem768_CIPHERTEXTBYTES,
    I_EPHEMERAL = 8,
    I_KEM = I_EPHEMERAL + 32,
    I_STATIC = I_KEM + PK + TAG,
    I_TIMESTAMP = I_STATIC + 32 + TAG,
    R_EPHEMERAL = 12,
    R_KEM = R_EPHEMERAL + 32,
    R_EMPTY = R_KEM + CT + TAG,
    MACS = 2 * WIREGUARD_COOKIE_LEN,
    /* Same per-peer minimum interval as wireguard-go's HandshakeInitationRate. */
    MIN_INIT_INTERVAL_MS = 20
};

_Static_assert(I_TIMESTAMP + WIREGUARD_TAI64N_LEN + TAG + MACS == TG_WG_HYBRID_INIT_SIZE,
               "hybrid initiation layout");
_Static_assert(R_EMPTY + TAG + MACS == TG_WG_HYBRID_RESP_SIZE, "hybrid response layout");
_Static_assert(crypto_kem_mlkem768_SHAREDSECRETBYTES == 32, "ML-KEM-768 secret size");

struct tg_wg_kem_pending
{
    uint8_t decapsulation_key[crypto_kem_mlkem768_SECRETKEYBYTES];
    uint32_t sender;
};

/* The complete tentative Noise state lives off-peer until authenticated. */
struct tg_transcript
{
    struct wireguard_handshake hs;
    uint8_t key[32];
};

static void tg_init_transcript(struct tg_transcript* t, bool hybrid, const uint8_t responder[32])
{
    static const uint8_t name[] = "Noise_IKhfs+psk2_25519+MLKEM768_ChaChaPoly_BLAKE2s";
    if (hybrid)
    {
        wireguard_blake2s(t->hs.chaining_key, 32, NULL, 0, name, sizeof(name) - 1);
        memcpy(t->hs.hash, t->hs.chaining_key, 32);
        wireguard_mix_hash(t->hs.hash, IDENTIFIER, sizeof(IDENTIFIER));
    }
    else
    {
        memcpy(t->hs.chaining_key, construction_hash, 32);
        memcpy(t->hs.hash, identifier_hash, 32);
    }
    wireguard_mix_hash(t->hs.hash, responder, 32);
}

static void tg_ephemeral(struct tg_transcript* t, const uint8_t pub[32])
{
    wireguard_kdf1(t->hs.chaining_key, t->hs.chaining_key, pub, 32);
    wireguard_mix_hash(t->hs.hash, pub, 32);
}

/* KDF2 returns the key for the encrypted KEM fields. KDF1 is used
 * only for the final static/ephemeral DH, after the KEM contribution. */
static bool
tg_dh(struct tg_transcript* t, const uint8_t priv[32], const uint8_t pub[32], bool produce_key)
{
    uint8_t shared[32];
    bool ok = crypto_scalarmult_curve25519(shared, priv, pub) == 0;
    if (ok)
    {
        if (produce_key)
        {
            wireguard_kdf2(t->hs.chaining_key, t->key, t->hs.chaining_key, shared, sizeof(shared));
        }
        else
        {
            wireguard_kdf1(t->hs.chaining_key, t->hs.chaining_key, shared, sizeof(shared));
        }
    }
    sodium_memzero(shared, sizeof(shared));
    return ok;
}

/* WireGuard places the little-endian 64-bit Noise nonce after four zero bytes.
 * IKhfs seals both the KEM key (nonce 0) and static identity (nonce 1) under
 * the same es key. Every other encrypted handshake field uses a fresh key. */
static const uint8_t tg_nonces[2][crypto_aead_chacha20poly1305_ietf_NPUBBYTES] = {{0},
                                                                                  {0, 0, 0, 0, 1}};

static bool
tg_seal(struct tg_transcript* t, uint8_t* dst, const uint8_t* plain, size_t n, unsigned nonce)
{
    if (crypto_aead_chacha20poly1305_ietf_encrypt(
            dst, NULL, plain, n, t->hs.hash, 32, NULL, tg_nonces[nonce], t->key) != 0)
    {
        return false;
    }
    wireguard_mix_hash(t->hs.hash, dst, n + TAG);
    return true;
}

static bool
tg_open(struct tg_transcript* t, uint8_t* dst, const uint8_t* cipher, size_t n, unsigned nonce)
{
    if (crypto_aead_chacha20poly1305_ietf_decrypt(
            dst, NULL, NULL, cipher, n, t->hs.hash, 32, tg_nonces[nonce], t->key) != 0)
    {
        return false;
    }
    wireguard_mix_hash(t->hs.hash, cipher, n);
    return true;
}

static void tg_psk(struct tg_transcript* t, const struct wireguard_peer* peer)
{
    uint8_t tau[32];
    wireguard_kdf3(t->hs.chaining_key, tau, t->key, t->hs.chaining_key, peer->preshared_key, 32);
    wireguard_mix_hash(t->hs.hash, tau, sizeof(tau));
    sodium_memzero(tau, sizeof(tau));
}

/* wireguard-lwip stores sender/receiver indices in their on-wire byte order,
 * not host byte order: its transport and cookie structs copy them verbatim.
 * Treat these random 4-byte tokens as opaque, unlike the LE message type. */
static uint32_t tg_read_index(const uint8_t* source)
{
    uint32_t token;
    memcpy(&token, source, sizeof(token));
    return token;
}

/* Avoid collisions with any in-flight handshake or retained receive key. */
static uint32_t tg_new_index(struct wireguard_device* device)
{
    for (;;)
    {
        uint8_t random[4];
        wireguard_random_bytes(random, sizeof(random));
        uint32_t index = U8TO32_LITTLE(random);
        if (index == 0 || index == UINT32_MAX || peer_lookup_by_receiver(device, index))
        {
            continue;
        }
        bool available = true;
        for (size_t i = 0; i < WIREGUARD_MAX_PEERS; ++i)
        {
            const struct wireguard_handshake* h = &device->peers[i].handshake;
            if (device->peers[i].valid && h->valid && h->local_index == index)
            {
                available = false;
                break;
            }
        }
        if (available)
        {
            return index;
        }
    }
}

static void tg_add_macs(const struct wireguard_peer* peer, uint8_t* packet, size_t len)
{
    uint8_t* mac1 = packet + len - MACS;
    uint8_t* mac2 = mac1 + WIREGUARD_COOKIE_LEN;
    wireguard_mac(mac1, packet, len - MACS, peer->label_mac1_key, 32);
    if (peer->cookie_millis != 0 && !wireguard_expired(peer->cookie_millis, COOKIE_SECRET_MAX_AGE))
    {
        wireguard_mac(mac2, packet, len - WIREGUARD_COOKIE_LEN, peer->cookie, WIREGUARD_COOKIE_LEN);
    }
    else
    {
        memset(mac2, 0, WIREGUARD_COOKIE_LEN);
    }
}

void tg_wg_hybrid_free(struct tg_wg_kem_pending* pending)
{
    if (pending != NULL)
    {
        sodium_memzero(pending, sizeof(*pending));
        free(pending);
    }
}

struct tg_wg_kem_pending* tg_wg_hybrid_initiate(struct wireguard_device* device,
                                                struct wireguard_peer* peer,
                                                bool retry,
                                                uint8_t* out,
                                                size_t out_len)
{
    if (!device || !peer || !out || out_len != TG_WG_HYBRID_INIT_SIZE || !peer->valid ||
        sodium_is_zero(peer->public_key_dh, 32))
    {
        return NULL;
    }

    struct tg_wg_kem_pending* pending = malloc(sizeof(*pending));
    if (!pending)
    {
        return NULL;
    }
    struct tg_transcript t = {0};
    uint8_t timestamp[WIREGUARD_TAI64N_LEN];
    bool ok = false;
    tg_init_transcript(&t, true, peer->public_key);
    wireguard_generate_private_key(t.hs.ephemeral_private);
    if (crypto_scalarmult_curve25519_base(out + I_EPHEMERAL, t.hs.ephemeral_private) != 0)
    {
        goto done;
    }
    tg_ephemeral(&t, out + I_EPHEMERAL);
    if (!tg_dh(&t, t.hs.ephemeral_private, peer->public_key, true) ||
        crypto_kem_mlkem768_keypair(out + I_KEM, pending->decapsulation_key) != 0 ||
        !tg_seal(&t, out + I_KEM, out + I_KEM, PK, 0) ||
        !tg_seal(&t, out + I_STATIC, device->public_key, 32, 1))
    {
        goto done;
    }
    wireguard_kdf2(t.hs.chaining_key, t.key, t.hs.chaining_key, peer->public_key_dh, 32);
    wireguard_tai64n_now(timestamp);
    if (!tg_seal(&t, out + I_TIMESTAMP, timestamp, sizeof(timestamp), 0))
    {
        goto done;
    }
    t.hs.local_index = tg_new_index(device);
    pending->sender = t.hs.local_index;
    U32TO8_LITTLE(out, (MESSAGE_HANDSHAKE_INITIATION | (retry ? TG_RETRY : 0)));
    memcpy(out + 4, &t.hs.local_index, sizeof(t.hs.local_index));
    tg_add_macs(peer, out, out_len);
    t.hs.initiator = true;
    t.hs.valid = true;
    peer->handshake = t.hs;
    ok = true;
done:
    sodium_memzero(&t, sizeof(t));
    sodium_memzero(timestamp, sizeof(timestamp));
    if (!ok)
    {
        tg_wg_hybrid_free(pending);
        return NULL;
    }
    return pending;
}

/* Decode the prefix up through the encrypted identity. For demultiplexing only,
 * the encrypted KEM public key is hashed, not decrypted: authentication of the
 * static field binds these exact bytes into its AD. The responder later opens
 * the entire packet and verifies the authenticated timestamp before committing. */
static struct wireguard_peer* tg_read_identity(struct wireguard_device* device,
                                               const uint8_t* packet,
                                               size_t len,
                                               struct tg_transcript* t,
                                               uint8_t* kem_pk)
{
    if (!device || !packet ||
        (len != sizeof(struct message_handshake_initiation) && len != TG_WG_HYBRID_INIT_SIZE))
    {
        return NULL;
    }
    bool hybrid = len == TG_WG_HYBRID_INIT_SIZE;
    uint32_t type = U8TO32_LITTLE(packet);
    if ((type & ~(hybrid ? TG_RETRY : 0U)) != MESSAGE_HANDSHAKE_INITIATION ||
        !wireguard_check_mac1(device, packet, len - MACS, packet + len - MACS))
    {
        return NULL;
    }
    tg_init_transcript(t, hybrid, device->public_key);
    memcpy(t->hs.remote_ephemeral, packet + I_EPHEMERAL, 32);
    tg_ephemeral(t, t->hs.remote_ephemeral);
    if (!tg_dh(t, device->private_key, t->hs.remote_ephemeral, true))
    {
        return NULL;
    }
    if (hybrid)
    {
        if (kem_pk)
        {
            if (!tg_open(t, kem_pk, packet + I_KEM, PK + TAG, 0))
            {
                return NULL;
            }
        }
        else
        {
            wireguard_mix_hash(t->hs.hash, packet + I_KEM, PK + TAG);
        }
    }
    uint8_t identity[32];
    struct wireguard_peer* peer = NULL;
    if (tg_open(t, identity, packet + (hybrid ? I_STATIC : I_KEM), 32 + TAG, hybrid ? 1 : 0))
    {
        peer = peer_lookup_by_pubkey(device, identity);
    }
    sodium_memzero(identity, sizeof(identity));
    return peer;
}

struct wireguard_peer*
tg_wg_lookup_initiator(struct wireguard_device* device, const uint8_t* packet, size_t len)
{
    struct tg_transcript t = {0};
    struct wireguard_peer* peer = tg_read_identity(device, packet, len, &t, NULL);
    sodium_memzero(&t, sizeof(t));
    return peer;
}

bool tg_wg_hybrid_respond(struct wireguard_device* device,
                          struct wireguard_peer* expected,
                          const uint8_t* init,
                          size_t init_len,
                          uint8_t* out,
                          size_t out_len)
{
    if (!expected || !out || init_len != TG_WG_HYBRID_INIT_SIZE ||
        out_len != TG_WG_HYBRID_RESP_SIZE || sodium_is_zero(expected->public_key_dh, 32))
    {
        return false;
    }

    struct tg_transcript t = {0};
    uint8_t kem_pk[PK], shared[32], timestamp[WIREGUARD_TAI64N_LEN];
    bool ok = false;
    if (tg_read_identity(device, init, init_len, &t, kem_pk) != expected)
    {
        goto done;
    }
    wireguard_kdf2(t.hs.chaining_key, t.key, t.hs.chaining_key, expected->public_key_dh, 32);
    if (!tg_open(&t, timestamp, init + I_TIMESTAMP, sizeof(timestamp) + TAG, 0) ||
        memcmp(timestamp, expected->greatest_timestamp, sizeof(timestamp)) <= 0)
    {
        goto done;
    }
    uint32_t now = wireguard_sys_now();
    if (expected->last_initiation_rx && now - expected->last_initiation_rx <= MIN_INIT_INTERVAL_MS)
    {
        goto done;
    }

    wireguard_generate_private_key(t.hs.ephemeral_private);
    if (crypto_scalarmult_curve25519_base(out + R_EPHEMERAL, t.hs.ephemeral_private) != 0)
    {
        goto done;
    }
    tg_ephemeral(&t, out + R_EPHEMERAL);
    if (!tg_dh(&t, t.hs.ephemeral_private, t.hs.remote_ephemeral, true) ||
        crypto_kem_mlkem768_enc(out + R_KEM, shared, kem_pk) != 0 ||
        !tg_seal(&t, out + R_KEM, out + R_KEM, CT, 0))
    {
        goto done;
    }
    wireguard_kdf1(t.hs.chaining_key, t.hs.chaining_key, shared, sizeof(shared));
    if (!tg_dh(&t, t.hs.ephemeral_private, expected->public_key, false))
    {
        goto done;
    }
    tg_psk(&t, expected);
    if (!tg_seal(&t, out + R_EMPTY, NULL, 0, 0))
    {
        goto done;
    }
    t.hs.remote_index = tg_read_index(init + 4);
    t.hs.local_index = tg_new_index(device);
    U32TO8_LITTLE(out, (MESSAGE_HANDSHAKE_RESPONSE | (U8TO32_LITTLE(init) & TG_RETRY)));
    memcpy(out + 4, &t.hs.local_index, sizeof(t.hs.local_index));
    memcpy(out + 8, &t.hs.remote_index, sizeof(t.hs.remote_index));
    tg_add_macs(expected, out, out_len);
    t.hs.valid = true;
    expected->handshake = t.hs;
    expected->last_initiation_rx = now;
    memcpy(expected->greatest_timestamp, timestamp, sizeof(timestamp));
    ok = true;
done:
    sodium_memzero(kem_pk, sizeof(kem_pk));
    sodium_memzero(shared, sizeof(shared));
    sodium_memzero(timestamp, sizeof(timestamp));
    sodium_memzero(&t, sizeof(t));
    return ok;
}

bool tg_wg_hybrid_finish(struct wireguard_device* device,
                         struct wireguard_peer* peer,
                         const struct tg_wg_kem_pending* pending,
                         const uint8_t* resp,
                         size_t len)
{
    if (!device || !peer || !pending || !resp || len != TG_WG_HYBRID_RESP_SIZE ||
        (U8TO32_LITTLE(resp) & ~TG_RETRY) != MESSAGE_HANDSHAKE_RESPONSE || !peer->handshake.valid ||
        !peer->handshake.initiator || pending->sender != peer->handshake.local_index ||
        tg_read_index(resp + 8) != pending->sender ||
        !wireguard_check_mac1(device, resp, len - MACS, resp + len - MACS))
    {
        return false;
    }

    struct tg_transcript t = {.hs = peer->handshake};
    uint8_t ciphertext[CT], shared[32];
    bool ok = false;
    memcpy(t.hs.remote_ephemeral, resp + R_EPHEMERAL, 32);
    tg_ephemeral(&t, t.hs.remote_ephemeral);
    if (!tg_dh(&t, t.hs.ephemeral_private, t.hs.remote_ephemeral, true) ||
        !tg_open(&t, ciphertext, resp + R_KEM, CT + TAG, 0) ||
        crypto_kem_mlkem768_dec(shared, ciphertext, pending->decapsulation_key) != 0)
    {
        goto done;
    }
    wireguard_kdf1(t.hs.chaining_key, t.hs.chaining_key, shared, sizeof(shared));
    if (!tg_dh(&t, device->private_key, t.hs.remote_ephemeral, false))
    {
        goto done;
    }
    tg_psk(&t, peer);
    if (!tg_open(&t, NULL, resp + R_EMPTY, TAG, 0))
    {
        goto done;
    }
    t.hs.remote_index = tg_read_index(resp + 4);
    peer->handshake = t.hs;
    ok = true;
done:
    sodium_memzero(ciphertext, sizeof(ciphertext));
    sodium_memzero(shared, sizeof(shared));
    sodium_memzero(&t, sizeof(t));
    return ok;
}