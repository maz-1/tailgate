#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C"
{
#endif

    struct wireguard_device;
    struct wireguard_peer;
    struct tg_wg_kem_pending;

    enum
    {
        TG_WG_HYBRID_INIT_SIZE = 1348,
        TG_WG_HYBRID_RESP_SIZE = 1196
    };

    /* An initiation owns one ephemeral KEM decapsulation key; release it on
     * completion, replacement, timeout or shutdown. All access is serialized. */
    void tg_wg_hybrid_free(struct tg_wg_kem_pending* pending);
    struct tg_wg_kem_pending* tg_wg_hybrid_initiate(struct wireguard_device* device,
                                                    struct wireguard_peer* peer,
                                                    bool retry,
                                                    uint8_t* out,
                                                    size_t out_len);

    /* Read-only identity lookup (classic and hybrid). This is NOT an authenticated
     * session: only the full consume operation authenticates the static DH and
     * timestamp. Check peer identity and configured mode before processing. */
    struct wireguard_peer*
    tg_wg_lookup_initiator(struct wireguard_device* device, const uint8_t* packet, size_t len);

    /* Resolve an exact peer, accept an initiation, and construct a response in one
     * transaction. Input and output packets must not overlap. MAC1 is validated;
     * the caller performs any required MAC2/cookie checks first, then calls
     * wireguard_start_session(peer, false) on success. */
    bool tg_wg_hybrid_respond(struct wireguard_device* device,
                              struct wireguard_peer* expected,
                              const uint8_t* init,
                              size_t init_len,
                              uint8_t* out,
                              size_t out_len);

    /* On success the caller invokes wireguard_start_session(peer, true). A failed
     * inbound message never consumes or replaces an in-flight handshake. */
    bool tg_wg_hybrid_finish(struct wireguard_device* device,
                             struct wireguard_peer* peer,
                             const struct tg_wg_kem_pending* pending,
                             const uint8_t* resp,
                             size_t len);

#ifdef __cplusplus
}
#endif