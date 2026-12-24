#ifndef SATURN_FFI_H
#define SATURN_FFI_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct SaturnHandle SaturnHandle;

typedef struct SaturnStats {
    uint64_t bytes_up;
    uint64_t bytes_down;
    uint32_t active_streams;
    uint64_t rtt_ms;
    int32_t state;
    uint8_t transport; /* 0 = none, 1 = quic, 2 = tcp */
} SaturnStats;

typedef void (*SaturnStateCallback)(void *ctx, int32_t state, const char *detail);
typedef void (*SaturnLogCallback)(void *ctx, int32_t level, const char *message);
typedef bool (*SaturnProtectSocketCallback)(void *ctx, int32_t fd);
typedef void (*SaturnPacketOutCallback)(void *ctx, const uint8_t *data, size_t len);

typedef struct SaturnCallbacks {
    void *ctx;
    SaturnStateCallback on_state;
    SaturnLogCallback on_log;
    SaturnProtectSocketCallback protect_socket;
    SaturnPacketOutCallback on_packet_out;
} SaturnCallbacks;

/* State codes */
enum {
    SATURN_STATE_DISCONNECTED = 0,
    SATURN_STATE_CONNECTING = 1,
    SATURN_STATE_CONNECTED = 2,
    SATURN_STATE_RECONNECTING = 3,
    SATURN_STATE_FAILED = 4
};

const char *saturn_version(void);
void saturn_free_string(char *ptr);

/* Returns JSON: {"private_key":"<64-hex>","public_key":"<64-hex>"} */
char *saturn_generate_keypair(void);
/* Returns 64-hex public key or NULL on error */
char *saturn_derive_pubkey(const char *private_key_hex);
/* Parses saturn://v1?... URI into JSON config */
char *saturn_parse_uri_to_json(const char *uri);
/* Computes exact CIDR exclusion JSON array */
char *saturn_exclude_cidrs_json(const char *included_json, const char *excluded_json);

SaturnHandle *saturn_client_create(const char *config_json, SaturnCallbacks callbacks);
int32_t saturn_client_start_tun_fd(SaturnHandle *handle, int32_t tun_fd);
int32_t saturn_client_start_packet_io(SaturnHandle *handle);
int32_t saturn_client_push_packet(SaturnHandle *handle, const uint8_t *data, size_t len);
int32_t saturn_client_start_socks(SaturnHandle *handle, const char *listen_addr);
void saturn_client_notify_network_change(SaturnHandle *handle, bool available);
void saturn_client_notify_sleep(SaturnHandle *handle);
void saturn_client_notify_wake(SaturnHandle *handle);
int32_t saturn_client_get_stats(SaturnHandle *handle, SaturnStats *out_stats);
void saturn_client_stop(SaturnHandle *handle);
void saturn_client_destroy(SaturnHandle *handle);

#ifdef __cplusplus
}
#endif

#endif /* SATURN_FFI_H */
