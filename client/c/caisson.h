#ifndef CAISSON_H_INCLUDED
#define CAISSON_H_INCLUDED

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Source preview. The ABI generation is independent of the CLI version. */
#define CAISSON_ABI_VERSION 1u
#define CAISSON_V1_BLOB_ID_SIZE 32u
#define CAISSON_V1_BLOB_PATH_SIZE 75u /* includes the terminating NUL */
#define CAISSON_V1_DIGEST_SIZE 32u
#define CAISSON_V1_XWING_PUBLIC_KEY_SIZE 1216u

typedef int32_t caisson_status_t;
#define CAISSON_OK               0
#define CAISSON_INVALID_ARGUMENT 1
#define CAISSON_BUFFER_TOO_SMALL 2
#define CAISSON_OVERLAP          3
#define CAISSON_INVALID_KEY      4

uint32_t caisson_abi_version(void);

/*
 * All lengths are bytes. The caller owns all buffers and supplies valid,
 * disjoint input and output regions no larger than PTRDIFF_MAX. No pointer
 * is retained. No allocation, network or filesystem access occurs.
 * On failure the output is untouched.
 * On success only the indicated fixed-size result is written.
 *
 * Only blob inputs can be empty (NULL, 0). blob_id writes a BLAKE3 address
 * of CAISSON_V1_BLOB_ID_SIZE bytes. bundle_digest writes a domain-separated
 * SHA-256 digest of CAISSON_V1_DIGEST_SIZE bytes. Both accept arbitrary
 * bytes. They do not parse, authenticate or decrypt a file.
 */
caisson_status_t caisson_v1_blob_id(const uint8_t *blob, size_t blob_len,
                                    uint8_t *out, size_t capacity);
caisson_status_t caisson_v1_bundle_digest(const uint8_t *blob, size_t blob_len,
                                          uint8_t *out, size_t capacity);

/* Supply exactly CAISSON_V1_BLOB_ID_SIZE bytes. The path is a C string. */
caisson_status_t caisson_v1_blob_path(const uint8_t *id, size_t id_len,
                                      char *out, size_t capacity);

/* Supply a raw X-Wing public key. Produces CAISSON_V1_DIGEST_SIZE bytes. */
caisson_status_t caisson_v1_xwing_fingerprint(const uint8_t *key, size_t key_len,
                                              uint8_t *out, size_t capacity);

#ifdef __cplusplus
}
#endif
#endif
