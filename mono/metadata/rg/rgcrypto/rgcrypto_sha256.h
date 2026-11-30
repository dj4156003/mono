/*
 * Minimal SHA-256 + HMAC-SHA256 + HKDF-SHA256.
 *
 * Standard FIPS 180-4 / RFC 2104 / RFC 5869 implementations.  This file is
 * intentionally self-contained (no OpenSSL, no CommonCrypto) because the
 * same source is linked into libmonoboehm on every platform, including iOS
 * and Android cross builds where host crypto libraries are not available.
 */

#ifndef __RGC_SHA256_H__
#define __RGC_SHA256_H__

#include "rgcrypto.h"

#ifdef __cplusplus
extern "C" {
#endif

#define RGC_SHA256_DIGEST_SIZE 32
#define RGC_SHA256_BLOCK_SIZE  64

typedef struct {
	rgc_u32 state[8];
	rgc_u64 bitlen;
	rgc_u8  data[RGC_SHA256_BLOCK_SIZE];
	rgc_u32 datalen;
} RGCSha256;

void rgc_sha256_init(RGCSha256 *ctx);
void rgc_sha256_update(RGCSha256 *ctx, const void *data, size_t len);
void rgc_sha256_final(RGCSha256 *ctx, rgc_u8 out[RGC_SHA256_DIGEST_SIZE]);
void rgc_sha256(const void *data, size_t len, rgc_u8 out[RGC_SHA256_DIGEST_SIZE]);

void rgc_hmac_sha256(const rgc_u8 *key, size_t key_len,
                     const rgc_u8 *data, size_t data_len,
                     rgc_u8 out[RGC_SHA256_DIGEST_SIZE]);

int rgc_hkdf_sha256(const rgc_u8 *salt, size_t salt_len,
                    const rgc_u8 *ikm, size_t ikm_len,
                    const rgc_u8 *info, size_t info_len,
                    rgc_u8 *out, size_t out_len);

#ifdef __cplusplus
}
#endif

#endif /* __RGC_SHA256_H__ */
