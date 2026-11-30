/*
 * Minimal SHA-256 + HMAC-SHA256 + HKDF-SHA256 (FIPS 180-4, RFC 2104,
 * RFC 5869).  Public-domain style implementation written for this project;
 * it is only used for key derivation, where the primitives are standard.
 */

#include "rgcrypto_sha256.h"

#include <string.h>

static const rgc_u32 K256[64] = {
	0x428a2f98u, 0x71374491u, 0xb5c0fbcfu, 0xe9b5dba5u,
	0x3956c25bu, 0x59f111f1u, 0x923f82a4u, 0xab1c5ed5u,
	0xd807aa98u, 0x12835b01u, 0x243185beu, 0x550c7dc3u,
	0x72be5d74u, 0x80deb1feu, 0x9bdc06a7u, 0xc19bf174u,
	0xe49b69c1u, 0xefbe4786u, 0x0fc19dc6u, 0x240ca1ccu,
	0x2de92c6fu, 0x4a7484aau, 0x5cb0a9dcu, 0x76f988dau,
	0x983e5152u, 0xa831c66du, 0xb00327c8u, 0xbf597fc7u,
	0xc6e00bf3u, 0xd5a79147u, 0x06ca6351u, 0x14292967u,
	0x27b70a85u, 0x2e1b2138u, 0x4d2c6dfcu, 0x53380d13u,
	0x650a7354u, 0x766a0abbu, 0x81c2c92eu, 0x92722c85u,
	0xa2bfe8a1u, 0xa81a664bu, 0xc24b8b70u, 0xc76c51a3u,
	0xd192e819u, 0xd6990624u, 0xf40e3585u, 0x106aa070u,
	0x19a4c116u, 0x1e376c08u, 0x2748774cu, 0x34b0bcb5u,
	0x391c0cb3u, 0x4ed8aa4au, 0x5b9cca4fu, 0x682e6ff3u,
	0x748f82eeu, 0x78a5636fu, 0x84c87814u, 0x8cc70208u,
	0x90befffau, 0xa4506cebu, 0xbef9a3f7u, 0xc67178f2u
};

#define ROTR(x, n) (((x) >> (n)) | ((x) << (32 - (n))))
#define CH(x, y, z) (((x) & (y)) ^ (~(x) & (z)))
#define MAJ(x, y, z) (((x) & (y)) ^ ((x) & (z)) ^ ((y) & (z)))
#define BSIG0(x) (ROTR(x, 2) ^ ROTR(x, 13) ^ ROTR(x, 22))
#define BSIG1(x) (ROTR(x, 6) ^ ROTR(x, 11) ^ ROTR(x, 25))
#define SSIG0(x) (ROTR(x, 7) ^ ROTR(x, 18) ^ ((x) >> 3))
#define SSIG1(x) (ROTR(x, 17) ^ ROTR(x, 19) ^ ((x) >> 10))

static rgc_u32 load_be32(const rgc_u8 *p)
{
	return ((rgc_u32)p[0] << 24) | ((rgc_u32)p[1] << 16) |
	       ((rgc_u32)p[2] << 8) | (rgc_u32)p[3];
}

static void store_be32(rgc_u8 *p, rgc_u32 v)
{
	p[0] = (rgc_u8)(v >> 24);
	p[1] = (rgc_u8)(v >> 16);
	p[2] = (rgc_u8)(v >> 8);
	p[3] = (rgc_u8)v;
}

static void sha256_transform(RGCSha256 *ctx, const rgc_u8 block[64])
{
	rgc_u32 w[64];
	rgc_u32 a, b, c, d, e, f, g, h;
	int i;

	for (i = 0; i < 16; i++)
		w[i] = load_be32(block + i * 4);
	for (i = 16; i < 64; i++)
		w[i] = SSIG1(w[i - 2]) + w[i - 7] + SSIG0(w[i - 15]) + w[i - 16];

	a = ctx->state[0]; b = ctx->state[1]; c = ctx->state[2]; d = ctx->state[3];
	e = ctx->state[4]; f = ctx->state[5]; g = ctx->state[6]; h = ctx->state[7];

	for (i = 0; i < 64; i++) {
		rgc_u32 t1 = h + BSIG1(e) + CH(e, f, g) + K256[i] + w[i];
		rgc_u32 t2 = BSIG0(a) + MAJ(a, b, c);
		h = g; g = f; f = e; e = d + t1;
		d = c; c = b; b = a; a = t1 + t2;
	}

	ctx->state[0] += a; ctx->state[1] += b; ctx->state[2] += c; ctx->state[3] += d;
	ctx->state[4] += e; ctx->state[5] += f; ctx->state[6] += g; ctx->state[7] += h;
}

void rgc_sha256_init(RGCSha256 *ctx)
{
	ctx->state[0] = 0x6a09e667u;
	ctx->state[1] = 0xbb67ae85u;
	ctx->state[2] = 0x3c6ef372u;
	ctx->state[3] = 0xa54ff53au;
	ctx->state[4] = 0x510e527fu;
	ctx->state[5] = 0x9b05688cu;
	ctx->state[6] = 0x1f83d9abu;
	ctx->state[7] = 0x5be0cd19u;
	ctx->bitlen = 0;
	ctx->datalen = 0;
}

void rgc_sha256_update(RGCSha256 *ctx, const void *data, size_t len)
{
	const rgc_u8 *p = (const rgc_u8 *)data;

	if (!len)
		return;

	ctx->bitlen += (rgc_u64)len * 8u;

	while (len--) {
		ctx->data[ctx->datalen++] = *p++;
		if (ctx->datalen == 64) {
			sha256_transform(ctx, ctx->data);
			ctx->datalen = 0;
		}
	}
}

void rgc_sha256_final(RGCSha256 *ctx, rgc_u8 out[RGC_SHA256_DIGEST_SIZE])
{
	rgc_u32 i = ctx->datalen;
	rgc_u64 bitlen = ctx->bitlen;

	if (ctx->datalen < 56) {
		ctx->data[i++] = 0x80;
		while (i < 56)
			ctx->data[i++] = 0x00;
	} else {
		ctx->data[i++] = 0x80;
		while (i < 64)
			ctx->data[i++] = 0x00;
		sha256_transform(ctx, ctx->data);
		memset(ctx->data, 0, 56);
	}

	store_be32(ctx->data + 56, (rgc_u32)(bitlen >> 32));
	store_be32(ctx->data + 60, (rgc_u32)bitlen);
	sha256_transform(ctx, ctx->data);

	for (i = 0; i < 8; i++)
		store_be32(out + i * 4, ctx->state[i]);

	rgc_wipe(ctx, sizeof(*ctx));
}

void rgc_sha256(const void *data, size_t len, rgc_u8 out[RGC_SHA256_DIGEST_SIZE])
{
	RGCSha256 ctx;
	rgc_sha256_init(&ctx);
	rgc_sha256_update(&ctx, data, len);
	rgc_sha256_final(&ctx, out);
}

void rgc_hmac_sha256(const rgc_u8 *key, size_t key_len,
                     const rgc_u8 *data, size_t data_len,
                     rgc_u8 out[RGC_SHA256_DIGEST_SIZE])
{
	rgc_u8 k[RGC_SHA256_BLOCK_SIZE];
	rgc_u8 pad[RGC_SHA256_BLOCK_SIZE];
	rgc_u8 inner[RGC_SHA256_DIGEST_SIZE];
	RGCSha256 ctx;
	size_t i;

	memset(k, 0, sizeof(k));
	if (key_len > RGC_SHA256_BLOCK_SIZE)
		rgc_sha256(key, key_len, k);
	else
		memcpy(k, key, key_len);

	for (i = 0; i < sizeof(pad); i++)
		pad[i] = (rgc_u8)(k[i] ^ 0x36);
	rgc_sha256_init(&ctx);
	rgc_sha256_update(&ctx, pad, sizeof(pad));
	rgc_sha256_update(&ctx, data, data_len);
	rgc_sha256_final(&ctx, inner);

	for (i = 0; i < sizeof(pad); i++)
		pad[i] = (rgc_u8)(k[i] ^ 0x5c);
	rgc_sha256_init(&ctx);
	rgc_sha256_update(&ctx, pad, sizeof(pad));
	rgc_sha256_update(&ctx, inner, sizeof(inner));
	rgc_sha256_final(&ctx, out);

	rgc_wipe(k, sizeof(k));
	rgc_wipe(pad, sizeof(pad));
	rgc_wipe(inner, sizeof(inner));
}

int rgc_hkdf_sha256(const rgc_u8 *salt, size_t salt_len,
                    const rgc_u8 *ikm, size_t ikm_len,
                    const rgc_u8 *info, size_t info_len,
                    rgc_u8 *out, size_t out_len)
{
	rgc_u8 zero_salt[RGC_SHA256_DIGEST_SIZE];
	rgc_u8 prk[RGC_SHA256_DIGEST_SIZE];
	rgc_u8 t[RGC_SHA256_DIGEST_SIZE];
	rgc_u8 block[RGC_SHA256_DIGEST_SIZE + 256 + 1];
	size_t done = 0;
	rgc_u8 counter = 1;

	if (!out || out_len > 255u * RGC_SHA256_DIGEST_SIZE)
		return RGC_E_ARG;

	if (!salt || salt_len == 0) {
		memset(zero_salt, 0, sizeof(zero_salt));
		salt = zero_salt;
		salt_len = sizeof(zero_salt);
	}

	/* HKDF-Extract */
	rgc_hmac_sha256(salt, salt_len, ikm, ikm_len, prk);

	/* HKDF-Expand */
	while (done < out_len) {
		size_t tlen = (done == 0) ? 0 : RGC_SHA256_DIGEST_SIZE;
		size_t n = 0, take;
		if (info_len > 256 || tlen + info_len + 1 > sizeof(block)) {
			rgc_wipe(prk, sizeof(prk));
			return RGC_E_ARG;
		}
		if (tlen)
			memcpy(block + n, t, tlen), n += tlen;
		if (info_len)
			memcpy(block + n, info, info_len), n += info_len;
		block[n++] = counter++;
		rgc_hmac_sha256(prk, sizeof(prk), block, n, t);
		take = out_len - done;
		if (take > RGC_SHA256_DIGEST_SIZE)
			take = RGC_SHA256_DIGEST_SIZE;
		memcpy(out + done, t, take);
		done += take;
	}

	rgc_wipe(prk, sizeof(prk));
	rgc_wipe(t, sizeof(t));
	rgc_wipe(block, sizeof(block));
	return RGC_OK;
}
