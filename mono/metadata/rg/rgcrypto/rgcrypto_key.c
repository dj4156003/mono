/*
 * Tier A static app key, split into eight XOR shares stored in two
 * translation units.  This raises the cost of a single grep/string scan but
 * is NOT a secret against a determined analyst: extraction of all shares
 * yields the key and therefore decryption of every Tier A build.
 *
 * Phase 1 accepts this (see rdl_v2_encryption_spec.md 1.3 / 5.4).  Phase 2
 * Tier B replaces this with a server/device-wrapped master, at which point
 * these shares should be removed.
 *
 * Share values are generated once for this branch.  Rotating them requires
 * rebuilding BOTH RGILTool and libmonoboehm; do not rotate one side only.
 */

#include "rgcrypto.h"

#include <string.h>

extern const rgc_u8 rgc_app_share4[32];
extern const rgc_u8 rgc_app_share5[32];
extern const rgc_u8 rgc_app_share6[32];
extern const rgc_u8 rgc_app_share7[32];

static const rgc_u8 rgc_app_share0[32] = {
	0x1c, 0xb9, 0x02, 0x20, 0xd4, 0x59, 0x7b, 0x44,
	0xa4, 0x8d, 0xf3, 0x16, 0xb5, 0xb7, 0xcb, 0xd5,
	0x07, 0x42, 0x31, 0xda, 0x69, 0xe7, 0xef, 0xe3,
	0xdd, 0xf7, 0x5e, 0x5c, 0x06, 0x31, 0xfa, 0x55,
};

static const rgc_u8 rgc_app_share1[32] = {
	0x09, 0x26, 0x10, 0xb7, 0xc0, 0x29, 0xa0, 0x2f,
	0xee, 0xfb, 0x24, 0x75, 0x62, 0xb6, 0x33, 0xfd,
	0x8c, 0xd8, 0xb0, 0xa7, 0x06, 0x61, 0x15, 0xac,
	0x20, 0x17, 0x9b, 0x48, 0x05, 0x35, 0x94, 0x6c,
};

static const rgc_u8 rgc_app_share2[32] = {
	0x1b, 0x31, 0xe5, 0x37, 0xd3, 0x2a, 0xca, 0xec,
	0x85, 0x13, 0x9e, 0x5c, 0x64, 0x7b, 0x82, 0xc3,
	0x3a, 0xf3, 0x3f, 0x25, 0x96, 0x17, 0x17, 0x40,
	0x14, 0xb2, 0xde, 0x96, 0xf8, 0x2b, 0x78, 0x16,
};

static const rgc_u8 rgc_app_share3[32] = {
	0x3e, 0x2b, 0x70, 0x93, 0x03, 0xde, 0xff, 0xcb,
	0x13, 0x17, 0x8c, 0x02, 0x9f, 0x38, 0xa2, 0xc6,
	0x67, 0xf9, 0x09, 0xec, 0x7e, 0x11, 0xa4, 0x85,
	0x71, 0xec, 0xab, 0xf9, 0xce, 0xdf, 0xcf, 0xd9,
};

static void
rgc_app_key_v1(rgc_u8 out[RGC_KEY_SIZE])
{
	int i;
	for (i = 0; i < RGC_KEY_SIZE; i++)
		out[i] = (rgc_u8)(rgc_app_share0[i] ^ rgc_app_share1[i] ^
		                  rgc_app_share2[i] ^ rgc_app_share3[i] ^
		                  rgc_app_share4[i] ^ rgc_app_share5[i] ^
		                  rgc_app_share6[i] ^ rgc_app_share7[i]);
}

/* Keyring.  Add a new generation here (and the matching public key to the
 * runtime's sign_pub table) to rotate appKey.  key_id is carried in #RGC,
 * so old rdl keep using their old entry. */
typedef struct {
	rgc_u64 id;
	void (*fn)(rgc_u8 out[RGC_KEY_SIZE]);
} RGCAppKeyEntry;

static const RGCAppKeyEntry rgc_app_keys[] = {
	{ 1, rgc_app_key_v1 },
};

int
rgc_app_key(rgc_u64 key_id, rgc_u8 out[RGC_KEY_SIZE])
{
	if (!out)
		return RGC_E_ARG;
	for (size_t i = 0; i < sizeof(rgc_app_keys) / sizeof(rgc_app_keys[0]); i++) {
		if (rgc_app_keys[i].id == key_id) {
			rgc_app_keys[i].fn(out);
			return RGC_OK;
		}
	}
	return RGC_E_KEY;
}

/* Built-in EdDSA public keys used to verify #RGC.  Private keys live only in
 * RGILTool's tool-side key store and are never compiled into mono. */
static const rgc_u8 rgc_sign_pub_v1[32] = {
	0x07, 0xce, 0x64, 0x9b, 0xac, 0xb9, 0xd1, 0x8b,
	0x2a, 0x91, 0x94, 0x45, 0x0e, 0x1a, 0x1e, 0xa4,
	0xbc, 0xc8, 0x70, 0x9a, 0x09, 0xbd, 0xc2, 0xe8,
	0xb6, 0xf3, 0xba, 0x1b, 0x4d, 0xd7, 0xa9, 0x28,
};

typedef struct {
	rgc_u64 id;
	const rgc_u8 *pub;
} RGCSignPubEntry;

static const RGCSignPubEntry rgc_sign_pubs[] = {
	{ 1, rgc_sign_pub_v1 },
};

const rgc_u8 *
rgc_sign_pub(rgc_u64 sign_key_id)
{
	for (size_t i = 0; i < sizeof(rgc_sign_pubs) / sizeof(rgc_sign_pubs[0]); i++) {
		if (rgc_sign_pubs[i].id == sign_key_id)
			return rgc_sign_pubs[i].pub;
	}
	return NULL;
}

const rgc_u8 *
rgc_builtin_sign_pub(void)
{
	return rgc_sign_pub(1);
}
