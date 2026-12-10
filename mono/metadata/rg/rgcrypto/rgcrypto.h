/*
 * rgcrypto -- shared RDL v2 crypto/format layer.
 *
 * This file is compiled into both RGILTool (build time) and libmonoboehm
 * (run time).  There must be exactly one implementation of the format and
 * of the cryptographic operations; do not reimplement any of this in C#,
 * in platform projects, or in scripts.
 *
 * Algorithms:
 *   - ChaCha20-Poly1305 (RFC 8439 / IETF 96-bit nonce) via Monocypher
 *   - HKDF-SHA256 (RFC 5869)
 *   - EdDSA (curve25519 + BLAKE2b, Monocypher's 64-byte signature scheme)
 *
 * NOTE ON SIGNATURE ALGORITHM
 *   Monocypher calls its scheme "EdDSA".  It is not RFC 8032 Ed25519 (it
 *   hashes with BLAKE2b instead of SHA-512).  It has the same key/signature
 *   sizes and the same security level; only this toolchain reads/writes it.
 *   If interoperability with an external Ed25519 verifier is ever required,
 *   replace sign.c/sign verification behind this API in one place.
 */

#ifndef __RGC_CRYPTO_H__
#define __RGC_CRYPTO_H__

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#if defined(_MSC_VER)
typedef unsigned __int8  rgc_u8;
typedef unsigned __int16 rgc_u16;
typedef unsigned __int32 rgc_u32;
typedef unsigned __int64 rgc_u64;
#else
typedef uint8_t  rgc_u8;
typedef uint16_t rgc_u16;
typedef uint32_t rgc_u32;
typedef uint64_t rgc_u64;
#endif

/* ------------------------------------------------------------------ */
/* Constants (kept in sync with rdl_v2_encryption_spec.md)            */
/* ------------------------------------------------------------------ */

#define RGC_MAGIC              "RGC2"
#define RGC_STREAM_VERSION     1
#define RGC_MIN_READER         2
#define RGC_TAG_SIZE           16
#define RGC_KEY_SIZE           32
#define RGC_NONCE_SIZE         12
#define RGC_SIGN_SIZE          64
#define RGC_SIGN_PUB_SIZE      32
#define RGC_SIGN_SECRET_SIZE   64
#define RGC_SALT_SIZE          16
#define RGC_KEYBLOB_SIZE       48          /* 32 byte master + 16 byte tag */
#define RGC_METHOD_DESC_SIZE   32          /* rid + offset + size + flags + tag */

/* #RGC flags */
#define RGC_FLAG_BODIES        0x00000001u
#define RGC_FLAG_STRINGS       0x00000002u
#define RGC_FLAG_METHOD_SHUFFLE 0x00000004u
#define RGC_FLAG_BLOCK_SHUFFLE 0x00000008u
#define RGC_FLAG_SIGNED        0x00000010u
#define RGC_FLAG_TIERB         0x00000020u
#define RGC_FLAG_METADATA      0x00000040u  /* metadata AEAD + #RGT tag */

/* Codec / opcode-map selector, carried in the high bytes of #RGC.flags.
 * Low bits are unchanged, so codec 0 rdl stays wire-compatible. */
#define RGC_FLAG_CODEC_SHIFT   8
#define RGC_FLAG_CODEC_MASK    0x000000ffu
#define RGC_FLAG_KDF_SHIFT     16
#define RGC_FLAG_KDF_MASK      0x000000ffu

#define RGC_CODEC_PLAIN        0
#define RGC_CODEC_OPMAP        2
#define RGC_OPMAP_KDF_V1       1

/* Method descriptor flags */
#define RGC_METHOD_ENCRYPTED   0x00000001u
#define RGC_METHOD_SHUFFLED    0x00000002u
#define RGC_METHOD_HAS_EH      0x00000004u

/* wrapAlg */
#define RGC_WRAP_APPKEY        1
#define RGC_WRAP_SERVER        2

/* Error codes.  Negative so that 0 is success. */
typedef enum {
	RGC_OK       = 0,
	RGC_E_VER    = -1,   /* unsupported container/stream version */
	RGC_E_SIG    = -2,   /* EdDSA signature verification failed */
	RGC_E_KEY    = -3,   /* key unwrap / key material unavailable */
	RGC_E_TAG    = -4,   /* AEAD tag verification failed */
	RGC_E_OOB    = -5,   /* offset/size out of bounds */
	RGC_E_ARG    = -6,   /* invalid argument */
	RGC_E_NOMEM  = -7    /* allocation failure */
} RGCResult;

/* ------------------------------------------------------------------ */
/* Utility                                                            */
/* ------------------------------------------------------------------ */

void        rgc_random(void *buf, size_t size);
void        rgc_wipe(void *buf, size_t size);
const char *rgc_strerror(int err);

/* ------------------------------------------------------------------ */
/* KDF / key derivation                                               */
/* ------------------------------------------------------------------ */

/* HKDF-SHA256 (RFC 5869). out_len <= 255*32. */
int rgc_hkdf_sha256(const rgc_u8 *salt, size_t salt_len,
                    const rgc_u8 *ikm, size_t ikm_len,
                    const rgc_u8 *info, size_t info_len,
                    rgc_u8 *out, size_t out_len);

/* asmKey = HKDF(master, salt, "rdl2/asm/" + lowercase(asm_name)) */
int rgc_derive_asm_key(const rgc_u8 master[RGC_KEY_SIZE],
                       const rgc_u8 salt[RGC_SALT_SIZE],
                       const char *assembly_name,
                       rgc_u8 out[RGC_KEY_SIZE]);

/* bodyKey(rid) = HKDF(asmKey, "", "rdl2/body/" + u32le(rid)) */
int rgc_derive_body_key(const rgc_u8 asm_key[RGC_KEY_SIZE],
                        rgc_u32 rid,
                        rgc_u8 out[RGC_KEY_SIZE]);

/* strKey = HKDF(master, salt, "rdl2/str") */
int rgc_derive_str_key(const rgc_u8 master[RGC_KEY_SIZE],
                       const rgc_u8 salt[RGC_SALT_SIZE],
                       rgc_u8 out[RGC_KEY_SIZE]);

/* metadataKey = HKDF(master, salt, "rdl2/metadata")
 * Used for the RDL metadata stream payloads (#~/#-, #Strings, #Blob). */
int rgc_derive_metadata_key(const rgc_u8 master[RGC_KEY_SIZE],
                            const rgc_u8 salt[RGC_SALT_SIZE],
                            rgc_u8 out[RGC_KEY_SIZE]);

/* Per-rdl master derived from the CI batch secret:
 *   rdlMaster = HKDF-SHA256(batchSecret,
 *                           info = "rdl2/rdl-master/v1" || u64le(buildId) || lower(asmName))
 * The batch secret is never stored in an rdl. */
int rgc_derive_rdl_master(const rgc_u8 batch_secret[RGC_KEY_SIZE],
                          rgc_u64 build_id,
                          const char *assembly_name,
                          rgc_u8 out[RGC_KEY_SIZE]);

/* ------------------------------------------------------------------ */
/* AEAD                                                               */
/* ------------------------------------------------------------------ */

/* Encrypts in place is NOT supported: plain and cipher may alias only if
 * identical, but callers should use separate buffers. */
int rgc_aead_seal(const rgc_u8 key[RGC_KEY_SIZE],
                  const rgc_u8 nonce[RGC_NONCE_SIZE],
                  const rgc_u8 *aad, size_t aad_len,
                  const rgc_u8 *plain, size_t plain_len,
                  rgc_u8 *cipher, rgc_u8 tag[RGC_TAG_SIZE]);

/* Returns RGC_OK, RGC_E_TAG on authentication failure. */
int rgc_aead_open(const rgc_u8 key[RGC_KEY_SIZE],
                  const rgc_u8 nonce[RGC_NONCE_SIZE],
                  const rgc_u8 *aad, size_t aad_len,
                  const rgc_u8 *cipher, size_t cipher_len,
                  const rgc_u8 tag[RGC_TAG_SIZE],
                  rgc_u8 *plain);

/* ------------------------------------------------------------------ */
/* Nonces / AAD                                                       */
/* ------------------------------------------------------------------ */

void rgc_body_nonce(rgc_u64 build_id, rgc_u32 rid, rgc_u8 nonce[RGC_NONCE_SIZE]);
void rgc_body_aad(rgc_u32 body_offset, rgc_u32 body_size, rgc_u32 flags,
                  rgc_u8 aad[12]);
void rgc_string_nonce(rgc_u64 build_id, rgc_u8 nonce[RGC_NONCE_SIZE]);
void rgc_string_aad(rgc_u32 plain_size, rgc_u64 build_id, rgc_u8 aad[12]);
void rgc_keyblob_nonce(rgc_u64 build_id, rgc_u8 nonce[RGC_NONCE_SIZE]);
void rgc_keyblob_aad(rgc_u64 key_id, rgc_u64 build_id, rgc_u8 aad[16]);

/* ------------------------------------------------------------------ */
/* Tier A key wrapping                                                */
/* ------------------------------------------------------------------ */

/* Rebuild the static app key from its XOR shares. */
/* Looks up an app key generation. Returns RGC_E_KEY when key_id is unknown. */
int rgc_app_key(rgc_u64 key_id, rgc_u8 out[RGC_KEY_SIZE]);

/* keyBlob = AEAD(appKey, buildId||0, keyId||buildId, master) (48 bytes) */
int rgc_wrap_master(const rgc_u8 master[RGC_KEY_SIZE],
                    rgc_u64 build_id, rgc_u64 key_id,
                    rgc_u8 blob[RGC_KEYBLOB_SIZE]);

int rgc_unwrap_master(const rgc_u8 blob[RGC_KEYBLOB_SIZE],
                      rgc_u64 build_id, rgc_u64 key_id,
                      rgc_u8 master[RGC_KEY_SIZE]);

/* ------------------------------------------------------------------ */
/* EdDSA signatures                                                   */
/* ------------------------------------------------------------------ */

/* seed is 32 random bytes; secret is 64 bytes; pub is 32 bytes. */
int rgc_sign_key_pair(const rgc_u8 seed[RGC_KEY_SIZE],
                      rgc_u8 secret[RGC_SIGN_SECRET_SIZE],
                      rgc_u8 pub[RGC_SIGN_PUB_SIZE]);
int rgc_sign(const rgc_u8 secret[RGC_SIGN_SECRET_SIZE],
             const rgc_u8 *msg, size_t msg_len,
             rgc_u8 sig[RGC_SIGN_SIZE]);
int rgc_verify(const rgc_u8 pub[RGC_SIGN_PUB_SIZE],
               const rgc_u8 *msg, size_t msg_len,
               const rgc_u8 sig[RGC_SIGN_SIZE]);

/* Looks up a signing public key generation. NULL when sign_key_id is unknown. */
const rgc_u8 *rgc_sign_pub(rgc_u64 sign_key_id);

/* Backward-compatible alias for the default (generation 1) public key. */
const rgc_u8 *rgc_builtin_sign_pub(void);

/* ------------------------------------------------------------------ */
/* #RGC manifest                                                      */
/* ------------------------------------------------------------------ */

/* Wire layout (all little endian, no padding):
 *
 *   char   magic[4];              "RGC2"
 *   u16    stream_version;        1
 *   u16    min_reader;            2
 *   u32    flags;
 *   u64    build_id;
 *   u64    key_id;          appKey generation
 *   u64    sign_key_id;     signing key generation
 *   u16    wrap_alg;
 *   u16    key_blob_len;
 *   u8     salt[16];
 *   u8     key_blob[key_blob_len];
 *   u32    method_count;
 *   MethodDesc methods[method_count];  sorted by body_offset
 *   u32    string_heap_size;
 *   u8     string_heap_tag[16];
 *   u32    sig_len;              64
 *   u8     signature[64];        over every preceding byte
 *
 * MethodDesc:
 *   u32 rid; u32 body_offset; u32 body_size; u32 flags; u8 tag[16];
 *
 * The reference spec omitted rid while deriving body keys from the method
 * RID.  A body-offset -> RID lookup at runtime would need the method table
 * (unavailable in the tool's header-only path), so rid is carried in the
 * descriptor.  This is the only wire-format deviation from the v1.0 spec.
 */

typedef struct {
	rgc_u32 rid;
	rgc_u32 body_offset;
	rgc_u32 body_size;
	rgc_u32 flags;
	rgc_u8  tag[RGC_TAG_SIZE];
} RGCMethodDesc;

typedef struct {
	rgc_u16 stream_version;
	rgc_u16 min_reader;
	rgc_u32 flags;
	rgc_u64 build_id;
	rgc_u64 key_id;
	rgc_u64 sign_key_id;
	rgc_u16 wrap_alg;
	rgc_u16 key_blob_len;
	rgc_u8  salt[RGC_SALT_SIZE];
	const rgc_u8 *key_blob;
	rgc_u32 method_count;
	const rgc_u8 *methods;        /* points at first MethodDesc */
	rgc_u32 string_heap_size;
	rgc_u8  string_heap_tag[RGC_TAG_SIZE];
	rgc_u8  metadata_tag[RGC_TAG_SIZE]; /* valid when RGC_FLAG_METADATA */
	rgc_u32 sig_len;
	const rgc_u8 *signature;

	/* internal: location of the signature inside the original buffer */
	const rgc_u8 *data;
	size_t       data_size;
	size_t       signed_size;
} RGCManifest;

/* Parses and structurally validates a #RGC stream.  Does not verify the
 * signature (call rgc_manifest_verify). */
int rgc_manifest_parse(const rgc_u8 *data, size_t size, RGCManifest *out);

/* Verifies the EdDSA signature against pub. */
int rgc_manifest_verify(const RGCManifest *m, const rgc_u8 pub[RGC_SIGN_PUB_SIZE]);

/* Looks up a method descriptor by body file offset (binary search).
 * Returns 1 when found, 0 when not found, negative on error. */
int rgc_manifest_find_method(const RGCManifest *m, rgc_u32 body_offset,
                             RGCMethodDesc *out, rgc_u32 *index);

/* Returns a pointer to the MethodDesc at index (no bounds check when the
 * manifest was successfully parsed). */
const rgc_u8 *rgc_manifest_method_ptr(const RGCManifest *m, rgc_u32 index);

/* Builds a signed #RGC stream.  methods[] is copied and sorted by
 * body_offset; the caller keeps ownership of the input array.
 * On success *out is malloc'ed and must be released with rgc_free(). */
int rgc_manifest_build(rgc_u64 build_id, rgc_u64 key_id,
                       rgc_u64 sign_key_id,
                       rgc_u16 wrap_alg,
                       const rgc_u8 *key_blob, rgc_u16 key_blob_len,
                       const rgc_u8 salt[RGC_SALT_SIZE],
                       rgc_u32 flags,
                       const RGCMethodDesc *methods, rgc_u32 method_count,
                       rgc_u32 string_heap_size,
                       const rgc_u8 string_heap_tag[RGC_TAG_SIZE],
                       const rgc_u8 metadata_tag[RGC_TAG_SIZE],
                       const rgc_u8 sign_secret[RGC_SIGN_SECRET_SIZE],
                       rgc_u8 **out, size_t *out_size);

void rgc_free(void *ptr);

/* Size of the manifest for the given parameters (used to reserve space in
 * the metadata stream before the final bytes are known). */
size_t rgc_manifest_size(rgc_u16 key_blob_len, rgc_u32 method_count,
                         int has_metadata);

/* ------------------------------------------------------------------ */
/* Method body / string heap helpers                                  */
/* ------------------------------------------------------------------ */

int rgc_encrypt_body(const rgc_u8 asm_key[RGC_KEY_SIZE], rgc_u64 build_id,
                     RGCMethodDesc *desc,
                     rgc_u8 *data /* in place, desc->body_size bytes */);

int rgc_decrypt_body(const rgc_u8 asm_key[RGC_KEY_SIZE], rgc_u64 build_id,
                     const RGCMethodDesc *desc,
                     const rgc_u8 *cipher, rgc_u8 *plain);

int rgc_encrypt_string_heap(const rgc_u8 str_key[RGC_KEY_SIZE],
                            rgc_u64 build_id,
                            const rgc_u8 *plain, rgc_u32 plain_size,
                            rgc_u8 *cipher, rgc_u8 tag[RGC_TAG_SIZE]);

int rgc_decrypt_string_heap(const rgc_u8 str_key[RGC_KEY_SIZE],
                            rgc_u64 build_id,
                            const rgc_u8 *cipher, rgc_u32 plain_size,
                            const rgc_u8 tag[RGC_TAG_SIZE],
                            rgc_u8 *plain);

/* ------------------------------------------------------------------ */
/* Metadata stream encryption                                         */
/* ------------------------------------------------------------------ */
/*
 * The metadata table stream (#~ or #-), #Strings and #Blob are encrypted
 * together as one AEAD message.  Stream headers and #RGC stay clear so the
 * runtime can locate #RGC/#RGT and bootstrap the key; the three payloads are
 * concatenated in this exact order for encryption:
 *
 *   table[table_size] || strings[strings_size] || blob[blob_size]
 *
 * Ciphertext is the same total length and is scattered back into the same
 * three buffers.  The 16-byte tag is stored in the clear #RGT stream.
 */
#define RGC_METADATA_AAD_SIZE 24

void rgc_metadata_nonce(rgc_u64 build_id, rgc_u8 nonce[RGC_NONCE_SIZE]);
void rgc_metadata_aad(rgc_u64 build_id, rgc_u32 table_size,
                      rgc_u32 strings_size, rgc_u32 blob_size,
                      rgc_u8 aad[RGC_METADATA_AAD_SIZE]);

int rgc_encrypt_metadata(const rgc_u8 metadata_key[RGC_KEY_SIZE],
                         rgc_u64 build_id,
                         rgc_u8 *table, rgc_u32 table_size,
                         rgc_u8 *strings, rgc_u32 strings_size,
                         rgc_u8 *blob, rgc_u32 blob_size,
                         rgc_u8 tag[RGC_TAG_SIZE]);

int rgc_decrypt_metadata(const rgc_u8 metadata_key[RGC_KEY_SIZE],
                         rgc_u64 build_id,
                         rgc_u8 *table, rgc_u32 table_size,
                         rgc_u8 *strings, rgc_u32 strings_size,
                         rgc_u8 *blob, rgc_u32 blob_size,
                         const rgc_u8 tag[RGC_TAG_SIZE]);

/* ------------------------------------------------------------------ */
/* Deterministic shuffle (per-build, derived from master)             */
/* ------------------------------------------------------------------ */

typedef struct {
	rgc_u8  key[RGC_KEY_SIZE];
	rgc_u64 counter;
	rgc_u8  buf[64];
	int     pos;
} RGCRng;

/* domain strings: "rdl2/methodorder/" + asm, "rdl2/order/" + u32le(rid) */
void rgc_rng_init(RGCRng *rng, const rgc_u8 master[RGC_KEY_SIZE],
                  const rgc_u8 salt[RGC_SALT_SIZE],
                  const rgc_u8 *domain, size_t domain_len);
rgc_u32 rgc_rng_u32(RGCRng *rng);
rgc_u32 rgc_rng_below(RGCRng *rng, rgc_u32 bound);

/* Fisher-Yates.  items is an array of u32 (indices or ids). */
void rgc_shuffle_u32(rgc_u32 *items, rgc_u32 count, RGCRng *rng);

/* ------------------------------------------------------------------ */
/* Self test                                                          */
/* ------------------------------------------------------------------ */

/* Returns 0 on success, -1 on failure.  Prints diagnostics with rgc_log. */
int rgc_selftest(void);

/* Log sink: default writes to stderr. */
void rgc_set_log(void (*fn)(const char *msg, void *user), void *user);
void rgc_log(const char *fmt, ...);

#ifdef __cplusplus
}
#endif

#endif /* __RGC_CRYPTO_H__ */
