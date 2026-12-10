/*
 * rgcrypto implementation: RDL v2 container + key schedule + AEAD + shuffle.
 * See rgcrypto.h for the API and format notes.
 */

#include "rgcrypto.h"
#include "rgcrypto_sha256.h"
#include "monocypher.h"

#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#if defined(_WIN32)
#include <windows.h>
#endif

/* ------------------------------------------------------------------ */
/* Logging                                                            */
/* ------------------------------------------------------------------ */

static void (*g_log_fn)(const char *, void *);
static void *g_log_user;

void rgc_set_log(void (*fn)(const char *msg, void *user), void *user)
{
	g_log_fn = fn;
	g_log_user = user;
}

void rgc_log(const char *fmt, ...)
{
	char buf[512];
	va_list ap;
	va_start(ap, fmt);
	vsnprintf(buf, sizeof(buf), fmt, ap);
	va_end(ap);
	if (g_log_fn)
		g_log_fn(buf, g_log_user);
	else
		fprintf(stderr, "[rgcrypto] %s\n", buf);
}

const char *rgc_strerror(int err)
{
	switch (err) {
	case RGC_OK:      return "ok";
	case RGC_E_VER:   return "RGC_E_VER (unsupported version)";
	case RGC_E_SIG:   return "RGC_E_SIG (signature verification failed)";
	case RGC_E_KEY:   return "RGC_E_KEY (key unavailable)";
	case RGC_E_TAG:   return "RGC_E_TAG (authentication failed)";
	case RGC_E_OOB:   return "RGC_E_OOB (out of bounds)";
	case RGC_E_ARG:   return "RGC_E_ARG (invalid argument)";
	case RGC_E_NOMEM: return "RGC_E_NOMEM (out of memory)";
	default:          return "RGC_E_UNKNOWN";
	}
}

/* ------------------------------------------------------------------ */
/* Utility                                                            */
/* ------------------------------------------------------------------ */

void rgc_wipe(void *buf, size_t size)
{
	if (buf && size)
		crypto_wipe(buf, size);
}

void rgc_random(void *buf, size_t size)
{
	/* Monocypher does not provide an OS RNG; use the platform CSPRNG. */
#if defined(_WIN32)
	/* BCryptGenRandom is available on Vista+.  Declared here to avoid a
	 * hard dependency on bcrypt.h in the shared C file. */
	typedef long (__stdcall *RtlGenRandomFn)(void *, unsigned long);
	HMODULE mod = LoadLibraryA("advapi32.dll");
	RtlGenRandomFn fn = NULL;
	if (mod)
		fn = (RtlGenRandomFn)(void *)GetProcAddress(mod, "SystemFunction036");
	if (fn && fn(buf, (unsigned long)size))
		return;
	/* Fallback: rand() is not acceptable for keys; abort instead. */
	rgc_log("rgc_random: no CSPRNG available");
	abort();
#else
	FILE *f = fopen("/dev/urandom", "rb");
	size_t got = 0;
	if (!f)
		f = fopen("/dev/random", "rb");
	if (f) {
		got = fread(buf, 1, size, f);
		fclose(f);
	}
	if (got != size) {
		rgc_log("rgc_random: failed to read /dev/urandom");
		abort();
	}
#endif
}

static rgc_u16 rd16(const rgc_u8 *p) { return (rgc_u16)(p[0] | ((rgc_u16)p[1] << 8)); }
static rgc_u32 rd32(const rgc_u8 *p)
{
	return (rgc_u32)p[0] | ((rgc_u32)p[1] << 8) |
	       ((rgc_u32)p[2] << 16) | ((rgc_u32)p[3] << 24);
}
static rgc_u64 rd64(const rgc_u8 *p)
{
	return (rgc_u64)rd32(p) | ((rgc_u64)rd32(p + 4) << 32);
}
static void wr16(rgc_u8 *p, rgc_u16 v) { p[0] = (rgc_u8)v; p[1] = (rgc_u8)(v >> 8); }
static void wr32(rgc_u8 *p, rgc_u32 v)
{
	p[0] = (rgc_u8)v; p[1] = (rgc_u8)(v >> 8);
	p[2] = (rgc_u8)(v >> 16); p[3] = (rgc_u8)(v >> 24);
}
static void wr64(rgc_u8 *p, rgc_u64 v)
{
	wr32(p, (rgc_u32)v);
	wr32(p + 4, (rgc_u32)(v >> 32));
}

/* ------------------------------------------------------------------ */
/* Key derivation                                                     */
/* ------------------------------------------------------------------ */

int rgc_derive_asm_key(const rgc_u8 master[RGC_KEY_SIZE],
                       const rgc_u8 salt[RGC_SALT_SIZE],
                       const char *assembly_name,
                       rgc_u8 out[RGC_KEY_SIZE])
{
	char info[256];
	size_t n = 0, len;
	const char *prefix = "rdl2/asm/";

	if (!master || !out || !assembly_name) {
		return RGC_E_ARG;
	}
	memcpy(info, prefix, strlen(prefix));
	n = strlen(prefix);
	len = strlen(assembly_name);
	if (len > sizeof(info) - n) {
		return RGC_E_ARG;
	}
	for (size_t i = 0; i < len; i++) {
		char c = assembly_name[i];
		if (c >= 'A' && c <= 'Z')
			c = (char)(c - 'A' + 'a');
		info[n++] = c;
	}
	return rgc_hkdf_sha256(salt, RGC_SALT_SIZE, master, RGC_KEY_SIZE,
	                       (const rgc_u8 *)info, n, out, RGC_KEY_SIZE);
}

int rgc_derive_body_key(const rgc_u8 asm_key[RGC_KEY_SIZE],
                        rgc_u32 rid,
                        rgc_u8 out[RGC_KEY_SIZE])
{
	rgc_u8 info[4 + 10];
	memcpy(info, "rdl2/body/", 10);
	wr32(info + 10, rid);
	return rgc_hkdf_sha256(NULL, 0, asm_key, RGC_KEY_SIZE, info, 14,
	                       out, RGC_KEY_SIZE);
}

int rgc_derive_str_key(const rgc_u8 master[RGC_KEY_SIZE],
                       const rgc_u8 salt[RGC_SALT_SIZE],
                       rgc_u8 out[RGC_KEY_SIZE])
{
	static const char info[] = "rdl2/str";
	return rgc_hkdf_sha256(salt, RGC_SALT_SIZE, master, RGC_KEY_SIZE,
	                       (const rgc_u8 *)info, sizeof(info) - 1,
	                       out, RGC_KEY_SIZE);
}

int rgc_derive_metadata_key(const rgc_u8 master[RGC_KEY_SIZE],
                            const rgc_u8 salt[RGC_SALT_SIZE],
                            rgc_u8 out[RGC_KEY_SIZE])
{
	static const char info[] = "rdl2/metadata";
	return rgc_hkdf_sha256(salt, RGC_SALT_SIZE, master, RGC_KEY_SIZE,
	                       (const rgc_u8 *)info, sizeof(info) - 1,
	                       out, RGC_KEY_SIZE);
}

int rgc_derive_rdl_master(const rgc_u8 batch_secret[RGC_KEY_SIZE],
                          rgc_u64 build_id,
                          const char *assembly_name,
                          rgc_u8 out[RGC_KEY_SIZE])
{
	static const char prefix[] = "rdl2/rdl-master/v1";
	rgc_u8 info[256];
	size_t n = 0, len;

	if (!batch_secret || !assembly_name || !out)
		return RGC_E_ARG;

	memcpy(info, prefix, sizeof(prefix) - 1);
	n = sizeof(prefix) - 1;
	wr64(info + n, build_id);
	n += 8;

	len = strlen(assembly_name);
	if (len > sizeof(info) - n)
		return RGC_E_ARG;
	for (size_t i = 0; i < len; i++) {
		char c = assembly_name[i];
		if (c >= 'A' && c <= 'Z')
			c = (char)(c - 'A' + 'a');
		info[n++] = (rgc_u8)c;
	}

	return rgc_hkdf_sha256(NULL, 0, batch_secret, RGC_KEY_SIZE,
	                       info, n, out, RGC_KEY_SIZE);
}

/* ------------------------------------------------------------------ */
/* AEAD                                                               */
/* ------------------------------------------------------------------ */

int rgc_aead_seal(const rgc_u8 key[RGC_KEY_SIZE],
                  const rgc_u8 nonce[RGC_NONCE_SIZE],
                  const rgc_u8 *aad, size_t aad_len,
                  const rgc_u8 *plain, size_t plain_len,
                  rgc_u8 *cipher, rgc_u8 tag[RGC_TAG_SIZE])
{
	crypto_aead_ctx ctx;
	if (!key || !nonce || !tag || (!plain && plain_len) || (!cipher && plain_len))
		return RGC_E_ARG;
	crypto_aead_init_ietf(&ctx, key, nonce);
	crypto_aead_write(&ctx, cipher, tag, aad, aad_len, plain, plain_len);
	crypto_wipe(&ctx, sizeof(ctx));
	return RGC_OK;
}

int rgc_aead_open(const rgc_u8 key[RGC_KEY_SIZE],
                  const rgc_u8 nonce[RGC_NONCE_SIZE],
                  const rgc_u8 *aad, size_t aad_len,
                  const rgc_u8 *cipher, size_t cipher_len,
                  const rgc_u8 tag[RGC_TAG_SIZE],
                  rgc_u8 *plain)
{
	crypto_aead_ctx ctx;
	int mismatch;
	if (!key || !nonce || !tag || (!cipher && cipher_len) || (!plain && cipher_len))
		return RGC_E_ARG;
	crypto_aead_init_ietf(&ctx, key, nonce);
	mismatch = crypto_aead_read(&ctx, plain, tag, aad, aad_len, cipher, cipher_len);
	crypto_wipe(&ctx, sizeof(ctx));
	return mismatch ? RGC_E_TAG : RGC_OK;
}

/* ------------------------------------------------------------------ */
/* Nonces / AAD                                                       */
/* ------------------------------------------------------------------ */

void rgc_body_nonce(rgc_u64 build_id, rgc_u32 rid, rgc_u8 nonce[RGC_NONCE_SIZE])
{
	wr32(nonce, (rgc_u32)build_id);
	wr32(nonce + 4, rid);
	wr32(nonce + 8, 0);
}

void rgc_body_aad(rgc_u32 body_offset, rgc_u32 body_size, rgc_u32 flags,
                  rgc_u8 aad[12])
{
	wr32(aad, body_offset);
	wr32(aad + 4, body_size);
	wr32(aad + 8, flags);
}

void rgc_string_nonce(rgc_u64 build_id, rgc_u8 nonce[RGC_NONCE_SIZE])
{
	wr32(nonce, (rgc_u32)build_id);
	wr16(nonce + 4, 0x5553);
	memset(nonce + 6, 0, 6);
}

void rgc_string_aad(rgc_u32 plain_size, rgc_u64 build_id, rgc_u8 aad[12])
{
	wr32(aad, plain_size);
	wr64(aad + 4, build_id);
}

void rgc_metadata_nonce(rgc_u64 build_id, rgc_u8 nonce[RGC_NONCE_SIZE])
{
	wr32(nonce, (rgc_u32)build_id);
	wr32(nonce + 4, (rgc_u32)(build_id >> 32));
	wr32(nonce + 8, 0x4154454du); /* "META" little endian */
}

void rgc_metadata_aad(rgc_u64 build_id, rgc_u32 table_size,
                      rgc_u32 strings_size, rgc_u32 blob_size,
                      rgc_u8 aad[RGC_METADATA_AAD_SIZE])
{
	wr64(aad, build_id);
	wr32(aad + 8, table_size);
	wr32(aad + 12, strings_size);
	wr32(aad + 16, blob_size);
	memset(aad + 20, 0, RGC_METADATA_AAD_SIZE - 20);
}

void rgc_keyblob_nonce(rgc_u64 build_id, rgc_u8 nonce[RGC_NONCE_SIZE])
{
	wr32(nonce, (rgc_u32)build_id);
	memset(nonce + 4, 0, 8);
}

void rgc_keyblob_aad(rgc_u64 key_id, rgc_u64 build_id, rgc_u8 aad[16])
{
	wr64(aad, key_id);
	wr64(aad + 8, build_id);
}

/* ------------------------------------------------------------------ */
/* Tier A wrapping                                                    */
/* ------------------------------------------------------------------ */

int rgc_wrap_master(const rgc_u8 master[RGC_KEY_SIZE],
                    rgc_u64 build_id, rgc_u64 key_id,
                    rgc_u8 blob[RGC_KEYBLOB_SIZE])
{
	rgc_u8 app[RGC_KEY_SIZE];
	rgc_u8 nonce[RGC_NONCE_SIZE];
	rgc_u8 aad[16];
	int rc;

	if (!master || !blob)
		return RGC_E_ARG;

	rc = rgc_app_key(key_id, app);
	if (rc != RGC_OK)
		return rc;
	rgc_keyblob_nonce(build_id, nonce);
	rgc_keyblob_aad(key_id, build_id, aad);
	rc = rgc_aead_seal(app, nonce, aad, sizeof(aad), master, RGC_KEY_SIZE,
	                   blob, blob + RGC_KEY_SIZE);
	rgc_wipe(app, sizeof(app));
	return rc;
}

int rgc_unwrap_master(const rgc_u8 blob[RGC_KEYBLOB_SIZE],
                      rgc_u64 build_id, rgc_u64 key_id,
                      rgc_u8 master[RGC_KEY_SIZE])
{
	rgc_u8 app[RGC_KEY_SIZE];
	rgc_u8 nonce[RGC_NONCE_SIZE];
	rgc_u8 aad[16];
	int rc;

	if (!blob || !master)
		return RGC_E_ARG;

	rc = rgc_app_key(key_id, app);
	if (rc != RGC_OK)
		return rc;
	rgc_keyblob_nonce(build_id, nonce);
	rgc_keyblob_aad(key_id, build_id, aad);
	rc = rgc_aead_open(app, nonce, aad, sizeof(aad), blob, RGC_KEY_SIZE,
	                   blob + RGC_KEY_SIZE, master);
	rgc_wipe(app, sizeof(app));
	return rc;
}

/* ------------------------------------------------------------------ */
/* EdDSA                                                              */
/* ------------------------------------------------------------------ */

int rgc_sign_key_pair(const rgc_u8 seed[RGC_KEY_SIZE],
                      rgc_u8 secret[RGC_SIGN_SECRET_SIZE],
                      rgc_u8 pub[RGC_SIGN_PUB_SIZE])
{
	rgc_u8 local_seed[RGC_KEY_SIZE];
	if (!seed || !secret || !pub)
		return RGC_E_ARG;
	memcpy(local_seed, seed, sizeof(local_seed));
	crypto_eddsa_key_pair(secret, pub, local_seed);
	rgc_wipe(local_seed, sizeof(local_seed));
	return RGC_OK;
}

int rgc_sign(const rgc_u8 secret[RGC_SIGN_SECRET_SIZE],
             const rgc_u8 *msg, size_t msg_len,
             rgc_u8 sig[RGC_SIGN_SIZE])
{
	if (!secret || !sig || (!msg && msg_len))
		return RGC_E_ARG;
	crypto_eddsa_sign(sig, secret, msg, msg_len);
	return RGC_OK;
}

int rgc_verify(const rgc_u8 pub[RGC_SIGN_PUB_SIZE],
               const rgc_u8 *msg, size_t msg_len,
               const rgc_u8 sig[RGC_SIGN_SIZE])
{
	if (!pub || !sig || (!msg && msg_len))
		return RGC_E_ARG;
	return crypto_eddsa_check(sig, pub, msg, msg_len) ? RGC_E_SIG : RGC_OK;
}

/* ------------------------------------------------------------------ */
/* Manifest                                                           */
/* ------------------------------------------------------------------ */

#define RGC_HEADER_FIXED (4 + 2 + 2 + 4 + 8 + 8 + 8 + 2 + 2 + 16 + 4)
#define RGC_TRAILER_FIXED (4 + 16 + 4 + 64)

size_t rgc_manifest_size(rgc_u16 key_blob_len, rgc_u32 method_count,
                         int has_metadata)
{
	return (size_t)RGC_HEADER_FIXED + key_blob_len +
	       (size_t)method_count * RGC_METHOD_DESC_SIZE + RGC_TRAILER_FIXED +
	       (has_metadata ? RGC_TAG_SIZE : 0);
}

static int desc_cmp(const void *a, const void *b)
{
	const RGCMethodDesc *x = (const RGCMethodDesc *)a;
	const RGCMethodDesc *y = (const RGCMethodDesc *)b;
	if (x->body_offset < y->body_offset) return -1;
	if (x->body_offset > y->body_offset) return 1;
	if (x->rid < y->rid) return -1;
	if (x->rid > y->rid) return 1;
	return 0;
}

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
                       rgc_u8 **out, size_t *out_size)
{
	size_t size, p = 0;
	rgc_u8 *buf;
	RGCMethodDesc *sorted = NULL;

	if (!out || !out_size || !salt || !string_heap_tag ||
	    ((flags & RGC_FLAG_METADATA) && !metadata_tag) ||
	    (!key_blob && key_blob_len) || (!methods && method_count) ||
	    key_blob_len > 64)
		return RGC_E_ARG;

	size = rgc_manifest_size(key_blob_len, method_count,
	                         (flags & RGC_FLAG_METADATA) != 0);
	buf = (rgc_u8 *)malloc(size);
	if (!buf)
		return RGC_E_NOMEM;

	memcpy(buf + p, RGC_MAGIC, 4); p += 4;
	wr16(buf + p, RGC_STREAM_VERSION); p += 2;
	wr16(buf + p, RGC_MIN_READER); p += 2;
	wr32(buf + p, flags); p += 4;
	wr64(buf + p, build_id); p += 8;
	wr64(buf + p, key_id); p += 8;
	wr64(buf + p, sign_key_id); p += 8;
	wr16(buf + p, wrap_alg); p += 2;
	wr16(buf + p, key_blob_len); p += 2;
	memcpy(buf + p, salt, RGC_SALT_SIZE); p += RGC_SALT_SIZE;
	if (key_blob_len) {
		memcpy(buf + p, key_blob, key_blob_len);
		p += key_blob_len;
	}
	wr32(buf + p, method_count); p += 4;

	if (method_count) {
		sorted = (RGCMethodDesc *)malloc((size_t)method_count * sizeof(*sorted));
		if (!sorted) {
			free(buf);
			return RGC_E_NOMEM;
		}
		memcpy(sorted, methods, (size_t)method_count * sizeof(*sorted));
		qsort(sorted, method_count, sizeof(*sorted), desc_cmp);
		for (rgc_u32 i = 0; i < method_count; i++) {
			wr32(buf + p, sorted[i].rid); p += 4;
			wr32(buf + p, sorted[i].body_offset); p += 4;
			wr32(buf + p, sorted[i].body_size); p += 4;
			wr32(buf + p, sorted[i].flags); p += 4;
			memcpy(buf + p, sorted[i].tag, RGC_TAG_SIZE); p += RGC_TAG_SIZE;
		}
		free(sorted);
	}

	wr32(buf + p, string_heap_size); p += 4;
	memcpy(buf + p, string_heap_tag, RGC_TAG_SIZE); p += RGC_TAG_SIZE;
	if (flags & RGC_FLAG_METADATA) {
		memcpy(buf + p, metadata_tag, RGC_TAG_SIZE);
		p += RGC_TAG_SIZE;
	}
	wr32(buf + p, RGC_SIGN_SIZE); p += 4;

	if (p + RGC_SIGN_SIZE != size) {
		free(buf);
		return RGC_E_OOB;
	}
	if (sign_secret) {
		rgc_sign(sign_secret, buf, p, buf + p);
	} else {
		/* unsigned build: callers that require signatures must reject. */
		memset(buf + p, 0, RGC_SIGN_SIZE);
	}

	*out = buf;
	*out_size = size;
	return RGC_OK;
}

int rgc_manifest_parse(const rgc_u8 *data, size_t size, RGCManifest *out)
{
	size_t p = 0;
	rgc_u64 last_off = 0;

	if (!data || !out || size < RGC_HEADER_FIXED + RGC_TRAILER_FIXED)
		return RGC_E_OOB;

	memset(out, 0, sizeof(*out));
	out->data = data;
	out->data_size = size;

	if (memcmp(data, RGC_MAGIC, 4) != 0)
		return RGC_E_VER;
	p = 4;
	out->stream_version = rd16(data + p); p += 2;
	out->min_reader = rd16(data + p); p += 2;
	out->flags = rd32(data + p); p += 4;
	out->build_id = rd64(data + p); p += 8;
	out->key_id = rd64(data + p); p += 8;
	out->sign_key_id = rd64(data + p); p += 8;
	out->wrap_alg = rd16(data + p); p += 2;
	out->key_blob_len = rd16(data + p); p += 2;
	if (out->key_blob_len > 64)
		return RGC_E_OOB;
	memcpy(out->salt, data + p, RGC_SALT_SIZE); p += RGC_SALT_SIZE;

	if (out->stream_version != RGC_STREAM_VERSION)
		return RGC_E_VER;
	if (out->min_reader > RGC_MIN_READER)
		return RGC_E_VER;
	if (p + out->key_blob_len + 4 > size)
		return RGC_E_OOB;

	out->key_blob = data + p;
	p += out->key_blob_len;

	out->method_count = rd32(data + p); p += 4;

	/* method_count * 32 must fit in the remaining bytes */
	if (out->method_count > (size - p) / RGC_METHOD_DESC_SIZE)
		return RGC_E_OOB;

	out->methods = data + p;
	for (rgc_u32 i = 0; i < out->method_count; i++) {
		const rgc_u8 *m = data + p + (size_t)i * RGC_METHOD_DESC_SIZE;
		rgc_u32 rid = rd32(m);
		rgc_u64 off = rd32(m + 4);
		rgc_u32 len = rd32(m + 8);
		if (rid == 0 || len == 0) {
			return RGC_E_OOB;
		}
		if (i && off < last_off) {
			return RGC_E_OOB;
		}
		last_off = off;
	}
	p += (size_t)out->method_count * RGC_METHOD_DESC_SIZE;

	if (p + 4 + RGC_TAG_SIZE + 4 + RGC_SIGN_SIZE > size)
		return RGC_E_OOB;

	out->string_heap_size = rd32(data + p); p += 4;
	memcpy(out->string_heap_tag, data + p, RGC_TAG_SIZE); p += RGC_TAG_SIZE;
	if (out->flags & RGC_FLAG_METADATA) {
		if (p + RGC_TAG_SIZE > size)
			return RGC_E_OOB;
		memcpy(out->metadata_tag, data + p, RGC_TAG_SIZE);
		p += RGC_TAG_SIZE;
	}
	out->sig_len = rd32(data + p); p += 4;

	if (out->sig_len != RGC_SIGN_SIZE)
		return RGC_E_SIG;
	if (p + out->sig_len != size)
		return RGC_E_OOB;

	out->signed_size = p;
	out->signature = data + p;
	return RGC_OK;
}

int rgc_manifest_verify(const RGCManifest *m, const rgc_u8 pub[RGC_SIGN_PUB_SIZE])
{
	if (!m || !m->signature || !pub)
		return RGC_E_ARG;
	return rgc_verify(pub, m->data, m->signed_size, m->signature);
}

const rgc_u8 *rgc_manifest_method_ptr(const RGCManifest *m, rgc_u32 index)
{
	if (!m || index >= m->method_count)
		return NULL;
	return m->methods + (size_t)index * RGC_METHOD_DESC_SIZE;
}

int rgc_manifest_find_method(const RGCManifest *m, rgc_u32 body_offset,
                             RGCMethodDesc *out, rgc_u32 *index)
{
	rgc_u32 lo = 0, hi;

	if (!m || !m->methods)
		return RGC_E_ARG;
	hi = m->method_count;
	while (lo < hi) {
		rgc_u32 mid = lo + (hi - lo) / 2;
		const rgc_u8 *p = m->methods + (size_t)mid * RGC_METHOD_DESC_SIZE;
		rgc_u32 off = rd32(p + 4);
		if (off == body_offset) {
			if (out) {
				out->rid = rd32(p);
				out->body_offset = off;
				out->body_size = rd32(p + 8);
				out->flags = rd32(p + 12);
				memcpy(out->tag, p + 16, RGC_TAG_SIZE);
			}
			if (index)
				*index = mid;
			return 1;
		}
		if (off < body_offset)
			lo = mid + 1;
		else
			hi = mid;
	}
	return 0;
}

/* ------------------------------------------------------------------ */
/* Bodies / strings                                                   */
/* ------------------------------------------------------------------ */

int rgc_encrypt_body(const rgc_u8 asm_key[RGC_KEY_SIZE], rgc_u64 build_id,
                     RGCMethodDesc *desc,
                     rgc_u8 *data)
{
	rgc_u8 body_key[RGC_KEY_SIZE];
	rgc_u8 nonce[RGC_NONCE_SIZE];
	rgc_u8 aad[12];
	int rc;

	if (!asm_key || !desc || !data || !desc->body_size)
		return RGC_E_ARG;

	rgc_derive_body_key(asm_key, desc->rid, body_key);
	rgc_body_nonce(build_id, desc->rid, nonce);
	rgc_body_aad(desc->body_offset, desc->body_size, desc->flags, aad);
	rc = rgc_aead_seal(body_key, nonce, aad, sizeof(aad),
	                   data, desc->body_size, data, desc->tag);
	rgc_wipe(body_key, sizeof(body_key));
	return rc;
}

int rgc_decrypt_body(const rgc_u8 asm_key[RGC_KEY_SIZE], rgc_u64 build_id,
                     const RGCMethodDesc *desc,
                     const rgc_u8 *cipher, rgc_u8 *plain)
{
	rgc_u8 body_key[RGC_KEY_SIZE];
	rgc_u8 nonce[RGC_NONCE_SIZE];
	rgc_u8 aad[12];
	int rc;

	if (!asm_key || !desc || !cipher || !plain || !desc->body_size)
		return RGC_E_ARG;

	rgc_derive_body_key(asm_key, desc->rid, body_key);
	rgc_body_nonce(build_id, desc->rid, nonce);
	rgc_body_aad(desc->body_offset, desc->body_size, desc->flags, aad);
	rc = rgc_aead_open(body_key, nonce, aad, sizeof(aad),
	                   cipher, desc->body_size, desc->tag, plain);
	rgc_wipe(body_key, sizeof(body_key));
	return rc;
}

int rgc_encrypt_string_heap(const rgc_u8 str_key[RGC_KEY_SIZE],
                            rgc_u64 build_id,
                            const rgc_u8 *plain, rgc_u32 plain_size,
                            rgc_u8 *cipher, rgc_u8 tag[RGC_TAG_SIZE])
{
	rgc_u8 nonce[RGC_NONCE_SIZE];
	rgc_u8 aad[12];
	if (!str_key || !tag || (!plain && plain_size) || (!cipher && plain_size))
		return RGC_E_ARG;
	rgc_string_nonce(build_id, nonce);
	rgc_string_aad(plain_size, build_id, aad);
	return rgc_aead_seal(str_key, nonce, aad, sizeof(aad),
	                     plain, plain_size, cipher, tag);
}

int rgc_decrypt_string_heap(const rgc_u8 str_key[RGC_KEY_SIZE],
                            rgc_u64 build_id,
                            const rgc_u8 *cipher, rgc_u32 plain_size,
                            const rgc_u8 tag[RGC_TAG_SIZE],
                            rgc_u8 *plain)
{
	rgc_u8 nonce[RGC_NONCE_SIZE];
	rgc_u8 aad[12];
	if (!str_key || !tag || (!cipher && plain_size) || (!plain && plain_size))
		return RGC_E_ARG;
	rgc_string_nonce(build_id, nonce);
	rgc_string_aad(plain_size, build_id, aad);
	return rgc_aead_open(str_key, nonce, aad, sizeof(aad),
	                     cipher, plain_size, tag, plain);
}

/* ------------------------------------------------------------------ */
/* Metadata stream encryption                                         */
/* ------------------------------------------------------------------ */

static int
metadata_copy_concat(rgc_u8 *dst, const rgc_u8 *table, rgc_u32 table_size,
                     const rgc_u8 *strings, rgc_u32 strings_size,
                     const rgc_u8 *blob, rgc_u32 blob_size)
{
	size_t off = 0;
	if (table_size) {
		memcpy(dst + off, table, table_size);
		off += table_size;
	}
	if (strings_size) {
		memcpy(dst + off, strings, strings_size);
		off += strings_size;
	}
	if (blob_size) {
		memcpy(dst + off, blob, blob_size);
		off += blob_size;
	}
	return RGC_OK;
}

static void
metadata_scatter(rgc_u8 *table, rgc_u32 table_size,
                 rgc_u8 *strings, rgc_u32 strings_size,
                 rgc_u8 *blob, rgc_u32 blob_size,
                 const rgc_u8 *src)
{
	size_t off = 0;
	if (table_size) {
		memcpy(table, src + off, table_size);
		off += table_size;
	}
	if (strings_size) {
		memcpy(strings, src + off, strings_size);
		off += strings_size;
	}
	if (blob_size) {
		memcpy(blob, src + off, blob_size);
		off += blob_size;
	}
}

int rgc_encrypt_metadata(const rgc_u8 metadata_key[RGC_KEY_SIZE],
                         rgc_u64 build_id,
                         rgc_u8 *table, rgc_u32 table_size,
                         rgc_u8 *strings, rgc_u32 strings_size,
                         rgc_u8 *blob, rgc_u32 blob_size,
                         rgc_u8 tag[RGC_TAG_SIZE])
{
	rgc_u8 nonce[RGC_NONCE_SIZE];
	rgc_u8 aad[RGC_METADATA_AAD_SIZE];
	rgc_u8 *tmp;
	rgc_u8 *out;
	size_t total;
	int rc;

	if (!metadata_key || !tag ||
	    (!table && table_size) || (!strings && strings_size) ||
	    (!blob && blob_size))
		return RGC_E_ARG;

	total = (size_t)table_size + strings_size + blob_size;
	if (!total) {
		memset(tag, 0, RGC_TAG_SIZE);
		return RGC_OK;
	}

	tmp = (rgc_u8 *)malloc(total);
	out = (rgc_u8 *)malloc(total);
	if (!tmp || !out) {
		free(tmp);
		free(out);
		return RGC_E_NOMEM;
	}
	metadata_copy_concat(tmp, table, table_size, strings, strings_size, blob, blob_size);
	rgc_metadata_nonce(build_id, nonce);
	rgc_metadata_aad(build_id, table_size, strings_size, blob_size, aad);
	rc = rgc_aead_seal(metadata_key, nonce, aad, sizeof(aad),
	                   tmp, total, out, tag);
	if (rc == RGC_OK)
		metadata_scatter(table, table_size, strings, strings_size,
		                 blob, blob_size, out);
	rgc_wipe(tmp, total);
	rgc_wipe(out, total);
	free(tmp);
	free(out);
	return rc;
}

int rgc_decrypt_metadata(const rgc_u8 metadata_key[RGC_KEY_SIZE],
                         rgc_u64 build_id,
                         rgc_u8 *table, rgc_u32 table_size,
                         rgc_u8 *strings, rgc_u32 strings_size,
                         rgc_u8 *blob, rgc_u32 blob_size,
                         const rgc_u8 tag[RGC_TAG_SIZE])
{
	rgc_u8 nonce[RGC_NONCE_SIZE];
	rgc_u8 aad[RGC_METADATA_AAD_SIZE];
	rgc_u8 *tmp;
	rgc_u8 *out;
	size_t total;
	int rc;

	if (!metadata_key || !tag ||
	    (!table && table_size) || (!strings && strings_size) ||
	    (!blob && blob_size))
		return RGC_E_ARG;

	total = (size_t)table_size + strings_size + blob_size;
	if (!total) {
		rgc_u8 zero[RGC_TAG_SIZE] = {0};
		return memcmp(tag, zero, RGC_TAG_SIZE) == 0 ? RGC_OK : RGC_E_TAG;
	}

	tmp = (rgc_u8 *)malloc(total);
	out = (rgc_u8 *)malloc(total);
	if (!tmp || !out) {
		free(tmp);
		free(out);
		return RGC_E_NOMEM;
	}
	metadata_copy_concat(tmp, table, table_size, strings, strings_size, blob, blob_size);
	rgc_metadata_nonce(build_id, nonce);
	rgc_metadata_aad(build_id, table_size, strings_size, blob_size, aad);
	rc = rgc_aead_open(metadata_key, nonce, aad, sizeof(aad),
	                   tmp, total, tag, out);
	if (rc == RGC_OK)
		metadata_scatter(table, table_size, strings, strings_size,
		                 blob, blob_size, out);
	rgc_wipe(tmp, total);
	rgc_wipe(out, total);
	free(tmp);
	free(out);
	return rc;
}

/* ------------------------------------------------------------------ */
/* Deterministic RNG / shuffle                                        */
/* ------------------------------------------------------------------ */

void rgc_rng_init(RGCRng *rng, const rgc_u8 master[RGC_KEY_SIZE],
                  const rgc_u8 salt[RGC_SALT_SIZE],
                  const rgc_u8 *domain, size_t domain_len)
{
	rgc_u8 seed[RGC_KEY_SIZE];

	if (!rng)
		return;
	memset(rng, 0, sizeof(*rng));
	if (rgc_hkdf_sha256(salt, RGC_SALT_SIZE, master, RGC_KEY_SIZE,
	                    domain, domain_len, seed, sizeof(seed)) != RGC_OK) {
		memcpy(seed, master, sizeof(seed));
	}
	memcpy(rng->key, seed, sizeof(seed));
	rng->counter = 0;
	rng->pos = 64;
	rgc_wipe(seed, sizeof(seed));
}

static void rng_refill(RGCRng *rng)
{
	static const rgc_u8 zero_nonce[12] = {0};
	crypto_chacha20_ietf(rng->buf, NULL, sizeof(rng->buf),
	                     rng->key, zero_nonce, (rgc_u32)rng->counter);
	rng->counter++;
	rng->pos = 0;
}

rgc_u32 rgc_rng_u32(RGCRng *rng)
{
	rgc_u32 v;
	if (!rng)
		return 0;
	if (rng->pos + 4 > (int)sizeof(rng->buf))
		rng_refill(rng);
	v = rd32(rng->buf + rng->pos);
	rng->pos += 4;
	return v;
}

rgc_u32 rgc_rng_below(RGCRng *rng, rgc_u32 bound)
{
	rgc_u32 r, threshold;
	if (bound == 0)
		return 0;
	threshold = (rgc_u32)(0u - bound) % bound;
	do {
		r = rgc_rng_u32(rng);
	} while (r < threshold);
	return r % bound;
}

void rgc_shuffle_u32(rgc_u32 *items, rgc_u32 count, RGCRng *rng)
{
	rgc_u32 i;
	if (!items || count < 2 || !rng)
		return;
	for (i = count - 1; i > 0; i--) {
		rgc_u32 j = rgc_rng_below(rng, i + 1);
		rgc_u32 t = items[i];
		items[i] = items[j];
		items[j] = t;
	}
}

void rgc_free(void *ptr)
{
	free(ptr);
}

/* ------------------------------------------------------------------ */
/* Self test                                                          */
/* ------------------------------------------------------------------ */

static int hex2bin(const char *hex, rgc_u8 *out, size_t out_len)
{
	size_t i;
	for (i = 0; i < out_len; i++) {
		unsigned v;
		if (sscanf(hex + i * 2, "%2x", &v) != 1)
			return -1;
		out[i] = (rgc_u8)v;
	}
	return 0;
}

#define CHECK(cond, msg) do { if (!(cond)) { rgc_log("selftest FAIL: %s", msg); return -1; } } while (0)

int rgc_selftest(void)
{
	/* SHA-256("abc") */
	static const char sha_abc[] =
		"ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";
	/* RFC 5869 A.1 */
	static const char hkdf_okm[] =
		"3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf"
		"34007208d5b887185865";
	/* RFC 8439 2.8.2 */
	static const char aead_key[] =
		"808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f";
	static const char aead_nonce[] = "070000004041424344454647";
	static const char aead_plain[] =
		"4c616469657320616e642047656e746c656d656e206f662074686520636c6173"
		"73206f66202739393a204966204920636f756c64206f6666657220796f75206f"
		"6e6c79206f6e652074697020666f7220746865206675747572652c2073756e73"
		"637265656e20776f756c642062652069742e";
	static const char aead_aad[] = "50515253c0c1c2c3c4c5c6c7";
	static const char aead_tag[] = "1ae10b594f09e26a7e902ecbd0600691";

	rgc_u8 out[64], key[RGC_KEY_SIZE], nonce[RGC_NONCE_SIZE];
	rgc_u8 aad[16], plain[256], cipher[256], tag[RGC_TAG_SIZE];
	rgc_u8 secret[RGC_SIGN_SECRET_SIZE], pub[RGC_SIGN_PUB_SIZE];
	rgc_u8 seed[RGC_KEY_SIZE];
	rgc_u8 master[RGC_KEY_SIZE], master2[RGC_KEY_SIZE], blob[RGC_KEYBLOB_SIZE];
	rgc_u8 asm_key[RGC_KEY_SIZE], str_key[RGC_KEY_SIZE];
	rgc_u8 *manifest = NULL;
	size_t manifest_size = 0;
	RGCManifest parsed;
	RGCMethodDesc desc, found;
	rgc_u32 idx;

	/* --- SHA-256 --- */
	rgc_sha256("abc", 3, out);
	{
		rgc_u8 expect[32];
		if (hex2bin(sha_abc, expect, 32) != 0) return -1;
		CHECK(memcmp(out, expect, 32) == 0, "SHA-256 known vector");
	}

	/* --- HKDF-SHA256 --- */
	{
		rgc_u8 ikm[22], salt[13], info[10], okm[42], expect[42];
		memset(ikm, 0x0b, sizeof(ikm));
		for (int i = 0; i < 13; i++) salt[i] = (rgc_u8)i;
		for (int i = 0; i < 10; i++) info[i] = (rgc_u8)(0xf0 + i);
		hex2bin(hkdf_okm, expect, 42);
		CHECK(rgc_hkdf_sha256(salt, sizeof(salt), ikm, sizeof(ikm),
		                      info, sizeof(info), okm, sizeof(okm)) == RGC_OK,
		      "HKDF returns OK");
		CHECK(memcmp(okm, expect, 42) == 0, "HKDF RFC 5869 vector");
	}

	/* --- AEAD (RFC 8439) --- */
	{
		size_t plen = strlen(aead_plain) / 2;
		size_t alen = strlen(aead_aad) / 2;
		hex2bin(aead_key, key, sizeof(key));
		hex2bin(aead_nonce, nonce, sizeof(nonce));
		hex2bin(aead_plain, plain, plen);
		hex2bin(aead_aad, aad, alen);
		CHECK(rgc_aead_seal(key, nonce, aad, alen, plain, plen, cipher, tag) == RGC_OK,
		      "AEAD seal");
		{
			rgc_u8 expect[16], dec[256];
			hex2bin(aead_tag, expect, 16);
			CHECK(memcmp(tag, expect, 16) == 0, "AEAD RFC 8439 tag");
			CHECK(rgc_aead_open(key, nonce, aad, alen, cipher, plen, tag, dec) == RGC_OK,
			      "AEAD open");
			CHECK(memcmp(dec, plain, plen) == 0, "AEAD round-trip");
			dec[0] ^= 1;
			tag[0] ^= 1;
			CHECK(rgc_aead_open(key, nonce, aad, alen, cipher, plen, tag, dec) == RGC_E_TAG,
			      "AEAD rejects bad tag");
		}
	}

	/* --- EdDSA --- */
	rgc_random(seed, sizeof(seed));
	rgc_sign_key_pair(seed, secret, pub);
	{
		rgc_u8 sig[RGC_SIGN_SIZE];
		rgc_sign(secret, (const rgc_u8 *)"hello", 5, sig);
		CHECK(rgc_verify(pub, (const rgc_u8 *)"hello", 5, sig) == RGC_OK,
		      "EdDSA verify");
		sig[0] ^= 1;
		CHECK(rgc_verify(pub, (const rgc_u8 *)"hello", 5, sig) == RGC_E_SIG,
		      "EdDSA rejects tampered signature");
	}

	/* --- key wrap --- */
	rgc_random(master, sizeof(master));
	CHECK(rgc_wrap_master(master, 0x1122334455667788ull, 1, blob) == RGC_OK,
	      "wrap master");
	CHECK(rgc_unwrap_master(blob, 0x1122334455667788ull, 1, master2) == RGC_OK,
	      "unwrap master");
	CHECK(memcmp(master, master2, sizeof(master)) == 0, "master round-trip");
	blob[3] ^= 1;
	CHECK(rgc_unwrap_master(blob, 0x1122334455667788ull, 1, master2) == RGC_E_TAG,
	      "unwrap rejects tampering");

	/* --- manifest --- */
	rgc_random(master, sizeof(master));
	CHECK(rgc_derive_asm_key(master, (const rgc_u8 *)"0123456789abcdef",
	                         "Assembly-CSharp", asm_key) == RGC_OK, "derive asm key");
	CHECK(rgc_derive_str_key(master, (const rgc_u8 *)"0123456789abcdef", str_key) == RGC_OK,
	      "derive str key");
	memset(&desc, 0, sizeof(desc));
	desc.rid = 7;
	desc.body_offset = 0x2000;
	desc.body_size = 32;
	desc.flags = RGC_METHOD_ENCRYPTED;
	memcpy(desc.tag, "0123456789abcdef", 16);
	CHECK(rgc_manifest_build(1234, 1, 1, RGC_WRAP_APPKEY, blob, RGC_KEYBLOB_SIZE,
	                         (const rgc_u8 *)"0123456789abcdef",
	                         RGC_FLAG_BODIES | RGC_FLAG_SIGNED,
	                         &desc, 1, 0, desc.tag, NULL, secret,
	                         &manifest, &manifest_size) == RGC_OK, "build manifest");
	CHECK(manifest_size == rgc_manifest_size(RGC_KEYBLOB_SIZE, 1, 0), "manifest size");
	CHECK(rgc_manifest_parse(manifest, manifest_size, &parsed) == RGC_OK, "parse manifest");
	CHECK(rgc_manifest_verify(&parsed, pub) == RGC_OK, "verify manifest");
	CHECK(rgc_manifest_find_method(&parsed, 0x2000, &found, &idx) == 1, "find method");
	CHECK(found.rid == 7 && found.body_size == 32, "method fields");
	CHECK(rgc_manifest_find_method(&parsed, 0x2001, &found, &idx) == 0, "missing method");
	manifest[manifest_size - 1] ^= 1;
	CHECK(rgc_manifest_verify(&parsed, pub) == RGC_E_SIG, "detect manifest tamper");
	rgc_free(manifest);

	/* --- body --- */
	{
		rgc_u8 body[64], body2[64];
		rgc_u8 body_key[RGC_KEY_SIZE];
		desc.rid = 7;
		desc.body_offset = 0x2000;
		desc.body_size = sizeof(body);
		desc.flags = RGC_METHOD_ENCRYPTED;
		for (size_t i = 0; i < sizeof(body); i++) body[i] = (rgc_u8)(i * 7 + 1);
		memcpy(body2, body, sizeof(body));
		CHECK(rgc_encrypt_body(asm_key, 1234, &desc, body) == RGC_OK, "encrypt body");
		CHECK(memcmp(body, body2, sizeof(body)) != 0, "body is encrypted");
		CHECK(rgc_decrypt_body(asm_key, 1234, &desc, body, body2) == RGC_OK, "decrypt body");
		for (size_t i = 0; i < sizeof(body); i++)
			CHECK(body2[i] == (rgc_u8)(i * 7 + 1), "body content");
		body[0] ^= 1;
		CHECK(rgc_decrypt_body(asm_key, 1234, &desc, body, body2) == RGC_E_TAG,
		      "body rejects tamper");
		(void)body_key;
	}

	/* --- string heap --- */
	{
		rgc_u8 sh[40], sh2[40];
		for (size_t i = 0; i < sizeof(sh); i++) sh[i] = (rgc_u8)(i + 3);
		CHECK(rgc_encrypt_string_heap(str_key, 1234, sh, sizeof(sh), sh2, tag) == RGC_OK,
		      "encrypt string heap");
		memset(sh, 0, sizeof(sh));
		CHECK(rgc_decrypt_string_heap(str_key, 1234, sh2, sizeof(sh), tag, sh) == RGC_OK,
		      "decrypt string heap");
		for (size_t i = 0; i < sizeof(sh); i++)
			CHECK(sh[i] == (rgc_u8)(i + 3), "string heap content");
	}

	/* --- metadata streams --- */
	{
		rgc_u8 mkey[RGC_KEY_SIZE];
		rgc_u8 table[32], strings[48], blob[24];
		rgc_u8 table2[32], strings2[48], blob2[24];
		for (size_t i = 0; i < sizeof(table); i++) table[i] = (rgc_u8)(i + 1);
		for (size_t i = 0; i < sizeof(strings); i++) strings[i] = (rgc_u8)(i * 3 + 7);
		for (size_t i = 0; i < sizeof(blob); i++) blob[i] = (rgc_u8)(i * 5 + 9);
		memcpy(table2, table, sizeof(table));
		memcpy(strings2, strings, sizeof(strings));
		memcpy(blob2, blob, sizeof(blob));
		CHECK(rgc_derive_metadata_key(master, (const rgc_u8 *)"0123456789abcdef",
		                              mkey) == RGC_OK, "derive metadata key");
		CHECK(rgc_encrypt_metadata(mkey, 1234, table, sizeof(table),
		                           strings, sizeof(strings), blob, sizeof(blob),
		                           tag) == RGC_OK, "encrypt metadata");
		CHECK(rgc_decrypt_metadata(mkey, 1234, table, sizeof(table),
		                           strings, sizeof(strings), blob, sizeof(blob),
		                           tag) == RGC_OK, "decrypt metadata");
		CHECK(memcmp(table, table2, sizeof(table)) == 0, "metadata table content");
		CHECK(memcmp(strings, strings2, sizeof(strings)) == 0, "metadata strings content");
		CHECK(memcmp(blob, blob2, sizeof(blob)) == 0, "metadata blob content");
		table[0] ^= 1;
		CHECK(rgc_decrypt_metadata(mkey, 1234, table, sizeof(table),
		                           strings, sizeof(strings), blob, sizeof(blob),
		                           tag) == RGC_E_TAG, "metadata rejects tamper");
		rgc_wipe(mkey, sizeof(mkey));
	}

	/* --- shuffle --- */
	{
		rgc_u32 a[16], b[16];
		RGCRng rng1, rng2;
		for (int i = 0; i < 16; i++) a[i] = b[i] = (rgc_u32)i;
		rgc_rng_init(&rng1, master, (const rgc_u8 *)"0123456789abcdef",
		             (const rgc_u8 *)"rdl2/order/7", 14);
		rgc_rng_init(&rng2, master, (const rgc_u8 *)"0123456789abcdef",
		             (const rgc_u8 *)"rdl2/order/7", 14);
		rgc_shuffle_u32(a, 16, &rng1);
		rgc_shuffle_u32(b, 16, &rng2);
		CHECK(memcmp(a, b, sizeof(a)) == 0, "shuffle deterministic");
		int same = 1;
		for (int i = 0; i < 16; i++) if (a[i] != (rgc_u32)i) same = 0;
		CHECK(!same, "shuffle actually permutes");
	}

	rgc_log("selftest OK");
	return 0;
}
