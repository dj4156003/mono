/*
 * RDL v2 runtime binding for MonoImage.
 */

#include "config.h"

#include <mono/metadata/metadata-internals.h>
#include <mono/metadata/row-indexes.h>
#include <mono/utils/mono-os-mutex.h>

#include "rg-v2.h"
#include "rg/rgcrypto/rgcrypto.h"
#include "rg/rgcrypto/rgcrypto_opmap.h"

#include <string.h>

#ifndef RG_V2_LRU_LIMIT
#define RG_V2_LRU_LIMIT 512
#endif

typedef struct _RGBodyEntry {
	guint32 offset;
	guint32 size;
	guint32 rid;
	guint8 *plain;
	gint32  refcount;
	guint64 last_use;
	struct _RGBodyEntry *prev;
	struct _RGBodyEntry *next;
	struct _RGCImage *owner;
} RGBodyEntry;

struct _RGCImage {
	MonoImage *image;
	RGCManifest manifest;
	guint8 asm_key[RGC_KEY_SIZE];
	guint8 codec;
	guint8 kdf_version;
	gboolean has_opmap;
	guint16 opcode_map[RGC_OPMAP_SIZE];
	guint64 build_id;
	guint64 key_id;
	guint32 flags;

	GHashTable *bodies;
	RGBodyEntry *head;
	RGBodyEntry *tail;
	guint32 body_count;
	guint64 use_counter;

	mono_mutex_t lock;

	guint8 *us_plain;
	guint32 us_size;
};

static guint32
rg_v2_rd32(const guint8 *p)
{
	return (guint32)p[0] | ((guint32)p[1] << 8) |
	       ((guint32)p[2] << 16) | ((guint32)p[3] << 24);
}

static gboolean
rg_v2_check_bounds(MonoImage *image, guint32 offset, guint32 size)
{
	if (!image || !image->raw_data)
		return FALSE;
	if (offset > image->raw_data_len)
		return FALSE;
	if (size > image->raw_data_len - offset)
		return FALSE;
	return TRUE;
}

static char
rg_v2_lower(char c)
{
	return (c >= 'A' && c <= 'Z') ? (char)(c - 'A' + 'a') : c;
}

static void
rg_v2_asm_name(MonoImage *image, char *buf, size_t buflen)
{
	MonoTableInfo *t = &image->tables[MONO_TABLE_ASSEMBLY];
	const char *name = NULL;

	if (!buf || !buflen)
		return;
	buf[0] = 0;

	if (t->rows > 0 && t->base) {
		guint32 cols[MONO_ASSEMBLY_SIZE];
		mono_metadata_decode_row(t, 0, cols, MONO_ASSEMBLY_SIZE);
		name = mono_metadata_string_heap(image, cols[MONO_ASSEMBLY_NAME]);
	}
	if (!name || !name[0])
		name = image->module_name ? image->module_name : image->name;
	if (!name)
		return;

	{
		const char *base = name;
		const char *slash = strrchr(name, '/');
		const char *bslash = strrchr(name, '\\');
		size_t len;
		if (slash)
			base = slash + 1;
		if (bslash && bslash + 1 > base)
			base = bslash + 1;
		len = strlen(base);
		if (len > 4 && base[len - 4] == '.') {
			char a = rg_v2_lower(base[len - 3]);
			char b = rg_v2_lower(base[len - 2]);
			char c = rg_v2_lower(base[len - 1]);
			if ((a == 'd' && b == 'l' && c == 'l') ||
			    (a == 'r' && b == 'd' && c == 'l') ||
			    (a == 'm' && b == 'd' && c == 'l'))
				len -= 4;
		}
		if (len >= buflen)
			len = buflen - 1;
		for (size_t i = 0; i < len; i++)
			buf[i] = rg_v2_lower(base[i]);
		buf[len] = 0;
	}
}

static void
rg_v2_entry_unlink(RGCImage *rgc, RGBodyEntry *e)
{
	if (e->prev)
		e->prev->next = e->next;
	else
		rgc->head = e->next;
	if (e->next)
		e->next->prev = e->prev;
	else
		rgc->tail = e->prev;
	e->prev = e->next = NULL;
}

static void
rg_v2_entry_link_head(RGCImage *rgc, RGBodyEntry *e)
{
	e->prev = NULL;
	e->next = rgc->head;
	if (rgc->head)
		rgc->head->prev = e;
	rgc->head = e;
	if (!rgc->tail)
		rgc->tail = e;
}

static void
rg_v2_entry_touch(RGCImage *rgc, RGBodyEntry *e)
{
	e->last_use = ++rgc->use_counter;
	if (rgc->head == e)
		return;
	rg_v2_entry_unlink(rgc, e);
	rg_v2_entry_link_head(rgc, e);
}

static void
rg_v2_entry_free(RGBodyEntry *e)
{
	if (!e)
		return;
	if (e->plain) {
		rgc_wipe(e->plain, e->size);
		g_free(e->plain);
	}
	g_free(e);
}

static void
rg_v2_evict_locked(RGCImage *rgc, RGBodyEntry *keep)
{
	RGBodyEntry *e = rgc->tail;
	while (rgc->body_count > RG_V2_LRU_LIMIT && e) {
		RGBodyEntry *prev = e->prev;
		if (e != keep && e->refcount == 0) {
			g_hash_table_remove(rgc->bodies, GUINT_TO_POINTER(e->offset));
			rg_v2_entry_unlink(rgc, e);
			rgc->body_count--;
			rg_v2_entry_free(e);
		}
		e = prev;
	}
}

static RGBodyEntry *
rg_v2_decrypt_locked(RGCImage *rgc, const RGCMethodDesc *desc, gboolean *ok)
{
	RGBodyEntry *e;
	guint8 *plain;

	*ok = FALSE;
	plain = (guint8 *)g_malloc0(desc->body_size);
	if (!plain)
		return NULL;

	if (rgc_decrypt_body(rgc->asm_key, rgc->build_id, desc,
	                     (const guint8 *)rgc->image->raw_data + desc->body_offset,
	                     plain) != RGC_OK) {
		rgc_wipe(plain, desc->body_size);
		g_free(plain);
		g_warning("rgdll: RGC_E_TAG body authentication failed in %s (rid %u, offset 0x%x)",
		          rgc->image->name ? rgc->image->name : "?", desc->rid, desc->body_offset);
		return NULL;
	}

	if (rgc->has_opmap &&
	    !rgc_opmap_decode_body(plain, desc->body_size, rgc->opcode_map)) {
		rgc_wipe(plain, desc->body_size);
		g_free(plain);
		g_warning("rgdll: RGC_E_OOB failed to decode per-build opcode map in %s (rid %u)",
		          rgc->image->name ? rgc->image->name : "?", desc->rid);
		return NULL;
	}

	e = g_new0(RGBodyEntry, 1);
	e->offset = desc->body_offset;
	e->size = desc->body_size;
	e->rid = desc->rid;
	e->plain = plain;
	e->refcount = 0;
	e->owner = rgc;
	rg_v2_entry_link_head(rgc, e);
	rgc->body_count++;
	g_hash_table_insert(rgc->bodies, GUINT_TO_POINTER(e->offset), e);
	*ok = TRUE;
	return e;
}

static RGBodyEntry *
rg_v2_lookup_locked(RGCImage *rgc, guint32 offset)
{
	return (RGBodyEntry *)g_hash_table_lookup(rgc->bodies, GUINT_TO_POINTER(offset));
}

gboolean
rg_v2_prepare_metadata(MonoImage *image, guint32 metadata_size,
                       const guint8 *rgc_data, guint32 rgc_size,
                       const guint8 *rgt_data, guint32 rgt_size,
                       guint8 **new_rgc)
{
	RGCManifest manifest;
	guint8 master[RGC_KEY_SIZE];
	guint8 metadata_key[RGC_KEY_SIZE];
	guint8 *copy;
	guint8 *table;
	guint8 *strings;
	guint8 *blob;
	const guint8 *orig;
	guint32 table_off, strings_off, blob_off, rgc_off;
	guint32 us_off = 0, guid_off = 0, pdb_off = 0;
	gboolean has_us = FALSE, has_guid = FALSE, has_pdb = FALSE;
	int rc;

	if (!image || !image->raw_metadata || !rgc_data || !rgc_size ||
	    !rgt_data || rgt_size < RGC_TAG_SIZE || !new_rgc)
		return FALSE;
	if (image->rgc_metadata_plain) {
		/* Already prepared; callers only need the #RGC pointer. */
		*new_rgc = (guint8 *)rgc_data;
		return TRUE;
	}
	if (metadata_size == 0)
		return FALSE;

	rc = rgc_manifest_parse(rgc_data, rgc_size, &manifest);
	if (rc != RGC_OK) {
		g_warning("rgdll: invalid #RGC manifest for metadata in %s: %s",
		          image->name ? image->name : "?", rgc_strerror(rc));
		return FALSE;
	}
	const rgc_u8 *sign_pub = rgc_sign_pub(manifest.sign_key_id);
	if (!sign_pub) {
		g_warning("rgdll: unknown signing key generation %" G_GUINT64_FORMAT
		          " for metadata in %s", manifest.sign_key_id,
		          image->name ? image->name : "?");
		return FALSE;
	}
	rc = rgc_manifest_verify(&manifest, sign_pub);
	if (rc != RGC_OK) {
		g_warning("rgdll: RGC_E_SIG #RGC signature verification failed for metadata in %s",
		          image->name ? image->name : "?");
		return FALSE;
	}
	if (!(manifest.flags & RGC_FLAG_METADATA)) {
		g_warning("rgdll: #RGT present but #RGC metadata flag is missing in %s",
		          image->name ? image->name : "?");
		return FALSE;
	}
	if (manifest.wrap_alg != RGC_WRAP_APPKEY ||
	    manifest.key_blob_len != RGC_KEYBLOB_SIZE) {
		g_warning("rgdll: RGC_E_KEY unsupported metadata key wrap in %s",
		          image->name ? image->name : "?");
		return FALSE;
	}
	rc = rgc_unwrap_master(manifest.key_blob, manifest.build_id,
	                       manifest.key_id, master);
	if (rc != RGC_OK) {
		rgc_wipe(master, sizeof(master));
		g_warning("rgdll: RGC_E_KEY failed to unwrap metadata master in %s",
		          image->name ? image->name : "?");
		return FALSE;
	}
	rc = rgc_derive_metadata_key(master, manifest.salt, metadata_key);
	rgc_wipe(master, sizeof(master));
	if (rc != RGC_OK) {
		rgc_wipe(metadata_key, sizeof(metadata_key));
		g_warning("rgdll: RGC_E_KEY metadata key derivation failed in %s",
		          image->name ? image->name : "?");
		return FALSE;
	}

	orig = (const guint8 *)image->raw_metadata;
	table = (guint8 *)image->heap_tables.data;
	strings = (guint8 *)image->heap_strings.data;
	blob = (guint8 *)image->heap_blob.data;
	if (!table || !strings || !blob ||
	    table < orig || strings < orig || blob < orig) {
		rgc_wipe(metadata_key, sizeof(metadata_key));
		return FALSE;
	}
	table_off = (guint32)(table - orig);
	strings_off = (guint32)(strings - orig);
	blob_off = (guint32)(blob - orig);
	if (rgc_data < orig) {
		rgc_wipe(metadata_key, sizeof(metadata_key));
		return FALSE;
	}
	rgc_off = (guint32)(rgc_data - orig);
	if (image->heap_us.data) {
		if ((const guint8 *)image->heap_us.data < orig) {
			rgc_wipe(metadata_key, sizeof(metadata_key));
			return FALSE;
		}
		us_off = (guint32)((const guint8 *)image->heap_us.data - orig);
		has_us = TRUE;
	}
	if (image->heap_guid.data) {
		if ((const guint8 *)image->heap_guid.data < orig) {
			rgc_wipe(metadata_key, sizeof(metadata_key));
			return FALSE;
		}
		guid_off = (guint32)((const guint8 *)image->heap_guid.data - orig);
		has_guid = TRUE;
	}
	if (image->heap_pdb.data) {
		if ((const guint8 *)image->heap_pdb.data < orig) {
			rgc_wipe(metadata_key, sizeof(metadata_key));
			return FALSE;
		}
		pdb_off = (guint32)((const guint8 *)image->heap_pdb.data - orig);
		has_pdb = TRUE;
	}
	if (table_off > metadata_size || strings_off > metadata_size ||
	    blob_off > metadata_size || rgc_off > metadata_size ||
	    (has_us && (us_off > metadata_size ||
	                image->heap_us.size > metadata_size - us_off)) ||
	    (has_guid && (guid_off > metadata_size ||
	                  image->heap_guid.size > metadata_size - guid_off)) ||
	    (has_pdb && (pdb_off > metadata_size ||
	                 image->heap_pdb.size > metadata_size - pdb_off)) ||
	    image->heap_tables.size > metadata_size - table_off ||
	    image->heap_strings.size > metadata_size - strings_off ||
	    image->heap_blob.size > metadata_size - blob_off ||
	    rgc_size > metadata_size - rgc_off) {
		rgc_wipe(metadata_key, sizeof(metadata_key));
		return FALSE;
	}

	copy = (guint8 *)g_malloc(metadata_size);
	if (!copy) {
		rgc_wipe(metadata_key, sizeof(metadata_key));
		return FALSE;
	}
	memcpy(copy, orig, metadata_size);

	if (memcmp(manifest.metadata_tag, rgt_data, RGC_TAG_SIZE) != 0) {
		rgc_wipe(metadata_key, sizeof(metadata_key));
		rgc_wipe(copy, metadata_size);
		g_free(copy);
		g_warning("rgdll: #RGT tag does not match signed #RGC tag in %s",
		          image->name ? image->name : "?");
		return FALSE;
	}
	rc = rgc_decrypt_metadata(metadata_key, manifest.build_id,
	                          copy + table_off, image->heap_tables.size,
	                          copy + strings_off, image->heap_strings.size,
	                          copy + blob_off, image->heap_blob.size,
	                          manifest.metadata_tag);
	rgc_wipe(metadata_key, sizeof(metadata_key));
	if (rc != RGC_OK) {
		g_warning("rgdll: RGC_E_TAG metadata authentication failed in %s",
		          image->name ? image->name : "?");
		rgc_wipe(copy, metadata_size);
		g_free(copy);
		return FALSE;
	}

	/* All stream pointers currently point into raw_metadata.  Move them to
	 * the owned plaintext copy before load_tables() consumes them. */
	image->heap_tables.data = (const char *)(copy + table_off);
	image->heap_strings.data = (const char *)(copy + strings_off);
	image->heap_blob.data = (const char *)(copy + blob_off);
	if (has_us)
		image->heap_us.data = (const char *)(copy + us_off);
	if (has_guid)
		image->heap_guid.data = (const char *)(copy + guid_off);
	if (has_pdb)
		image->heap_pdb.data = (const char *)(copy + pdb_off);

	image->rgc_metadata_plain = copy;
	image->rgc_metadata_plain_size = metadata_size;
	image->raw_metadata = (char *)copy;
	*new_rgc = copy + rgc_off;
	return TRUE;
}

gboolean
rg_v2_active(MonoImage *image)
{
	return image && image->rgc != NULL;
}

gboolean
rg_v2_has_body(MonoImage *image, guint32 body_offset)
{
	RGCMethodDesc desc;
	if (!image || !image->rgc)
		return FALSE;
	return rgc_manifest_find_method(&image->rgc->manifest, body_offset, &desc, NULL) == 1;
}

gboolean
rg_v2_init(MonoImage *image, const guint8 *rgc_data, guint32 rgc_size)
{
	RGCImage *rgc;
	RGCManifest manifest;
	guint8 master[RGC_KEY_SIZE];
	guint8 str_key[RGC_KEY_SIZE];
	char asm_name[256];
	int rc;

	if (!image || !rgc_data || !rgc_size)
		return FALSE;

	rc = rgc_manifest_parse(rgc_data, rgc_size, &manifest);
	if (rc != RGC_OK) {
		g_warning("rgdll: invalid #RGC manifest in %s: %s",
		          image->name ? image->name : "?", rgc_strerror(rc));
		return FALSE;
	}

	const rgc_u8 *sign_pub = rgc_sign_pub(manifest.sign_key_id);
	if (!sign_pub) {
		g_warning("rgdll: unknown signing key generation %" G_GUINT64_FORMAT " in %s",
		          manifest.sign_key_id, image->name ? image->name : "?");
		return FALSE;
	}
	rc = rgc_manifest_verify(&manifest, sign_pub);
	if (rc != RGC_OK) {
		g_warning("rgdll: RGC_E_SIG #RGC signature verification failed in %s (build %" G_GUINT64_FORMAT ", key %" G_GUINT64_FORMAT ", signKey %" G_GUINT64_FORMAT ")",
		          image->name ? image->name : "?", manifest.build_id, manifest.key_id,
		          manifest.sign_key_id);
		return FALSE;
	}

	if (manifest.wrap_alg == RGC_WRAP_SERVER) {
		/* Phase 2 Tier B.  Hook point only; no server callback in Phase 1. */
		g_warning("rgdll: RGC_E_KEY Tier B key delivery is not implemented in %s",
		          image->name ? image->name : "?");
		return FALSE;
	}
	if (manifest.wrap_alg != RGC_WRAP_APPKEY ||
	    manifest.key_blob_len != RGC_KEYBLOB_SIZE) {
		g_warning("rgdll: RGC_E_KEY unsupported key wrap in %s (alg %u len %u)",
		          image->name ? image->name : "?", manifest.wrap_alg,
		          manifest.key_blob_len);
		return FALSE;
	}

	rc = rgc_unwrap_master(manifest.key_blob, manifest.build_id,
	                       manifest.key_id, master);
	if (rc != RGC_OK) {
		g_warning("rgdll: RGC_E_KEY failed to unwrap master key in %s: %s",
		          image->name ? image->name : "?", rgc_strerror(rc));
		return FALSE;
	}

	rg_v2_asm_name(image, asm_name, sizeof(asm_name));

	rgc = g_new0(RGCImage, 1);
	rgc->image = image;
	rgc->manifest = manifest;
	rgc->build_id = manifest.build_id;
	rgc->key_id = manifest.key_id;
	rgc->flags = manifest.flags;

	rc = rgc_derive_asm_key(master, manifest.salt, asm_name, rgc->asm_key);
	if (rc == RGC_OK)
		rc = rgc_derive_str_key(master, manifest.salt, str_key);

	rgc->codec = (guint8)((manifest.flags >> RGC_FLAG_CODEC_SHIFT) & RGC_FLAG_CODEC_MASK);
	rgc->kdf_version = (guint8)((manifest.flags >> RGC_FLAG_KDF_SHIFT) & RGC_FLAG_KDF_MASK);
	if (rc == RGC_OK && rgc->codec == RGC_CODEC_OPMAP) {
		if (rgc->kdf_version != RGC_OPMAP_KDF_V1) {
			rc = RGC_E_VER;
		} else if (rgc_opmap_build(master, manifest.salt, manifest.build_id,
		                            NULL, rgc->opcode_map) != RGC_OK) {
			rc = RGC_E_KEY;
		} else {
			rgc->has_opmap = TRUE;
		}
	} else if (rc == RGC_OK && rgc->codec != RGC_CODEC_PLAIN) {
		rc = RGC_E_VER;
	}

	rgc_wipe(master, sizeof(master));
	if (rc != RGC_OK) {
		g_warning("rgdll: RGC_E_KEY key derivation failed in %s",
		          image->name ? image->name : "?");
		g_free(rgc);
		rgc_wipe(str_key, sizeof(str_key));
		return FALSE;
	}

	rgc->bodies = g_hash_table_new(g_direct_hash, g_direct_equal);
	mono_os_mutex_init_recursive(&rgc->lock);

	image->rgc = rgc;

	/* #US: [u32 plainSize][u32 flags][ciphertext] */
	if (manifest.flags & RGC_FLAG_STRINGS) {
		MonoStreamHeader *us = &image->heap_us;
		const guint8 *ct;
		guint32 plain_size;
		guint8 *plain;

		if (!us->data || us->size < 8) {
			g_warning("rgdll: RGC_E_OOB encrypted #US is missing in %s",
			          image->name ? image->name : "?");
			goto fail;
		}
		plain_size = rg_v2_rd32((const guint8 *)us->data);
		if (plain_size > us->size - 8 || plain_size != manifest.string_heap_size) {
			g_warning("rgdll: RGC_E_OOB encrypted #US size mismatch in %s (%u/%u)",
			          image->name ? image->name : "?", plain_size,
			          manifest.string_heap_size);
			goto fail;
		}
		plain = (guint8 *)g_malloc0(plain_size ? plain_size : 1);
		ct = (const guint8 *)us->data + 8;
		rc = rgc_decrypt_string_heap(str_key, rgc->build_id, ct,
		                             plain_size, manifest.string_heap_tag, plain);
		if (rc != RGC_OK) {
			rgc_wipe(plain, plain_size);
			g_free(plain);
			g_warning("rgdll: RGC_E_TAG #US authentication failed in %s",
			          image->name ? image->name : "?");
			goto fail;
		}
		rgc->us_plain = plain;
		rgc->us_size = plain_size;
		image->heap_us.data = (const char *)plain;
		image->heap_us.size = plain_size;
	}

	rgc_wipe(str_key, sizeof(str_key));
	return TRUE;

fail:
	rgc_wipe(str_key, sizeof(str_key));
	rg_v2_cleanup(image);
	return FALSE;
}

gboolean
rg_v2_peek_body(MonoImage *image, guint32 body_offset,
                const guint8 **plain, guint32 *size)
{
	RGCImage *rgc;
	RGBodyEntry *e;
	RGCMethodDesc desc;

	if (!image || !image->rgc || !plain || !size)
		return FALSE;
	rgc = image->rgc;

	mono_os_mutex_lock(&rgc->lock);
	e = rg_v2_lookup_locked(rgc, body_offset);
	if (!e) {
		gboolean ok = FALSE;
		if (rgc_manifest_find_method(&rgc->manifest, body_offset, &desc, NULL) != 1 ||
		    !rg_v2_check_bounds(image, desc.body_offset, desc.body_size)) {
			mono_os_mutex_unlock(&rgc->lock);
			return FALSE;
		}
		e = rg_v2_decrypt_locked(rgc, &desc, &ok);
		if (!ok) {
			mono_os_mutex_unlock(&rgc->lock);
			return FALSE;
		}
	} else {
		rg_v2_entry_touch(rgc, e);
	}
	*plain = e->plain;
	*size = e->size;
	/* Keep the just-returned body alive even when the cache is full of
	 * entries currently referenced by MethodHeaders.  The previous code ran
	 * the LRU eviction inside rg_v2_decrypt_locked(), before the caller
	 * observed the entry; when every older entry was pinned, the new entry
	 * was evicted and the caller received a dangling pointer. */
	rg_v2_evict_locked(rgc, e);
	mono_os_mutex_unlock(&rgc->lock);
	return TRUE;
}

gboolean
rg_v2_acquire_body(MonoImage *image, guint32 body_offset,
                   const guint8 **plain, guint32 *size,
                   gpointer *cookie)
{
	RGCImage *rgc;
	RGBodyEntry *e;
	RGCMethodDesc desc;

	if (!image || !image->rgc || !plain || !size || !cookie)
		return FALSE;
	rgc = image->rgc;
	*cookie = NULL;

	mono_os_mutex_lock(&rgc->lock);
	e = rg_v2_lookup_locked(rgc, body_offset);
	if (e) {
		e->refcount++;
		rg_v2_entry_touch(rgc, e);
		rg_v2_evict_locked(rgc, e);
	} else {
		gboolean ok = FALSE;
		if (rgc_manifest_find_method(&rgc->manifest, body_offset, &desc, NULL) != 1 ||
		    !rg_v2_check_bounds(image, desc.body_offset, desc.body_size)) {
			mono_os_mutex_unlock(&rgc->lock);
			return FALSE;
		}
		e = rg_v2_decrypt_locked(rgc, &desc, &ok);
		if (!ok) {
			mono_os_mutex_unlock(&rgc->lock);
			return FALSE;
		}
		e->refcount = 1;
		rg_v2_evict_locked(rgc, e);
	}
	*plain = e->plain;
	*size = e->size;
	*cookie = e;
	mono_os_mutex_unlock(&rgc->lock);
	return TRUE;
}

void
rg_v2_release_body(gpointer cookie)
{
	RGBodyEntry *e = (RGBodyEntry *)cookie;
	RGCImage *rgc;

	if (!e)
		return;
	rgc = e->owner;
	if (!rgc)
		return;
	mono_os_mutex_lock(&rgc->lock);
	if (e->owner == rgc && e->refcount > 0) {
		e->refcount--;
		rg_v2_entry_touch(rgc, e);
		rg_v2_evict_locked(rgc, NULL);
	}
	mono_os_mutex_unlock(&rgc->lock);
}

void
rg_v2_cleanup(MonoImage *image)
{
	RGCImage *rgc;
	RGBodyEntry *e, *next;

	if (!image || !image->rgc)
		return;
	rgc = image->rgc;

	mono_os_mutex_lock(&rgc->lock);
	e = rgc->head;
	while (e) {
		next = e->next;
		if (e->refcount > 0) {
			/* A MethodHeader still owns this body (image unload with a live
			 * JIT header).  Detach it and leak the small buffer rather than
			 * risk a use-after-free in mono_metadata_free_mh(). */
			e->owner = NULL;
		} else {
			rg_v2_entry_free(e);
		}
		e = next;
	}
	rgc->head = rgc->tail = NULL;
	rgc->body_count = 0;
	if (rgc->bodies)
		g_hash_table_destroy(rgc->bodies);
	rgc->bodies = NULL;
	mono_os_mutex_unlock(&rgc->lock);
	mono_os_mutex_destroy(&rgc->lock);

	if (rgc->us_plain) {
		rgc_wipe(rgc->us_plain, rgc->us_size);
		g_free(rgc->us_plain);
		rgc->us_plain = NULL;
	}
	rgc_wipe(rgc, sizeof(*rgc));
	g_free(rgc);
	image->rgc = NULL;
}
