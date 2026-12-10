/*
 * RDL v2 runtime integration.
 *
 * Owns the per-image #RGC manifest state, the per-method plaintext cache and
 * the decrypted #US heap.  The on-disk format and all cryptography live in
 * mono/rg/rgcrypto; this file only binds them to MonoImage/MonoMethodHeader
 * lifetimes.
 */

#ifndef __MONO_RG_V2_H__
#define __MONO_RG_V2_H__

#include <mono/utils/mono-publib.h>
#include <mono/metadata/image.h>

MONO_BEGIN_DECLS

typedef struct _RGCImage RGCImage;

/* Parses/verifies #RGC, unwraps the per-build master, derives the assembly
 * key and decrypts #US.  Returns FALSE (and logs an RGC_* error) on any
 * integrity/format failure; the image must then be rejected.
 *
 * Called from load_metadata_ptrs() after load_tables(), with rgc pointing at
 * the #RGC stream inside image->raw_data. */
gboolean rg_v2_init(MonoImage *image, const guint8 *rgc, guint32 rgc_size);

/* RDL v2: decrypt metadata streams before load_tables.  #RGC and #RGT are
 * clear; the key comes from #RGC.keyBlob, so no assembly name is needed.
 * The function copies the metadata into an owned buffer, decrypts #~/#-,
 * #Strings and #Blob, and returns the #RGC pointer inside that copy.
 * Returns FALSE on auth/format failure; the image must then be rejected. */
gboolean rg_v2_prepare_metadata(MonoImage *image, guint32 metadata_size,
                                const guint8 *rgc, guint32 rgc_size,
                                const guint8 *rgt, guint32 rgt_size,
                                guint8 **new_rgc);

/* TRUE when this image carries a v2 manifest (set by rg_v2_init). */
gboolean rg_v2_active(MonoImage *image);

/* TRUE when body_offset (file offset = ptr - raw_data) is a v2 method body. */
gboolean rg_v2_has_body(MonoImage *image, guint32 body_offset);

/* Borrowed plaintext.  The entry is touched but no reference is taken; used
 * by the summary reader, whose result is consumed immediately. */
gboolean rg_v2_peek_body(MonoImage *image, guint32 body_offset,
                         const guint8 **plain, guint32 *size);

/* Reference-counted plaintext.  *cookie must be passed to
 * rg_v2_release_body() when the MonoMethodHeader dies. */
gboolean rg_v2_acquire_body(MonoImage *image, guint32 body_offset,
                            const guint8 **plain, guint32 *size,
                            gpointer *cookie);
void rg_v2_release_body(gpointer cookie);

/* Frees all cache entries and the decrypted #US heap. */
void rg_v2_cleanup(MonoImage *image);

MONO_END_DECLS

#endif /* __MONO_RG_V2_H__ */
