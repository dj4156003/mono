/*
 * Per-build CEE opcode mapping (RDL v2 codec 2).
 *
 * The on-disk method body is encrypted by AEAD and, before encryption, every
 * opcode byte is substituted with a per-build mapped byte.  Operands, branch
 * offsets, EH and localsig tokens are unchanged, and the substitution is
 * 1:1 inside the same ECMA operand class, so the method size and all IL
 * offsets are identical.
 *
 * This is NOT a new VM and NOT a second IL format: after AEAD decryption the
 * runtime translates the private body buffer back to canonical CEE in one
 * linear pass, then the existing JIT/interpreter/AOT frontends run unchanged.
 *
 * The mapping table is never stored in the rdl.  It is derived from:
 *
 *     seed  = HKDF-SHA256(master, salt, "rdl2/opmap/" || u32le(buildId))
 *     table = Fisher-Yates per operand group
 *
 * Supported table versions:
 *   codec 0 : no opcode mapping (plain CEE)
 *   codec 2 : per-build mapping, kdfVersion 1
 */

#ifndef __RGC_OPMAP_H__
#define __RGC_OPMAP_H__

#include "rgcrypto.h"
#include "metadata/opcodes.h"

#ifdef __cplusplus
extern "C" {
#endif

#define RGC_OPMAP_SIZE      512
#define RGC_OPMAP_CODEC     2
#define RGC_OPMAP_KDF_V1    1

/* build c2m (canonical index -> mapped byte index) and m2c (mapped index ->
 * canonical index).  Either output may be NULL if the caller does not need
 * it.  Both arrays are 512 entries; 0..255 are one-byte opcodes, 256..511 are
 * the second byte after the 0xFE prefix. */
int rgc_opmap_build(const rgc_u8 master[RGC_KEY_SIZE],
                    const rgc_u8 salt[RGC_SALT_SIZE],
                    rgc_u64 build_id,
                    rgc_u16 c2m[RGC_OPMAP_SIZE],
                    rgc_u16 m2c[RGC_OPMAP_SIZE]);

/* Encode a canonical CEE code region in place (used by RGILTool before AEAD
 * encryption).  c2m must come from rgc_opmap_build.  Returns 1 on success. */
int rgc_opmap_encode_code(rgc_u8 *code, rgc_u32 code_size,
                          const rgc_u16 c2m[RGC_OPMAP_SIZE]);

/* Decode a mapped code region back to canonical CEE in place.  m2c must come
 * from rgc_opmap_build.  Returns 1 on success. */
int rgc_opmap_decode_code(rgc_u8 *code, rgc_u32 code_size,
                          const rgc_u16 m2c[RGC_OPMAP_SIZE]);

/* Locate [code_offset, code_offset+code_size) inside a standard tiny/fat
 * method body.  Returns 1 on success. */
int rgc_opmap_body_code_range(const rgc_u8 *body, rgc_u32 body_size,
                              rgc_u32 *code_offset, rgc_u32 *code_size);

/* Decode/encode the code region of a whole method body (header + code + EH).
 * EH and header bytes are untouched. */
int rgc_opmap_decode_body(rgc_u8 *body, rgc_u32 body_size,
                          const rgc_u16 m2c[RGC_OPMAP_SIZE]);
int rgc_opmap_encode_body(rgc_u8 *body, rgc_u32 body_size,
                          const rgc_u16 c2m[RGC_OPMAP_SIZE]);

/* Debug/selftest: returns the group id used for a canonical opcode index, or
 * 0 when the opcode is fixed (prefix/invalid/switch). */
int rgc_opmap_group_of(int canonical_index);

#ifdef __cplusplus
}
#endif

#endif /* __RGC_OPMAP_H__ */
