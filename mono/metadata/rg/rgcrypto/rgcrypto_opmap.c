/*
 * Per-build CEE opcode mapping implementation.  See rgcrypto_opmap.h.
 */

#include "rgcrypto_opmap.h"

#include <string.h>

static rgc_u32
opmap_read32(const rgc_u8 *p)
{
	return (rgc_u32)p[0] | ((rgc_u32)p[1] << 8) |
	       ((rgc_u32)p[2] << 16) | ((rgc_u32)p[3] << 24);
}

int
rgc_opmap_group_of(int canonical_index)
{
	const MonoOpcode *op;

	if (canonical_index < 0 || canonical_index > MONO_CEE_LAST ||
	    canonical_index >= RGC_OPMAP_SIZE)
		return 0;
	/* 0xFE is the two-byte prefix byte, not an opcode of its own. */
	if (canonical_index == 0xfe)
		return 0;

	op = &mono_opcodes[canonical_index];
	/* Gaps in the table have opval 0; valid entries are index-aligned. */
	if ((int)op->opval != canonical_index)
		return 0;
	/* Prefixes bind to the following instruction; keep them fixed. */
	if (op->flow_type == MONO_FLOW_META)
		return 0;
	/* There is only one switch opcode; no point in a one-element group. */
	if (op->argument == MonoInlineSwitch)
		return 0;

	return (canonical_index < 256 ? 1 : 33) + (int)op->argument;
}

static int
opmap_insn_size(int canonical_index, const rgc_u8 *p, const rgc_u8 *end)
{
	const MonoOpcode *op;
	size_t size = 0;

	if (canonical_index < 0 || canonical_index > MONO_CEE_LAST ||
	    canonical_index >= RGC_OPMAP_SIZE)
		return 0;
	op = &mono_opcodes[canonical_index];

	switch (op->argument) {
	case MonoInlineNone:
		size = 1;
		break;
	case MonoInlineString:
	case MonoInlineType:
	case MonoInlineField:
	case MonoInlineMethod:
	case MonoInlineTok:
	case MonoInlineSig:
	case MonoShortInlineR:
	case MonoInlineI:
	case MonoInlineBrTarget:
		size = 5;
		break;
	case MonoInlineVar:
		size = 3;
		break;
	case MonoShortInlineVar:
	case MonoShortInlineI:
	case MonoShortInlineBrTarget:
		size = 2;
		break;
	case MonoInlineR:
	case MonoInlineI8:
		size = 9;
		break;
	case MonoInlineSwitch: {
		rgc_u32 count;
		if ((size_t)(end - p) < 5)
			return 0;
		count = opmap_read32(p + 1);
		if (count > (rgc_u32)(((size_t)(end - p) - 5) / 4))
			return 0;
		size = 5 + (size_t)count * 4;
		break;
	}
	default:
		return 0;
	}

	/* For two-byte opcodes (0xFE xx), p points at the 0xFE prefix while the
	 * size table above counts from the second byte. */
	if (canonical_index >= 256)
		size += 1;

	if ((size_t)(end - p) < size)
		return 0;
	return (int)size;
}

int
rgc_opmap_build(const rgc_u8 master[RGC_KEY_SIZE],
                const rgc_u8 salt[RGC_SALT_SIZE],
                rgc_u64 build_id,
                rgc_u16 c2m[RGC_OPMAP_SIZE],
                rgc_u16 m2c[RGC_OPMAP_SIZE])
{
	RGCRng rng;
	rgc_u16 local_c2m[RGC_OPMAP_SIZE];
	rgc_u16 local_m2c[RGC_OPMAP_SIZE];
	char domain[32];
	int group;

	if (!master || !salt)
		return RGC_E_ARG;

	for (int i = 0; i < RGC_OPMAP_SIZE; ++i) {
		local_c2m[i] = (rgc_u16)i;
		local_m2c[i] = (rgc_u16)i;
	}

	/* domain = "rdl2/opmap/" || u32le(buildId) */
	memcpy(domain, "rdl2/opmap/", 11);
	domain[11] = (char)(build_id & 0xff);
	domain[12] = (char)((build_id >> 8) & 0xff);
	domain[13] = (char)((build_id >> 16) & 0xff);
	domain[14] = (char)((build_id >> 24) & 0xff);
	rgc_rng_init(&rng, master, salt, (const rgc_u8 *)domain, 15);

	for (group = 1; group < 64; ++group) {
		rgc_u32 list[RGC_OPMAP_SIZE];
		rgc_u32 shuffled[RGC_OPMAP_SIZE];
		rgc_u32 count = 0;

		for (int i = 0; i < RGC_OPMAP_SIZE; ++i) {
			if (rgc_opmap_group_of(i) == group)
				list[count++] = (rgc_u32)i;
		}
		if (count < 2)
			continue;

		memcpy(shuffled, list, sizeof(rgc_u32) * count);
		rgc_shuffle_u32(shuffled, count, &rng);
		for (rgc_u32 k = 0; k < count; ++k) {
			local_c2m[list[k]] = (rgc_u16)shuffled[k];
			local_m2c[shuffled[k]] = (rgc_u16)list[k];
		}
	}
	rgc_wipe(&rng, sizeof(rng));

	if (c2m)
		memcpy(c2m, local_c2m, sizeof(local_c2m));
	if (m2c)
		memcpy(m2c, local_m2c, sizeof(local_m2c));

	return RGC_OK;
}

int
rgc_opmap_decode_code(rgc_u8 *code, rgc_u32 code_size,
                      const rgc_u16 m2c[RGC_OPMAP_SIZE])
{
	rgc_u8 *p = code;
	rgc_u8 *end;

	if (!code || !m2c)
		return 0;
	end = code + code_size;

	while (p < end) {
		int canonical, insn;
		if (*p == 0xfe) {
			rgc_u32 raw;
			if (p + 1 >= end)
				return 0;
			raw = 256u + p[1];
			canonical = (int)m2c[raw];
			if (canonical < 256 || canonical >= RGC_OPMAP_SIZE) {
				rgc_log("opmap decode: bad 2-byte raw=0x%x canonical=%d at +%d", raw, canonical, (int)(p - code));
				return 0;
			}
			insn = opmap_insn_size(canonical, p, end);
			if (insn <= 0) {
				rgc_log("opmap decode: bad 2-byte size raw=0x%x canonical=%d at +%d arg=%d left=%d",
				        raw, canonical, (int)(p - code),
				        (int)mono_opcodes[canonical].argument, (int)(end - p));
				return 0;
			}
			p[1] = (rgc_u8)(canonical - 256);
			p += insn;
		} else {
			canonical = (int)m2c[*p];
			if (canonical < 0 || canonical >= 256) {
				rgc_log("opmap decode: bad 1-byte raw=0x%x canonical=%d at +%d", *p, canonical, (int)(p - code));
				return 0;
			}
			insn = opmap_insn_size(canonical, p, end);
			if (insn <= 0) {
				rgc_log("opmap decode: bad 1-byte size raw=0x%x canonical=%d at +%d arg=%d left=%d",
				        *p, canonical, (int)(p - code),
				        (int)mono_opcodes[canonical].argument, (int)(end - p));
				return 0;
			}
			*p = (rgc_u8)canonical;
			p += insn;
		}
	}
	return 1;
}

int
rgc_opmap_encode_code(rgc_u8 *code, rgc_u32 code_size,
                      const rgc_u16 c2m[RGC_OPMAP_SIZE])
{
	rgc_u8 *p = code;
	rgc_u8 *end;

	if (!code || !c2m)
		return 0;
	end = code + code_size;

	while (p < end) {
		int canonical, insn;
		if (*p == 0xfe) {
			rgc_u32 raw;
			rgc_u32 mapped;
			if (p + 1 >= end)
				return 0;
			raw = 256u + p[1];
			if (raw > (rgc_u32)MONO_CEE_LAST)
				return 0;
			canonical = (int)raw;
			insn = opmap_insn_size(canonical, p, end);
			if (insn <= 0)
				return 0;
			mapped = c2m[raw];
			if (mapped < 256 || mapped >= RGC_OPMAP_SIZE)
				return 0;
			p[1] = (rgc_u8)(mapped - 256);
			p += insn;
		} else {
			rgc_u32 mapped;
			canonical = (int)*p;
			insn = opmap_insn_size(canonical, p, end);
			if (insn <= 0)
				return 0;
			mapped = c2m[canonical];
			if (mapped >= 256)
				return 0;
			*p = (rgc_u8)mapped;
			p += insn;
		}
	}
	return 1;
}

int
rgc_opmap_body_code_range(const rgc_u8 *body, rgc_u32 body_size,
                          rgc_u32 *code_offset, rgc_u32 *code_size)
{
	rgc_u8 flags, format;
	rgc_u32 off, len;

	if (!body || body_size < 1) {
		rgc_log("opmap body: empty body");
		return 0;
	}

	flags = body[0];
	format = flags & 0x3;
	if (format == 2) { /* tiny */
		off = 1;
		len = flags >> 2;
	} else if (format == 3) { /* fat */
		if (body_size < 12)
			return 0;
		/* fat header: byte 1 high nibble = header size in DWORDs */
		off = (rgc_u32)(body[1] >> 4) * 4;
		if (off < 12 || off > body_size) {
			rgc_log("opmap body: bad fat header byte1=0x%x off=%u body=%u\n",
			        body[1], off, body_size);
			return 0;
		}
		len = opmap_read32(body + 4);
	} else {
		rgc_log("opmap body: bad format flags=0x%x size=%u", flags, body_size);
		return 0;
	}

	if (len > body_size - off) {
		rgc_log("opmap body: code range off=%u len=%u body=%u", off, len, body_size);
		return 0;
	}
	if (code_offset)
		*code_offset = off;
	if (code_size)
		*code_size = len;
	return 1;
}

int
rgc_opmap_decode_body(rgc_u8 *body, rgc_u32 body_size,
                      const rgc_u16 m2c[RGC_OPMAP_SIZE])
{
	rgc_u32 off, len;
	if (!rgc_opmap_body_code_range(body, body_size, &off, &len))
		return 0;
	return rgc_opmap_decode_code(body + off, len, m2c);
}

int
rgc_opmap_encode_body(rgc_u8 *body, rgc_u32 body_size,
                      const rgc_u16 c2m[RGC_OPMAP_SIZE])
{
	rgc_u32 off, len;
	if (!rgc_opmap_body_code_range(body, body_size, &off, &len))
		return 0;
	return rgc_opmap_encode_code(body + off, len, c2m);
}
