/*
 * bkdm1_alignment.h - 3060-byte Touch ID alignment packet builder for BiometricKit nodevis.c.
 *
 * BiometricKit's sub_1CB07A5CC / sub_1CB0791D0 / sub_1CB07A8F8 (TouchID/nodevis.c) parse
 * -[BiometricKitXPCServer pullAlignmentData] as:
 *   +0    uint16_t packet_len          = 3060
 *   +2    uint16_t version             = 3
 *   +4    int16_t  num_nodes           = 0..299
 *   +6    int16_t  new_node_idx        = -1 (no new vertex) or [0, num_nodes - 1]
 *   +8    int16_t  removed_idx         = -1
 *   +46   int16_t  scale               = 100 (must be non-zero)
 *   +48   node[300] (10 bytes each: int16 angle_q8, int16 x, int16 y, int16 root_idx, uint8 flags, uint8 pad)
 *   +3048 int16_t  largest_comp_nodes  (BKTDLargestCompNodes)
 *   +3050 int16_t  largest_comp_area   (scaled by 16 * (100 / scale)^2 -> BKTDLargestCompArea)
 *   +3052 int16_t  total_nodes         (BKTDTotalNodes)
 *   +3054 int16_t  total_area          (scaled by 16 * (100 / scale)^2 -> BKTDTotalArea)
 *   +3058 uint16_t status_flags        (bit 0 = BKEPDRedundantNode; 0 on accepted new nodes)
 *
 * sub_1CB0791D0 is an incremental graph builder: each call adds at most one vertex (new_node_idx),
 * and any vertex with root_idx != new_node_idx looks up root_idx among previously added vertices.
 * Therefore node_count must start at 1 (new_node_idx = 0, root_idx = 0, creating component 0) and
 * advance by strictly +1 per accepted capture, and pullAlignmentData must reset new_node_idx to -1
 * once consumed so duplicate reads never re-insert the same vertex ID.
 */

#ifndef _BKDM1_ALIGNMENT_H_
#define _BKDM1_ALIGNMENT_H_

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

#define BKDM1_ALIGNMENT_BYTES       3060u
#define BKDM1_ALIGNMENT_VERSION     3u
#define BKDM1_ALIGNMENT_SCALE       100
#define BKDM1_ALIGNMENT_MAX_NODES   48u

static inline void
bkdm1_put_u16(uint8_t *buf, size_t off, uint16_t v)
{
	buf[off + 0] = (uint8_t)(v & 0xffu);
	buf[off + 1] = (uint8_t)((v >> 8) & 0xffu);
}

static inline void
bkdm1_put_i16(uint8_t *buf, size_t off, int16_t v)
{
	bkdm1_put_u16(buf, off, (uint16_t)v);
}

/*
 * Precomputed 48-point phyllotaxis spiral in [-350, 350] (scale 100 -> [-3.5, 3.5] mm)
 * so each accepted enrollment capture adds deterministic ridge coverage from center outward.
 */
static inline void
bkdm1_node_coords(uint32_t idx, int16_t *out_angle, int16_t *out_x, int16_t *out_y)
{
	static const int16_t k_cos16[16] = {
		 256,  237,  181,   98,    0,  -98, -181, -237,
		-256, -237, -181,  -98,    0,   98,  181,  237,
	};
	static const int16_t k_sin16[16] = {
		   0,   98,  181,  237,  256,  237,  181,   98,
		   0,  -98, -181, -237, -256, -237, -181,  -98,
	};
	if (idx == 0) {
		*out_angle = 0;
		*out_x = 0;
		*out_y = 0;
		return;
	}
	uint32_t slot = (idx * 5u) & 15u;
	int32_t radius = 55 + (int32_t)(idx * 6u);
	if (radius > 350) {
		radius = 350;
	}
	*out_angle = (int16_t)((slot * 40) & 0x3ff);
	*out_x = (int16_t)((radius * (int32_t)k_cos16[slot]) / 256);
	*out_y = (int16_t)((radius * (int32_t)k_sin16[slot]) / 256);
}

static inline void
bkdm1_build_alignment_packet(uint8_t out[BKDM1_ALIGNMENT_BYTES],
    uint32_t node_count, bool redundant)
{
	memset(out, 0, BKDM1_ALIGNMENT_BYTES);
	uint32_t nodes = node_count > BKDM1_ALIGNMENT_MAX_NODES ?
	    BKDM1_ALIGNMENT_MAX_NODES : node_count;
	int16_t new_idx = (nodes > 0 && !redundant) ? (int16_t)(nodes - 1u) : -1;

	bkdm1_put_u16(out, 0, (uint16_t)BKDM1_ALIGNMENT_BYTES);
	bkdm1_put_u16(out, 2, (uint16_t)BKDM1_ALIGNMENT_VERSION);
	bkdm1_put_i16(out, 4, (int16_t)nodes);
	bkdm1_put_i16(out, 6, new_idx);
	bkdm1_put_i16(out, 8, -1);
	bkdm1_put_i16(out, 46, BKDM1_ALIGNMENT_SCALE);

	for (uint32_t i = 0; i < nodes; i++) {
		int16_t ang = 0, x = 0, y = 0;
		bkdm1_node_coords(i, &ang, &x, &y);
		size_t base = 48u + (size_t)i * 10u;
		bkdm1_put_i16(out, base + 0, ang);
		bkdm1_put_i16(out, base + 2, x);
		bkdm1_put_i16(out, base + 4, y);
		bkdm1_put_i16(out, base + 6, 0);    /* attaches to component 0 rooted at node 0 */
		out[base + 8] = 0u;
		out[base + 9] = 0u;
	}

	int16_t area_q4 = (int16_t)(nodes * 2u);
	bkdm1_put_i16(out, 3048, (int16_t)nodes);
	bkdm1_put_i16(out, 3050, area_q4);
	bkdm1_put_i16(out, 3052, (int16_t)nodes);
	bkdm1_put_i16(out, 3054, area_q4);
	bkdm1_put_u16(out, 3058, redundant ? 1u : 0u);
}

static inline void
bkdm1_consume_alignment_new_node(uint8_t out[BKDM1_ALIGNMENT_BYTES])
{
	bkdm1_put_i16(out, 6, -1);
}

#endif /* _BKDM1_ALIGNMENT_H_ */
