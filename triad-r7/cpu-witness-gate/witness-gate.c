// SPDX-License-Identifier: GPL-2.0+
/*
 * Mocha R7: per-AP witness gate for GICC publication. NOT linked into any
 * board build; see README.md for the status and the checks that ran.
 *
 * Source fragment: the includer provides u8/u32, bool, BIT(), EFI_PAGE_SIZE
 * and memcmp(). It never starts, powers or resets a CPU and contains no register
 * address. The boot CPU's clock, barrier, cache invalidate and its two GIC
 * distributor accesses come from struct mwg_platform.
 *
 * Page layout is the isolated resident of ../cpu-handoff (resident.S):
 *   +0x000  OS mailbox: u32 processor ID (cold 0xffffffff), u64 jump (cold 0)
 *   +0x800  resident code, copied by the owner and never written by the AP
 *   +0xf00  descriptor: MPA1, Aff0, GIC interface, trace 0, SCTLR.Z,
 *           generation, OWN1, wake token (boot interface << 10 | SGI INTID)
 *   +0xf20  receipt: state, generation, MPIDR, interface, page PA, WFI PC
 *
 * AP n (1..3) is published only after, in this order:
 *  1. its receipt shows ARM1 and every other word, the descriptor, the code
 *     and the cold mailbox equal what the boot CPU expects for this launch;
 *  2. the boot CPU sends that AP its qualifying SGI, once;
 *  3. the same page shows RDY1 with all of the above still equal.
 * No ARM1 before the deadline, RDY1 before our SGI, FAIL/GONE/unknown state,
 * any changed word, or a bad configuration leaves the AP unpublished.
 */

#define MWG_CORES		4
#define MWG_CODE_OFFSET		0x800
#define MWG_DESC_OFFSET		0xf00
#define MWG_RECEIPT_OFFSET	0xf20
#define MWG_MPA1		0x3141504du
#define MWG_OWN1		0x314e574fu
#define MWG_ARM1		0x314d5241u
#define MWG_RDY1		0x31594452u
#define MWG_MPIDR_MP		0x80000000u
#define MWG_CPU_ID_INVALID	0xffffffffu
#define MWG_WAKE_FIELDS		0x1c0fu
#define MWG_DEADLINE_MS		500u

enum mwg_result {
	MWG_OK,			/* final: published */
	MWG_PENDING,		/* internal: keep polling */
	MWG_NO_ARM,		/* no valid ARM1 before the deadline */
	MWG_EARLY_READY,	/* RDY1 seen before this boot CPU sent its SGI */
	MWG_BAD_STATE,		/* FAIL, GONE, cleared or unknown state word */
	MWG_CHANGED,		/* a receipt/descriptor/code/mailbox word differs */
	MWG_NO_READY,		/* no RDY1 before the deadline after our SGI */
	MWG_BAD_CONFIG,		/* this core's launch parameters are unusable */
	MWG_BAD_BOOT_IFACE,	/* boot CPU's own GIC interface is not as expected */
};

struct mwg_core {
	u8 *page;		/* boot CPU's mapping of the 4 KiB parking page */
	u32 page_pa;		/* what the AP records; published as parked_addr */
	u32 iface;		/* GIC CPU interface number */
	u32 generation;		/* fresh and nonzero for this launch */
	u32 wake;		/* qualifying token in the descriptor */
	u32 sctlr_z;		/* descriptor +0xf10: 0 or 0x800 */
};

struct mwg_resident {
	const u8 *code;		/* linked resident image placed at +0x800 */
	u32 code_len;
	u32 wait_offset;	/* resident_wait, from the page base */
};

struct mwg_platform {
	u32 (*now_ms)(void *ctx);
	void (*invalidate)(void *ctx, const void *start, u32 len);
	void (*barrier)(void *ctx);			/* DSB SY */
	u32 (*read_itargetsr0)(void *ctx);		/* banked GICD_ITARGETSR0 */
	void (*write_sgir)(void *ctx, u32 value);	/* GICD_SGIR */
	void *ctx;
};

static u32 mwg_word(const struct mwg_core *c, u32 offset)
{
	return *(const volatile u32 *)(c->page + offset);
}

static enum mwg_result mwg_inspect(const struct mwg_core *c, u32 n, u32 want,
				   const struct mwg_resident *r,
				   const struct mwg_platform *p)
{
	const u32 desc[8] = { MWG_MPA1, n, c->iface, 0, c->sctlr_z,
			      c->generation, MWG_OWN1, c->wake };
	const u32 rcpt[5] = { c->generation, MWG_MPIDR_MP | n, c->iface,
			      c->page_pa, c->page_pa + r->wait_offset };
	u32 state, i;

	p->invalidate(p->ctx, c->page, 16);
	p->invalidate(p->ctx, c->page + MWG_CODE_OFFSET,
		      EFI_PAGE_SIZE - MWG_CODE_OFFSET);
	state = mwg_word(c, MWG_RECEIPT_OFFSET);
	if ((want == MWG_ARM1 && state == 0) ||
	    (want == MWG_RDY1 && state == MWG_ARM1))
		return MWG_PENDING;
	if (state != want)
		return want == MWG_ARM1 && state == MWG_RDY1 ?
			MWG_EARLY_READY : MWG_BAD_STATE;
	p->barrier(p->ctx);	/* the state word is committed last by the AP */
	for (i = 0; i < 8; ++i)
		if (mwg_word(c, MWG_DESC_OFFSET + 4 * i) != desc[i])
			return MWG_CHANGED;
	for (i = 0; i < 5; ++i)
		if (mwg_word(c, MWG_RECEIPT_OFFSET + 4 + 4 * i) != rcpt[i])
			return MWG_CHANGED;
	if (mwg_word(c, 0) != MWG_CPU_ID_INVALID || mwg_word(c, 8) ||
	    mwg_word(c, 12))
		return MWG_CHANGED;
	if (memcmp(c->page + MWG_CODE_OFFSET, r->code, r->code_len))
		return MWG_CHANGED;
	return MWG_OK;
}

/* Scan at least once; scan again only while less than the deadline has passed. */
static enum mwg_result mwg_poll(const struct mwg_core *c, u32 n, u32 want,
				u32 since, const struct mwg_resident *r,
				const struct mwg_platform *p)
{
	enum mwg_result res;

	do {
		res = mwg_inspect(c, n, want, r, p);
		if (res != MWG_PENDING)
			return res;
	} while (p->now_ms(p->ctx) - since < MWG_DEADLINE_MS);
	return want == MWG_ARM1 ? MWG_NO_ARM : MWG_NO_READY;
}

static bool mwg_core_ok(const struct mwg_core cores[MWG_CORES], u32 n)
{
	const struct mwg_core *c = &cores[n];

	if (!c->page || !c->page_pa || (c->page_pa & (EFI_PAGE_SIZE - 1)) ||
	    c->iface > 7 ||
	    !c->generation || (c->sctlr_z && c->sctlr_z != 0x800) ||
	    (c->wake & ~MWG_WAKE_FIELDS) || (c->wake >> 10) != cores[0].iface)
		return false;
	for (u32 m = 0; m < MWG_CORES; ++m)
		if (m != n && (cores[m].iface == c->iface ||
			       cores[m].page_pa == c->page_pa))
			return false;
	return true;
}

/*
 * Returns the mask of witnessed APs (bits 1..3); result[] says why each AP was
 * or was not published. CPU0 is always published by the caller.
 */
static u32 mwg_qualify(const struct mwg_core cores[MWG_CORES],
		       const struct mwg_resident *r,
		       const struct mwg_platform *p, u8 result[MWG_CORES])
{
	u32 mask = 0, start, target, n;

	result[0] = MWG_OK;
	for (n = 1; n < MWG_CORES; ++n)
		result[n] = MWG_BAD_BOOT_IFACE;
	/* GICv2: each byte reads as the calling CPU's own one-hot interface mask. */
	target = p->read_itargetsr0(p->ctx);
	if (cores[0].iface > 7 || target != BIT(cores[0].iface) * 0x01010101u)
		return 0;
	if (!r->code || !r->code_len ||
	    r->code_len > MWG_DESC_OFFSET - MWG_CODE_OFFSET ||
	    (r->wait_offset & 3) || r->wait_offset < MWG_CODE_OFFSET ||
	    r->wait_offset >= MWG_CODE_OFFSET + r->code_len) {
		for (n = 1; n < MWG_CORES; ++n)
			result[n] = MWG_BAD_CONFIG;
		return 0;
	}
	start = p->now_ms(p->ctx);
	for (n = 1; n < MWG_CORES; ++n) {
		const struct mwg_core *c = &cores[n];

		if (!mwg_core_ok(cores, n)) {
			result[n] = MWG_BAD_CONFIG;
			continue;
		}
		result[n] = mwg_poll(c, n, MWG_ARM1, start, r, p);
		if (result[n] != MWG_OK)
			continue;
		p->barrier(p->ctx);
		/* Target list filter 0, one target interface, NSATT 0. */
		p->write_sgir(p->ctx, BIT(16 + c->iface) | (c->wake & 0xf));
		result[n] = mwg_poll(c, n, MWG_RDY1, p->now_ms(p->ctx), r, p);
		if (result[n] == MWG_OK)
			mask |= BIT(n);
	}
	return mask;
}
