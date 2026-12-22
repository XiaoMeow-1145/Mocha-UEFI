// SPDX-License-Identifier: GPL-2.0+
/*
 * Mocha R7: boot-CPU side of CPU1-3 launch. NOT linked into any board build.
 *
 * Source fragment: include after ../cpu-witness-gate/witness-gate.c; the
 * includer also provides memcpy() and memset(). Hardware access goes through
 * struct mal_platform; this file holds only PMC register offsets and the SMC
 * function number, never an absolute register address.
 *
 * Sequence (../cpu-stock-release, with the status handling of the local
 * U-Boot and 3.10 kernel tegra_powergate_set()):
 *  1. write each usable AP page (cold mailbox, resident code, descriptor,
 *     cleared receipt) and ap-entry.S with its page table at CPU0's page
 *     +0x800; clean all of it to memory;
 *  2. only in non-secure state: SMC 0x82000001 with r1 = entry PA, r2 = 0;
 *     a nonzero return stops the launch;
 *  3. per AP n: leave the partition alone if PWRGATE_STATUS bit n+8 is set;
 *     otherwise wait for PWRGATE_TOGGLE.START to clear, DSB, write
 *     PWRGATE_TOGGLE = 0x100 | (n+8) once, and poll the status bit for 25 ms.
 * It never writes EVP, CAR, flow controller or clamp registers. Whether an
 * AP is published is decided only by mwg_qualify().
 */

#define MAL_SMC_SET_RESET_VECTOR	0x82000001u
#define MAL_ENTRY_OFFSET		0x800
#define MAL_PMC_PWRGATE_TOGGLE		0x30
#define MAL_PMC_PWRGATE_STATUS		0x38
#define MAL_PMC_TOGGLE_START		BIT(8)
#define MAL_CPU_PARTITION(n)		((n) + 8)	/* CPU1..3: 9..11 */
#define MAL_READY_MS			2u
#define MAL_POWER_MS			25u
#define MAL_PAGE_LOW			0x80000000u
#define MAL_PAGE_HIGH			0xf1f00000u	/* resident late-check window */

enum mal_result {
	MAL_BOOT_CPU,
	MAL_POWERED,		/* toggled once; status bit came on */
	MAL_BAD_CONFIG,		/* not prepared, not powered */
	MAL_SECURE_STATE,	/* not the NS + monitor path: nothing issued */
	MAL_SMC_REFUSED,	/* monitor returned nonzero: nothing powered */
	MAL_ALREADY_ON,		/* partition already powered: not touched */
	MAL_PMC_BUSY,		/* TOGGLE.START stayed set: not toggled */
	MAL_POWER_TIMEOUT,	/* toggled; status bit not on within 25 ms */
};

struct mal_entry {
	const u8 *code;		/* linked ap-entry.S image */
	u32 code_len;
	u32 pages_offset;	/* mocha_ap_pages: CPU1..3 page PAs */
};

struct mal_platform {
	u32 (*now_ms)(void *ctx);
	void (*clean)(void *ctx, const void *start, u32 len);
	void (*barrier)(void *ctx);				/* DSB SY */
	bool (*non_secure)(void *ctx);
	u32 (*smc)(void *ctx, u32 fn, u32 arg1, u32 arg2);
	u32 (*pmc_read)(void *ctx, u32 offset);
	void (*pmc_write)(void *ctx, u32 offset, u32 value);
	void *ctx;
};

static void mal_put(u8 *base, u32 offset, u32 value)
{
	*(volatile u32 *)(base + offset) = value;
}

static bool mal_resident_ok(const struct mwg_resident *r)
{
	return r->code && r->code_len &&
	       r->code_len <= MWG_DESC_OFFSET - MWG_CODE_OFFSET &&
	       !(r->wait_offset & 3) && r->wait_offset >= MWG_CODE_OFFSET &&
	       r->wait_offset < MWG_CODE_OFFSET + r->code_len;
}

static bool mal_entry_ok(const struct mal_entry *e)
{
	return e->code && e->code_len &&
	       e->code_len <= EFI_PAGE_SIZE - MAL_ENTRY_OFFSET &&
	       !(e->pages_offset & 3) && e->pages_offset + 12 <= e->code_len;
}

/* Everything the AP and the gate read; the OS half beyond +16 is not touched. */
static void mal_prepare(const struct mwg_core *c, u32 n,
			const struct mwg_resident *r,
			const struct mal_platform *p)
{
	const u32 desc[8] = { MWG_MPA1, n, c->iface, 0, c->sctlr_z,
			      c->generation, MWG_OWN1, c->wake };
	u32 i;

	mal_put(c->page, 0, MWG_CPU_ID_INVALID);
	mal_put(c->page, 4, 0);
	mal_put(c->page, 8, 0);
	mal_put(c->page, 12, 0);
	memcpy(c->page + MWG_CODE_OFFSET, r->code, r->code_len);
	memset(c->page + MWG_CODE_OFFSET + r->code_len, 0,
	       MWG_DESC_OFFSET - MWG_CODE_OFFSET - r->code_len);
	for (i = 0; i < 8; ++i)
		mal_put(c->page, MWG_DESC_OFFSET + 4 * i, desc[i]);
	memset(c->page + MWG_RECEIPT_OFFSET, 0, EFI_PAGE_SIZE - MWG_RECEIPT_OFFSET);
	p->clean(p->ctx, c->page, 16);
	p->clean(p->ctx, c->page + MWG_CODE_OFFSET, EFI_PAGE_SIZE - MWG_CODE_OFFSET);
}

/* Returns the CPUs whose partition this call powered (bits 1..3). */
static u32 mal_launch(const struct mwg_core cores[MWG_CORES],
		      const struct mwg_resident *r, const struct mal_entry *e,
		      const struct mal_platform *p, u8 result[MWG_CORES])
{
	u8 *entry = cores[0].page + MAL_ENTRY_OFFSET;
	u32 usable = 0, mask = 0, n, id, t, busy, on;

	result[0] = MAL_BOOT_CPU;
	for (n = 1; n < MWG_CORES; ++n)
		result[n] = MAL_BAD_CONFIG;
	if (!cores[0].page || !cores[0].page_pa ||
	    (cores[0].page_pa & (EFI_PAGE_SIZE - 1)) || cores[0].iface > 7 ||
	    !mal_entry_ok(e) || !mal_resident_ok(r))
		return 0;
	for (n = 1; n < MWG_CORES; ++n)
		if (mwg_core_ok(cores, n) && cores[n].page_pa >= MAL_PAGE_LOW &&
		    cores[n].page_pa < MAL_PAGE_HIGH)
			usable |= BIT(n);
	if (!usable)
		return 0;

	for (n = 1; n < MWG_CORES; ++n)
		if (usable & BIT(n))
			mal_prepare(&cores[n], n, r, p);
	memcpy(entry, e->code, e->code_len);
	memset(entry + e->code_len, 0, EFI_PAGE_SIZE - MAL_ENTRY_OFFSET - e->code_len);
	for (n = 1; n < MWG_CORES; ++n)	/* 0 makes ap-entry hold that CPU */
		mal_put(entry, e->pages_offset + 4 * (n - 1),
			usable & BIT(n) ? cores[n].page_pa : 0);
	p->clean(p->ctx, entry, EFI_PAGE_SIZE - MAL_ENTRY_OFFSET);
	p->barrier(p->ctx);

	if (!p->non_secure(p->ctx)) {
		for (n = 1; n < MWG_CORES; ++n)
			if (usable & BIT(n))
				result[n] = MAL_SECURE_STATE;
		return 0;
	}
	if (p->smc(p->ctx, MAL_SMC_SET_RESET_VECTOR,
		   cores[0].page_pa + MAL_ENTRY_OFFSET, 0)) {
		for (n = 1; n < MWG_CORES; ++n)
			if (usable & BIT(n))
				result[n] = MAL_SMC_REFUSED;
		return 0;
	}

	for (n = 1; n < MWG_CORES; ++n) {
		if (!(usable & BIT(n)))
			continue;
		id = MAL_CPU_PARTITION(n);
		if (p->pmc_read(p->ctx, MAL_PMC_PWRGATE_STATUS) & BIT(id)) {
			result[n] = MAL_ALREADY_ON;
			continue;
		}
		t = p->now_ms(p->ctx);
		do {
			busy = p->pmc_read(p->ctx, MAL_PMC_PWRGATE_TOGGLE) &
			       MAL_PMC_TOGGLE_START;
		} while (busy && p->now_ms(p->ctx) - t < MAL_READY_MS);
		if (busy) {
			result[n] = MAL_PMC_BUSY;
			continue;
		}
		p->barrier(p->ctx);
		p->pmc_write(p->ctx, MAL_PMC_PWRGATE_TOGGLE, MAL_PMC_TOGGLE_START | id);
		t = p->now_ms(p->ctx);
		do {
			on = p->pmc_read(p->ctx, MAL_PMC_PWRGATE_STATUS) & BIT(id);
		} while (!on && p->now_ms(p->ctx) - t < MAL_POWER_MS);
		result[n] = on ? MAL_POWERED : MAL_POWER_TIMEOUT;
		if (on)
			mask |= BIT(n);
	}
	return mask;
}
