// SPDX-License-Identifier: GPL-2.0+
/*
 * Mocha R7: ACPI fill that publishes CPU0 plus only the witnessed APs.
 * NOT linked into any board build.
 *
 * Source fragment: include after witness-gate.c and after the definitions of
 * ../cpu-mp-madt/passive-acpi-4cpu.c (cpu_aml, cpu_extra_aml, gpu_ssdt,
 * struct winacpi_tables, struct winacpi_resources, winacpi_header). It is
 * winacpi_fill() with two changes: GICC rows and Device (CPUn) entries follow
 * the witness mask, and each row carries that core's own GIC interface and
 * parking page. Everything else is the same code.
 */

/* Device (CPU1..3) byte ranges inside cpu_extra_aml, after "Scope (_SB_)". */
static const u8 winacpi_cpu_dev[WINACPI_CPU_COUNT][2] = {
	{ 0, 0 }, { 7, 35 }, { 35, 64 }, { 64, 93 },
};

/* Scope (_SB_) { Device (CPUn) ... } for the witnessed n only; 0 bytes if none. */
static u32 winacpi_cpu_scope(u8 *out, u32 mask)
{
	u32 body = 4, len, pos = 0, i;

	_Static_assert(sizeof(cpu_extra_aml) == 93, "CPU1-3 device layout");
	for (i = 1; i < WINACPI_CPU_COUNT; ++i)
		if (mask & BIT(i))
			body += winacpi_cpu_dev[i][1] - winacpi_cpu_dev[i][0];
	if (body == 4)
		return 0;
	/* PkgLength counts its own bytes: one byte up to 63, else two. */
	len = body + 1 <= 0x3f ? body + 1 : body + 2;
	out[pos++] = cpu_extra_aml[0];		/* ScopeOp */
	if (len <= 0x3f) {
		out[pos++] = len;
	} else {
		out[pos++] = 0x40 | (len & 0xf);
		out[pos++] = len >> 4;
	}
	memcpy(out + pos, cpu_extra_aml + 3, 4);	/* _SB_ */
	pos += 4;
	for (i = 1; i < WINACPI_CPU_COUNT; ++i) {
		u32 begin = winacpi_cpu_dev[i][0], end = winacpi_cpu_dev[i][1];

		if (!(mask & BIT(i)))
			continue;
		memcpy(out + pos, cpu_extra_aml + begin, end - begin);
		pos += end - begin;
	}
	return pos;
}

/*
 * The DT topology gate (res->cpu_count) and the witness mask must both allow
 * an AP. cores[0] is the boot CPU, always published.
 */
static void winacpi_fill_witnessed(struct winacpi_tables *tables,
				   const struct winacpi_resources *res,
				   const struct mwg_core cores[WINACPI_CPU_COUNT],
				   u32 mask)
{
	u32 rows = 0;

	if (res->cpu_count != WINACPI_CPU_COUNT)
		mask = 0;
	mask &= BIT(1) | BIT(2) | BIT(3);

	memcpy(tables->dsdt.aml, cpu_aml, sizeof(cpu_aml));
	u32 dsdt_len = sizeof(tables->dsdt.header) + sizeof(cpu_aml) +
		       winacpi_cpu_scope(tables->dsdt.aml + sizeof(cpu_aml), mask);
	winacpi_header(&tables->dsdt.header, "DSDT", dsdt_len, 2);

	tables->fadt.x_dsdt = nomap_to_sysmem(&tables->dsdt);
	tables->fadt.dsdt = tables->fadt.x_dsdt;
	tables->fadt.preferred_pm_profile = ACPI_PM_TABLET;
	tables->fadt.flags = ACPI_FADT_HW_REDUCED_ACPI;
	tables->fadt.minor_revision = 1;
	winacpi_header(&tables->fadt.header, "FACP",
		       offsetof(struct acpi_fadt, hyp_vendor_id), ACPI_FADT_REV_ACPI_5_0);

	for (u32 i = 0; i < WINACPI_CPU_COUNT; ++i) {
		if (i && !(mask & BIT(i)))
			continue;
		struct acpi_madt_gicc gicc = {
			.type           = ACPI_APIC_GICC,
			.length         = GICC_V51_SIZE,
			.cpu_if_num     = cores[i].iface,
			.processor_id   = i,
			.flags          = ACPI_MADTF_ENABLED,
			.parking_proto  = ACPI_PP_VERSION,
			.parked_addr    = cores[i].page_pa,
			.phys_base      = res->gicc,
			.mpidr          = i,
			.perf_gsiv      = res->pmu_gsiv_all[i],
		};
		memcpy(tables->madt.gicc[rows++], &gicc, GICC_V51_SIZE);
	}
	/* Position GICD immediately after the populated GICC entries. */
	u32 madt_len = 44 + rows * GICC_V51_SIZE + sizeof(tables->madt.gicd);
	struct acpi_madt_gicd *gicd_ptr = (void *)((u8 *)&tables->madt + 44 +
						    rows * GICC_V51_SIZE);
	gicd_ptr->type = ACPI_APIC_GICD;
	gicd_ptr->length = sizeof(tables->madt.gicd);
	gicd_ptr->phys_base = res->gicd;
	gicd_ptr->gic_version = 2;
	winacpi_header(&tables->madt.header.header, "APIC", madt_len,
		       ACPI_MADT_REV_ACPI_5_0);

	/* The boot CPU uses architected CP15 timers. No MMIO timer frame is exposed. */
	tables->gtdt.cnt_ctrl_base = ~(u64)0;
	tables->gtdt.cnt_read_base = ~(u64)0;
	tables->gtdt.sec_el1_gsiv  = res->timer_gsiv[0];
	tables->gtdt.sec_el1_flags = res->timer_flags[0];
	tables->gtdt.el1_gsiv      = res->timer_gsiv[1];
	tables->gtdt.el1_flags     = res->timer_flags[1];
	tables->gtdt.virt_el1_gsiv = res->timer_gsiv[2];
	tables->gtdt.virt_el1_flags = res->timer_flags[2];
	tables->gtdt.el2_gsiv      = res->timer_gsiv[3];
	tables->gtdt.el2_flags     = res->timer_flags[3];
	winacpi_header(&tables->gtdt.header, "GTDT",
		       offsetof(struct acpi_gtdt, virt_el2_gsiv), 2);

	tables->rsdt.entry[0] = nomap_to_sysmem(&tables->fadt);
	tables->rsdt.entry[1] = nomap_to_sysmem(&tables->madt);
	tables->rsdt.entry[2] = nomap_to_sysmem(&tables->gtdt);
	memcpy(tables->gpu_table, gpu_ssdt, sizeof(gpu_ssdt));
	tables->rsdt.entry[3] = nomap_to_sysmem(tables->gpu_table);
	for (int i = 0; i < WINACPI_ENTRIES; ++i)
		tables->xsdt.entry[i] = tables->rsdt.entry[i];
	winacpi_header(&tables->rsdt.header, "RSDT", sizeof(tables->rsdt), 1);
	winacpi_header(&tables->xsdt.header, "XSDT", sizeof(tables->xsdt), 1);

	memcpy(tables->rsdp.signature, RSDP_SIG, sizeof(tables->rsdp.signature));
	memcpy(tables->rsdp.oem_id, OEM_ID, sizeof(tables->rsdp.oem_id));
	tables->rsdp.revision     = ACPI_RSDP_REV_ACPI_2_0;
	tables->rsdp.rsdt_address = nomap_to_sysmem(&tables->rsdt);
	tables->rsdp.xsdt_address = nomap_to_sysmem(&tables->xsdt);
	tables->rsdp.length       = sizeof(tables->rsdp);
	tables->rsdp.checksum     = table_compute_checksum(&tables->rsdp, 20);
	tables->rsdp.ext_checksum = table_compute_checksum(&tables->rsdp,
							   sizeof(tables->rsdp));
}
