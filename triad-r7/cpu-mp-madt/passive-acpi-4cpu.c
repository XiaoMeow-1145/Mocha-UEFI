// SPDX-License-Identifier: GPL-2.0+
/* Four-CPU MADT publisher derived from the passive single-CPU board.
 * Adds CPU1-3 GICC entries with per-CPU parking pages; no AP startup code. */
#include <asm/acpi_table.h>
#include <cpu_func.h>
#include <asm/gic.h>
#include <asm/io.h>
#include <asm/proc-armv/ptrace.h>
#include <asm/system.h>
#include <dm/ofnode.h>
#include <efi_loader.h>
#include <linux/delay.h>
#include <mapmem.h>
#include <stdio.h>
#include <tables_csum.h>

#ifdef CONFIG_TARGET_MOCHA
#include <asm/arch-tegra/ap.h>
#endif

#include "mocha_winacpi.h"
#include "board_guard.h"


#define CPU_AFFINITY_MASK 0x00ffffff
#define GIC_DT_SPI 0
#define GIC_DT_PPI 1
#define GIC_PPI_BASE 16
#define GIC_SPI_BASE 32
#define DT_IRQ_SENSE_MASK 0xf
#define DT_IRQ_LEVEL_HIGH 4
#define DT_IRQ_LEVEL_LOW 8
#define GICC_V51_SIZE offsetof(struct acpi_madt_gicc, efficiency)
#define WINACPI_ENTRIES 4
#define WINACPI_CPU_COUNT 4
#define GTDT_VIRTUAL_TIMER 2
#define CNTV_CTL_ENABLE BIT(0)
#define CNTV_CTL_IMASK BIT(1)
#define CNTV_CTL_ISTATUS BIT(2)

/* Scope (\_SB) { Device (CPU0) { Name (_HID, "ACPI0007") Name (_UID, Zero) } } */
static const u8 cpu_aml[] = {
0x10,0x45,0x15,0x5f,0x53,0x42,0x5f,0x5b,0x82,0x1a,0x43,0x50,0x55,0x30,0x8,0x5f,
0x48,0x49,0x44,0xd,0x41,0x43,0x50,0x49,0x30,0x30,0x30,0x37,0x0,0x8,0x5f,0x55,
0x49,0x44,0x0,0x5b,0x82,0x41,0x13,0x53,0x44,0x43,0x33,0x8,0x5f,0x48,0x49,0x44,
0xd,0x4d,0x4f,0x43,0x48,0x30,0x30,0x30,0x33,0x0,0x8,0x58,0x43,0x49,0x44,0xc,
0x41,0xd0,0xd,0x40,0x8,0x5f,0x55,0x49,0x44,0xa,0x3,0x8,0x5f,0x53,0x54,0x41,
0xa,0xf,0x8,0x5f,0x44,0x53,0x44,0x12,0x3f,0x2,0x11,0x13,0xa,0x10,0x14,0xd8,
0xff,0xda,0xba,0x6e,0x8c,0x4d,0x8a,0x91,0xbc,0x9b,0xbf,0x4a,0xa3,0x1,0x12,0x28,
0x1,0x12,0x25,0x2,0xd,0x63,0x6f,0x6d,0x70,0x61,0x74,0x69,0x62,0x6c,0x65,0x0,
0xd,0x6e,0x76,0x69,0x64,0x69,0x61,0x2c,0x74,0x65,0x67,0x72,0x61,0x31,0x32,0x34,
0x2d,0x73,0x64,0x68,0x63,0x69,0x0,0x8,0x5f,0x43,0x52,0x53,0x11,0x1a,0xa,0x17,
0x86,0x9,0x0,0x1,0x0,0x4,0xb,0x70,0x0,0x2,0x0,0x0,0x89,0x6,0x0,0x1,
0x1,0x33,0x0,0x0,0x0,0x79,0x0,0x5b,0x80,0x47,0x50,0x56,0x32,0x0,0xc,0x4,
0xd5,0x0,0x60,0xa,0x34,0x5b,0x81,0x1b,0x47,0x50,0x56,0x32,0x3,0x47,0x43,0x4e,
0x46,0x20,0x0,0x40,0x6,0x47,0x4f,0x45,0x4e,0x20,0x0,0x40,0xe,0x47,0x49,0x4e,
0x50,0x20,0x14,0x2d,0x4d,0x43,0x44,0x53,0x0,0xa0,0x1a,0x91,0x93,0x7b,0x47,0x43,
0x4e,0x46,0xa,0x4,0x0,0x0,0x92,0x93,0x7b,0x47,0x4f,0x45,0x4e,0xa,0x4,0x0,
0x0,0xa4,0xa,0x2,0xa4,0x7b,0x7a,0x47,0x49,0x4e,0x50,0xa,0x2,0x0,0x1,0x0,
0x5b,0x80,0x43,0x41,0x52,0x53,0x0,0xc,0xbc,0x61,0x0,0x60,0xa,0x4,0x5b,0x81,
0xb,0x43,0x41,0x52,0x53,0x3,0x53,0x33,0x43,0x4b,0x20,0x14,0x2a,0x4d,0x43,0x4b,
0x48,0x0,0x70,0x53,0x33,0x43,0x4b,0x60,0xa0,0xb,0x92,0x93,0x7a,0x60,0xa,0x1d,
0x0,0x0,0xa4,0x0,0xa4,0x78,0xc,0x0,0x2c,0xa3,0x30,0x72,0x7b,0x60,0xa,0xff,
0x0,0xa,0x2,0x0,0x0,0x0,0x10,0x29,0x5c,0x5f,0x53,0x42,0x5f,0x5b,0x82,0x21,
0x4d,0x54,0x43,0x48,0x8,0x5f,0x48,0x49,0x44,0xd,0x4d,0x43,0x48,0x41,0x30,0x30,
0x30,0x31,0x0,0x8,0x5f,0x55,0x49,0x44,0x0,0x8,0x5f,0x53,0x54,0x41,0xa,0xf,
0x10,0x42,0xe,0x5c,0x5f,0x53,0x42,0x5f,0x5b,0x82,0x49,0xd,0x41,0x55,0x44,0x30,
0x8,0x5f,0x48,0x49,0x44,0xd,0x4d,0x4f,0x43,0x48,0x30,0x30,0x30,0x32,0x0,0x8,
0x5f,0x55,0x49,0x44,0x0,0x8,0x5f,0x53,0x54,0x41,0xa,0xf,0x8,0x5f,0x43,0x43,
0x41,0x0,0x8,0x5f,0x43,0x52,0x53,0x11,0x4b,0xa,0xa,0xa7,0x86,0x9,0x0,0x1,
0x0,0x60,0x0,0x60,0x0,0x5,0x0,0x0,0x86,0x9,0x0,0x1,0xa8,0xe5,0x0,0x70,
0x4,0x0,0x0,0x0,0x86,0x9,0x0,0x1,0x38,0x33,0x0,0x70,0x18,0x0,0x0,0x0,
0x86,0x9,0x0,0x1,0xa0,0x31,0x0,0x70,0x8,0x0,0x0,0x0,0x86,0x9,0x0,0x1,
0x84,0xd3,0x0,0x60,0x4,0x0,0x0,0x0,0x86,0x9,0x0,0x1,0x88,0xd5,0x0,0x60,
0x4,0x0,0x0,0x0,0x86,0x9,0x0,0x1,0x88,0xd0,0x0,0x60,0x4,0x0,0x0,0x0,
0x86,0x9,0x0,0x1,0x0,0xc0,0x0,0x70,0x90,0x0,0x0,0x0,0x86,0x9,0x0,0x1,
0x0,0x0,0x2,0x60,0x30,0x0,0x0,0x0,0x86,0x9,0x0,0x1,0x0,0x10,0x2,0x60,
0x28,0x0,0x0,0x0,0x86,0x9,0x0,0x1,0x0,0x0,0x30,0x70,0x20,0x0,0x0,0x0,
0x86,0x9,0x0,0x1,0x10,0x8,0x30,0x70,0x4,0x0,0x0,0x0,0x86,0x9,0x0,0x1,
0x0,0x10,0x30,0x70,0x68,0x0,0x0,0x0,0x89,0x6,0x0,0x1,0x1,0x88,0x0,0x0,
0x0,0x79,0x0,
};

/* Scope (\_SB) { Device(CPU1){HID ACPI0007 UID 1} Device(CPU2){...2} Device(CPU3){...3} } */
static const u8 cpu_extra_aml[] = {
0x10,0x4c,0x05,0x5f,0x53,0x42,0x5f,0x5b,0x82,0x1a,0x43,0x50,0x55,0x31,0x08,0x5f,
0x48,0x49,0x44,0x0d,0x41,0x43,0x50,0x49,0x30,0x30,0x30,0x37,0x00,0x08,0x5f,0x55,
0x49,0x44,0x01,0x5b,0x82,0x1b,0x43,0x50,0x55,0x32,0x08,0x5f,0x48,0x49,0x44,0x0d,
0x41,0x43,0x50,0x49,0x30,0x30,0x30,0x37,0x00,0x08,0x5f,0x55,0x49,0x44,0x0a,0x02,
0x5b,0x82,0x1b,0x43,0x50,0x55,0x33,0x08,0x5f,0x48,0x49,0x44,0x0d,0x41,0x43,0x50,
0x49,0x30,0x30,0x30,0x37,0x00,0x08,0x5f,0x55,0x49,0x44,0x0a,0x03
};

static const u8 gpu_ssdt[] = {
	0x53,0x53,0x44,0x54,0x85,0x00,0x00,0x00,0x02,0x08,0x4d,0x4f,0x43,0x48,0x41,0x4c,
	0x47,0x4b,0x32,0x30,0x41,0x50,0x52,0x53,0x01,0x00,0x00,0x00,0x49,0x4e,0x54,0x4c,
	0x28,0x06,0x23,0x20,0x10,0x40,0x06,0x5c,0x5f,0x53,0x42,0x5f,0x5b,0x82,0x47,0x05,
	0x47,0x32,0x30,0x41,0x08,0x5f,0x48,0x49,0x44,0x0d,0x4d,0x4f,0x43,0x48,0x30,0x30,
	0x31,0x36,0x00,0x08,0x5f,0x55,0x49,0x44,0x00,0x08,0x5f,0x53,0x54,0x41,0x0a,0x0f,
	0x08,0x5f,0x43,0x52,0x53,0x11,0x2f,0x0a,0x2c,0x86,0x09,0x00,0x01,0x00,0x00,0x00,
	0x57,0x00,0x00,0x00,0x01,0x86,0x09,0x00,0x01,0x00,0x00,0x00,0x58,0x00,0x00,0x00,
	0x01,0x89,0x06,0x00,0x01,0x01,0xbd,0x00,0x00,0x00,0x89,0x06,0x00,0x01,0x01,0xbe,
	0x00,0x00,0x00,0x79,0x00,
};

struct winacpi_tables {
	struct acpi_rsdp rsdp __aligned(16);
	struct {
		struct acpi_table_header header;
		u32 entry[WINACPI_ENTRIES];
	} rsdt __aligned(16);
	struct {
		struct acpi_table_header header;
		u64 entry[WINACPI_ENTRIES];
	} __packed xsdt __aligned(16);
	struct acpi_fadt fadt __aligned(16);
	struct {
		struct acpi_madt header;
		u8 gicc[WINACPI_CPU_COUNT][GICC_V51_SIZE];
		struct acpi_madt_gicd gicd;
	} __packed madt __aligned(16);
	struct acpi_gtdt gtdt __aligned(16);
	struct {
		struct acpi_table_header header;
		u8 aml[sizeof(cpu_aml) + sizeof(cpu_extra_aml)];
	} dsdt __aligned(16);
	u8 gpu_table[sizeof(gpu_ssdt)] __aligned(16);
};

struct winacpi_resources {
	fdt_addr_t gicd;
	fdt_addr_t gicc;
	u32 mpidr;
	u32 cpu_count;
	u32 pmu_gsiv;
	u32 pmu_gsiv_all[WINACPI_CPU_COUNT];
	bool usb_ready;
	u32 timer_gsiv[4];
	u32 timer_flags[4];
};

static const efi_guid_t acpi_guid = EFI_ACPI_TABLE_GUID;
static const efi_guid_t before_ebs_guid = EFI_EVENT_GROUP_BEFORE_EXIT_BOOT_SERVICES;
static struct winacpi_resources timer_probe_resources;

static void winacpi_read_pmu(struct winacpi_resources *res, ofnode root, ofnode gic)
{
	ofnode pmu = ofnode_path("/pmu"), parent, cpu;
	const fdt32_t *irqs;
	u32 type, number, flags;
	int length, count, affinity, i = 0;

	if (!ofnode_valid(pmu) || !ofnode_is_enabled(pmu) ||
	    (!ofnode_device_is_compatible(pmu, "arm,cortex-a15-pmu") &&
	     !ofnode_device_is_compatible(pmu, "arm,armv8-pmuv3")))
		return;
	irqs = ofnode_read_prop(pmu, "interrupts", &length);
	if (!irqs || length <= 0 || length % (3 * sizeof(*irqs)))
		return;
	count = length / (3 * sizeof(*irqs));
	affinity = ofnode_read_size(pmu, "interrupt-affinity");
	if (affinity >= 0) {
		if (affinity != count * sizeof(*irqs))
			return;
		for (; i < count; ++i) {
			cpu = ofnode_parse_phandle(pmu, "interrupt-affinity", i);
			if (ofnode_valid(cpu) && ofnode_is_enabled(cpu) &&
			    ofnode_equal(ofnode_get_parent(cpu), ofnode_path("/cpus")) &&
			    ofnode_get_addr_size_index_notrans(cpu, 0, NULL) == res->mpidr)
				break;
		}
		if (i == count)
			return;
	} else if (count != 1 || fdt32_to_cpu(irqs[0]) != GIC_DT_PPI) {
		return;
	}
	type = fdt32_to_cpu(irqs[3 * i]);
	number = fdt32_to_cpu(irqs[3 * i + 1]);
	flags = fdt32_to_cpu(irqs[3 * i + 2]);
	if ((flags & DT_IRQ_SENSE_MASK) != DT_IRQ_LEVEL_HIGH)
		return;
	parent = ofnode_read_size(pmu, "interrupt-parent") >= 0 ? pmu : root;
	parent = ofnode_parse_phandle(parent, "interrupt-parent", 0);
	if (!ofnode_valid(parent) || !ofnode_is_enabled(parent))
		return;
	if (type == GIC_DT_PPI && ofnode_equal(parent, gic) && number < 16) {
		u32 targets = (flags >> 8) & 0xff, cpu_id = res->mpidr & 0xff;

		if (!targets || (cpu_id < 8 && (targets & BIT(cpu_id))))
			res->pmu_gsiv = GIC_PPI_BASE + number;
		return;
	}
	if (type != GIC_DT_SPI || number > 987)
		return;
	if (!ofnode_equal(parent, gic) &&
	    (!ofnode_device_is_compatible(root, "xiaomi,mocha") ||
	     !ofnode_device_is_compatible(parent, "nvidia,tegra124-ictlr") ||
	     !ofnode_equal(ofnode_parse_phandle(parent, "interrupt-parent", 0), gic)))
		return;
	res->pmu_gsiv = GIC_SPI_BASE + number;
}


static bool winacpi_read_cpu_topology(struct winacpi_resources *res)
{
	ofnode cpus = ofnode_path("/cpus"), cpu;
	bool found[WINACPI_CPU_COUNT] = { false };
	u32 count = 0;

	if (!ofnode_valid(cpus))
		return false;
	ofnode_for_each_subnode(cpu, cpus) {
		fdt_addr_t mpidr;

		const char *device_type;

		if (!ofnode_is_enabled(cpu))
			continue;
		device_type = ofnode_read_string(cpu, "device_type");
		if (!device_type || strcmp(device_type, "cpu") ||
		    !ofnode_device_is_compatible(cpu, "arm,cortex-a15"))
			return false;
		mpidr = ofnode_get_addr_size_index_notrans(cpu, 0, NULL);
		if (mpidr == FDT_ADDR_T_NONE || mpidr >= WINACPI_CPU_COUNT || found[mpidr])
			return false;
		found[mpidr] = true;
		++count;
	}
	if (count != WINACPI_CPU_COUNT)
		return false;
	for (u32 i = 0; i < WINACPI_CPU_COUNT; ++i)
		if (!found[i])
			return false;
	res->cpu_count = count;
	return true;
}

static bool winacpi_read_resources(struct winacpi_resources *res)
{
	ofnode root = ofnode_path("/");
	ofnode gic = ofnode_by_compatible(ofnode_null(), "arm,cortex-a15-gic");
	ofnode timer = ofnode_by_compatible(ofnode_null(), "arm,armv7-timer");
	ofnode parent;
	u32 interrupts[12];

	if (!mocha_av_board_matches(root))
		return false;
	if (!ofnode_valid(gic) || !ofnode_valid(timer) ||
	    !ofnode_is_enabled(gic) || !ofnode_is_enabled(timer))
		return false;

	parent = ofnode_parse_phandle(timer, "interrupt-parent", 0);
	if (!ofnode_valid(parent))
		parent = ofnode_parse_phandle(root, "interrupt-parent", 0);
	if (!ofnode_equal(parent, gic))
		return false;
	res->gicd = ofnode_get_addr_index(gic, 0);
	res->gicc = ofnode_get_addr_index(gic, 1);
	if (!res->gicd || !res->gicc || res->gicd == FDT_ADDR_T_NONE ||
	    res->gicc == FDT_ADDR_T_NONE || res->gicd == res->gicc)
		return false;

	if (ofnode_read_u32_array(timer, "interrupts", interrupts, ARRAY_SIZE(interrupts)))
		return false;
	for (int i = 0; i < ARRAY_SIZE(res->timer_gsiv); ++i) {
		u32 polarity = interrupts[i * 3 + 2] & DT_IRQ_SENSE_MASK;

		if (interrupts[i * 3] != GIC_DT_PPI || interrupts[i * 3 + 1] >= 16 ||
		    (polarity != DT_IRQ_LEVEL_HIGH && polarity != DT_IRQ_LEVEL_LOW))
			return false;
		res->timer_gsiv[i] = GIC_PPI_BASE + interrupts[i * 3 + 1];
		res->timer_flags[i] = polarity == DT_IRQ_LEVEL_LOW ? GTDT_FLAG_INT_ACTIVE_LOW : 0;
	}
	res->mpidr = read_mpidr() & CPU_AFFINITY_MASK;
	if (res->mpidr != 0 || !winacpi_read_cpu_topology(res))
		return false;
	winacpi_read_pmu(res, root, gic);
	/* All four A15 cores share the same PPI PMU interrupt. */
	for (int i = 0; i < WINACPI_CPU_COUNT; ++i)
		res->pmu_gsiv_all[i] = res->pmu_gsiv;
	return true;
}

static u64 winprobe_read_cntvct(void)
{
	u64 ticks;

	asm volatile("isb\n\tmrrc p15, 1, %Q0, %R0, c14" : "=r" (ticks));
	return ticks;
}

static u32 winprobe_read_cntv_ctl(void)
{
	u32 ctl;

	asm volatile("mrc p15, 0, %0, c14, c3, 1" : "=r" (ctl));
	return ctl;
}

static void winprobe_write_cntv_ctl(u32 ctl)
{
	asm volatile("mcr p15, 0, %0, c14, c3, 1\n\tisb" : : "r" (ctl) : "memory");
}

static void EFIAPI winprobe_timer_before_ebs(struct efi_event *event, void *context)
{
	const struct winacpi_resources *resources = context;
	u32 irq = resources->timer_gsiv[GTDT_VIRTUAL_TIMER];
	u32 irq_mask = BIT(irq), freq, ctl, expired_ctl, interval;
	u32 pending_before, pending_during, pending_after;
	unsigned long cpsr;
	u64 compare, start, elapsed;
	u8 __iomem *gicd, *gicc;
	bool exercised;

	EFI_ENTRY("%p, %p", event, context);
	gicd = map_sysmem(resources->gicd, SZ_4K);
	gicc = map_sysmem(resources->gicc, SZ_4K);
	cpsr = get_cpsr();
	asm volatile("mrc p15, 0, %0, c14, c0, 0" : "=r" (freq));
	ctl = winprobe_read_cntv_ctl();
	pending_before = !!(readl(gicd + GICD_ISPENDRn) & irq_mask);
	exercised = freq && !(ctl & CNTV_CTL_ENABLE) && !pending_before &&
		    (cpsr & (I_BIT | F_BIT)) == (I_BIT | F_BIT);
	start = winprobe_read_cntvct();
	if (exercised) {
		/* Preserve the full compare value and leave the GIC untouched. */
		asm volatile("mrrc p15, 3, %Q0, %R0, c14" : "=r" (compare));
		interval = max(1U, freq / 1000);
		asm volatile("mcr p15, 0, %0, c14, c3, 0" : : "r" (interval));
		winprobe_write_cntv_ctl(CNTV_CTL_ENABLE);
	}
	udelay(2000);
	elapsed = winprobe_read_cntvct() - start;
	expired_ctl = winprobe_read_cntv_ctl();
	pending_during = !!(readl(gicd + GICD_ISPENDRn) & irq_mask);
	if (exercised) {
		winprobe_write_cntv_ctl(ctl & CNTV_CTL_IMASK);
		asm volatile("mcrr p15, 3, %Q0, %R0, c14\n\tisb"
			     : : "r" (compare) : "memory");
	}
	pending_after = !!(readl(gicd + GICD_ISPENDRn) & irq_mask);

	printf("WINPROBE GICD ctl=%08x typer=%08x group0=%08x enable0=%08x\n",
	       readl(gicd + GICD_CTLR), readl(gicd + GICD_TYPER),
	       readl(gicd + GICD_IGROUPRn), readl(gicd + GICD_ISENABLERn));
	printf("WINPROBE GICC ctl=%08x pmr=%02x bpr=%u ppi%u priority=%02x\n",
	       readl(gicc + GICC_CTLR), readl(gicc + GICC_PMR) & 0xff,
	       readl(gicc + GICC_BPR) & 7, irq,
	       readb(gicd + GICD_IPRIORITYRn + irq));
#ifdef CONFIG_TARGET_MOCHA
	printf("WINPROBE handoff CPU %s CPSR=%08lx\n",
	       tegra_cpu_is_non_secure() ? "NS" : "secure", cpsr);
#endif
	printf("WINPROBE CNTVCT delta=%llu freq=%u CNTV_CTL=%x/%x expired=%u ppi%u pending=%u/%u/%u test=%s\n",
	       (unsigned long long)elapsed, freq, ctl, expired_ctl,
	       !!(expired_ctl & CNTV_CTL_ISTATUS), irq, pending_before,
	       pending_during, pending_after, exercised ? "armed" : "skipped");
	unmap_sysmem(gicc);
	unmap_sysmem(gicd);
	(void)EFI_EXIT(EFI_SUCCESS);
}

static void winacpi_header(struct acpi_table_header *header, const char *sig,
			   u32 length, u8 revision)
{
	memcpy(header->signature, sig, sizeof(header->signature));
	header->length = length;
	header->revision = revision;
	memcpy(header->oem_id, OEM_ID, sizeof(header->oem_id));
	memcpy(header->oem_table_id, "MOCHASD3", sizeof(header->oem_table_id));
	header->oem_revision = 1;
	memcpy(header->creator_id, "UBOT", sizeof(header->creator_id));
	header->creator_revision = 1;
	header->checksum = table_compute_checksum(header, length);
}

static void winacpi_fill(struct winacpi_tables *tables,
			 const struct winacpi_resources *res, phys_addr_t parking_base)
{
	memcpy(tables->dsdt.aml, cpu_aml, sizeof(cpu_aml));
	u32 dsdt_len = sizeof(tables->dsdt.header) + sizeof(cpu_aml);
	if (res->cpu_count == WINACPI_CPU_COUNT) {
		memcpy(tables->dsdt.aml + sizeof(cpu_aml), cpu_extra_aml,
		       sizeof(cpu_extra_aml));
		dsdt_len += sizeof(cpu_extra_aml);
	}
	winacpi_header(&tables->dsdt.header, "DSDT", dsdt_len, 2);

	tables->fadt.x_dsdt = nomap_to_sysmem(&tables->dsdt);
	tables->fadt.dsdt = tables->fadt.x_dsdt;
	tables->fadt.preferred_pm_profile = ACPI_PM_TABLET;
	tables->fadt.flags = ACPI_FADT_HW_REDUCED_ACPI;
	tables->fadt.minor_revision = 1;
	winacpi_header(&tables->fadt.header, "FACP",
		       offsetof(struct acpi_fadt, hyp_vendor_id), ACPI_FADT_REV_ACPI_5_0);

	for (u32 i = 0; i < res->cpu_count; ++i) {
		struct acpi_madt_gicc gicc = {
			.type           = ACPI_APIC_GICC,
			.length         = GICC_V51_SIZE,
			.cpu_if_num     = i,
			.processor_id   = i,
			.flags          = ACPI_MADTF_ENABLED,
			.parking_proto  = ACPI_PP_VERSION,
			.parked_addr    = parking_base + (phys_addr_t)i * EFI_PAGE_SIZE,
			.phys_base      = res->gicc,
			.mpidr          = i,
			.perf_gsiv      = res->pmu_gsiv_all[i],
		};
		memcpy(tables->madt.gicc[i], &gicc, GICC_V51_SIZE);
	}
	/* Position GICD immediately after the populated GICC entries. */
	u32 madt_len = 44 + res->cpu_count * GICC_V51_SIZE + sizeof(tables->madt.gicd);
	struct acpi_madt_gicd *gicd_ptr = (void *)((u8 *)&tables->madt + 44 +
						    res->cpu_count * GICC_V51_SIZE);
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


efi_status_t winprobe_install_acpi(struct winprobe_acpi *acpi,
				   struct efi_event **timer_event, bool usb_ready)
{
	struct winacpi_tables *tables;
	struct acpi_pp_page *parking;
	struct winacpi_resources resources = { .usb_ready = usb_ready };
	efi_status_t status;
	u64 address = 0, parking_address = 0;

	_Static_assert(sizeof(*parking) == EFI_PAGE_SIZE, "one parking page per GICC");
	_Static_assert(sizeof(*tables) <= EFI_PAGE_SIZE, "ACPI tables must fit in one page");

	if (efi_get_configuration_table(&acpi_guid))
		return EFI_ALREADY_STARTED;
	if (!winacpi_read_resources(&resources)) {
		puts("WINPROBE unsupported GICv2 or architected timers in FDT\n");
		return EFI_UNSUPPORTED;
	}
	status = efi_allocate_pages(EFI_ALLOCATE_ANY_PAGES, EFI_ACPI_RECLAIM_MEMORY,
				    1, &address);
	if (status != EFI_SUCCESS)
		return status;

	/* Allocate WINACPI_CPU_COUNT contiguous parking pages (one mailbox per core). */
	status = efi_allocate_pages(EFI_ALLOCATE_ANY_PAGES, EFI_RESERVED_MEMORY_TYPE,
				    WINACPI_CPU_COUNT, &parking_address);
	if (status != EFI_SUCCESS)
		goto free_tables;

	parking = (void *)(uintptr_t)parking_address;
	memset(parking, 0, WINACPI_CPU_COUNT * EFI_PAGE_SIZE);
	/* CPU0 starts ownerless; APs keep the invalid marker until the owner writes theirs. */
	for (int i = 0; i < WINACPI_CPU_COUNT; ++i) {
		parking[i].cpu_id = ACPI_PP_CPU_ID_INVALID;
	}
	flush_dcache_range((ulong)parking,
			   (ulong)(parking + WINACPI_CPU_COUNT));

	tables = (void *)(uintptr_t)address;
	memset(tables, 0, EFI_PAGE_SIZE);
	if (timer_event) {
		timer_probe_resources = resources;
		status = efi_create_event(EVT_NOTIFY_SIGNAL, TPL_CALLBACK,
					  winprobe_timer_before_ebs,
					  &timer_probe_resources, &before_ebs_guid,
					  timer_event);
		if (status != EFI_SUCCESS)
			goto free_parking;
	}
	winacpi_fill(tables, &resources, nomap_to_sysmem(parking));
	status = efi_install_configuration_table(&acpi_guid, &tables->rsdp);
	if (status != EFI_SUCCESS) {
		if (timer_event) {
			EFI_CALL(efi_close_event(*timer_event));
			*timer_event = NULL;
		}
		goto free_parking;
	}

	acpi->tables  = address;
	acpi->parking = parking_address;
	printf("WINPROBE GICC performance GSIV=%u\n", resources.pmu_gsiv);
	for (int i = 0; i < WINACPI_CPU_COUNT; ++i)
		printf("WINPROBE GICC%d parking v%u mailbox=%llx mpidr=%u\n", i,
		       ACPI_PP_VERSION,
		       (unsigned long long)(nomap_to_sysmem(parking) +
					    (u64)i * EFI_PAGE_SIZE), i);
	printf("WINPROBE ACPI RSDP=%llx GICD=%llx GICC=%llx timer=%u/%u/%u/%u\n",
	       (unsigned long long)nomap_to_sysmem(&tables->rsdp),
	       (unsigned long long)resources.gicd,
	       (unsigned long long)resources.gicc,
	       resources.timer_gsiv[0], resources.timer_gsiv[1],
	       resources.timer_gsiv[2], resources.timer_gsiv[3]);
	return EFI_SUCCESS;

free_parking:
	efi_free_pages(parking_address, WINACPI_CPU_COUNT);
free_tables:
	efi_free_pages(address, 1);
	return status;
}

efi_status_t winprobe_remove_acpi(const struct winprobe_acpi *acpi)
{
	efi_status_t status, parking_status;

	status = efi_install_configuration_table(&acpi_guid, NULL);
	if (status != EFI_SUCCESS)
		return status;
	parking_status = efi_free_pages(acpi->parking, WINACPI_CPU_COUNT);
	status = efi_free_pages(acpi->tables, 1);
	return parking_status != EFI_SUCCESS ? parking_status : status;
}
