// SPDX-License-Identifier: GPL-2.0+
/* A single boot CPU and the standard ARM resources used during WinPE bring-up. */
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
#ifdef CONFIG_MOCHA_R7
#include <time.h>
#include <asm/arch/powergate.h>
#endif

#include "mocha_winacpi.h"
#ifdef CONFIG_MOCHA_WINPROBE_USB1
#include "mocha_usb1_generated.c"
#endif

#ifdef CONFIG_MOCHA_TOUCH_ACPI_SOURCE
#include "mocha_touch.h"
#include "mocha_touch_source_generated.c"
#endif

#define CPU_AFFINITY_MASK 0x00ffffff
#define GIC_DT_SPI 0
#define GIC_DT_PPI 1
#define GIC_PPI_BASE 16
#define GIC_SPI_BASE 32
#define DT_IRQ_SENSE_MASK 0xf
#define DT_IRQ_LEVEL_HIGH 4
#define DT_IRQ_LEVEL_LOW 8
#define GICC_V51_SIZE offsetof(struct acpi_madt_gicc, efficiency)
#define MADT_HEADER_SIZE sizeof(struct acpi_madt)
#define WINACPI_BASE_ENTRIES 3
#ifdef CONFIG_MOCHA_R7
#define WINACPI_MAX_CPUS 4
#define WINACPI_R7_ENTRIES 1
#else
#define WINACPI_MAX_CPUS 1
#define WINACPI_R7_ENTRIES 0
#endif
#define WINACPI_ENTRIES (WINACPI_BASE_ENTRIES + WINACPI_R7_ENTRIES + \
			IS_ENABLED(CONFIG_MOCHA_WINPROBE_USB1) + \
			IS_ENABLED(CONFIG_MOCHA_TOUCH_ACPI_SOURCE))
#define GTDT_VIRTUAL_TIMER 2
#define CNTV_CTL_ENABLE BIT(0)
#define CNTV_CTL_IMASK BIT(1)
#define CNTV_CTL_ISTATUS BIT(2)

/* Scope (\_SB) { Device (CPU0) { Name (_HID, "ACPI0007") Name (_UID, Zero) } } */
static const u8 cpu_aml[] = {
	0x10, 0x22, 0x5c, '_', 'S', 'B', '_',
	0x5b, 0x82, 0x1a, 'C', 'P', 'U', '0',
	0x08, '_', 'H', 'I', 'D', 0x0d, 'A', 'C', 'P', 'I', '0', '0', '0', '7', 0,
	0x08, '_', 'U', 'I', 'D', 0x00,
};

#ifdef CONFIG_MOCHA_R7
/* \_SB.G20A: ACPI\MOCH0016, two 16 MiB windows and GSIs 189/190.
 * Compiled from gpu-r6/board-acpi/Gk20aPresent.asl (SSDT, 133 bytes). */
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

/* DSDT body appended for CPU1..CPU3 once all three APs witness.
 * Compiled from cpu-r6/topology/Cpu1to3.asl (SSDT body, 94 bytes). */
static const u8 cpu_extra_aml[] = {
	0x10,0x4d,0x05,0x5c,0x5f,0x53,0x42,0x5f,0x5b,0x82,0x1a,0x43,0x50,0x55,0x31,0x08,
	0x5f,0x48,0x49,0x44,0x0d,0x41,0x43,0x50,0x49,0x30,0x30,0x30,0x37,0x00,0x08,0x5f,
	0x55,0x49,0x44,0x01,0x5b,0x82,0x1b,0x43,0x50,0x55,0x32,0x08,0x5f,0x48,0x49,0x44,
	0x0d,0x41,0x43,0x50,0x49,0x30,0x30,0x30,0x37,0x00,0x08,0x5f,0x55,0x49,0x44,0x0a,
	0x02,0x5b,0x82,0x1b,0x43,0x50,0x55,0x33,0x08,0x5f,0x48,0x49,0x44,0x0d,0x41,0x43,
	0x50,0x49,0x30,0x30,0x30,0x37,0x00,0x08,0x5f,0x55,0x49,0x44,0x0a,0x03,
};

/* Reset trampoline and parking protocol code, linked from assembly. */
extern char mocha_ap_entry, mocha_ap_entry_text_end, mocha_ap_entry_end;
extern u32 mocha_ap_entry_params[3];
extern const char parking_v1, parking_v1_end;

/*
 * arch/arm/mach-tegra/reset.c keeps the CPU reset handler in the first KiB of
 * IRAM, tells the secure monitor about it and then points EVP at it.
 */
#define MOCHA_IRAM_BASE			0x40000000u
#define MOCHA_IRAM_RESET_SIZE		0x400u
#define MOCHA_SB_CTRL			0x6000C200u
#define MOCHA_SB_EVP_LOCK		BIT(1)
#define MOCHA_SMC_RESET_VECTOR		0x82000001u

/* parking_v1 trace layout, one 40-byte record per AP. */
#define MOCHA_AP_MAGIC		0x4b524150	/* "PARK" */
#define MOCHA_AP_FIRMWARE_OFFSET 0x800
#define MOCHA_AP_TIMEOUT_MS	500

struct mocha_ap_trace {
	u32 magic;
	u32 mpidr;
	u32 midr;
	u32 cpsr;
	u32 sctlr;
	u32 gicc_ctlr;
	u32 wait_reason;
	u32 tries;
	u32 last_ack;
	u32 sgis;
};

static u64 mocha_ap_trace_address;
static bool mocha_ap_trace_allocated;
static bool mocha_ap_powered;
#endif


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
#ifdef CONFIG_MOCHA_R7
		u8 rest[WINACPI_MAX_CPUS * GICC_V51_SIZE +
			sizeof(struct acpi_madt_gicd)];
#else
		u8 gicc[GICC_V51_SIZE];
		struct acpi_madt_gicd gicd;
#endif
	} __packed madt __aligned(16);
	struct acpi_gtdt gtdt __aligned(16);
	struct {
		struct acpi_table_header header;
		u8 aml[sizeof(cpu_aml)
#ifdef CONFIG_MOCHA_R7
		       + sizeof(cpu_extra_aml)
#endif
		];
	} dsdt __aligned(16);
#ifdef CONFIG_MOCHA_R7
	u8 gpu_table[sizeof(gpu_ssdt)] __aligned(16);
#endif
#ifdef CONFIG_MOCHA_WINPROBE_USB1
	u8 usb_ssdt[sizeof(mocha_usb1_generated_aml_code)] __aligned(16);
#endif
#ifdef CONFIG_MOCHA_TOUCH_ACPI_SOURCE
	u8 touch_ssdt[sizeof(mocha_touch_source_generated_aml_code)] __aligned(16);
#endif
};

struct winacpi_resources {
	fdt_addr_t gicd;
	fdt_addr_t gicc;
	u32 mpidr;
	u32 pmu_gsiv;
	bool usb_ready;
	u32 timer_gsiv[4];
	u32 timer_flags[4];
#ifdef CONFIG_MOCHA_R7
	u32 pmu_gsiv_all[WINACPI_MAX_CPUS];
	u32 cpu_count;
	bool pmu_all_ok;
#endif
};

static const efi_guid_t acpi_guid = EFI_ACPI_TABLE_GUID;
static const efi_guid_t before_ebs_guid = EFI_EVENT_GROUP_BEFORE_EXIT_BOOT_SERVICES;
static struct winacpi_resources timer_probe_resources;

/* The supported boards wire their performance interrupt as level-high. */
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
	/* Tegra broadcasts the SPI to the GIC before the LIC wake filters. */
	if (!ofnode_equal(parent, gic) &&
	    (!ofnode_device_is_compatible(root, "xiaomi,mocha") ||
	     !ofnode_device_is_compatible(parent, "nvidia,tegra124-ictlr") ||
	     !ofnode_equal(ofnode_parse_phandle(parent, "interrupt-parent", 0), gic)))
		return;
	res->pmu_gsiv = GIC_SPI_BASE + number;
}

#ifdef CONFIG_MOCHA_R7
/*
 * Every online GICC needs its own performance GSIV. The Tegra124 PMU node
 * lists one level-high SPI per affinity, so resolve all four by phandle.
 * A miss only disables the AP publication; single-CPU bring-up stays valid.
 */
static bool winacpi_read_pmu_all(struct winacpi_resources *res, ofnode root,
				 ofnode gic)
{
	ofnode pmu = ofnode_path("/pmu"), parent, cpu;
	const fdt32_t *irqs;
	int length, count, affinity;

	if (!ofnode_valid(pmu) || !ofnode_is_enabled(pmu) ||
	    (!ofnode_device_is_compatible(pmu, "arm,cortex-a15-pmu") &&
	     !ofnode_device_is_compatible(pmu, "arm,armv8-pmuv3")))
		return false;
	irqs = ofnode_read_prop(pmu, "interrupts", &length);
	if (!irqs || length <= 0 || length % (3 * sizeof(*irqs)))
		return false;
	count = length / (3 * sizeof(*irqs));
	affinity = ofnode_read_size(pmu, "interrupt-affinity");
	if (affinity != count * sizeof(*irqs))
		return false;
	parent = ofnode_read_size(pmu, "interrupt-parent") >= 0 ? pmu : root;
	parent = ofnode_parse_phandle(parent, "interrupt-parent", 0);
	if (!ofnode_valid(parent) || !ofnode_is_enabled(parent))
		return false;
	/* Tegra broadcasts the SPI to the GIC before the LIC wake filters. */
	if (!ofnode_equal(parent, gic) &&
	    (!ofnode_device_is_compatible(root, "xiaomi,mocha") ||
	     !ofnode_device_is_compatible(parent, "nvidia,tegra124-ictlr") ||
	     !ofnode_equal(ofnode_parse_phandle(parent, "interrupt-parent", 0), gic)))
		return false;
	for (unsigned int id = 0; id < WINACPI_MAX_CPUS; ++id) {
		int i;

		for (i = 0; i < count; ++i) {
			cpu = ofnode_parse_phandle(pmu, "interrupt-affinity", i);
			if (ofnode_valid(cpu) && ofnode_is_enabled(cpu) &&
			    ofnode_equal(ofnode_get_parent(cpu), ofnode_path("/cpus")) &&
			    ofnode_get_addr_size_index_notrans(cpu, 0, NULL) == id)
				break;
		}
		if (i == count || fdt32_to_cpu(irqs[3 * i]) != GIC_DT_SPI ||
		    fdt32_to_cpu(irqs[3 * i + 1]) > 987)
			return false;
		res->pmu_gsiv_all[id] = GIC_SPI_BASE + fdt32_to_cpu(irqs[3 * i + 1]);
	}
	return true;
}
#endif

static bool winacpi_read_resources(struct winacpi_resources *res)
{
	ofnode root = ofnode_path("/");
	ofnode gic = ofnode_by_compatible(ofnode_null(), "arm,cortex-a15-gic");
	ofnode timer = ofnode_by_compatible(ofnode_null(), "arm,armv7-timer");
	ofnode parent;
	u32 interrupts[12];

	if (!ofnode_device_is_compatible(root, "xiaomi,mocha") &&
	    !ofnode_device_is_compatible(root, "linux,dummy-virt"))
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
	winacpi_read_pmu(res, root, gic);
#ifdef CONFIG_MOCHA_R7
	res->pmu_all_ok = winacpi_read_pmu_all(res, root, gic);
	res->cpu_count = 1;
#endif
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
	memcpy(header->oem_table_id, "MOCHAWPE", sizeof(header->oem_table_id));
	header->oem_revision = 1;
	memcpy(header->creator_id, "UBOT", sizeof(header->creator_id));
	header->creator_revision = 1;
	header->checksum = table_compute_checksum(header, length);
}

static void winacpi_fill(struct winacpi_tables *tables,
			const struct winacpi_resources *res, phys_addr_t parking)
{
	unsigned int entries = WINACPI_BASE_ENTRIES;
	struct acpi_madt_gicd gicd = {
		.type = ACPI_APIC_GICD,
		.length = sizeof(gicd),
		.phys_base = res->gicd,
		.gic_version = 2,
	};
	struct acpi_madt_gicc gicc = {
		.type = ACPI_APIC_GICC,
		.length = GICC_V51_SIZE,
		.cpu_if_num = res->mpidr & 0xff,
		/* ACPI Processor UID must match DSDT CPU0 _UID (Zero). */
		.processor_id = res->mpidr & 0xff,
		.flags = ACPI_MADTF_ENABLED,
		.parking_proto = ACPI_PP_VERSION,
		.parked_addr = parking,
		.phys_base = res->gicc,
		.mpidr = res->mpidr,
		.perf_gsiv = res->pmu_gsiv,
	};

#ifdef CONFIG_MOCHA_R7
	unsigned int ncpu = res->cpu_count > WINACPI_MAX_CPUS ?
			    WINACPI_MAX_CPUS : res->cpu_count;
	unsigned int dsdt_len = sizeof(cpu_aml) +
				(ncpu > 1 ? sizeof(cpu_extra_aml) : 0);
	u8 *madt = (u8 *)&tables->madt;

	memcpy(tables->dsdt.aml, cpu_aml, sizeof(cpu_aml));
	if (ncpu > 1)
		memcpy(tables->dsdt.aml + sizeof(cpu_aml), cpu_extra_aml,
		       sizeof(cpu_extra_aml));
	winacpi_header(&tables->dsdt.header, "DSDT",
		       sizeof(struct acpi_table_header) + dsdt_len, 2);
#else
	memcpy(tables->dsdt.aml, cpu_aml, sizeof(cpu_aml));
	winacpi_header(&tables->dsdt.header, "DSDT", sizeof(tables->dsdt), 2);
#endif

	tables->fadt.x_dsdt = nomap_to_sysmem(&tables->dsdt);
	tables->fadt.dsdt = tables->fadt.x_dsdt;
	tables->fadt.preferred_pm_profile = ACPI_PM_TABLET;
	tables->fadt.flags = ACPI_FADT_HW_REDUCED_ACPI;
	tables->fadt.minor_revision = 1;
	winacpi_header(&tables->fadt.header, "FACP",
		       offsetof(struct acpi_fadt, hyp_vendor_id), ACPI_FADT_REV_ACPI_5_0);

#ifdef CONFIG_MOCHA_R7
	memcpy(madt + MADT_HEADER_SIZE, &gicc, GICC_V51_SIZE);
	for (unsigned int i = 1; i < ncpu; ++i) {
		struct acpi_madt_gicc ap = gicc;

		ap.cpu_if_num = i;
		/* DSDT CPU1..CPU3 declare _UID 1..3; the GICC UID must match. */
		ap.processor_id = i;
		ap.mpidr = i;
		ap.parked_addr = parking + (phys_addr_t)i * EFI_PAGE_SIZE;
		ap.perf_gsiv = res->pmu_gsiv_all[i];
		memcpy(madt + MADT_HEADER_SIZE + i * GICC_V51_SIZE, &ap,
		       GICC_V51_SIZE);
	}
	memcpy(madt + MADT_HEADER_SIZE + ncpu * GICC_V51_SIZE, &gicd, sizeof(gicd));
	winacpi_header((struct acpi_table_header *)madt, "APIC",
		       MADT_HEADER_SIZE + ncpu * GICC_V51_SIZE + sizeof(gicd),
		       ACPI_MADT_REV_ACPI_5_0);
#else
	memcpy(tables->madt.gicc, &gicc, GICC_V51_SIZE);
	tables->madt.gicd.type = ACPI_APIC_GICD;
	tables->madt.gicd.length = sizeof(tables->madt.gicd);
	tables->madt.gicd.phys_base = res->gicd;
	tables->madt.gicd.gic_version = 2;
	winacpi_header(&tables->madt.header.header, "APIC", sizeof(tables->madt),
		       ACPI_MADT_REV_ACPI_5_0);
#endif

	/* The boot CPU uses architected CP15 timers. No MMIO timer frame is exposed. */
	tables->gtdt.cnt_ctrl_base = ~(u64)0;
	tables->gtdt.cnt_read_base = ~(u64)0;
	tables->gtdt.sec_el1_gsiv = res->timer_gsiv[0];
	tables->gtdt.sec_el1_flags = res->timer_flags[0];
	tables->gtdt.el1_gsiv = res->timer_gsiv[1];
	tables->gtdt.el1_flags = res->timer_flags[1];
	tables->gtdt.virt_el1_gsiv = res->timer_gsiv[2];
	tables->gtdt.virt_el1_flags = res->timer_flags[2];
	tables->gtdt.el2_gsiv = res->timer_gsiv[3];
	tables->gtdt.el2_flags = res->timer_flags[3];
	winacpi_header(&tables->gtdt.header, "GTDT",
		       offsetof(struct acpi_gtdt, virt_el2_gsiv), 2);

	tables->rsdt.entry[0] = nomap_to_sysmem(&tables->fadt);
	tables->rsdt.entry[1] = nomap_to_sysmem(&tables->madt);
	tables->rsdt.entry[2] = nomap_to_sysmem(&tables->gtdt);
#ifdef CONFIG_MOCHA_R7
	memcpy(tables->gpu_table, gpu_ssdt, sizeof(gpu_ssdt));
	tables->rsdt.entry[entries++] = nomap_to_sysmem(tables->gpu_table);
#endif
#ifdef CONFIG_MOCHA_WINPROBE_USB1
	if (res->usb_ready) {
		memcpy(tables->usb_ssdt, mocha_usb1_generated_aml_code, sizeof(tables->usb_ssdt));
		tables->rsdt.entry[entries++] = nomap_to_sysmem(tables->usb_ssdt);
	}
#endif
#ifdef CONFIG_MOCHA_TOUCH_ACPI_SOURCE
	if (mocha_touch_boot_ready()) {
		memcpy(tables->touch_ssdt, mocha_touch_source_generated_aml_code, sizeof(tables->touch_ssdt));
		tables->rsdt.entry[entries++] = nomap_to_sysmem(tables->touch_ssdt);
	}
#endif
#ifdef CONFIG_MOCHA_R7
	for (unsigned int i = 0; i < entries; ++i)
		tables->xsdt.entry[i] = tables->rsdt.entry[i];
	winacpi_header(&tables->rsdt.header, "RSDT", sizeof(tables->rsdt.header) +
		       entries * sizeof(tables->rsdt.entry[0]), 1);
	winacpi_header(&tables->xsdt.header, "XSDT", sizeof(tables->xsdt.header) +
		       entries * sizeof(tables->xsdt.entry[0]), 1);
#else
	for (int i = 0; i < WINACPI_ENTRIES; ++i)
		tables->xsdt.entry[i] = tables->rsdt.entry[i];
	winacpi_header(&tables->rsdt.header, "RSDT", sizeof(tables->rsdt), 1);
	winacpi_header(&tables->xsdt.header, "XSDT", sizeof(tables->xsdt), 1);
#endif

	memcpy(tables->rsdp.signature, RSDP_SIG, sizeof(tables->rsdp.signature));
	memcpy(tables->rsdp.oem_id, OEM_ID, sizeof(tables->rsdp.oem_id));
	tables->rsdp.revision = ACPI_RSDP_REV_ACPI_2_0;
	tables->rsdp.rsdt_address = nomap_to_sysmem(&tables->rsdt);
	tables->rsdp.xsdt_address = nomap_to_sysmem(&tables->xsdt);
	tables->rsdp.length = sizeof(tables->rsdp);
	tables->rsdp.checksum = table_compute_checksum(&tables->rsdp, 20);
	tables->rsdp.ext_checksum = table_compute_checksum(&tables->rsdp,
							  sizeof(tables->rsdp));
}

#ifdef CONFIG_MOCHA_R7
static void mocha_ap_clean(void *start, size_t len)
{
	ulong line = CONFIG_SYS_CACHELINE_SIZE, begin = (ulong)start & ~(line - 1);

	flush_dcache_range(begin, (begin + len + line - 1) & ~(line - 1));
}

static void mocha_ap_invalidate(void *start, size_t len)
{
	ulong line = CONFIG_SYS_CACHELINE_SIZE, begin = (ulong)start & ~(line - 1);

	invalidate_dcache_range(begin, (begin + len + line - 1) & ~(line - 1));
}

/* Each AP writes this record from its own reset entry before parking in WFI. */
static bool mocha_ap_witness(void)
{
	const u8 *base = (const void *)(uintptr_t)mocha_ap_trace_address;
	ulong start = get_timer(0);
	unsigned int ok = 0;

	/* ap_entry.S selects both the trace and mailbox with Aff0 << 12. */
	_Static_assert(EFI_PAGE_SIZE == (1U << 12), "AP entry uses 4 KiB pages");

	do {
		ok = 0;
		for (unsigned int i = 1; i < WINACPI_MAX_CPUS; ++i) {
			const volatile struct mocha_ap_trace *trace =
				(const void *)(base + i * EFI_PAGE_SIZE);

			mocha_ap_invalidate((void *)trace, sizeof(*trace));
			if (trace->magic == MOCHA_AP_MAGIC &&
			    (trace->mpidr & 0xff) == i && (trace->cpsr & 0x1f) == 0x13 &&
			    !(trace->sctlr & 1) && trace->gicc_ctlr)
				++ok;
		}
		if (ok == WINACPI_MAX_CPUS - 1)
			return true;
	} while (get_timer(start) < MOCHA_AP_TIMEOUT_MS);

	printf("WINPROBE AP witness %u/%u, staying single core\n", ok,
	       WINACPI_MAX_CPUS - 1);
	return false;
}

#if IS_ENABLED(CONFIG_TEGRA_SUPPORT_NON_SECURE)
/* Matches __generic_smc() in drivers/platform/tegra/tegra_sm_interface.c. */
static u32 mocha_smc(u32 arg0, u32 arg1, u32 arg2)
{
	register u32 r0 asm("r0") = arg0;
	register u32 r1 asm("r1") = arg1;
	register u32 r2 asm("r2") = arg2;

	asm volatile(".arch_extension sec\n\tsmc #0"
		     : "+r"(r0) : "r"(r1), "r"(r2) : "memory");
	return r0;
}
#endif

/*
 * Install the AP reset entry the way tegra_cpu_reset_handler_enable() does:
 * copy the position-independent entry into the reserved first KiB of IRAM,
 * hand that address to the secure monitor when this exception level is
 * non-secure, then point the EVP CPU reset vector at IRAM and lock it. If the
 * IRAM address is refused we fall back to the linked DRAM copy, and a second
 * refusal leaves the boot CPU alone. Returns the accepted vector or zero.
 */
static u32 mocha_ap_install_vector(void)
{
	u32 linked = (u32)(uintptr_t)&mocha_ap_entry;
	u32 size = (u32)(uintptr_t)&mocha_ap_entry_text_end - linked;

	if (size > MOCHA_IRAM_RESET_SIZE)
		return 0;
	memcpy((void *)(uintptr_t)MOCHA_IRAM_BASE, &mocha_ap_entry, size);
#if IS_ENABLED(CONFIG_TEGRA_SUPPORT_NON_SECURE)
	if (tegra_cpu_is_non_secure())
		mocha_smc(MOCHA_SMC_RESET_VECTOR, MOCHA_IRAM_BASE, 0);
#endif
	writel(MOCHA_IRAM_BASE, EXCEP_VECTOR_CPU_RESET_VECTOR);
	wmb();
	if (readl(EXCEP_VECTOR_CPU_RESET_VECTOR) == MOCHA_IRAM_BASE) {
		setbits_le32((void *)(uintptr_t)MOCHA_SB_CTRL, MOCHA_SB_EVP_LOCK);
		return MOCHA_IRAM_BASE;
	}

	writel(linked, EXCEP_VECTOR_CPU_RESET_VECTOR);
	wmb();
	if (readl(EXCEP_VECTOR_CPU_RESET_VECTOR) == linked)
		return linked;
	return 0;
}

/*
 * Publish CPU1..CPU3 only after each AP proves it ran the reset entry: the
 * Tegra EVP reset vector must accept the IRAM handler (or the DRAM fallback)
 * and every AP must write its own parking trace. A rejected vector write or a
 * missing trace keeps the proven single-GICC MADT.
 */
static void mocha_ap_start(struct winacpi_resources *res, phys_addr_t parking)
{
	static const enum tegra_powergate gates[] = {
		TEGRA_POWERGATE_CPU1, TEGRA_POWERGATE_CPU2, TEGRA_POWERGATE_CPU3,
	};
	u32 vector;
	u64 trace = 0;
	efi_status_t status;

	res->cpu_count = 1;
	if (!res->pmu_all_ok)
		return;

	status = efi_allocate_pages(EFI_ALLOCATE_ANY_PAGES, EFI_RESERVED_MEMORY_TYPE,
				    WINACPI_MAX_CPUS, &trace);
	if (status != EFI_SUCCESS)
		return;
	for (unsigned int i = 0; i < WINACPI_MAX_CPUS; ++i) {
		struct acpi_pp_page *page =
			(struct acpi_pp_page *)(uintptr_t)(parking + (phys_addr_t)i * EFI_PAGE_SIZE);

		if (i) {
			page->cpu_id = i;
			memcpy((u8 *)page + MOCHA_AP_FIRMWARE_OFFSET, &parking_v1,
			       (size_t)(&parking_v1_end - &parking_v1));
			mocha_ap_clean(page, EFI_PAGE_SIZE);
		}
		memset((void *)(uintptr_t)(trace + (u64)i * EFI_PAGE_SIZE), 0,
		       EFI_PAGE_SIZE);
		mocha_ap_clean((void *)(uintptr_t)(trace + (u64)i * EFI_PAGE_SIZE),
			       EFI_PAGE_SIZE);
	}
	mocha_ap_entry_params[0] = (u32)parking;
	mocha_ap_entry_params[1] = (u32)res->gicc;
	mocha_ap_entry_params[2] = (u32)trace;
	mocha_ap_clean(mocha_ap_entry_params, sizeof(mocha_ap_entry_params));

	mocha_ap_trace_address = trace;
	mocha_ap_trace_allocated = true;

	vector = mocha_ap_install_vector();
	if (!vector) {
		printf("WINPROBE AP reset vector write rejected, staying single core\n");
		return;
	}
	printf("WINPROBE AP reset vector=%x\n", vector);

	for (unsigned int i = 0; i < ARRAY_SIZE(gates); ++i)
		if (tegra_powergate_power_on(gates[i]))
			printf("WINPROBE AP power gate %u failed\n", i + 1);
	mocha_ap_powered = true;

	if (!mocha_ap_witness())
		return;
	res->cpu_count = WINACPI_MAX_CPUS;
	printf("WINPROBE APs online: %u GICC, mailbox=%llx trace=%llx\n",
	       res->cpu_count, (unsigned long long)parking,
	       (unsigned long long)trace);
}
#endif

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

#ifdef CONFIG_MOCHA_R7
	status = efi_allocate_pages(EFI_ALLOCATE_ANY_PAGES, EFI_RESERVED_MEMORY_TYPE,
				    WINACPI_MAX_CPUS, &parking_address);
#else
	status = efi_allocate_pages(EFI_ALLOCATE_ANY_PAGES, EFI_RESERVED_MEMORY_TYPE,
				    1, &parking_address);
#endif
	if (status != EFI_SUCCESS)
		goto free_tables;

	/* CPU0 keeps the invalid ID; only APs own a matching mailbox page. */
	parking = (void *)(uintptr_t)parking_address;
#ifdef CONFIG_MOCHA_R7
	memset(parking, 0, WINACPI_MAX_CPUS * EFI_PAGE_SIZE);
	parking->cpu_id = ACPI_PP_CPU_ID_INVALID;
	flush_dcache_range((ulong)parking,
			   (ulong)parking + WINACPI_MAX_CPUS * EFI_PAGE_SIZE);
#else
	memset(parking, 0, sizeof(*parking));
	parking->cpu_id = ACPI_PP_CPU_ID_INVALID;
	flush_dcache_range((ulong)parking, (ulong)(parking + 1));
#endif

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
#ifdef CONFIG_MOCHA_R7
	mocha_ap_start(&resources, parking_address);
#endif
	winacpi_fill(tables, &resources, nomap_to_sysmem(parking));
	status = efi_install_configuration_table(&acpi_guid, &tables->rsdp);
	if (status != EFI_SUCCESS) {
		if (timer_event) {
			EFI_CALL(efi_close_event(*timer_event));
			*timer_event = NULL;
		}
		goto free_parking;
	}

	acpi->tables = address;
	acpi->parking = parking_address;
	printf("WINPROBE GICC performance GSIV=%u\n", resources.pmu_gsiv);
	printf("WINPROBE GICC parking v%u mailbox=%llx\n", ACPI_PP_VERSION,
	       (unsigned long long)nomap_to_sysmem(parking));
	printf("WINPROBE ACPI RSDP=%llx GICD=%llx GICC=%llx timer=%u/%u/%u/%u\n",
	       (unsigned long long)nomap_to_sysmem(&tables->rsdp),
	       (unsigned long long)resources.gicd, (unsigned long long)resources.gicc,
	       resources.timer_gsiv[0], resources.timer_gsiv[1],
	       resources.timer_gsiv[2], resources.timer_gsiv[3]);
#ifdef CONFIG_MOCHA_R7
	printf("WINPROBE ACPI CPUs=%u GPU=MOCH0016\n", resources.cpu_count);
#endif
	return EFI_SUCCESS;

free_parking:
#ifdef CONFIG_MOCHA_R7
	if (!mocha_ap_powered)
		efi_free_pages(parking_address, WINACPI_MAX_CPUS);
#else
	efi_free_pages(parking_address, 1);
#endif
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
#ifdef CONFIG_MOCHA_R7
	if (!mocha_ap_powered) {
		if (mocha_ap_trace_allocated) {
			efi_free_pages(mocha_ap_trace_address, WINACPI_MAX_CPUS);
			mocha_ap_trace_allocated = false;
		}
		parking_status = efi_free_pages(acpi->parking, WINACPI_MAX_CPUS);
	} else {
		/* Parked APs keep reading their mailboxes; never return them. */
		parking_status = EFI_SUCCESS;
	}
#else
	parking_status = efi_free_pages(acpi->parking, 1);
#endif
	status = efi_free_pages(acpi->tables, 1);
	return parking_status != EFI_SUCCESS ? parking_status : status;
}
