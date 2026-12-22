#!/usr/bin/python3 -B
"""Native adversarial cases for the production four-core DT topology gate."""
import re
import subprocess
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
SOURCE = HERE / 'passive-acpi-4cpu.c'


def main():
    text = SOURCE.read_text()
    m = re.search(r'^static bool winacpi_read_cpu_topology.*?^\}', text, re.M | re.S)
    if not m:
        raise SystemExit('topology helper missing')
    harness = r'''#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#define WINACPI_CPU_COUNT 4
#define FDT_ADDR_T_NONE UINT32_MAX
typedef uint32_t fdt_addr_t; typedef uint32_t u32;
typedef struct node *ofnode;
struct node { uint32_t id; bool enabled; const char *device_type; bool cortex_a15; struct node *next; };
struct winacpi_resources { uint32_t cpu_count; };
static struct node nodes[6];
static ofnode ofnode_path(const char *path) { return path[0] == '/' ? (ofnode)1 : 0; }
static bool ofnode_valid(ofnode n) { return n != 0; }
static ofnode ofnode_first_subnode(ofnode p) { return p == (ofnode)1 ? &nodes[0] : 0; }
static ofnode ofnode_next_subnode(ofnode n) { return n ? n->next : 0; }
static bool ofnode_is_enabled(ofnode n) { return n->enabled; }
static const char *ofnode_read_string(ofnode n, const char *p) { (void)p; return n->device_type; }
static bool ofnode_device_is_compatible(ofnode n, const char *c)
{ return n->cortex_a15 && !strcmp(c, "arm,cortex-a15"); }
static fdt_addr_t ofnode_get_addr_size_index_notrans(ofnode n, int i, void *size)
{ (void)i; (void)size; return n->id; }
#define ofnode_for_each_subnode(n, p) \
    for ((n) = ofnode_first_subnode(p); ofnode_valid(n); (n) = ofnode_next_subnode(n))
''' + m.group(0) + r'''
static bool check(const uint32_t *ids, const bool *enabled, unsigned n, bool want)
{
 struct winacpi_resources r = {0};
 for (unsigned i=0; i<n; ++i) { nodes[i].id=ids[i]; nodes[i].enabled=enabled[i]; nodes[i].device_type="cpu"; nodes[i].cortex_a15=true; nodes[i].next=(i+1<n)?&nodes[i+1]:0; }
 nodes[n].next=0;
 return winacpi_read_cpu_topology(&r) == want;
}
static bool rejects_bad_identity(bool wrong_type)
{
 const uint32_t ids[]={0,1,2,3}; const bool enabled[]={1,1,1,1};
 if (!check(ids,enabled,4,true)) return false;
 if (wrong_type) nodes[2].device_type="device"; else nodes[2].cortex_a15=false;
 struct winacpi_resources r={0};
 return !winacpi_read_cpu_topology(&r);
}
int main(void)
{
 const uint32_t good[]={0,1,2,3}, reorder[]={3,1,0,2}, three[]={0,1,2}, duplicate[]={0,1,1,3}, outside[]={0,1,2,4}, missing_zero[]={1,2,3,4};
 const bool yes[]={1,1,1,1}, disabled[]={1,1,1,0,1};
 if (!check(good,yes,4,1) || !check(reorder,yes,4,1) ||
     !check(three,yes,3,0) || !check(duplicate,yes,4,0) ||
     !check(outside,yes,4,0) || !check(missing_zero,yes,4,0) ||
     !check((uint32_t[]){0,1,2,3,3},disabled,5,1) ||
     !rejects_bad_identity(true) || !rejects_bad_identity(false)) return 1;
 puts("PASS: 9 DT topology cases (valid, reordered, short, duplicate, out-of-range, missing CPU0, disabled node, bad device_type, wrong compatible)");
 return 0;
}
'''
    with tempfile.TemporaryDirectory(prefix='mocha-cpu-topology-') as d:
        c = Path(d) / 'test.c'; exe = Path(d) / 'test'
        c.write_text(harness)
        subprocess.run(['cc','-std=gnu11','-O2','-Wall','-Wextra','-Werror',str(c),'-o',str(exe)],check=True)
        subprocess.run([str(exe)],check=True)

if __name__ == '__main__': main()
