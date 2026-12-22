/* Present PnP tree, for the ARMNT board PE. Build: build_exe(work, source=...).
 * v1, ASCII/CRLF, no arguments. n/parent/target are indices in this walk.
 * board_child belongs to its nearest *observed* target ancestor. depth=1 is
 * a direct child. children in the summary counts those direct edges. All
 * descendants (including nested targets) and SD storage nodes count once.
 * sd_hw and sd_compat mean an exact SD\CLASS_STORAGE member of the respective
 * list. <missing> is CR_NO_SUCH_VALUE, <error>/NA is unknown. CM problem is
 * defined only with DN_HAS_PROBLEM. Counts describe a live, non-atomic walk.
 * Exit 0 requires a verified nonempty root tree and zero errors. Exit 3 also
 * covers stdout failure. No USB control or disk handle is involved.
 */
/* Reuse the existing ARMNT ABI, output, MULTI_SZ validation and exact-match
 * helpers. This private, unused entry has internal linkage and is discarded. */
static void unused_inventory_entry(void) __attribute__((unused));
#define mainCRTStartup unused_inventory_entry
#include "native_dev_pnp_inventory.c"
#undef mainCRTStartup

typedef DWORD (API *LOCATE)(DWORD *, WCHAR *, DWORD);
typedef DWORD (API *RELATIVE)(DWORD *, DWORD, DWORD);
typedef DWORD (API *ID_SIZE)(DWORD *, DWORD, DWORD);
typedef DWORD (API *DEVICE_ID)(DWORD, WCHAR *, DWORD, DWORD);
typedef DWORD (API *CM_PROPERTY)(DWORD, const DEVPROPKEY *, DWORD *, BYTE *, DWORD *, DWORD);
static LOCATE locate;
static RELATIVE child_of, sibling_of, parent_of;
static ID_SIZE id_size;
static DEVICE_ID device_id;
static CM_PROPERTY cm_property;
static const DEVPROPKEY compatible_key={DEVICE_FORMAT,4}, class_key={DEVICE_FORMAT,9};
enum { CR_NO_SUCH_DEVNODE=0x0d, CR_BUFFER_SMALL=0x1a, CR_NO_SUCH_VALUE=0x25, DN_STARTED=8,
       MAX_NODES=4096, PROPERTY_UNITS=65536 };

typedef struct {
    DWORD devinst, parent, depth, children, owner;
    int rooted, target;
    WCHAR id[MAX_DEVICE_ID_LEN];
} NODE;
static NODE nodes[MAX_NODES];
static DWORD used_nodes, acpi_nodes;
static COUNT target_count, started_count, direct_count, descendant_count, storage_count;
/* Fixed bounds also bound the number of relationship calls and photo rows.
 * Oversized properties or trees produce a diagnostic and no negative claim. */
static WCHAR hw_data[PROPERTY_UNITS], other_data[PROPERTY_UNITS];

static int board_error(DWORD index, const char *field, const char *reason, DWORD code) {
    text("board_"); error_line(index,field,reason,code); return 0;
}
static PROC cm_proc(HANDLE dll, const char *name) {
    PROC p=GetProcAddress(dll,name);
    if (!p) board_error(NO_INDEX,name,"GetProcAddress",GetLastError());
    return p;
}
static int board_bind(void) {
    HANDLE dll=LoadLibraryExW(L"cfgmgr32.dll",0,LOAD_LIBRARY_SEARCH_SYSTEM32);
    if (!dll) return board_error(NO_INDEX,"cfgmgr32.dll","LoadLibraryExW",GetLastError());
    locate=(LOCATE)cm_proc(dll,"CM_Locate_DevNodeW");
    child_of=(RELATIVE)cm_proc(dll,"CM_Get_Child");
    sibling_of=(RELATIVE)cm_proc(dll,"CM_Get_Sibling");
    parent_of=(RELATIVE)cm_proc(dll,"CM_Get_Parent");
    id_size=(ID_SIZE)cm_proc(dll,"CM_Get_Device_ID_Size");
    device_id=(DEVICE_ID)cm_proc(dll,"CM_Get_Device_IDW");
    cm_property=(CM_PROPERTY)cm_proc(dll,"CM_Get_DevNode_PropertyW");
    get_status=(GET_STATUS)cm_proc(dll,"CM_Get_DevNode_Status");
    return locate && child_of && sibling_of && parent_of && id_size && device_id && cm_property && get_status;
}

/* Breadth first, with a single visited set. CR_NO_SUCH_DEVNODE is the
 * documented child/sibling terminator. Check the endpoints again below to
 * distinguish it from a previously enumerated node disappearing. */
static int collect_tree(void) {
    DWORD rc=locate(&nodes[0].devinst,0,0);  /* NULL ID, CM_LOCATE_DEVNODE_NORMAL */
    if (rc) return board_error(NO_INDEX,"CM_Locate_DevNodeW","root",rc);
    used_nodes=1; nodes[0].parent=NO_INDEX;
    int complete=1;
    for (DWORD i=0; i<used_nodes; ++i) {
        NODE *parent=&nodes[i]; DWORD next=0;
        rc=child_of(&next,parent->devinst,0);
        while (!rc) {
            for (DWORD j=0; j<used_nodes; ++j) {
                if (nodes[j].devinst==next) return board_error(i,"relation","duplicate_devinst",next);
            }
            if (used_nodes==MAX_NODES) return board_error(i,"relation","node_limit",MAX_NODES);
            NODE *n=&nodes[used_nodes++];
            n->devinst=next; n->parent=i; n->depth=parent->depth+1; ++parent->children;
            rc=sibling_of(&next,n->devinst,0);
        }
        if (rc!=CR_NO_SUCH_DEVNODE) {
            const char *api=parent->children ? "CM_Get_Sibling" : "CM_Get_Child";
            board_error(i,api,"configret",rc); complete=0;
        }
    }
    return complete;
}
static int verify_node(DWORD i) {
    NODE *n=&nodes[i]; DWORD count=0, actual=0;
    DWORD rc=id_size(&count,n->devinst,0); /* Excludes the terminating NUL. */
    if (rc) return board_error(i,"CM_Get_Device_ID_Size","configret",rc);
    if (!count || count>=MAX_DEVICE_ID_LEN) return board_error(i,"instance","invalid_length",count);
    n->id[count]=0xffff;
    rc=device_id(n->devinst,n->id,count+1,0);
    if (rc) return board_error(i,"CM_Get_Device_IDW","configret",rc);
    if (!valid_string(n->id,count+1)) return board_error(i,"instance","malformed",count);
    rc=locate(&actual,i?n->id:0,0);
    if (rc) return board_error(i,"CM_Locate_DevNodeW","recheck",rc);
    if (actual!=n->devinst) return board_error(i,"CM_Locate_DevNodeW","identity_changed",actual);
    if (!i) return 1;
    rc=parent_of(&actual,n->devinst,0);
    if (rc) return board_error(i,"CM_Get_Parent","configret",rc);
    if (actual!=nodes[n->parent].devinst) return board_error(i,"CM_Get_Parent","parent_changed",actual);
    return nodes[n->parent].rooted;
}
static enum state read_property(DWORD i, const DEVPROPKEY *key, const char *name, DWORD expected, WCHAR *data) {
    DWORD bytes=PROPERTY_UNITS*sizeof(WCHAR), type=0;
    DWORD rc=cm_property(nodes[i].devinst,key,&type,(BYTE *)data,&bytes,0);
    if (rc==CR_NO_SUCH_VALUE) return MISSING;
    if (rc) {
        board_error(i,name,"configret",rc);
        if (rc==CR_BUFFER_SMALL) { text("board_error required_bytes="); decimal(bytes); text("\r\n"); }
        return FAILED;
    }
    if (type!=expected) { board_error(i,name,"unexpected_devproptype",type); return FAILED; }
    if (!bytes || (bytes&1) || bytes>PROPERTY_UNITS*sizeof(WCHAR)) {
        board_error(i,name,"invalid_bytes",bytes); return FAILED;
    }
    int valid=expected==DEVPROP_TYPE_STRING_LIST ? valid_list(data,bytes/2) : valid_string(data,bytes/2);
    if (!valid) { board_error(i,name,"malformed",bytes); return FAILED; }
    return OK;
}
static int sd_match(enum state state, const WCHAR *list) {
    if (state!=OK) return state==MISSING ? 0 : -1;
    for (; *list; list=next_string(list)) if (matches(list,"sd\\class_storage",0)) return 1;
    return 0;
}
static void row(const char *role, DWORD i) { text(role); text(" n="); decimal(i); }
static void board_value(enum state state, const WCHAR *data) {
    if (state==OK) escaped(data); else text(state==MISSING?"<missing>":"<error>");
}
/* Only matched targets and their verified descendants need the display
 * properties. Missing class/service is common on unbound devices. */
static void details(const char *role, DWORD i) {
    DWORD status=0, problem=0;
    enum state service_state=read_property(i,&service_key,"service",DEVPROP_TYPE_STRING,hw_data);
    enum state class_state=read_property(i,&class_key,"class",DEVPROP_TYPE_STRING,other_data);
    DWORD rc=get_status(&status,&problem,nodes[i].devinst,0);
    if (rc) board_error(i,"CM_Get_DevNode_Status","configret",rc);
    row(role,i); text(" service="); board_value(service_state,hw_data);
    text(" class="); board_value(class_state,other_data); text("\r\n");
    int started=rc ? -1 : (status&DN_STARTED)!=0;
    row(role,i); text(" status="); if (rc) text("NA"); else hex(status);
    text(" started="); bit(started); text(" has_problem="); bit(rc?-1:(status&DN_HAS_PROBLEM)!=0);
    text(" problem="); if (!rc && (status&DN_HAS_PROBLEM)) hex(problem); else text("NA");
    text("\r\n");
    if (nodes[i].target==1) observe(&started_count,started);
}
static void inspect_board_node(DWORD i, int walk) {
    NODE *n=&nodes[i], *p=&nodes[n->parent];
    n->owner=p->target==1 ? n->parent : p->owner;
    enum state hardware=read_property(i,&hardware_key,"hardware_ids",DEVPROP_TYPE_STRING_LIST,hw_data);
    n->target=hardware==OK ? hardware_match(hw_data) : (hardware==MISSING?0:-1);
    observe(&target_count,n->target);
    if (n->target!=1 && n->owner==NO_INDEX) return;
    if (n->target==1) {
        row("board_target",i); text(" instance="); escaped(n->id); text("\r\n");
        row("board_target",i); text(" parent="); decimal(n->parent); text(" parent_id="); escaped(p->id); text("\r\n");
        row("board_target",i); text(" children="); if (walk) decimal(n->children); else text("NA"); text("\r\n");
    }
    if (n->owner!=NO_INDEX) {
        int sd_hw=sd_match(hardware,hw_data);
        enum state compatible=read_property(i,&compatible_key,"compatible_ids",DEVPROP_TYPE_STRING_LIST,other_data);
        int sd_compat=sd_match(compatible,other_data);
        observe(&descendant_count,1); observe(&direct_count,n->owner==n->parent);
        observe(&storage_count,either(sd_hw,sd_compat));
        row("board_child",i); text(" target="); decimal(n->owner); text(" depth="); decimal(n->depth-nodes[n->owner].depth);
        text(" parent="); decimal(n->parent); text("\r\n");
        row("board_child",i); text(" instance="); escaped(n->id); text("\r\n");
        row("board_child",i); text(" sd_hw="); bit(sd_hw); text(" sd_compat="); bit(sd_compat);
        text(" hw_state="); text(states[hardware]); text(" compat_state="); text(states[compatible]); text("\r\n");
    }
    /* A nested target's n links its target details to its child relation. */
    details(n->target==1?"board_target":"board_child",i);
}
void mainCRTStartup(void) {
    output=GetStdHandle((DWORD)-11);
    int walk=board_bind() && collect_tree();
    nodes[0].owner=NO_INDEX;
    for (DWORD i=0; i<used_nodes; ++i) {
        nodes[i].rooted=verify_node(i);
        if (!nodes[i].rooted) walk=0;
        else if (i && matches(nodes[i].id,"acpi\\",1)) ++acpi_nodes;
    }
    int positive=walk ? used_nodes>1 : -1;
    text("board_root v=1 positive="); bit(positive); text(" walk="); bit(walk);
    text(" nonroot="); if (walk) decimal(used_nodes-1); else text("NA");
    text(" acpi="); if (walk) decimal(acpi_nodes); else text("NA"); text("\r\n");
    text("board_root instance="); if (nodes[0].rooted) escaped(nodes[0].id); else text("NA"); text("\r\n");
    for (DWORD i=1; i<used_nodes; ++i) if (nodes[i].rooted) inspect_board_node(i,walk);
    int coverage=positive==1 && !target_count.unknown;
    text("board_summary"); count_field(" targets=",&target_count,positive==1);
    count_field(" started=",&started_count,coverage); count_field(" children=",&direct_count,coverage);
    count_field(" descendants=",&descendant_count,coverage); count_field(" storage=",&storage_count,coverage);
    text(" errors="); decimal(errors); text("\r\n");
    int ok=positive==1 && !errors;
    text(ok?"board_storage=complete\r\n":"board_storage=incomplete\r\n"); flush(); ExitProcess(ok?0:3);
}
