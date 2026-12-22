#include "probe.h"
#include <dxgi.h>
#include <d3d11.h>
#include <d3dcompiler.h>

static const GUID factory_iid = {0x770aae78,0xf26f,0x4dba,{0xa8,0x29,0x25,0x3c,0x83,0xd1,0xb3,0x87}};
static const GUID device_iid = {0x54ec77fa,0x1377,0x44e6,{0x8c,0x32,0x88,0xfd,0x5f,0x44,0xc8,0x4c}};
static const char vs_text[] = "float4 main(uint i:SV_VertexID):SV_Position { return float4(i==1?3:-1,i==2?-3:1,0,1); }";
static const char ps_text[] = "float4 main():SV_Target { return float4(1,0,0,1); }";

static int draw_adapter(IDXGIAdapter1 *adapter, const DXGI_ADAPTER_DESC1 *expected) {
    HMODULE d3d=LoadLibraryExW(L"d3d11.dll",NULL,LOAD_LIBRARY_SEARCH_SYSTEM32);
    HMODULE compiler=LoadLibraryExW(L"d3dcompiler_47.dll",NULL,LOAD_LIBRARY_SEARCH_SYSTEM32);
    PFN_D3D11_CREATE_DEVICE create=d3d?(PFN_D3D11_CREATE_DEVICE)(void *)GetProcAddress(d3d,"D3D11CreateDevice"):NULL;
    pD3DCompile compile=compiler?(pD3DCompile)(void *)GetProcAddress(compiler,"D3DCompile"):NULL;
    ID3D11Device *dev=NULL; ID3D11DeviceContext *ctx=NULL; IDXGIDevice *dxdev=NULL; IDXGIAdapter *actual=NULL;
    ID3D11Texture2D *target=NULL,*staging=NULL; ID3D11RenderTargetView *view=NULL; ID3D11RasterizerState *raster=NULL;
    ID3DBlob *vsb=NULL,*psb=NULL; ID3D11VertexShader *vs=NULL; ID3D11PixelShader *ps=NULL;
    HRESULT hr=E_FAIL; const char *stage="runtime"; int rc=4;
    const D3D_FEATURE_LEVEL levels[]={D3D_FEATURE_LEVEL_11_0,D3D_FEATURE_LEVEL_10_1,D3D_FEATURE_LEVEL_10_0};
    D3D_FEATURE_LEVEL got=0; DXGI_ADAPTER_DESC desc;
    const FLOAT blue[4]={0.f,0.f,1.f,1.f};
    D3D11_TEXTURE2D_DESC td={0}; D3D11_RASTERIZER_DESC rd={0};
    D3D11_VIEWPORT vp={0,0,4,4,0,1}; D3D11_RECT scissor={0,0,2,2}; D3D11_MAPPED_SUBRESOURCE mapping={0};
#define CHECK_AT(name,call) do { stage=(name);hr=(call);if(FAILED(hr))goto end; } while(0)
    if(!create || !compile) {rc=2;hr=HRESULT_FROM_WIN32(ERROR_PROC_NOT_FOUND);goto end;}
    CHECK_AT("create_device",create((IDXGIAdapter*)adapter,D3D_DRIVER_TYPE_UNKNOWN,NULL,0,levels,3,D3D11_SDK_VERSION,&dev,&got,&ctx));
    CHECK_AT("device_identity",ID3D11Device_QueryInterface(dev,&device_iid,(void**)&dxdev));
    CHECK_AT("get_adapter",IDXGIDevice_GetAdapter(dxdev,&actual));
    CHECK_AT("read_adapter",IDXGIAdapter_GetDesc(actual,&desc));
    report("draw.device_vendor=0x%04x device=0x%04x luid=%08lx:%08lx feature=0x%x",desc.VendorId,desc.DeviceId,(DWORD)desc.AdapterLuid.HighPart,desc.AdapterLuid.LowPart,(unsigned)got);
    if(!local_nvidia(desc.VendorId,expected->Flags) || desc.DeviceId!=expected->DeviceId || desc.AdapterLuid.LowPart!=expected->AdapterLuid.LowPart || desc.AdapterLuid.HighPart!=expected->AdapterLuid.HighPart) {stage="adapter_mismatch";hr=E_FAIL;goto end;}
    CHECK_AT("compile_vs",compile(vs_text,sizeof(vs_text)-1,NULL,NULL,NULL,"main","vs_4_0",0,0,&vsb,NULL));
    CHECK_AT("compile_ps",compile(ps_text,sizeof(ps_text)-1,NULL,NULL,NULL,"main","ps_4_0",0,0,&psb,NULL));
    CHECK_AT("create_vs",ID3D11Device_CreateVertexShader(dev,ID3D10Blob_GetBufferPointer(vsb),ID3D10Blob_GetBufferSize(vsb),NULL,&vs));
    CHECK_AT("create_ps",ID3D11Device_CreatePixelShader(dev,ID3D10Blob_GetBufferPointer(psb),ID3D10Blob_GetBufferSize(psb),NULL,&ps));
    td.Width=td.Height=4;td.MipLevels=td.ArraySize=1;td.Format=DXGI_FORMAT_R8G8B8A8_UNORM;td.SampleDesc.Count=1;
    td.Usage=D3D11_USAGE_DEFAULT;td.BindFlags=D3D11_BIND_RENDER_TARGET;
    CHECK_AT("render_texture",ID3D11Device_CreateTexture2D(dev,&td,NULL,&target));
    CHECK_AT("render_view",ID3D11Device_CreateRenderTargetView(dev,(ID3D11Resource*)target,NULL,&view));
    td.Usage=D3D11_USAGE_STAGING;td.BindFlags=0;td.CPUAccessFlags=D3D11_CPU_ACCESS_READ;
    CHECK_AT("readback_texture",ID3D11Device_CreateTexture2D(dev,&td,NULL,&staging));
    rd.FillMode=D3D11_FILL_SOLID;rd.CullMode=D3D11_CULL_NONE;rd.DepthClipEnable=TRUE;rd.ScissorEnable=TRUE;
    CHECK_AT("rasterizer",ID3D11Device_CreateRasterizerState(dev,&rd,&raster));
    ID3D11DeviceContext_OMSetRenderTargets(ctx,1,&view,NULL);
    ID3D11DeviceContext_ClearRenderTargetView(ctx,view,blue);
    ID3D11DeviceContext_RSSetState(ctx,raster);
    ID3D11DeviceContext_RSSetViewports(ctx,1,&vp); ID3D11DeviceContext_RSSetScissorRects(ctx,1,&scissor);
    ID3D11DeviceContext_IASetPrimitiveTopology(ctx,D3D11_PRIMITIVE_TOPOLOGY_TRIANGLELIST);
    ID3D11DeviceContext_VSSetShader(ctx,vs,NULL,0); ID3D11DeviceContext_PSSetShader(ctx,ps,NULL,0);
    ID3D11DeviceContext_Draw(ctx,3,0); ID3D11DeviceContext_OMSetRenderTargets(ctx,0,NULL,NULL);
    ID3D11DeviceContext_CopyResource(ctx,(ID3D11Resource*)staging,(ID3D11Resource*)target);
    CHECK_AT("map",ID3D11DeviceContext_Map(ctx,(ID3D11Resource*)staging,0,D3D11_MAP_READ,0,&mapping));
    int match=pixels_match((const uint8_t*)mapping.pData,mapping.RowPitch);
    ID3D11DeviceContext_Unmap(ctx,(ID3D11Resource*)staging,0);
    CHECK_AT("device_removed",ID3D11Device_GetDeviceRemovedReason(dev));
    if(!match) {stage="pixel_mismatch";hr=E_FAIL;goto end;}
    report("draw.verified=local_nvidia_luid_and_16_pixels");rc=0;
end:
    if(rc) report("draw.failure=%s hr=0x%08lx",stage,(DWORD)hr);
    if(ctx) ID3D11DeviceContext_ClearState(ctx);
#define DROP(type,x) do { if(x) type##_Release(x); } while(0)
    DROP(ID3D11RasterizerState,raster);DROP(ID3D11RenderTargetView,view);DROP(ID3D11Texture2D,staging);DROP(ID3D11Texture2D,target);
    DROP(ID3D11PixelShader,ps);DROP(ID3D11VertexShader,vs);DROP(ID3D10Blob,psb);DROP(ID3D10Blob,vsb);
    DROP(IDXGIAdapter,actual);DROP(IDXGIDevice,dxdev);DROP(ID3D11DeviceContext,ctx);DROP(ID3D11Device,dev);
    if(compiler) FreeLibrary(compiler);
    if(d3d) FreeLibrary(d3d);
    return rc;
}

int inspect_display(int draw) {
    HMODULE dxgi=LoadLibraryExW(L"dxgi.dll",NULL,LOAD_LIBRARY_SEARCH_SYSTEM32);
    typedef HRESULT (WINAPI *create_fn)(REFIID,void **);
    create_fn create=dxgi?(create_fn)(void *)GetProcAddress(dxgi,"CreateDXGIFactory1"):NULL;
    IDXGIFactory1 *factory=NULL; IDXGIAdapter1 *chosen=NULL; DXGI_ADAPTER_DESC1 expected={0};
    unsigned matches=0; int rc=4; HRESULT hr=E_FAIL;
    if(!create) {report("dxgi.unavailable=1");rc=2;goto end;}
    hr=create(&factory_iid,(void**)&factory);if(FAILED(hr)) {report("dxgi.factory_hr=0x%08lx",(DWORD)hr);goto end;}
    for(UINT i=0;i<64;i++) {
        IDXGIAdapter1 *a=NULL;DXGI_ADAPTER_DESC1 d={0};
        hr=IDXGIFactory1_EnumAdapters1(factory,i,&a);
        if(hr==DXGI_ERROR_NOT_FOUND){report("dxgi.count=%u local_nvidia_count=%u",i,matches);rc=0;break;}
        if(FAILED(hr)) {report("dxgi.enum_hr=0x%08lx",(DWORD)hr);break;}
        hr=IDXGIAdapter1_GetDesc1(a,&d);
        if(FAILED(hr)) {report("dxgi.desc_hr=0x%08lx",(DWORD)hr);IDXGIAdapter1_Release(a);break;}
        d.Description[127]=0;
        /* Keep driver-supplied display names within one private report line. */
        for(unsigned j=0; d.Description[j]; j++) {
            unsigned c=d.Description[j];
            if(c<32 || (c>=0x7f && c<=0x9f) || c==0x2028 || c==0x2029) d.Description[j]='?';
        }
        report("dxgi.index=%u vendor=0x%04x device=0x%04x flags=0x%x luid=%08lx:%08lx",i,d.VendorId,d.DeviceId,d.Flags,(DWORD)d.AdapterLuid.HighPart,d.AdapterLuid.LowPart);
        wide("dxgi.description",d.Description);
        if(local_nvidia(d.VendorId,d.Flags)){matches++;if(!chosen){IDXGIAdapter1_AddRef(a);chosen=a;expected=d;}}
        IDXGIAdapter1_Release(a);
    }
    if(!rc && draw) {
        if(matches==1) rc=draw_adapter(chosen,&expected);
        else {report("draw.skipped=%s",matches?"ambiguous_nvidia_adapters":"no_local_nvidia");rc=2;}
    }
end: DROP(IDXGIAdapter1,chosen);DROP(IDXGIFactory1,factory);
    if(dxgi) FreeLibrary(dxgi);
    return rc;
}
