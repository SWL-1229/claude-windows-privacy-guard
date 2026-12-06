"""Reusable, fail-closed Claude MSIX package WFP rule & audit refresher.

Default mode (`--diagnose`) is strictly read-only, non-elevated, and never
modifies production files, processes, or WFP filters.

`--prepare` (non-elevated) verifies Authenticode signatures (Anthropic, PBC)
on every .exe under the installed Claude package, validates the read-only WFP
plan via the hash-pinned `ClaudeWfpGuard.exe`, freezes the package inventory
under `maintenance/package-<version>-<date>/`, and compiles + self-tests the
version-bound read-only WFP auditor (`DetailedWfpReadOnly.exe`).

`--apply` requires an already elevated Administrator process (no self-elevation
inside `--apply`). It never force-kills user applications, never deletes
foreign holds, never relaxes any WFP rule, and commits only the exact
4*(N+1) persistent BLOCK rules atomically via the hash-pinned
`ClaudeWfpGuard.exe`, followed by live Windows-derived AppID/SID condition
verification before updating `wfp-installed-state.json`, `installed.json`, and
`detector/wfp-audit.json`.

`--gui` is an interactive user-initiated wrapper for the desktop shortcut that
runs read-only diagnostics + preparation first and requests a single standard
Windows UAC prompt only after explicit user confirmation.
"""
from __future__ import annotations

import argparse
import ctypes
from ctypes import wintypes
import datetime
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import time
import uuid

ROOT = Path(__file__).resolve().parent.parent
WFP_DIR = ROOT / 'wfp'
MAINTENANCE_DIR = ROOT / 'maintenance'
DETECTOR_AUDIT_MANIFEST = ROOT / 'detector' / 'wfp-audit.json'
INSTALLED_MARKER = ROOT / 'installed.json'
WFP_STATE_MARKER = ROOT / 'wfp-installed-state.json'
BRAVE_RUNTIME_MARKER = ROOT / 'brave-runtime.json'
EXPECTED_BRAVE_PUBLISHER = 'Brave Software, Inc.'

PINNED_WFP_GUARD_EXE = WFP_DIR / 'ClaudeWfpGuard.exe'
PINNED_PROBE_EXE = ROOT / 'network-probe.exe'
CSC_EXE = Path(r'C:\Windows\Microsoft.NET\Framework64\v4.0.30319\csc.exe')
POWERSHELL_EXE = Path(r'C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe')

EXPECTED_FAMILY = 'Claude_pzs8sxrjxfjjc'
EXPECTED_PUBLISHER = 'Anthropic, PBC'
EXPECTED_PROVIDER = '072c56c8-439b-434c-a899-bb4cc945fb3a'
EXPECTED_SUBLAYER = '6f9118a2-a061-4a24-8e9a-19df01e157c8'
EXPECTED_PROBE_PROVIDER = 'd57caaae-6f57-43f8-b831-3e72bccaf37b'
EXPECTED_PROBE_SUBLAYER = 'f91c2df7-108b-41f3-8269-58ae31221054'
EXPECTED_GATEWAY = '127.0.0.1:17894/TCP'
SERVICE_NAME = 'CoworkVMService'
NO_WINDOW = 0x08000000

INVENTORY_QUERY = r'''
[Console]::OutputEncoding = New-Object System.Text.UTF8Encoding($false)
$ErrorActionPreference = 'Stop'
$packages = @(Get-AppxPackage -Name Claude)
if ($packages.Count -ne 1) { throw 'ambiguous_claude_package' }
$pkg = $packages[0]
if ($pkg.PackageFamilyName -cne 'Claude_pzs8sxrjxfjjc' -or $pkg.Status -ne 'Ok') {
    throw 'package_identity_or_status_invalid'
}
$packageRoot = [IO.Path]::GetFullPath($pkg.InstallLocation).TrimEnd('\')
$appRoot = [IO.Path]::GetFullPath((Join-Path $packageRoot 'app')).TrimEnd('\')
foreach ($root in @($packageRoot, $appRoot)) {
    $item = Get-Item -LiteralPath $root -Force
    if (-not $item.PSIsContainer -or ($item.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
        throw 'package_root_redirected'
    }
}
$boundary = $appRoot + '\'
$pending = New-Object 'System.Collections.Generic.Queue[string]'
$pending.Enqueue($appRoot)
$rows = @()
$files = 0
while ($pending.Count) {
    $dir = $pending.Dequeue()
    foreach ($item in Get-ChildItem -LiteralPath $dir -Force) {
        $files++
        if ($files -gt 10000) { throw 'package_inventory_too_large' }
        $path = [IO.Path]::GetFullPath($item.FullName)
        if (-not $path.StartsWith($boundary, [StringComparison]::OrdinalIgnoreCase) -or ($item.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
            throw 'package_component_redirected'
        }
        if ($item.PSIsContainer) { $pending.Enqueue($path); continue }
        if ([IO.Path]::GetExtension($path) -ine '.exe') { continue }
        if ($rows.Count -ge 64) { throw 'too_many_executable_scopes' }
        $sig = Get-AuthenticodeSignature -LiteralPath $path
        $publisher = if ($sig.SignerCertificate) {
            $sig.SignerCertificate.GetNameInfo([Security.Cryptography.X509Certificates.X509NameType]::SimpleName, $false)
        } else { $null }
        $rows += [pscustomobject]@{
            path = $path
            relative = $path.Substring($boundary.Length)
            signature_status = [string]$sig.Status
            publisher = $publisher
            sha256 = (Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash.ToLowerInvariant()
            file_version = $item.VersionInfo.FileVersion
            product_version = $item.VersionInfo.ProductVersion
        }
    }
}
[pscustomobject]@{
    package = $pkg.PackageFullName
    family = $pkg.PackageFamilyName
    version = [string]$pkg.Version
    install_location = $packageRoot
    app_root = $appRoot
    status = [string]$pkg.Status
    executables = @($rows | Sort-Object path)
} | ConvertTo-Json -Depth 6 -Compress
'''

DETAILED_WFP_CS_TEMPLATE = r'''// Read-only audit of this installation's fixed WFP keys. x64 only.
// No Add/Delete/Set/Transaction/Install/Remove API is declared or called.
// Outputs comparisons, never raw AppID/SID blobs or arbitrary provider data.
using System;
using System.Collections.Generic;
using System.IO;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using System.Web.Script.Serialization;

internal static class DetailedWfpReadOnly {
    const string Root = @"__ROOT__";
    const string Inventory = @"__INVENTORY__";
    const string InventoryHash = "__INVENTORY_HASH__";
    const string Package = "__PACKAGE__";
    const string Family = "__FAMILY__";
    const string AppRoot = @"__APP_ROOT__";
    const int ExecutableCount = __EXEC_COUNT__;
    const int ExpectedFilters = __FILTER_COUNT__;
    static readonly Guid ProviderKey = new Guid("072c56c8-439b-434c-a899-bb4cc945fb3a");
    static readonly Guid SubLayerKey = new Guid("6f9118a2-a061-4a24-8e9a-19df01e157c8");
    static readonly Guid ConnectV4 = new Guid("c38d57d1-05a7-4c33-904f-7fbceee60e82");
    static readonly Guid ConnectV6 = new Guid("4a72393b-319f-44bc-84c3-ba54dcb3b6b4");
    static readonly Guid AppId = new Guid("d78e1e87-8644-4ea5-9437-d809ecefc971");
    static readonly Guid PackageId = new Guid("71bc78fa-f17c-4997-a602-6abb261f351c");
    static readonly Guid RemoteAddress = new Guid("b235ae9a-1d64-49b8-a44c-5ff3d9095045");
    static readonly Guid RemotePort = new Guid("c35a604d-d22b-4e1a-91b4-68f674ee674b");
    static readonly Guid Protocol = new Guid("3971ef2b-623e-4f9a-8cb1-6e79b806b9a7");
    const uint Equal=0, NotEqual=10, Uint8=1, Uint16=2, Uint32=3, Blob=12, Sid=13;

    [StructLayout(LayoutKind.Sequential)] struct DisplayData { public IntPtr name,description; }
    [StructLayout(LayoutKind.Sequential)] struct ByteBlob { public uint size; public IntPtr data; }
    [StructLayout(LayoutKind.Explicit,Size=8)] struct ValueUnion {
        [FieldOffset(0)] public byte u8;
        [FieldOffset(0)] public ushort u16;
        [FieldOffset(0)] public uint u32;
        [FieldOffset(0)] public IntPtr ptr;
    }
    [StructLayout(LayoutKind.Sequential)] struct Value { public uint type; public ValueUnion value; }
    [StructLayout(LayoutKind.Sequential)] struct Condition { public Guid field; public uint match; public Value value; }
    [StructLayout(LayoutKind.Sequential)] struct Action { public uint type; public Guid key; }
    [StructLayout(LayoutKind.Explicit,Size=16)] struct Context {
        [FieldOffset(0)] public ulong raw;
        [FieldOffset(0)] public Guid key;
    }
    [StructLayout(LayoutKind.Sequential)] struct Filter {
        public Guid key; public DisplayData display; public uint flags; public IntPtr provider;
        public ByteBlob providerData; public Guid layer,sublayer; public Value weight;
        public uint conditionCount; public IntPtr conditions; public Action action;
        public Context context; public IntPtr reserved; public ulong id; public Value effectiveWeight;
    }
    [StructLayout(LayoutKind.Sequential)] struct Provider {
        public Guid key; public DisplayData display; public uint flags; public ByteBlob data; public IntPtr service;
    }
    [StructLayout(LayoutKind.Sequential)] struct SubLayer {
        public Guid key; public DisplayData display; public uint flags; public IntPtr provider;
        public ByteBlob data; public ushort weight;
    }
    static class Native {
        [DllImport("fwpuclnt.dll",ExactSpelling=true,CharSet=CharSet.Unicode)] internal static extern uint FwpmEngineOpen0(string server,uint auth,IntPtr identity,IntPtr session,out IntPtr engine);
        [DllImport("fwpuclnt.dll",ExactSpelling=true)] internal static extern uint FwpmEngineClose0(IntPtr engine);
        [DllImport("fwpuclnt.dll",ExactSpelling=true)] internal static extern uint FwpmFilterGetByKey0(IntPtr engine,ref Guid key,out IntPtr filter);
        [DllImport("fwpuclnt.dll",ExactSpelling=true)] internal static extern uint FwpmProviderGetByKey0(IntPtr engine,ref Guid key,out IntPtr provider);
        [DllImport("fwpuclnt.dll",ExactSpelling=true)] internal static extern uint FwpmSubLayerGetByKey0(IntPtr engine,ref Guid key,out IntPtr sublayer);
        [DllImport("fwpuclnt.dll",ExactSpelling=true,CharSet=CharSet.Unicode)] internal static extern uint FwpmGetAppIdFromFileName0([MarshalAs(UnmanagedType.LPWStr)]string file,out IntPtr appId);
        [DllImport("fwpuclnt.dll",ExactSpelling=true)] internal static extern void FwpmFreeMemory0(ref IntPtr memory);
        [DllImport("userenv.dll",ExactSpelling=true,CharSet=CharSet.Unicode)] internal static extern int DeriveAppContainerSidFromAppContainerName(string name,out IntPtr sid);
        [DllImport("advapi32.dll",ExactSpelling=true)] internal static extern IntPtr FreeSid(IntPtr sid);
        [DllImport("advapi32.dll",ExactSpelling=true)] [return:MarshalAs(UnmanagedType.Bool)] internal static extern bool IsValidSid(IntPtr sid);
        [DllImport("advapi32.dll",ExactSpelling=true)] internal static extern uint GetLengthSid(IntPtr sid);
    }
    sealed class Scope : IDisposable {
        public string key; public int index; public Guid field; public uint type; public IntPtr pointer; public bool sid;
        public void Dispose(){if(pointer==IntPtr.Zero)return;if(sid)Native.FreeSid(pointer);else Native.FwpmFreeMemory0(ref pointer);pointer=IntPtr.Zero;}
    }
    static void Require(bool yes,string code){if(!yes)throw new InvalidOperationException(code);}
    static void Check(uint rc,string code){if(rc!=0)throw new InvalidOperationException(code+"_0x"+rc.ToString("x8"));}
    static void Layout(){
        Require(IntPtr.Size==8,"x64_required");
        Require(Marshal.SizeOf(typeof(ByteBlob))==16 && Marshal.SizeOf(typeof(Value))==16 && Marshal.SizeOf(typeof(Condition))==40 && Marshal.SizeOf(typeof(Filter))==200 && Marshal.SizeOf(typeof(Provider))==64 && Marshal.SizeOf(typeof(SubLayer))==72,"abi_size_invalid");
        Require(Marshal.OffsetOf(typeof(Filter),"conditions").ToInt32()==120 && Marshal.OffsetOf(typeof(Filter),"action").ToInt32()==128 && Marshal.OffsetOf(typeof(Filter),"id").ToInt32()==176,"abi_offset_invalid");
    }
    static string Hash(string path){using(SHA256 sha=SHA256.Create())using(FileStream file=File.OpenRead(path))return BitConverter.ToString(sha.ComputeHash(file)).Replace("-","").ToLowerInvariant();}
    static string Physical(string path){
        string full=Path.GetFullPath(path);FileSystemInfo item=new FileInfo(full);
        Require(item.Exists,"physical_file_missing");
        while(item!=null){Require((item.Attributes&FileAttributes.ReparsePoint)==0,"reparse_path_denied");item=item is FileInfo?((FileInfo)item).Directory:((DirectoryInfo)item).Parent;}
        return full;
    }
    static List<Scope> Scopes(){
        Require(Physical(Inventory)==Inventory && Hash(Inventory)==InventoryHash,"inventory_pin_invalid");
        Require(new FileInfo(Inventory).Length<=32768,"inventory_size_invalid");
        Dictionary<string,object> root=(Dictionary<string,object>)new JavaScriptSerializer().DeserializeObject(File.ReadAllText(Inventory,Encoding.UTF8));
        Require((string)root["package"]==Package && (string)root["family"]==Family,"inventory_package_invalid");
        object[] rows=(object[])root["executables"];Require(rows.Length==ExecutableCount,"inventory_count_invalid");
        List<Scope> scopes=new List<Scope>();HashSet<string> seen=new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        try{
            foreach(object row in rows){
                Dictionary<string,object> data=(Dictionary<string,object>)row;
                string path=Physical((string)data["path"]);
                Require(path.StartsWith(AppRoot+"\\",StringComparison.OrdinalIgnoreCase)&&Path.GetExtension(path).Equals(".exe",StringComparison.OrdinalIgnoreCase)&&seen.Add(path),"inventory_scope_invalid");
                Require(Hash(path).Equals((string)data["sha256"],StringComparison.OrdinalIgnoreCase),"executable_hash_changed");
                Scope scope=new Scope();scope.index=scopes.Count;scope.key="app:"+path.ToLowerInvariant();scope.field=AppId;scope.type=Blob;
                Check(Native.FwpmGetAppIdFromFileName0(path,out scope.pointer),"derive_app_id");scopes.Add(scope);
            }
            Scope package=new Scope();package.index=ExecutableCount;package.key="package:"+Family;package.field=PackageId;package.type=Sid;package.sid=true;
            int hr=Native.DeriveAppContainerSidFromAppContainerName(Family,out package.pointer);Require(hr>=0,"derive_package_sid_failed");scopes.Add(package);
            return scopes;
        }catch{foreach(Scope scope in scopes)scope.Dispose();throw;}
    }
    static Guid StableKey(string scope,string suffix){using(SHA256 sha=SHA256.Create()){byte[] value=sha.ComputeHash(Encoding.UTF8.GetBytes(ProviderKey.ToString("D")+"|"+scope+"|"+suffix));byte[] key=new byte[16];Array.Copy(value,key,16);return new Guid(key);}}
    static byte[] BlobBytes(IntPtr pointer){
        Require(pointer!=IntPtr.Zero,"blob_pointer_invalid");ByteBlob blob=(ByteBlob)Marshal.PtrToStructure(pointer,typeof(ByteBlob));
        Require(blob.size>0&&blob.size<=32768&&blob.data!=IntPtr.Zero,"blob_size_invalid");byte[] bytes=new byte[(int)blob.size];Marshal.Copy(blob.data,bytes,0,bytes.Length);return bytes;
    }
    static byte[] SidBytes(IntPtr pointer){
        Require(pointer!=IntPtr.Zero&&Native.IsValidSid(pointer),"sid_invalid");uint count=Native.GetLengthSid(pointer);Require(count>=8&&count<=68,"sid_size_invalid");byte[] bytes=new byte[(int)count];Marshal.Copy(pointer,bytes,0,bytes.Length);return bytes;
    }
    static bool Same(byte[] left,byte[] right){if(left.Length!=right.Length)return false;for(int i=0;i<left.Length;i++)if(left[i]!=right[i])return false;return true;}
    static bool Identity(Condition value,Scope expected){
        if(value.field!=expected.field||value.match!=Equal||value.value.type!=expected.type)return false;
        return Same(expected.sid?SidBytes(value.value.value.ptr):BlobBytes(value.value.value.ptr),expected.sid?SidBytes(expected.pointer):BlobBytes(expected.pointer));
    }
    static bool Forbidden(Condition value,string suffix){
        if(value.match!=NotEqual)return false;
        if(suffix=="v4-address-not-gateway")return value.field==RemoteAddress&&value.value.type==Uint32&&value.value.value.u32==0x7f000001;
        if(suffix=="v4-port-not-gateway")return value.field==RemotePort&&value.value.type==Uint16&&value.value.value.u16==17894;
        if(suffix=="v4-protocol-not-tcp")return value.field==Protocol&&value.value.type==Uint8&&value.value.value.u8==6;
        return false;
    }
    static Dictionary<string,object> AuditFilter(IntPtr engine,Scope scope,string suffix){
        Guid key=StableKey(scope.key,suffix);IntPtr memory=IntPtr.Zero;bool v6=suffix=="v6-block-all";
        try{
            Check(Native.FwpmFilterGetByKey0(engine,ref key,out memory),"filter_get");Require(memory!=IntPtr.Zero,"filter_null");
            Filter filter=(Filter)Marshal.PtrToStructure(memory,typeof(Filter));
            bool header=filter.key==key&&filter.provider!=IntPtr.Zero&&(Guid)Marshal.PtrToStructure(filter.provider,typeof(Guid))==ProviderKey&&filter.sublayer==SubLayerKey&&filter.layer==(v6?ConnectV6:ConnectV4)&&(filter.flags&1)!=0&&(filter.flags&0x20)==0&&filter.action.type==0x1001;
            bool count=filter.conditionCount==(v6?1:2)&&filter.conditions!=IntPtr.Zero;
            bool identity=false,forbidden=v6;int identityCount=0,forbiddenCount=0;
            if(count){for(int i=0;i<(int)filter.conditionCount;i++){
                Condition value=(Condition)Marshal.PtrToStructure(IntPtr.Add(filter.conditions,i*40),typeof(Condition));
                if(Identity(value,scope)){identity=true;identityCount++;}
                else if(!v6&&Forbidden(value,suffix)){forbidden=true;forbiddenCount++;}
            }}
            bool exact=count&&identityCount==1&&(v6?forbiddenCount==0:forbiddenCount==1);
            Dictionary<string,object> row=new Dictionary<string,object>();row["scope_index"]=scope.index;row["scope_kind"]=scope.sid?"package_sid":"executable_app_id";row["rule"]=suffix;row["key"]=key;row["id"]=filter.id;
            row["header_matches"]=header;row["condition_count_matches"]=count;row["actual_identity_matches_windows_derived"]=identity;row["actual_forbidden_property_matches"]=forbidden;row["exact_conditions_match"]=exact;row["verified"]=header&&exact;
            return row;
        }finally{if(memory!=IntPtr.Zero)Native.FwpmFreeMemory0(ref memory);}
    }
    static bool ProviderAndSubLayer(IntPtr engine){
        Guid providerKey=ProviderKey,subLayerKey=SubLayerKey;IntPtr p=IntPtr.Zero,s=IntPtr.Zero;
        try{
            Check(Native.FwpmProviderGetByKey0(engine,ref providerKey,out p),"provider_get");
            Check(Native.FwpmSubLayerGetByKey0(engine,ref subLayerKey,out s),"sublayer_get");
            Provider provider=(Provider)Marshal.PtrToStructure(p,typeof(Provider));SubLayer sublayer=(SubLayer)Marshal.PtrToStructure(s,typeof(SubLayer));
            return provider.key==ProviderKey&&(provider.flags&1)!=0&&(provider.flags&0x10)==0&&Marshal.PtrToStringUni(provider.service)=="BFE"&&sublayer.key==SubLayerKey&&(sublayer.flags&1)!=0&&sublayer.provider!=IntPtr.Zero&&(Guid)Marshal.PtrToStructure(sublayer.provider,typeof(Guid))==ProviderKey;
        }finally{if(p!=IntPtr.Zero)Native.FwpmFreeMemory0(ref p);if(s!=IntPtr.Zero)Native.FwpmFreeMemory0(ref s);}
    }
    static void Print(object value){string text=new JavaScriptSerializer().Serialize(value);Require(Encoding.UTF8.GetByteCount(text)<=65536,"output_size_invalid");Console.WriteLine(text);}
    static Condition Numeric(Guid field,uint match,uint type,uint value){Condition c=new Condition();c.field=field;c.match=match;c.value.type=type;c.value.value.u32=value;return c;}
    static IntPtr SyntheticBlob(byte[] bytes,List<IntPtr> allocations){
        IntPtr data=Marshal.AllocHGlobal(bytes.Length);allocations.Add(data);Marshal.Copy(bytes,0,data,bytes.Length);
        ByteBlob blob=new ByteBlob();blob.size=(uint)bytes.Length;blob.data=data;
        IntPtr pointer=Marshal.AllocHGlobal(16);allocations.Add(pointer);Marshal.StructureToPtr(blob,pointer,false);return pointer;
    }
    static int IdentitySelfTests(){
        List<IntPtr> allocations=new List<IntPtr>();int checks=0;
        try{
            Scope app=new Scope();app.field=AppId;app.type=Blob;app.pointer=SyntheticBlob(new byte[]{65,0,66,0},allocations);
            Condition condition=new Condition();condition.field=AppId;condition.match=Equal;condition.value.type=Blob;condition.value.value.ptr=SyntheticBlob(new byte[]{65,0,66,0},allocations);
            Require(Identity(condition,app),"app_blob_positive");checks++;
            condition.value.value.ptr=SyntheticBlob(new byte[]{65,0,67,0},allocations);Require(!Identity(condition,app),"app_blob_value_negative");checks++;
            condition.value.value.ptr=app.pointer;condition.match=NotEqual;Require(!Identity(condition,app),"app_blob_match_negative");checks++;
            condition.match=Equal;condition.field=PackageId;Require(!Identity(condition,app),"app_blob_field_negative");checks++;
            condition.field=AppId;condition.value.type=Sid;Require(!Identity(condition,app),"app_blob_type_negative");checks++;
            Scope sid=new Scope();sid.field=PackageId;sid.type=Sid;sid.sid=true;
            byte[] originalSid=new byte[]{1,1,0,0,0,0,0,5,32,0,0,0};
            sid.pointer=Marshal.AllocHGlobal(originalSid.Length);allocations.Add(sid.pointer);Marshal.Copy(originalSid,0,sid.pointer,originalSid.Length);
            IntPtr second=Marshal.AllocHGlobal(originalSid.Length);allocations.Add(second);Marshal.Copy(originalSid,0,second,originalSid.Length);
            condition.field=PackageId;condition.match=Equal;condition.value.type=Sid;condition.value.value.ptr=second;
            Require(Identity(condition,sid),"sid_positive");checks++;
            Marshal.WriteByte(second,8,33);Require(!Identity(condition,sid),"sid_value_negative");checks++;
            condition.value.type=Blob;Require(!Identity(condition,sid),"sid_type_negative");checks++;
            return checks;
        }finally{foreach(IntPtr pointer in allocations)Marshal.FreeHGlobal(pointer);}
    }
    static int SelfTest(){
        Layout();int checks=0;
        Require(Forbidden(Numeric(RemoteAddress,NotEqual,Uint32,0x7f000001),"v4-address-not-gateway"),"address_positive");checks++;
        Require(!Forbidden(Numeric(RemoteAddress,Equal,Uint32,0x7f000001),"v4-address-not-gateway"),"address_match_negative");checks++;
        Require(!Forbidden(Numeric(RemoteAddress,NotEqual,Uint32,0x7f000002),"v4-address-not-gateway"),"address_value_negative");checks++;
        Require(Forbidden(Numeric(RemotePort,NotEqual,Uint16,17894),"v4-port-not-gateway"),"port_positive");checks++;
        Require(!Forbidden(Numeric(RemotePort,NotEqual,Uint16,17895),"v4-port-not-gateway"),"port_negative");checks++;
        Require(Forbidden(Numeric(Protocol,NotEqual,Uint8,6),"v4-protocol-not-tcp"),"protocol_positive");checks++;
        Require(!Forbidden(Numeric(Protocol,NotEqual,Uint8,17),"v4-protocol-not-tcp"),"protocol_negative");checks++;
        Require(!Same(new byte[]{1,2},new byte[]{1,3})&&!Same(new byte[]{1},new byte[]{1,0})&&Same(new byte[]{1,2},new byte[]{1,2}),"blob_comparison");checks++;
        HashSet<string> allowed=new HashSet<string>(new string[]{"FwpmEngineOpen0","FwpmEngineClose0","FwpmFilterGetByKey0","FwpmProviderGetByKey0","FwpmSubLayerGetByKey0","FwpmGetAppIdFromFileName0","FwpmFreeMemory0","DeriveAppContainerSidFromAppContainerName","FreeSid","IsValidSid","GetLengthSid"});
        foreach(MethodInfo method in typeof(Native).GetMethods(BindingFlags.Static|BindingFlags.NonPublic)){Require(allowed.Remove(method.Name),"unreviewed_native_api");}Require(allowed.Count==0,"native_api_set_changed");checks++;
        checks+=IdentitySelfTests();
        Print(new{schema=1,read_only=true,self_test=true,passed=true,checks=checks,wfp_engine_opened=false});return 0;
    }
    static int Main(string[] args){
        IntPtr engine=IntPtr.Zero;List<Scope> scopes=null;
        try{
            Layout();if(args.Length==1&&args[0]=="--self-test")return SelfTest();Require(args.Length==0,"arguments_not_allowed");
            scopes=Scopes();Check(Native.FwpmEngineOpen0(null,10,IntPtr.Zero,IntPtr.Zero,out engine),"engine_open");
            bool provider=ProviderAndSubLayer(engine),passed=provider;List<object> rows=new List<object>();
            foreach(Scope scope in scopes)foreach(string suffix in new string[]{"v4-address-not-gateway","v4-port-not-gateway","v4-protocol-not-tcp","v6-block-all"}){Dictionary<string,object> row=AuditFilter(engine,scope,suffix);rows.Add(row);passed=passed&&(bool)row["verified"];}
            Print(new{schema=1,read_only=true,settings_mutated=false,at_utc=DateTime.UtcNow.ToString("o"),inventory_pin_verified=true,only_expected_provider_queried=true,provider_sublayer_verified=provider,expected_filters=ExpectedFilters,verified=passed,conditions=rows,raw_identity_blobs_exported=false,packet_enforcement_tested=false});return passed?0:2;
        }catch(Exception error){
            string code=error is InvalidOperationException?error.Message:"audit_operation_failed";
            if(code.Length>100||code.IndexOfAny(new char[]{'\\','/','\r','\n'})>=0)code="audit_operation_failed";
            Print(new{schema=1,read_only=true,settings_mutated=false,verified=false,error_class=error.GetType().Name,error_code=code,raw_identity_blobs_exported=false});return 2;
        }finally{if(engine!=IntPtr.Zero)Native.FwpmEngineClose0(engine);if(scopes!=null)foreach(Scope scope in scopes)scope.Dispose();}
    }
}
'''


def physical(path: Path, allow_missing: bool = False, boundary: Path = ROOT) -> Path:
    p = Path(os.path.abspath(str(path)))
    if not p.is_relative_to(boundary):
        raise RuntimeError('path_boundary_invalid')
    q = p
    while True:
        try:
            if q.lstat().st_file_attributes & 0x400:
                raise RuntimeError('reparse_path_denied')
        except FileNotFoundError:
            if not allow_missing or q != p:
                raise RuntimeError('required_path_missing') from None
        if q == Path(q.anchor):
            break
        q = q.parent
    return p


def sha256_file(path: Path, boundary: Path = ROOT) -> str:
    return hashlib.sha256(physical(path, boundary=boundary).read_bytes()).hexdigest()


def read_json(path: Path, boundary: Path = ROOT):
    return json.loads(physical(path, boundary=boundary).read_text(encoding='utf-8-sig'))


def atomic_bytes(path: Path, data: bytes, boundary: Path = ROOT) -> None:
    target = physical(path, allow_missing=True, boundary=boundary)
    physical(target.parent, boundary=boundary)
    tmp = target.with_name(f'{target.name}.pkg-refresh-{uuid.uuid4().hex}.tmp')
    try:
        with tmp.open('xb') as handle:
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp, target)
    finally:
        if tmp.exists():
            physical(tmp, boundary=boundary).unlink()


def atomic_json(path: Path, value, boundary: Path = ROOT) -> None:
    atomic_bytes(path, (json.dumps(value, ensure_ascii=False, indent=2) + '\n').encode('utf-8'), boundary=boundary)


def is_admin() -> bool:
    try:
        return os.name == 'nt' and bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:
        return False


def run_json(args, timeout: int = 30):
    proc = subprocess.run(
        [str(a) for a in args],
        capture_output=True, text=True, encoding='utf-8-sig',
        timeout=timeout, creationflags=NO_WINDOW,
    )
    if proc.returncode != 0 or len(proc.stdout) > 262144:
        raise RuntimeError(f'fixed_helper_command_failed:{proc.returncode}')
    return json.loads(proc.stdout)


def run_ps_json(query: str, timeout: int = 120):
    return run_json([POWERSHELL_EXE, '-NoProfile', '-NonInteractive', '-Command', query], timeout=timeout)


def _helper_expected_hashes() -> tuple[str, str]:
    manifest_path = WFP_DIR / 'helper-manifest.json'
    if manifest_path.exists():
        doc = read_json(manifest_path)
        g_sha = doc.get('wfp_guard_sha256')
        p_sha = doc.get('network_probe_sha256')
    else:
        build_path = ROOT / 'build-result.json'
        if not build_path.exists():
            raise RuntimeError('wfp_helper_manifest_missing')
        artifacts = read_json(build_path).get('artifacts') or {}
        g_sha = artifacts.get('wfp/ClaudeWfpGuard.exe')
        p_sha = artifacts.get('network-probe.exe')
    if (not isinstance(g_sha, str) or not re.fullmatch(r'[0-9a-f]{64}', g_sha)
            or not isinstance(p_sha, str) or not re.fullmatch(r'[0-9a-f]{64}', p_sha)):
        raise RuntimeError('wfp_helper_manifest_invalid')
    return g_sha, p_sha


def verify_pinned_helpers() -> tuple[str, str]:
    expected_guard, expected_probe = _helper_expected_hashes()
    if sha256_file(PINNED_WFP_GUARD_EXE) != expected_guard:
        raise RuntimeError('wfp_guard_helper_hash_changed')
    if sha256_file(PINNED_PROBE_EXE) != expected_probe:
        raise RuntimeError('network_probe_hash_changed')
    return expected_guard, expected_probe


def collect_inventory() -> dict:
    inv = run_ps_json(INVENTORY_QUERY, timeout=120)
    if (inv.get('family') != EXPECTED_FAMILY
            or inv.get('status') != 'Ok'
            or not re.fullmatch(r'Claude_[0-9.]+_x64__pzs8sxrjxfjjc', str(inv.get('package', '')))):
        raise RuntimeError('package_identity_invalid')
    rows = inv.get('executables')
    if not isinstance(rows, list) or not 1 <= len(rows) <= 64:
        raise RuntimeError('package_executable_count_invalid')
    main_exes = [r for r in rows if Path(r.get('path', '')).name.lower() == 'claude.exe']
    if len(main_exes) != 1:
        raise RuntimeError('package_main_executable_ambiguous')
    for row in rows:
        if row.get('signature_status') != 'Valid' or row.get('publisher') != EXPECTED_PUBLISHER:
            raise RuntimeError('package_executable_signature_not_verified')
        if not re.fullmatch(r'[0-9a-f]{64}', str(row.get('sha256', ''))):
            raise RuntimeError('package_executable_hash_invalid')
    return inv


def wfp_args(inventory: dict, command: str) -> list[str]:
    args = [str(PINNED_WFP_GUARD_EXE), command]
    for row in inventory['executables']:
        args.extend(('--app', row['path']))
    args.extend(('--family', inventory['family'], '--service', 'BFE'))
    return args


def verify_wfp_plan(inventory: dict) -> dict:
    plan = run_json(wfp_args(inventory, 'plan'), timeout=20)
    expected_filters = 4 * (len(inventory['executables']) + 1)
    if (plan.get('command') != 'plan'
            or plan.get('mutated') is not False
            or plan.get('expectedFilterCount') != expected_filters
            or plan.get('providerKey') != EXPECTED_PROVIDER
            or plan.get('sublayerKey') != EXPECTED_SUBLAYER
            or plan.get('gateway') != EXPECTED_GATEWAY
            or plan.get('serviceName') != 'BFE'):
        raise RuntimeError('read_only_native_plan_mismatch')
    return plan


def expected_service_exe(inventory: dict) -> Path | None:
    for row in inventory['executables']:
        if Path(row['path']).name.lower() == 'cowork-svc.exe':
            return Path(row['path'])
    return None


def service_state(inventory: dict, timeout: int = 20) -> dict | None:
    svc_exe = expected_service_exe(inventory)
    query = r'''
[Console]::OutputEncoding = New-Object System.Text.UTF8Encoding($false)
$ErrorActionPreference = 'Stop'
$s = @(Get-CimInstance Win32_Service -Filter "Name='CoworkVMService'")
if ($s.Count -eq 0) { '{"present":false}'; return }
if ($s.Count -ne 1) { throw 'ambiguous_exact_service' }
[pscustomobject]@{
    present = $true
    Name = $s[0].Name
    State = $s[0].State
    StartMode = $s[0].StartMode
    PathName = $s[0].PathName
    ProcessId = $s[0].ProcessId
    AcceptStop = $s[0].AcceptStop
} | ConvertTo-Json -Compress
'''
    value = run_ps_json(query, timeout=timeout)
    if not value.get('present'):
        return None
    if svc_exe is None:
        raise RuntimeError('unexpected_cowork_service_without_executable')
    raw_path = str(value.get('PathName', '')).strip()
    if raw_path.startswith('"') and raw_path.endswith('"'):
        raw_path = raw_path[1:-1]
    if (value.get('Name') != SERVICE_NAME
            or os.path.normcase(raw_path) != os.path.normcase(str(svc_exe))
            or value.get('StartMode') not in ('Auto', 'Manual')
            or value.get('State') not in ('Running', 'Stopped', 'Start Pending', 'Stop Pending')):
        raise RuntimeError('exact_service_configuration_changed')
    value['verified_executable'] = str(svc_exe)
    return value


def active_claude_processes(inventory: dict, *, allow_service: bool = False) -> tuple[list[int], bool, dict | None]:
    names = sorted({Path(r['path']).name.lower() for r in inventory['executables']} | {'claude.exe', 'cowork-svc.exe'})
    names_ps = ','.join(f"'{n}'" for n in names)
    query = f'''
[Console]::OutputEncoding = New-Object System.Text.UTF8Encoding($false)
$ErrorActionPreference = 'Stop'
$names = @({names_ps})
$bad = @(Get-CimInstance Win32_Process | Where-Object {{
    ($_.ExecutablePath -and $_.ExecutablePath -match '(?i)^C:\\\\Program Files\\\\WindowsApps\\\\Claude_[^\\\\]+\\\\app\\\\') -or
    ($names -icontains $_.Name -and -not $_.ExecutablePath)
}} | Select-Object -ExpandProperty ProcessId)
[pscustomobject]@{{
    pids = @($bad)
    bfe_running = ((Get-Service BFE).Status -eq 'Running')
}} | ConvertTo-Json -Compress
'''
    value = run_ps_json(query, timeout=30)
    svc = service_state(inventory) if allow_service else None
    allowed_pids = set()
    if svc is not None:
        if svc['State'] == 'Running':
            if type(svc.get('ProcessId')) is not int or svc['ProcessId'] <= 0 or svc.get('AcceptStop') is not True:
                raise RuntimeError('running_service_identity_or_stop_support_unknown')
            allowed_pids.add(svc['ProcessId'])
        elif svc['State'] != 'Stopped':
            raise RuntimeError('service_transition_in_progress')
    user_pids = [int(p) for p in value.get('pids', []) if type(p) is int and p not in allowed_pids]
    return user_pids, bool(value.get('bfe_running')), svc


def require_no_claude_processes(inventory: dict, *, allow_service: bool = False) -> dict | None:
    user_pids, bfe_running, svc = active_claude_processes(inventory, allow_service=allow_service)
    if user_pids:
        raise RuntimeError('claude_active_or_unknown_no_process_stopped')
    if not bfe_running:
        raise RuntimeError('bfe_not_running')
    return svc


def frozen_inventory_payload(inventory: dict) -> dict:
    return {
        'schema': 1,
        'package': inventory['package'],
        'family': inventory['family'],
        'executable_count': len(inventory['executables']),
        'executables': [
            {
                'path': row['path'],
                'sha256': row['sha256'],
                'publisher': row['publisher'],
                'signature': row['signature_status'],
            }
            for row in inventory['executables']
        ],
    }


def package_maintenance_dir(inventory: dict) -> Path:
    slug = re.sub(r'[^0-9A-Za-z]+', '-', inventory['version']).strip('-')
    stamp = datetime.datetime.now().strftime('%Y%m%d')
    return MAINTENANCE_DIR / f'package-{slug}-{stamp}'


def build_detailed_reader(folder: Path, inventory: dict, frozen_path: Path, frozen_sha: str) -> Path:
    if not CSC_EXE.exists():
        raise RuntimeError('csc_compiler_missing')
    exec_count = len(inventory['executables'])
    filter_count = 4 * (exec_count + 1)
    source_text = (
        DETAILED_WFP_CS_TEMPLATE
        .replace('__ROOT__', str(ROOT))
        .replace('__INVENTORY__', str(frozen_path))
        .replace('__INVENTORY_HASH__', frozen_sha)
        .replace('__PACKAGE__', inventory['package'])
        .replace('__FAMILY__', inventory['family'])
        .replace('__APP_ROOT__', inventory['app_root'])
        .replace('__EXEC_COUNT__', str(exec_count))
        .replace('__FILTER_COUNT__', str(filter_count))
    )
    cs_path = folder / 'DetailedWfpReadOnly.cs'
    exe_path = folder / 'DetailedWfpReadOnly.exe'
    atomic_bytes(cs_path, source_text.encode('utf-8'))
    tmp_exe = folder / f'DetailedWfpReadOnly.build-{uuid.uuid4().hex}.exe'
    try:
        res = subprocess.run(
            [
                str(CSC_EXE), '/nologo', '/target:exe', '/platform:x64', '/optimize+',
                '/r:System.Web.Extensions.dll',
                f'/out:{tmp_exe}', str(cs_path),
            ],
            capture_output=True, text=True, timeout=60, creationflags=NO_WINDOW,
        )
        if res.returncode != 0 or not tmp_exe.exists():
            raise RuntimeError('detailed_reader_compile_failed')
        os.replace(tmp_exe, exe_path)
    finally:
        if tmp_exe.exists():
            tmp_exe.unlink()
    self_test = run_json([exe_path, '--self-test'], timeout=15)
    if (self_test.get('schema') != 1 or self_test.get('read_only') is not True
            or self_test.get('self_test') is not True or self_test.get('passed') is not True
            or self_test.get('wfp_engine_opened') is not False):
        raise RuntimeError('detailed_reader_selftest_failed')
    return exe_path


def prepare(folder: Path | None = None) -> dict:
    guard_sha, _ = verify_pinned_helpers()
    inventory = collect_inventory()
    plan = verify_wfp_plan(inventory)
    target_dir = physical(folder, allow_missing=True) if folder is not None else package_maintenance_dir(inventory)
    target_dir.mkdir(parents=True, exist_ok=True)
    physical(target_dir)

    frozen_path = target_dir / 'frozen-current-inventory.json'
    atomic_json(frozen_path, frozen_inventory_payload(inventory))
    frozen_sha = sha256_file(frozen_path)

    plan_path = target_dir / 'new-package-plan.json'
    atomic_json(plan_path, {
        'schema': 1,
        'at': time.time(),
        'read_only': True,
        'production_modified': False,
        'elevated': False,
        'inventory': inventory,
        'native_plan': plan,
        'native_helper_sha256': guard_sha,
    })

    reader_path = build_detailed_reader(target_dir, inventory, frozen_path, frozen_sha)
    reader_sha = sha256_file(reader_path)

    prep = {
        'schema': 1,
        'prepared_at': time.time(),
        'folder': str(target_dir),
        'package': inventory['package'],
        'version': inventory['version'],
        'family': inventory['family'],
        'executable_count': len(inventory['executables']),
        'scope_count': len(inventory['executables']) + 1,
        'filter_count': 4 * (len(inventory['executables']) + 1),
        'frozen_inventory': str(frozen_path),
        'frozen_inventory_sha256': frozen_sha,
        'reader': str(reader_path),
        'reader_sha256': reader_sha,
        'plan_file': str(plan_path),
        'plan_sha256': sha256_file(plan_path),
    }
    atomic_json(target_dir / 'prepared-manifest.json', prep)
    return prep


def _load_local_module(name: str, path: Path):
    p = physical(path)
    spec = importlib.util.spec_from_file_location(name, str(p))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def check_metadata(value: dict, expected_filters: int, *, probe: bool = False) -> dict:
    provider = EXPECTED_PROBE_PROVIDER if probe else EXPECTED_PROVIDER
    sublayer = EXPECTED_PROBE_SUBLAYER if probe else EXPECTED_SUBLAYER
    count = 4 if probe else expected_filters
    if (value.get('providerKey') != provider
            or value.get('sublayerKey') != sublayer
            or value.get('probe') is not probe
            or value.get('providerPresent') is not True
            or value.get('providerPersistent') is not True
            or value.get('providerDisabled') is not False
            or value.get('serviceName') != 'BFE'
            or value.get('gateway') != EXPECTED_GATEWAY
            or value.get('filterCount') != count
            or value.get('disabledFilterCount') != 0
            or len(value.get('filters', [])) != count):
        raise RuntimeError('live_metadata_invalid')
    if any(r.get('persistent') is not True or r.get('disabled') is not False
           or r.get('block') is not True or r.get('sublayer') != sublayer
           or r.get('layer') not in ('ALE_AUTH_CONNECT_V4', 'ALE_AUTH_CONNECT_V6')
           for r in value['filters']):
        raise RuntimeError('live_filter_header_invalid')
    return value


def check_conditions(metadata: dict, conditions: dict, scope_count: int, filter_count: int) -> None:
    if (conditions.get('verified') is not True
            or conditions.get('read_only') is not True
            or conditions.get('settings_mutated') is not False
            or conditions.get('inventory_pin_verified') is not True
            or conditions.get('provider_sublayer_verified') is not True
            or conditions.get('raw_identity_blobs_exported') is not False
            or conditions.get('expected_filters') != filter_count
            or len(conditions.get('conditions', [])) != filter_count):
        raise RuntimeError('live_identity_condition_audit_failed')
    rows = conditions['conditions']
    if any(r.get('verified') is not True
           or r.get('actual_identity_matches_windows_derived') is not True
           or r.get('exact_conditions_match') is not True
           for r in rows):
        raise RuntimeError('live_identity_row_failed')
    a = {(r['key'], r['id']) for r in metadata['filters']}
    b = {(r['key'], r['id']) for r in rows}
    if len(a) != filter_count or a != b:
        raise RuntimeError('live_filter_identity_changed_between_reads')
    if (sum(r['rule'] == 'v6-block-all' for r in rows) != scope_count
            or sum(r['rule'] == 'v4-protocol-not-tcp' for r in rows) != scope_count):
        raise RuntimeError('live_udp_ipv6_rule_count_invalid')


def stop_exact_service(inventory: dict, leases, record: dict) -> dict:
    before = require_no_claude_processes(inventory, allow_service=True)
    if before is None:
        record.update(present=False, was_running=False, restored=False)
        return record
    record.update(present=True, was_running=before['State'] == 'Running', before=before, restored=False)
    if before['State'] == 'Stopped':
        return record
    svc_exe = expected_service_exe(inventory)
    identity = leases.identity(before['ProcessId'])
    if identity is None or os.path.normcase(identity['image']) != os.path.normcase(str(svc_exe)):
        raise RuntimeError('exact_service_process_identity_mismatch')
    again = service_state(inventory)
    if again != before or not leases.same_identity(identity, leases.identity(identity['pid'])):
        raise RuntimeError('service_changed_before_normal_stop')
    res = run_ps_json(
        r'''$ErrorActionPreference='Stop';$s=@(Get-CimInstance Win32_Service -Filter "Name='CoworkVMService'")
if($s.Count -ne 1 -or $s[0].State -ne 'Running' -or $s[0].ProcessId -ne ''' + str(identity['pid']) + r'''){throw 'service_changed_before_stop'}
Invoke-CimMethod -InputObject $s[0] -MethodName StopService | Select-Object ReturnValue | ConvertTo-Json -Compress''',
        timeout=15,
    )
    if res.get('ReturnValue') != 0:
        raise RuntimeError('normal_service_stop_not_accepted')
    record['normal_stop_request_accepted'] = True
    deadline = time.monotonic() + 15.0
    while time.monotonic() < deadline:
        after = service_state(inventory, timeout=max(2, int(deadline - time.monotonic())))
        if after is not None and after['State'] == 'Stopped' and after['ProcessId'] == 0:
            if leases.alive(identity):
                raise RuntimeError('stopped_service_process_still_alive')
            require_no_claude_processes(inventory)
            record.update(stopped_identity=identity, normal_stop=True)
            return record
        if after is None or after['State'] not in ('Running', 'Stop Pending'):
            raise RuntimeError('service_stop_transition_invalid')
        time.sleep(0.2)
    raise RuntimeError('normal_service_stop_timed_out_no_force')


def restore_exact_service(inventory: dict, maintenance: dict, leases) -> None:
    if not maintenance.get('was_running'):
        return
    before = service_state(inventory)
    if before is None or before['State'] != 'Stopped' or before['ProcessId'] != 0:
        raise RuntimeError('service_changed_before_normal_start')
    res = run_ps_json(
        r'''$ErrorActionPreference='Stop';$s=@(Get-CimInstance Win32_Service -Filter "Name='CoworkVMService'")
if($s.Count -ne 1 -or $s[0].State -ne 'Stopped'){throw 'service_changed_before_start'}
Invoke-CimMethod -InputObject $s[0] -MethodName StartService | Select-Object ReturnValue | ConvertTo-Json -Compress''',
        timeout=15,
    )
    if res.get('ReturnValue') != 0:
        raise RuntimeError('normal_service_start_not_accepted')
    svc_exe = expected_service_exe(inventory)
    deadline = time.monotonic() + 15.0
    while time.monotonic() < deadline:
        after = service_state(inventory, timeout=max(2, int(deadline - time.monotonic())))
        if after is not None and after['State'] == 'Running':
            identity = leases.identity(after['ProcessId'])
            if identity is None or os.path.normcase(identity['image']) != os.path.normcase(str(svc_exe)):
                raise RuntimeError('restored_service_process_identity_mismatch')
            require_no_claude_processes(inventory, allow_service=True)
            maintenance.update(restored=True, after=after, restored_identity=identity)
            return
        if after is None or after['State'] not in ('Stopped', 'Start Pending'):
            raise RuntimeError('service_start_transition_invalid')
        time.sleep(0.2)
    raise RuntimeError('normal_service_start_timed_out')


def diagnose() -> dict:
    verify_pinned_helpers()
    inventory = collect_inventory()
    plan = verify_wfp_plan(inventory)
    installed = read_json(INSTALLED_MARKER) if INSTALLED_MARKER.exists() else {}
    audit_manifest = read_json(DETECTOR_AUDIT_MANIFEST) if DETECTOR_AUDIT_MANIFEST.exists() else {}
    user_pids, bfe_running, svc = active_claude_processes(inventory, allow_service=True)
    hold_exists = physical(ROOT / 'hold.block', allow_missing=True).exists()
    registered_pkg = installed.get('package')
    audit_pkg = audit_manifest.get('package')
    return {
        'ok': True,
        'read_only': True,
        'production_modified': False,
        'elevated': is_admin(),
        'current_package': inventory['package'],
        'current_version': inventory['version'],
        'registered_package': registered_pkg,
        'detector_audit_package': audit_pkg,
        'needs_wfp_refresh': registered_pkg != inventory['package'],
        'needs_audit_sync': audit_pkg != inventory['package'],
        'executable_count': len(inventory['executables']),
        'scope_count': len(inventory['executables']) + 1,
        'planned_filters': plan['expectedFilterCount'],
        'all_signatures_valid': True,
        'publisher': EXPECTED_PUBLISHER,
        'active_claude_user_pids': user_pids,
        'cowork_service_state': svc.get('State') if svc else 'absent',
        'bfe_running': bfe_running,
        'hold_block_exists': hold_exists,
        'ready_for_apply': (not user_pids) and bfe_running and (not hold_exists),
    }


def apply(prepared_dir: Path | None = None, result_file: Path | None = None) -> dict:
    if not is_admin():
        raise RuntimeError('administrator_required_no_changes')
    verify_pinned_helpers()
    if physical(ROOT / 'hold.block', allow_missing=True).exists():
        raise RuntimeError('foreign_or_existing_hold_preserved')

    inventory = collect_inventory()
    verify_wfp_plan(inventory)
    require_no_claude_processes(inventory, allow_service=True)

    # Ensure frozen inventory & compiled DetailedWfpReadOnly.exe match LIVE inventory
    if prepared_dir is not None:
        folder = physical(prepared_dir)
        prep_path = folder / 'prepared-manifest.json'
        prep = read_json(prep_path)
        frozen_path = physical(Path(prep['frozen_inventory']))
        reader_path = physical(Path(prep['reader']))
        if (prep.get('package') != inventory['package']
                or read_json(frozen_path) != frozen_inventory_payload(inventory)
                or sha256_file(frozen_path) != prep.get('frozen_inventory_sha256')
                or sha256_file(reader_path) != prep.get('reader_sha256')):
            # Live package changed since --prepare; fail closed rather than guessing.
            raise RuntimeError('prepared_package_mismatch')
        self_test = run_json([reader_path, '--self-test'], timeout=15)
        if self_test.get('passed') is not True:
            raise RuntimeError('detailed_reader_selftest_failed')
    else:
        prep = prepare()
        folder = physical(Path(prep['folder']))
        frozen_path = physical(Path(prep['frozen_inventory']))
        reader_path = physical(Path(prep['reader']))

    exec_count = len(inventory['executables'])
    scope_count = exec_count + 1
    filter_count = 4 * scope_count

    leases = _load_local_module('pkg_refresh_leases', ROOT / 'environment_lease.py')
    launcher = _load_local_module('pkg_refresh_launcher', ROOT / 'native-launcher' / 'native_desktop_launch.py')
    owner = leases.identity(os.getpid())
    if owner is None:
        raise RuntimeError('maintenance_owner_unknown')
    hold = launcher.OwnedHold(ROOT, owner, leases.alive)

    before_marker = physical(INSTALLED_MARKER).read_bytes()
    before_state = physical(WFP_STATE_MARKER).read_bytes()
    before_audit = physical(DETECTOR_AUDIT_MANIFEST).read_bytes() if DETECTOR_AUDIT_MANIFEST.exists() else None

    result = {
        'schema': 1,
        'started_at': time.time(),
        'stage': 'preflight_passed',
        'package': inventory['package'],
        'version': inventory['version'],
        'executable_count': exec_count,
        'scope_count': scope_count,
        'filter_count': filter_count,
        'production_commit_attempted': False,
        'strict_new_rules_retained_on_postcommit_failure': False,
        'hold_retained': False,
        'marker_updated': False,
        'detector_audit_updated': False,
        'login_data_changed': False,
        'user_apps_stopped': False,
        'processes_force_killed': False,
        'success': False,
    }
    report_path = folder / f'admin-refresh-{time.time_ns()}.json'
    backup_dir = folder / f'marker-before-{time.time_ns()}'

    def save(stage: str) -> None:
        result['stage'] = stage
        atomic_json(report_path, result)
        if result_file is not None:
            atomic_json(result_file, result)

    try:
        hold.acquire()
        result['hold_retained'] = True
        save('owner_hold_acquired')

        verify_pinned_helpers()
        if collect_inventory() != inventory:
            raise RuntimeError('inventory_changed_after_hold')

        result['service_maintenance'] = {}
        stop_exact_service(inventory, leases, result['service_maintenance'])
        save('exact_service_stopped_or_absent')

        backup_dir.mkdir()
        atomic_bytes(backup_dir / 'installed.json', before_marker)
        atomic_bytes(backup_dir / 'wfp-installed-state.json', before_state)
        if before_audit is not None:
            atomic_bytes(backup_dir / 'wfp-audit.json', before_audit)

        old_meta = run_json([PINNED_WFP_GUARD_EXE, 'list'], timeout=20)
        atomic_json(folder / 'metadata-before-refresh.json', old_meta)

        probe_meta = check_metadata(
            run_json([PINNED_WFP_GUARD_EXE, 'list', '--probe', PINNED_PROBE_EXE], timeout=20),
            expected_filters=4, probe=True,
        )
        atomic_json(folder / 'probe-metadata-before-refresh.json', probe_meta)

        blocked = subprocess.run(
            [str(PINNED_PROBE_EXE), 'http://127.0.0.1:17894'],
            capture_output=True, text=True, timeout=15, creationflags=NO_WINDOW,
        )
        if blocked.returncode != 10:
            raise RuntimeError('own_hold_did_not_refuse_forwarding')
        result['offline_hold_rejection_passed'] = True

        require_no_claude_processes(inventory)
        verify_pinned_helpers()
        save('native_atomic_commit_starting')
        result['production_commit_attempted'] = True

        installed_meta = run_json(wfp_args(inventory, 'install'), timeout=30)
        check_metadata(installed_meta, filter_count)
        save('native_atomic_commit_returned')

        live_meta = check_metadata(run_json([PINNED_WFP_GUARD_EXE, 'list'], timeout=20), filter_count)
        live_conds = run_json([reader_path], timeout=20)
        check_conditions(live_meta, live_conds, scope_count, filter_count)
        atomic_json(folder / 'metadata-after-refresh.json', live_meta)
        atomic_json(folder / 'conditions-after-refresh.json', live_conds)

        # Second metadata read catches any intervening WFP policy writer
        live_meta_2 = check_metadata(run_json([PINNED_WFP_GUARD_EXE, 'list'], timeout=20), filter_count)
        check_conditions(live_meta_2, live_conds, scope_count, filter_count)

        if collect_inventory() != inventory:
            raise RuntimeError('inventory_changed_during_refresh')
        require_no_claude_processes(inventory)

        restore_exact_service(inventory, result['service_maintenance'], leases)
        require_no_claude_processes(inventory, allow_service=True)

        if (physical(INSTALLED_MARKER).read_bytes() != before_marker
                or physical(WFP_STATE_MARKER).read_bytes() != before_state):
            raise RuntimeError('old_marker_changed_during_refresh')

        result.update(
            live_conditions_verified=filter_count,
            non_tcp_blocks_verified=scope_count,
            ipv6_blocks_verified=scope_count,
        )
        save('exact_rules_verified_marker_pending')

        marker = {
            'installed': datetime.datetime.now(datetime.timezone.utc).isoformat(),
            'package': inventory['package'],
            'family': inventory['family'],
            'filterCount': filter_count,
            'executableCount': exec_count,
            'provider': EXPECTED_PROVIDER,
            'verified': True,
            'verification': 'live Windows-derived exact WFP conditions verified',
        }
        audit_doc = {
            'schema': 1,
            'package': inventory['package'],
            'family': inventory['family'],
            'executable_count': exec_count,
            'scope_count': scope_count,
            'filter_count': filter_count,
            'reader': str(reader_path.relative_to(ROOT)).replace('\\', '/'),
            'reader_sha256': sha256_file(reader_path),
            'inventory': str(frozen_path.relative_to(ROOT)).replace('\\', '/'),
            'inventory_sha256': sha256_file(frozen_path),
        }

        atomic_json(WFP_STATE_MARKER, live_meta)
        atomic_json(INSTALLED_MARKER, marker)
        atomic_json(DETECTOR_AUDIT_MANIFEST, audit_doc)

        if (read_json(INSTALLED_MARKER) != marker
                or read_json(WFP_STATE_MARKER) != live_meta
                or read_json(DETECTOR_AUDIT_MANIFEST) != audit_doc):
            raise RuntimeError('marker_readback_failed')

        result['marker_updated'] = True
        result['detector_audit_updated'] = True
        save('rule_refresh_verified')

        hold.release()
        result['hold_retained'] = False
        result['success'] = True
    except Exception as exc:
        if result.get('production_commit_attempted'):
            result['strict_new_rules_retained_on_postcommit_failure'] = True
        try:
            if result.get('stage') in ('exact_rules_verified_marker_pending', 'rule_refresh_verified') or result.get('marker_updated'):
                atomic_bytes(INSTALLED_MARKER, before_marker)
                atomic_bytes(WFP_STATE_MARKER, before_state)
                if before_audit is not None:
                    atomic_bytes(DETECTOR_AUDIT_MANIFEST, before_audit)
                result['marker_updated'] = False
                result['detector_audit_updated'] = False
        except Exception:
            result['marker_restore_failed'] = True
        result['error_type'] = type(exc).__name__
        result['error_code'] = str(exc) if isinstance(exc, RuntimeError) else 'operation_failed'
        if result.get('service_maintenance', {}).get('was_running') and not result['service_maintenance'].get('restored'):
            result['service_restore_pending'] = True
        result['hold_retained'] = hold.owned
        save('failed_closed_hold_retained')
        raise RuntimeError(result['error_code']) from None
    finally:
        hold.close_preserving()

    try:
        save('complete_rules_verified')
    except Exception:
        result['final_report_write_failed'] = True
    result['report'] = str(report_path)
    return result


def _run_elevated_apply(prepared_dir: Path, result_file: Path) -> int:
    """Invoke a single standard Windows UAC prompt via ShellExecuteExW."""
    class SHELLEXECUTEINFOW(ctypes.Structure):
        _fields_ = [
            ('cbSize', wintypes.DWORD),
            ('fMask', wintypes.ULONG),
            ('hwnd', wintypes.HWND),
            ('lpVerb', wintypes.LPCWSTR),
            ('lpFile', wintypes.LPCWSTR),
            ('lpParameters', wintypes.LPCWSTR),
            ('lpDirectory', wintypes.LPCWSTR),
            ('nShow', ctypes.c_int),
            ('hInstApp', wintypes.HINSTANCE),
            ('lpIDList', ctypes.c_void_p),
            ('lpClass', wintypes.LPCWSTR),
            ('hkeyClass', wintypes.HKEY),
            ('dwHotKey', wintypes.DWORD),
            ('hIcon', wintypes.HANDLE),
            ('hProcess', wintypes.HANDLE),
        ]

    SEE_MASK_NOCLOSEPROCESS = 0x00000040
    SW_HIDE = 0
    python_exe = Path(sys.executable)
    if python_exe.name.lower() == 'pythonw.exe':
        candidate = python_exe.with_name('python.exe')
        if candidate.exists():
            python_exe = candidate

    params = subprocess.list2cmdline([
        '-B', str(Path(__file__).resolve()),
        '--apply',
        '--prepared-dir', str(prepared_dir),
        '--result-file', str(result_file),
    ])
    sei = SHELLEXECUTEINFOW()
    sei.cbSize = ctypes.sizeof(sei)
    sei.fMask = SEE_MASK_NOCLOSEPROCESS
    sei.lpVerb = 'runas'
    sei.lpFile = str(python_exe)
    sei.lpParameters = params
    sei.lpDirectory = str(ROOT)
    sei.nShow = SW_HIDE

    shell32 = ctypes.windll.shell32
    kernel32 = ctypes.windll.kernel32
    if not shell32.ShellExecuteExW(ctypes.byref(sei)):
        err = ctypes.GetLastError()
        if err == 1223:  # ERROR_CANCELLED
            raise RuntimeError('uac_cancelled')
        raise RuntimeError(f'uac_launch_failed_{err}')
    try:
        wait_rc = kernel32.WaitForSingleObject(sei.hProcess, 120000)
        if wait_rc != 0:
            raise RuntimeError('elevated_refresh_timed_out')
        exit_code = wintypes.DWORD()
        if not kernel32.GetExitCodeProcess(sei.hProcess, ctypes.byref(exit_code)):
            raise RuntimeError('elevated_exit_code_unavailable')
        return int(exit_code.value)
    finally:
        if sei.hProcess:
            kernel32.CloseHandle(sei.hProcess)


def diagnose_brave() -> dict:
    brave_exe = Path(os.environ['LOCALAPPDATA']) / 'BraveSoftware' / 'Brave-Browser' / 'Application' / 'brave.exe'
    if not brave_exe.exists():
        return {'present': False, 'needs_refresh': False}
    brave_exe = physical(brave_exe, boundary=brave_exe.parent)
    query = r'''
[Console]::OutputEncoding = New-Object System.Text.UTF8Encoding($false)
$ErrorActionPreference = 'Stop'
$p = $env:CLAUDE_BRAVE_CHECK_PATH
$f = Get-Item -LiteralPath $p
$sig = Get-AuthenticodeSignature -LiteralPath $p
$pub = if ($sig.SignerCertificate) {
    $sig.SignerCertificate.GetNameInfo([Security.Cryptography.X509Certificates.X509NameType]::SimpleName, $false)
} else { $null }
$pids = @(Get-CimInstance Win32_Process -Filter "Name='brave.exe'" | Select-Object -ExpandProperty ProcessId)
[pscustomobject]@{
    file_version = [string]$f.VersionInfo.FileVersion
    signature_status = [string]$sig.Status
    publisher = $pub
    active_pids = @($pids)
} | ConvertTo-Json -Compress
'''
    proc = subprocess.run(
        [str(POWERSHELL_EXE), '-NoProfile', '-NonInteractive', '-Command', query],
        env={**os.environ, 'CLAUDE_BRAVE_CHECK_PATH': str(brave_exe)},
        capture_output=True, text=True, encoding='utf-8-sig',
        timeout=30, creationflags=NO_WINDOW,
    )
    if proc.returncode != 0 or len(proc.stdout) > 65536:
        raise RuntimeError('brave_diagnose_failed')
    info = json.loads(proc.stdout)
    stat = brave_exe.stat()
    actual_sha = hashlib.sha256(brave_exe.read_bytes()).hexdigest()
    sig_ok = (info.get('signature_status') == 'Valid' and info.get('publisher') == EXPECTED_BRAVE_PUBLISHER)
    version = str(info.get('file_version', '')).strip()
    if not re.fullmatch(r'[0-9]{1,6}(?:\.[0-9]{1,6}){2,3}', version):
        raise RuntimeError('brave_version_invalid')
    current_doc = read_json(BRAVE_RUNTIME_MARKER) if BRAVE_RUNTIME_MARKER.exists() else {}
    matches = (
        current_doc.get('schema') == 1
        and os.path.normcase(str(current_doc.get('browser_executable', ''))) == os.path.normcase(str(brave_exe))
        and current_doc.get('sha256') == actual_sha
        and current_doc.get('size') == stat.st_size
        and current_doc.get('mtime_ns') == stat.st_mtime_ns
        and current_doc.get('version') == version
        and current_doc.get('publisher_verified') is True
    )
    return {
        'present': True,
        'browser_executable': str(brave_exe),
        'current_version': version,
        'registered_version': current_doc.get('version'),
        'sha256': actual_sha,
        'size': stat.st_size,
        'mtime_ns': stat.st_mtime_ns,
        'signature_valid': sig_ok,
        'publisher': info.get('publisher'),
        'active_brave_pids': [int(p) for p in info.get('active_pids', []) if type(p) is int],
        'needs_refresh': not matches,
    }


def refresh_brave() -> dict:
    info = diagnose_brave()
    if not info.get('present'):
        raise RuntimeError('brave_binary_missing')
    if not info.get('signature_valid'):
        raise RuntimeError('brave_signature_not_verified')
    if info.get('active_brave_pids'):
        raise RuntimeError('brave_active_close_first')
    if not info.get('needs_refresh'):
        return {'ok': True, 'changed': False, 'version': info['current_version'], 'sha256': info['sha256']}

    stamp = datetime.datetime.now().strftime('%Y%m%d-%H%M%S')
    backup_dir = physical(MAINTENANCE_DIR / f'brave-binding-{stamp}', allow_missing=True)
    backup_dir.mkdir(parents=True, exist_ok=True)
    if BRAVE_RUNTIME_MARKER.exists():
        atomic_bytes(backup_dir / 'brave-runtime.before.json', physical(BRAVE_RUNTIME_MARKER).read_bytes())

    new_doc = {
        'schema': 1,
        'browser_executable': info['browser_executable'],
        'sha256': info['sha256'],
        'size': info['size'],
        'mtime_ns': info['mtime_ns'],
        'version': info['current_version'],
        'publisher_verified': True,
    }
    atomic_json(BRAVE_RUNTIME_MARKER, new_doc)
    if str(ROOT) not in sys.path:
        sys.path.insert(0, str(ROOT))
    bp = _load_local_module('brave_policy_verify', ROOT / 'brave_browser_policy.py')
    bp.verify_binary(ROOT)
    bp.require_webrtc_preferences(ROOT)
    return {
        'ok': True,
        'changed': True,
        'previous_version': info.get('registered_version'),
        'version': info['current_version'],
        'sha256': info['sha256'],
        'backup_dir': str(backup_dir),
    }


def run_gui() -> int:
    import queue
    import threading
    import tkinter as tk
    from tkinter import messagebox, ttk

    root_tk = tk.Tk()
    title = 'Claude 新版本保护刷新'
    root_tk.title(title)
    root_tk.geometry('430x150')
    root_tk.resizable(False, False)
    status_var = tk.StringVar(value='正在核验新版 Claude 与 Brave 官方签名，请稍候…')
    frame = ttk.Frame(root_tk, padding=18)
    frame.pack(fill='both', expand=True)
    ttk.Label(frame, textvariable=status_var, wraplength=390).pack(anchor='w', pady=(0, 14))
    bar = ttk.Progressbar(frame, mode='indeterminate', length=390)
    bar.pack(fill='x')
    bar.start(12)
    root_tk.update()

    def run_bg(message: str, fn):
        status_var.set(message)
        root_tk.deiconify()
        root_tk.lift()
        bar.start(12)
        root_tk.update()
        q: queue.SimpleQueue = queue.SimpleQueue()

        def worker():
            try:
                q.put(('ok', fn()))
            except Exception as err:
                q.put(('err', err))

        t = threading.Thread(target=worker, daemon=True)
        t.start()
        while True:
            try:
                kind, payload = q.get_nowait()
                break
            except queue.Empty:
                root_tk.update()
                time.sleep(0.05)
        bar.stop()
        if kind == 'err':
            raise payload
        return payload

    try:
        brave_done_msg = None
        while True:
            info, brave_info = run_bg(
                '正在核验当前 Claude 与 Brave 版本及官方数字签名…',
                lambda: (diagnose(), diagnose_brave()),
            )
            need_claude = bool(info['needs_wfp_refresh'] or info['needs_audit_sync'])
            need_brave = bool(brave_info.get('present') and brave_info.get('needs_refresh'))
            if not need_claude and not need_brave:
                extra = f'\n\n• {brave_done_msg}' if brave_done_msg else ''
                messagebox.showinfo(
                    title,
                    f"当前 Claude {info['current_version']} 与 Brave {brave_info.get('current_version', '-')} 均已完成保护登记，无需重复刷新。{extra}\n\n"
                    "请直接双击桌面对应安全入口启动使用。",
                    parent=root_tk,
                )
                return 0
            if need_brave:
                if not brave_info.get('signature_valid'):
                    messagebox.showerror(
                        title,
                        "检测到 Brave 浏览器数字签名未通过（非 Brave Software, Inc. 有效签名），已按安全优先停止刷新。",
                        parent=root_tk,
                    )
                    return 1
                if brave_info.get('active_brave_pids'):
                    pids = ', '.join(str(p) for p in brave_info['active_brave_pids'])
                    retry = messagebox.askretrycancel(
                        title,
                        f"检测到 Brave 浏览器已更新到 {brave_info['current_version']}，但当前仍在运行（PID: {pids}）。\n\n"
                        "请先关闭 Brave 浏览器，然后点击【重试】。",
                        parent=root_tk,
                    )
                    if not retry:
                        return 1
                    continue
                res_b = run_bg('正在更新 Brave 签名绑定清单…', refresh_brave)
                brave_done_msg = f"Brave 已核验官方签名并适配至 {res_b['version']}"
                if not need_claude:
                    messagebox.showinfo(
                        title,
                        f"适配完成！\n\n"
                        f"• {brave_done_msg}（无需管理员权限）\n"
                        f"• Claude {info['current_version']} 已是最新登记版本\n\n"
                        "现在可以直接双击桌面的【Claude Brave 隐私环境】启动使用！",
                        parent=root_tk,
                    )
                    return 0
            if info['hold_block_exists']:
                messagebox.showerror(
                    title,
                    "检测到当前存在未释放的离线锁（hold.block），为保证安全已停止刷新。\n\n"
                    "请先确认没有其他启动器在运行后再试。",
                    parent=root_tk,
                )
                return 1
            if info['active_claude_user_pids']:
                pids = ', '.join(str(p) for p in info['active_claude_user_pids'])
                retry = messagebox.askretrycancel(
                    title,
                    f"检测到 Claude 桌面版仍在运行（PID: {pids}）。\n\n"
                    "为避免中断你的工作，本工具不会强杀进程。\n"
                    "请先从右下角系统托盘右键【退出】Claude，然后点击【重试】。",
                    parent=root_tk,
                )
                if not retry:
                    return 1
                continue
            break

        prep = run_bg('正在生成新版 WFP 规则清单与只读核验器…', prepare)
        brave_line = f"\n  • {brave_done_msg}\n" if brave_done_msg else "\n"
        confirm = messagebox.askokcancel(
            title,
            f"检测到 Claude 已更新：\n"
            f"  当前版本：{info['current_version']}\n"
            f"  原登记版本：{info.get('registered_package') or '未登记'}\n\n"
            f"已完成只读安全核验：{brave_line}"
            f"  • 全部 {prep['executable_count']} 个程序均通过 Anthropic, PBC 数字签名\n"
            f"  • 计划原子写入 {prep['filter_count']} 条 WFP 内核阻断规则\n"
            f"  • 不改动你的登录资料与聊天记录\n\n"
            "点击【确定】后将弹出一次 Windows 管理员授权（UAC），授权后几秒钟即可完成适配。",
            parent=root_tk,
        )
        if not confirm:
            return 1

        result_file = Path(prep['folder']) / f'gui-apply-result-{time.time_ns()}.json'
        rc = run_bg(
            '请在弹出的 Windows 管理员授权窗口点击【是】，随后等待内核规则刷新…',
            lambda: _run_elevated_apply(Path(prep['folder']), result_file),
        )
        report = read_json(result_file) if result_file.exists() else {}
        if rc != 0 or report.get('success') is not True:
            code = report.get('error_code', f'exit_{rc}')
            messagebox.showerror(
                title,
                f"刷新未完成（错误码：{code}），已按安全优先（fail-closed）处理。\n\n"
                f"详细报告已保存在：\n{prep['folder']}",
                parent=root_tk,
            )
            return 1

        # Confirm launcher --diagnose now passes cleanly
        def _post_diag():
            diag_proc = subprocess.run(
                [sys.executable, '-B', str(ROOT / 'native-launcher' / 'native_desktop_launch.py'), '--diagnose'],
                capture_output=True, text=True, encoding='utf-8-sig', timeout=30, creationflags=NO_WINDOW,
            )
            try:
                return json.loads(diag_proc.stdout).get('ok') is True
            except Exception:
                return False

        diag_ok = run_bg('正在执行启动器最终自检…', _post_diag)
        extra = (
            "一键启动自检（--diagnose）已全部通过。"
            if diag_ok else
            "WFP 规则与版本登记已更新，启动器自检返回非就绪（请稍候或检查后台网关服务）。"
        )
        brave_summary = f"• {brave_done_msg}\n" if brave_done_msg else ""
        messagebox.showinfo(
            title,
            f"适配完成！\n\n"
            f"{brave_summary}"
            f"• 已登记版本：Claude {prep['version']}\n"
            f"• 已实时核验：{prep['filter_count']} 条 WFP 内核阻断规则（含 IPv6 / 非 TCP 全阻断）\n"
            f"• 检测面板审计清单已同步\n"
            f"• {extra}\n\n"
            "现在可以直接双击桌面的【Claude 安全联网】启动使用！",
            parent=root_tk,
        )
        return 0
    except Exception as exc:
        code = str(exc) if isinstance(exc, RuntimeError) else type(exc).__name__
        if code == 'uac_cancelled':
            messagebox.showwarning(title, '你取消了管理员授权，本次未做任何修改。', parent=root_tk)
        else:
            messagebox.showerror(title, f'执行失败（{code}），未放松任何网络保护。', parent=root_tk)
        return 1
    finally:
        try:
            root_tk.destroy()
        except Exception:
            pass


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument('--diagnose', action='store_true')
    mode.add_argument('--prepare', action='store_true')
    mode.add_argument('--apply', action='store_true')
    mode.add_argument('--refresh-brave', action='store_true')
    mode.add_argument('--gui', action='store_true')
    parser.add_argument('--prepared-dir', type=Path, default=None)
    parser.add_argument('--result-file', type=Path, default=None)
    args = parser.parse_args(argv)

    if args.gui:
        return run_gui()
    try:
        if args.prepare:
            out = prepare(args.prepared_dir)
        elif args.apply:
            out = apply(args.prepared_dir, args.result_file)
        elif args.refresh_brave:
            out = refresh_brave()
        else:
            out = diagnose()
            out['brave'] = diagnose_brave()
        print(json.dumps(out, ensure_ascii=False, indent=2))
        return 0
    except Exception as exc:
        code = str(exc) if isinstance(exc, RuntimeError) else 'operation_failed'
        err_payload = {
            'ok': False,
            'success': False,
            'error_type': type(exc).__name__,
            'error_code': code,
            'no_self_elevation': True,
        }
        if args.result_file is not None:
            try:
                atomic_json(args.result_file, err_payload)
            except Exception:
                pass
        print(json.dumps(err_payload, ensure_ascii=False, indent=2))
        return 1


if __name__ == '__main__':
    raise SystemExit(main())
