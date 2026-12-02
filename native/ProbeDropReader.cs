using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Runtime.InteropServices;
using System.Text;

[assembly: DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
internal static class ProbeDropReader {
    const string Wfp="fwpuclnt.dll";
    static readonly string Root=Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles),"ClaudeSafeLauncher");
    [DllImport(Wfp)] static extern uint FwpmEngineOpen0(IntPtr server,uint auth,IntPtr identity,IntPtr session,out IntPtr engine);
    [DllImport(Wfp)] static extern uint FwpmEngineClose0(IntPtr engine);
    [DllImport(Wfp)] static extern uint FwpmNetEventCreateEnumHandle0(IntPtr engine,IntPtr template,out IntPtr handle);
    [DllImport(Wfp)] static extern uint FwpmNetEventEnum0(IntPtr engine,IntPtr handle,uint n,out IntPtr events,out uint count);
    [DllImport(Wfp)] static extern uint FwpmNetEventDestroyEnumHandle0(IntPtr engine,IntPtr handle);
    [DllImport(Wfp,CharSet=CharSet.Unicode)] static extern uint FwpmGetAppIdFromFileName0(string path,out IntPtr id);
    [DllImport(Wfp)] static extern void FwpmFreeMemory0(ref IntPtr ptr);
    [StructLayout(LayoutKind.Sequential)] struct Blob { public uint size; public IntPtr data; }
    // Windows SDK: FWPM_NET_EVENT_HEADER0, FWPM_NET_EVENT0, x64 ABI.
    [StructLayout(LayoutKind.Explicit)] struct Event {
        [FieldOffset(0)] public long stamp;
        [FieldOffset(8)] public uint flags;
        [FieldOffset(12)] public uint version;
        [FieldOffset(16)] public byte proto;
        [FieldOffset(36)] public uint remote;
        [FieldOffset(52)] public ushort localPort;
        [FieldOffset(54)] public ushort remotePort;
        [FieldOffset(64)] public Blob app;
        [FieldOffset(88)] public uint type;
        [FieldOffset(96)] public IntPtr detail;
    }
    static void Check(uint code) { if(code!=0) throw new IOException("WFP 0x"+code.ToString("x8")); }
    static string Decode(Blob b) {
        return b.size==0 || b.size>65536 || b.data==IntPtr.Zero ? "" : Marshal.PtrToStringUni(b.data,(int)b.size/2).TrimEnd('\0');
    }
    static List<string> Read() {
        var result=new List<string>();
        IntPtr engine=IntPtr.Zero, handle=IntPtr.Zero, app=IntPtr.Zero;
        try {
            Check(FwpmGetAppIdFromFileName0(Path.Combine(Root,"ClaudeNetworkProbe.exe"),out app));
            string expected=Decode((Blob)Marshal.PtrToStructure(app,typeof(Blob)));
            Check(FwpmEngineOpen0(IntPtr.Zero,10,IntPtr.Zero,IntPtr.Zero,out engine));
            Check(FwpmNetEventCreateEnumHandle0(engine,IntPtr.Zero,out handle));
            for(int page=0;page<512;page++) {
                IntPtr rows=IntPtr.Zero; uint count;
                Check(FwpmNetEventEnum0(engine,handle,256,out rows,out count));
                try {
                    for(int i=0;i<count;i++) {
                        var item=(Event)Marshal.PtrToStructure(Marshal.ReadIntPtr(rows,i*IntPtr.Size),typeof(Event));
                        const uint required=1|4|8|16|32|256; // protocol, remote address, both ports, app ID, IP version
                        if(item.type!=3 || item.version!=0 || item.proto!=17 || (item.flags&required)!=required ||
                           (item.remotePort!=3478 && item.remotePort!=19302) || item.detail==IntPtr.Zero) continue;
                        if(!String.Equals(expected,Decode(item.app),StringComparison.OrdinalIgnoreCase)) continue;
                        uint a=item.remote;
                        string ip=String.Format(CultureInfo.InvariantCulture,"{0}.{1}.{2}.{3}",a>>24,(a>>16)&255,(a>>8)&255,a&255);
                        result.Add(String.Format(CultureInfo.InvariantCulture,"{0} {1} {2} {3} {4}",item.stamp,ip,item.remotePort,item.localPort,Marshal.ReadInt64(item.detail)));
                    }
                } finally { if(rows!=IntPtr.Zero) FwpmFreeMemory0(ref rows); }
                if(count<256) return result;
            }
            throw new IOException("WFP event scan exceeded its bound");
        } finally {
            if(handle!=IntPtr.Zero) FwpmNetEventDestroyEnumHandle0(engine,handle);
            if(engine!=IntPtr.Zero) FwpmEngineClose0(engine);
            if(app!=IntPtr.Zero) FwpmFreeMemory0(ref app);
        }
    }
    static int Main(string[] args) {
        try {
            if(IntPtr.Size!=8 || Marshal.SizeOf(typeof(Event))!=104) return 2;
            var lines=Read();
            if(args.Length==1 && args[0]=="--print") {
                foreach(string line in lines) Console.WriteLine(line);
                return 0;
            }
            if(args.Length!=0) return 2;
            string target=Path.Combine(Root,"probe-drops.txt");
            string tmp=Path.Combine(Root,"probe-drops-"+Guid.NewGuid().ToString("N")+".tmp");
            // A new snapshot token is written even if the buffer has no matching drops.
            lines.Insert(0,Guid.NewGuid().ToString("N"));
            try {
                File.WriteAllLines(tmp,lines,new UTF8Encoding(false));
                if(File.Exists(target)) File.Replace(tmp,target,null); else File.Move(tmp,target);
            } finally { if(File.Exists(tmp)) File.Delete(tmp); }
            return 0;
        } catch(Exception e){Console.Error.WriteLine(e.Message);return 1;}
    }
}
