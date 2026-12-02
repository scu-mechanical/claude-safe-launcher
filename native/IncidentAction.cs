using System;
using System.IO;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Principal;

internal static partial class SessionBroker {
    // A manually provisioned, fixed action. It accepts no program paths from its caller.
    public static int CutEnrolledApplications() {
        string root=AppDomain.CurrentDomain.BaseDirectory;
        string[] paths=File.ReadAllLines(Path.Combine(root,"programs.txt"));
        Guid group=new Guid("2275de7a-2f2e-4ad5-924b-175c06cc7ad5");
        var sd=new RawSecurityDescriptor("D:(A;;GA;;;SY)(A;;GA;;;BA)(A;;0x80;;;BU)");
        byte[] acl=new byte[sd.BinaryLength]; sd.GetBinaryForm(acl,0);
        IntPtr engine=IntPtr.Zero, title=Marshal.StringToHGlobalUni("Claude emergency network isolation");
        try {
            Check(FwpmEngineOpen0(IntPtr.Zero,10,IntPtr.Zero,IntPtr.Zero,out engine));
            Check(FwpmTransactionBegin0(engine,0));
            try {
                var sub=new SubLayer(); sub.key=group; sub.flags=1; sub.weight=0x7f01; sub.display.name=title;
                uint code=FwpmSubLayerAdd0(engine,ref sub,IntPtr.Zero);
                if(code!=0x80320009) Check(code);
                foreach(string path in paths) {
                    // An updater may already have removed an enrolled version.
                    if(!File.Exists(path)) continue;
                    IntPtr app; Check(FwpmGetAppIdFromFileName0(path,out app));
                    try {
                        var cond=new Condition { key=AppId, value=new Value(12,app) };
                        IntPtr mem=Marshal.AllocHGlobal(Marshal.SizeOf(typeof(Condition)));
                        try {
                            Marshal.StructureToPtr(cond,mem,false);
                            foreach(Guid layer in Layers) {
                                var filter=new Filter(); filter.key=Key(path,layer,"v3-emergency");
                                filter.flags=1; filter.layer=layer; filter.sublayer=group; filter.display.name=title;
                                filter.count=1; filter.conditions=mem; filter.action.type=0x1001;
                                code=FwpmFilterAdd0(engine,ref filter,acl,IntPtr.Zero);
                                if(code!=0x80320009) Check(code);
                            }
                        } finally { Marshal.FreeHGlobal(mem); }
                    } finally { FwpmFreeMemory0(ref app); }
                }
                Check(FwpmTransactionCommit0(engine));
            } catch { FwpmTransactionAbort0(engine); throw; }
            File.WriteAllText(Path.Combine(root,"incident.lock"),DateTime.UtcNow.ToString("o"));
            return 0;
        } finally { if(engine!=IntPtr.Zero) FwpmEngineClose0(engine); Marshal.FreeHGlobal(title); }
    }
}

internal static class IncidentAction {
    public static int Main() {
        try { return SessionBroker.CutEnrolledApplications(); }
        catch(Exception e) { Console.Error.WriteLine(e.Message); return 1; }
    }
}
