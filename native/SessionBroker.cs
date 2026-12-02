using System;
using System.Diagnostics;
using System.IO;
using System.IO.MemoryMappedFiles;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text;
using System.Threading;
using System.Collections.Generic;

[assembly: DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
internal static partial class SessionBroker
{
    private const string Wfp = "fwpuclnt.dll";
    private const string Prefix = @"Local\ClaudeFixedExit.Session2.";
    private static readonly Guid Group = new Guid("2263507f-3e80-4f34-aac0-c65fe920f15e");
    private static readonly Guid[] Layers = { new Guid("c38d57d1-05a7-4c33-904f-7fbceee60e82"), new Guid("4a72393b-319f-44bc-84c3-ba54dcb3b6b4") };
    private static readonly Guid AppId = new Guid("d78e1e87-8644-4ea5-9437-d809ecefc971");
    private static readonly Guid Flags = new Guid("632ce23b-5167-435c-86d7-e903684aa80c");
    private static readonly Guid Port = new Guid("c35a604d-d22b-4e1a-91b4-68f674ee674b");
    [StructLayout(LayoutKind.Sequential)] struct Blob { public uint size; public IntPtr data; }
    [StructLayout(LayoutKind.Sequential)] struct Display { public IntPtr name, description; }
    [StructLayout(LayoutKind.Sequential)] struct Value { public uint type; public IntPtr data; public Value(uint t, IntPtr d) {type=t; data=d;} }
    [StructLayout(LayoutKind.Sequential)] struct Condition { public Guid key; public uint match; public Value value; }
    [StructLayout(LayoutKind.Sequential)] struct ActionValue { public uint type; public Guid key; }
    [StructLayout(LayoutKind.Explicit)] struct Context { [FieldOffset(0)] public ulong raw; [FieldOffset(0)] public Guid key; }
    [StructLayout(LayoutKind.Sequential)] struct Filter {
        public Guid key; public Display display; public uint flags; public IntPtr provider; public Blob data;
        public Guid layer, sublayer; public Value weight; public uint count; public IntPtr conditions;
        public ActionValue action; public Context context; public IntPtr reserved; public ulong id; public Value effective;
    }
    [StructLayout(LayoutKind.Sequential)] struct SubLayer { public Guid key; public Display display; public uint flags; public IntPtr provider; public Blob data; public ushort weight; }
    [StructLayout(LayoutKind.Sequential)] struct JobAccounting { public long user, kernel, periodUser, periodKernel; public uint faults, total, active, terminated; }
    [DllImport(Wfp)] static extern uint FwpmEngineOpen0(IntPtr server, uint auth, IntPtr identity, IntPtr session, out IntPtr engine);
    [DllImport(Wfp)] static extern uint FwpmEngineClose0(IntPtr engine);
    [DllImport(Wfp)] static extern uint FwpmTransactionBegin0(IntPtr engine, uint flags);
    [DllImport(Wfp)] static extern uint FwpmTransactionCommit0(IntPtr engine);
    [DllImport(Wfp)] static extern uint FwpmTransactionAbort0(IntPtr engine);
    [DllImport(Wfp)] static extern uint FwpmSubLayerAdd0(IntPtr engine, ref SubLayer layer, IntPtr security);
    [DllImport(Wfp)] static extern uint FwpmSubLayerDeleteByKey0(IntPtr engine, ref Guid key);
    [DllImport(Wfp)] static extern uint FwpmFilterAdd0(IntPtr engine, ref Filter filter, byte[] security, IntPtr id);
    [DllImport(Wfp)] static extern uint FwpmFilterDeleteByKey0(IntPtr engine, ref Guid key);
    [DllImport(Wfp, CharSet=CharSet.Unicode)] static extern uint FwpmGetAppIdFromFileName0(string path, out IntPtr blob);
    [DllImport(Wfp)] static extern void FwpmFreeMemory0(ref IntPtr data);
    [DllImport("kernel32.dll", CharSet=CharSet.Unicode, SetLastError=true)] static extern IntPtr OpenJobObject(uint access, bool inherit, string name);
    [DllImport("kernel32.dll", SetLastError=true)] static extern bool QueryInformationJobObject(IntPtr job, int info, out JobAccounting data, int size, IntPtr returned);
    [DllImport("kernel32.dll", EntryPoint="QueryInformationJobObject", SetLastError=true)] static extern bool QueryJobIds(IntPtr job, int info, IntPtr data, int size, IntPtr returned);
    [DllImport("kernel32.dll")] static extern bool CloseHandle(IntPtr handle);
    [DllImport("kernel32.dll", SetLastError=true)] static extern bool IsProcessInJob(IntPtr process, IntPtr job, out bool joined);

    static void Check(uint code) {
        if (code != 0) throw new InvalidOperationException("WFP 0x" + code.ToString("x8"));
    }
    static Guid Key(string path, Guid layer, string kind) {
        string text = path.ToLowerInvariant() + "|" + layer.ToString() + "|" + kind;
        using (var sha = SHA256.Create()) {
            byte[] digest = sha.ComputeHash(Encoding.UTF8.GetBytes(text));
            Array.Resize(ref digest, 16);
            return new Guid(digest);
        }
    }
    static void Apply(IntPtr engine, string[] paths, bool enable) {
        // This broker creates only volatile objects and never executes the listed applications.
        Guid group = Group;
        IntPtr label = Marshal.StringToHGlobalUni("Claude Fixed Exit - protected session");
        try {
            var sd = new RawSecurityDescriptor("D:(A;;GA;;;SY)(A;;GA;;;BA)(A;;0x80;;;" + WindowsIdentity.GetCurrent().User.Value + ")");
            byte[] security = new byte[sd.BinaryLength]; sd.GetBinaryForm(security, 0);
            Check(FwpmTransactionBegin0(engine, 0));
            try {
                if (enable) {
                    SubLayer sub = new SubLayer(); sub.key=group; sub.weight=0x7f00; sub.display.name=label;
                    uint code=FwpmSubLayerAdd0(engine,ref sub,IntPtr.Zero);
                    if (code != 0x80320009) Check(code);
                }
                foreach (string path in paths) {
                    IntPtr app = IntPtr.Zero;
                    try {
                        if (enable) Check(FwpmGetAppIdFromFileName0(path, out app));
                        foreach (Guid layer in Layers) {
                            foreach (string kind in new [] {"non-loopback","shared-proxy"}) {
                                var key = Key(path, layer, kind);
                                uint deleted = FwpmFilterDeleteByKey0(engine, ref key);
                                if (deleted != 0x80320003) Check(deleted);
                                if (!enable) continue;
                                int size = Marshal.SizeOf(typeof(Condition));
                                IntPtr block = Marshal.AllocHGlobal(2 * size);
                                try {
                                    Condition first = new Condition {key=AppId, value=new Value(12,app)};
                                    bool external = kind == "non-loopback";
                                    Condition second = new Condition {key=external?Flags:Port, match=external?8u:0u,
                                        value=new Value(external?3u:2u, new IntPtr(external?1:10808))};
                                    Marshal.StructureToPtr(first,block,false);
                                    Marshal.StructureToPtr(second,IntPtr.Add(block,size),false);
                                    Filter filter = new Filter(); filter.key=key; filter.display.name=label; filter.layer=layer;
                                    filter.sublayer=group; filter.count=2; filter.conditions=block; filter.action.type=0x1001;
                                    Check(FwpmFilterAdd0(engine,ref filter,security,IntPtr.Zero));
                                } finally {Marshal.FreeHGlobal(block);}
                            }
                        }
                    } finally {if (app!=IntPtr.Zero) FwpmFreeMemory0(ref app);}
                }
                if (!enable) {
                    uint code=FwpmSubLayerDeleteByKey0(engine,ref group);
                    if (code!=0x80320007) Check(code);
                }
                Check(FwpmTransactionCommit0(engine));
            } catch {FwpmTransactionAbort0(engine); throw;}
        } finally {Marshal.FreeHGlobal(label);}
    }
    static bool HasClaude(IntPtr job) {
        for(int slots=32; slots<=1048576; slots*=2) {
            int size=8 + slots * IntPtr.Size;
            IntPtr list=Marshal.AllocHGlobal(size);
            try {
                if(!QueryJobIds(job,3,list,size,IntPtr.Zero)) {
                    if(Marshal.GetLastWin32Error()==234) continue;
                    throw new System.ComponentModel.Win32Exception(Marshal.GetLastWin32Error());
                }
                int count=Marshal.ReadInt32(list,4);
                for(int i=0;i<count;i++) {
                    int pid=Marshal.ReadIntPtr(list,8+i*IntPtr.Size).ToInt32();
                    try {using(var p=Process.GetProcessById(pid)) {
                        if(String.Equals(p.ProcessName,"claude",StringComparison.OrdinalIgnoreCase)) return true;
                    }} catch(ArgumentException) {} catch(InvalidOperationException) {}
                }
                return false;
            } finally {Marshal.FreeHGlobal(list);}
        }
        throw new InvalidOperationException("Unexpected Windows job size");
    }
    static int Main() {
        IntPtr engine=IntPtr.Zero, job=IntPtr.Zero;
        try {
            if(IntPtr.Size!=8 || Marshal.SizeOf(typeof(Filter))!=200) return 2;
            string[] paths=File.ReadAllLines(Path.Combine(AppDomain.CurrentDomain.BaseDirectory,"programs.txt"),Encoding.UTF8);
            if(paths.Length==0) return 3;
            Check(FwpmEngineOpen0(IntPtr.Zero,10,IntPtr.Zero,IntPtr.Zero,out engine));
            int pid;
            try {
                using(var map=MemoryMappedFile.OpenExisting(Prefix+"Request",MemoryMappedFileRights.Read))
                using(var reader=map.CreateViewAccessor(0,8,MemoryMappedFileAccess.Read)) {
                    if(reader.ReadInt32(0)!=2) return 4;
                    pid=reader.ReadInt32(4);
                }
            } catch(FileNotFoundException) {
                // No authenticating launcher. Retain any crash-time blocks while Claude survives.
                if(Process.GetProcessesByName("claude").Length==0) Apply(engine,paths,false);
                return 0;
            }
            job=OpenJobObject(4,false,Prefix+"Job."+pid);
            if(job==IntPtr.Zero) throw new System.ComponentModel.Win32Exception(Marshal.GetLastWin32Error());
            using(var owner=Process.GetProcessById(pid))
            using(var ready=EventWaitHandle.OpenExisting(Prefix+"Ready."+pid,EventWaitHandleRights.Modify)) {
                bool joined;
                if(owner.SessionId!=Process.GetCurrentProcess().SessionId || owner.HasExited ||
                   !IsProcessInJob(owner.Handle,job,out joined) || !joined ||
                   !String.Equals(owner.ProcessName,"python",StringComparison.OrdinalIgnoreCase)) return 5;
                Apply(engine,paths,true);
                ready.Set();
                owner.WaitForExit();
                while(HasClaude(job)) Thread.Sleep(150);
                Apply(engine,paths,false);
            }
            return 0;
        } catch(Exception error) {
            Console.Error.WriteLine(error.Message);
            return 1;
        } finally {
            if(job!=IntPtr.Zero) CloseHandle(job);
            if(engine!=IntPtr.Zero) FwpmEngineClose0(engine);
        }
    }
}
