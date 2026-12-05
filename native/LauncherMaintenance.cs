using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.Diagnostics;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text;
using System.Threading;
using System.Web.Script.Serialization;
using Microsoft.Win32;

[assembly: DefaultDllImportSearchPaths(DllImportSearchPath.System32)]

internal static class LauncherMaintenance
{
    const string Family = "Claude_pzs8sxrjxfjjc";
    const string Emergency = "ClaudeSafeLauncher-Emergency";
    const string Evidence = "ClaudeSafeLauncher-ProbeEvidence";
    const string Probe = "ClaudeNetworkProbe.exe";
    const string Incident = "IncidentAction.exe";
    const string Reader = "ProbeDropReader.exe";
    static readonly string Assets = Path.GetDirectoryName(typeof(LauncherMaintenance).Assembly.Location);
    static readonly string Root = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), "ClaudeSafeLauncher");
    static readonly string Local = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
    static readonly string Profile = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
    static readonly string[] Payloads = { Probe, Incident, Reader };
    static readonly string[] ClaudeNames = { "claude", "claude-code" };
    static readonly UTF8Encoding Utf8 = new UTF8Encoding(false);

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, ExactSpelling = true)]
    static extern int GetPackagesByPackageFamily(string family, ref uint count, [Out] IntPtr[] names,
        ref uint bufferLength, IntPtr buffer);
    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, ExactSpelling = true)]
    static extern int GetPackagePathByFullName(string name, ref uint length, StringBuilder path);
    [DllImport("user32.dll", CharSet = CharSet.Unicode, ExactSpelling = true)]
    static extern int MessageBoxW(IntPtr hwnd, string text, string title, uint flags);

    internal static void ShowError(string detail)
    {
        MessageBoxW(IntPtr.Zero, detail, "Claude 安全启动", 0x10);
    }

    static IEnumerable<string> PackageDesktops()
    {
        uint count = 0, length = 0;
        int code = GetPackagesByPackageFamily(Family, ref count, null, ref length, IntPtr.Zero);
        if (code != 122) yield break;
        IntPtr buffer = Marshal.AllocHGlobal(checked((int)length * 2));
        try {
            var names = new IntPtr[count];
            code = GetPackagesByPackageFamily(Family, ref count, names, ref length, buffer);
            if (code != 0) throw new Win32Exception(code);
            foreach (IntPtr name in names.Take((int)count)) {
                string fullName = Marshal.PtrToStringUni(name);
                uint size = 0;
                if (GetPackagePathByFullName(fullName, ref size, null) != 122) continue;
                var path = new StringBuilder((int)size);
                if (GetPackagePathByFullName(fullName, ref size, path) == 0)
                    yield return Path.Combine(path.ToString(), "app", "Claude.exe");
            }
        } finally { Marshal.FreeHGlobal(buffer); }
    }

    static IEnumerable<string> RunningPaths(string name, int session)
    {
        foreach (Process process in Process.GetProcessesByName(name)) {
            using (process) {
                string path = null;
                try {
                    if (process.SessionId == session) path = process.MainModule.FileName;
                } catch (Win32Exception) {} catch (InvalidOperationException) {}
                if (path != null) yield return path;
            }
        }
    }

    static IEnumerable<string> ChildDirectories(string directory, string pattern)
    {
        return Directory.Exists(directory) ? Directory.EnumerateDirectories(directory, pattern) : new string[0];
    }

    static string[] Programs()
    {
        string desktop = PackageDesktops().FirstOrDefault(File.Exists);
        if (desktop == null) {
            desktop = ChildDirectories(Path.Combine(Local, "AnthropicClaude"), "app-*")
                .Select(folder => Path.Combine(folder, "Claude.exe"))
                .Concat(new[] { Path.Combine(Local, "Programs", "Claude", "Claude.exe") })
                .Where(File.Exists).OrderByDescending(File.GetLastWriteTimeUtc).FirstOrDefault();
        }
        if (desktop == null) throw new InvalidOperationException("package missing: 找不到 Claude 桌面版。");
        var paths = new List<string> { desktop, Path.Combine(Profile, ".local", "bin", "claude.exe") };
        string versions = Path.Combine(Profile, ".local", "share", "claude", "versions");
        foreach (string folder in new[] {
            Path.Combine(Local, "Claude-Data", Family, "claude-code"),
            Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData), "npm", "node_modules", "@anthropic-ai", "claude-code"),
            versions
        }) {
            if (!Directory.Exists(folder)) continue;
            paths.AddRange(Directory.EnumerateFiles(folder, "*.exe", SearchOption.AllDirectories).Where(path =>
                ClaudeNames.Contains(Path.GetFileNameWithoutExtension(path), StringComparer.OrdinalIgnoreCase) ||
                (folder == versions && System.Text.RegularExpressions.Regex.IsMatch(Path.GetFileName(path), @"^\d+\.\d+\.\d+"))));
        }
        paths.AddRange(ChildDirectories(Path.Combine(Profile, ".vscode", "extensions"), "anthropic.claude-code-*")
            .Select(dir => Path.Combine(dir, "resources", "native-binary", "claude.exe")));
        int session = Process.GetCurrentProcess().SessionId;
        foreach (string name in ClaudeNames) {
            paths.AddRange(RunningPaths(name, session));
            foreach (string raw in (Environment.GetEnvironmentVariable("PATH") ?? "").Split(';')) {
                string folder = raw.Trim('"');
                if (Path.IsPathRooted(folder)) paths.Add(Path.Combine(folder, name + ".exe"));
            }
        }
        string[] found = paths.Where(File.Exists).Select(Path.GetFullPath).Distinct(StringComparer.OrdinalIgnoreCase).ToArray();
        if (found.Length < 2) throw new InvalidOperationException("engine missing: 找不到本地 Claude Code 引擎。请先使用一次桌面版的 Code。");
        return found;
    }

    static bool HasStartupTask(RegistryKey key)
    {
        if (key.Name.EndsWith(@"\ClaudeStartup", StringComparison.OrdinalIgnoreCase)) {
            object value = key.GetValue("State");
            return value is int && ((int)value == 2 || (int)value == 4);
        }
        foreach (string child in key.GetSubKeyNames()) {
            using (RegistryKey sub = key.OpenSubKey(child)) {
                if (sub != null && HasStartupTask(sub)) return true;
            }
        }
        return false;
    }

    static bool HasClaudeStartup()
    {
        string appTasks = @"Software\Classes\Local Settings\Software\Microsoft\Windows\CurrentVersion\AppModel\SystemAppData\" + Family;
        using (RegistryKey key = Registry.CurrentUser.OpenSubKey(appTasks)) {
            if (key != null && HasStartupTask(key)) return true;
        }
        const string run = @"Software\Microsoft\Windows\CurrentVersion\Run";
        using (RegistryKey user = Registry.CurrentUser.OpenSubKey(run))
        using (RegistryKey machine = Registry.LocalMachine.OpenSubKey(run))
        using (RegistryKey legacy = Registry.LocalMachine.OpenSubKey(@"Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Run")) {
            foreach (RegistryKey key in new[] { user, machine, legacy }) {
                if (key != null && key.GetValueNames().Any(name =>
                    (name + " " + key.GetValue(name)).IndexOf("claude", StringComparison.OrdinalIgnoreCase) >= 0)) return true;
            }
        }
        return new[] { Environment.SpecialFolder.Startup, Environment.SpecialFolder.CommonStartup }
            .Select(Environment.GetFolderPath).Any(path => Directory.Exists(path) && Directory.EnumerateFiles(path, "*claude*").Any());
    }

    static bool ClaudeRunning()
    {
        return ClaudeNames.Any(name => {
            Process[] running = Process.GetProcessesByName(name);
            foreach (Process process in running) process.Dispose();
            return running.Length != 0;
        });
    }

    static void RequireLocalItem(string path)
    {
        FileAttributes attributes;
        try { attributes = File.GetAttributes(path); }
        catch (FileNotFoundException) { return; }
        catch (DirectoryNotFoundException) { return; }
        if ((attributes & FileAttributes.ReparsePoint) != 0)
            throw new IOException("Unexpected file or directory link: " + path);
    }

    static string Digest(string path)
    {
        using (var hash = SHA256.Create())
        using (var file = File.OpenRead(path))
            return BitConverter.ToString(hash.ComputeHash(file)).Replace("-", "");
    }

    static void Publish(string name, Action<string> write)
    {
        string dest = Path.Combine(Root, name);
        string stage = Path.Combine(Root, Guid.NewGuid().ToString("N") + ".tmp");
        RequireLocalItem(dest);
        try {
            write(stage);
            if (File.Exists(dest)) File.Replace(stage, dest, null);
            else File.Move(stage, dest);
        } finally { File.Delete(stage); }
    }

    static void Register(dynamic scheduler, dynamic folder, string task, string file, string sid)
    {
        dynamic definition = scheduler.NewTask(0);
        definition.Principal.UserId = sid;
        definition.Principal.LogonType = 3; // TASK_LOGON_INTERACTIVE_TOKEN
        definition.Principal.RunLevel = 1; // TASK_RUNLEVEL_HIGHEST
        definition.Settings.DisallowStartIfOnBatteries = false;
        definition.Settings.StopIfGoingOnBatteries = false;
        definition.Settings.MultipleInstances = 2; // TASK_INSTANCES_IGNORE_NEW
        definition.Settings.ExecutionTimeLimit = "PT1M";
        dynamic action = definition.Actions.Create(0); // TASK_ACTION_EXEC
        action.Path = Path.Combine(Root, file);
        action.WorkingDirectory = Root;
        folder.RegisterTaskDefinition(task, definition, 6 | 16, sid, null, 3,
            "D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;GRGX;;;" + sid + ")");
    }

    static object FindTask(dynamic folder, string name)
    {
        try { return folder.GetTask(name); }
        catch (COMException error) {
            if (error.ErrorCode == unchecked((int)0x80070002)) return null;
            throw;
        }
    }

    static string Quote(string text)
    {
        // All quoted arguments are known file paths, fixed switches, numbers or SIDs.
        if (text.IndexOf('"') >= 0 || text.EndsWith("\\", StringComparison.Ordinal))
            throw new ArgumentException("Invalid process argument.");
        return "\"" + text + "\"";
    }

    static void Filters(params string[] args)
    {
        string worker = Path.Combine(Path.GetDirectoryName(Assets), "support", "GuardWorker.exe");
        var info = new ProcessStartInfo(worker, "--tool filters " + String.Join(" ", args.Select(Quote)));
        info.UseShellExecute = false;
        info.CreateNoWindow = true;
        info.RedirectStandardOutput = true;
        info.RedirectStandardError = true;
        info.StandardOutputEncoding = Utf8;
        info.StandardErrorEncoding = Utf8;
        using (var process = Process.Start(info)) {
            var output = process.StandardOutput.ReadToEndAsync();
            var error = process.StandardError.ReadToEndAsync();
            if (!process.WaitForExit(90000)) {
                process.Kill();
                throw new IOException("Firewall operation timed out.");
            }
            if (process.ExitCode != 0) throw new IOException((output.Result + "\n" + error.Result).Trim());
        }
    }

    static void Install(dynamic scheduler, dynamic folder, string sid)
    {
        string[] paths = Programs().Concat(new[] { Path.Combine(Root, Probe) }).ToArray();
        var serializer = new JavaScriptSerializer();
        var config = serializer.Deserialize<Dictionary<string, object>>(File.ReadAllText(Path.Combine(Local, "ClaudeSafeLauncher", "config.json")));
        object rawPort;
        if (!config.TryGetValue("upstream_port", out rawPort) || !(rawPort is int) || (int)rawPort < 1 || (int)rawPort > 65535)
            throw new IOException("请先登记固定出口和有效的本地代理端口。");
        string port = ((int)rawPort).ToString(CultureInfo.InvariantCulture);
        var hashes = serializer.Deserialize<Dictionary<string, string>>(File.ReadAllText(Path.Combine(Assets, "native-hashes.json")));
        foreach (string name in Payloads) {
            if (!String.Equals(Digest(Path.Combine(Assets, name)), hashes[name], StringComparison.OrdinalIgnoreCase))
                throw new IOException("安装包组件的校验失败: " + name);
        }
        var acl = new DirectorySecurity();
        acl.SetSecurityDescriptorSddlForm("O:BAG:BAD:P(A;OICI;FA;;;BA)(A;OICI;FA;;;SY)(A;OICI;0x1200a9;;;BU)");
        Directory.CreateDirectory(Root, acl);
        Directory.SetAccessControl(Root, acl);
        foreach (string name in Payloads) {
            string source = Path.Combine(Assets, name);
            string dest = Path.Combine(Root, name);
            RequireLocalItem(dest);
            if (File.Exists(dest) && String.Equals(Digest(dest), hashes[name], StringComparison.OrdinalIgnoreCase)) continue;
            Publish(name, temp => {
                File.Copy(source, temp);
                if (!String.Equals(Digest(temp), hashes[name], StringComparison.OrdinalIgnoreCase))
                    throw new IOException("暂存组件的校验失败: " + name);
            });
        }
        var portOptions = new[] { "--strict", "--port", port };
        Filters(new[] { "install" }.Concat(paths).Concat(portOptions).Concat(new[] { "--reader", sid }).ToArray());
        Filters(new[] { "inspect" }.Concat(paths).Concat(portOptions).ToArray());
        Publish("programs.txt", temp => File.WriteAllLines(temp, paths, Utf8));
        Register(scheduler, folder, Emergency, Incident, sid);
        Register(scheduler, folder, Evidence, Reader, sid);
        Filters("remove", "--incident");
        File.Delete(Path.Combine(Root, "incident.lock"));
    }

    static void Remove(dynamic folder, object emergency, object evidence)
    {
        if (evidence != null) folder.DeleteTask(Evidence, 0);
        if (emergency != null) folder.DeleteTask(Emergency, 0);
        Filters("remove", "--incident");
        Filters("remove", "--strict");
        if (!Directory.Exists(Root)) return;
        foreach (string name in Payloads.Concat(new[] { "incident.lock", "programs.txt", "probe-drops.txt" }))
            File.Delete(Path.Combine(Root, name));
        if (Directory.Exists(Root) && !Directory.EnumerateFileSystemEntries(Root).Any()) Directory.Delete(Root);
    }

    static int Maintain(string operation, string sameUser)
    {
        using (var identity = WindowsIdentity.GetCurrent()) {
            if (identity.User.Value != sameUser || !new WindowsPrincipal(identity).IsInRole(WindowsBuiltInRole.Administrator))
                throw new InvalidOperationException("请使用当前 Windows 管理员账户确认提升权限。");
        }
        using (var mutex = new Mutex(false, @"Global\ClaudeSafeLauncherMaintenance")) {
            bool owned;
            try { owned = mutex.WaitOne(0); }
            catch (AbandonedMutexException) { owned = true; }
            if (!owned) throw new IOException("另一个保护维护操作正在运行。");
            try {
                if (ClaudeRunning()) return 20;
                RequireLocalItem(Root);
                foreach (string name in Payloads.Concat(new[] { "programs.txt", "incident.lock", "probe-drops.txt" }))
                    RequireLocalItem(Path.Combine(Root, name));
                dynamic scheduler = Activator.CreateInstance(Type.GetTypeFromProgID("Schedule.Service", true));
                scheduler.Connect();
                dynamic folder = scheduler.GetFolder(@"\");
                dynamic emergency = FindTask(folder, Emergency), evidence = FindTask(folder, Evidence);
                if ((emergency != null && (int)emergency.State == 4) || (evidence != null && (int)evidence.State == 4))
                    throw new IOException("保护任务正在运行。稍等片刻后重试。");
                if (operation == "install") Install(scheduler, folder, sameUser);
                else Remove(folder, emergency, evidence);
                return 0;
            } finally { mutex.ReleaseMutex(); }
        }
    }

    [STAThread]
    static int Main(string[] args)
    {
        bool interactive = args.Length > 0 && (args[0] == "install" || args[0] == "remove" || args[0] == "cleanup");
        try {
            Console.SetOut(new StreamWriter(Console.OpenStandardOutput(), Utf8) { AutoFlush = true });
            Console.SetError(new StreamWriter(Console.OpenStandardError(), Utf8) { AutoFlush = true });
            if (args.Length == 2 && (args[0] == "install" || args[0] == "remove"))
                return Maintain(args[0], args[1]);
            if (args.Length == 3 && args[0] == "cleanup")
                return PortableCleanup.Run(args[1], Int32.Parse(args[2], CultureInfo.InvariantCulture));
            if (args.Length != 1) return 2;
            switch (args[0]) {
                case "programs":
                    foreach (string path in Programs()) Console.WriteLine(path);
                    return 0;
                case "autostart":
                    if (HasClaudeStartup()) Console.WriteLine("enabled");
                    return 0;
                case "ipv6-inventory":
                    Console.WriteLine(Ipv6Inventory.Present() ? "present" : "absent");
                    return 0;
                case "find-proxy":
                    string[] configs = RunningPaths("v2rayN", Process.GetCurrentProcess().SessionId)
                        .Select(path => Path.Combine(Path.GetDirectoryName(path), "binConfigs", "config.json"))
                        .Where(File.Exists).Distinct(StringComparer.OrdinalIgnoreCase).ToArray();
                    if (configs.Length != 1) throw new IOException("找不到唯一正在运行的 v2rayN 配置，请选择 binConfigs\\config.json。");
                    Console.WriteLine(configs[0]);
                    return 0;
                case "request-install":
                case "request-remove":
                    if (ClaudeRunning()) return 20;
                    using (var identity = WindowsIdentity.GetCurrent()) {
                        var launch = new ProcessStartInfo(typeof(LauncherMaintenance).Assembly.Location, args[0].Substring(8) + " " + identity.User.Value);
                        launch.UseShellExecute = true;
                        launch.Verb = "runas";
                        using (var process = Process.Start(launch)) {
                            process.WaitForExit();
                            return process.ExitCode;
                        }
                    }
                default: return 2;
            }
        } catch (Win32Exception error) {
            if (error.NativeErrorCode == 1223) return 1223;
            if (interactive) ShowError(error.Message);
            Console.Error.WriteLine(error.Message);
            return 1;
        } catch (Exception error) {
            if (interactive) ShowError(error.Message);
            Console.Error.WriteLine(error.Message);
            return 1;
        }
    }
}
