using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Threading;

internal static class PortableCleanup
{
    const string Launcher = "ClaudeSafeLauncher.exe";
    const string Manifest = "uninstall-files.txt";
    static readonly string[] BundledDirectories = { "_internal", "support", "third-party-notices" };
    static readonly string[] BundledFiles = { Launcher, Manifest, "README.md", "LICENSE" };
    static readonly StringComparer Paths = StringComparer.OrdinalIgnoreCase;

    static bool IsLink(string path)
    {
        try { return (File.GetAttributes(path) & FileAttributes.ReparsePoint) != 0; }
        catch (FileNotFoundException) { return false; }
        catch (DirectoryNotFoundException) { return false; }
    }

    static string[] PackageFiles(string root)
    {
        for (DirectoryInfo dir = new DirectoryInfo(root); dir != null; dir = dir.Parent)
            if (IsLink(dir.FullName)) throw new IOException("便携目录包含重解析点，请从实际解压目录重试。");
        string inventory = Path.Combine(root, Manifest);
        if (IsLink(inventory)) throw new IOException("卸载清单是文件链接。");
        string[] entries = File.ReadAllLines(inventory);
        var files = new HashSet<string>(Paths);
        foreach (string entry in entries) {
            string[] parts = entry.Split('\\');
            if (parts.Any(p => p == "" || p == "." || p == ".." || p.IndexOfAny(Path.GetInvalidFileNameChars()) >= 0 ||
                               p.EndsWith(".", StringComparison.Ordinal) || p.EndsWith(" ", StringComparison.Ordinal)) ||
                !(parts.Length == 1 ? BundledFiles.Contains(parts[0], Paths) : BundledDirectories.Contains(parts[0], Paths)))
                throw new IOException("卸载清单包含无效路径。");
            string file = root;
            foreach (string part in parts) {
                file = Path.Combine(file, part);
                if (IsLink(file)) throw new IOException("便携包内有文件或目录链接，已停止清理程序文件。");
            }
            files.Add(file);
        }
        if (!files.Contains(Path.Combine(root, Launcher)) || !files.Contains(inventory) ||
            !files.Contains(Path.Combine(root, "support", "GuardWorker.exe")) ||
            !files.Contains(Path.Combine(root, "_internal", "LauncherMaintenance.exe")))
            throw new IOException("卸载清单缺少关键组件。");
        return files.ToArray();
    }

    static void RemoveShortcuts(string program)
    {
        dynamic shell = Activator.CreateInstance(Type.GetTypeFromProgID("WScript.Shell", true));
        foreach (var location in new[] { Environment.SpecialFolder.DesktopDirectory, Environment.SpecialFolder.Programs }) {
            string folder = Environment.GetFolderPath(location);
            foreach (string name in new[] { "Claude 安全启动.lnk", "ClaudeSafeLauncher.lnk" }) {
                string file = Path.Combine(folder, name);
                if (!File.Exists(file) || IsLink(file)) continue;
                dynamic shortcut = shell.CreateShortcut(file);
                string target = shortcut.TargetPath, args = shortcut.Arguments;
                bool legacy = Paths.Equals(Path.GetFileName(target), "powershell.exe") &&
                    args.IndexOf("Start-Process -FilePath '" + program + "'", StringComparison.OrdinalIgnoreCase) >= 0;
                if (Paths.Equals(target, program) || legacy) File.Delete(file);
            }
        }
    }

    static void DeleteFile(string path)
    {
        for (int attempt = 0; ; attempt++) {
            try { File.Delete(path); return; }
            catch (DirectoryNotFoundException) { return; }
            catch (IOException error) {
                int code = error.HResult & 0xffff;
                if (attempt == 9 || (code != 32 && code != 33)) throw;
                Thread.Sleep(200);
            }
        }
    }

    internal static int Run(string package, int launcherPid)
    {
        string root = Path.GetFullPath(package).TrimEnd('\\');
        string program = Path.Combine(root, Launcher);
        string[] files = PackageFiles(root);
        using (Process launcher = Process.GetProcessById(launcherPid)) {
            if (!Paths.Equals(launcher.MainModule.FileName, program))
                throw new IOException("卸载请求与当前启动器路径不匹配。");
            // Open the process handle before the window is notified that it can close.
            IntPtr handle = launcher.Handle;
            string ready = Path.Combine(AppDomain.CurrentDomain.BaseDirectory, "cleanup.ready");
            File.WriteAllText(ready, "ready");
            if (!launcher.WaitForExit(20000)) throw new IOException("启动器仍在运行，请退出后重试。");
            File.Delete(ready);
        }
        var folders = new HashSet<string>(Paths);
        foreach (string file in files) {
            for (string dir = Path.GetDirectoryName(file); !Paths.Equals(dir, root); dir = Path.GetDirectoryName(dir))
                folders.Add(dir);
        }
        foreach (string file in files.Where(path => !Paths.Equals(path, program) && !Paths.Equals(path, Path.Combine(root, Manifest))))
            DeleteFile(file);
        RemoveShortcuts(program);
        DeleteFile(program);
        DeleteFile(Path.Combine(root, Manifest));
        foreach (string folder in folders.OrderByDescending(path => path.Length).Concat(new[] { root })) {
            if (Directory.Exists(folder) && !Directory.EnumerateFileSystemEntries(folder).Any()) Directory.Delete(folder);
        }
        return 0;
    }
}
