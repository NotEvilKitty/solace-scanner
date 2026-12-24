// Solace Scanner - single-file launcher.
// The PowerShell script is embedded inside this exe. On start it is written to
// %LOCALAPPDATA%\<app folder>\app\ and run with Windows PowerShell in this window.
// Nothing is downloaded or uploaded.
using System;
using System.Diagnostics;
using System.IO;
using System.Reflection;
using System.Text;

[assembly: AssemblyTitle("Solace Scanner")]
[assembly: AssemblyDescription("Solace Scanner - read-only threat scanner")]
[assembly: AssemblyCompany("Solace")]
[assembly: AssemblyProduct("Solace Scanner")]
[assembly: AssemblyCopyright("Copyright (c) 2026 NotEvilKitty - solaceclient.com")]
[assembly: AssemblyTrademark("Solace")]
[assembly: AssemblyVersion("1.1.3.0")]
[assembly: AssemblyFileVersion("1.1.3.0")]

static class Program
{
    const string ScriptName = "Solace_Scanner.ps1";
    const string Title = "Solace Scanner";
    const string LogName = "Solace Scanner Report.txt";

    static string LogPath()
    {
        try
        {
            string d = Environment.GetFolderPath(Environment.SpecialFolder.DesktopDirectory);
            if (string.IsNullOrEmpty(d) || !Directory.Exists(d)) d = Path.GetTempPath();
            return Path.Combine(d, LogName);
        }
        catch { return Path.Combine(Path.GetTempPath(), LogName); }
    }

    static void Log(string msg)
    {
        try { File.AppendAllText(LogPath(), DateTime.Now.ToString("yyyy-MM-dd HH:mm:ss.fff") + " [LAUNCH ] " + msg + "\r\n"); }
        catch { }
    }

    static string Quote(string a)
    {
        if (a.Length > 0 && a.IndexOfAny(new[] { ' ', '\t', '"' }) < 0) return a;
        return "\"" + a.Replace("\"", "\\\"") + "\"";
    }

    static string FindPowerShell()
    {
        string win = Environment.GetEnvironmentVariable("SystemRoot") ?? @"C:\Windows";
        // A 32-bit process on 64-bit Windows must use Sysnative to reach 64-bit PowerShell.
        if (Environment.Is64BitOperatingSystem && !Environment.Is64BitProcess)
        {
            string s = Path.Combine(win, @"Sysnative\WindowsPowerShell\v1.0\powershell.exe");
            if (File.Exists(s)) return s;
        }
        string p = Path.Combine(win, @"System32\WindowsPowerShell\v1.0\powershell.exe");
        return File.Exists(p) ? p : null;
    }

    static string ExtractScript()
    {
        string root = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "Solace-Scanner");
        string dir = Path.Combine(root, "app");
        Directory.CreateDirectory(dir);
        byte[] data;
        using (Stream s = Assembly.GetExecutingAssembly().GetManifestResourceStream(ScriptName))
        {
            if (s == null) throw new Exception("The script is missing inside the exe (damaged download?).");
            using (var ms = new MemoryStream()) { s.CopyTo(ms); data = ms.ToArray(); }
        }
        string path = Path.Combine(dir, ScriptName);
        try { File.WriteAllBytes(path, data); }
        catch (IOException)
        {
            // Another copy is running and has the file open: use a separate copy.
            path = Path.Combine(dir, Path.GetFileNameWithoutExtension(ScriptName) + "_" + Process.GetCurrentProcess().Id + ".ps1");
            File.WriteAllBytes(path, data);
        }
        return path;
    }

    static void Pause()
    {
        try { Console.WriteLine(); Console.Write("  Press Enter to close this window: "); Console.ReadLine(); } catch { }
    }

    static int Main(string[] args)
    {
#if SCANNER
        if (args.Length >= 3 && args[0] == "--solace-jarscan") return JarScanner.Run(args[1], args[2]);
        if (args.Length >= 4 && args[0] == "--solace-filescan") { long mb; if (!long.TryParse(args[3], out mb)) mb = 64; return FileScanner.Run(args[1], args[2], mb * 1024 * 1024); }
#endif
        try { Console.Title = Title; } catch { }
        string exe = Assembly.GetExecutingAssembly().Location;
        try
        {
            string ps = FindPowerShell();
            if (ps == null)
            {
                Log("Windows PowerShell was not found.");
                Console.ForegroundColor = ConsoleColor.Red;
                Console.WriteLine("  Windows PowerShell was not found on this PC, so this tool cannot run.");
                Console.ResetColor();
                Pause();
                return 2;
            }
            string script = ExtractScript();
            var sb = new StringBuilder("-NoProfile -ExecutionPolicy Bypass -File ");
            sb.Append(Quote(script));
            foreach (string a in args) { sb.Append(' ').Append(Quote(a)); }

            var psi = new ProcessStartInfo(ps, sb.ToString());
            psi.UseShellExecute = false;   // run inside this same window
            psi.EnvironmentVariables["SOLACE_LAUNCHER"] = exe;
            using (Process p = Process.Start(psi))
            {
                p.WaitForExit();
                int code = p.ExitCode;
                if (code != 0)
                {
                    Log("PowerShell stopped with exit code " + code + ". Look at the lines above for the last step.");
                    Console.ForegroundColor = ConsoleColor.Yellow;
                    Console.WriteLine();
                    Console.WriteLine("  The tool stopped early (code " + code + ").");
                    Console.WriteLine("  Send this file from your Desktop to Solace staff: " + LogName);
                    Console.ResetColor();
                    Pause();
                }
                try { if (Path.GetFileName(script) != ScriptName) File.Delete(script); } catch { }
                return code;
            }
        }
        catch (Exception ex)
        {
            Log("Launcher error: " + ex.GetType().Name + ": " + ex.Message);
            Console.ForegroundColor = ConsoleColor.Red;
            Console.WriteLine("  Could not start the tool: " + ex.Message);
            Console.WriteLine("  If your antivirus blocked it, allow \"" + Path.GetFileName(exe) + "\" and try again.");
            Console.ResetColor();
            Pause();
            return 1;
        }
    }
}
