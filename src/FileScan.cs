// Solace Scanner - own content engine (read-only).
// Walks folders, opens programs/scripts and searches their bytes (ASCII and UTF-16)
// for text that token stealers, RATs and droppers use. One pass per file (Aho-Corasick).
using System;
using System.Collections.Generic;
using System.IO;
using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;

static class FileScanner
{
    // rule id, patterns
    static readonly string[][] Rules = new string[][] {
        new[] { "WEBHOOK", "discord.com/api/webhooks", "discordapp.com/api/webhooks", "canary.discord.com/api/webhooks", "ptb.discord.com/api/webhooks" },
        new[] { "TELEGRAM", "api.telegram.org/bot" },
        new[] { "TOKEN_PATH", "local storage\\leveldb", "local storage/leveldb", "discord\\local storage", "discordcanary\\local storage", "discordptb\\local storage", "lightcord\\local storage", "dqw4w9wgxcq" },
        new[] { "BROWSER_DB", "\\login data", "\\web data", "network\\cookies", "\\local state", "encrypted_key", "password_value", "encrypted_value", "select origin_url", "moz_cookies", "logins.json", "key4.db", "cryptunprotectdata" },
        new[] { "CRYPTO_WALLET", "wallet.dat", "exodus\\exodus.wallet", "electrum\\wallets", "atomic\\local storage", "nkbihfbeogaeaoehlefnkodbefgpgknn", "fhbohimaelbohpjbbldcngcnapndodjp", "ibnejdfjmmkpcnlpebklmnkoeoihofec", "bfnaelmomeimhlpmgjnjophhpkkoljpa" },
        new[] { "APP_CREDS", "telegram desktop\\tdata", "loginusers.vdf", "filezilla\\recentservers.xml", ".roblosecurity", "launcher_accounts.json", "launcher_accounts_microsoft_store.json", "growtopia\\save.dat", "lunarclient\\settings\\game\\accounts.json", "essential\\microsoft_accounts.json", "feather\\accounts.json" },
        new[] { "RAT_FAMILY", "asyncrat", "dcrat", "quasar", "xworm", "njrat", "remcos", "venomrat", "nanocore", "darkcomet", "netwire", "orcusrat", "bitrat", "redline", "lumma", "vidar", "raccoon", "stealc", "blank grabber", "blankgrabber", "empyrean", "luna grabber", "lunagrabber", "hazard token", "pysilon", "creal stealer", "skuld", "doenerium", "rhadamanthys", "risepro", "umbral stealer", "growtopia stealer", "xenostealer", "solara stealer" },
        new[] { "ANTI_ANALYSIS", "vmwareuser", "vmtoolsd", "vboxservice", "vboxtray", "sbiedll", "wireshark", "processhacker", "httpdebuggerui", "fiddler", "x64dbg", "ollydbg", "ida64", "joeboxserver", "pestudio" },
        new[] { "EXFIL", "gofile.io", "anonfiles", "transfer.sh", "file.io/", "catbox.moe", "pastebin.com/raw", "ngrok.io", "api.ipify.org", "ip-api.com", "ipinfo.io/json", "geolocation-db.com", "freegeoip", "api.gofile" },
        new[] { "PERSIST", "currentversion\\run", "schtasks /create", "schtasks.exe /create", "start menu\\programs\\startup", "\\startup\\", "userinit" },
        new[] { "DEFENDER_KILL", "add-mppreference", "set-mppreference", "-exclusionpath", "disablerealtimemonitoring", "disableantispyware", "exclusionextension" },
        new[] { "PACKER_PY", "pyi-windows-manifest-filename", "_meipass", "pyinstaller", "nuitka", "pkg/prelude/bootstrap.js" },
        new[] { "KEYLOG", "getasynckeystate", "wh_keyboard_ll", "setwindowshookex" },
        new[] { "PS_OBF", "frombase64string", "-encodedcommand", " -enc ", "invoke-expression", "iex(", "iex (", "downloadstring", "downloadfile", "net.webclient", "invoke-webrequest", "start-bitstransfer", "-windowstyle hidden", " -w hidden", "-nop -w" },
        new[] { "VBS_DROP", "msxml2.xmlhttp", "winhttp.winhttprequest", "adodb.stream", "wscript.shell", "shell.application", "certutil -decode", "bitsadmin /transfer" }
    };

    static readonly Regex Exts = new Regex(@"\.(exe|dll|scr|com|pif|cpl|vbs|vbe|js|jse|wsf|wsh|hta|bat|cmd|ps1|py|pyw)$", RegexOptions.IgnoreCase | RegexOptions.Compiled);
    static readonly Regex SkipDir = new Regex(@"\\(node_modules|\.git|winsxs|\$recycle\.bin|system volume information|windowsapps|installer\\\$patchcache\$|servicing|assembly\\nativeimages_|microsoft\.net\\assembly|steamapps\\shadercache|code cache|gpucache|cache_data|service worker|webcache|inetcache|crashpad|dawncache|grshadercache|shadercache)(\\|$)", RegexOptions.IgnoreCase | RegexOptions.Compiled);
    static readonly Regex JsNoise = new Regex(@"\\(user data|extensions|resources|app\.asar\.unpacked|programs|node_modules|dist|lib|static|site-packages)\\", RegexOptions.IgnoreCase | RegexOptions.Compiled);

    // ---------------- Aho-Corasick over lowercased bytes ----------------
    static List<int[]> go = new List<int[]>();
    static List<int> fail = new List<int>();
    static List<List<int>> outp = new List<List<int>>();
    static List<int> patRule = new List<int>();
    static List<string> patText = new List<string>();

    static int NewState() { go.Add(new int[256]); for (int i = 0; i < 256; i++) go[go.Count - 1][i] = -1; fail.Add(0); outp.Add(new List<int>()); return go.Count - 1; }

    static void Build()
    {
        NewState();
        for (int r = 0; r < Rules.Length; r++)
            for (int p = 1; p < Rules[r].Length; p++)
            {
                string pat = Rules[r][p].ToLowerInvariant();
                AddPattern(Encoding.ASCII.GetBytes(pat), r, pat);
                var u = new byte[pat.Length * 2];
                for (int i = 0; i < pat.Length; i++) { u[i * 2] = (byte)pat[i]; u[i * 2 + 1] = 0; }
                AddPattern(u, r, pat);
            }
        var q = new List<int>(); int qh = 0;
        for (int c = 0; c < 256; c++)
        {
            int s = go[0][c];
            if (s == -1) go[0][c] = 0; else { fail[s] = 0; q.Add(s); }
        }
        while (qh < q.Count)
        {
            int r = q[qh++];
            for (int c = 0; c < 256; c++)
            {
                int s = go[r][c];
                if (s == -1) { go[r][c] = go[fail[r]][c]; continue; }
                q.Add(s);
                fail[s] = go[fail[r]][c];
                outp[s].AddRange(outp[fail[s]]);
            }
        }
    }

    static void AddPattern(byte[] b, int rule, string text)
    {
        int s = 0;
        foreach (byte x in b) { if (go[s][x] == -1) { int n = NewState(); go[s][x] = n; } s = go[s][x]; }
        patRule.Add(rule); patText.Add(text);
        outp[s].Add(patRule.Count - 1);
    }

    static byte[] Lower = MakeLower();
    static byte[] MakeLower() { var t = new byte[256]; for (int i = 0; i < 256; i++) t[i] = (byte)((i >= 'A' && i <= 'Z') ? i + 32 : i); return t; }

    // returns rule -> set of matched pattern texts
    static Dictionary<int, Dictionary<string, bool>> Match(Stream fs)
    {
        var res = new Dictionary<int, Dictionary<string, bool>>();
        var buf = new byte[1 << 20];
        int s = 0, n;
        int[][] g = go.ToArray();
        while ((n = fs.Read(buf, 0, buf.Length)) > 0)
        {
            for (int i = 0; i < n; i++)
            {
                s = g[s][Lower[buf[i]]];
                var o = outp[s];
                if (o.Count == 0) continue;
                foreach (int pi in o)
                {
                    int r = patRule[pi];
                    Dictionary<string, bool> hs;
                    if (!res.TryGetValue(r, out hs)) { hs = new Dictionary<string, bool>(); res[r] = hs; }
                    hs[patText[pi]] = true;
                }
            }
        }
        return res;
    }

    // rootsFile lines: "<path>|<maxDepth>"   (depth -1 = a single file)
    static DateTime lastProgress = DateTime.Now;
    static void Progress(long files, long bytes)
    {
        if ((DateTime.Now - lastProgress).TotalSeconds < 20) return;
        lastProgress = DateTime.Now;
        try { Console.WriteLine("progress " + files + " files, " + (bytes / (1024 * 1024)) + " MB"); } catch { }
    }

    public static int Run(string rootsFile, string outFile, long maxBytes)
    {
        try { return RunInner(rootsFile, outFile, maxBytes); }
        catch (Exception ex)
        {
            string msg = "#ERROR\t" + ex.GetType().Name + ": " + ex.Message.Replace("\r", " ").Replace("\n", " ").Replace("\t", " ");
            try { File.AppendAllText(outFile, msg + "\r\n", new UTF8Encoding(false)); } catch { }
            try { Console.WriteLine(msg); } catch { }
            return 3;
        }
    }

    static int RunInner(string rootsFile, string outFile, long maxBytes)
    {
        Build();
        var outSb = new StringBuilder();
        var seen = new Dictionary<string, bool>(StringComparer.OrdinalIgnoreCase);
        long files = 0, bytes = 0, hitsCount = 0, errors = 0;
        DateTime t0 = DateTime.Now;
        var winDir = (Environment.GetEnvironmentVariable("SystemRoot") ?? @"C:\Windows").TrimEnd(new char[] { '\\' });
        foreach (string line in File.ReadAllLines(rootsFile))
        {
            int bar = line.LastIndexOf('|');
            if (bar <= 0) continue;
            string root = line.Substring(0, bar).Trim();
            int depth; if (!int.TryParse(line.Substring(bar + 1), out depth)) depth = 2;
            if (depth < 0) { ScanFile(root, 0, true, maxBytes, seen, outSb, ref files, ref bytes, ref hitsCount, ref errors); continue; }
            if (!Directory.Exists(root)) continue;
            bool rootIsSpecial = Regex.IsMatch(root, @"\\(temp|startup)$", RegexOptions.IgnoreCase);
            var stack = new List<KeyValuePair<string, int>>();
            stack.Add(new KeyValuePair<string, int>(root, 0));
            while (stack.Count > 0)
            {
                var cur = stack[stack.Count - 1]; stack.RemoveAt(stack.Count - 1);
                string[] entries;
                try { entries = Directory.GetFileSystemEntries(cur.Key); } catch { continue; }
                foreach (string e in entries)
                {
                  try {
                    FileAttributes a;
                    try { a = File.GetAttributes(e); } catch { continue; }
                    if ((a & FileAttributes.Directory) != 0)
                    {
                        if ((a & FileAttributes.ReparsePoint) != 0) continue;
                        if (cur.Value >= depth) continue;
                        if (SkipDir.IsMatch(e + "\\")) continue;
                        // never walk into the Windows folder from a drive root (its Temp/Tasks are added as own roots)
                        if (string.Equals(e.TrimEnd(new char[] { '\\' }), winDir, StringComparison.OrdinalIgnoreCase)) continue;
                        stack.Add(new KeyValuePair<string, int>(e, cur.Value + 1));
                        continue;
                    }
                    if (!Exts.IsMatch(e)) continue;
                    string low = e.ToLowerInvariant();
                    if ((low.EndsWith(".js") || low.EndsWith(".py")) && !rootIsSpecial && (cur.Value > 2 || JsNoise.IsMatch(e))) continue;
                    ScanFile(e, cur.Value, false, maxBytes, seen, outSb, ref files, ref bytes, ref hitsCount, ref errors);
                    Progress(files, bytes);
                  } catch { errors++; }
                }
            }
        }
        outSb.Insert(0, "#SUMMARY\t" + files + "\t" + bytes + "\t" + hitsCount + "\t" + errors + "\t" + (int)(DateTime.Now - t0).TotalSeconds + "\r\n");
        File.WriteAllText(outFile, outSb.ToString(), new UTF8Encoding(false));
        return 0;
    }

    static void ScanFile(string path, int depth, bool explicitFile, long maxBytes, Dictionary<string, bool> seen, StringBuilder outSb, ref long files, ref long bytes, ref long hitsCount, ref long errors)
    {
        if (seen.ContainsKey(path)) return; seen[path] = true;
        try
        {
            var fi = new FileInfo(path);
            if (!fi.Exists) return;
            if (fi.Length == 0 || fi.Length > maxBytes) return;
            files++; bytes += fi.Length;
            Dictionary<int, Dictionary<string, bool>> m;
            using (var fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete, 1 << 16, FileOptions.SequentialScan))
                m = Match(fs);
            if (m.Count == 0) return;
            hitsCount++;
            var parts = new List<string>(); var samples = new List<string>();
            foreach (var kv in m)
            {
                parts.Add(Rules[kv.Key][0] + ":" + kv.Value.Count);
                int k = 0; foreach (string t in kv.Value.Keys) { if (k++ >= 3) break; samples.Add(Rules[kv.Key][0] + "=" + t.Replace("\t", " ")); }
            }
            outSb.Append(path).Append('\t').Append(string.Join(",", parts.ToArray())).Append('\t')
                 .Append(string.Join(" | ", samples.ToArray())).Append('\t').Append(fi.Length).Append('\t')
                 .Append(Sha256(path)).Append('\t').Append(fi.CreationTime.ToString("yyyy-MM-dd")).Append('\t')
                 .Append(((fi.Attributes & FileAttributes.Hidden) != 0) ? "H" : "").Append("\r\n");
        }
        catch { errors++; }
    }

    static string Sha256(string path)
    {
        try
        {
            using (var fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete))
            using (var h = SHA256.Create())
            {
                var sb = new StringBuilder();
                foreach (byte x in h.ComputeHash(fs)) sb.Append(x.ToString("X2"));
                return sb.ToString();
            }
        }
        catch { return ""; }
    }
}
