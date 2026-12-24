// Solace Scanner - fast read-only scan of Java .jar files (Minecraft mods, clients).
// Looks for text that token stealers and loaders use. Reads files only; changes nothing.
using System;
using System.Collections.Generic;
using System.IO;
using System.IO.Compression;
using System.Security.Cryptography;
using System.Text;

static class JarScanner
{
    // id -> patterns (matched case-insensitive in class/resource bytes)
    static readonly string[][] Rules = new string[][] {
        new[] { "WEBHOOK", "discord.com/api/webhooks", "discordapp.com/api/webhooks", "canary.discord.com/api/webhooks", "ptb.discord.com/api/webhooks" },
        new[] { "TELEGRAM", "api.telegram.org/bot" },
        new[] { "TOKEN_PATH", "local storage\\leveldb", "local storage/leveldb", "discord\\local storage", "discordcanary\\local", "lightcord\\local" },
        new[] { "BROWSER_CREDS", "\\login data", "/login data", "encrypted_key", "\\network\\cookies", "/network/cookies", "\\local state", "/local state" },
        new[] { "ACCOUNT_FILES", "launcher_accounts.json", "launcher_accounts_microsoft_store.json", "microsoft_accounts.json", "lunarclient/settings/game/accounts.json", ".lunarclient\\settings\\game\\accounts.json", "tlauncherprofiles.json", "feather/accounts.json", "essential/microsoft_accounts" },
        new[] { "SESSION_TOKEN", "func_148254_d", "field_148258_c", "getaccesstoken", "getsessiontoken" },
        new[] { "IP_LOOKUP", "api.ipify.org", "ip-api.com", "checkip.amazonaws.com", "ipinfo.io", "icanhazip.com", "ifconfig.me" },
        new[] { "EXFIL_HOST", "pastebin.com/raw", "gofile.io", "transfer.sh", "anonfiles", "file.io/", "ngrok.io", "catbox.moe", "api.gofile" },
        new[] { "EXEC", "java/lang/processbuilder", "powershell", "cmd.exe", "schtasks", "reg add", "wscript" },
        new[] { "STARTUP_PATH", "start menu\\programs\\startup", "start menu/programs/startup", "currentversion\\run" },
        new[] { "FRACTUREISER", "85.217.144.130", "107.189.3.101", "libwebgl64", "files-8ie.pages.dev" }
    };

    static Encoding Latin1 = Encoding.GetEncoding(28591);

    public static int Run(string listFile, string outFile)
    {
        var sb = new StringBuilder();
        foreach (string raw in File.ReadAllLines(listFile))
        {
            string path = raw.Trim();
            if (path.Length == 0) continue;
            var hits = new SortedDictionary<string, string>();
            string err = "";
            long entries = 0;
            try
            {
                using (var fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete))
                    ScanZip(fs, "", hits, 0, ref entries);
            }
            catch (Exception ex) { err = ex.GetType().Name + ": " + ex.Message.Replace("\t", " ").Replace("\r", " ").Replace("\n", " "); }
            string sha = "";
            if (hits.Count > 0) { try { sha = Sha256(path); } catch { } }
            var ids = new List<string>(); var where = new List<string>();
            foreach (var kv in hits) { ids.Add(kv.Key); where.Add(kv.Key + "=" + kv.Value); }
            sb.Append(path).Append('\t').Append(string.Join(",", ids.ToArray())).Append('\t')
              .Append(string.Join(" | ", where.ToArray())).Append('\t').Append(sha).Append('\t')
              .Append(entries).Append('\t').Append(err).Append("\r\n");
        }
        File.WriteAllText(outFile, sb.ToString(), new UTF8Encoding(false));
        return 0;
    }

    static void ScanZip(Stream s, string prefix, SortedDictionary<string, string> hits, int depth, ref long entries)
    {
        using (var zip = new ZipArchive(s, ZipArchiveMode.Read, true))
        {
            foreach (var e in zip.Entries)
            {
                if (e.FullName.EndsWith("/")) continue;
                entries++;
                if (e.Length <= 0 || e.Length > 16 * 1024 * 1024) continue;
                string name = e.FullName;
                string lower = name.ToLowerInvariant();
                bool nested = lower.EndsWith(".jar") || lower.EndsWith(".zip");
                if (!nested && !(lower.EndsWith(".class") || lower.EndsWith(".json") || lower.EndsWith(".txt") || lower.EndsWith(".bin") || lower.EndsWith(".dat") || lower.EndsWith(".js") || lower.EndsWith(".ps1") || lower.EndsWith(".bat") || lower.EndsWith(".vbs") || lower.EndsWith(".exe") || lower.EndsWith(".dll") || lower.IndexOf('.') < 0 || lower.EndsWith(".properties"))) continue;
                byte[] data;
                try
                {
                    using (var es = e.Open())
                    using (var ms = new MemoryStream((int)e.Length)) { es.CopyTo(ms); data = ms.ToArray(); }
                }
                catch { continue; }
                if (nested)
                {
                    if (depth < 2) { try { using (var ms2 = new MemoryStream(data)) ScanZip(ms2, prefix + name + "!/", hits, depth + 1, ref entries); } catch { } }
                    continue;
                }
                // skip well-known libraries (JNA, LWJGL, OSHI...) - they mention Windows crypto/cmd for normal reasons
                if (IsLibrary(lower)) continue;
                if (lower.Contains("public-suffix") || lower.Contains("publicsuffix") || lower.Contains("effective_tld")) continue;
                bool binary = lower.EndsWith(".exe") || lower.EndsWith(".dll") || lower.EndsWith(".bin") || lower.EndsWith(".dat");
                string text = Latin1.GetString(data);
                foreach (var rule in Rules)
                {
                    if (hits.ContainsKey(rule[0])) continue;
                    if (binary && rule[0] != "WEBHOOK" && rule[0] != "TELEGRAM" && rule[0] != "FRACTUREISER" && rule[0] != "TOKEN_PATH") continue;
                    if ((rule[0] == "ACCOUNT_FILES" || rule[0] == "SESSION_TOKEN") && IsAccountTool(lower)) continue;
                    for (int i = 1; i < rule.Length; i++)
                    {
                        if (text.IndexOf(rule[i], StringComparison.OrdinalIgnoreCase) >= 0) { hits[rule[0]] = prefix + name; break; }
                    }
                }
            }
        }
    }

    static readonly string[] Libs = { "com/sun/jna/", "org/lwjgl/", "windows/x64/org/lwjgl/", "windows/x86/org/lwjgl/", "windows/arm64/org/lwjgl/", "oshi/", "net/java/", "org/apache/", "com/google/", "io/netty/", "kotlin/", "org/slf4j/", "org/jetbrains/", "it/unimi/", "com/fasterxml/", "org/bouncycastle/", "org/json/", "okhttp3/", "okio/", "org/kohsuke/", "com/twelvemonkeys/", "org/bytedeco/" };
    static bool IsLibrary(string entry) { foreach (var l in Libs) if (entry.StartsWith(l)) return true; return false; }
    // legit mods that manage Minecraft accounts themselves
    static readonly string[] AccountTools = { "gg/essential/", "me/axieum/", "ru/vidtu/ias/", "the_fireplace/ias/", "com/feather/", "net/lunarclient/" };
    static bool IsAccountTool(string entry) { foreach (var l in AccountTools) if (entry.StartsWith(l) || entry.Contains("!/" + l)) return true; return false; }

    static string Sha256(string path)
    {
        using (var fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete))
        using (var h = SHA256.Create())
        {
            byte[] b = h.ComputeHash(fs);
            var sb = new StringBuilder();
            foreach (byte x in b) sb.Append(x.ToString("X2"));
            return sb.ToString();
        }
    }
}
