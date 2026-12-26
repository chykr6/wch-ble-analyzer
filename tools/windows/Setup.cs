// Build the offline installer and per-version background updater with the inbox .NET compiler.
using System;
using System.Diagnostics;
using System.Globalization;
using System.IO;
using System.IO.Compression;
using System.Net;
using System.Reflection;
using System.Security.Cryptography;
using System.Text.RegularExpressions;
using System.Threading;
using System.Web.Script.Serialization;
using System.Windows.Forms;

[assembly: AssemblyProduct("WCH BLE Analyzer")]
[assembly: AssemblyTitle("WCH BLE Analyzer Setup")]
[assembly: System.Runtime.Versioning.TargetFramework(".NETFramework,Version=v4.8")]

internal static class Setup
{
    internal const string Product = "WCH BLE Analyzer";
    internal const string Repo = "chykr6/wch-ble-analyzer";
    const int MaxZip = 128 * 1024 * 1024;
    internal static readonly string VersionText = Assembly.GetExecutingAssembly().GetName().Version.ToString(3);
    internal static readonly string Root = Path.Combine(Environment.GetFolderPath(
        Environment.SpecialFolder.LocalApplicationData), "Programs", Product);

    public class Asset
    {
        public string name { get; set; }
        public string state { get; set; }
        public string digest { get; set; }
        public string browser_download_url { get; set; }
        public long size { get; set; }
    }

    public class Release
    {
        public string tag_name { get; set; }
        public bool? draft { get; set; }
        public bool? prerelease { get; set; }
        public Asset[] assets { get; set; }
    }

    internal static Version Parse(string value)
    {
        if (value == null || !Regex.IsMatch(value, @"\A(0|[1-9][0-9]{0,4})(\.(0|[1-9][0-9]{0,4})){2}\z",
            RegexOptions.None))
            throw new InvalidDataException("Expected a stable version.");
        Version v = new Version(value);
        if (v.Major > 65534 || v.Minor > 65534 || v.Build > 65534)
            throw new InvalidDataException("Version out of range.");
        return v;
    }

    internal static Asset Select(Release r, Version current)
    {
        if (r == null || r.draft != false || r.prerelease != false || r.tag_name == null ||
            !r.tag_name.StartsWith("v", StringComparison.Ordinal)) return null;
        Version next = Parse(r.tag_name.Substring(1));
        if (next <= current) return null;
        string name = "WCH-BLE-Analyzer-" + r.tag_name + "-windows-x64.zip";
        string expected = "https://github.com/" + Repo + "/releases/download/" + r.tag_name + "/" + name;
        Asset found = null;
        foreach (Asset a in r.assets) {
            if (a.name != name) continue;
            if (found != null || a.state != "uploaded" || a.browser_download_url != expected ||
                a.size < 1 || a.size > MaxZip ||
                !Regex.IsMatch(a.digest ?? "", @"\Asha256:[0-9a-f]{64}\z"))
                throw new InvalidDataException("Invalid GitHub release asset.");
            found = a;
        }
        if (found == null) throw new InvalidDataException("Missing Windows package.");
        return found;
    }

    static byte[] Get(string url, int limit)
    {
        Uri uri = new Uri(url);
        for (int hop = 0; hop < 4; ++hop) {
            if (uri.Scheme != "https" || !uri.IsDefaultPort || uri.UserInfo != "" ||
                !(uri.Host == "api.github.com" || uri.Host == "github.com" ||
                  uri.Host == "release-assets.githubusercontent.com" || uri.Host == "objects.githubusercontent.com"))
                throw new InvalidDataException("Unexpected download location.");
            HttpWebRequest req = (HttpWebRequest)WebRequest.Create(uri);
            req.UserAgent = "wch-ble-analyzer/" + VersionText;
            req.AllowAutoRedirect = false;
            req.Timeout = req.ReadWriteTimeout = 30000;
            using (HttpWebResponse res = (HttpWebResponse)req.GetResponse()) {
                if ((int)res.StatusCode >= 300 && (int)res.StatusCode < 400) {
                    uri = new Uri(uri, res.Headers["Location"]);
                    continue;
                }
                if (res.StatusCode != HttpStatusCode.OK || res.ContentLength > limit)
                    throw new InvalidDataException("Unexpected download response.");
                using (Stream input = res.GetResponseStream())
                using (MemoryStream output = new MemoryStream()) {
                    byte[] buf = new byte[65536];
                    int n;
                    while ((n = input.Read(buf, 0, buf.Length)) != 0) {
                        if (output.Length + n > limit) throw new InvalidDataException("Oversized response.");
                        output.Write(buf, 0, n);
                    }
                    return output.ToArray();
                }
            }
        }
        throw new InvalidDataException("Too many redirects.");
    }

    internal static void Verify(byte[] data, Asset asset)
    {
        using (SHA256 sha = SHA256.Create()) {
            string digest = BitConverter.ToString(sha.ComputeHash(data)).Replace("-", "").ToLowerInvariant();
            if (data.LongLength != asset.size || "sha256:" + digest != asset.digest)
                throw new InvalidDataException("Package size or SHA-256 mismatch.");
        }
    }

    internal static void Extract(Stream input, string dir, string version)
    {
        long remaining = 512L * 1024 * 1024;
        using (ZipArchive zip = new ZipArchive(input, ZipArchiveMode.Read)) {
            if (zip.Entries.Count > 256) throw new InvalidDataException("Too many package entries.");
            foreach (ZipArchiveEntry entry in zip.Entries) {
                string name = entry.FullName;
                if (!Regex.IsMatch(name, @"\A([a-zA-Z0-9_-][a-zA-Z0-9_.-]*/)*[a-zA-Z0-9_-][a-zA-Z0-9_.-]*\z")
                    || Regex.IsMatch(name, @"(?i)(^|/)(con|nul|prn|aux|lpt[1-9]|com[1-9])(\.|/|$)|\.(\/|$)")
                    || name.Length > 150 || entry.Length > remaining)
                    throw new InvalidDataException("Unexpected archive entry.");
                string path = Path.Combine(dir, name);
                Directory.CreateDirectory(Path.GetDirectoryName(path));
                using (FileStream target = new FileStream(path, FileMode.CreateNew, FileAccess.Write))
                using (Stream source = entry.Open()) {
                    byte[] buf = new byte[65536];
                    int n;
                    while ((n = source.Read(buf, 0, buf.Length)) != 0) {
                        remaining -= n;
                        if (remaining < 0) throw new InvalidDataException("Oversized package.");
                        target.Write(buf, 0, n);
                    }
                    if (target.Length != entry.Length) throw new InvalidDataException("Truncated package entry.");
                }
            }
        }
        foreach (string exe in new[] { "wch-ble.exe", "wch-ble-gui.exe", "Update.exe" }) {
            FileVersionInfo info = FileVersionInfo.GetVersionInfo(Path.Combine(dir, exe));
            if (info.ProductName != Product || Parse(info.ProductVersion) != Parse(version))
                throw new InvalidDataException("Unexpected product or version.");
        }
        foreach (string file in new[] { "LICENSE", "notices/RELINK.md", "notices/LICENSES.txt", "notices/LGPL-2.1.txt" })
            if (!File.Exists(Path.Combine(dir, file))) throw new InvalidDataException("Missing notices.");
        using (StreamWriter marker = new StreamWriter(new FileStream(Path.Combine(dir, "installed.version"),
                FileMode.CreateNew, FileAccess.Write))) marker.Write(version);
    }

    static bool Busy()
    {
        foreach (string name in new[] { "wch-ble", "wch-ble-gui" }) {
            Process[] clients = Process.GetProcessesByName(name);
            foreach (Process p in clients) p.Dispose();
            if (clients.Length > 0) return true;
        }
        return false;
    }

    internal static void Activate(string root, string stage, string version, Func<bool> busy)
    {
        string app = Path.Combine(root, "app");
        string helper = Path.Combine(root, "Update-" + version + ".exe");
        string previous = Path.Combine(root, "previous-" + Guid.NewGuid().ToString("N"));
        bool replacing = Directory.Exists(app);
        if (replacing) {
            string current = File.ReadAllText(Path.Combine(app, "installed.version"));
            if (Parse(current) > Parse(version)) throw new InvalidDataException("Downgrade blocked.");
        }
        if (busy()) throw new IOException("Close WCH BLE Analyzer, CLI and MCP first.");
        string source = Path.Combine(stage, "Update.exe");
        if (!File.Exists(helper)) File.Copy(source, helper);
        else if (!System.Linq.Enumerable.SequenceEqual(File.ReadAllBytes(helper), File.ReadAllBytes(source))) {
            // A manual repair can have a different compiler timestamp for the same version.
            FileVersionInfo old = FileVersionInfo.GetVersionInfo(helper);
            if (!replacing || old.ProductName != Product || old.ProductVersion != version)
                throw new IOException("An incompatible updater already exists.");
            string repair = Path.Combine(stage, "helper.tmp");
            File.Copy(source, repair);
            File.Replace(repair, helper, previous + ".exe");
        }
        if (replacing) Directory.Move(app, previous);
        try { Directory.Move(stage, app); }
        catch {
            if (replacing) Directory.Move(previous, app);
            throw;
        }
    }

    static void Install(Stream input, string version, bool background)
    {
        string stage = Path.Combine(Root, "stage-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(stage);
        try {
            Extract(input, stage, version);
            if (background) {
                for (int i = 0; i < 4320 && Busy(); ++i) Thread.Sleep(5000);
                if (File.Exists(Path.Combine(Root, "updates.disabled"))) throw new OperationCanceledException();
            }
            Activate(Root, stage, version, Busy);
        } finally {
            if (Directory.Exists(stage)) Directory.Delete(stage, true);
        }
    }

    static void Update()
    {
        if (Environment.GetEnvironmentVariable("WCH_BLE_NO_UPDATE") != null ||
            File.Exists(Path.Combine(Root, "updates.disabled")) ||
            File.ReadAllText(Path.Combine(Root, "app", "installed.version")) != VersionText) return;
        string stamp = Path.Combine(Root, "last-check");
        TimeSpan age = DateTime.UtcNow - File.GetLastWriteTimeUtc(stamp);
        if (age >= TimeSpan.Zero && age < TimeSpan.FromDays(1)) return;
        File.WriteAllText(stamp, "checking");
        ServicePointManager.SecurityProtocol = SecurityProtocolType.SystemDefault;
        byte[] json = Get("https://api.github.com/repos/" + Repo + "/releases/latest", 1024 * 1024);
        Release release = new JavaScriptSerializer().Deserialize<Release>(System.Text.Encoding.UTF8.GetString(json));
        Asset asset = Select(release, Parse(VersionText));
        if (asset != null) {
            byte[] data = Get(asset.browser_download_url, (int)asset.size);
            Verify(data, asset);
            using (MemoryStream zip = new MemoryStream(data)) Install(zip, release.tag_name.Substring(1), true);
        }
        File.WriteAllText(stamp, asset == null ? "current" : "installed " + release.tag_name);
    }

    static void Shortcut()
    {
        string path = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Programs), Product + ".lnk");
        dynamic shell = Activator.CreateInstance(Type.GetTypeFromProgID("WScript.Shell"));
        dynamic link = shell.CreateShortcut(path);
        link.WorkingDirectory = Path.Combine(Root, "app");
        link.TargetPath = Path.Combine(Root, "app", "wch-ble-gui.exe");
        link.IconLocation = link.TargetPath + ",0";
        link.Save();
    }

    [STAThread]
    static int Main(string[] args)
    {
        bool background = args.Length == 1 && args[0] == "--background";
        bool quiet = args.Length == 1 && args[0] == "--quiet";
        if (args.Length > 0 && !background && !quiet) return 2;
        bool zh = CultureInfo.CurrentUICulture.TwoLetterISOLanguageName == "zh";
        try {
            if (!background && Assembly.GetExecutingAssembly().GetManifestResourceInfo("package.zip") == null)
                return 2;
            if (!background && !quiet && MessageBox.Show((zh ? "安装到下列目录并每天在启动时自动检查 GitHub 更新？" :
                    "Install here and check GitHub for updates daily on launch?") + "\n\n" + Root,
                    Product + " " + VersionText, MessageBoxButtons.OKCancel) != DialogResult.OK) return 0;
            Directory.CreateDirectory(Root);
            using (FileStream guard = File.Open(Path.Combine(Root, "install.lock"), FileMode.OpenOrCreate,
                    FileAccess.ReadWrite, FileShare.None)) {
                if (background) {
                    try { Update(); }
                    catch (Exception e) {
                        File.WriteAllText(Path.Combine(Root, "last-check"), "deferred " + e.GetType().Name);
                        return 1;
                    }
                    return 0;
                }
                using (Stream zip = Assembly.GetExecutingAssembly().GetManifestResourceStream("package.zip")) {
                    Install(zip, VersionText, false);
                    try { Shortcut(); }
                    catch (Exception) {
                        if (!quiet) MessageBox.Show((zh ? "安装完成，未能创建快捷方式。请打开" :
                            "Installed without a shortcut. Open") + "\n\n" +
                            Path.Combine(Root, "app", "wch-ble-gui.exe"), Product);
                        return 3;
                    }
                }
                if (!quiet) MessageBox.Show(zh ? "安装完成。请从开始菜单打开。" :
                    "Installed. Open WCH BLE Analyzer from Start.", Product);
                return 0;
            }
        } catch (Exception e) {
            if (!quiet && !background) MessageBox.Show((zh ? "安装出错。请关闭应用和命令行后重试。" :
                "Installation failed. Close app and CLI sessions and retry.") + "\n\n" + e.Message,
                Product, MessageBoxButtons.OK, MessageBoxIcon.Error);
            return 1;
        }
    }
}
