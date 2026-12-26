using System;
using System.IO;
using System.IO.Compression;
using System.Security.Cryptography;
using System.Web.Script.Serialization;

// Run in an isolated directory. Never call the production network or shortcut paths.
internal static class SetupTests
{
    static void Check(bool ok)
    {
        if (!ok) throw new Exception("Installer invariant failed.");
    }

    static void Reject(Action test)
    {
        try { test(); }
        catch (InvalidDataException) { return; }
        throw new Exception("Accepted malformed update.");
    }

    static int Main(string[] args)
    {
        string root = args[0], version = Setup.VersionText;
        string tag = "v" + version;
        string name = Path.GetFileName(args[1]);
        byte[] data = File.ReadAllBytes(args[1]);
        string hash;
        using (var sha = SHA256.Create())
            hash = BitConverter.ToString(sha.ComputeHash(data)).Replace("-", "").ToLowerInvariant();
        var asset = new Setup.Asset {
            name = name, size = data.Length, state = "uploaded", digest = "sha256:" + hash,
            browser_download_url = "https://github.com/" + Setup.Repo + "/releases/download/" + tag + "/" + name
        };
        var r = new Setup.Release { tag_name = tag, draft = false, prerelease = false,
                                    assets = new[] { asset } };
        var serializer = new JavaScriptSerializer();
        r = serializer.Deserialize<Setup.Release>(serializer.Serialize(r));
        var old = new Version(0, 0, 0);
        Check(Setup.Select(r, old) != null);
        Check(Setup.Select(r, Setup.Parse(version)) == null);
        Check(Setup.Select(r, new Version(65535, 0, 0)) == null);
        r.draft = true;
        Check(Setup.Select(r, old) == null);
        r.draft = false;
        r.prerelease = true;
        Check(Setup.Select(r, old) == null);
        r.prerelease = false;
        r.assets[0].browser_download_url += "?other";
        Reject(delegate { Setup.Select(r, old); });
        Reject(delegate { Setup.Parse("0.2.3-beta"); });
        Reject(delegate { Setup.Parse("0.02.3"); });
        Reject(delegate { Setup.Parse("80000.2.3"); });
        Setup.Verify(data, asset);
        data[0] ^= 1;
        Reject(delegate { Setup.Verify(data, asset); });
        data[0] ^= 1;

        foreach (string file in new[] { "../bad", "/bad", "c:/bad", "A:bad", "CON", @"foo\..\bad" }) {
            using (var stream = new MemoryStream()) {
                using (var zip = new ZipArchive(stream, ZipArchiveMode.Create, true)) zip.CreateEntry(file);
                stream.Position = 0;
                Reject(delegate { Setup.Extract(stream, root, version); });
            }
        }
        Directory.CreateDirectory(root);
        string stage = Path.Combine(root, "stage");
        using (var stream = new MemoryStream(data)) Setup.Extract(stream, stage, version);
        Setup.Activate(root, stage, version, () => false);
        string marker = Path.Combine(root, "app", "installed.version");
        Check(File.ReadAllText(marker) == version);
        File.WriteAllText(marker, "0.0.0");
        using (var stream = new MemoryStream(data)) Setup.Extract(stream, stage, version);
        bool blocked = false;
        try { Setup.Activate(root, stage, version, () => true); }
        catch (IOException) { blocked = true; }
        Check(blocked && File.ReadAllText(marker) == "0.0.0");
        Setup.Activate(root, stage, version, () => false);
        Check(File.ReadAllText(marker) == version);
        Check(Directory.GetDirectories(root, "previous-*").Length == 1);
        // A file held inside the staging directory prevents its rename on Windows.
        using (var stream = new MemoryStream(data)) Setup.Extract(stream, stage, version);
        bool interrupted = false;
        using (var handle = File.OpenRead(Path.Combine(stage, "LICENSE"))) {
            try { Setup.Activate(root, stage, version, () => false); }
            catch (IOException) { interrupted = true; }
        }
        Check(interrupted && File.ReadAllText(marker) == version);
        Check(Directory.GetDirectories(root, "previous-*").Length == 1);
        Check(File.Exists(Path.Combine(root, "Update-" + version + ".exe")));
        Reject(delegate { Setup.Activate(root, stage, "0.0.0", () => false); });
        Console.WriteLine("Installer, update, downgrade, archive and digest checks passed.");
        return 0;
    }
}
