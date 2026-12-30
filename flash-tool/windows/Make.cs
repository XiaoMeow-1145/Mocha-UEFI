// Makes the system package out of a Windows image that the user has. The same work as app/maker.py does on Linux; the pages are in Window.cs.
// 制作\additions.json says piece by piece what is copied out of the user's files and what out of 制作\ours.bin.gz, which has only our own things.
using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.Diagnostics;
using System.Globalization;
using System.IO;
using System.IO.Compression;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using System.Web.Script.Serialization;
using System.Xml;

namespace Mocha
{
    static class Make
    {
        public static readonly string[] Steps = { "检查你的 Windows 映像", "取出要用的几个文件", "拼出系统文件", "核对映像里的文件齐不齐", "复制映像" };
        const string Wanted = "Windows 10 的 ARM32 版，版本号 10.0.15035，企业版，英文（en-US）", FirmwareAt = "system/etc/firmware/";
        const int Block = 4 << 20;

        public class Image { public uint Index; public string Name, Arch, Edition, Language, Version; }

        static void Need(bool ok, string why) { Flash.Need(ok, why); }
        static void Check() { Need(!Flash.Stopped, "已经停止"); }
        static string Hex(byte[] d) { return BitConverter.ToString(d).Replace("-", "").ToLowerInvariant(); }
        static string HashOf(byte[] d) { using (var h = SHA256.Create()) return Hex(h.ComputeHash(d)); }

        public static bool Possible(string folder) { return File.Exists(Path.Combine(folder, @"制作\additions.json")); }

        // ---- the image of the user ----------------------------------------------------------------------
        static byte[] Header(Stream f)
        {
            var head = new byte[208];
            f.Position = 0;
            int n = 0, k;
            while (n < head.Length && (k = f.Read(head, n, head.Length - n)) > 0) n += k;
            Need(n == 208 && Encoding.ASCII.GetString(head, 0, 8) == "MSWIM\0\0\0", "这不是 Windows 映像文件。要选的是 sources 文件夹里的 install.wim");
            Need(BitConverter.ToUInt32(head, 12) != 0xE00, "这是 install.esd，压缩方式不一样。请先把它转换成 install.wim");
            Need(BitConverter.ToUInt16(head, 40) == 1 && BitConverter.ToUInt16(head, 42) == 1, "这个映像被分成了几个文件（.swm），请先合并成一个 install.wim");
            return head;
        }

        static byte[] Piece(Stream f, int at)
        {
            var head = Header(f);
            long size = BitConverter.ToInt64(head, at) & (1L << 56) - 1, where = BitConverter.ToInt64(head, at + 8);
            Need(size >= 0 && size < 1 << 28 && where >= 208 && where + size <= f.Length, "映像文件不完整，可能没有下载完或者没有复制完");
            var data = new byte[size];
            f.Position = where;
            for (int n = 0, k; n < data.Length; n += k) Need((k = f.Read(data, n, data.Length - n)) > 0, "映像文件不完整，可能没有下载完或者没有复制完");
            return data;
        }

        static string Say(XmlNode i, string path) { var n = i.SelectSingleNode(path); return n == null ? "" : n.InnerText.Trim(); }
        static string Number(XmlNode i, string path) { string s = Say(i, path); return s == "" ? "0" : s; }

        public static List<Image> Images(string file)
        {
            var x = new XmlDocument { XmlResolver = null };
            using (var f = new FileStream(file, FileMode.Open, FileAccess.Read, FileShare.Read))
                try { x.LoadXml(Encoding.Unicode.GetString(Piece(f, 72)).TrimStart('\uFEFF')); } catch (XmlException) { throw new Stop("映像文件坏了：里面的说明读不出来"); }
            var all = new List<Image>();
            foreach (XmlNode i in x.DocumentElement.SelectNodes("IMAGE"))
                all.Add(new Image { Index = uint.Parse(i.Attributes["INDEX"].Value, CultureInfo.InvariantCulture), Name = Say(i, "NAME"), Arch = Say(i, "WINDOWS/ARCH"), Edition = Say(i, "WINDOWS/EDITIONID"),
                                    Language = Say(i, "WINDOWS/LANGUAGES/DEFAULT"),
                                    Version = Number(i, "WINDOWS/VERSION/MAJOR") + "." + Number(i, "WINDOWS/VERSION/MINOR") + "." + Number(i, "WINDOWS/VERSION/BUILD") + "." + Number(i, "WINDOWS/VERSION/SPBUILD") });
            return all;
        }

        /// <summary>The image that fits, or in words why none does.</summary>
        public static Image Choose(List<Image> found, Dictionary<string, object> want)
        {
            foreach (var i in found)
                if (i.Arch == (string)want["arch"] && i.Version == (string)want["version"] && i.Edition == (string)want["edition"] && i.Language == (string)want["language"]) return i;
            Need(found.Count > 0, "这个映像文件里没有 Windows");
            var parts = new List<string>();
            foreach (var i in found)
                if (parts.Count < 4)
                    parts.Add((i.Name == "" ? "没有名字" : i.Name) + "：版本 " + i.Version + "，" + (i.Arch == "0" ? "32 位电脑版（x86）" : i.Arch == "5" ? "ARM32" : i.Arch == "9" ? "64 位电脑版（x64）" : i.Arch == "12" ? "ARM64" : "不认识的处理器")
                              + "，" + (i.Edition == "" ? "版本类型不明" : i.Edition) + "，" + (i.Language == "" ? "语言不明" : i.Language));
            throw new Stop("这个映像不能用。\n要的是：" + Wanted + "。\n你选的是：" + string.Join("；", parts.ToArray()) + "。");
        }

        /// <summary>The SHA-1 of everything that is in the WIM.</summary>
        static void Contents(string file, HashSet<string> have)
        {
            byte[] d;
            using (var f = new FileStream(file, FileMode.Open, FileAccess.Read, FileShare.Read)) d = Piece(f, 48);
            Need(d.Length % 50 == 0, "映像文件不完整，可能没有下载完或者没有复制完");
            var one = new byte[20];
            for (int i = 0; i < d.Length; i += 50) { Buffer.BlockCopy(d, i + 30, one, 0, 20); have.Add(Hex(one)); }
        }

        // ---- pieces -------------------------------------------------------------------------------------
        static Dictionary<string, object> Plan(string folder)
        {
            try
            {
                var p = (Dictionary<string, object>)new JavaScriptSerializer { MaxJsonLength = int.MaxValue }.DeserializeObject(File.ReadAllText(Path.Combine(folder, @"制作\additions.json"), Encoding.UTF8));
                Need(Convert.ToInt32(p["format"]) == 3 && File.Exists(Path.Combine(folder, "制作", (string)Flash.Sub(p, "ours")["file"])), "");
                return p;
            }
            catch (Exception e)
            {
                if (e is OutOfMemoryException) throw;
                throw new Stop("工具不完整：“制作”文件夹里少了东西。请重新解压整个工具");
            }
        }

        /// <summary>A file out of pieces [source, offset, length]; source "0" is zeros. It is what it must be, or there is an error.</summary>
        static void Join(Dictionary<string, object> want, Dictionary<string, Stream> files, string target, Action<double> progress)
        {
            long total = Convert.ToInt64(want["bytes"]), done = 0;
            byte[] block = new byte[Block], zeros = new byte[Block];
            using (var h = SHA256.Create())
            using (var to = new FileStream(target, FileMode.CreateNew, FileAccess.Write, FileShare.None, 1 << 16))
            {
                foreach (object[] p in (object[])want["pieces"])
                {
                    string source = (string)p[0];
                    long n = Convert.ToInt64(p[2]);
                    Stream f = source == "0" ? null : files[source];
                    if (f != null) f.Position = Convert.ToInt64(p[1]);
                    while (n > 0)
                    {
                        Check();
                        int k = (int)Math.Min(n, Block);
                        byte[] d = zeros;
                        if (f != null) { d = block; k = f.Read(d, 0, k); }
                        Need(k > 0, "制作文件夹里的文件不完整，请重新解压整个工具");
                        h.TransformBlock(d, 0, k, null, 0);
                        to.Write(d, 0, k);
                        n -= k;
                        done += k;
                        progress((double)done / total);
                    }
                }
                h.TransformFinalBlock(block, 0, 0);
                Need(done == total && Hex(h.Hash) == (string)want["sha256"], "拼出来的 " + Path.GetFileName(target) + " 不对。请重新解压整个工具再试");
            }
        }

        /// <summary>The two files of the WLAN chip: fw_bcmdhd.bin with nvram.txt beside it, or Xiaomi's package (ZIP).</summary>
        public static Dictionary<string, byte[]> Firmware(string where, Dictionary<string, object> want)
        {
            var all = new Dictionary<string, byte[]>();
            foreach (var x in want)
            {
                byte[] d = null;
                long size = Convert.ToInt64(((Dictionary<string, object>)x.Value)["bytes"]);
                try
                {
                    if (where.EndsWith(".zip", StringComparison.OrdinalIgnoreCase))
                        using (var z = ZipFile.OpenRead(where))
                        {
                            var e = z.GetEntry(FirmwareAt + x.Key);
                            if (e != null && e.Length != size) d = new byte[0];
                            else if (e != null)
                                using (var from = e.Open())
                                using (var to = new MemoryStream()) { from.CopyTo(to); d = to.ToArray(); }
                        }
                    else
                    {
                        var f = new FileInfo(Path.Combine(Path.GetDirectoryName(where), x.Key));
                        if (f.Exists) d = f.Length == size ? File.ReadAllBytes(f.FullName) : new byte[0];
                    }
                }
                catch (IOException) { }
                catch (InvalidDataException) { }
                catch (UnauthorizedAccessException) { }
                Need(d != null, "没有找到无线固件 " + x.Key + "。要选的是 fw_bcmdhd.bin（旁边要有 nvram.txt），或者小米官方系统包（zip）");
                Need(HashOf(d) == (string)((Dictionary<string, object>)x.Value)["sha256"], x.Key + " 和驱动用的不是同一版。要的是小米官方 V9.2.4.0.KXFCNEK 系统里的那一份");
                all[x.Key] = d;
            }
            return all;
        }

        public static string Explain(Exception e)
        {
            if (e is Stop) return e.Message;
            int code = e is Win32Exception ? ((Win32Exception)e).NativeErrorCode : e is IOException ? e.HResult & 0xffff : 0;
            if (code == 112 || code == 39) return "放这个工具的盘满了，请腾出一些空间再试";
            if (code == 5 || e is UnauthorizedAccessException) return "没有权限在这个文件夹里写东西。请把整个工具放到桌面或者“下载”文件夹里再试";
            if (code == 32) return "有别的程序正在用这个映像，请关掉它再试";
            return "出错了：" + e.Message.Trim();
        }

        public static Image Look(string folder, string image) { return Choose(Images(image), Flash.Sub(Plan(folder), "image")); }
        public static void LookFirmware(string folder, string where) { Firmware(where, Flash.Sub(Plan(folder), "firmware")); }

        static void Extract(string image, uint index, Dictionary<string, object> sources, string tmp, Dictionary<string, Stream> files)
        {
            uint result;
            IntPtr wim = IntPtr.Zero, one = IntPtr.Zero;
            string scratch = Path.Combine(tmp, "wim");
            Directory.CreateDirectory(scratch);
            try
            {
                wim = Native.WIMCreateFile(image, 0x80000000, 3, 0, 0, out result);
                if (wim == IntPtr.Zero) throw Flash.Last();
                if (!Native.WIMSetTemporaryPath(wim, scratch)) throw Flash.Last();
                one = Native.WIMLoadImage(wim, index);
                if (one == IntPtr.Zero) throw Flash.Last();
                int n = 0;
                foreach (var x in sources)
                {
                    Check();
                    string at = Path.Combine(tmp, "source-" + n++), name = x.Key.Substring(x.Key.LastIndexOf('/') + 1);
                    if (!Native.WIMExtractImagePath(one, x.Key.Replace('/', '\\'), at, 0))
                    {
                        var why = Flash.Last();
                        Flash.Log("WIMExtractImagePath " + x.Key + ": " + why.NativeErrorCode + " " + why.Message);
                        throw new Stop("从映像里取不出 " + x.Key + "，它可能坏了，或者被改过");
                    }
                    if (Directory.Exists(at)) at = Path.Combine(at, name);
                    var facts = (Dictionary<string, object>)x.Value;
                    byte[] d = File.ReadAllBytes(at);
                    Need(d.Length == Convert.ToInt64(facts["bytes"]) && HashOf(d) == (string)facts["sha256"], "版本是对的，可是这个映像被别人改过（" + x.Key + "）。要的是没有改过的原版");
                    files[x.Key] = new MemoryStream(d, false);
                }
            }
            finally
            {
                if (one != IntPtr.Zero) Native.WIMCloseHandle(one);
                if (wim != IntPtr.Zero) Native.WIMCloseHandle(wim);
            }
        }

        static void Remove(string folder)
        {
            try { if (Directory.Exists(folder)) Directory.Delete(folder, true); }
            catch (IOException e) { Flash.Log("not removed: " + e.Message); }
            catch (UnauthorizedAccessException e) { Flash.Log("not removed: " + e.Message); }
        }

        static Dictionary<string, object> Facts(Dictionary<string, object> x) { return new Dictionary<string, object> { { "bytes", x["bytes"] }, { "sha256", x["sha256"] } }; }

        // ---- the work -----------------------------------------------------------------------------------
        /// <summary>firmware: null for a package without WLAN. Returns the seconds it took.</summary>
        public static double Run(string folder, string image, string firmware, bool uacOff, Action<int, double> say)
        {
            var begun = Stopwatch.StartNew();
            Flash.Stopped = false;
            Flash.Files = Flash.AllFiles = 0;
            Flash.Written = Flash.Taken = -1;
            say(0, -1);
            var plan = Plan(folder);
            var key = new List<string>();
            if (firmware != null) key.Add("wlan");
            if (uacOff) key.Add("uac");
            var v = Flash.Sub(Flash.Sub(plan, "variants"), string.Join("+", key.ToArray()));
            var esp = Flash.Sub(plan, "esp");
            var found = Choose(Images(image), Flash.Sub(plan, "image"));
            var have = new HashSet<string>();
            Contents(image, have);
            long size = new FileInfo(image).Length, wanted = size + Convert.ToInt64(esp["bytes"]) + (200L << 20);
            Need(new DriveInfo(Path.GetPathRoot(Path.GetFullPath(folder))).AvailableFreeSpace > wanted, "放这个工具的盘空间不够，要空出 " + ((wanted >> 30) + 1) + " GB");
            var chip = firmware == null ? new Dictionary<string, byte[]>() : Firmware(firmware, Flash.Sub(plan, "firmware"));

            string next = Path.Combine(folder, "系统.制作中"), last = Path.Combine(folder, "系统"), tmp = Path.Combine(next, "tmp");
            Remove(next);
            Directory.CreateDirectory(tmp);
            var files = new Dictionary<string, Stream>();
            try
            {
                say(1, -1);
                Extract(image, found.Index, Flash.Sub(plan, "sources"), tmp, files);
                foreach (var x in chip) files[x.Key] = new MemoryStream(x.Value, false);
                say(2, -1);
                var ours = Flash.Sub(plan, "ours");
                var store = new MemoryStream((int)Convert.ToInt64(ours["bytes"]));
                try { using (var z = new GZipStream(File.OpenRead(Path.Combine(folder, "制作", (string)ours["file"])), CompressionMode.Decompress)) z.CopyTo(store); }
                catch (InvalidDataException) { throw new Stop("制作文件夹里的文件坏了，请重新解压整个工具"); }
                Need(HashOf(store.ToArray()) == (string)ours["sha256"], "制作文件夹里的文件坏了，请重新解压整个工具");
                files["o"] = store;
                Join(Flash.Sub(v, "windows.wim"), files, Path.Combine(next, "windows.wim"), delegate(double x) { say(2, x * .2); });
                Join(Flash.Sub(v, "files.tsv"), files, Path.Combine(next, "files.tsv"), delegate(double x) { say(2, .2 + x * .1); });
                Join(esp, files, Path.Combine(next, "esp.img"), delegate(double x) { say(2, .3 + x * .7); });

                say(3, -1);
                Contents(Path.Combine(next, "windows.wim"), have);
                have.Add(new string('0', 40));
                int gone = 0;
                string first = "";
                foreach (string line in File.ReadLines(Path.Combine(next, "files.tsv"), Encoding.UTF8))
                    if (!have.Contains(line.Substring(0, 40)) && gone++ == 0) first = line.Split(new[] { '\t' }, 3)[2];
                Need(gone == 0, "版本是对的，可是映像里少了 " + gone + " 个文件（比如 " + first + "）。要的是没有改过的原版");

                say(4, 0);
                string hash;
                using (var h = SHA256.Create())
                using (var from = new FileStream(image, FileMode.Open, FileAccess.Read, FileShare.Read, 1 << 16, FileOptions.SequentialScan))
                using (var to = new FileStream(Path.Combine(next, "install.wim"), FileMode.CreateNew, FileAccess.Write, FileShare.None, 1 << 16))
                {
                    var block = new byte[Block];
                    long done = 0;
                    for (int k; (k = from.Read(block, 0, block.Length)) > 0; done += k, say(4, Math.Min(1, (double)done / size)))
                    {
                        Check();
                        h.TransformBlock(block, 0, k, null, 0);
                        to.Write(block, 0, k);
                    }
                    h.TransformFinalBlock(block, 0, 0);
                    to.Flush(true);
                    Need(done == size, "映像文件在制作的时候变了，请再试一次");
                    hash = Hex(h.Hash);
                }
                File.Copy(Path.Combine(folder, @"制作\capture.ini"), Path.Combine(next, "capture.ini"));
                byte[] capture = File.ReadAllBytes(Path.Combine(next, "capture.ini"));
                var listed = new Dictionary<string, object> {
                    { "系统/install.wim", new Dictionary<string, object> { { "bytes", size }, { "sha256", hash } } },
                    { "系统/capture.ini", new Dictionary<string, object> { { "bytes", capture.Length }, { "sha256", HashOf(capture) } } },
                    { "系统/esp.img", Facts(esp) }, { "系统/windows.wim", Facts(Flash.Sub(v, "windows.wim")) }, { "系统/files.tsv", Facts(Flash.Sub(v, "files.tsv")) } };
                var boot = Facts(esp);
                boot["file"] = "系统/esp.img";
                var package = new Dictionary<string, object> {
                    { "format", 3 }, { "name", plan["name"] }, { "made", DateTime.Now.ToString("yyyy-MM-dd", CultureInfo.InvariantCulture) }, { "wlan", firmware != null }, { "uac_off", uacOff }, { "files", listed }, { "esp", boot },
                    { "windows", new Dictionary<string, object> { { "file", "系统/windows.wim" }, { "base", "系统/install.wim" }, { "capture", "系统/capture.ini" }, { "hashes", "系统/files.tsv" }, { "index", 1 },
                                                                  { "entries", v["entries"] }, { "listing_sha256", v["listing_sha256"] } } }, { "ids", plan["ids"] } };
                File.WriteAllText(Path.Combine(next, "package.json"), new JavaScriptSerializer().Serialize(package), new UTF8Encoding(false));
                Check();
                Remove(tmp);
                if (Directory.Exists(last)) Directory.Delete(last, true);
                Directory.Move(next, last);
            }
            catch { foreach (var f in files.Values) f.Dispose(); Remove(next); throw; }
            return begun.Elapsed.TotalSeconds;
        }
    }
}
