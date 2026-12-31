// Tests of the Windows version. This program can write to virtual disks only (Flash.Look with TEST), and it is not part of a release.
//   test.exe pictures FOLDER [TOOL]       every page of the window as a PNG, light and dark; TOOL: a folder of tests/mini.py --make
//   test.exe make TOOL                    makes system packages in TOOL out of made-up images, and refuses those that do not fit
//   test.exe card PACKAGE DISK            everything about writing, on the virtual disk with this number (tests/windows.ps1 makes it)
//   test.exe many PACKAGE DISK            20,000 small files of its own making, as a real system has: does the window always have something to show?
using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using System.Threading;
using System.Web.Script.Serialization;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Media;
using System.Windows.Media.Imaging;
using System.Windows.Threading;

namespace Mocha
{
    static class Test
    {
        static int bad;
        static void Expect(bool ok, string what) { Console.WriteLine((ok ? "ok    " : "FAIL  ") + what); if (!ok) bad++; }

        [STAThread]
        static int Main(string[] a)
        {
            Console.OutputEncoding = new UTF8Encoding(false);
            Flash.Log = delegate(string s) { Console.WriteLine("      " + s); };
            if (a.Length >= 2 && a[0] == "pictures") { Pictures(a[1]); if (a.Length > 2) MakePictures(a[1], a[2]); }
            else if (a.Length == 2 && a[0] == "make") MakeTests(a[1]);
            else if (a.Length == 3 && a[0] == "card") Card(a[1], int.Parse(a[2]));
            else if (a.Length == 3 && a[0] == "many") Many(a[1], int.Parse(a[2]));
            else return 2;
            Console.WriteLine(bad == 0 ? "all ok" : bad + " failed");
            return bad == 0 ? 0 : 1;
        }

        // ---- the window ---------------------------------------------------------------------------------
        static void Pump(double seconds)
        {
            var f = new DispatcherFrame();
            var t = new DispatcherTimer { Interval = TimeSpan.FromSeconds(seconds) };
            t.Tick += delegate { t.Stop(); f.Continue = false; };
            t.Start();
            Dispatcher.PushFrame(f);
        }

        static void Picture(System.Windows.Window w, string path)
        {
            Pump(.25);
            var root = (FrameworkElement)w.Content;
            int x = (int)Math.Ceiling(root.ActualWidth), y = (int)Math.Ceiling(root.ActualHeight);
            var v = new DrawingVisual();
            using (var d = v.RenderOpen())
            {
                d.DrawRectangle(w.Background, null, new Rect(0, 0, x, y));
                d.DrawRectangle(new VisualBrush(root) { Stretch = Stretch.None, AlignmentX = AlignmentX.Left, AlignmentY = AlignmentY.Top }, null, new Rect(0, 0, x, y));
            }
            var b = new RenderTargetBitmap(x, y, 96, 96, PixelFormats.Pbgra32);
            b.Render(v);
            var png = new PngBitmapEncoder();
            png.Frames.Add(BitmapFrame.Create(b));
            using (var f = File.Create(path)) png.Save(f);
            Console.WriteLine("picture " + Path.GetFileName(path) + " " + x + "x" + y);
        }

        static IEnumerable<T> All<T>(DependencyObject at) where T : DependencyObject
        {
            if (at is T) yield return (T)at;
            for (int i = 0; i < VisualTreeHelper.GetChildrenCount(at); i++)
                foreach (T x in All<T>(VisualTreeHelper.GetChild(at, i))) yield return x;
        }

        static void Click(System.Windows.Controls.Primitives.ButtonBase b)
        {
            if (b is CheckBox) ((CheckBox)b).IsChecked = !(((CheckBox)b).IsChecked == true);
            if (b is RadioButton) ((RadioButton)b).IsChecked = true;
            b.RaiseEvent(new RoutedEventArgs(System.Windows.Controls.Primitives.ButtonBase.ClickEvent));
        }

        static void Pictures(string to)
        {
            Directory.CreateDirectory(to);
            string empty = Path.Combine(to, "nothing"), folder = Path.Combine(to, "package");
            Directory.CreateDirectory(empty);
            Directory.CreateDirectory(Path.Combine(folder, "系统"));
            File.WriteAllText(Path.Combine(folder, @"系统\package.json"), "{\"format\":2,\"name\":\"Windows 10 15035 中文版（带全部驱动）\",\"made\":\"2026-12-27\",\"tested_on_tablet\":false,\"ids\":{\"disk\":\"11111111-2222-3333-4444-555555555555\"}}");
            var app = new Application { ShutdownMode = ShutdownMode.OnExplicitShutdown };
            foreach (bool dark in new[] { false, true })
            {
                string at = Path.Combine(to, dark ? "dark-" : "light-");
                var none = new Window(empty, dark);
                none.Show();
                Picture(none, at + "0-no-package.png");
                none.Close();
                var w = new Window(folder, dark);
                w.Show();
                Picture(w, at + "1-notices.png");
                Pump(.1);
                var go = All<Button>(w).Last(delegate(Button b) { return (b.Content as string) == "我看完了，继续"; });
                Expect(!go.IsEnabled, "nothing goes on before the three points are ticked");
                var boxes = All<CheckBox>(w).ToList();
                Expect(boxes.Count == 3, "three points");
                Click(boxes[0]); Click(boxes[1]);
                Expect(!go.IsEnabled, "two of three are not enough");
                Click(boxes[2]);
                Expect(go.IsEnabled, "all three are enough");
                All<ScrollViewer>(w).First().ScrollToEnd();
                Picture(w, at + "1-notices-end.png");
                Click(go);
                Picture(w, at + "2-target.png");
                var targets = All<Button>(w).Where(delegate(Button b) { return b.Content is Grid; }).ToList();
                Expect(targets.Count == 2 && targets[0].IsEnabled && !targets[1].IsEnabled, "the memory card can be chosen, the internal storage cannot");
                var found = new List<Disk>();
                w.Find = delegate { return found; };
                Click(targets[0]);
                Picture(w, at + "3-no-card.png");
                var write = All<Button>(w).Last(delegate(Button b) { return (b.Content as string) == "清空这张卡并写入…"; });
                Expect(!write.IsEnabled, "without a card nothing can be written");
                found = new List<Disk> {
                    new Disk { Number = 2, Model = "Generic SD/MMC", Bus = "usb", Bytes = 62500000000, Partitions = 4, Letters = { "E:", "F:" }, Table = new Guid("11111111-2222-3333-4444-555555555555"), Removable = true },
                    new Disk { Number = 3, Model = "Generic STORAGE DEVICE", Bus = "usb", Bytes = 8000000000, WhyNot = "卡太小，至少要 16 GB", Removable = true } };
                Pump(2);
                var cards = All<RadioButton>(w).ToList();
                Expect(cards.Count == 2 && cards[0].IsEnabled && !cards[1].IsEnabled && !write.IsEnabled, "a card that is too small cannot be chosen, and none is chosen by itself");
                Click(cards[0]);
                Expect(write.IsEnabled, "a chosen card can be written");
                Picture(w, at + "3-card.png");
                var q = w.Confirm();
                q.Show();
                Picture(q, at + "4-question.png");
                var yes = All<Button>(q).Last();
                Expect(!yes.IsEnabled, "the last question wants a tick too");
                Click(All<CheckBox>(q).First());
                Expect(yes.IsEnabled, "ticked");
                q.Close();
                w.Progress();
                w.Step(0, 1);
                w.Step(3, -1);
                Pump(.1);
                var bar = All<ProgressBar>(w).First();
                Expect(bar.IsIndeterminate, "a step without a per cent has a bar that moves");
                Picture(w, at + "5-progress-moving.png");
                w.Step(1, .37);
                Func<string, bool> says = delegate(string text) { return All<TextBlock>(w).Any(delegate(TextBlock t) { return t.Text.Contains(text); }); };
                Flash.AllFiles = 58653; Flash.Files = 21701; Flash.Written = 0; Flash.Taken = 0;
                Pump(1.2);
                Expect(!bar.IsIndeterminate && says("21,701 / 58,653 个文件") && says("卡还没有动") && !says("已写进卡"), "the files are counted while the card is not touched");
                Picture(w, at + "5-progress-computer.png");
                Flash.AllFiles = Flash.Files = 0; Flash.Written = 1300000000;
                w.Step(5, .3);
                Pump(1.2);
                Flash.Written = 1342000000;
                w.Step(5, .31);
                Pump(3.2);
                Expect(says("已写进卡 1.3 GB") && says("每秒 ") && says("这一步还要 ") && says("用了 ") && says("不要拔卡"), "bytes, speed and the time that is left are shown");
                Picture(w, at + "5-progress.png");
                Expect(!says("没有动静"), "nothing is said while it moves");
                w.QuietAfter = 2;
                Pump(4.2);
                Expect(says("没有动静"), "when nothing moves, the window says so");
                Picture(w, at + "5-progress-still.png");
                Flash.Written = 1350000000;
                Pump(1.2);
                Expect(!says("没有动静"), "and takes it back when it moves again");
                w.QuietAfter = 120;
                Flash.Files = Flash.AllFiles = 0; Flash.Written = Flash.Taken = -1;
                w.Finished(null, new Flash.Result { Files = 56234, Seconds = 1130 }, found[0]);
                Picture(w, at + "6-done.png");
                w.Finished("从卡上读回来的东西和写进去的不一样（第 2.4 GB 附近）。这张卡可能是坏的，或者容量是假的，请换一张卡", null, found[0]);
                Picture(w, at + "6-failed.png");
                w.Close();
            }
            Directory.Delete(folder, true);
            Directory.Delete(empty, true);
        }

        /// <summary>The pages for making a package, with a real run in between.</summary>
        static void MakePictures(string to, string tool)
        {
            string own = Path.Combine(tool, "原版");
            var words = (Dictionary<string, object>)new JavaScriptSerializer().DeserializeObject(new StreamReader(typeof(Test).Assembly.GetManifestResourceStream("words.json"), Encoding.UTF8).ReadToEnd());
            var said = Flash.Sub(words, "make");
            foreach (bool dark in new[] { false, true })
            {
                string at = Path.Combine(to, dark ? "dark-" : "light-"), next = null;
                if (Directory.Exists(Path.Combine(tool, "系统"))) Directory.Delete(Path.Combine(tool, "系统"), true);
                var w = new Window(tool, dark);
                w.PickFile = delegate { return Path.Combine(own, next); };
                w.Show();
                Picture(w, at + "0-make.png");
                Func<string, Button> button = delegate(string text) { return All<Button>(w).Last(delegate(Button b) { return (b.Content as string) == text; }); };
                Func<string, bool> says = delegate(string text) { return All<TextBlock>(w).Any(delegate(TextBlock t) { return t.Text.Contains(text); }); };
                var go = button((string)said["start"]);
                string image = (string)Flash.Sub(said, "image")["button"], wifi = (string)Flash.Sub(said, "wifi")["button"];
                Expect(!go.IsEnabled, "nothing is made without an image");
                next = "x64.wim"; Click(button(image));
                Pump(.1);
                Expect(!go.IsEnabled && says("64 位电脑版"), "an image for another processor is refused at once, with the reason");
                Picture(w, at + "0-make-wrong.png");
                next = "install.wim"; Click(button(image));
                Pump(.1);
                Expect(go.IsEnabled && says("可以用："), "the right one is taken");
                next = "别的.zip"; Click(button(wifi));
                Pump(.1);
                Expect(!go.IsEnabled && says("没有找到无线固件"), "a wrong file for the WLAN chip is refused");
                next = "小米.zip"; Click(button(wifi));
                Pump(.1);
                Expect(go.IsEnabled, "the right one is taken");
                Picture(w, at + "0-make-chosen.png");
                Click(go);
                for (int i = 0; i < 600 && !says((string)said["done"]) && !says("没有做成"); i++) Pump(.1);
                Picture(w, at + "0-make-done.png");
                Expect(says((string)said["done"]), "the package is made");
                Click(button("继续"));
                Pump(.1);
                Expect(says("平板要从电脑启动") && !says("平板要先装好启动菜单"), "the notices are those for a package that was made here");
                w.Close();
            }
        }

        // ---- making a package ---------------------------------------------------------------------------
        static string TryMake(string tool, string image, string firmware, bool uacOff, Action<int, double> say)
        {
            try
            {
                Make.Run(tool, Path.Combine(tool, "原版", image), firmware == null ? null : Path.Combine(tool, "原版", firmware), uacOff, say ?? delegate { });
                var p = Flash.Package(tool);
                return "made " + p["format"] + " " + p["wlan"] + " " + p["uac_off"];
            }
            catch (Exception e) { if (!(e is Stop)) Console.WriteLine("      " + e); return Make.Explain(e); }
        }

        static void MakeTests(string tool)
        {
            string last = Path.Combine(tool, "系统"), half = Path.Combine(tool, "系统.制作中"), ours = Path.Combine(tool, @"制作\ours.bin.gz");
            foreach (var x in new Dictionary<string, string> { { "x64.wim", "64 位电脑版" }, { "newer.wim", "10.0.15063" }, { "changed.wim", "被别人改过" }, { "missing.wim", "少了 1 个文件" },
                                                               { "half.wim", "不完整" }, { "part.swm", ".swm" }, { "text.wim", "不是 Windows 映像" } })
            {
                string answer = TryMake(tool, x.Key, null, false, null);
                Expect(answer.Contains(x.Value) && !Directory.Exists(half) && !Directory.Exists(last), x.Key + " is refused: " + answer.Replace("\n", " "));
            }
            string said = TryMake(tool, "install.wim", "别的.zip", false, null);
            Expect(said.Contains("没有找到无线固件"), "a ZIP without the firmware: " + said);
            said = TryMake(tool, "install.wim", null, false, delegate(int n, double p) { if (n == 2) Flash.Stopped = true; });
            Expect(said == "已经停止" && !Directory.Exists(half) && !Directory.Exists(last), "it can be stopped: " + said);
            byte[] good = File.ReadAllBytes(ours), bad = (byte[])good.Clone();
            bad[bad.Length / 2] ^= 1;
            File.WriteAllBytes(ours, bad);
            said = TryMake(tool, "install.wim", null, false, null);
            Expect(said.Contains("重新解压") && !Directory.Exists(half), "a damaged tool is noticed: " + said);
            File.WriteAllBytes(ours, good);
            var steps = new List<int>();
            said = TryMake(tool, "install.wim", null, false, delegate(int n, double p) { if (steps.Count == 0 || steps[steps.Count - 1] != n) steps.Add(n); });
            Expect(said == "made 3 False False" && steps.SequenceEqual(Enumerable.Range(0, Make.Steps.Length)), "made without WLAN: " + said);
            said = TryMake(tool, "newer.wim", null, false, null);
            Expect(said.Contains("10.0.15063") && (bool)Flash.Package(tool)["wlan"] == false && !Directory.Exists(half), "one that cannot be made leaves the last one alone");
            said = TryMake(tool, "install.wim", @"固件\fw_bcmdhd.bin", true, null);
            Expect(said == "made 3 True True", "made with WLAN and without user account control: " + said);
        }

        // ---- writing ------------------------------------------------------------------------------------
        static Disk Now(int n) { return Flash.Look(n, Flash.Volumes()); }

        static string Try(string package, Disk d, int c, bool data, Action<int, double> say)
        {
            try { var r = Flash.Run(package, d, c, data, say ?? delegate { }); return "written " + r.Files; }
            catch (Exception e) { if (!(e is Stop)) Console.WriteLine("      " + e); return Flash.Explain(e); }
        }

        /// <summary>The same package with one file changed and its number in the list put right.</summary>
        static string Copy(string package, string name, Func<byte[], byte[]> change, bool honest)
        {
            string to = Path.Combine(Path.GetTempPath(), "mocha-flash-test-" + Guid.NewGuid().ToString("N")), json = Path.Combine(to, @"系统\package.json");
            Directory.CreateDirectory(Path.Combine(to, "系统"));
            foreach (string f in Directory.GetFiles(Path.Combine(package, "系统"))) File.Copy(f, Path.Combine(to, "系统", Path.GetFileName(f)));
            string path = Path.Combine(to, "系统", name);
            byte[] now = change(File.ReadAllBytes(path));
            File.WriteAllBytes(path, now);
            if (honest)
            {
                var p = Flash.Package(to);
                var x = Flash.Sub(Flash.Sub(p, "files"), "系统/" + name);
                x["bytes"] = now.Length;
                using (var h = SHA256.Create()) x["sha256"] = BitConverter.ToString(h.ComputeHash(now)).Replace("-", "").ToLowerInvariant();
                File.WriteAllText(json, new JavaScriptSerializer().Serialize(p));
            }
            return to;
        }

        static byte[] Squeeze(byte[] d, bool pack)
        {
            using (var from = new MemoryStream(d))
            using (var to = new MemoryStream())
            {
                if (pack) using (var z = new System.IO.Compression.GZipStream(to, System.IO.Compression.CompressionMode.Compress, true)) from.CopyTo(z);
                else using (var z = new System.IO.Compression.GZipStream(from, System.IO.Compression.CompressionMode.Decompress)) z.CopyTo(to);
                return to.ToArray();
            }
        }

        [DllImport("wimgapi.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        static extern IntPtr WIMCaptureImage(IntPtr wim, string path, uint flags);

        /// <summary>A package of 20,000 made-up files, most of them small: the per cent of Windows, the count of the files and the bytes of the disk, side by side.</summary>
        static void Many(string package, int number)
        {
            const int Count = 20000;
            string at = Path.Combine(Path.GetTempPath(), "mocha-flash-many-" + Guid.NewGuid().ToString("N")), tree = Path.Combine(at, "tree"), system = Path.Combine(at, "系统");
            Directory.CreateDirectory(system);
            try
            {
                var chance = new Random(1);
                var rows = new List<string>();
                using (var sha = SHA1.Create())
                    for (int i = 0; i < Count; i++)
                    {
                        string folder = "/Windows/f" + i / 100, name = folder + "/" + i + ".bin";
                        if (i % 100 == 0) Directory.CreateDirectory(tree + folder.Replace('/', '\\'));
                        var d = new byte[i % 1000 == 999 ? 4000000 : 200 + chance.Next(20000)];
                        for (int k = 0; k < d.Length; k += 64) BitConverter.GetBytes(i * 1000003L + k).CopyTo(d, Math.Min(k, d.Length - 8));
                        File.WriteAllBytes(tree + name.Replace('/', '\\'), d);
                        rows.Add(BitConverter.ToString(sha.ComputeHash(d)).Replace("-", "").ToLowerInvariant() + "\t" + d.Length + "\t" + name);
                    }
                string wimFile = Path.Combine(system, "windows.wim"), list = Path.Combine(system, "files.tsv");
                uint result;
                IntPtr wim = Native.WIMCreateFile(wimFile, 0x40000000, 2, 0, 1, out result), image = IntPtr.Zero;
                if (wim != IntPtr.Zero && Native.WIMSetTemporaryPath(wim, at)) image = WIMCaptureImage(wim, tree, 0);
                Expect(image != IntPtr.Zero, "an image of " + Count + " files");
                if (image != IntPtr.Zero) Native.WIMCloseHandle(image);
                if (wim != IntPtr.Zero) Native.WIMCloseHandle(wim);
                Directory.Delete(tree, true);
                File.WriteAllText(list, string.Join("\n", rows.ToArray()) + "\n", new UTF8Encoding(false));
                var p = Flash.Package(package);
                var esp = Flash.Sub(p, "esp");
                string packed = Path.GetFileName((string)esp["file"]);
                File.Copy(Path.Combine(package, "系统", packed), Path.Combine(system, packed));
                var files = new Dictionary<string, object>();
                foreach (string f in Directory.GetFiles(system))
                    using (var h = SHA256.Create())
                    using (var s = File.OpenRead(f)) files["系统/" + Path.GetFileName(f)] = new Dictionary<string, object> { { "bytes", new FileInfo(f).Length }, { "sha256", BitConverter.ToString(h.ComputeHash(s)).Replace("-", "").ToLowerInvariant() } };
                long entries = Count + Count / 100 + 2;                                 // the folders, Windows and the root
                p["format"] = 2;
                p["files"] = files;
                p["windows"] = new Dictionary<string, object> { { "file", "系统/windows.wim" }, { "hashes", "系统/files.tsv" }, { "index", 1 }, { "entries", entries } };
                File.WriteAllText(Path.Combine(system, "package.json"), new JavaScriptSerializer { MaxJsonLength = int.MaxValue }.Serialize(p));

                var watch = new Stopwatch();
                var shown = new HashSet<int>();
                double least = 1, most = 0, before = 0, longest = 0, lastChange = 0;
                bool back = false;
                int tenth = -1, last = -1;
                string said = Try(at, Now(number), 16, false, delegate(int s, double part)
                {
                    if (s != last) { Console.WriteLine("      step " + s + " at " + watch.Elapsed.TotalSeconds.ToString("F1") + " s"); watch.Start(); }
                    if (s == 1 && part >= 0)
                    {
                        least = Math.Min(least, part); most = Math.Max(most, part);
                        back |= part < before;
                        before = part;
                        if (shown.Add((int)(part * 100))) { if (last == 1) longest = Math.Max(longest, watch.Elapsed.TotalSeconds - lastChange); lastChange = watch.Elapsed.TotalSeconds; }
                        if ((int)(part * 10) > tenth)
                        {
                            tenth = (int)(part * 10);
                            Console.WriteLine("      " + watch.Elapsed.TotalSeconds.ToString("F1") + " s: files " + Flash.Files + ", written " + Flash.Written / 1000000 + " MB");
                        }
                    }
                    last = s;
                });
                Expect(said == "written " + Count, "20,000 files: " + said);
                long now = Flash.Orders, bytes = Flash.Written;
                Expect(!back && least < .02 && most >= .95 && shown.Count >= 90, "the per cent goes from " + least.ToString("P1") + " to " + most.ToString("P1") + " in " + shown.Count + " steps; longest without a change " + longest.ToString("F1") + " s");
                long[] old = Flash.OldWay(at, Now(number));
                Expect(now * 5 < old[0], "the card is written to " + now + " times (" + bytes / 1000000 + " MB); every file straight to the card took " + old[0] + " times (" + old[1] / 1000000 + " MB)");
            }
            finally { Directory.Delete(at, true); }
        }

        static void Card(string package, int number)
        {
            var volumes = Flash.Volumes();
            var system = volumes.First(delegate(Flash.Volume v) { return v.Points.Contains(Path.GetPathRoot(Environment.SystemDirectory)); });
            Expect(Flash.Look(system.Disk, volumes).WhyNot == "电脑的系统在这个盘上", "the disk with the running Windows is refused");
            Expect(Flash.Cards().All(delegate(Disk x) { return x.Removable; }), "only removable disks are in the list of the window");
            long[] n = Flash.Layout(62500000000, 32, true);
            Expect(n[0] == 32 * Flash.GiB && n[0] + n[1] + Flash.WindowsAt <= 62500000000 - Flash.Edge, "C: and D: fit");
            try { Flash.Layout(15 * Flash.GiB, 16, true); Expect(false, "no room for D:"); } catch (Stop) { Expect(true, "no room for D:"); }

            var d = Now(number);
            Expect(d.WhyNot == null, "the virtual disk can be used " + d.WhyNot);
            int last = -1;
            long files = 0;
            var steps = new List<int>();
            string said = Try(package, d, 16, true, delegate(int s, double p) { if (s != last) steps.Add(s); last = s; if (s == 1) files = Math.Max(files, Flash.Files); });
            Expect(said.StartsWith("written"), "written with D: " + said);
            Expect(files > 0, "Windows has reported the files one by one: " + files + ", in the package " + Flash.Sub(Flash.Package(package), "windows")["entries"]);
            Expect(Flash.Written >= Flash.EspSize, "the disk has said what it has written: " + Flash.Written);
            Expect(steps.SequenceEqual(Enumerable.Range(0, 8)), "all steps in their order");
            Thread.Sleep(3000);
            d = Now(number);
            Expect(d.Partitions == 4 && d.Table == new Guid((string)Flash.Sub(Flash.Package(package), "ids")["disk"]), "four partitions, and the number of the package");
            var c = Flash.Volumes().First(delegate(Flash.Volume v) { return v.Disk == number && v.At == Flash.WindowsAt; });
            var data = Flash.Volumes().First(delegate(Flash.Volume v) { return v.Disk == number && v.At == Flash.WindowsAt + 16 * Flash.GiB; });
            Expect(c.Points.Count == 1 && data.Points.Count == 1, "C: and D: have got letters: " + string.Join(" ", c.Points.Concat(data.Points)));
            if (c.Points.Count == 0 || data.Points.Count == 0) return;
            Expect(new DriveInfo(c.Points[0]).DriveFormat == "NTFS" && new DriveInfo(data.Points[0]).DriveFormat == "exFAT", "NTFS and exFAT");
            Expect(File.ReadAllBytes(c.Points[0] + @"Windows\big.bin").Length == 9000001 && new FileInfo(c.Points[0] + @"Windows\System32\中文\说明.txt").Length == 300, "files are there, also with Chinese names");

            // every byte that is in use, compared by Windows itself: chkdsk finds nothing, and the package says what must be in the files
            var check = Process.Start(new ProcessStartInfo("chkdsk.exe", c.Points[0].TrimEnd('\\')) { UseShellExecute = false, RedirectStandardOutput = true });
            string report = check.StandardOutput.ReadToEnd();
            check.WaitForExit();
            Expect(check.ExitCode == 0, "chkdsk is content with C: (" + check.ExitCode + ")" + (check.ExitCode == 0 ? "" : "\n" + report));
            Expect(Flash.Compare(Path.Combine(package, ((string)Flash.Sub(Flash.Package(package), "windows")["hashes"]).Replace('/', '\\')), c.Points[0], delegate { }) > 0, "all files on the card are those of the package");
            File.WriteAllText(data.Points[0] + "new.txt", "D:");
            Expect(File.ReadAllText(data.Points[0] + "new.txt") == "D:", "D: can be used");
            Func<int> left = delegate { return Directory.GetFiles(Path.GetTempPath(), "mocha-card-image-*.vhdx").Length; };
            Expect(left() == 0, "nothing is left in the folder for temporary files: " + left());

            string open = data.Points[0] + "open.txt";
            using (var f = File.Create(open))
            {
                said = Try(package, d, 16, true, null);
                Expect(said.Contains("有程序正在用这张卡") && !Flash.Emptied, "a card in use is refused: " + said);
            }
            Expect(File.Exists(open) && Now(number).Partitions == 4, "and it is as it was");

            string before = Copy(package, "windows.wim", delegate(byte[] x) { return x; }, false), about = Path.Combine(before, @"系统\package.json");
            var given = Flash.Package(before);
            Flash.Sub(given, "windows")["listing_sha256"] = "9bae54649000820555db64d6a664d418fa4cf232d86e20d41feaa736f41b9c6e";      // as v0.2.0 to v0.2.2 made it
            File.WriteAllText(about, new JavaScriptSerializer().Serialize(given));
            string answer;
            try { Flash.Package(before); answer = "taken"; } catch (Stop e) { answer = e.Message; }
            Expect(answer.Contains("旧版工具"), "a package of an older tool is not written: " + answer);
            Directory.Delete(before, true);
            string other = Copy(package, "windows.wim", delegate(byte[] x) { x[x.Length / 2] ^= 1; return x; }, false);
            said = Try(other, d, 16, true, null);
            Expect(said.Contains("坏了") && !Flash.Emptied && Now(number).Partitions == 4, "a damaged package is noticed before the card is touched: " + said);
            Directory.Delete(other, true);

            said = Try(package, new Disk { Number = d.Number, Bytes = d.Bytes, Changes = d.Changes + 1, Model = d.Model }, 16, true, null);
            Expect(said.Contains("卡换过了") && Now(number).Partitions == 4, "another card than the chosen one is refused: " + said);

            string list = Path.GetFileName((string)Flash.Sub(Flash.Package(package), "windows")["hashes"]);
            bool packed = list.EndsWith(".gz");
            other = Copy(package, list, delegate(byte[] x)                              // another content of every file
            {
                string t = Encoding.UTF8.GetString(packed ? Squeeze(x, false) : x);
                byte[] y = Encoding.UTF8.GetBytes(string.Join("\n", t.TrimEnd('\n').Split('\n').Select(delegate(string l) { return new string('1', 40) + l.Substring(40); }).ToArray()) + "\n");
                return packed ? Squeeze(y, true) : y;
            }, true);
            said = Try(other, d, 16, true, null);
            Expect(said.Contains("杀毒软件") && !Flash.Emptied && Now(number).Partitions == 4, "a file that is not what it should be is noticed before the card is touched: " + said);
            Directory.Delete(other, true);

            said = Try(package, d, 16, true, delegate(int s, double p) { if (s == 1 && p > 0) Flash.Stopped = true; });
            Expect(said == "已经停止" && !Flash.Emptied && Now(number).Partitions == 4 && left() == 0, "stopped while the card is not touched yet: " + said);

            var spoiled = new HashSet<long>();
            Flash.Spoil = delegate(long where) { return where > Flash.WindowsAt + Flash.GiB && spoiled.Add(where) && spoiled.Count <= 2; };
            Flash.Result done = null;
            try { done = Flash.Run(package, d, 16, true, delegate { }); } catch (Exception e) { Console.WriteLine("      " + e); }
            Expect(done != null && done.Again == 2, "two pieces that come back wrong once are written again: " + (done == null ? -1 : done.Again));
            Thread.Sleep(1000);
            Flash.Spoil = delegate(long where) { return where == Flash.WindowsAt; };
            said = Try(package, Now(number), 16, true, null);
            Expect(said.Contains("请换一张卡") && Flash.Emptied, "a card that keeps giving something else back is refused: " + said);
            Flash.Spoil = delegate { return false; };
            Thread.Sleep(1000);
            Expect(Now(number).Partitions == 0, "and the card is empty then");

            said = Try(package, Now(number), 16, false, delegate(int s, double p) { if (s == 5 && p > 0) Flash.Stopped = true; });
            Expect(said == "已经停止" && Flash.Emptied, "it can be stopped: " + said);
            Thread.Sleep(1000);
            Expect(Now(number).Partitions == 0, "and the card is empty then");

            said = Try(package, Now(number), 16, false, null);
            Thread.Sleep(1000);
            Expect(said.StartsWith("written") && Now(number).Partitions == 3 && left() == 0, "written without D: " + said);
        }
    }
}
