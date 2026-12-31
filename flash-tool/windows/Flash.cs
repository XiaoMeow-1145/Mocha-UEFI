// Writes the system package to one memory card, on Windows 10 (15063 or later) or 11. The window is in Window.cs.
// The same work as app/writer.py does on Linux, with what every Windows has: wimgapi.dll unpacks the WIM, fmifs.dll formats.
//
// Only a removable card is accepted, never a disk that carries the running Windows or this package. The handle of the disk stays open
// from the first check to the end, and the reader's count of card changes must stay the one that the user has seen.
// The order: C: and D: are made and compared in a file on this computer (Image.cs); the card is not touched until that is right. Then its old
// partitions go, the boot partition is written without its first sector, C: and D: follow from the front to the back, everything is read
// back, and only then the boot partition gets its first sector. A card whose writing broke off is emptied; one that was pulled out in the
// middle cannot be started.
// C# 5: the compiler that is part of Windows builds this (build.cmd).
using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.IO;
using System.IO.Compression;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using System.Threading;
using System.Web.Script.Serialization;
using Microsoft.Win32.SafeHandles;

namespace Mocha
{
    /// <summary>What the user reads. Nothing else is raised on purpose.</summary>
    class Stop : Exception { public Stop(string why) : base(why) { } }

    class Disk
    {
        public int Number;
        public string Model = "", Bus = "", WhyNot;
        public long Bytes;
        public uint Changes;                    // how often the reader has seen a card go or come
        public int Partitions;
        public Guid Table;
        public bool Removable;
        public List<string> Letters = new List<string>();
        public bool Same(Disk d) { return d != null && d.Number == Number && d.Bytes == Bytes && d.Changes == Changes && d.Model == Model; }
    }

    class Part { public long At, Size; public Guid Type, Id; public string Name; }

    static class Native
    {
        const string K = "kernel32.dll";
        [DllImport(K, CharSet = CharSet.Unicode, SetLastError = true)]
        public static extern SafeFileHandle CreateFileW(string name, uint access, uint share, IntPtr security, uint how, uint flags, IntPtr template);
        [DllImport(K, SetLastError = true)]
        public static extern bool DeviceIoControl(SafeFileHandle h, uint code, byte[] input, int inputSize, byte[] output, int outputSize, out int got, IntPtr overlapped);
        [DllImport(K, SetLastError = true)]
        public static extern bool ReadFile(SafeFileHandle h, byte[] data, int size, out int got, IntPtr overlapped);
        [DllImport(K, SetLastError = true)]
        public static extern bool WriteFile(SafeFileHandle h, byte[] data, int size, out int put, IntPtr overlapped);
        [DllImport(K, SetLastError = true)]
        public static extern bool SetFilePointerEx(SafeFileHandle h, long to, IntPtr now, uint from);
        [DllImport(K, SetLastError = true)]
        public static extern bool FlushFileBuffers(SafeFileHandle h);
        [DllImport(K, SetLastError = true)]
        public static extern bool GetFileInformationByHandle(SafeFileHandle h, [Out] uint[] info);
        [DllImport(K, CharSet = CharSet.Unicode, SetLastError = true)]
        public static extern IntPtr FindFirstVolumeW(StringBuilder name, int size);
        [DllImport(K, CharSet = CharSet.Unicode, SetLastError = true)]
        public static extern bool FindNextVolumeW(IntPtr find, StringBuilder name, int size);
        [DllImport(K)]
        public static extern bool FindVolumeClose(IntPtr find);
        [DllImport(K, CharSet = CharSet.Unicode, SetLastError = true)]
        public static extern bool GetVolumePathNamesForVolumeNameW(string volume, [Out] char[] names, int size, out int got);
        [DllImport(K, CharSet = CharSet.Unicode, SetLastError = true)]
        public static extern bool SetVolumeMountPointW(string point, string volume);
        [DllImport(K, CharSet = CharSet.Unicode, SetLastError = true)]
        public static extern bool DeleteVolumeMountPointW(string point);
        [DllImport(K, CharSet = CharSet.Unicode, SetLastError = true)]
        public static extern bool GetVolumeInformationW(string root, StringBuilder label, int labelSize, out uint serial, out uint longest, out uint flags, StringBuilder system, int systemSize);
        [DllImport(K, CharSet = CharSet.Unicode, SetLastError = true)]
        public static extern bool GetDiskFreeSpaceW(string root, out uint sectorsPerCluster, out uint bytesPerSector, out uint free, out uint total);
        [DllImport(K)]
        public static extern uint GetLogicalDrives();
        [DllImport(K)]
        public static extern uint SetThreadExecutionState(uint state);
        [DllImport(K)]
        public static extern uint SetErrorMode(uint mode);
        [DllImport(K)]
        public static extern IntPtr GetCurrentProcess();
        [DllImport(K)]
        public static extern bool CloseHandle(IntPtr h);
        [DllImport("advapi32.dll", SetLastError = true)]
        public static extern bool OpenProcessToken(IntPtr process, uint access, out IntPtr token);
        [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        public static extern bool LookupPrivilegeValueW(string system, string name, out long id);
        [StructLayout(LayoutKind.Sequential, Pack = 4)]
        public struct Privilege { public uint Count; public long Id; public uint Attributes; }
        [DllImport("advapi32.dll", SetLastError = true)]
        public static extern bool AdjustTokenPrivileges(IntPtr token, bool none, ref Privilege p, int size, IntPtr old, IntPtr oldSize);
        [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
        public struct Version { public int Size, Major, Minor, Build, Platform; [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 128)] public string Pack; }
        [DllImport("ntdll.dll")]
        public static extern int RtlGetVersion(ref Version v);

        [UnmanagedFunctionPointer(CallingConvention.StdCall)]
        public delegate uint WimMessage(uint what, IntPtr w, IntPtr l, IntPtr user);
        const string W = "wimgapi.dll";
        [DllImport(W, CharSet = CharSet.Unicode, SetLastError = true)]
        public static extern IntPtr WIMCreateFile(string path, uint access, uint how, uint flags, uint compression, out uint result);
        [DllImport(W, CharSet = CharSet.Unicode, SetLastError = true)]
        public static extern bool WIMSetTemporaryPath(IntPtr wim, string path);
        [DllImport(W, CharSet = CharSet.Unicode, SetLastError = true)]
        public static extern bool WIMSetReferenceFile(IntPtr wim, string path, uint flags);
        [DllImport(W, CharSet = CharSet.Unicode, SetLastError = true)]
        public static extern bool WIMExtractImagePath(IntPtr image, string from, string to, uint flags);
        [DllImport(W, SetLastError = true)]
        public static extern IntPtr WIMLoadImage(IntPtr wim, uint index);
        [DllImport(W, CharSet = CharSet.Unicode, SetLastError = true)]
        public static extern bool WIMApplyImage(IntPtr image, string path, uint flags);
        [DllImport(W, SetLastError = true)]
        public static extern uint WIMRegisterMessageCallback(IntPtr wim, WimMessage back, IntPtr user);
        [DllImport(W, SetLastError = true)]
        public static extern bool WIMUnregisterMessageCallback(IntPtr wim, WimMessage back);
        [DllImport(W, SetLastError = true)]
        public static extern bool WIMCloseHandle(IntPtr h);

        [UnmanagedFunctionPointer(CallingConvention.StdCall)]
        [return: MarshalAs(UnmanagedType.U1)]
        public delegate bool FormatMessage(int command, int sub, IntPtr info);
        [DllImport("fmifs.dll", CharSet = CharSet.Unicode)]
        public static extern void FormatEx(string root, int media, string system, string label, [MarshalAs(UnmanagedType.U1)] bool quick, int cluster, FormatMessage back);
    }

    static class Flash
    {
        public const long MiB = 1 << 20, GiB = 1 << 30, EspAt = MiB, EspSize = 200 * MiB, MsrSize = 128 * MiB, WindowsAt = EspAt + EspSize + MsrSize, Edge = MiB,
                          Smallest = 14 * GiB, DataMin = GiB;
        public const int CMin = 13, CDefault = 32, Block = 4 << 20;
        static readonly Guid EspType = new Guid("C12A7328-F81F-11D2-BA4B-00A0C93EC93B"), MsrType = new Guid("E3C9E316-0B5C-4DB8-817D-F92DF00215AE"),
                             BasicType = new Guid("EBD0A0A2-B9E5-4433-87C0-68B6B72699C7");
        const uint Read = 0x80000000, Write = 0x40000000, ShareAll = 3, OpenExisting = 3;
        public static readonly string[] Steps = { "检查系统包", "先在电脑上做好系统", "核对做好的系统", "清掉卡上旧的分区", "写启动分区", "写进卡里", "从卡上读回来核对", "打开启动分区" };
        public const int FirstOnCard = 3, Writes = 5, ReadsBack = 6;                    // before the first of them the card is as it was
        public static volatile bool Stopped;
        public static Action<string> Log = delegate { };

        // Signs of life for the window and the log. Several steps have no per cent, and that of Windows for unpacking can stand still for a long time.
        public static long Files, AllFiles;                                             // of the step that goes on; AllFiles 0: it does not count files
        public static long Written = -1, Taken = -1;                                    // bytes that the disk itself has written and read since the start; -1: it does not say
        public static long Orders;                                                      // in how many pieces it was told to write

        /// <summary>Asks the disk once a second how much it has really written.</summary>
        static Timer Watch(int number)
        {
            long written = -1, taken = 0, orders = 0;
            int busy = 0;
            Written = Taken = -1;
            Orders = 0;
            return new Timer(delegate
            {
                if (Interlocked.Exchange(ref busy, 1) != 0) return;                     // the last question has not been answered yet
                try
                {
                    using (var h = Open(@"\\.\PhysicalDrive" + number, 0))
                    {
                        byte[] d = h.IsInvalid ? null : Ask(h, 0x70020, null, 88);        // IOCTL_DISK_PERFORMANCE
                        if (d == null || d.Length < 48) return;
                        if (written < 0) { taken = BitConverter.ToInt64(d, 0); written = BitConverter.ToInt64(d, 8); orders = BitConverter.ToUInt32(d, 44); }
                        Orders = BitConverter.ToUInt32(d, 44) - orders;
                        Taken = BitConverter.ToInt64(d, 0) - taken;
                        Written = BitConverter.ToInt64(d, 8) - written;
                    }
                }
                finally { Interlocked.Exchange(ref busy, 0); }
            }, null, 0, 1000);
        }

        public static void Need(bool ok, string why) { if (!ok) throw new Stop(why); }
        public static Win32Exception Last() { return new Win32Exception(Marshal.GetLastWin32Error()); }
        static void Check() { Need(!Stopped, "已经停止"); }

        // ---- cards --------------------------------------------------------------------------------------
        static SafeFileHandle Open(string name, uint access)
        {
            return Native.CreateFileW(name, access, ShareAll, IntPtr.Zero, OpenExisting, 0, IntPtr.Zero);
        }

        static byte[] Ask(SafeFileHandle h, uint code, byte[] input, int size)
        {
            var to = new byte[size];
            int got;
            if (!Native.DeviceIoControl(h, code, input, input == null ? 0 : input.Length, to, size, out got, IntPtr.Zero)) return null;
            Array.Resize(ref to, got);
            return to;
        }

        static void Tell(SafeFileHandle h, uint code, byte[] input)
        {
            if (Ask(h, code, input, 0) == null) throw Last();
        }

        static string Text(byte[] d, int offsetAt)
        {
            int at = BitConverter.ToInt32(d, offsetAt), end = at;
            if (at <= 0 || at >= d.Length) return "";
            while (end < d.Length && d[end] != 0) end++;
            return Encoding.ASCII.GetString(d, at, end - at).Trim();
        }

        public class Volume { public string Name; public int Disk; public long At, Size; public List<string> Points = new List<string>(); }

        public static List<Volume> Volumes()
        {
            var all = new List<Volume>();
            var name = new StringBuilder(260);
            IntPtr find = Native.FindFirstVolumeW(name, name.Capacity);
            if (find == new IntPtr(-1)) return all;
            do
            {
                using (var h = Open(name.ToString().TrimEnd('\\'), 0))
                {
                    if (h.IsInvalid) continue;
                    byte[] d = Ask(h, 0x560000, null, 8 + 24 * 32);                     // IOCTL_VOLUME_GET_VOLUME_DISK_EXTENTS
                    if (d == null || d.Length < 32) continue;
                    var names = new char[4096];
                    int got;
                    var points = new List<string>();
                    if (Native.GetVolumePathNamesForVolumeNameW(name.ToString(), names, names.Length, out got))
                        points.AddRange(new string(names, 0, got).Split(new[] { '\0' }, StringSplitOptions.RemoveEmptyEntries));
                    for (int i = 0; i < BitConverter.ToInt32(d, 0) && 8 + 24 * i + 24 <= d.Length; i++)
                        all.Add(new Volume { Name = name.ToString(), Disk = BitConverter.ToInt32(d, 8 + 24 * i), At = BitConverter.ToInt64(d, 16 + 24 * i),
                                             Size = BitConverter.ToInt64(d, 24 + 24 * i), Points = points });
                }
            } while (Native.FindNextVolumeW(find, name, name.Capacity));
            Native.FindVolumeClose(find);
            return all;
        }

        static string Drive(string path) { return (Path.GetPathRoot(path) ?? "").TrimEnd('\\').ToUpperInvariant(); }

        /// <summary>What Windows says about one disk, and why it cannot be used (null: it can). No such disk: null.</summary>
        public static Disk Look(int number, List<Volume> volumes)
        {
            using (var h = Open(@"\\.\PhysicalDrive" + number, Read))
            {
                if (h.IsInvalid) return null;
                byte[] d = Ask(h, 0x2D1400, new byte[12], 1024);                        // IOCTL_STORAGE_QUERY_PROPERTY
                if (d == null || d.Length < 36) return null;
                int bus = BitConverter.ToInt32(d, 28);
                var disk = new Disk { Number = number, Removable = d[10] != 0, Model = (Text(d, 12) + " " + Text(d, 16)).Trim() };
                disk.Bus = bus == 7 ? "usb" : bus == 12 || bus == 13 ? "sd" : bus == 1 ? "scsi" : "";
                byte[] change = Ask(h, 0x2D0800, null, 4);                              // IOCTL_STORAGE_CHECK_VERIFY2: fails without a card
                if (change != null && change.Length == 4) disk.Changes = BitConverter.ToUInt32(change, 0);
                byte[] g = Ask(h, 0x700A0, null, 256);                                  // IOCTL_DISK_GET_DRIVE_GEOMETRY_EX
                int sector = 0;
                if (g != null && g.Length >= 32 && change != null) { sector = BitConverter.ToInt32(g, 20); disk.Bytes = BitConverter.ToInt64(g, 24); }
                byte[] l = Ask(h, 0x70050, null, 48 + 144 * 128);                       // IOCTL_DISK_GET_DRIVE_LAYOUT_EX
                if (l != null && l.Length >= 48)
                {
                    int style = BitConverter.ToInt32(l, 0);
                    for (int i = 0; i < BitConverter.ToInt32(l, 4) && 48 + 144 * i + 144 <= l.Length; i++)
                        if (style == 1 || (style == 0 && l[48 + 144 * i + 32] != 0)) disk.Partitions++;
                    if (style == 1) { var id = new byte[16]; Array.Copy(l, 8, id, 0, 16); disk.Table = new Guid(id); }
                }
                bool system = false, here = false;
                foreach (var v in volumes)
                    if (v.Disk == number)
                        foreach (var p in v.Points)
                        {
                            disk.Letters.Add(p.TrimEnd('\\'));
                            system |= Drive(p) == Drive(Environment.SystemDirectory);
                            here |= Drive(p) == Drive(AppDomain.CurrentDomain.BaseDirectory);
                        }
                bool card = disk.Removable && disk.Bus != "";
#if TEST
                card = bus == 15;                                                       // the test program writes to virtual disks only
#endif
                if (system) disk.WhyNot = "电脑的系统在这个盘上";
                else if (!card) disk.WhyNot = "这不是内存卡或读卡器";
                else if (disk.Bytes == 0) disk.WhyNot = "读卡器里没有卡";
                else if (here) disk.WhyNot = "这个工具自己就在这张卡上，请先复制到电脑里";
                else if (Ask(h, 0x70024, null, 0) == null && Marshal.GetLastWin32Error() == 19) disk.WhyNot = "卡是写保护的，请把卡套侧面的小开关拨到解锁";
                else if (sector != 512) disk.WhyNot = "这种卡的格式不支持";
                else if (disk.Bytes < Smallest) disk.WhyNot = "卡太小，至少要 16 GB";
                return disk;
            }
        }

        /// <summary>Every card in a reader, also what cannot be used, for the list on the screen.</summary>
        public static List<Disk> Cards()
        {
            var all = new List<Disk>();
            var volumes = Volumes();
            for (int i = 0; i < 64; i++)
            {
                var d = Look(i, volumes);
                if (d != null && d.Removable && d.Bus != "" && d.Bytes != 0 && d.WhyNot != "电脑的系统在这个盘上") all.Add(d);
            }
            return all;
        }

        /// <summary>Where C: and D: go. cGiB counts only if there is a D:.</summary>
        public static long[] Layout(long size, int cGiB, bool data)
        {
            long room = (size - Edge) / MiB * MiB - WindowsAt, windows = data ? Math.Min(cGiB * GiB, room) : room;
            Need(windows >= CMin * GiB - WindowsAt, "C 盘太小，装不下系统");
            Need(!data || room - windows >= DataMin, "分给 C 盘以后，剩下的不够做 D 盘");
            return new[] { windows, data ? room - windows : 0 };
        }

        // ---- the package --------------------------------------------------------------------------------
        // What v0.2.0 to v0.2.2 made (listing_sha256 of the four kinds): their timer extension stops Windows at every start with a blue screen
        static readonly string[] Broken = { "9bae54649000820555db64d6a664d418fa4cf232d86e20d41feaa736f41b9c6e",
            "7252ebaae00f63c7c4ceffa97aa1fc16621d64bade1080132dfde904e230d4a1",
            "93baa35ecfa2ad55b7a79b04b5ef211f77f55d8609a258efb4f5799ccce8a8cf",
            "f75a8b8da4dcb0f90faba21f22dc36a61e4df7d292a84e69a15d78d96f4171fc" };

        public static Dictionary<string, object> Package(string folder)
        {
            Dictionary<string, object> p;
            try { p = (Dictionary<string, object>)new JavaScriptSerializer().DeserializeObject(File.ReadAllText(Path.Combine(folder, @"系统\package.json"), Encoding.UTF8)); }
            catch (Exception e)
            {
                if (e is IOException || e is UnauthorizedAccessException) throw new Stop("系统包不完整：找不到 系统\\package.json。请重新复制整个刷机包");
                throw new Stop("系统包不完整：系统\\package.json 坏了。请重新复制整个刷机包");
            }
            Need(p.ContainsKey("format") && (Convert.ToInt32(p["format"]) == 2 || Convert.ToInt32(p["format"]) == 3), "这个系统包是给别的版本的工具用的");
            object about, listing;
            if (p.TryGetValue("windows", out about) && about is Dictionary<string, object> && ((Dictionary<string, object>)about).TryGetValue("listing_sha256", out listing))
                Need(Array.IndexOf(Broken, listing as string) < 0, "这个系统包是旧版工具做的，刷进去一开机就会蓝屏。请删掉“系统”文件夹，再打开这个工具重新做一次");
            return p;
        }

        public static Dictionary<string, object> Sub(Dictionary<string, object> d, string name) { return (Dictionary<string, object>)d[name]; }
        static string Hex(byte[] d) { return BitConverter.ToString(d).Replace("-", "").ToLowerInvariant(); }
        static string At(string folder, object name) { return Path.Combine(folder, ((string)name).Replace('/', '\\')); }

        static void CheckPackage(string folder, Dictionary<string, object> p, Action<double> progress)
        {
            long total = 0, done = 0;
            var files = new List<KeyValuePair<string, Dictionary<string, object>>>();
            foreach (var x in Sub(p, "files"))
                if (x.Key.StartsWith("系统/"))                                          // the rest are the programs of the Linux version
                {
                    files.Add(new KeyValuePair<string, Dictionary<string, object>>(x.Key, (Dictionary<string, object>)x.Value));
                    total += Convert.ToInt64(files[files.Count - 1].Value["bytes"]);
                }
            var block = new byte[Block];
            foreach (var x in files)
            {
                var file = new FileInfo(At(folder, x.Key));
                Need(file.Exists && file.Length == Convert.ToInt64(x.Value["bytes"]), "系统包不完整：" + x.Key + "。请重新复制整个刷机包");
                using (var h = SHA256.Create())
                using (var f = file.OpenRead())
                {
                    int n;
                    while ((n = f.Read(block, 0, block.Length)) > 0) { Check(); h.TransformBlock(block, 0, n, null, 0); done += n; progress((double)done / total); }
                    h.TransformFinalBlock(block, 0, 0);
                    Need(Hex(h.Hash) == (string)x.Value["sha256"], "系统包里的 " + x.Key + " 坏了。请重新复制整个刷机包");
                }
            }
        }

        // ---- the disk -----------------------------------------------------------------------------------
        static void Put(SafeFileHandle disk, byte[] data, int size, long at)
        {
            int n;
            if (!Native.SetFilePointerEx(disk, at, IntPtr.Zero, 0) || !Native.WriteFile(disk, data, size, out n, IntPtr.Zero)) throw Last();
            Need(n == size, "写卡的时候出错，卡可能坏了");
        }

        static void Get(SafeFileHandle disk, byte[] data, int size, long at)
        {
            int n;
            if (!Native.SetFilePointerEx(disk, at, IntPtr.Zero, 0) || !Native.ReadFile(disk, data, size, out n, IntPtr.Zero)) throw Last();
            Need(n == size, "读卡的时候出错，卡可能坏了");
        }

        /// <summary>Locks and dismounts; the volume stays locked until the handle is closed. Nothing is forced.</summary>
        static SafeFileHandle Lock(Volume v, int seconds = 5)
        {
            var h = Open(v.Name.TrimEnd('\\'), Read | Write);
            if (h.IsInvalid) throw Last();
            for (int i = 0; Ask(h, 0x90018, null, 0) == null; i++)                      // FSCTL_LOCK_VOLUME
            {
                bool stop = seconds > 5 && Stopped;                                     // emptying a card goes on after a stop
                if (i == 4 * seconds || stop)
                {
                    h.Dispose();
                    Need(!stop, "已经停止");
                    throw new Stop("有程序正在用这张卡" + (v.Points.Count > 0 ? "（" + v.Points[0].TrimEnd('\\') + "）" : "") + "。请关掉打开着卡的窗口，再试一次");
                }
                Thread.Sleep(250);
            }
            Ask(h, 0x90020, null, 0);                                                   // FSCTL_DISMOUNT_VOLUME
            return h;
        }

        static void Empty(SafeFileHandle disk, int number, long size)
        {
            var locks = new List<SafeFileHandle>();
            try
            {
                foreach (var v in Volumes()) if (v.Disk == number) locks.Add(Lock(v));
                Ask(disk, 0x7C100, null, 0);                                            // IOCTL_DISK_DELETE_DRIVE_LAYOUT; an empty card has none
                Ask(disk, 0x70140, null, 0);                                            // IOCTL_DISK_UPDATE_PROPERTIES
            }
            finally { foreach (var h in locks) h.Dispose(); }
            var zero = new byte[MiB];
            foreach (long at in new[] { 0, size - Edge }) Put(disk, zero, zero.Length, at);
            Ask(disk, 0x70140, null, 0);
        }

        static void SetTable(SafeFileHandle disk, Guid id, List<Part> parts, bool letters)
        {
            var d = new byte[48 + 144 * parts.Count];
            BitConverter.GetBytes(1).CopyTo(d, 0);
            BitConverter.GetBytes(parts.Count).CopyTo(d, 4);
            id.ToByteArray().CopyTo(d, 8);
            BitConverter.GetBytes(128).CopyTo(d, 40);
            for (int i = 0; i < parts.Count; i++)
            {
                int at = 48 + 144 * i;
                BitConverter.GetBytes(1).CopyTo(d, at);
                BitConverter.GetBytes(parts[i].At).CopyTo(d, at + 8);
                BitConverter.GetBytes(parts[i].Size).CopyTo(d, at + 16);
                BitConverter.GetBytes(i + 1).CopyTo(d, at + 24);
                d[at + 28] = 1;
                parts[i].Type.ToByteArray().CopyTo(d, at + 32);
                parts[i].Id.ToByteArray().CopyTo(d, at + 48);
                // no drive letter while the work goes on, so the desktop does not ask to format what is not ready
                BitConverter.GetBytes(!letters && parts[i].Type == BasicType ? 0x8000000000000000UL : 0UL).CopyTo(d, at + 64);
                Encoding.Unicode.GetBytes(parts[i].Name).CopyTo(d, at + 72);
            }
            Tell(disk, 0x7C054, d);                                                     // IOCTL_DISK_SET_DRIVE_LAYOUT_EX
            Tell(disk, 0x70140, null);
        }

        static void CheckTable(SafeFileHandle disk, Guid id, List<Part> parts)
        {
            byte[] l = Ask(disk, 0x70050, null, 48 + 144 * 128);
            Need(l != null && BitConverter.ToInt32(l, 0) == 1 && BitConverter.ToInt32(l, 4) == parts.Count, "读回来的分区表不对");
            var guid = new byte[16];
            Array.Copy(l, 8, guid, 0, 16);
            Need(new Guid(guid) == id, "读回来的分区表不对");
            for (int i = 0; i < parts.Count; i++)
            {
                Array.Copy(l, 48 + 144 * i + 48, guid, 0, 16);
                Need(BitConverter.ToInt64(l, 56 + 144 * i) == parts[i].At && BitConverter.ToInt64(l, 64 + 144 * i) == parts[i].Size && new Guid(guid) == parts[i].Id, "读回来的分区表不对");
            }
        }

        static Volume Wait(int number, long at)
        {
            for (int i = 0; i < 120; i++)
            {
                foreach (var v in Volumes()) if (v.Disk == number && v.At == at) return v;
                Thread.Sleep(250);
            }
            throw new Stop("电脑没有认出新的分区。请拔下卡重新插一次再试；还不行就重新启动电脑");
        }

        /// <summary>The first free drive letter; the card keeps it. (Windows gives none by itself once one has been taken away.)</summary>
        static string Mount(Volume v)
        {
            foreach (string p in v.Points) if (p.Length == 3) return p;
            uint used = Native.GetLogicalDrives();
            for (char c = 'D'; c <= 'Z'; c++)
                if ((used & 1u << (c - 'A')) == 0 && Native.SetVolumeMountPointW(c + ":\\", v.Name)) return c + ":\\";
            throw new Stop("电脑没有空的盘符了，请拔掉几个 U 盘再试");
        }

        static void Format(string root, bool removable, string system, string label, int cluster)
        {
            int answer = -1;
            Native.FormatMessage back = delegate(int command, int sub, IntPtr info)
            {
                if (command == 11) answer = Marshal.ReadByte(info);                     // FCC_DONE
                else if (command != 0) Log("format " + system + ": message " + command);
                return true;
            };
            Native.FormatEx(root, removable ? 11 : 12, system, label, true, cluster, back);
            GC.KeepAlive(back);
            uint serial, longest, flags, sectors, bytes, free, total;
            var name = new StringBuilder(64);
            bool ok = Native.GetVolumeInformationW(root, null, 0, out serial, out longest, out flags, name, name.Capacity);
            Log("format " + root + " " + system + " -> " + answer + " " + name);
            Need(answer == 1 && ok && name.ToString().Equals(system, StringComparison.OrdinalIgnoreCase), "在电脑上格式化没有成功，请重新启动电脑再试一次");
            Need(cluster == 0 || (Native.GetDiskFreeSpaceW(root, out sectors, out bytes, out free, out total) && sectors * bytes == cluster), "格式化的结果不对");
        }

        static void Privileges()
        {
            IntPtr token;
            if (!Native.OpenProcessToken(Native.GetCurrentProcess(), 0x28, out token)) throw Last();
            try
            {
                foreach (string name in new[] { "SeBackupPrivilege", "SeRestorePrivilege", "SeSecurityPrivilege", "SeTakeOwnershipPrivilege" })
                {
                    var p = new Native.Privilege { Count = 1, Attributes = 2 };
                    if (!Native.LookupPrivilegeValueW(null, name, out p.Id)) throw Last();
                    Need(Native.AdjustTokenPrivileges(token, false, ref p, 0, IntPtr.Zero, IntPtr.Zero) && Marshal.GetLastWin32Error() == 0, "没有管理员权限，写不了卡");
                }
            }
            finally { Native.CloseHandle(token); }
        }

        static void Apply(string file, string rest, uint index, long entries, string root, Action<double> progress)
        {
            uint result;
            string tmp = Path.Combine(Path.GetTempPath(), "mocha-flash-" + Guid.NewGuid().ToString("N"));
            Directory.CreateDirectory(tmp);
            IntPtr wim = IntPtr.Zero, image = IntPtr.Zero;
            int errors = 0;
            long said = -1;
            AllFiles = entries;
            Native.WimMessage back = delegate(uint what, IntPtr w, IntPtr l, IntPtr user)
            {
                // The per cent of Windows is not good for this: it can stand still for minutes at the beginning and at the end. (Rufus does without it too.)
                // The files are counted instead; some folders come twice. If none are reported, its per cent is better than nothing.
                if (what == 0x9479) progress(Math.Min(.99, (double)Interlocked.Increment(ref Files) / Math.Max(1, entries)));                // WIM_MSG_PROCESS: one more file
                else if (what == 0x9478)                                                // WIM_MSG_PROGRESS
                {
                    long n = w.ToInt64();
                    if (n / 10 != said) { said = n / 10; Log("Windows says " + n + " % at " + Interlocked.Read(ref Files) + " of " + entries + " files"); }
                    if (Interlocked.Read(ref Files) == 0) progress(Math.Min(.99, n / 100.0));
                }
                else if (what == 0x947F) { errors++; Log("wimgapi: " + new Win32Exception(l.ToInt32()).Message + " " + Marshal.PtrToStringUni(w)); }      // WIM_MSG_ERROR
                return Stopped ? 0xFFFFFFFF : 0;                                        // WIM_MSG_ABORT_IMAGE
            };
            try
            {
                wim = Native.WIMCreateFile(file, Read, OpenExisting, 0, 0, out result);
                if (wim == IntPtr.Zero) throw Last();
                if (!Native.WIMSetTemporaryPath(wim, tmp)) throw Last();
                if (Native.WIMRegisterMessageCallback(wim, back, IntPtr.Zero) == 0xFFFFFFFF) throw Last();
                if (rest != null && !Native.WIMSetReferenceFile(wim, rest, 0x00010000)) throw Last();      // WIM_REFERENCE_APPEND: what the small one does not have is in the image of the user
                image = Native.WIMLoadImage(wim, index);
                if (image == IntPtr.Zero) throw Last();
                bool ok = Native.WIMApplyImage(image, root, 0);
                var why = Last();
                Check();
                Log("WIMApplyImage -> " + ok + (ok ? "" : " " + why.NativeErrorCode + " " + why.Message) + ", errors " + errors);
                if (!ok) throw why;
                Need(errors == 0, "有 " + errors + " 个文件没有写成，可能是杀毒软件拦住了。请先关掉实时防护，再试一次");
            }
            finally
            {
                if (image != IntPtr.Zero) Native.WIMCloseHandle(image);
                if (wim != IntPtr.Zero) { Native.WIMUnregisterMessageCallback(wim, back); Native.WIMCloseHandle(wim); }
                GC.KeepAlive(back);
                try { Directory.Delete(tmp, true); } catch (IOException) { } catch (UnauthorizedAccessException) { }
            }
        }

        static Stream Unpacked(string file)
        {
            Stream f = File.OpenRead(file);
            return file.EndsWith(".gz") ? new GZipStream(f, CompressionMode.Decompress) : f;
        }

        /// <summary>Reads every file of the list back and compares size and SHA-1. Names that lead to the same file are read once.</summary>
        public static int Compare(string list, string root, Action<double> progress)
        {
            var rows = new List<string[]>();
            long total = 0, done = 0;
            using (var r = new StreamReader(Unpacked(list), Encoding.UTF8))
                for (string line; (line = r.ReadLine()) != null;)
                {
                    rows.Add(line.Split(new[] { '\t' }, 3));
                    total += long.Parse(rows[rows.Count - 1][1]) + 65536;
                }
            Need(rows.Count > 0, "系统包里的文件清单是空的");
            AllFiles = rows.Count;
            rows.Sort(delegate(string[] a, string[] b) { return string.CompareOrdinal(a[2], b[2]); });
            var seen = new Dictionary<ulong, string>();
            var block = new byte[1 << 20];
            int bad = 0;
            foreach (var row in rows)
            {
                Check();
                long size = long.Parse(row[1]);
                string path = @"\\?\" + root.TrimEnd('\\') + row[2].Replace('/', '\\'), wrong = null;
                using (var h = Native.CreateFileW(path, Read, 7, IntPtr.Zero, OpenExisting, 0x0A200000, IntPtr.Zero))      // backup, sequential, do not follow links
                {
                    var info = new uint[13];
                    if (h.IsInvalid) wrong = Last().Message;
                    else if (!Native.GetFileInformationByHandle(h, info)) wrong = Last().Message;
                    else if (((long)info[8] << 32 | info[9]) != size) wrong = "size " + ((long)info[8] << 32 | info[9]);
                    else if (size > 0)
                    {
                        ulong id = (ulong)info[11] << 32 | info[12];
                        string hash;
                        if (!seen.TryGetValue(id, out hash))
                        {
                            using (var sha = new SHA1Cng())
                            {
                                int n = 0;
                                long at = 0;
                                while (at < size && Native.ReadFile(h, block, block.Length, out n, IntPtr.Zero) && n > 0)
                                {
                                    Check();
                                    sha.TransformBlock(block, 0, n, null, 0);
                                    at += n;
                                    progress(Math.Min(.99, (double)(done + at) / total));
                                }
                                if (at != size) wrong = "read " + at + " of " + size;
                                sha.TransformFinalBlock(block, 0, 0);
                                hash = Hex(sha.Hash);
                            }
                            seen[id] = hash;
                        }
                        if (wrong == null && hash != row[0]) wrong = "content";
                    }
                }
                if (wrong != null && ++bad <= 20) Log("differs: " + row[2] + ": " + wrong);
                done += size + 65536;
                Files++;
                progress(Math.Min(.99, (double)done / total));
            }
            Need(bad == 0, "在电脑上做好的系统有 " + bad + " 个文件和系统包不一样，可能是杀毒软件动过它们。请先关掉实时防护，再试一次");
            progress(1);
            return rows.Count;
        }

        // ---- the work -----------------------------------------------------------------------------------
        public class Result { public int Files, Again; public double Seconds; }

        /// <summary>say(step, part or -1). Emptied tells after an error whether the card has lost what was on it.</summary>
        public static bool Emptied;
#if TEST
        public static Func<long, bool> Spoil = delegate { return false; };              // a card that gives something else back at this place
#endif

        /// <summary>What the system takes on the disk: a content that is there under several names counts once.</summary>
        static long RoomFor(string list)
        {
            var seen = new HashSet<string>();
            long sum = 0;
            using (var r = new StreamReader(Unpacked(list), Encoding.UTF8))
                for (string line; (line = r.ReadLine()) != null;)
                {
                    var x = line.Split(new[] { '\t' }, 3);
                    if (seen.Add(x[0])) sum += (long.Parse(x[1]) + 4095) / 4096 * 4096;
                }
            return sum + GiB;
        }

        /// <summary>Marks the MiB of the disk that the file system of this partition uses.</summary>
        static void Used(bool[] used, Part part, Volume v)
        {
            Action<long, long> mark = delegate(long from, long to) { for (long i = (part.At + from) / MiB; i <= (part.At + to - 1) / MiB; i++) used[i] = true; };
            uint sectors, bytes, free, total;
            if (!Native.GetDiskFreeSpaceW(v.Name, out sectors, out bytes, out free, out total)) throw Last();
            long cluster = (long)sectors * bytes;
            using (var h = Open(v.Name.TrimEnd('\\'), Read))
            {
                if (h.IsInvalid) throw Last();
                byte[] start = Ask(h, 0x90234, null, 8);                                // FSCTL_GET_RETRIEVAL_POINTER_BASE: where the first cluster is, in sectors
                byte[] map = Ask(h, 0x9006F, new byte[8], (int)(part.Size / cluster / 8 + 32));      // FSCTL_GET_VOLUME_BITMAP
                Need(start != null && start.Length == 8 && map != null && map.Length > 16, "电脑上做好的系统读不出来，请重新启动电脑再试一次");
                long first = BitConverter.ToInt64(start, 0) * bytes, count = BitConverter.ToInt64(map, 8);
                Need(BitConverter.ToInt64(map, 0) == 0 && first + count * cluster <= part.Size && map.Length >= 16 + (count + 7) / 8, "电脑上做好的系统读不出来，请重新启动电脑再试一次");
                mark(0, Math.Max(first, MiB));
                mark(part.Size - MiB, part.Size);                                       // NTFS keeps a second boot sector behind the last cluster
                long n = 0;
                for (long i = 0; i < count; i++)
                {
                    if ((i & 7) == 0 && map[16 + (i >> 3)] == 0) { i += 7; continue; }
                    if ((map[16 + (i >> 3)] >> (int)(i & 7) & 1) == 0) continue;
                    n++;
                    mark(first + i * cluster, first + (i + 1) * cluster);
                }
                Log(part.Name + ": " + n + " of " + count + " clusters of " + cluster + " bytes, the first at " + first);
            }
        }

        /// <summary>C: and D: in a file on this computer, compared with the package. The card is only looked at.</summary>
        static DiskFile Prepare(string folder, Dictionary<string, object> windows, Disk card, List<Part> parts, Action<int> at, Action<int, double> say, out List<Piece> pieces, out int files)
        {
            string list = At(folder, windows["hashes"]);
            long need = RoomFor(list), most;
            var places = DiskFile.Places(folder, card.Number, need, out most);
            Need(places.Count > 0, "电脑上要空出 " + Math.Ceiling(need / 1e9) + " GB 才能先把系统做好，现在最空的盘只有 " + (most / 1e9).ToString("F1") + " GB。请清理一下再试。写完会自动删掉");
            DiskFile image = null;
            for (int i = 0; image == null; i++)
                try { image = new DiskFile(places[i], card.Bytes); }
                catch (Win32Exception e)
                {
                    Log(places[i] + ": " + e.NativeErrorCode + " " + e.Message);
                    Need(i + 1 < places.Count, "电脑上建不了临时的虚拟磁盘（" + e.Message.Trim() + "）。请重新启动电脑再试；还不行就换一台电脑");
                }
            var mounted = new List<string>();
            var locks = new List<SafeFileHandle>();
            try
            {
                parts = parts.FindAll(delegate(Part q) { return q.Type == BasicType; });
                var volumes = new List<Volume>();
                SafeFileHandle disk = null;
                try
                {
                    for (int i = 0; (disk = Open(@"\\.\PhysicalDrive" + image.Number, Read | Write)).IsInvalid; i++)
                    {
                        if (i == 40) throw Last();
                        Check();
                        Thread.Sleep(250);
                    }
                    var online = new byte[40];                                          // some computers keep new disks off, or read-only
                    BitConverter.GetBytes(40).CopyTo(online, 0);
                    BitConverter.GetBytes(3L).CopyTo(online, 16);
                    Ask(disk, 0x7C0F4, online, 0);                                      // IOCTL_DISK_SET_DISK_ATTRIBUTES
                    var id = Guid.NewGuid();                                            // other numbers than on the card: two disks with the same one get in each other's way
                    Make(disk, id);
                    SetTable(disk, id, parts.ConvertAll(delegate(Part q) { return new Part { At = q.At, Size = q.Size, Type = q.Type, Id = Guid.NewGuid(), Name = q.Name }; }), false);
                    foreach (var q in parts) volumes.Add(Wait(image.Number, q.At));
                }
                finally { if (disk != null) disk.Dispose(); }
                foreach (var v in volumes)
                {
                    string root = Mount(v);
                    mounted.Add(root);
                    if (mounted.Count == 1) Format(root, false, "NTFS", "Windows", 4096); else Format(root, false, "exFAT", "DATA", 0);
                }
                Apply(At(folder, windows["file"]), windows.ContainsKey("base") ? At(folder, windows["base"]) : null, Convert.ToUInt32(windows["index"]), Convert.ToInt64(windows["entries"]), mounted[0], delegate(double x) { say(1, x); });

                at(2);
                files = Compare(list, mounted[0], delegate(double x) { say(2, x); });
                foreach (string m in mounted) Native.DeleteVolumeMountPointW(m);
                mounted.Clear();
                foreach (var v in volumes) locks.Add(Lock(v, 60));                      // flushes, and nobody gets in again before it is read-only
                image.Freeze();
                foreach (var h in locks) h.Dispose();
                locks.Clear();

                var used = new bool[card.Bytes / MiB + 1];
                foreach (var q in parts) Used(used, q, Wait(image.Number, q.At));
                pieces = new List<Piece>();
                var last = new List<Piece>();                                           // the beginnings of the partitions: before them nobody takes them for a file system
                for (long i = 0; i < used.Length; i++)
                {
                    if (!used[i]) continue;
                    bool head = parts.Exists(delegate(Part q) { return q.At == i * MiB; });
                    var before = pieces.Count > 0 ? pieces[pieces.Count - 1] : null;
                    if (head) last.Add(new Piece { At = i * MiB, Size = (int)MiB });
                    else if (before != null && before.At + before.Size == i * MiB && before.Size < Block) before.Size += (int)MiB;
                    else pieces.Add(new Piece { At = i * MiB, Size = (int)MiB });
                }
                pieces.AddRange(last);
                return image;
            }
            catch
            {
                foreach (string m in mounted) Native.DeleteVolumeMountPointW(m);
                foreach (var h in locks) h.Dispose();
                image.Dispose();
                throw;
            }
        }

        static void Make(SafeFileHandle disk, Guid id)
        {
            var create = new byte[24];
            BitConverter.GetBytes(1).CopyTo(create, 0);
            id.ToByteArray().CopyTo(create, 4);
            BitConverter.GetBytes(128).CopyTo(create, 20);
            Tell(disk, 0x7C058, create);                                                // IOCTL_DISK_CREATE_DISK
            Tell(disk, 0x70140, null);
        }

        /// <summary>One piece from the file to the card. A reader that loses a word now and then is asked again.</summary>
        static void Carry(SafeFileHandle from, SafeFileHandle card, Disk seen, Piece x, byte[] block)
        {
            Get(from, block, x.Size, x.At);
            using (var h = new SHA256Cng()) x.Hash = h.ComputeHash(block, 0, x.Size);
            for (int i = 0; ; i++)
                try { Put(card, block, x.Size, x.At); return; }
                catch (Win32Exception e)
                {
                    Log("writing at " + x.At / MiB + " MiB: " + e.NativeErrorCode + " " + e.Message);
                    if (i == 3) throw;
                    Thread.Sleep(1000);
                    Check();
                    Need(seen.Same(Look(seen.Number, Volumes())), "写的时候卡松了，或者读卡器断开过。请换一个 USB 口或者读卡器再试");
                }
        }

        static bool Right(SafeFileHandle card, Piece x, byte[] block)
        {
            for (int i = 0; ; i++)
                try { Get(card, block, x.Size, x.At); break; }
                catch (Win32Exception e)
                {
                    Log("reading at " + x.At / MiB + " MiB: " + e.NativeErrorCode + " " + e.Message);
                    if (i == 3) throw;
                    Thread.Sleep(1000);
                    Check();
                }
#if TEST
            if (Spoil(x.At)) block[0] ^= 1;
#endif
            byte[] hash;
            using (var h = new SHA256Cng()) hash = h.ComputeHash(block, 0, x.Size);
            for (int i = 0; i < hash.Length; i++) if (hash[i] != x.Hash[i]) return false;
            return true;
        }

        /// <summary>Reads everything back. Up to 8 wrong pieces are written once more, and then everything has to be right. Returns how many there were.</summary>
        static int ReadBack(SafeFileHandle from, SafeFileHandle card, Disk seen, List<Piece> pieces, long total, byte[] block, Action<double> progress)
        {
            int again = 0;
            for (int round = 0; ; round++)
            {
                var wrong = new List<Piece>();
                long done = 0;
                foreach (var x in pieces)
                {
                    Check();
                    if (!Right(card, x, block)) { wrong.Add(x); Log("differs at " + x.At / MiB + " MiB"); }
                    Need(wrong.Count <= 8 && (round == 0 || wrong.Count == 0), "从卡上读回来的东西和写进去的不一样（第 " + (x.At / 1e9).ToString("F1") + " GB 附近）。这张卡可能是坏的，或者容量是假的，请换一张卡");
                    done += x.Size;
                    progress((double)done / total);
                }
                if (wrong.Count == 0) return again;
                again = wrong.Count;
                foreach (var x in wrong) Carry(from, card, seen, x, block);
            }
        }

        public static Result Run(string folder, Disk seen, int cGiB, bool data, Action<int, double> say)
        {
            Stopped = Emptied = false;
            var watch = System.Diagnostics.Stopwatch.StartNew();
            var p = Package(folder);
            Action<int> at = delegate(int n) { Check(); Files = AllFiles = 0; say(n, -1); Log("  after " + (int)watch.Elapsed.TotalSeconds + " s; the card was written to " + Orders + " times"); };
            Written = Taken = -1;
            at(0);
            Privileges();
            CheckPackage(folder, p, delegate(double x) { say(0, x); });
            long[] sizes = Layout(seen.Bytes, cGiB, data);
            var esp = Sub(p, "esp");
            var ids = Sub(p, "ids");
            var table = new Guid((string)ids["disk"]);
            var parts = new List<Part> {
                new Part { At = EspAt, Size = EspSize, Type = EspType, Id = new Guid((string)ids["esp"]), Name = "EFI System Partition" },
                new Part { At = EspAt + EspSize, Size = MsrSize, Type = MsrType, Id = new Guid((string)ids["msr"]), Name = "Microsoft Reserved Partition" },
                new Part { At = WindowsAt, Size = sizes[0], Type = BasicType, Id = new Guid((string)ids["windows"]), Name = "Windows" } };
            if (data) parts.Add(new Part { At = WindowsAt + sizes[0], Size = sizes[1], Type = BasicType, Id = Guid.NewGuid(), Name = "Data" });
            Need(Convert.ToInt64(esp["bytes"]) == EspSize, "系统包里的启动分区大小不对");

            Native.SetErrorMode(0x8001);                                                // no boxes of Windows about a missing card
            Native.SetThreadExecutionState(0x80000001);                                 // stay awake
            var locks = new List<SafeFileHandle>();
            using (var disk = Open(@"\\.\PhysicalDrive" + seen.Number, Read | Write))
            using (Watch(seen.Number))
                try
                {
                    if (disk.IsInvalid) throw Last();
                    var now = Look(seen.Number, Volumes());
                    Need(seen.Same(now), "卡换过了，或者松动过。请回去重新选卡");
                    Need(now.WhyNot == null, now.WhyNot);
                    foreach (var v in Volumes()) if (v.Disk == seen.Number) Lock(v).Dispose();      // in use: say so now, not after minutes

                    at(1);
                    List<Piece> pieces;
                    int files, again;
                    using (var image = Prepare(folder, Sub(p, "windows"), seen, parts, at, say, out pieces, out files))
                    using (var from = Open(@"\\.\PhysicalDrive" + image.Number, Read))
                    {
                        if (from.IsInvalid) throw Last();
                        long total = 0, done = 0;
                        foreach (var x in pieces) total += x.Size;
                        Log(pieces.Count + " pieces, " + total / MiB + " MiB");

                        at(3);
                        Need(seen.Same(Look(seen.Number, Volumes())), "卡换过了，或者松动过。请回去重新选卡");
                        foreach (var v in Volumes()) if (v.Disk == seen.Number) Lock(v).Dispose();
                        Emptied = true;
                        Empty(disk, seen.Number, seen.Bytes);
                        var zero = new byte[MiB];
                        foreach (var q in parts) if (q.At != EspAt) Put(disk, zero, zero.Length, q.At);

                        at(4);
                        var first = new byte[512];
                        var block = new byte[Block];
                        using (var h = SHA256.Create())
                        using (var f = Unpacked(At(folder, esp["file"])))
                        {
                            for (long there = 0; there < EspSize; there += Block)
                            {
                                Check();
                                int have = 0, n;
                                while (have < Block && (n = f.Read(block, have, Block - have)) > 0) have += n;
                                Need(have == Block, "系统包里的启动分区坏了");
                                h.TransformBlock(block, 0, Block, null, 0);
                                if (there == 0) { Array.Copy(block, first, 512); Array.Clear(block, 0, 512); }
                                Put(disk, block, Block, EspAt + there);
                                say(4, (double)(there + Block) / EspSize);
                            }
                            h.TransformFinalBlock(block, 0, 0);
                            Need(f.ReadByte() < 0 && Hex(h.Hash) == (string)esp["sha256"], "系统包里的启动分区坏了");
                        }

                        at(5);
                        Make(disk, table);
                        SetTable(disk, table, parts, false);                            // without letters, so the desktop does not ask to format what is not ready
                        foreach (var q in parts) if (q.Type == BasicType) locks.Add(Lock(Wait(seen.Number, q.At), 30));      // ours alone until the end
                        foreach (var x in pieces)
                        {
                            Check();
                            Carry(from, disk, seen, x, block);
                            done += x.Size;
                            say(5, (double)done / total);
                        }
                        if (!Native.FlushFileBuffers(disk) && Marshal.GetLastWin32Error() != 1) throw Last();      // 1: this disk has nothing to flush

                        at(6);
                        again = ReadBack(from, disk, seen, pieces, total, block, delegate(double x) { say(6, x); });

                        at(7);
                        foreach (var h in locks) h.Dispose();
                        locks.Clear();
                        Put(disk, first, 512, EspAt);
                        if (!Native.FlushFileBuffers(disk) && Marshal.GetLastWin32Error() != 1) throw Last();
                        using (var h = SHA256.Create())
                        {
                            for (long there = 0; there < EspSize; there += Block) { Get(disk, block, Block, EspAt + there); h.TransformBlock(block, 0, Block, null, 0); }
                            h.TransformFinalBlock(block, 0, 0);
                            Need(Hex(h.Hash) == (string)esp["sha256"], "读回来的启动分区和系统包不一样，这张卡可能是坏的");
                        }
                    }
                    SetTable(disk, table, parts, true);
                    CheckTable(disk, table, parts);
                    foreach (var q in parts)
                        if (q.Type == BasicType)
                            try { Letter(seen.Number, q.At); }
                            catch (Stop e) { Log("no letter: " + e.Message); }           // the tablet does not need it
                    Log("done after " + (int)watch.Elapsed.TotalSeconds + " s; the card was written to " + Orders + " times, " + again + " pieces twice");
                    return new Result { Files = files, Again = again, Seconds = watch.Elapsed.TotalSeconds };
                }
                catch
                {
                    foreach (var h in locks) h.Dispose();
                    if (Emptied)
                        try { Empty(disk, seen.Number, seen.Bytes); }                   // not half a system
                        catch (Exception e) { Log("emptying: " + e.Message); }
                    throw;
                }
                finally { Native.SetThreadExecutionState(0x80000000); }
        }

#if TEST
        /// <summary>As versions 1.0 and 1.1 did it: every file straight to the card. Says how often and how much was written.</summary>
        public static long[] OldWay(string folder, Disk seen)
        {
            var p = Package(folder);
            var windows = Sub(p, "windows");
            var parts = new List<Part> { new Part { At = WindowsAt, Size = Layout(seen.Bytes, CMin, false)[0], Type = BasicType, Id = Guid.NewGuid(), Name = "Windows" } };
            var id = Guid.NewGuid();
            Privileges();
            using (var disk = Open(@"\\.\PhysicalDrive" + seen.Number, Read | Write))
            {
                Empty(disk, seen.Number, seen.Bytes);
                Make(disk, id);
                SetTable(disk, id, parts, false);
                var v = Wait(seen.Number, WindowsAt);
                string root = Mount(v);
                using (Watch(seen.Number))
                {
                    Thread.Sleep(1500);
                    Format(root, seen.Removable, "NTFS", "Windows", 4096);
                    Apply(At(folder, windows["file"]), null, Convert.ToUInt32(windows["index"]), Convert.ToInt64(windows["entries"]), root, delegate { });
                    using (var h = Open(v.Name.TrimEnd('\\'), Read | Write)) if (h.IsInvalid || !Native.FlushFileBuffers(h)) throw Last();
                    Thread.Sleep(2500);
                }
                Native.DeleteVolumeMountPointW(root);
                Empty(disk, seen.Number, seen.Bytes);
            }
            return new[] { Orders, Written };
        }
#endif

        /// <summary>Windows gives a letter by itself in most cases; that takes a moment.</summary>
        static void Letter(int number, long at)
        {
            for (int i = 0; i < 12; i++)
            {
                foreach (string x in Wait(number, at).Points) if (x.Length == 3) return;
                Thread.Sleep(250);
            }
            Mount(Wait(number, at));
        }

        /// <summary>null: the card can be taken out.</summary>
        public static string Eject(Disk seen)
        {
            var locks = new List<SafeFileHandle>();
            try
            {
                using (var disk = Open(@"\\.\PhysicalDrive" + seen.Number, Read | Write))
                {
                    if (disk.IsInvalid) return null;                                    // it is out already
                    foreach (var v in Volumes()) if (v.Disk == seen.Number) locks.Add(Lock(v));
                    Ask(disk, 0x2D4804, new byte[] { 0 }, 0);                           // IOCTL_STORAGE_MEDIA_REMOVAL: allowed
                    Ask(disk, 0x2D4808, null, 0);                                       // IOCTL_STORAGE_EJECT_MEDIA
                }
                return null;
            }
            catch (Stop e) { return e.Message; }
            catch (Win32Exception) { return null; }                                     // a volume that is gone
            finally { foreach (var h in locks) h.Dispose(); }
        }

        /// <summary>In words for the user.</summary>
        public static string Explain(Exception e)
        {
            if (e is Stop) return e.Message;
            var w = e as Win32Exception;
            int code = w != null ? w.NativeErrorCode : e is IOException ? e.HResult & 0xffff : 0;
            if (Array.IndexOf(new[] { 2, 6, 21, 23, 27, 31, 55, 121, 433, 483, 1117, 1167 }, code) >= 0) return "读写卡的时候出错：" + e.Message.Trim() + "。卡可能松了，或者坏了";
            if (code == 19) return "卡是写保护的，请把卡套侧面的小开关拨到解锁";
            if (code == 112 || code == 39) return "电脑的硬盘满了。请清理一下再试";
            if (code == 5) return "没有权限写这张卡。可能是杀毒软件拦住了，请先关掉它的“U 盘保护”再试";
            return "出错了：" + e.Message.Trim();
        }

        /// <summary>null: this Windows can do it.</summary>
        public static string Unfit()
        {
            var v = new Native.Version();
            v.Size = Marshal.SizeOf(v);
            Native.RtlGetVersion(ref v);
            return v.Build >= 15063 ? null : "这台电脑的 Windows 太旧，认不出内存卡上的几个分区。需要 Windows 10（1703）或更新的版本。";
        }
    }
}
