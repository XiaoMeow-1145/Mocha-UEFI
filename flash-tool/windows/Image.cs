// The whole card as a file on this computer: a virtual disk of the same size, of which only the used part takes room.
//
// Why: a card in a reader gets every small write at once, because Windows keeps nothing back for a disk that may be pulled out. A system is
// 50,000 files, and every one of them is several small writes in different places; that took an hour and more, and programs that look at new
// files could spoil it at the very end. Here the files go to the disk of the computer, are compared there, and the finished partitions go to
// the card from the front to the back in pieces of 4 MiB (Flash.Run).
using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.IO;
using System.Runtime.InteropServices;
using System.Text;
using System.Threading;
using Microsoft.Win32.SafeHandles;

namespace Mocha
{
    /// <summary>A piece of the disk that is in use, and what was in it when it went to the card.</summary>
    class Piece { public long At; public int Size; public byte[] Hash; }

    sealed class DiskFile : IDisposable
    {
        [DllImport("virtdisk.dll", CharSet = CharSet.Unicode)]
        static extern int CreateVirtualDisk(byte[] type, string path, uint access, IntPtr security, uint flags, uint more, byte[] parameters, IntPtr overlapped, out SafeFileHandle handle);
        [DllImport("virtdisk.dll", CharSet = CharSet.Unicode)]
        static extern int OpenVirtualDisk(byte[] type, string path, uint access, uint flags, IntPtr parameters, out SafeFileHandle handle);
        [DllImport("virtdisk.dll")]
        static extern int AttachVirtualDisk(SafeFileHandle handle, IntPtr security, uint flags, uint more, IntPtr parameters, IntPtr overlapped);
        [DllImport("virtdisk.dll")]
        static extern int DetachVirtualDisk(SafeFileHandle handle, uint flags, uint more);
        [DllImport("virtdisk.dll", CharSet = CharSet.Unicode)]
        static extern int GetVirtualDiskPhysicalPath(SafeFileHandle handle, ref int bytes, StringBuilder path);

        const string Prefix = "mocha-card-image-";
        const uint ReadOnly = 1, NoLetter = 2;
        SafeFileHandle handle;
        public string File;
        public int Number;

        static byte[] Kind()                                                            // VIRTUAL_STORAGE_TYPE: VHDX, of Microsoft
        {
            var d = new byte[20];
            BitConverter.GetBytes(3).CopyTo(d, 0);
            new Guid("EC984AEC-A0F9-47E9-901F-71415A66345B").ToByteArray().CopyTo(d, 4);
            return d;
        }

        static void Good(int code) { if (code != 0) throw new Win32Exception(code); }

        /// <summary>Folders on fixed disks of this computer with enough room, the one for temporary files first.</summary>
        public static List<string> Places(string folder, int card, long need, out long most)
        {
            var on = new HashSet<string>(StringComparer.OrdinalIgnoreCase);             // letters that belong to the card itself
            foreach (var v in Flash.Volumes()) if (v.Disk == card) foreach (string p in v.Points) on.Add(p);
            var all = new List<string> { Path.GetTempPath(), folder };
            foreach (var d in DriveInfo.GetDrives()) all.Add(d.Name);
            var good = new List<string>();
            var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            most = 0;
            foreach (string place in all)
                try
                {
                    var d = new DriveInfo(Path.GetPathRoot(Path.GetFullPath(place)));
                    if (on.Contains(d.Name) || d.DriveType != DriveType.Fixed || !d.IsReady || (d.DriveFormat != "NTFS" && d.DriveFormat != "ReFS")) continue;
                    foreach (string old in Directory.GetFiles(place, Prefix + "*.vhdx"))        // of a tool that was closed by force; one in use cannot be deleted
                        try { System.IO.File.Delete(old); } catch (IOException) { } catch (UnauthorizedAccessException) { }
                    if (!seen.Add(d.Name)) continue;
                    most = Math.Max(most, d.AvailableFreeSpace);
                    if (d.AvailableFreeSpace >= need) good.Add(place);
                }
                catch (IOException) { }
                catch (UnauthorizedAccessException) { }
                catch (ArgumentException) { }
            return good;
        }

        /// <summary>A new one, empty, attached without drive letters.</summary>
        public DiskFile(string place, long size)
        {
            File = Path.Combine(place, Prefix + Guid.NewGuid().ToString("N") + ".vhdx");
            var p = new byte[128];                                                      // CREATE_VIRTUAL_DISK_PARAMETERS, version 2, on 64 bits
            BitConverter.GetBytes(2).CopyTo(p, 0);
            BitConverter.GetBytes(size).CopyTo(p, 24);
            BitConverter.GetBytes(512).CopyTo(p, 36);                                   // sectors as a card has them
            BitConverter.GetBytes(512).CopyTo(p, 40);
            try
            {
                Good(CreateVirtualDisk(Kind(), File, 0, IntPtr.Zero, 0, 0, p, IntPtr.Zero, out handle));
                Attach(NoLetter);
            }
            catch { Dispose(); throw; }
        }

        void Attach(uint flags)
        {
            Good(AttachVirtualDisk(handle, IntPtr.Zero, flags, 0, IntPtr.Zero, IntPtr.Zero));      // it goes away with the handle, whatever happens to this program
            var path = new StringBuilder(260);
            int bytes = path.Capacity * 2;
            Good(GetVirtualDiskPhysicalPath(handle, ref bytes, path));
            Flash.Log(File + " is " + path);
            Number = int.Parse(path.ToString().Substring(@"\\.\PhysicalDrive".Length));
        }

        /// <summary>From now on nothing on this computer can change it.</summary>
        public void Freeze()
        {
            Good(DetachVirtualDisk(handle, 0, 0));
            handle.Dispose();
            Good(OpenVirtualDisk(Kind(), File, 0x00010000 | 0x00040000 | 0x00080000, 0, IntPtr.Zero, out handle));      // attach read-only, detach, get info
            Attach(ReadOnly | NoLetter);
        }

        public void Dispose()
        {
            if (handle != null && !handle.IsInvalid && !handle.IsClosed) { DetachVirtualDisk(handle, 0, 0); handle.Dispose(); }
            for (int i = 0; System.IO.File.Exists(File) && i < 20; i++)
                try { System.IO.File.Delete(File); }
                catch (IOException) { Thread.Sleep(250); }
                catch (UnauthorizedAccessException) { Thread.Sleep(250); }
        }
    }
}
