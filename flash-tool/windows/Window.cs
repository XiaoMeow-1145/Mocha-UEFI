// The window of the Windows version: (making the system package, if there is none ->) what one has to know -> where to -> which card -> the last question -> writing -> the end.
// The words are those of the Linux version (app/words.json, a resource of the program). The card is written by Flash.cs on a second thread.
using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Reflection;
using System.Text;
using System.Threading;
using System.Web.Script.Serialization;
using System.Windows;
using System.Windows.Automation;
using System.Windows.Controls;
using System.Windows.Markup;
using System.Windows.Media;
using System.Windows.Threading;
using Microsoft.Win32;

[assembly: AssemblyTitle("小米平板 1 刷系统工具")]
[assembly: AssemblyProduct("小米平板 1 刷系统工具")]
[assembly: AssemblyVersion("1.2.0.0")]
[assembly: AssemblyFileVersion("1.2.0.0")]

namespace Mocha
{
    class Window : System.Windows.Window
    {
        static readonly Dictionary<string, string> Icons = new Dictionary<string, string> {
            { "trash", "\uE74D" }, { "warning", "\uE7BA" }, { "tablet", "\uE70A" }, { "card", "\uE7F1" }, { "power", "\uE945" }, { "gear", "\uE713" }, { "wifi", "\uE701" },
            { "shield", "\uEA18" }, { "people", "\uE716" }, { "drive", "\uEDA2" }, { "tick", "\uE73E" }, { "cross", "\uEA39" }, { "good", "\uE930" }, { "back", "\uE72B" },
            { "wait", "\uE915" }, { "now", "\uE768" } };
        readonly Dictionary<string, object> words;
        readonly string folder;
        Dictionary<string, object> package;
        readonly ContentControl body = new ContentControl(), bottom = new ContentControl();
        readonly TextBlock heading = new TextBlock();
        readonly Button back;
        Action goBack;
        ScrollViewer scroll;
        DispatcherTimer timer;
        Thread work;
        string problem;

        // ---- building blocks ----------------------------------------------------------------------------
        static Brush Paint(string c) { var b = (Brush)new BrushConverter().ConvertFromString(c); b.Freeze(); return b; }

        void Colours(bool dark)
        {
            string[] names = { "Back", "Panel", "Line", "Soft", "Text", "Dim", "Accent", "OnAccent", "Red", "OnRed", "Green" };
            string[] c = dark ? new[] { "#202124", "#2B2C30", "#3A3B40", "#3A3B41", "#F2F2F3", "#ADAFB5", "#78AEED", "#10233B", "#FF938C", "#3B0A07", "#8FF0A4" }
                              : new[] { "#FAFAFB", "#FFFFFF", "#E2E3E7", "#E9EAEE", "#1F2023", "#5E6067", "#2A6FC9", "#FFFFFF", "#C01C28", "#FFFFFF", "#1B7F43" };
            for (int i = 0; i < names.Length; i++) Resources[names[i]] = Paint(c[i]);
        }

        static TextBlock Say(string text, double size = 14, string colour = "Text", bool bold = false)
        {
            var t = new TextBlock { Text = text, FontSize = size, TextWrapping = TextWrapping.Wrap, FontWeight = bold ? FontWeights.SemiBold : FontWeights.Normal };
            t.SetResourceReference(TextBlock.ForegroundProperty, colour);
            return t;
        }

        static TextBlock Glyph(string name, double size = 20, string colour = "Text")
        {
            var t = Say(Icons[name], size, colour);
            t.FontFamily = new FontFamily("Segoe Fluent Icons, Segoe MDL2 Assets");
            t.VerticalAlignment = VerticalAlignment.Center;
            t.HorizontalAlignment = HorizontalAlignment.Center;
            AutomationProperties.SetName(t, "");
            return t;
        }

        static StackPanel Stack(double gap, params UIElement[] items)
        {
            var s = new StackPanel();
            foreach (FrameworkElement e in items)
            {
                if (e == null) continue;
                if (s.Children.Count > 0) e.Margin = new Thickness(e.Margin.Left, gap, e.Margin.Right, e.Margin.Bottom);
                s.Children.Add(e);
            }
            return s;
        }

        static Grid Row(UIElement left, UIElement middle, double gap = 16)
        {
            var g = new Grid();
            g.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
            g.ColumnDefinitions.Add(new ColumnDefinition());
            ((FrameworkElement)middle).Margin = new Thickness(gap, 0, 0, 0);
            ((FrameworkElement)middle).VerticalAlignment = VerticalAlignment.Center;
            Grid.SetColumn(middle, 1);
            g.Children.Add(left);
            g.Children.Add(middle);
            return g;
        }

        /// <summary>Rows in one frame with lines between them.</summary>
        static Border Group(params UIElement[] rows)
        {
            var s = new StackPanel();
            foreach (var r in rows)
            {
                var b = new Border { Child = r, Padding = new Thickness(18, 13, 18, 13), BorderThickness = new Thickness(0, s.Children.Count == 0 ? 0 : 1, 0, 0) };
                b.SetResourceReference(Border.BorderBrushProperty, "Line");
                s.Children.Add(b);
            }
            var all = new Border { Child = s, CornerRadius = new CornerRadius(12), BorderThickness = new Thickness(1) };
            all.SetResourceReference(Border.BackgroundProperty, "Panel");
            all.SetResourceReference(Border.BorderBrushProperty, "Line");
            return all;
        }

        Button Press(string text, string style, Action action)
        {
            var b = new Button { Content = text, HorizontalAlignment = HorizontalAlignment.Center };
            b.SetResourceReference(StyleProperty, style);
            b.Click += delegate { action(); };
            return b;
        }

        void Show(string title, UIElement content, Button button, Action previous)
        {
            if (timer != null) { timer.Stop(); timer = null; }
            heading.Text = title;
            goBack = previous;
            back.Visibility = previous == null ? Visibility.Hidden : Visibility.Visible;
            body.Content = content;
            bottom.Content = button;
            scroll.ScrollToTop();
        }

        public static string Size(long n) { return n >= 10000000000 ? (n / 1e9).ToString("F0") + " GB" : n >= 1000000000 ? (n / 1e9).ToString("F1") + " GB" : (n / 1e6).ToString("F0") + " MB"; }
        /// <summary>of a drive, as Windows shows it</summary>
        static string Room(long n) { return ((double)n / Flash.GiB).ToString(n >= 10 * Flash.GiB ? "F0" : "F1") + " GB"; }

        IEnumerable<Dictionary<string, object>> List(string name) { foreach (var x in (object[])words[name]) yield return (Dictionary<string, object>)x; }

        static bool Is(Dictionary<string, object> x, string name, bool otherwise) { object v; return x.TryGetValue(name, out v) ? (bool)v : otherwise; }

        /// <summary>What is said about this package: one that was made here ("made") is started and equipped differently from one that was given as a whole.</summary>
        IEnumerable<Dictionary<string, object>> ListFor(string name)
        {
            string kind = Convert.ToInt32(package["format"]) == 3 ? "made" : "given";
            bool off = Is(package, "uac_off", true);
            foreach (var n in List(name))
                if ((!n.ContainsKey("only") || (string)n["only"] == kind) && Is(n, "uac_off", off) == off && !(n.ContainsKey("untested") && Is(package, "tested_on_tablet", false))) yield return n;
        }

        static Stream Resource(string name) { return Assembly.GetExecutingAssembly().GetManifestResourceStream(name); }

        public Window(string folder, bool dark)
        {
            this.folder = folder;
            using (var r = new StreamReader(Resource("words.json"), Encoding.UTF8)) words = (Dictionary<string, object>)new JavaScriptSerializer().DeserializeObject(r.ReadToEnd());
            using (var s = Resource("style.xaml")) Resources.MergedDictionaries.Add((ResourceDictionary)XamlReader.Load(s));
            Colours(dark);
            Title = (string)words["title"];
            Width = 740; Height = 800; MinWidth = 480; MinHeight = 460;
            MaxHeight = Math.Max(460, SystemParameters.WorkArea.Height);
            WindowStartupLocation = WindowStartupLocation.CenterScreen;
            FontFamily = new FontFamily("Segoe UI, Microsoft YaHei UI");
            UseLayoutRounding = true;
            TextOptions.SetTextFormattingMode(this, TextFormattingMode.Ideal);
            SetResourceReference(BackgroundProperty, "Back");

            back = new Button { Content = Glyph("back", 16), Padding = new Thickness(11), Background = Brushes.Transparent, BorderThickness = new Thickness(0), ToolTip = "返回" };
            back.SetResourceReference(StyleProperty, "Base");
            AutomationProperties.SetName(back, "返回");
            back.Click += delegate { if (goBack != null) goBack(); };
            heading.FontSize = 15;
            heading.FontWeight = FontWeights.SemiBold;
            heading.HorizontalAlignment = HorizontalAlignment.Center;
            heading.VerticalAlignment = VerticalAlignment.Center;
            heading.SetResourceReference(TextBlock.ForegroundProperty, "Text");
            var top = new Grid { Margin = new Thickness(10, 8, 10, 4) };
            back.HorizontalAlignment = HorizontalAlignment.Left;
            top.Children.Add(heading);
            top.Children.Add(back);
            body.MaxWidth = 640;
            body.Margin = new Thickness(24, 10, 24, 24);
            body.Focusable = bottom.Focusable = false;
            scroll = new ScrollViewer { Content = body, VerticalScrollBarVisibility = ScrollBarVisibility.Auto, Focusable = false };
            bottom.Margin = new Thickness(24, 12, 24, 18);
            var all = new DockPanel();
            DockPanel.SetDock(top, Dock.Top);
            DockPanel.SetDock(bottom, Dock.Bottom);
            all.Children.Add(top);
            all.Children.Add(bottom);
            all.Children.Add(scroll);
            Content = all;
            Closing += delegate(object o, System.ComponentModel.CancelEventArgs e) { if (work != null) { e.Cancel = true; AskStop(); } };

            problem = Flash.Unfit();
            if (problem == null)
                if (File.Exists(Path.Combine(folder, @"系统\package.json")))
                    try { package = Flash.Package(folder); } catch (Stop e) { problem = e.Message; }
                else if (!Make.Possible(folder)) problem = (string)words["no_package"];
            if (package == null && problem == null) Making(); else Notices();
        }

        UIElement Sign(string icon, string colour, string title, string text)
        {
            var a = Glyph(icon, 64, colour);
            var b = Say(title, 26, "Text", true);
            var c = Say(text, 15);
            b.TextAlignment = c.TextAlignment = TextAlignment.Center;
            return Stack(12, a, b, c);
        }

        // ---- 0: making the package ----------------------------------------------------------------------
        string image, firmware;
        CheckBox noUac;
        Button make;
        bool badFirmware;
        /// <summary>Asks for a file; the tests put their own answer here.</summary>
        public Func<string, string, string> PickFile = delegate(string title, string filter)
        {
            var d = new OpenFileDialog { Title = title, Filter = filter };
            return d.ShowDialog() == true ? d.FileName : null;
        };

        /// <summary>A heading, what it is about, and a row with a button and what was chosen.</summary>
        UIElement Choice(Dictionary<string, object> w, string filter, Func<string, string> look)
        {
            var name = Say("还没有选", 15, "Text", true);
            var about = Say("", 13.5, "Dim");
            about.Visibility = Visibility.Collapsed;
            var pick = Press((string)w["button"], "Quiet", delegate
            {
                string path = PickFile((string)w["title"], filter);
                if (path == null) return;
                string bad = null, good = null;
                try { good = look(path); } catch (Stop e) { bad = e.Message; } catch (IOException e) { bad = "打不开：" + e.Message; } catch (UnauthorizedAccessException e) { bad = "打不开：" + e.Message; }
                name.Text = Path.GetFileName(path);
                about.Text = bad ?? good;
                about.Visibility = Visibility.Visible;
                about.SetResourceReference(TextBlock.ForegroundProperty, bad != null ? "Red" : "Dim");
                make.IsEnabled = image != null && !badFirmware;
            });
            pick.HorizontalAlignment = HorizontalAlignment.Left;
            return Stack(8, Say((string)w["title"], 16, "Text", true), Say((string)w["text"], 13.5, "Dim"), Group(Stack(10, Stack(2, name, about), pick)));
        }

        public void Making()
        {
            var w = (Dictionary<string, object>)words["make"];
            image = firmware = null;
            badFirmware = false;
            make = Press((string)w["start"], "Main", StartMaking);
            make.IsEnabled = false;
            var uac = (Dictionary<string, object>)w["uac"];
            noUac = new CheckBox { Content = Stack(2, Say((string)uac["title"], 15, "Text", true), Say((string)uac["text"], 13.5, "Dim")) };
            AutomationProperties.SetName(noUac, (string)uac["title"]);
            var a = Choice((Dictionary<string, object>)w["image"], "Windows 映像|*.wim;*.esd;*.swm|所有文件|*.*", delegate(string path)
            {
                image = null;
                var i = Make.Look(folder, path);
                image = path;
                return "可以用：" + i.Name + "，" + i.Version;
            });
            var b = Choice((Dictionary<string, object>)w["wifi"], "无线固件|fw_bcmdhd.bin;*.zip", delegate(string path)
            {
                badFirmware = true;                                                     // chosen, but not good: then nothing is made without saying so
                Make.LookFirmware(folder, path);
                badFirmware = false;
                firmware = path;
                return "可以用，做好以后有 WiFi";
            });
            Action previous = null;
            if (package != null) previous = Targets;
            Show(Title, Stack(18, Say((string)w["title"], 26, "Text", true), Say((string)w["intro"], 14), a, b, Group(noUac), Say((string)w["room"], 13.5, "Dim")), make, previous);
        }

        void StartMaking()
        {
            string from = image, chip = firmware;
            bool off = noUac.IsChecked == true;
            Progress(Make.Steps);
            Begin("制作 " + Path.GetFileName(from) + (chip == null ? "，没有 WiFi" : "，有 WiFi") + (off ? "，关用户账户控制" : ""));
            double seconds = 0;
            Work(delegate(Action<int, double> say) { seconds = Make.Run(folder, from, chip, off, say); }, delegate(string error) { Made(error, seconds, chip != null); });
        }

        public void Made(string error, double seconds, bool wifi)
        {
            if (error == null)
                try { package = Flash.Package(folder); } catch (Stop e) { error = e.Message; }
            KeepLog();
            if (error != null)
            {
                Show("结果", Sign("cross", "Red", "没有做成", error), Press("回去重选", "Main", Making), null);
            }
            else
                Show("结果", Sign("good", "Green", (string)((Dictionary<string, object>)words["make"])["done"], "用了 " + Math.Max(1, Math.Round(seconds / 60)) + " 分钟，" + (wifi ? "有 WiFi。" : "没有 WiFi。") + "接下来可以写卡了。"),
                     Press("继续", "Main", Notices), null);
        }

        // ---- 1: what one has to know --------------------------------------------------------------------
        public void Notices()
        {
            if (problem != null)
            {
                Show(Title, Sign("cross", "Red", "现在还不能用", problem), Press("关闭", "Quiet", Close), null);
                return;
            }
            var rows = new List<UIElement>();
            foreach (var n in ListFor("notices"))
            {
                rows.Add(Row(new Border { Width = 26, Child = Glyph((string)n["icon"]) }, Stack(3, Say((string)n["title"], 15, "Text", true), Say((string)n["text"], 13.5, "Dim"))));
            }
            var go = Press("我看完了，继续", "Main", Targets);
            go.IsEnabled = false;
            var boxes = new List<CheckBox>();
            foreach (var a in ListFor("agree"))
            {
                string text = (string)a["text"];
                var c = new CheckBox { Content = Say(text, 14.5) };
                AutomationProperties.SetName(c, text);
                c.Click += delegate { go.IsEnabled = boxes.TrueForAll(delegate(CheckBox b) { return b.IsChecked == true; }); };
                boxes.Add(c);
            }
            Show(Title, Stack(16, Say("使用前请先看完", 26, "Text", true), Group(rows.ToArray()), Stack(3, Say("请逐条确认", 16, "Text", true), Say("三条都勾上才能继续", 13.5, "Dim")), Group(boxes.ToArray())), go, null);
        }

        // ---- 2: where to --------------------------------------------------------------------------------
        public void Targets()
        {
            var all = new List<UIElement> { Say("把系统刷到哪里？", 26, "Text", true) };
            foreach (var t in List("targets"))
            {
                bool ready = (bool)t["ready"];
                var pill = new Border { CornerRadius = new CornerRadius(11), Padding = new Thickness(11, 3, 11, 4), Margin = new Thickness(12, 0, 0, 0), VerticalAlignment = VerticalAlignment.Center,
                                        Child = Say((string)t["pill"], 12.5, ready ? "OnAccent" : "Text", true) };
                pill.SetResourceReference(Border.BackgroundProperty, ready ? "Accent" : "Soft");
                var head = new WrapPanel();
                head.Children.Add(Say((string)t["title"], 19, "Text", true));
                head.Children.Add(pill);
                var b = new Button { Content = Row(Glyph(ready ? "card" : "drive", 40), Stack(5, head, Say((string)t["text"], 14, "Dim")), 20), IsEnabled = ready };
                b.SetResourceReference(StyleProperty, "Card");
                AutomationProperties.SetName(b, t["title"] + "，" + t["pill"]);
                b.Click += delegate { Cards(); };
                all.Add(b);
            }
            Button again = null;
            if (Convert.ToInt32(package["format"]) == 3 && Make.Possible(folder)) again = Press((string)((Dictionary<string, object>)words["make"])["again"], "Quiet", Making);
            Show("选择位置", Stack(16, all.ToArray()), again, Notices);
        }

        // ---- 3: which card ------------------------------------------------------------------------------
        Disk card;
        List<Disk> cards;
        string seen;
        CheckBox split;
        Slider room;
        TextBlock shares;
        Button write;
        StackPanel list;
        public Func<List<Disk>> Find = Flash.Cards;

        public void Cards()
        {
            card = null; cards = null; seen = null;
            list = new StackPanel();
            split = new CheckBox { Content = Stack(2, Say("留一个 D 盘放文件", 15, "Text", true), Say("关掉的话，整张卡都给 C 盘", 13.5, "Dim")) };
            AutomationProperties.SetName(split, "留一个 D 盘放文件");
            split.Click += delegate { ShowRoom(); };
            room = new Slider { Minimum = 16, Maximum = 512, TickFrequency = 1, IsSnapToTickEnabled = true, LargeChange = 8 };
            AutomationProperties.SetName(room, "C 盘大小");
            room.ValueChanged += delegate { ShowRoom(); };
            shares = Say("", 13.5, "Dim");
            write = Press("清空这张卡并写入…", "Danger", Ask);
            object made;
            package.TryGetValue("made", out made);
            Show("选择内存卡", Stack(16, Say("选择内存卡", 26, "Text", true), Say("把卡插进读卡器，这里会自动出现。电脑的硬盘不会列出来。", 14, "Dim"), list,
                 Say("空间怎么分", 16, "Text", true), Group(split, Stack(6, Say("C 盘大小", 15, "Text", true), shares, room)),
                 Say("系统包", 16, "Text", true), Group(Stack(2, Say((string)package["name"], 15, "Text", true), Say(made + " 做好", 13.5, "Dim")))), write, Targets);
            timer = new DispatcherTimer { Interval = TimeSpan.FromSeconds(1.5) };
            bool busy = false;
            var mine = timer;
            Action look = delegate
            {
                if (busy) return;
                busy = true;
                ThreadPool.QueueUserWorkItem(delegate                                   // a reader can take seconds to answer
                {
                    List<Disk> found;
                    try { found = Find(); } catch (Exception) { found = new List<Disk>(); }
                    Dispatcher.BeginInvoke(new Action(delegate { busy = false; if (timer == mine) Refresh(found); }));
                });
            };
            timer.Tick += delegate { look(); };
            timer.Start();
            Refresh(new List<Disk>());
            look();
        }

        void Refresh(List<Disk> found)
        {
            string now = new JavaScriptSerializer().Serialize(found.ConvertAll(delegate(Disk d) { return d.Number + "|" + d.Bytes + "|" + d.Changes + "|" + d.Model + "|" + d.WhyNot + "|" + d.Partitions + "|" + string.Join(",", d.Letters); }));
            if (now == seen) return;
            seen = now;
            cards = found;
            var old = card;
            card = null;
            list.Children.Clear();
            var rows = new List<UIElement>();
            RadioButton again = null;
            foreach (var d in found)
            {
                var c = d;
                string about = d.WhyNot != null ? "不能用：" + d.WhyNot : "磁盘 " + d.Number + (d.Letters.Count > 0 ? "（" + string.Join(" ", d.Letters) + "）" : "") + (d.Partitions > 0 ? "，现在有 " + d.Partitions + " 个分区" : "，现在是空的");
                var r = new RadioButton { GroupName = "card", IsEnabled = d.WhyNot == null, Content = Stack(2, Say((d.Model == "" ? "内存卡" : d.Model) + "　" + Size(d.Bytes), 15, "Text", true), Say(about, 13.5, "Dim"),
                                          d.WhyNot == null && Ours(d) ? Say("注意：这张卡里已经有平板的 Windows。如果它就是您正在用的那张，请换一张空卡", 13.5, "Red") : null) };
                AutomationProperties.SetName(r, d.Model + " " + Size(d.Bytes));
                r.Checked += delegate { Choose(c); };
                rows.Add(r);
                if (d.WhyNot == null && d.Same(old)) again = r;
            }
            if (rows.Count == 0) rows.Add(Row(Glyph("card", 24, "Dim"), Stack(2, Say("没有找到内存卡", 15, "Text", true), Say("插上读卡器和卡，等几秒", 13.5, "Dim"))));
            list.Children.Add(Group(rows.ToArray()));
            if (again != null) again.IsChecked = true; else Choose(null);
        }

        /// <summary>The number of the partition table is that of the package: the card of the tablet, or one that this tool has written.</summary>
        bool Ours(Disk d) { return d.Table == new Guid((string)Flash.Sub(package, "ids")["disk"]); }

        void Choose(Disk d)
        {
            card = d;
            long most = d == null ? 0 : (d.Bytes - Flash.WindowsAt) / Flash.GiB - 2;    // what C: may have if there is a D:
            split.IsEnabled = most >= 24;
            split.IsChecked = most >= 24;
            if (most >= 24) { room.Maximum = most; room.Value = Math.Min(Flash.CDefault, most - 8); }
            ShowRoom();
        }

        void ShowRoom()
        {
            bool data = split.IsChecked == true;
            room.IsEnabled = data;
            write.IsEnabled = card != null;
            if (card == null) { shares.Text = "先选一张卡"; return; }
            try
            {
                long[] n = Flash.Layout(card.Bytes, (int)room.Value, data);
                shares.Text = "C 盘 " + Room(n[0]) + (data ? "，D 盘 " + Room(n[1]) : "，没有 D 盘");
            }
            catch (Stop e) { shares.Text = e.Message; write.IsEnabled = false; }
        }

        // ---- 4: the last question -----------------------------------------------------------------------
        /// <summary>A question in the middle of the window. yes stays grey until the box, if there is one, is ticked.</summary>
        System.Windows.Window Question(string title, UIElement content, string box, string no, string yes, Action then)
        {
            var w = new System.Windows.Window { Owner = IsVisible ? this : null, Title = title, SizeToContent = SizeToContent.Height, Width = 480, ResizeMode = ResizeMode.NoResize, ShowInTaskbar = false,
                                                WindowStartupLocation = WindowStartupLocation.CenterOwner, FontFamily = FontFamily, UseLayoutRounding = true };
            w.Resources.MergedDictionaries.Add(Resources);
            w.SetResourceReference(BackgroundProperty, "Back");
            var a = Press(no, "Quiet", w.Close);
            a.IsCancel = true;
            a.MinWidth = 0;
            a.HorizontalAlignment = HorizontalAlignment.Stretch;
            CheckBox check = null;
            var row = new Grid();
            row.ColumnDefinitions.Add(new ColumnDefinition());
            row.Children.Add(a);
            if (yes != null)
            {
                var b = Press(yes, "Danger", delegate { w.Close(); then(); });
                b.MinWidth = 0;
                b.HorizontalAlignment = HorizontalAlignment.Stretch;
                b.Margin = new Thickness(12, 0, 0, 0);
                row.ColumnDefinitions.Add(new ColumnDefinition());
                Grid.SetColumn(b, 1);
                row.Children.Add(b);
                if (box != null)
                {
                    check = new CheckBox { Content = Say(box, 14.5) };
                    AutomationProperties.SetName(check, box);
                    b.IsEnabled = false;
                    check.Click += delegate { b.IsEnabled = check.IsChecked == true; };
                }
            }
            row.Margin = new Thickness(0, 6, 0, 0);
            w.Content = new Border { Padding = new Thickness(24), Child = Stack(16, Say(title, 21, "Text", true), content, check, row) };
            return w;
        }

        public System.Windows.Window Confirm()
        {
            var c = card;
            return Question("清空这张卡？", Stack(12, Say((c.Model == "" ? "内存卡" : c.Model) + "，" + Size(c.Bytes) + "，磁盘 " + c.Number + (c.Letters.Count > 0 ? "（" + string.Join(" ", c.Letters) + "）" : ""), 15, "Text", true),
                                                Say(c.Partitions > 0 ? "卡里的 " + c.Partitions + " 个分区会全部删掉，找不回来。" : "卡里的东西会全部删掉，找不回来。"),
                                                Ours(c) ? Say("这张卡里有平板的 Windows。清空以后，原来那个系统、里面的账户和文件都没有了。", 14, "Red") : null),
                            "我确定选对了卡", "取消", "清空并写入", delegate { Start(c, (int)room.Value, split.IsChecked == true); });
        }

        void Ask() { Confirm().ShowDialog(); }

        // ---- 5: writing ---------------------------------------------------------------------------------
        readonly object log = new object();
        StreamWriter record;                                                            // written from the first line on: also what hangs or is closed half-way leaves something to look at
        string recordAt;
        TextBlock doing, percent, hint, life, note;
        ProgressBar bar;
        Button stop;
        List<Grid> steps;
        int at;
        string[] names;
        bool WritesCard { get { return names == Flash.Steps; } }
        // signs of life
        Stopwatch since, still;
        readonly Queue<double[]> samples = new Queue<double[]>();
        long moves, before, stepTaken;
        double stepAt;
        int minutes;
        bool quiet;
        public double QuietAfter = 120;                                                 // seconds without any sign until the window says so
        const string Careful = "不要拔卡，不要关电脑。", NotYet = "这一步只用电脑的硬盘，卡还没有动。先做好再写，比一个一个文件写进卡快得多。";
        string Hint { get { return at >= Flash.FirstOnCard ? Careful : NotYet; } }

        public void Progress() { Progress(Flash.Steps); }

        public void Progress(string[] what)
        {
            names = what;
            doing = Say("正在开始", 26, "Text", true);
            percent = Say("", 50);
            percent.FontWeight = FontWeights.Light;
            percent.HorizontalAlignment = HorizontalAlignment.Center;
            bar = new ProgressBar { Maximum = 1 };
            AutomationProperties.SetName(bar, "进度");
            hint = Say(WritesCard ? NotYet : "原来的映像不会被改动。", 14, "Dim");
            life = Say("", 14, "Text");
            life.HorizontalAlignment = HorizontalAlignment.Center;
            life.TextAlignment = TextAlignment.Center;
            note = Say("", 12.5, "Dim");
            steps = new List<Grid>();
            var rows = new StackPanel { Margin = new Thickness(18, 8, 18, 14) };
            for (int i = 0; i < names.Length; i++)
            {
                var r = Row(new Border { Width = 22, Child = Glyph("wait", 15, "Dim") }, Say(names[i], 14, "Dim"), 12);
                r.Margin = new Thickness(0, 7, 0, 0);
                steps.Add(r);
                rows.Children.Add(r);
            }
            var frame = Group(rows);
            ((Border)((StackPanel)frame.Child).Children[0]).Padding = new Thickness(0);
            at = -1;
            stop = Press("停止", "Quiet", AskStop);
            Show(WritesCard ? "正在写卡" : "正在制作", Stack(14, doing, percent, bar, life, hint, frame, note), stop, null);
            since = Stopwatch.StartNew();
            still = Stopwatch.StartNew();
            samples.Clear();
            moves = before = stepTaken = 0;
            minutes = 0;
            quiet = false;
            timer = new DispatcherTimer { Interval = TimeSpan.FromSeconds(1) };         // Show() of the next page stops it
            timer.Tick += delegate { Alive(); };
            timer.Start();
        }

        static string Time(double s) { return s < 60 ? (int)s + " 秒" : s < 3600 ? (int)s / 60 + " 分 " + (int)s % 60 + " 秒" : (int)s / 3600 + " 小时 " + (int)s / 60 % 60 + " 分"; }

        /// <summary>Once a second: what has really been done, also while there is no per cent, and whether anything moves at all.</summary>
        void Alive()
        {
            long files = Math.Min(Flash.Files, Flash.AllFiles), all = Flash.AllFiles, written = Flash.Written, taken = Flash.Taken;
            bool reads = at == Flash.ReadsBack;                                         // then what comes back from the card counts
            double s = since.Elapsed.TotalSeconds, speed = 0;
            var text = new List<string>();
            if (all > 0) text.Add(files.ToString("N0") + " / " + all.ToString("N0") + " 个文件");
            if (WritesCard && at >= Flash.FirstOnCard && written >= 0)
            {
                long now = reads ? taken - stepTaken : written;
                if (samples.Count > 0 && now < samples.Peek()[1]) samples.Clear();       // another step counts something else
                samples.Enqueue(new[] { s, (double)now });
                while (samples.Count > 11) samples.Dequeue();
                double[] first = samples.Peek();
                if (s - first[0] > 2) speed = (now - first[1]) / (s - first[0]);
                text.Add((reads ? "已读回 " : "已写进卡 ") + Size(now));
                if (speed > 0) text.Add("每秒 " + (speed / 1e6).ToString(speed < 1e7 ? "F1" : "F0") + " MB");
            }
            if (WritesCard && (at == Flash.Writes || reads) && bar.Value > .02 && bar.Value < 1)      // these two go evenly, so the rest can be told
                text.Add("这一步还要 " + Time(Math.Ceiling((s - stepAt) * (1 - bar.Value) / bar.Value / 5) * 5));
            text.Add("用了 " + Time(s));
            life.Text = string.Join("  ·  ", text.ToArray());

            long sum = moves + files + Math.Max(0, written) + Math.Max(0, taken);
            if (sum != before) { before = sum; still.Restart(); }
            bool stands = WritesCard && still.Elapsed.TotalSeconds >= QuietAfter;
            if (stands) hint.Text = "已经 " + Time(still.Elapsed.TotalSeconds) + "没有动静了。" + (at >= Flash.FirstOnCard ? "慢卡偶尔会这样，可以再等几分钟。一直不动的话，请点“停止”，换一个读卡器或者一张卡再试；杀毒软件的“U 盘保护”也可能拦住了它。"
                                                 : "可能是电脑的硬盘很忙，或者杀毒软件正在检查新文件。可以再等几分钟；一直不动的话，请点“停止”，先关掉杀毒软件的实时防护再试。");
            else if (quiet) hint.Text = Hint;
            if (stands != quiet) Flash.Log(stands ? "nothing moves" : "it moves again");
            quiet = stands;
            if ((int)(s / 60) > minutes)
            {
                minutes = (int)(s / 60);
                Flash.Log(string.Format("  {0} min, step {1}: files {2}/{3}, written {4} MB, read {5} MB", minutes, at, Flash.Files, all, written < 0 ? -1 : written / 1000000, taken < 0 ? -1 : taken / 1000000));
            }
        }

        public void Step(int n, double part)
        {
            moves++;
            if (n != at)
            {
                samples.Clear();
                stepTaken = Math.Max(0, Flash.Taken);
                stepAt = since.Elapsed.TotalSeconds;
                for (int i = 0; i < steps.Count; i++)
                {
                    string colour = i < n ? "Green" : i == n ? "Accent" : "Dim";
                    ((Border)steps[i].Children[0]).Child = Glyph(i < n ? "tick" : i == n ? "now" : "wait", 15, colour);
                    ((TextBlock)steps[i].Children[1]).SetResourceReference(TextBlock.ForegroundProperty, i == n ? "Text" : "Dim");
                    ((TextBlock)steps[i].Children[1]).FontWeight = i == n ? FontWeights.SemiBold : FontWeights.Normal;
                }
                at = n;
                doing.Text = names[n];
            }
            bar.IsIndeterminate = part < 0;                                             // moves to and fro: an empty bar looks as if it had stopped
            bar.Value = Math.Max(0, part);
            percent.Text = part < 0 ? "…" : Math.Floor(part * 100) + "%";
            if (WritesCard) hint.Text = part >= 1 ? "正在收尾，可能要几分钟。" + (at >= Flash.FirstOnCard ? Careful : "") : Hint;
        }

        void Begin(string about)
        {
            KeepLog();
            recordAt = null;
            foreach (string d in new[] { Path.Combine(folder, "日志"), Path.GetTempPath() })
                try
                {
                    Directory.CreateDirectory(d);
                    string path = Path.Combine(d, "刷卡记录-" + DateTime.Now.ToString("yyyy-MM-dd-HHmmss") + ".txt");
                    record = new StreamWriter(new FileStream(path, FileMode.Create, FileAccess.Write, FileShare.Read), new UTF8Encoding(true)) { AutoFlush = true };
                    recordAt = path;
                    break;
                }
                catch (IOException) { }
                catch (UnauthorizedAccessException) { }
            Flash.Log = delegate(string s)
            {
                lock (log)
                    try { if (record != null) record.WriteLine(DateTime.Now.ToString("HH:mm:ss ") + s); }
                    catch (IOException) { record = null; }                              // no room: the work itself is more important
            };
            Flash.Log(DateTime.Now.ToString("yyyy-MM-dd") + " " + about + "，Windows " + Environment.OSVersion.Version + "，工具 " + Assembly.GetExecutingAssembly().GetName().Version.ToString(3));
            note.Text = recordAt == null ? "" : "记录：" + recordAt;
        }

        void Start(Disk c, int cGiB, bool data)
        {
            Progress();
            Begin(c.Model + " " + c.Bytes + " " + c.Bus + "，C " + cGiB + (data ? "，有 D 盘" : "，没有 D 盘"));
            Flash.Result done = null;
            Work(delegate(Action<int, double> say) { done = Flash.Run(folder, c, cGiB, data, say); }, delegate(string error) { Finished(error, done, c); });
        }

        /// <summary>Does the job on a second thread, shows how far it is, and says in the end what went wrong, or null.</summary>
        void Work(Action<Action<int, double>> job, Action<string> then)
        {
            var last = Stopwatch.StartNew();
            int before = -1;
            var steps = names;
            bool onCard = WritesCard;
            work = new Thread(delegate()
            {
                Exception error = null;
                try
                {
                    job(delegate(int n, double part)
                    {
                        if (n == before && part < 1 && last.ElapsedMilliseconds < 200) return;       // not more than the eye can follow
                        if (n != before) Flash.Log(steps[n]);
                        before = n;
                        last.Restart();
                        Dispatcher.BeginInvoke(new Action(delegate { if (work != null) Step(n, part); }));
                    });
                }
                catch (Exception e) { error = e; Flash.Log(e.ToString()); }
                Dispatcher.BeginInvoke(new Action(delegate { work = null; then(error == null ? null : onCard ? Flash.Explain(error) : Make.Explain(error)); }));
            });
            work.IsBackground = true;
            work.Start();
        }

        void AskStop()
        {
            Question("要停止吗？", Say(!WritesCard ? "做到一半的东西会删掉，以后可以重新做。" : at >= Flash.FirstOnCard ? "停止以后，这张卡会是空的，要重新写一次才能用。" : "现在停止，卡里的东西还没有动。"), null, "继续", "停止", delegate
            {
                if (work == null) return;
                Flash.Stopped = true;
                stop.IsEnabled = false;
                doing.Text = "正在停止";
            }).ShowDialog();
        }

        // ---- 6: the end ---------------------------------------------------------------------------------
        string KeepLog()
        {
            lock (log)
            {
                if (record != null)
                    try { record.Dispose(); } catch (IOException) { }
                record = null;
            }
            return recordAt;
        }

        public void Finished(string error, Flash.Result done, Disk c)
        {
            string path = KeepLog();
            var all = new List<UIElement>();
            Button button = null;
            if (error != null)
            {
                all.Add(Sign("cross", "Red", "没有写成", error + (Flash.Emptied ? "\n\n卡现在是空的，可以重新写一次。平板没有受影响。" : "")));
                button = Press("重新选卡", "Main", Cards);
            }
            else
            {
                all.Add(Sign("good", "Green", "写好了", "用了 " + Math.Max(1, Math.Round(done.Seconds / 60)) + " 分钟。" + done.Files + " 个文件都已写进卡，又从卡上全部读回来核对过，一致。"
                             + (done.Again > 0 ? "\n\n有 " + done.Again + " 处第一次没有写对，重写以后才对。这张卡或者读卡器可能不太可靠，用着出问题就换一张。" : "")));
                all.Add(Say("接下来", 16, "Text", true));
                var rows = new List<UIElement>();
                foreach (var n in ListFor("next"))
                    rows.Add(Row(new Border { Width = 26, Child = Say((rows.Count + 1).ToString(), 19, "Accent", true) }, Stack(3, Say((string)n["title"], 15, "Text", true), Say((string)n["text"], 13.5, "Dim"))));
                all.Add(Group(rows.ToArray()));
                button = Press("安全弹出", "Main", delegate
                {
                    string why = Flash.Eject(c);
                    button.Content = why == null ? "可以拔卡了" : "还不能拔，再试一次";
                    button.IsEnabled = why != null;
                    if (why != null) Question("还不能拔卡", Say(why), null, "知道了", null, null).ShowDialog();
                });
            }
            if (path != null)
            {
                var t = Say("记录：" + path, 12.5, "Dim");
                t.TextAlignment = TextAlignment.Center;
                all.Add(t);
            }
            Show("结果", Stack(18, all.ToArray()), button, null);
        }
    }

    static class Program
    {
        public static bool Dark()
        {
            try { return (Registry.GetValue(@"HKEY_CURRENT_USER\Software\Microsoft\Windows\CurrentVersion\Themes\Personalize", "AppsUseLightTheme", 1) as int?) == 0; }
            catch (Exception) { return false; }
        }

#if !TEST
        [STAThread]
        static void Main()
        {
            bool first;
            using (new Mutex(true, "Mocha.FlashTool", out first))
            {
                if (!first) { MessageBox.Show("这个工具已经打开了。"); return; }
                var app = new Application();
                app.DispatcherUnhandledException += delegate(object o, DispatcherUnhandledExceptionEventArgs e) { MessageBox.Show("出错了：" + e.Exception.Message); e.Handled = true; };
                app.Run(new Window(AppDomain.CurrentDomain.BaseDirectory, Dark()));
            }
        }
#endif
    }
}
