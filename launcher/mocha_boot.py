#!/usr/bin/python3 -B
"""小米平板 1（Mocha）Windows 临时启动器。

列出 firmware.json 里的各版实验固件，标明第几版；选一版，经它自己的 fieldboot.py 做一次
`fastboot boot`。不刷写，不改卡，不重试。每次启动由 fieldboot.py 写一份回执到 triad-r7/。

  mocha_boot.py              图形界面
  mocha_boot.py --list       列出各版
  mocha_boot.py --selftest   核对清单、哈希，并对每一版跑主机自检（不查询设备）

启动前：TF 卡在平板里；平板从关机状态按组合键进入 fastboot；USB 接到电脑。
"""
import argparse, hashlib, json, re, subprocess, sys, threading
from pathlib import Path

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
LIST = HERE / 'firmware.json'
HOLDS = ROOT / 'triad-r7/EXPERIMENT-HOLDS.md'
SERIAL = 'YOUR_SERIAL'
SECRET = re.compile(r'((?:serialno|cpuid|otf_key)[=: ]+)\S+')


def sha(path):
    h = hashlib.sha256()
    with open(path, 'rb') as f:
        for block in iter(lambda: f.read(1 << 20), b''):
            h.update(block)
    return h.hexdigest()


def load():
    data = json.loads(LIST.read_text())
    if data.get('schema') != 'mocha-launcher-firmware-list/1':
        raise SystemExit('firmware.json: 未知格式')
    ids = [v['id'] for v in data['versions']]
    if len(set(ids)) != len(ids) or data['recommended'] not in ids:
        raise SystemExit('firmware.json: 版本编号重复，或推荐版本不在清单里')
    return data


def problems(v):
    """清单里这一版与磁盘上的文件是否一致。返回问题列表，空表示可以启动。"""
    out = []
    image, script = ROOT / v['image'], ROOT / v['dir'] / 'fieldboot.py'
    held = set(re.findall(r'\b[0-9a-f]{64}\b', HOLDS.read_text())) if HOLDS.is_file() else None
    if held is None:
        out.append('找不到封存清单 EXPERIMENT-HOLDS.md')
    elif v['image_sha256'] in held:
        out.append('这是封存镜像，不能启动')
    if not image.is_file():
        out.append('镜像文件不存在')
    elif sha(image) != v['image_sha256']:
        out.append('镜像哈希与清单不符')
    if not script.is_file():
        out.append('启动脚本不存在')
    elif sha(script) != v['fieldboot_sha256']:
        out.append('启动脚本哈希与清单不符')
    return out


def fieldboot(v, *args, timeout=240):
    script = ROOT / v['dir'] / 'fieldboot.py'
    r = subprocess.run([sys.executable, '-B', str(script), *args], cwd=script.parent, text=True,
                       stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=timeout)
    return r.returncode, SECRET.sub(r'\1<已隐去>', r.stdout or '')


def describe(v, recommended):
    star = '  ★ 当前推荐' if v['id'] == recommended else ''
    return (f"{v['label']}（{v['kind']}，{v['date']}）{star}\n"
            f"  内容：{v['title']}\n  新增：{v['adds']}\n  真机：{v['board']}\n"
            f"  镜像：{Path(v['image']).name}\n  SHA-256：{v['image_sha256']}")


def selftest(data):
    bad = 0
    for v in data['versions']:
        issues = problems(v)
        if not issues:
            code, text = fieldboot(v, '--check')
            if code or 'host check OK' not in text or v['image_sha256'] not in text:
                issues.append('主机自检未通过：' + text.strip().splitlines()[-1][:200])
            elif 'no device was queried' not in text:
                issues.append('主机自检没有声明"未查询设备"')
        print(('OK    ' if not issues else 'FAIL  ') + v['label'] + '  ' + v['image_sha256'][:16] +
              ('' if not issues else '  ' + '；'.join(issues)))
        bad += bool(issues)
    print('清单 %d 版，%d 版有问题；未查询设备' % (len(data['versions']), bad))
    return 1 if bad else 0


def gui(data):
    import tkinter as tk
    from tkinter import font as tkfont
    versions, rec = data['versions'], data['recommended']
    BG, PANEL, CARD, HOVER, LINE = '#0e1117', '#151a23', '#1a202b', '#212936', '#2a3342'
    TEXT, MUTED, ACCENT, ACCENT_HI = '#e8ecf3', '#8a94a6', '#4f8cff', '#6ea1ff'
    GREEN, AMBER, RED = '#3ecf8e', '#f5b544', '#ff6b6b'
    root = tk.Tk(className='mochaboot')
    root.title('小米平板 1 · Windows 临时启动器')
    root.geometry('1040x720')
    root.minsize(940, 640)
    root.configure(bg=BG)
    names = set(tkfont.families())
    face = next((f for f in ('Noto Sans CJK SC', 'Source Han Sans SC', 'WenQuanYi Micro Hei', '文泉驿微米黑') if f in names), 'TkDefaultFont')
    mono = next((f for f in ('JetBrains Mono', 'DejaVu Sans Mono', 'WenQuanYi Micro Hei Mono') if f in names), 'TkFixedFont')
    F = lambda size, weight='normal': (face, size, weight)

    def label(parent, text='', size=10, color=TEXT, weight='normal', bg=None, **kw):
        return tk.Label(parent, text=text, font=F(size, weight), fg=color, bg=bg or parent['bg'], **kw)

    def chip(parent, text, color):
        return tk.Label(parent, text=' ' + text + ' ', font=F(9, 'bold'), fg=BG, bg=color, padx=4, pady=1)

    # ── 顶栏
    head = tk.Frame(root, bg=BG)
    head.pack(fill='x', padx=28, pady=(22, 14))
    label(head, 'Mocha', 22, ACCENT, 'bold').pack(side='left')
    label(head, '  Windows 临时启动器', 22, TEXT, 'bold').pack(side='left')
    label(head, 'fastboot boot · 不刷写 · 不改卡', 10, MUTED).pack(side='right', pady=(12, 0))
    tk.Frame(root, bg=LINE, height=1).pack(fill='x', padx=28)

    body = tk.Frame(root, bg=BG)
    body.pack(fill='both', expand=True, padx=28, pady=18)
    left = tk.Frame(body, bg=BG, width=330)
    left.pack(side='left', fill='y')
    left.pack_propagate(False)
    right = tk.Frame(body, bg=BG)
    right.pack(side='left', fill='both', expand=True, padx=(20, 0))

    # ── 左：版本卡片
    label(left, '固件版本', 10, MUTED, 'bold').pack(anchor='w', pady=(0, 8))
    state = dict(sel=[v['id'] for v in versions].index(rec), busy=False)
    cards = []

    def paint_cards():
        for i, (edge, inner) in enumerate(cards):
            on = i == state['sel']
            edge.configure(bg=ACCENT if on else LINE)
            for w in (inner, *inner.winfo_children(), *(c for f in inner.winfo_children() for c in f.winfo_children())):
                if not getattr(w, 'is_chip', False):
                    w.configure(bg=HOVER if on else CARD)

    def choose(i):
        state['sel'] = i
        paint_cards()
        show()

    for i, v in enumerate(versions):
        edge = tk.Frame(left, bg=LINE)
        edge.pack(fill='x', pady=(0, 10))
        inner = tk.Frame(edge, bg=CARD, padx=14, pady=11)
        inner.pack(fill='x', padx=(3, 1), pady=1)
        row = tk.Frame(inner, bg=CARD)
        row.pack(fill='x')
        label(row, v['label'], 13, TEXT, 'bold').pack(side='left')
        chips = [chip(row, v['kind'], GREEN if v['kind'] == '正式' else AMBER)]
        if v['id'] == rec:
            chips.append(chip(row, '★ 推荐', ACCENT))
        for c in chips:
            c.is_chip = True
            c.pack(side='right', padx=(6, 0))
        label(inner, v['title'], 10, MUTED, wraplength=280, justify='left').pack(anchor='w', pady=(5, 0))
        cards.append((edge, inner))
        for w in (edge, inner, row, *inner.winfo_children(), *row.winfo_children()):
            w.bind('<Button-1>', lambda e, i=i: choose(i))
            w.configure(cursor='hand2')

    # ── 右：详情
    detail = tk.Frame(right, bg=PANEL, padx=22, pady=18)
    detail.pack(fill='x')
    d_head = tk.Frame(detail, bg=PANEL)
    d_head.pack(fill='x')
    d_title = label(d_head, '', 17, TEXT, 'bold')
    d_title.pack(side='left')
    d_status = label(d_head, '', 10, GREEN, 'bold')
    d_status.pack(side='right')
    d_sub = label(detail, '', 11, MUTED)
    d_sub.pack(anchor='w', pady=(2, 12))
    rows = {}
    grid = tk.Frame(detail, bg=PANEL)
    grid.pack(fill='x')
    grid.columnconfigure(1, weight=1)
    for r, key in enumerate(('新增', '真机', '镜像', 'SHA-256')):
        label(grid, key, 10, MUTED).grid(row=r, column=0, sticky='nw', padx=(0, 16), pady=3)
        rows[key] = tk.Label(grid, text='', font=(mono, 9) if key in ('镜像', 'SHA-256') else F(10), fg=TEXT, bg=PANEL,
                             wraplength=540, justify='left', anchor='w')
        rows[key].grid(row=r, column=1, sticky='w', pady=3)

    # ── 确认与按钮
    confirm = tk.Frame(right, bg=BG)
    confirm.pack(fill='x', pady=(16, 0))
    card_ok, cold_ok = tk.BooleanVar(), tk.BooleanVar()
    for var, text in ((card_ok, 'TF 卡已插在平板里'), (cold_ok, '平板是从关机状态按组合键进入 fastboot 的（不是 adb 重启）')):
        tk.Checkbutton(confirm, text='  ' + text, variable=var, font=F(10), fg=TEXT, bg=BG, activebackground=BG,
                       activeforeground=TEXT, selectcolor=CARD, highlightthickness=0, bd=0, cursor='hand2',
                       command=lambda: refresh()).pack(anchor='w', pady=2)
    bar = tk.Frame(right, bg=BG)
    bar.pack(fill='x', pady=(14, 14))

    def button(text, command, primary=False):
        b = tk.Label(bar, text=text, font=F(11, 'bold'), padx=22, pady=9, cursor='hand2')
        b.kind, b.enabled, b.command = primary, True, command

        def paint(hover=False):
            if not b.enabled:
                b.configure(bg=CARD, fg='#4a5364', cursor='arrow')
            elif b.kind:
                b.configure(bg=ACCENT_HI if hover else ACCENT, fg='#ffffff', cursor='hand2')
            else:
                b.configure(bg=HOVER if hover else CARD, fg=TEXT, cursor='hand2')
        b.paint = paint
        b.bind('<Enter>', lambda e: paint(True))
        b.bind('<Leave>', lambda e: paint(False))
        b.bind('<Button-1>', lambda e: b.enabled and b.command())
        return b

    boot_btn = button('▶  启动这一版', lambda: do_boot(), primary=True)
    check_btn = button('主机自检', lambda: do_check())
    dev_btn = button('检测平板', lambda: do_devices())
    boot_btn.pack(side='left')
    check_btn.pack(side='left', padx=10)
    dev_btn.pack(side='left')
    hint = label(bar, '', 9, MUTED)
    hint.pack(side='right')

    # ── 日志
    label(right, '运行记录', 10, MUTED, 'bold').pack(anchor='w', pady=(0, 6))
    log = tk.Text(right, wrap='word', padx=14, pady=10, state='disabled', bg=PANEL, fg='#c5cbd6', bd=0,
                  highlightthickness=0, font=(mono, 9), insertbackground=TEXT, spacing1=2)
    log.pack(fill='both', expand=True)
    for tag, color in (('ok', GREEN), ('bad', RED), ('head', ACCENT), ('warn', AMBER)):
        log.tag_configure(tag, foreground=color)

    def say(text, tag=None):
        log.configure(state='normal')
        log.insert('end', text.rstrip() + '\n', tag or ())
        log.see('end')
        log.configure(state='disabled')

    def current():
        return versions[state['sel']]

    def show():
        v = current()
        issues = problems(v)
        d_title.configure(text=v['label'])
        d_sub.configure(text=f"{v['title']}　·　{v['date']}")
        d_status.configure(text='● 文件与清单一致' if not issues else '● 不能启动：' + '；'.join(issues), fg=GREEN if not issues else RED)
        rows['新增'].configure(text=v['adds'])
        rows['真机'].configure(text=v['board'])
        rows['镜像'].configure(text=Path(v['image']).name)
        rows['SHA-256'].configure(text=v['image_sha256'][:32] + '\n' + v['image_sha256'][32:])
        state['ok'] = not issues
        refresh()

    def refresh():
        ready = state.get('ok', False) and not state['busy']
        check_btn.enabled = ready
        dev_btn.enabled = not state['busy']
        boot_btn.enabled = ready and card_ok.get() and cold_ok.get()
        for b in (boot_btn, check_btn, dev_btn):
            b.paint()
        hint.configure(text='正在执行…' if state['busy'] else '' if boot_btn.enabled else '勾选上面两项后才能启动' if ready else '')

    def background(work, done):
        state['busy'] = True
        refresh()

        def run():
            try:
                result = work()
            except Exception as exc:                     # shown to the user, nothing is retried
                result = (1, f'出错：{exc}')
            root.after(0, finish, result)

        def finish(result):
            state['busy'] = False
            done(*result)
            refresh()
        threading.Thread(target=run, daemon=True).start()

    def do_check():
        v = current()
        say(f"── {v['label']} · 主机自检（不查询设备）", 'head')

        def done(code, text):
            say(text)
            say('自检通过' if not code else '自检未通过', 'ok' if not code else 'bad')
        background(lambda: fieldboot(v, '--check'), done)

    def do_devices():
        say('── 查询 fastboot 设备（只读）', 'head')

        def work():
            r = subprocess.run(['fastboot', 'devices'], text=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=15)
            found = [line.split()[0] for line in (r.stdout or '').splitlines() if line.split()[1:2] == ['fastboot']]
            if found == [SERIAL]:
                return 0, '找到这台平板，处于 fastboot 模式'
            return 1, ('没有处于 fastboot 模式的设备' if not found else f'发现 {len(found)} 台设备，但不是只有这台平板，不能启动')
        background(work, lambda code, text: say(text, 'ok' if not code else 'bad'))

    def ask(v, yes):
        top = tk.Toplevel(root, bg=PANEL, padx=26, pady=22)
        top.title('确认启动')
        top.transient(root)
        top.resizable(False, False)
        label(top, '确认启动', 15, TEXT, 'bold').pack(anchor='w')
        label(top, f"{v['label']}　{v['title']}", 11, ACCENT, 'bold').pack(anchor='w', pady=(10, 2))
        tk.Label(top, text=v['image_sha256'][:24] + '…', font=(mono, 9), fg=MUTED, bg=PANEL).pack(anchor='w')
        label(top, '将对平板执行一次 fastboot boot。\n只临时启动，不刷写，不重试。', 10, TEXT, justify='left').pack(anchor='w', pady=(12, 16))
        row = tk.Frame(top, bg=PANEL)
        row.pack(anchor='e')

        def go():
            top.destroy()
            yes()
        for text, cmd, bg, fg in (('取消', top.destroy, CARD, TEXT), ('启动', go, ACCENT, '#ffffff')):
            b = tk.Label(row, text=text, font=F(11, 'bold'), bg=bg, fg=fg, padx=20, pady=8, cursor='hand2')
            b.bind('<Button-1>', lambda e, c=cmd: c())
            b.pack(side='left', padx=(10, 0))
        top.update_idletasks()
        top.geometry('+%d+%d' % (root.winfo_rootx() + (root.winfo_width() - top.winfo_width()) // 2,
                                 root.winfo_rooty() + (root.winfo_height() - top.winfo_height()) // 2))
        top.grab_set()

    def do_boot():
        v = current()

        def start():
            card_ok.set(False)
            cold_ok.set(False)                           # 每次启动都要重新确认
            say(f"── {v['label']} · 启动", 'head')

            def done(code, text):
                say(text)
                good = not code and 'Booting' in text and 'OKAY' in text
                say('已发送，平板开始启动。回执已写入 triad-r7/。' if good else
                    '没有启动成功。不要刷写；检查线缆和 fastboot 状态后，重新从关机进入 fastboot 再试。', 'ok' if good else 'bad')
            background(lambda: fieldboot(v, '--boot', '--tf-inserted', '--cold-start'), done)
        ask(v, start)

    paint_cards()
    show()
    say('停止条件：Windows 徽标超过 5 分钟、蓝屏、黑屏、机身明显发烫 → 拍一张照片，长按电源关机，再正常开机进安卓确认。', 'warn')
    if '--gui-smoke' in sys.argv:                        # 自测：建好窗口后立刻退出
        root.after(300, root.destroy)
    root.mainloop()


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument('--list', action='store_true')
    ap.add_argument('--selftest', action='store_true')
    ap.add_argument('--gui-smoke', action='store_true', help=argparse.SUPPRESS)
    args = ap.parse_args()
    data = load()
    if args.list:
        print('\n\n'.join(describe(v, data['recommended']) for v in data['versions']))
    elif args.selftest:
        sys.exit(selftest(data))
    else:
        gui(data)


if __name__ == '__main__':
    main()
