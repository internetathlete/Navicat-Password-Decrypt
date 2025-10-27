#!/usr/bin/env python3
import sys
import platform
from pathlib import Path
import tkinter as tk
from tkinter import filedialog, messagebox
import ttkbootstrap as tb
from ttkbootstrap import ttk
from PIL import Image, ImageTk
import tkinter.font as tkfont

# 将src目录加入sys.path以便导入
BASE_DIR = Path(__file__).resolve().parent
if str(BASE_DIR) not in sys.path:
    sys.path.insert(0, str(BASE_DIR))

from Crypto.Hash import SHA1
from Crypto.Cipher import AES, Blowfish
from Crypto.Util import strxor, Padding
import xml.etree.ElementTree as ET
from typing import List, Dict, Optional

# --- Navicat 11/12 加解密算法（合并进单文件） ---
class Navicat11Crypto:

    def __init__(self, Key = b'3DC5CA39'):
        self._Key = SHA1.new(Key).digest()
        self._Cipher = Blowfish.new(self._Key, Blowfish.MODE_ECB)
        self._IV = self._Cipher.encrypt(b'\xFF\xFF\xFF\xFF\xFF\xFF\xFF\xFF')

    def EncryptString(self, s : str):
        if type(s) != str:
            raise TypeError('Parameter s must be a str.')
        else:
            plaintext = s.encode('ascii')
            ciphertext = b''
            cv = self._IV
            full_round, left_length = divmod(len(plaintext), 8)

            for i in range(0, full_round * 8, 8):
                t = strxor.strxor(plaintext[i:i + 8], cv)
                t = self._Cipher.encrypt(t)
                cv = strxor.strxor(cv, t)
                ciphertext += t
            
            if left_length != 0:
                cv = self._Cipher.encrypt(cv)
                ciphertext += strxor.strxor(plaintext[8 * full_round:], cv[:left_length])

            return ciphertext.hex().upper()

    def DecryptString(self, s : str):
        if type(s) != str:
            raise TypeError('Parameter s must be str.')
        else:
            plaintext = b''
            ciphertext = bytes.fromhex(s)
            cv = self._IV
            full_round, left_length = divmod(len(ciphertext), 8)

            for i in range(0, full_round * 8, 8):
                t = self._Cipher.decrypt(ciphertext[i:i + 8])
                t = strxor.strxor(t, cv)
                plaintext += t
                cv = strxor.strxor(cv, ciphertext[i:i + 8])
            
            if left_length != 0:
                cv = self._Cipher.encrypt(cv)
                plaintext += strxor.strxor(ciphertext[8 * full_round:], cv[:left_length])
            
            return plaintext.decode('ascii')

class Navicat12Crypto(Navicat11Crypto):

    def __init__(self):
        super().__init__()

    def EncryptStringForNCX(self, s : str):
        cipher = AES.new(b'libcckeylibcckey', AES.MODE_CBC, iv = b'libcciv libcciv ')
        padded_plaintext = Padding.pad(s.encode('ascii'), AES.block_size, style = 'pkcs7')
        return cipher.encrypt(padded_plaintext).hex().upper()

    def DecryptStringForNCX(self, s : str):
        cipher = AES.new(b'libcckeylibcckey', AES.MODE_CBC, iv = b'libcciv libcciv ')
        padded_plaintext = cipher.decrypt(bytes.fromhex(s))
        return Padding.unpad(padded_plaintext, AES.block_size, style = 'pkcs7').decode('ascii')

# --- 注册表读取逻辑（合并进单文件） ---
SERVERS_TYPES = {
    'MySQL Server': r'Software\\PremiumSoft\\Navicat\\Servers',
    'MariaDB Server': r'Software\\PremiumSoft\\NavicatMARIADB\\Servers',
    'MongoDB Server': r'Software\\PremiumSoft\\NavicatMONGODB\\Servers',
    'MSSQL Server': r'Software\\PremiumSoft\\NavicatMSSQL\\Servers',
    'OracleSQL Server': r'Software\\PremiumSoft\\NavicatOra\\Servers',
    'PostgreSQL Server': r'Software\\PremiumSoft\\NavicatPG\\Servers',
}

def _query_value(winreg, key, name, default=None):
    try:
        return winreg.QueryValueEx(key, name)[0]
    except Exception:
        return default

def read_navicat_registry() -> List[Dict]:
    import platform
    if platform.system().lower() != 'windows':
        raise RuntimeError('仅支持在Windows系统读取注册表信息')
    # 延迟导入避免非Windows环境导入错误
    import winreg

    results: List[Dict] = []
    cipher = Navicat11Crypto()

    for type_name, registry_path in SERVERS_TYPES.items():
        try:
            servers_key = winreg.OpenKey(winreg.HKEY_CURRENT_USER, registry_path)
        except OSError:
            continue

        i = 0
        try:
            while True:
                server_name = winreg.EnumKey(servers_key, i)
                server_key = winreg.OpenKey(servers_key, server_name)

                host = _query_value(winreg, server_key, 'Host', '')
                port = _query_value(winreg, server_key, 'Port', '')
                username = _query_value(winreg, server_key, 'Username', '')
                password_enc = _query_value(winreg, server_key, 'Pwd', '')
                initial_db = _query_value(winreg, server_key, 'InitialDatabase', None if type_name != 'OracleSQL Server' else '')

                password_plain = ''
                if password_enc:
                    try:
                        password_plain = cipher.DecryptString(password_enc)
                    except Exception:
                        password_plain = '[解密失败]'

                use_ssh = _query_value(winreg, server_key, 'UseSSH', 0)
                ssh_host = ssh_port = ssh_username = ssh_password = None
                if use_ssh != 0:
                    ssh_host = _query_value(winreg, server_key, 'SSH_Host', '')
                    ssh_port = _query_value(winreg, server_key, 'SSH_Port', '')
                    ssh_username = _query_value(winreg, server_key, 'SSH_Username', '')
                    ssh_password_enc = _query_value(winreg, server_key, 'SSH_Password', '')
                    if ssh_password_enc:
                        try:
                            ssh_password = cipher.DecryptString(ssh_password_enc)
                        except Exception:
                            ssh_password = '[解密失败]'

                results.append({
                    'type_name': type_name,
                    'server_name': server_name,
                    'host': host,
                    'port': port,
                    'username': username,
                    'password': password_plain,
                    'initial_db': initial_db,
                    'ssh_used': bool(use_ssh),
                    'ssh_host': ssh_host,
                    'ssh_port': ssh_port,
                    'ssh_username': ssh_username,
                    'ssh_password': ssh_password,
                })

                winreg.CloseKey(server_key)
                i += 1
        except OSError:
            pass
        finally:
            winreg.CloseKey(servers_key)

    return results

APP_TITLE = 'Navicat 密码查看工具'
DEFAULT_THEME = 'flatly'  # 可选: flatly, journal, minty, yeti, darkly, superhero, cyborg 等


def decrypt_ciphertext(cipher_hex: str) -> str:
    cipher_hex = cipher_hex.strip()
    if not cipher_hex:
        raise ValueError('请输入加密密文（十六进制串）')
    try:
        return Navicat11Crypto().DecryptString(cipher_hex)
    except Exception:
        pass
    try:
        return Navicat12Crypto().DecryptStringForNCX(cipher_hex)
    except Exception:
        pass
    raise ValueError('无法解密：密文可能不合法或版本不匹配')


def parse_ncx_file(ncx_path: Path):
    cipher = Navicat12Crypto()
    tree = ET.parse(str(ncx_path))
    root = tree.getroot()
    results = []
    for conn in root:
        if conn.tag != 'Connection':
            continue
        item = {
            'name': conn.attrib.get('ConnectionName', ''),
            'type': conn.attrib.get('ConnType', ''),
            'host': conn.attrib.get('Host', ''),
            'port': conn.attrib.get('Port', ''),
            'username': conn.attrib.get('UserName', ''),
            'password': '',
        }
        pwd_enc = conn.attrib.get('Password', '')
        if pwd_enc:
            try:
                item['password'] = cipher.DecryptString(pwd_enc)
            except Exception:
                try:
                    item['password'] = cipher.DecryptStringForNCX(pwd_enc)
                except Exception:
                    item['password'] = '[解密失败]'
        results.append(item)
    return results


# 兼容 PyInstaller 打包后的资源路径
def resource_path(*parts):
    base = Path(getattr(sys, '_MEIPASS', BASE_DIR))
    p = base.joinpath(*parts)
    if p.exists():
        return p
    return base.joinpath('assets', *parts)


class App(tb.Window):
    def __init__(self):
        super().__init__(themename=DEFAULT_THEME)
        # 启动时先隐藏窗口，避免构建界面时尺寸逐步变化造成的“由小变大”视觉效果
        self.withdraw()
        self.title(APP_TITLE)
        # 设置窗口图标（.ico）
        try:
            ico_path = resource_path('icon.ico')
            if ico_path.exists():
                self.iconbitmap(str(ico_path))
        except Exception:
            pass
        # 载入顶部栏 logo（.png）
        self.logo_img = None
        try:
            png_path = resource_path('icon.png')
            if png_path.exists():
                img = Image.open(png_path).convert('RGBA')
                size = 24
                img = img.resize((size, size), getattr(Image, 'LANCZOS', Image.BICUBIC))
                self.logo_img = ImageTk.PhotoImage(img)
        except Exception:
            self.logo_img = None
        # 预设窗口尺寸（将在完成布局后居中并显示）
        self.geometry('1600x960')
        self.resizable(True, True)
        # 更佳的缩放与字体
        try:
            # 使用固定缩放 1.0，改用更大的固定字体尺寸（不自适应）
            self.tk.call('tk', 'scaling', 1.0)
            # 设置全局字体大小：默认、文本、标题、菜单（再上调一档）
            for name, size in (
                ('TkDefaultFont', 18),
                ('TkTextFont', 18),
                ('TkHeadingFont', 22),
                ('TkMenuFont', 18),
            ):
                try:
                    f = tkfont.nametofont(name)
                    f.configure(size=size)
                except Exception:
                    pass
            # 统一增大常见组件字体与表格行高
            style = ttk.Style()
            try:
                style.configure('Treeview', rowheight=34, font=('Segoe UI', 18))
                style.configure('Treeview.Heading', font=('Segoe UI', 18, 'bold'))
                style.configure('TButton', font=('Segoe UI', 18))
                style.configure('TLabel', font=('Segoe UI', 18))
                style.configure('TEntry', font=('Segoe UI', 18))
                style.configure('TNotebook.Tab', font=('Segoe UI', 18))
            except Exception:
                pass
        except Exception:
            pass
        # 顶部工具栏
        self._build_topbar()

        # 主区：Notebook
        notebook = ttk.Notebook(self, bootstyle='primary')
        notebook.pack(fill=tk.BOTH, expand=True, padx=10, pady=10)

        # Tab 1: 密文解密
        self.tab_cipher = ttk.Frame(notebook)
        notebook.add(self.tab_cipher, text='密文解密')
        self._build_tab_cipher()

        # Tab 2: NCX解密
        self.tab_ncx = ttk.Frame(notebook)
        notebook.add(self.tab_ncx, text='NCX文件解密')
        self._build_tab_ncx()

        # Tab 3: 读取注册表
        self.tab_registry = ttk.Frame(notebook)
        notebook.add(self.tab_registry, text='读取本机Navicat')
        self._build_tab_registry()

        # 底部状态栏
        self.status_var = tk.StringVar(value='就绪')
        status = ttk.Label(self, textvariable=self.status_var, anchor='w')
        status.pack(fill=tk.X, padx=10, pady=(0, 10))

        # 数据缓存
        self.ncx_items = []
        self.registry_items = []

        # 完成布局后再显示窗口，避免“逐步放大”的闪动
        self.update_idletasks()
        self._center_window(1600, 960)
        self.deiconify()

    def _center_window(self, w: int, h: int):
        try:
            sw = self.winfo_screenwidth()
            sh = self.winfo_screenheight()
            x = (sw - w) // 2
            y = (sh - h) // 2
            self.geometry(f"{w}x{h}+{x}+{y}")
        except Exception:
            # 回退：仅设置尺寸
            self.geometry(f"{w}x{h}")

    def _build_topbar(self):
        bar = ttk.Frame(self)
        bar.pack(fill=tk.X, padx=10, pady=(10, 0))
        if self.logo_img:
            ttk.Label(bar, image=self.logo_img).pack(side=tk.LEFT, padx=(0, 6))
        ttk.Label(bar, text=APP_TITLE, font=('Segoe UI', 24, 'bold')).pack(side=tk.LEFT)

    # --- 密文解密 ---
    def _build_tab_cipher(self):
        frm = ttk.Frame(self.tab_cipher)
        frm.pack(fill=tk.BOTH, expand=True, padx=10, pady=10)

        ttk.Label(frm, text='输入Navicat保存的密码密文（十六进制）：').pack(anchor='w')
        # 新增提示：如何获取密文
        ttk.Label(
            frm,
            text='获取密文：打开“注册表编辑器”，定位 HKEY_CURRENT_USER\\SOFTWARE\\PremiumSoft\\Navicat\\Servers\\<连接名>，复制“Pwd/Password”的十六进制字符串；或从 Navicat 导出的 .ncx 文件中获取（在“NCX文件解密”页选择 .ncx 可直接显示明文，无需手动解密）；也可直接使用“读取本机Navicat”页自动获取。',
            bootstyle='secondary',
            wraplength=900,
            justify='left'
        ).pack(anchor='w', pady=(4, 8))
        entry_row = ttk.Frame(frm)
        entry_row.pack(fill=tk.X, pady=6)
        self.entry_cipher = ttk.Entry(entry_row)
        self.entry_cipher.pack(side=tk.LEFT, fill=tk.X, expand=True)
        ttk.Button(entry_row, text='解密', bootstyle='success', command=self._on_decrypt_cipher).pack(side=tk.LEFT, padx=6)
        ttk.Button(entry_row, text='复制明文', bootstyle='secondary', command=self._copy_cipher_plain).pack(side=tk.LEFT)

        self.txt_cipher_result = tk.Text(frm, height=6)
        self.txt_cipher_result.pack(fill=tk.BOTH, expand=True)

    def _on_decrypt_cipher(self):
        cipher_hex = self.entry_cipher.get().strip()
        try:
            plain = decrypt_ciphertext(cipher_hex)
            self._set_text(self.txt_cipher_result, f'明文密码：{plain}')
            self.status_var.set('密文解密成功')
        except Exception as e:
            messagebox.showerror('解密失败', str(e))
            self.status_var.set('解密失败')

    def _copy_cipher_plain(self):
        txt = self.txt_cipher_result.get('1.0', tk.END).strip()
        if not txt:
            messagebox.showinfo('提示', '没有可复制的内容')
            return
        plain = txt.replace('明文密码：', '').strip()
        if not plain:
            messagebox.showinfo('提示', '没有可复制的明文')
            return
        self.clipboard_clear(); self.clipboard_append(plain)
        self.status_var.set('明文已复制到剪贴板')

    # --- NCX 文件解密 ---
    def _build_tab_ncx(self):
        frm = ttk.Frame(self.tab_ncx)
        frm.pack(fill=tk.BOTH, expand=True, padx=10, pady=10)

        # 新增提示：如何获取 NCX 文件
        ttk.Label(
            frm,
            text='获取NCX：在 Navicat 菜单“文件→导出连接…”，选择需要的连接，勾选保存密码，保存为 .ncx 文件，然后在本页选择该文件进行解密。',
            bootstyle='secondary',
            wraplength=900,
            justify='left'
        ).pack(anchor='w', pady=(0, 8))

        top = ttk.Frame(frm); top.pack(fill=tk.X)
        self.ncx_path_var = tk.StringVar()
        ttk.Label(top, text='选择NCX文件：').pack(side=tk.LEFT)
        ttk.Entry(top, textvariable=self.ncx_path_var).pack(side=tk.LEFT, fill=tk.X, expand=True, padx=6)
        ttk.Button(top, text='浏览', command=self._choose_ncx).pack(side=tk.LEFT, padx=6)
        ttk.Button(top, text='读取并解密', bootstyle='success', command=self._on_read_ncx).pack(side=tk.LEFT)

        search_row = ttk.Frame(frm); search_row.pack(fill=tk.X, pady=6)
        ttk.Label(search_row, text='搜索').pack(side=tk.LEFT)
        self.search_ncx_var = tk.StringVar()
        ent = ttk.Entry(search_row, textvariable=self.search_ncx_var)
        ent.pack(side=tk.LEFT, fill=tk.X, expand=True, padx=6)
        ent.bind('<KeyRelease>', lambda e: self._filter_ncx())

        cols = ('name', 'type', 'host', 'port', 'username', 'password')
        self.tree_ncx = ttk.Treeview(frm, columns=cols, show='headings', height=14, bootstyle='table')
        heads = ['连接名称', '类型', '主机', '端口', '用户名', '密码']
        for c, t in zip(cols, heads):
            self.tree_ncx.heading(c, text=t, command=lambda _c=c: self._sort_treeview(self.tree_ncx, _c))
            anchor = 'w' if c not in ('port',) else 'center'
            width = 160 if c in ('name', 'host') else 100
            if c == 'password': width = 200
            self.tree_ncx.column(c, width=width, anchor=anchor)
        self.tree_ncx.pack(fill=tk.BOTH, expand=True)
        self.tree_ncx.bind('<Double-1>', lambda e: self._copy_selected_password(self.tree_ncx))
        self._attach_context_menu(self.tree_ncx)

    def _choose_ncx(self):
        path = filedialog.askopenfilename(title='选择NCX文件', filetypes=[('NCX文件', '*.ncx'), ('所有文件', '*.*')])
        if path:
            self.ncx_path_var.set(path)

    def _on_read_ncx(self):
        p = self.ncx_path_var.get().strip()
        if not p:
            messagebox.showwarning('提示', '请先选择NCX文件')
            return
        try:
            self.ncx_items = parse_ncx_file(Path(p))
            self._render_items(self.tree_ncx, self.ncx_items, ('name', 'type', 'host', 'port', 'username', 'password'))
            self.status_var.set(f'读取NCX成功，共 {len(self.ncx_items)} 条')
        except Exception as e:
            messagebox.showerror('读取失败', str(e))

    def _filter_ncx(self):
        kw = self.search_ncx_var.get().strip().lower()
        if not kw:
            self._render_items(self.tree_ncx, self.ncx_items, ('name', 'type', 'host', 'port', 'username', 'password'))
            return
        filt = [it for it in self.ncx_items if kw in (it['name'] + it['host'] + it['username'] + it['type']).lower()]
        self._render_items(self.tree_ncx, filt, ('name', 'type', 'host', 'port', 'username', 'password'))

    # --- 注册表读取 ---
    def _build_tab_registry(self):
        frm = ttk.Frame(self.tab_registry)
        frm.pack(fill=tk.BOTH, expand=True, padx=10, pady=10)

        top = ttk.Frame(frm); top.pack(fill=tk.X)
        ttk.Button(top, text='一键读取本机Navicat连接', bootstyle='success', command=self._on_read_registry).pack(side=tk.LEFT)

        search_row = ttk.Frame(frm); search_row.pack(fill=tk.X, pady=6)
        ttk.Label(search_row, text='搜索').pack(side=tk.LEFT)
        self.search_reg_var = tk.StringVar()
        ent = ttk.Entry(search_row, textvariable=self.search_reg_var)
        ent.pack(side=tk.LEFT, fill=tk.X, expand=True, padx=6)
        ent.bind('<KeyRelease>', lambda e: self._filter_registry())

        cols = ('type_name', 'server_name', 'host', 'port', 'username', 'password')
        heads = ['类型', '连接名称', '主机', '端口', '用户名', '密码']
        self.tree_reg = ttk.Treeview(frm, columns=cols, show='headings', height=16, bootstyle='table')
        for c, t in zip(cols, heads):
            self.tree_reg.heading(c, text=t, command=lambda _c=c: self._sort_treeview(self.tree_reg, _c))
            anchor = 'w' if c not in ('port',) else 'center'
            width = 140 if c in ('type_name', 'server_name') else 120
            if c == 'password': width = 240
            self.tree_reg.column(c, width=width, anchor=anchor)
        self.tree_reg.pack(fill=tk.BOTH, expand=True)
        self.tree_reg.bind('<Double-1>', lambda e: self._copy_selected_password(self.tree_reg))
        self._attach_context_menu(self.tree_reg)

    def _on_read_registry(self):
        try:
            self.registry_items = read_navicat_registry()
            self._render_items(self.tree_reg, self.registry_items, ('type_name', 'server_name', 'host', 'port', 'username', 'password'))
            self.status_var.set(f'读取注册表成功，共 {len(self.registry_items)} 条')
        except Exception as e:
            messagebox.showerror('读取失败', str(e))

    def _filter_registry(self):
        kw = self.search_reg_var.get().strip().lower()
        if not kw:
            self._render_items(self.tree_reg, self.registry_items, ('type_name', 'server_name', 'host', 'port', 'username', 'password'))
            return
        filt = [it for it in self.registry_items if kw in (it['type_name'] + it['server_name'] + it['host'] + it['username']).lower()]
        self._render_items(self.tree_reg, filt, ('type_name', 'server_name', 'host', 'port', 'username', 'password'))

    # --- 公用能力 ---
    def _set_text(self, widget: tk.Text, text: str):
        widget.delete('1.0', tk.END)
        widget.insert(tk.END, text)

    def _render_items(self, tree: ttk.Treeview, items, cols):
        for i in tree.get_children():
            tree.delete(i)
        for it in items:
            tree.insert('', tk.END, values=tuple(it[c] for c in cols))

    def _sort_treeview(self, tree: ttk.Treeview, col: str):
        data = [(tree.set(k, col), k) for k in tree.get_children('')]
        # 试图按数字排序，否则按字符串
        try:
            data.sort(key=lambda x: float(x[0]))
        except Exception:
            data.sort(key=lambda x: x[0])
        for index, (_, k) in enumerate(data):
            tree.move(k, '', index)

    def _copy_selected_password(self, tree: ttk.Treeview):
        sel = tree.selection()
        if not sel:
            messagebox.showinfo('提示', '请先选中一行')
            return
        vals = tree.item(sel[0], 'values')
        if not vals:
            return
        pwd = vals[-1]
        if not pwd:
            messagebox.showinfo('提示', '该条目没有密码或解密失败')
            return
        self.clipboard_clear(); self.clipboard_append(str(pwd))
        self.status_var.set('密码已复制到剪贴板')

    def _attach_context_menu(self, tree: ttk.Treeview):
        menu = tk.Menu(tree, tearoff=0)
        menu.add_command(label='复制密码', command=lambda: self._copy_selected_password(tree))
        menu.add_command(label='复制整行', command=lambda: self._copy_row(tree))
        def popup(e):
            try:
                menu.tk_popup(e.x_root, e.y_root)
            finally:
                menu.grab_release()
        tree.bind('<Button-3>', popup)

    def _copy_row(self, tree: ttk.Treeview):
        sel = tree.selection()
        if not sel:
            return
        vals = tree.item(sel[0], 'values')
        text = '\t'.join(str(v) for v in vals)
        self.clipboard_clear(); self.clipboard_append(text)
        self.status_var.set('整行已复制到剪贴板')


def main():
    if platform.system().lower() != 'windows':
        messagebox.showerror('系统不支持', '该工具仅支持在Windows上运行（注册表读取功能需要Windows）。')
        return
    app = App()
    app.mainloop()


if __name__ == '__main__':
    main()