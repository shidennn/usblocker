"""MyLocker GUI — Transparent USB-Key File, Folder & Application Vault Dashboard."""

from __future__ import annotations

import atexit
import json
import os
import sys
import tkinter as tk
from pathlib import Path
from tkinter import filedialog, messagebox, simpledialog, ttk

# Ensure project root is on sys.path when invoked directly (`python gui/app.py`)
_ROOT_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if _ROOT_DIR not in sys.path:
    sys.path.insert(0, _ROOT_DIR)

# Optional: mlcore Argon2 acceleration
try:
    from mlcore.mlcore import MLCore
    import mlref.crypto

    _mc = MLCore()
    mlref.crypto.argon2id = lambda pw, salt, m, t: _mc.kdf(pw, salt, t, m, 1, 32)
except Exception as exc:
    print("Info: mlcore.dll not loaded, using Python reference crypto:", exc)

from gui.usb_detect import UsbEventMonitor, get_removable_drives
from mlref.keyfile import KeyFile
from mlsession.registry import ProtectedItem
from mlsession.session import SessionManager
from mlvfs.winfsp_installer import (
    find_bundled_winfsp_msi,
    install_winfsp_msi,
    is_winfsp_installed,
    is_winfspy_available,
)

KIND_LABELS = {
    "folder": "📁 Klasör",
    "file": "📄 Dosya",
    "exe": "⚙️ Uygulama",
}


class PasswordDialog(simpledialog.Dialog):
    """Single-session password prompt with optional 'Remember this device (DPAPI)' checkbox."""

    def __init__(self, parent, title: str, *, show_remember: bool = True, default_remember: bool = False):
        self.show_remember = show_remember
        self.default_remember = default_remember
        self.password: str | None = None
        self.remember: bool = default_remember
        super().__init__(parent, title=title)

    def body(self, master):
        ttk.Label(master, text="USB anahtarınız için kasa parolanızı girin:").grid(
            row=0, column=0, sticky="w", pady=(0, 6)
        )
        self.ent_pw = ttk.Entry(master, show="*", width=34)
        self.ent_pw.grid(row=1, column=0, sticky="ew", pady=(0, 8))

        self.var_rem = tk.BooleanVar(value=self.default_remember)
        if self.show_remember:
            cb = ttk.Checkbutton(
                master,
                text="Bu cihazı hatırla (bu PC'de USB takınca tekrar parola sorma)",
                variable=self.var_rem,
            )
            cb.grid(row=2, column=0, sticky="w", pady=(0, 4))
            ttk.Label(
                master,
                text="Not: USB anahtarı (K_usb) asla bilgisayara kaydedilmez; USB yokken veriye erişilemez.",
                foreground="#555555",
                font=("Segoe UI", 8),
            ).grid(row=3, column=0, sticky="w")
        return self.ent_pw

    def apply(self):
        self.password = self.ent_pw.get()
        self.remember = bool(self.var_rem.get())


class MyLockerApp(tk.Tk):
    def __init__(self) -> None:
        super().__init__()

        self.title("MyLocker — Şeffaf USB Şifreleme Kasası")
        self.geometry("820x560")
        self.minsize(720, 460)

        self._configure_style()

        self.session = SessionManager()
        atexit.register(self._safe_shutdown)

        self.current_key_path: str | None = None
        self.current_keyfile: KeyFile | None = None
        self.vfs_enabled: bool = is_winfspy_available()

        self._build_ui()
        self._refresh_table()

        if self.session.recovered_folders:
            names = "\n".join(str(p) for p in self.session.recovered_folders)
            self.after(
                200,
                lambda: messagebox.showinfo(
                    "Çökme Kurtarma",
                    f"Önceki oturumdan kalan kilitli klasörler güvenli biçimde geri yüklendi:\n{names}",
                ),
            )

        self.after(300, self._check_winfsp_on_startup)

        self.monitor = UsbEventMonitor(
            on_key_inserted=lambda kp: self.after(0, self._on_usb_inserted, kp),
            on_key_removed=lambda: self.after(0, self._on_usb_removed),
            on_system_suspend=self._on_system_suspend,
        )
        self.monitor.start()

        self.protocol("WM_DELETE_WINDOW", self._on_close_requested)

    # --- UI construction ----------------------------------------------------

    def _configure_style(self) -> None:
        style = ttk.Style(self)
        for theme in ("vista", "winnative", "clam"):
            if theme in style.theme_names():
                style.theme_use(theme)
                break
        style.configure("Title.TLabel", font=("Segoe UI", 14, "bold"))
        style.configure("Status.TLabel", font=("Segoe UI", 10))
        style.configure("Warn.TLabel", font=("Segoe UI", 9), foreground="#9a4d00")

    def _build_ui(self) -> None:
        self.columnconfigure(0, weight=1)
        self.rowconfigure(2, weight=1)

        # 1) Top Header & USB status bar
        top = ttk.Frame(self, padding=(14, 12, 14, 6))
        top.grid(row=0, column=0, sticky="ew")
        top.columnconfigure(1, weight=1)

        self.lbl_icon = ttk.Label(top, text="🔌", font=("Segoe UI Emoji", 28))
        self.lbl_icon.grid(row=0, column=0, rowspan=2, padx=(0, 12))

        self.lbl_title = ttk.Label(top, text="MyLocker", style="Title.TLabel")
        self.lbl_title.grid(row=0, column=1, sticky="w")

        self.lbl_status = ttk.Label(
            top,
            text="USB anahtarı bekleniyor... (Tüm korunan öğeler diskte şifreli durumda)",
            style="Status.TLabel",
        )
        self.lbl_status.grid(row=1, column=1, sticky="w")

        top_btns = ttk.Frame(top)
        top_btns.grid(row=0, column=2, rowspan=2, sticky="e")

        self.btn_unlock_session = ttk.Button(top_btns, text="🔑 Oturumu Aç", command=self._prompt_and_unlock, state=tk.DISABLED)
        self.btn_unlock_session.pack(side=tk.LEFT, padx=3)

        self.btn_lock_session = ttk.Button(top_btns, text="🔒 Kilitle", command=self._manual_lock_session, state=tk.DISABLED)
        self.btn_lock_session.pack(side=tk.LEFT, padx=3)

        self.btn_keygen = ttk.Button(top_btns, text="USB Hazırla...", command=self._create_usb_key)
        self.btn_keygen.pack(side=tk.LEFT, padx=3)

        # 2) Banner for WinFsp / Device Remember status
        banner = ttk.Frame(self, padding=(14, 2, 14, 6))
        banner.grid(row=1, column=0, sticky="ew")
        banner.columnconfigure(0, weight=1)

        self.lbl_vfs_banner = ttk.Label(banner, text="", style="Warn.TLabel")
        self.lbl_vfs_banner.grid(row=0, column=0, sticky="w")

        self.btn_install_winfsp = ttk.Button(banner, text="WinFsp Sürücüsünü Kur", command=self._install_winfsp_flow)
        self.btn_forget_device = ttk.Button(banner, text="Bu Cihazı Unut", command=self._forget_device, state=tk.DISABLED)
        self.btn_forget_device.grid(row=0, column=2, sticky="e", padx=(6, 0))

        self._update_vfs_banner()

        # 3) Protected items list
        mid = ttk.Frame(self, padding=(14, 4, 14, 8))
        mid.grid(row=2, column=0, sticky="nsew")
        mid.columnconfigure(0, weight=1)
        mid.rowconfigure(0, weight=1)

        cols = ("kind", "name", "path", "status")
        self.tree = ttk.Treeview(mid, columns=cols, show="headings", selectmode="browse")
        self.tree.heading("kind", text="Tür")
        self.tree.heading("name", text="Ad")
        self.tree.heading("path", text="Orijinal Konum")
        self.tree.heading("status", text="Durum")

        self.tree.column("kind", width=100, anchor="w", stretch=False)
        self.tree.column("name", width=160, anchor="w")
        self.tree.column("path", width=310, anchor="w")
        self.tree.column("status", width=200, anchor="w")

        vsb = ttk.Scrollbar(mid, orient="vertical", command=self.tree.yview)
        self.tree.configure(yscrollcommand=vsb.set)
        self.tree.grid(row=0, column=0, sticky="nsew")
        vsb.grid(row=0, column=1, sticky="ns")
        self.tree.bind("<Double-1>", lambda _e: self._open_selected())

        # 4) Bottom Action Bar
        bar = ttk.Frame(self, padding=(14, 6, 14, 12))
        bar.grid(row=3, column=0, sticky="ew")

        self.btn_add_folder = ttk.Button(bar, text="📁 Klasör Kilitle...", command=self._protect_folder, state=tk.DISABLED)
        self.btn_add_folder.pack(side=tk.LEFT, padx=(0, 5))

        self.btn_attach_vault = ttk.Button(bar, text="📂 Mevcut Kasa Ekle...", command=self._attach_vault, state=tk.DISABLED)
        self.btn_attach_vault.pack(side=tk.LEFT, padx=(0, 5))

        self.btn_add_file = ttk.Button(bar, text="📄 Dosya Kilitle...", command=self._protect_file, state=tk.DISABLED)
        self.btn_add_file.pack(side=tk.LEFT, padx=(0, 5))

        self.btn_add_exe = ttk.Button(bar, text="⚙️ Uygulama (.exe) Kilitle...", command=self._protect_exe, state=tk.DISABLED)
        self.btn_add_exe.pack(side=tk.LEFT, padx=(0, 5))

        self.btn_unprotect = ttk.Button(bar, text="🔓 Korumayı Kaldır", command=self._unprotect_selected, state=tk.DISABLED)
        self.btn_unprotect.pack(side=tk.RIGHT)

        self.btn_open = ttk.Button(bar, text="▶ Aç / Çalıştır", command=self._open_selected, state=tk.DISABLED)
        self.btn_open.pack(side=tk.RIGHT, padx=(0, 5))

    # --- WinFsp detection & offline embedded install ------------------------

    def _update_vfs_banner(self) -> None:
        self.vfs_enabled = is_winfspy_available()
        if self.vfs_enabled:
            self.lbl_vfs_banner.config(
                text="Şeffaf Erişim (WinFsp): Hazır — Dosyalar diskte daima şifreli kalır.",
                foreground="#1b6e2d",
            )
            self.btn_install_winfsp.grid_forget()
        elif sys.platform != "win32":
            self.lbl_vfs_banner.config(
                text="Bilgi: Linux ortamında WinFsp sürücüsü pasiftir (yalnızca çekirdek/arayüz önizleme modu).",
                foreground="#666666",
            )
            self.btn_install_winfsp.grid_forget()
        elif not is_winfsp_installed():
            self.lbl_vfs_banner.config(
                text="Uyarı: Şeffaf erişim için WinFsp sürücüsü kurulu değil.",
                foreground="#9a4d00",
            )
            self.btn_install_winfsp.grid(row=0, column=1, sticky="e")
        else:
            self.lbl_vfs_banner.config(
                text="Uyarı: WinFsp kurulu ancak 'winfspy' Python paketi eksik (pip install winfspy).",
                foreground="#9a4d00",
            )
            self.btn_install_winfsp.grid_forget()

    def _check_winfsp_on_startup(self) -> None:
        if sys.platform != "win32" or is_winfsp_installed():
            return
        extra = [Path(d) for d in get_removable_drives()]
        msi = find_bundled_winfsp_msi(extra)
        if msi is not None:
            ans = messagebox.askyesno(
                "WinFsp Sürücüsü Gerekli",
                "Dosya ve klasörlere şifrelemesini kaldırmadan erişebilmek için WinFsp sürücüsü gereklidir.\n\n"
                f"Paket içinde gömülü kurulum bulundu ({msi.name}).\n"
                "Şimdi sessizce kurulsun mu? (Windows tek seferlik Yönetici izni isteyecektir.)",
            )
            if ans:
                self._install_winfsp_flow()

    def _install_winfsp_flow(self) -> None:
        extra = [Path(d) for d in get_removable_drives()]
        msi = find_bundled_winfsp_msi(extra)
        if msi is None:
            picked = filedialog.askopenfilename(
                title="WinFsp Kurulum Dosyasını (.msi) Seçin",
                filetypes=[("Windows Installer", "*.msi")],
            )
            if not picked:
                return
            msi = Path(picked)

        self.lbl_vfs_banner.config(text="WinFsp kuruluyor, lütfen bekleyin...", foreground="blue")
        self.update()
        ok, msg = install_winfsp_msi(msi)
        self._update_vfs_banner()
        if ok:
            messagebox.showinfo("WinFsp Kuruldu", msg)
            if self.current_keyfile and not self.session.is_unlocked:
                self._try_auto_unlock()
        else:
            messagebox.showwarning("WinFsp Kurulamadı", msg)

    # --- USB events & authentication ----------------------------------------

    def _on_usb_inserted(self, key_path: str) -> None:
        self.current_key_path = key_path
        try:
            kf = KeyFile.load(Path(key_path))
        except Exception as exc:
            self.lbl_icon.config(text="⚠️")
            self.lbl_status.config(text=f"USB anahtar dosyası okunamadı: {exc}", foreground="red")
            return

        self.current_keyfile = kf
        self._update_vfs_banner()
        self._try_auto_unlock()

    def _try_auto_unlock(self) -> None:
        if self.current_keyfile is None:
            return
        res = self.session.authenticate_usb(self.current_keyfile, password=None, enable_vfs=self.vfs_enabled)
        if res.unlocked:
            self._update_ui_state()
            if res.errors:
                messagebox.showwarning("Kısmi Uyarı", "\n".join(res.errors))
        elif res.needs_password:
            self._update_ui_state()
            self._prompt_and_unlock()
        else:
            self._update_ui_state()

    def _prompt_and_unlock(self) -> None:
        if self.current_keyfile is None:
            return
        dlg = PasswordDialog(
            self,
            "MyLocker — Oturum Parolası",
            show_remember=self.session.auth_store.is_supported,
            default_remember=self.session.auth_store.has_remembered(self.current_keyfile.key_id.hex()),
        )
        if dlg.password is None:
            return

        self.lbl_status.config(text="Doğrulanıyor ve şifreli kasalar bağlanıyor...", foreground="blue")
        self.update()

        res = self.session.authenticate_usb(
            self.current_keyfile,
            password=dlg.password,
            remember_device=dlg.remember,
            enable_vfs=self.vfs_enabled,
        )
        self._update_ui_state()
        if not res.unlocked:
            messagebox.showerror("Giriş Başarısız", "\n".join(res.errors) or "Yanlış parola veya USB anahtarı.")
        elif res.errors:
            messagebox.showwarning("Kısmi Uyarı", "\n".join(res.errors))

    def _on_usb_removed(self) -> None:
        self.session.lock_session()
        self.current_key_path = None
        self.current_keyfile = None
        self._update_ui_state()

    def _on_system_suspend(self) -> None:
        # Called directly from Win32 event thread so unmount finishes before sleep/eject
        self.session.lock_session()
        try:
            self.after(0, self._update_ui_state)
        except Exception:
            pass

    def _manual_lock_session(self) -> None:
        self.session.lock_session()
        self._update_ui_state()

    def _forget_device(self) -> None:
        kid = self.session.active_key_id or (self.current_keyfile.key_id.hex() if self.current_keyfile else None)
        if not kid:
            return
        self.session.forget_this_device(kid)
        self._update_ui_state()
        messagebox.showinfo("Cihaz Unutuldu", "Bu cihaz için hatırlanan parola önbelleği silindi.")

    # --- UI state & table refresh -------------------------------------------

    def _update_ui_state(self) -> None:
        unlocked = self.session.is_unlocked
        has_usb = self.current_keyfile is not None

        if unlocked:
            self.lbl_icon.config(text="🔓")
            lbl = self.current_keyfile.label if self.current_keyfile and self.current_keyfile.label else "USB Anahtarı"
            self.lbl_status.config(
                text=f"Aktif ({lbl}) — Kilitli öğeler şifreli halde orijinal konumlarından erişilebilir",
                foreground="#1b6e2d",
            )
        elif has_usb:
            self.lbl_icon.config(text="🔑")
            self.lbl_status.config(
                text="USB Anahtarı algılandı — Erişim için oturum parolanızı girin.",
                foreground="#0055aa",
            )
        else:
            self.lbl_icon.config(text="🔌")
            self.lbl_status.config(
                text="USB anahtarı bekleniyor... (Tüm korunan öğeler diskte şifreli durumda)",
                foreground="#222222",
            )

        self.btn_unlock_session.config(state=tk.NORMAL if (has_usb and not unlocked) else tk.DISABLED)
        self.btn_lock_session.config(state=tk.NORMAL if unlocked else tk.DISABLED)

        kid = self.session.active_key_id or (self.current_keyfile.key_id.hex() if self.current_keyfile else None)
        has_rem = bool(kid and self.session.auth_store.has_remembered(kid))
        self.btn_forget_device.config(state=tk.NORMAL if has_rem else tk.DISABLED)

        action_state = tk.NORMAL if unlocked else tk.DISABLED
        for btn in (
            self.btn_add_folder,
            self.btn_attach_vault,
            self.btn_add_file,
            self.btn_add_exe,
            self.btn_open,
            self.btn_unprotect,
        ):
            btn.config(state=action_state)

        self._refresh_table()

    def _refresh_table(self) -> None:
        self.tree.delete(*self.tree.get_children())
        for item in self.session.registry.list_items():
            self.tree.insert(
                "",
                tk.END,
                iid=item.item_id,
                values=(
                    KIND_LABELS.get(item.kind, item.kind),
                    item.display_name,
                    item.original_path,
                    self.session.item_status(item),
                ),
            )

    def _selected_item(self) -> ProtectedItem | None:
        sel = self.tree.selection()
        if not sel:
            return None
        return self.session.registry.get(sel[0])

    # --- Protection actions -------------------------------------------------

    def _protect_folder(self) -> None:
        folder = filedialog.askdirectory(title="Şifrelenecek Klasörü Seçin")
        if not folder:
            return
        try:
            self.lbl_status.config(text="Klasör şifreleniyor ve şeffaf erişime bağlanıyor...", foreground="blue")
            self.update()
            item, rec = self.session.protect_folder(
                folder, with_recovery=True, mount_immediately=self.vfs_enabled
            )
            self._update_ui_state()
            msg = f"'{item.display_name}' şifrelendi.\n\nUSB takılı olduğu sürece orijinal konumundan doğrudan kullanabilirsiniz."
            if rec:
                msg += f"\n\nKURTARMA ANAHTARI (yalnızca bir kez gösterilir, güvenli bir yere not edin):\n{rec}"
            messagebox.showinfo("Klasör Kilitlendi", msg)
        except Exception as exc:
            self._update_ui_state()
            messagebox.showerror("Hata", f"Klasör kilitlenemedi:\n{exc}")

    def _attach_vault(self) -> None:
        folder = filedialog.askdirectory(title="Mevcut Şifreli MyLocker Klasörünü Seçin")
        if not folder:
            return
        try:
            item = self.session.attach_existing_vault(folder, mount_immediately=self.vfs_enabled)
            self._update_ui_state()
            messagebox.showinfo("Kasa Eklendi", f"'{item.display_name}' eklendi ve erişime açıldı.")
        except Exception as exc:
            self._update_ui_state()
            messagebox.showerror("Hata", f"Mevcut kasa eklenemedi:\n{exc}")

    def _protect_file(self) -> None:
        fpath = filedialog.askopenfilename(title="Şifrelenecek Dosyayı Seçin")
        if not fpath:
            return
        try:
            self.lbl_status.config(text="Dosya şifreleniyor...", foreground="blue")
            self.update()
            item = self.session.protect_file(fpath, enable_vfs=self.vfs_enabled)
            self._update_ui_state()
            extra = (
                "Orijinal konumunda symlink olarak erişilebilir."
                if item.link_mode == "symlink"
                else "Windows Geliştirici Modu kapalı olduğu için .mlock bağlantısı oluşturuldu."
            )
            messagebox.showinfo("Dosya Kilitlendi", f"'{item.display_name}' şifrelendi.\n{extra}")
        except Exception as exc:
            self._update_ui_state()
            messagebox.showerror("Hata", f"Dosya kilitlenemedi:\n{exc}")

    def _protect_exe(self) -> None:
        epath = filedialog.askopenfilename(
            title="Şifrelenecek Uygulamayı (.exe) Seçin",
            filetypes=[("Windows Uygulaması", "*.exe")],
        )
        if not epath:
            return

        src = Path(epath).resolve()
        # If the .exe sits in a dedicated app folder with companion DLLs, offer folder lock
        dll_siblings = [p for p in src.parent.glob("*.dll")]
        if dll_siblings and src.parent.name.lower() not in ("desktop", "downloads", "system32"):
            use_folder = messagebox.askyesnocancel(
                "Uygulama Bağımlılıkları Algılandı",
                f"'{src.name}' yanında {len(dll_siblings)} adet .dll dosyası bulunuyor.\n\n"
                "• EVET: Tüm uygulama klasörünü şifrele (önerilen — DLL bağımlılıklarıyla sorunsuz çalışır)\n"
                "• HAYIR: Yalnızca seçilen .exe dosyasını tekil şifrele",
            )
            if use_folder is None:
                return
            if use_folder:
                try:
                    item, _ = self.session.protect_folder(src.parent, with_recovery=False, mount_immediately=self.vfs_enabled)
                    self._update_ui_state()
                    messagebox.showinfo("Uygulama Klasörü Kilitlendi", f"'{item.display_name}' şifrelendi ve erişime açıldı.")
                except Exception as exc:
                    self._update_ui_state()
                    messagebox.showerror("Hata", str(exc))
                return

        try:
            self.lbl_status.config(text="Uygulama şifreleniyor...", foreground="blue")
            self.update()
            item = self.session.protect_exe(src, enable_vfs=self.vfs_enabled)
            self._update_ui_state()
            messagebox.showinfo(
                "Uygulama Kilitlendi",
                f"'{item.display_name}' şifrelendi.\n\n"
                "USB takılıyken orijinal konumundan çift tıklayarak çalıştırabilirsiniz; "
                "USB çıkarıldığında uygulama otomatik kapanır ve bir daha başlatılamaz.",
            )
        except Exception as exc:
            self._update_ui_state()
            messagebox.showerror("Hata", f"Uygulama kilitlenemedi:\n{exc}")

    def _open_selected(self) -> None:
        item = self._selected_item()
        if item is None:
            return
        try:
            self.session.open_item(item.item_id)
        except Exception as exc:
            messagebox.showerror("Açılamadı", str(exc))

    def _unprotect_selected(self) -> None:
        item = self._selected_item()
        if item is None:
            return
        ans = messagebox.askyesno(
            "Korumayı Kalıcı Kaldır",
            f"'{item.display_name}' üzerindeki şifreleme kalıcı olarak kaldırılıp normal düz metin haline döndürülsün mü?",
        )
        if not ans:
            return
        try:
            self.lbl_status.config(text="Şifreleme kaldırılıyor...", foreground="blue")
            self.update()
            self.session.unprotect_item(item.item_id)
            self._update_ui_state()
            messagebox.showinfo("Tamamlandı", f"'{item.display_name}' üzerindeki koruma kaldırıldı.")
        except Exception as exc:
            self._update_ui_state()
            messagebox.showerror("Hata", f"Koruma kaldırılamadı:\n{exc}")

    def _create_usb_key(self) -> None:
        usb_dir = filedialog.askdirectory(title="MyLocker Anahtarı Oluşturulacak USB Sürücüsünü Seçin")
        if not usb_dir:
            return
        label = simpledialog.askstring("USB Etiketi", "Bu USB anahtarı için bir isim/etiket girin:", initialvalue="Ana USB")
        if label is None:
            return
        try:
            kf = KeyFile.generate(label=label.strip())
            out = kf.save(Path(usb_dir) / "MyLocker" / "keys")
            messagebox.showinfo(
                "USB Anahtarı Oluşturuldu",
                f"USB artık MyLocker anahtarı olarak hazır!\n\nAnahtar dosyası: {out}",
            )
        except Exception as exc:
            messagebox.showerror("Hata", f"USB anahtarı oluşturulamadı:\n{exc}")

    # --- shutdown -----------------------------------------------------------

    def _safe_shutdown(self) -> None:
        try:
            self.monitor.stop()
        except Exception:
            pass
        try:
            self.session.lock_session()
        except Exception:
            pass

    def _on_close_requested(self) -> None:
        if self.session.is_unlocked:
            ans = messagebox.askyesno(
                "MyLocker'dan Çıkış",
                "MyLocker kapatıldığında tüm şeffaf erişimler kilitlenecek ve açık şifreli uygulamalar kapatılacaktır.\n\n"
                "Çıkmak istediğinize emin misiniz?",
            )
            if not ans:
                return
        self._safe_shutdown()
        self.destroy()


def _handle_open_mlock_cli(mlock_path: str) -> int:
    """Handle double-clicking a `.mlock` fallback file on Windows."""
    try:
        meta = json.loads(Path(mlock_path).read_text(encoding="utf-8"))
        item_id = meta.get("item_id")
    except Exception:
        item_id = None

    root = tk.Tk()
    root.withdraw()
    sm = SessionManager()
    item = sm.registry.get(item_id) if item_id else None
    if item and item.vault_rel_path:
        target = sm.registry.items_mount_dir / Path(item.vault_rel_path)
        if target.is_file():
            if sys.platform == "win32":
                os.startfile(str(target))  # type: ignore[attr-defined]
            return 0
    messagebox.showwarning(
        "MyLocker — Dosya Kilitli",
        "Bu dosya MyLocker ile şifrelenmiştir.\n\nAçmak için MyLocker uygulamasını çalıştırıp USB anahtarınızı takın.",
    )
    return 1


if __name__ == "__main__":
    if len(sys.argv) >= 3 and sys.argv[1] == "--open-mlock":
        sys.exit(_handle_open_mlock_cli(sys.argv[2]))
    app = MyLockerApp()
    app.mainloop()
