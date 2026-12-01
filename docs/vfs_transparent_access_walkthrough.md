# MyLocker — Şeffaf USB Erişimi ve Dosya/Klasör/Uygulama Şifreleme Özeti

Bu belge, MyLocker'a eklenen **WinFsp tabanlı şeffaf erişim (VFS)**, **orijinal konumda klasör/tekil dosya/`.exe` şifreleme**, **oturum/cihaz başına DPAPI+USB parola önbelleği** ve **gömülü WinFsp kurucu** mimarisinin özetini ve Windows test adımlarını içerir.

---

## Yapılan Değişiklikler

### 1. Çekirdek Kripto & Rastgele Erişimli VFS Motoru (`mlref/`, `mlvfs/`)
- **`mlref/vault.py`:**
  - `Credentials` sınıfına oturum/cihaz içi `precomputed_k_pw` önbelleği eklendi (birden fazla kasa açılırken Argon2id tekrarını önler; yalnızca başarılı `aead_decrypt` sonrasında kaydedilir).
  - `OpenVault.wipe()` metodu eklendi.
- **`mlvfs/rblob.py`:**
  - `format-v1` (`.mlf`) ile %100 uyumlu `RandomAccessBlob` motoru geliştirildi.
  - 64 KiB chunk tabanlı O(1) seek ile rastgele okuma, yazma ve boyut değiştirme (`truncate`) destekler; her yazmada yeni rastgele 96-bit nonce üretir ve LRU düz metin önbelleğini kapanışta sıfırlar.
- **`mlvfs/backend.py`:**
  - Platformdan bağımsız, thread-safe `VaultFS` sanal dosya sistemi oluşturuldu (`stat`, `listdir`, `open_handle`, `create_file`, `read`, `write`, `truncate`, `mkdir`, `rmdir`, `rename`, `unlink`, delete-on-close, büyük/küçük harf duyarsız arama ve atomik `vault.mlv` commit).

### 2. WinFsp Adaptörü, Atomik Mount & Gömülü Kurucu (`mlvfs/`, `drivers/`)
- **`mlvfs/winfsp_fs.py`:**
  - `winfspy` üzerinden `VaultFS`'i Windows dosya sistemine bağlayan `WinFspMount` adaptörü eklendi (`.exe` çalıştırma izinleri dahil).
- **`mlvfs/mount_manager.py`:**
  - Klasörler için orijinal konumda şeffaf erişim sağlayan atomik swap (`Gizli` ↔ `.Gizli.mlvault`) + WinFsp directory mount + `active_mounts.json` çökme kurtarma mekanizması eklendi.
- **`mlvfs/winfsp_installer.py` & `drivers/README.md`:**
  - Windows makinede WinFsp kurulu mu kontrol eden ve paket içine konulan `drivers/winfsp.msi` dosyasını çevrimdışı sessiz kurulumla (`msiexec /i ... /qn`) yükleyen yardımcı eklendi.

### 3. Oturum Yönetimi, DPAPI Cihaz Hatırlama ve `.exe` Başlatıcı (`mlsession/`, `mlstub/`)
- **`mlsession/registry.py`:** Klasör, tekil dosya ve `.exe` öğelerinin kalıcı kayıt defteri (`%LOCALAPPDATA%\MyLocker\registry.json`) ve veri dizini yönetimi.
- **`mlsession/dpapi.py`:** Windows DPAPI + `HKDF(K_usb, key_id, "MyLocker/v1/device-remember")` entropisiyle cihaz başına 1 kez parola önbelleği (`K_usb` hosta yazılmaz; USB yokken çözülemez).
- **`mlsession/launcher.py` & `mlstub/stub.c`:**
  - Tekil `.exe` dosyaları için sır içermeyen hafif C tetikleyicisi (`mlstub.exe` + 24 bayt `MLSTUB\0\0 + item_id` overlay).
  - Kullanıcı SID'ine özel DACL'li Named Pipe sunucusu (`\\.\pipe\MyLocker-Launcher-<SID>`) ve başlatılan şifreli `.exe` süreçlerini USB çıkarılınca topluca kapatan Windows Job Object takipçisi (`ProcessTracker`).
  - Derleme betikleri: `mlstub/build.bat` (Windows MinGW) ve `mlstub/build_linux_cross.sh` (Linux MinGW-w64).
- **`mlsession/session.py`:** Tüm USB doğrulama, otomatik kasa bağlama, klasör/tekil dosya/`.exe` kilitleme, kalıcı koruma kaldırma ve USB çıkarıldığında anında kilitleme orkestrasyonu.

### 4. Yeni Arayüz, USB Olay İzleyici ve Paketleme (`gui/`, `pyproject.toml`, `build_exe.bat`)
- **`gui/usb_detect.py`:** `WM_DEVICECHANGE` (`DBT_DEVICEARRIVAL`, `DBT_DEVICEQUERYREMOVE`, `DBT_DEVICEREMOVECOMPLETE`), `WM_POWERBROADCAST` (`PBT_APMSUSPEND`) ve 0.5 sn yedek polling içeren `UsbEventMonitor`.
- **`gui/app.py`:** Korunan öğeler panosu (klasör / dosya / `.exe` ekleme, mevcut şifreli kasayı başka PC'den bağlama, USB hazırlama/keygen, tek oturum parolası + "Bu cihazı hatırla" diyaloğu, gömülü WinFsp kurulum uyarısı, `.mlock` yedek açıcı).
- **`pyproject.toml` & `build_exe.bat`:** `winfspy`, `mlstub.exe` ve opsiyonel `drivers/winfsp.msi` paketlemesi eklendi.

---

## Linux Doğrulama Sonuçları
- `tests/test_rblob.py` (6/6), `tests/test_vfs_backend.py` (2/2), `tests/test_session_and_registry.py` (3/3) ve `tests/test_vault.py` (11/11) gerçek Argon2id + AES-256-GCM ile geçti (`22 passed, 0 failed`).

---

## Windows Ortamında Yapılacak Test ve Derleme Adımları
1. Resmi **WinFsp** `.msi` dosyasını (`https://winfsp.dev/rel/`) indirip `drivers\winfsp.msi` olarak kopyalayın.
2. `mlstub\build.bat` çalıştırarak `mlstub\mlstub.exe` dosyasını derleyin.
3. Bağımlılıkları kurup tam `pytest` test takımını çalıştırın:
   ```bat
   .\.venv\Scripts\pip install -e ".[dev]"
   .\.venv\Scripts\pytest
   ```
4. Canlı arayüz testi:
   ```bat
   .\.venv\Scripts\python gui\app.py
   ```
   - Klasör kilitle → USB takılıyken orijinal konumda aç/düzenle → USB çıkar → erişilemediğini doğrula → USB tak (cihaz hatırlandıysa parolasız açıldığını doğrula).
   - Tekil dosya kilitle → orijinal konumdan aç → USB çıkarınca kapandığını doğrula.
   - Tekil `.exe` kilitle → USB yokken uyarı verdiğini, USB varken çalıştığını ve USB çıkınca otomatik kapandığını doğrula.
5. Her şey doğrulandıktan sonra `build_exe.bat` ile taşınabilir `dist\MyLocker` paketini oluşturun.
