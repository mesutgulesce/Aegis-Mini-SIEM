# Aegis Mini SIEM

Yerel bilgisayarda çalışan, tamamen ücretsiz ve açık kaynak kütüphanelerle geliştirilmiş, açıklanabilir kural tabanlı **Mini SIEM (Security Information and Event Management)** ve **SOC Dashboard** uygulaması.

> **Güvenlik Notu:** Bu proje yalnızca savunma amaçlı analiz, eğitim ve portföy gösterimi içindir. Hiçbir saldırı, tarama veya izinsiz erişim özelliği içermez. Varsayılan olarak yalnızca `127.0.0.1` (localhost) üzerinde çalışır.

---

## Özellikler

- **Log Collector (`collectors/`)**
  - CSV (genel ve Windows Security Event Log dışa aktarımı) desteği
  - JSON / JSONL (genel ve Windows Event Log dışa aktarımı) desteği
  - Linux `auth.log` / syslog formatı (`sshd`, `sudo`, `pam`, `useradd`)
  - Standart veri modeline (`NormalizedLog`) dönüştürme ve **SQLite**'ta saklama
  - SHA-256 `log_hash` ile tekrarlı log içe aktarmayı (duplicate) engelleme
  - Satır numarası ve hata nedeni içeren detaylı içe aktarma raporu
  - Tek tıkla **Demo Data** yükleme

- **Açıklanabilir Tehdit Tespit Motoru (`detection/`)**
  - **RULE-001 — Brute Force:** Aynı IP'den belirli sürede (varsayılan 5 dk) `>= 5` başarısız giriş
  - **RULE-002 — Password Spraying:** Aynı IP'den belirli sürede (varsayılan 15 dk) `>= 4` farklı kullanıcı hesabına başarısız giriş
  - **RULE-003 — Suspicious Login After Failures:** Başarısız girişlerin ardından aynı IP'den başarılı oturum açma
  - **RULE-004 — Off-Hours Login:** Mesai saatleri dışında (varsayılan 22:00–06:00 UTC) başarılı oturum açma
  - **RULE-005 — Unusual / Privileged Activity:** Yüksek riskli güvenlik olayları (`4720`, `4726`, `4732`, `4740`, `1102`) ve ayrıcalıklı hesaplara (`root`, `admin`, `administrator`, vb.) yönelik tekrarlı başarısız girişler
  - Tüm eşik değerleri **Threat Detection** ekranından düzenlenir ve SQLite `settings` tablosunda saklanır.
  - Her uyarı benzersiz ID (`ALT-...`), olay türü, IP, zaman, önem derecesi (`Critical`, `High`, `Medium`, `Low`), açıklama ve ilgili ham log kayıtları ile kaydedilir.

- **SOC Dashboard (`dashboard/`)**
  - Karanlık temalı modern güvenlik operasyon merkezi arayüzü
  - Sol navigasyon: `Overview`, `Real-Time Monitoring`, `Log Explorer`, `Threat Detection`, `Incidents`, `Reports`, `Settings`
  - KPI kartları, zamana göre olay grafiği, önem derecesi dağılımı, en aktif IP adresleri ve son uyarı akışı (Plotly)

- **Incident Management**
  - Uyarıları arama ve filtreleme
  - Durum yönetimi: `Open` → `Investigating` → `Resolved`
  - Analist notları ekleme ve tam denetim geçmişi (`incident_history`)
  - İlgili ham log kanıtlarını görüntüleme

- **Reporting (`reports/`)**
  - Tarih aralığına göre filtreli raporlama
  - Profesyonel **PDF** güvenlik raporu (`fpdf2`)
  - Formül enjeksiyonuna karşı korumalı **CSV** uyarı ve log dışa aktarımı

---

## Proje Mimarisi

```text
Mını SIEM/
├── app.py                        # Streamlit giriş noktası ve navigasyon
├── requirements.txt              # Python bağımlılıkları
├── .gitignore
├── .streamlit/
│   └── config.toml               # Localhost bağlama ve koyu SOC teması
├── core/
│   ├── config.py                 # Yollar, sabitler ve varsayılan kural eşikleri
│   ├── models.py                 # NormalizedLog, DetectionAlert, ImportResult modelleri
│   ├── realtime.py               # Arka plan canlı izleme yöneticisi (RealtimeMonitor)
│   └── security.py               # XSS escape, CSV injection koruması, redaksiyon, yükleme doğrulama
├── database/
│   └── db.py                     # Parametreli SQLite katmanı ve CRUD işlemleri
├── collectors/
│   ├── base.py                   # Zaman damgası normalizasyonu, hash ve Windows Event eşlemesi
│   ├── live_base.py              # Genişletilebilir LiveCollector soyut arayüzü
│   ├── windows_live_collector.py # Windows Security / System / Application canlı collector
│   ├── csv_collector.py          # Genel ve Windows Event Log CSV ayrıştırıcısı
│   ├── json_collector.py         # JSON / JSONL ayrıştırıcısı
│   ├── linux_auth_collector.py   # Linux auth.log / syslog ayrıştırıcısı
│   └── manager.py                # Dosya doğrulama, yönlendirme ve Demo Data yükleyici
├── detection/
│   ├── rules.py                  # 5 açıklanabilir, yapılandırılabilir tespit kuralı
│   └── engine.py                 # Kural motoru orkestratörü
├── reports/
│   ├── csv_report.py             # Güvenli CSV rapor üreticisi
│   └── pdf_report.py             # PDF rapor üreticisi (fpdf2)
├── dashboard/
│   ├── styles.py                 # Karanlık SOC CSS teması
│   ├── components.py             # Güvenli HTML bileşenleri ve Plotly yardımcıları
│   └── views/
│       ├── overview.py
│       ├── realtime.py
│       ├── log_explorer.py
│       ├── threat_detection.py
│       ├── incidents.py
│       ├── reports.py
│       └── settings.py
├── data/
│   ├── generate_demo_data.py     # Sentetik log üretici (RFC 5737 test IP'leri)
│   ├── demo_linux_auth.log
│   ├── demo_windows_events.csv
│   └── demo_app_events.json
└── tests/
    ├── test_security.py
    ├── test_collectors.py
    ├── test_detection.py
    ├── test_database.py
    ├── test_reports.py
    ├── test_realtime.py
    └── test_windows_real_logs.py
```

---

## Kurulum ve Çalıştırma (Windows)

### 1. Sanal Ortam Oluşturma ve Bağımlılıkları Yükleme

Proje klasöründe PowerShell açıp şu komutları çalıştırın:

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
```

### 2. Uygulamayı Başlatma

```powershell
streamlit run app.py
```

PowerShell script çalıştırma izni (Execution Policy) nedeniyle sanal ortamı aktifleştiremezseniz doğrudan `.exe` yolunu kullanabilirsiniz:

```powershell
.\.venv\Scripts\streamlit.exe run app.py
```

Tarayıcınızda otomatik olarak `http://127.0.0.1:8501` açılır.

> **İlk Kullanım:** `Overview` veya `Log Explorer` ekranındaki **Load Demo Data** butonuna tıklayarak sentetik test senaryolarını tek tıkla yükleyebilir ve tüm tehdit tespit kurallarının ürettiği uyarıları inceleyebilirsiniz.

### 3. Sentetik Test Verilerini Yeniden Üretmek (İsteğe Bağlı)

```powershell
python data/generate_demo_data.py
```

### 4. Birim Testlerini Çalıştırma

```powershell
pytest -v
```

Alternatif olarak sanal ortam aktifleştirmeden:

```powershell
.\.venv\Scripts\pytest.exe -v
```

---

## Gerçek Zamanlı İzleme (Real-Time Monitoring)

Aegis Mini SIEM, mevcut mimariyi ve 5 tespit kuralını koruyarak **yerel Windows Event Log kanallarını** arka planda salt okunur olarak izler:

- **Desteklenen kanallar:** `Security`, `System`, `Application`.
- **Modüler yapı:** `collectors/live_base.py` içindeki `LiveCollector` arayüzü sayesinde ileride Linux Syslog, `auth.log` tailer veya uygulama log izleyicileri tespit motorunu değiştirmeden eklenebilir.
- **Yalnızca yeni olaylar ve devamlılık:** Windows `EventRecordID` değerleri SQLite `collector_checkpoints` tablosunda saklanır. Uygulama kapatılıp açıldığında kaldığı yerden devam eder; SHA-256 `log_hash` ile mükerrer kayıt engellenir.
- **Donmayan arka plan mimarisi:** `core/realtime.py` içindeki `RealtimeMonitor` daemon thread üzerinde kontrollü polling (varsayılan 7 sn, ayarlanabilir 5–60 sn) yapar. `SIEMDatabase` thread-safe `RLock` ve `WAL`/`busy_timeout` ile eşzamanlı erişimi güvenle yönetir.
- **Veri kaynakları ayrımı:**
  - `Windows Live` (`windows_live`): Gerçek zamanlı collector ile toplanan canlı Windows olayları.
  - `Manual Import` (`manual_import`): Kullanıcının elle yüklediği CSV/JSON/Log dosyaları.
  - `Synthetic Demo` (`demo`): Paketlenen sentetik test senaryoları.
- **İzin gereksinimi:**
  - `Application` ve `System` kanalları **normal kullanıcı** yetkisiyle canlı okunabilir.
  - `Security` kanalı (`4624`, `4625`, `4720`, `4726`, `4732`, `4740`, `1102`) Windows güvenlik politikası gereği **Yönetici (Administrator)** PowerShell üzerinden başlatıldığında okunabilir. Normal modda uygulama çökmez; ilgili kanalda `"Requires Admin"` durumunu bildirir.
- **Kullanım:**
  1. Uygulamayı başlatın (`.\.venv\Scripts\streamlit.exe run app.py`).
  2. Sol menüden **Real-Time Monitoring** sayfasını açın.
  3. Kanal ve polling süresini seçip **Start Monitoring** (veya tek seferlik **Poll Once Now**) butonuna tıklayın.
  4. İzlemeyi durdurmak için **Stop Monitoring** butonunu kullanın.

---

## Gerçek Windows Event Log Dışa Aktarma ve İçe Aktarma

Canlı sistemde **hiçbir güvenlik ayarı veya denetim politikası değiştirmeden**, yalnızca mevcut `Security` olay günlüklerini (`4624`, `4625`, `4720`, `4726`, `4732`, `4740`, `1102`) salt okunur olarak dışa aktarabilirsiniz:

1. PowerShell'i **Yönetici olarak** açın (Windows Security günlüğünü okumak için gereklidir).
2. Aşağıdaki tek komutu çalıştırıp CSV dosyasını Masaüstüne kaydedin:

```powershell
Get-WinEvent -FilterHashtable @{LogName='Security'; Id=4624,4625,4720,4726,4732,4740,1102} -MaxEvents 500 -ErrorAction SilentlyContinue | Select-Object TimeCreated, Id, ProviderName, LevelDisplayName, MachineName, Message | Export-Csv -Path "$env:USERPROFILE\Desktop\windows_security_export.csv" -NoTypeInformation -Encoding UTF8
```

*(JSON olarak dışa aktarmak isterseniz `Export-Csv ...` yerine `ConvertTo-Json -Depth 3 | Out-File "$env:USERPROFILE\Desktop\windows_security_export.json" -Encoding UTF8` kullanabilirsiniz.)*

3. Uygulamada **Log Explorer → Import Log Files** bölümünden `windows_security_export.csv` (veya `.json`) dosyasını yükleyin.
4. Elle yüklenen kayıtlar otomatik olarak `origin = manual_import`, canlı Windows collector kayıtları `origin = windows_live`, sentetik demo kayıtları ise `origin = demo` etiketiyle ayrılır; **Origin** filtresinden birbirinden ayırabilirsiniz.

> **Gizlilik Uyarısı:** Gerçek Windows olay kayıtlarınızı GitHub'a yüklemeyin (`*.evtx` ve `windows_security_export.*` dosyaları `.gitignore` ile hariç tutulmuştur).

---

## Güvenlik Tasarımı

- **SQL Injection Koruması:** Tüm SQLite sorgularında `?` parametreli sorgular kullanılır.
- **Dosya Yükleme Doğrulaması:** Yalnızca `.csv`, `.json`, `.jsonl`, `.log`, `.txt` uzantılı, en fazla 10 MB boyutunda düz metin dosyaları kabul edilir; binary içerik (`\x00`) reddedilir.
- **XSS Koruması:** Özel HTML kartlarına yerleştirilen tüm log/analist verileri `html.escape` ile temizlenir.
- **CSV Injection Koruması:** `=`, `+`, `-`, `@`, `\t`, `\r` ile başlayan hücreler dışa aktarımda `'` ile etkisizleştirilir.
- **Hassas Veri Redaksiyonu:** Log mesajlarındaki `password=...`, `token=...`, `secret=...` benzeri kalıplar saklanmadan önce `[REDACTED]` olarak maskelenir.
- **Localhost İzolasyonu:** `.streamlit/config.toml` ile yalnızca `127.0.0.1` adresine bağlanır ve XSRF koruması etkindir.
