# NetPanel

**Yalnızca yerel olarak çalışan, terminal temalı web arayüzlü Linux ağ izleyicisi.**

NetPanel, tek sayfalık panelini `127.0.0.1` üzerinden sunar; günlük, saatlik ve
uygulama bazlı trafiği, dinleme portlarını ve kısa bir sistem özetini gösterir.
Telemetri, harici CDN veya dışa giden hiçbir istek yoktur.

[![Lisans: MIT](docs/badges/license-mit.svg)](LICENSE)
[![Python 3.10+](docs/badges/python-3.10.svg)](https://www.python.org/)
[![tests](https://github.com/labirend/netpanel/actions/workflows/tests.yml/badge.svg)](https://github.com/labirend/netpanel/actions/workflows/tests.yml)

> English documentation: [README.md](README.md)

<p align="center">
  <img src="docs/netpanel.gif" alt="NetPanel tanıtımı" width="100%">
</p>

## Özellikler

- **Günlük kullanım** — bugünkü toplam inen/ayrılan trafik (`vnstat`)
- **Saatlik döküm** — son 24 saat, saat bazında
- **Son 7 gün** — günlük özet tablosu
- **Bugün uygulama bazlı** — hangi süreç ne kadar indirdi/gönderdi
  (isteğe bağlı toplayıcı servisi; kurulu değilse gizlenir)
- **Anlık trafik** — canlı hız + süreç bazlı dağılım (`nethogs`; sudo yoksa
  `ss` soket sayaçlarıyla yedek)
- **Açık portlar** — dinleme soketleri + süreç adı/PID
- **Sistem özeti** — RAM, disk, uptime, bekleyen güncelleme, ClamAV imza yaşı,
  aktif bağlantı sayısı
- **İki dilli arayüz** — Türkçe ve İngilizce; tarayıcı diline göre seçilir,
  istenirse anında değiştirilir
- Tek Python dosyası + tarayıcı; harici font, JS veya CSS yok

## Gereksinimler

- Python 3.10+ (yalnızca standart kütüphane)
- `vnstat` — günlük/saatlik toplamlar
- `nethogs` — uygulama bazlı ölçüm (önerilir)
- `iproute2` (`ss`) — portlar ve yedek ölçüm
- `systemd` — yalnızca toplayıcı servisi için

**Platform desteği:** Yalnızca Linux. Panel `/proc`, `vnstat`, `nethogs`, `ss`
ve `systemd` kullandığı için Windows ve macOS desteklenmez. WSL2 paneli
çalıştırabilir, ancak yalnızca WSL sanal makinesinin trafiğini görür —
Windows ana makinesinin trafiğini değil.

Bağımlılıkları kurun:

```bash
# Ubuntu / Debian
sudo apt install vnstat nethogs iproute2

# Fedora
sudo dnf install vnstat nethogs iproute

# Arch / Manjaro
sudo pacman -S vnstat nethogs iproute2
```

vnstat servisini etkinleştirin (bazı dağıtımlarda paketle birlikte gelir):

```bash
sudo systemctl enable --now vnstat
```

## Kurulum

### A seçeneği — git

```bash
git clone https://github.com/labirend/netpanel.git
cd netpanel
./install.sh
```

### B seçeneği — git olmadan

1. Tarayıcıda <https://github.com/labirend/netpanel> adresini açın.
2. **Code → Download ZIP** ile indirip arşivi çıkarın.
3. Çıkan klasörde (genellikle `netpanel-main`) bir terminal açıp çalıştırın:

```bash
sh install.sh
```

Her iki yöntem dosyaları `~/.local/share/netpanel/` altına kurar ve
`~/.local/bin/netpanel` başlatıcısını oluşturur. `~/.local/bin` `PATH`'inizde
değilse kabuk profilinize ekleyin.

### İsteğe bağlı: günlük uygulama toplayıcısı

Uygulama bazlı günlük kullanımın kaydedilmesi için:

```bash
./install.sh --with-collector
```

Servis hakkında:

- root olarak çalışır (`nethogs` ağ yakalama izni ister); kurulumda **bir kez**
  sudo parolası sorulur
- Ayrıcalıklı kod `/usr/local/lib/netpanel/` altına root sahipli (0755) kurulur
  — kullanıcının yazabildiği bir dizinden asla çalıştırılmaz
- Yalnızca yerel bir SQLite dosyasına yazar
  (`/var/lib/netpanel/usage.db`, 0600, kurulumu yapan kullanıcıya ait)
- İnternet kullanmaz, dışarı hiçbir veri göndermez
- Maliyet: ~10–20 MB RAM, ortalama %1'in altında CPU, günde birkaç KB disk
- systemd sertleştirmesi: `NoNewPrivileges`, `ProtectSystem=strict`,
  `ProtectHome=read-only`, `ReadWritePaths=/var/lib/netpanel`

Toplayıcı kurulu değilse panel normal çalışır; yalnızca "bugün uygulama bazlı"
bölümü görünmez.

Not: toplayıcı yalnızca çalıştığı sürece trafiği sayar; listede gösterilen
toplam, günlük toplamdan küçük olabilir (panel kapsam oranını gösterir).

## Kullanım

```bash
netpanel              # sudo parolası ister, paneli başlatır, tarayıcıyı açar
netpanel --no-sudo    # parola sormaz (uygulama ölçümü ss yöntemine düşer)
netpanel --port 0     # rastgele boş port
netpanel --no-browser # yalnızca sunucuyu başlatır
```

Kapatmak için paneldeki **GÜVENLİ KAPAT** düğmesini veya `Ctrl+C` kullanın.
Panel kapanınca web sunucusu süreci sonlanır (ayrı kurulmuş toplayıcı servisi
çalışmaya devam eder).

### Dil

Arayüz, tarayıcı dili `tr` ile başlıyorsa Türkçe, aksi halde İngilizce açılır.
Başlıktaki TR/EN anahtarı dili anında değiştirir; seçim `localStorage`'a
kaydedilir ve sonraki açılışta korunur.

## Güvenlik

- Yalnızca `127.0.0.1` üzerinde dinler; dış bağlantı kabul etmez
- Her API isteği, sayfaya gömülen süreç başına rastgele bir token ister;
  böylece başka web siteleri API'yi çağıramaz (CSRF koruması)
- `Host` başlığı doğrulaması DNS rebinding saldırılarını engeller
- Durum değiştiren isteklerde `Origin` doğrulaması
- Katı Content-Security-Policy ve `X-Frame-Options`, `nosniff`,
  `Referrer-Policy` başlıkları
- Sayfa tamamen gömülüdür: harici font, CDN, izleme, telemetri yok
- Panel, sudo parolasını **kendisi istemez ve saklamaz**; yalnızca sudo'nun
  kendi isteğine izin verir (`sudo -v`). Kalıcı `NOPASSWD` kuralı oluşturmaz
- Toplayıcı servisi yalnızca yerel dosyaya yazar; ağ üzerinden hiçbir şey
  göndermez

## Mimari

```
                    ┌────────────────────────────────────────────┐
  tarayıcı ─HTTP──▶ │ netpanel.py                                │
  (127.0.0.1)       │  · HTTP sunucusu (token + Host/Origin)      │
                    │  · gömülü HTML/CSS/JS (TR/EN)               │
                    │  · Panel toplayıcıları                      │
                    └───────┬───────────┬───────────┬────────────┘
                            │           │           │
                       vnstat      ss / nethogs   /proc, apt, ClamAV
                            │           │           │
                            ▼           ▼           ▼
                     trafik DB    canlı soketler  sistem bilgisi

  isteğe bağlı root servisi: netpanel_collector.py
      nethogs → süreç bazlı farklar → SQLite (/var/lib/netpanel/usage.db)
                                             │
                                    netpanel.py tarafından okunur
```

`netpanel.py` saf ayrıştırıcıları (sisteme dokunmadan test edilir), `Panel`
veri toplayıcısını, HTTP sunucusunu ve gömülü arayüzü içerir.
`netpanel_collector.py` aynı ayrıştırıcıları ve veritabanı yardımcılarını
kullanır.

## Sorun giderme

**Panelde sıfır trafik görünüyor.**
vnstat'ın çalıştığını ve veri topladığını kontrol edin: `vnstat` ve
`sudo systemctl status vnstat`. Kurulumdan sonra birkaç dakika bekleyin.

**Uygulama bazlı trafik "ölçüm başarısız" diyor.**
nethogs sudo ister. `--no-sudo` olmadan başlatıp parola isteğini onaylayın
veya nethogs kurun: `sudo apt install nethogs`.

**"Bugün uygulama bazlı" görünmüyor.**
Toplayıcı isteğe bağlıdır: `./install.sh --with-collector` çalıştırın ve
`systemctl status netpanel-collector` ile kontrol edin.

**Port kullanımda.**
NetPanel otomatik olarak rastgele boş bir porta geçer. `--port 0` da
kullanabilirsiniz.

**Panel tarayıcıda açılmıyor.**
`--no-browser` ile başlatıp ekranda yazan adresi elle açın.

## Kaldırma

```bash
# toplayıcı kuruluysa:
sudo systemctl disable --now netpanel-collector
sudo rm /etc/systemd/system/netpanel-collector.service
sudo systemctl daemon-reload
sudo rm -r /usr/local/lib/netpanel
sudo rm -r /var/lib/netpanel

# panel:
rm -f ~/.local/bin/netpanel
rm -r ~/.local/share/netpanel
```

## Testler

```bash
python3 -m unittest discover -s . -p 'test_*.py'
```

Test paketi ayrıştırıcıları, toplayıcıları, HTTP sunucusunu (güvenlik
kontrolleri dahil), toplayıcı boru hattını ve gömülü arayüzü kapsar.

## Katkı

Issue ve pull request'ler memnuniyetle karşılanır. PR açmadan önce testleri
çalıştırın ve arayüzü harici kaynaklardan uzak tutun.

## Lisans

MIT — bkz. [LICENSE](LICENSE).
