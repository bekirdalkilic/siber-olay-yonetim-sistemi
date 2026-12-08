# Güvenlik Duvarı Tabanlı Olay Yönetimi

Linux güvenlik günlüklerini (SSH ve nftables) dosyadan okuyup şüpheli etkinlikleri bulan ve bulduklarını
PostgreSQL veritabanına kaydeden bir olay yönetimi sistemi. Bilgisayar Programcılığı bitirme projesi olarak
geliştirilmektedir; proje henüz tamamlanmadı.

## Teknolojiler

Python, Flask, PostgreSQL (psycopg 3) ve pytest. Parolalar Argon2id ile saklanır (argon2-cffi). Paket
sürümleri `requirements.txt` dosyasındadır. nftables yalnızca log kaynağı olarak kullanılır. Giriş sayfaları
Bootstrap 5.3.9 (MIT, depoya dahil) kullanır. Projenin kendi lisansı belirlenmemiştir.

Denenen sürümler: Python 3.15 ve PostgreSQL 18.3 (Fedora); ayrıca Python 3.10.12 ve PostgreSQL 16. Bunlar
denenmiş sürümlerdir, asgari sürüm olarak test edilmemiştir.

## Nasıl çalışır

```
log dosyası -> parser -> dedektör -> ajan --HTTP--> Flask API -> PostgreSQL
```

- **Parser** (`src/ssh_parser.py`, `src/nft_parser.py`): log satırını okunabilir bir sözlüğe çevirir.
- **Dedektör** (`src/ssh_detector.py`, `src/port_scan_detector.py`): kısa süre içindeki tekrarlara bakıp alarm üretir.
- **Ajan** (`src/ssh_ajan.py`, `src/nft_ajan.py`): log dosyasını bir kez baştan sona okur, alarmları API'ye gönderir.
- **API** (`src/api/`): ajanlardan gelen olayı `POST /api/v1/events` ile alır ve veritabanına yazar.
- **Veritabanı** (`database/`): tablolar (`cihazlar`, `olaylar`, `kullanicilar`) ve `siber_api` rolü.
- Ayrıca `data/` (örnek loglar), `scripts/` (giriş hesabı aracı) ve `tests/` dizinleri vardır.

SSH ve nftables logları ayrı parser, dedektör ve ajanla işlenir. Aynı gün, aynı cihaz, tür, kaynak ve hedef
için gelen olay yeni satır açmaz; mevcut satırın `tekrar_sayisi` değeri artar (bu kontrol için olaya bir
fingerprint hesaplanır).

## Tespit kuralları

- **SSH brute-force:** aynı IP'den 60 saniye içinde en az 6 başarısız parola denemesi.
- **Port taraması:** aynı kaynak IP'den aynı hedef IP'ye 10 saniye içinde en az 11 farklı porta SYN denemesi.

## Kurulum

Komutlar proje kök dizininden çalıştırılır. `<...>` biçimindeki yer tutucuları (örneğin `<yonetici>`: PostgreSQL
yönetici rolünüz) `<` ve `>` işaretleriyle birlikte kendi değerinizle değiştirin.

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
```

PostgreSQL dosyaları bu sırayla çalıştırılmalıdır: `schema.sql`, `roles.sql`, `001_kullanicilar.sql`,
`002_olay_atama.sql`, `003_olay_hareketleri.sql`, `004_analist_yonetimi.sql`, `005_olay_yeniden_acma.sql` (aşağıdaki komut yalnızca ilk
adımları gösterir; **tam kurulum, başka bilgisayara taşıma ve PostgreSQL veri taşıma için
[docs/KURULUM_VE_TASIMA.md](docs/KURULUM_VE_TASIMA.md) dosyasına bakın**).

```bash
psql -U <yonetici> -d postgres -c "CREATE DATABASE siber_olay_yonetimi"
psql -v ON_ERROR_STOP=1 -U <yonetici> -d siber_olay_yonetimi -f database/schema.sql
psql -v ON_ERROR_STOP=1 -U <yonetici> -d siber_olay_yonetimi -f database/roles.sql
psql -U <yonetici> -d siber_olay_yonetimi        # içinde: \password siber_api
psql -v ON_ERROR_STOP=1 -U <yonetici> -d siber_olay_yonetimi -f database/migrations/001_kullanicilar.sql
```

`roles.sql`, uygulamanın kullandığı `siber_api` rolünü ve yetkilerini oluşturur. İzole bir PostgreSQL 18.3
laboratuvarında denenmiştir; projenin canlı veritabanına uygulanmamıştır. Çalışırken verdiği uyarıları okuyun.
`siber_api` tek bir veritabanına değil, PostgreSQL kümesinin geneline aittir.

Olay gönderecek cihaz önce `cihazlar` tablosuna eklenmelidir (ajandaki `--cihaz-adi` ile aynı ad):

```sql
INSERT INTO cihazlar (cihaz_adi, ip_adresi) VALUES ('demo-fw-01', '10.0.0.1');
```

Web arayüzüne girmek için bir hesap oluşturulur (parola ekranda sorulur):

```bash
export ADMIN_DATABASE_URL="postgresql://<yonetici>@localhost/siber_olay_yonetimi"
python -m scripts.kullanici_olustur --kullanici-adi <ad> --yetki yonetici    # veya analist
```

## Çalıştırma

API için `API_KEY` ve `DATABASE_URL` zorunludur; biri eksikse uygulama başlamaz. `SECRET_KEY` web oturumu ve
giriş sayfaları için gerekir. Anahtarları kaynak koda veya komut satırına yazmayın; terminalde gizli girin.
Ajanın kullandığı `API_KEY`, API'ninkiyle aynı olmalıdır.

```bash
read -rs -p "API_KEY: " API_KEY; echo; export API_KEY
read -rs -p "SECRET_KEY: " SECRET_KEY; echo; export SECRET_KEY    # giriş sayfaları için; en az 32 karakter
export DATABASE_URL="postgresql://siber_api@localhost:5432/siber_olay_yonetimi"
python -m flask --app src.api.app run
```

Veritabanı parolasını adrese yazmak yerine `~/.pgpass` dosyasını kullanın. API `http://127.0.0.1:5000`
adresinde açılır; bu Flask'ın geliştirme sunucusudur. `SECRET_KEY` yoksa giriş sayfaları kapalı kalır, olay
API'si çalışır. Girişi HTTPS olmadan yerelde denerken oturum çerezi gönderilmezse `COOKIE_SECURE=0` verin.

Ajanlar (`API_KEY` tanımlı, API açık, cihaz kayıtlıyken). `--kuru-calistirma` olmadan çalışan ajan alarmları API'ye
gerçekten gönderir ve API'nin bağlı olduğu veritabanına olay yazar:

```bash
python -m src.ssh_ajan --log <ssh_log_dosyasi> --yil <yil> --cihaz-adi <cihaz> --saat-dilimi Europe/Istanbul
python -m src.nft_ajan --log <nft_log_dosyasi> --yil <yil> --cihaz-adi <cihaz> --saat-dilimi Europe/Istanbul
```

Syslog satırlarında yıl bulunmadığı için `--yil` ve `--saat-dilimi` verilmelidir.

### Örnek loglarla deneme (veritabanı gerekmez)

`--kuru-calistirma` alarmları yalnızca ekrana yazar; API'ye göndermez, `API_KEY` de gerekmez.

```bash
python -m src.ssh_ajan --log data/ssh_demo_bruteforce.log --yil 2026 --cihaz-adi demo-fw-01 \
    --saat-dilimi Europe/Istanbul --kuru-calistirma
python -m src.nft_ajan --log data/nft_sample.log --yil 2026 --cihaz-adi demo-fw-01 \
    --saat-dilimi Europe/Istanbul --kuru-calistirma
```

İlk komut 2 SSH alarmı, ikinci komut 1 port taraması alarmı bulur.

## Testler

```bash
pytest -q          # veya: python -m pytest -q
```

Veritabanı ayarı yoksa gerçek SQL testleri atlanır, geri kalanı çalışır.

**Veritabanı testlerini gerçek proje veritabanında (`siber_olay_yonetimi`) çalıştırmayın.** Testler tablolara
satır ekler ve `siber_api` bu satırları silemez. Ayrı bir veritabanı hazırlayın (örneğin `siber_olay_test`):
yukarıdaki kurulum sırasını ona uygulayın, `cihazlar` tablosuna `test-fw-01` adlı bir cihaz ekleyin, sonra:

```bash
export TEST_DATABASE_URL="postgresql://siber_api@localhost:5432/siber_olay_test"
export TEST_ADMIN_DATABASE_URL="postgresql://<yonetici>@localhost:5432/siber_olay_test"
pytest -q
```

## Durum

**Çalışan ve testi olan özellikler**

- Dosyadan log okuma; SSH ve nftables için ayrı parser, dedektör ve ajan; `--kuru-calistirma`.
- Olay API'si: API anahtarı kontrolü, alan doğrulama, tekrar eden olayları tek satırda sayma.
- Web giriş ve çıkış: Argon2id, hatalı girişte hesap kilidi, CSRF koruması, `yönetici` ve `analist` rolleri.
- Hesap oluşturma aracı; PostgreSQL şeması ve rol betiği.

**Henüz yapılmadı**

- Analist ve yönetici panelleri yalnızca yer tutucudur: olay listesi, olay detayı, durum takibi, kullanıcı
  yönetimi ve cihaz listesi yoktur.
- Olay durumu, olay atama ve SLA takibi yoktur.
- Canlı nftables bağlantısı ve otomatik IP engelleme yoktur. Ajanlar yalnızca dosya okur, kendi kendine
  çalışmaz.

**Bilinen sınırlamalar**

- Aynı log dosyasını ajanla iki kez çalıştırmak `tekrar_sayisi` değerini iki kez artırır.
- Log tek bir yıla ait sayılır; 31 Aralık - 1 Ocak geçişi doğru işlenmez.
- nftables parser'ı yalnızca `NFT_LOG:` önekli satırları okur.
- Ajanlar için tek bir paylaşılan API anahtarı vardır; üretim ortamı (HTTPS, WSGI sunucusu) hazırlanmamıştır.
