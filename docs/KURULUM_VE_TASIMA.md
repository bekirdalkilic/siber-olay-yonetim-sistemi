# Kurulum ve PostgreSQL Taşıma Rehberi

Bu rehber, projeyi **başka bir Linux bilgisayara** kurmayı ve mevcut PostgreSQL verisini oraya taşımayı anlatır.
Komutlar proje kök dizininden çalıştırılır. `<...>` biçimindeki yer tutucuları `<` `>` işaretleriyle birlikte
kendi değerinizle değiştirin. Parola ve anahtarları komut satırına, koda ya da bu dosyaya yazmayın.

**Neyin denendiği:** Bölüm 3'teki taşıma akışı (dump → boş kümeye restore → `roles.sql`) izole, geçici iki
PostgreSQL 18.3 kümesi arasında gerçekten denendi: tüm tabloların içeriği ve `siber_api` yetkileri aynı çıktı.
Gerçek (canlı) veritabanına dokunulmadı. Bölüm 1 (paket kurulumu) ve diğer dağıtımlar için komutlar denenmedi;
paket adları dağıtıma göre değişebilir.

## 0. Önce bilmeniz gerekenler

| Konu | Açıklama |
|---|---|
| Sürümler | Denenen: Python 3.15 + PostgreSQL 18.3 (Fedora); ayrıca Python 3.10.12 + PostgreSQL 16. Asgari sürüm olarak test edilmedi. |
| Rol `siber_api` | Uygulamanın kullandığı düşük yetkili rol. **Tek veritabanına değil PostgreSQL kümesine aittir**; yeni bilgisayarda yeniden oluşturulur ve parolası yeniden verilir. |
| Şema sırası | `schema.sql` → `roles.sql` → `001` → `002` → `003` → `004` → `005`. Sıra bozulursa dosyalar açık bir hata verip durur. |
| Fiziksel silme | Analistler silinmez, pasifleştirilir. Taşıma sırasında kaynak veritabanına **yazılmaz**; `pg_dump` yalnızca okur. |
| Güvenlik duvarı | Bu sistem gerçek firewall engellemesi yapmaz; ajanlar yalnızca log dosyası okur. |

## 1. Hedef bilgisayara yazılım kurulumu

Fedora / RHEL ailesi:

```bash
sudo dnf install -y python3 python3-pip git postgresql-server postgresql
sudo postgresql-setup --initdb          # yalnızca PostgreSQL ilk kez kuruluyorsa
sudo systemctl enable --now postgresql
```

Debian / Ubuntu:

```bash
sudo apt update
sudo apt install -y python3 python3-venv python3-pip git postgresql postgresql-client
sudo systemctl enable --now postgresql
```

Bu iki dağıtımda da PostgreSQL yönetici hesabı genellikle `postgres` işletim sistemi kullanıcısıdır. Aşağıdaki
`psql` komutlarını `sudo -u postgres psql ...` biçiminde çalıştırabilir ya da `-U <yonetici>` ile kendi yönetici
rolünüzü kullanabilirsiniz.

## 2. Projeyi kopyalama ve Python ortamı

```bash
git clone <depo-adresi> siber-olay-yonetimi        # ya da proje klasörünü kopyalayın
cd siber-olay-yonetimi
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
pytest -q          # veritabanı ayarı yoksa gerçek SQL testleri atlanır; geri kalanı çalışmalı
```

Klasörü kopyalıyorsanız `.venv/` dizinini **kopyalamayın** (yeniden oluşturun). Kişisel not dosyalarını
(`not.txt`, `not2.txt`, `Claude outputs/`) ve `.env*` dosyalarını hedefe götürmeniz gerekmez.

## 3. Veritabanı: iki yol

### Yol A: Boş veritabanından yeni kurulum (veri taşımadan)

```bash
psql -U <yonetici> -d postgres -c "CREATE DATABASE siber_olay_yonetimi"
for dosya in database/schema.sql database/roles.sql \
             database/migrations/001_kullanicilar.sql database/migrations/002_olay_atama.sql \
             database/migrations/003_olay_hareketleri.sql database/migrations/004_analist_yonetimi.sql \
             database/migrations/005_olay_yeniden_acma.sql; do
    psql -v ON_ERROR_STOP=1 -U <yonetici> -d siber_olay_yonetimi -f "$dosya" || break
done
psql -U <yonetici> -d siber_olay_yonetimi        # içinde: \password siber_api
```

`roles.sql` çalışırken verdiği uyarıları okuyun. İzlenen cihazı kaydedin (ajandaki `--cihaz-adi` ile aynı ad):

```sql
INSERT INTO cihazlar (cihaz_adi, ip_adresi) VALUES ('demo-fw-01', '10.0.0.1');
```

İlk yönetici hesabı (parola ekranda sorulur; ardından analistleri web arayüzünden açabilirsiniz):

```bash
export ADMIN_DATABASE_URL="postgresql://<yonetici>@localhost/siber_olay_yonetimi"
python -m scripts.kullanici_olustur --kullanici-adi <ad> --yetki yonetici
```

### Yol B: Mevcut veritabanını taşıma (olaylar, kullanıcılar, geçmiş korunur)

**B1. Kaynak bilgisayarda yedek alın** (salt okunur; kaynak veritabanı değişmez):

```bash
pg_dump -U <yonetici> --format=custom --no-owner -f siber.dump siber_olay_yonetimi
```

> `siber.dump` **parola özetlerini (Argon2id hash) ve olay verilerini** içerir. Güvenli kanaldan taşıyın
> (`scp siber.dump <kullanici>@<hedef>:`), taşıma bitince iki tarafta da silin, depoya eklemeyin.

**B2. Hedef bilgisayarda rolü ve boş veritabanını hazırlayın.** Rolü *önce* oluşturmak gerekir; çünkü dump,
`001_kullanicilar.sql`'in `kullanicilar` tablosundaki yetkilerini de taşır ve bu yetkiler rol olmadan geri yüklenemez:

```bash
psql -v ON_ERROR_STOP=1 -U <yonetici> -d postgres \
     -c "CREATE ROLE siber_api LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS" \
     -c "CREATE DATABASE siber_olay_yonetimi"
```

(Rol zaten varsa ilk komut hata verir; bu durumda yalnızca `CREATE DATABASE` çalıştırın.)

**B3. Geri yükleyin, yetkileri yeniden kurun, parolayı verin:**

```bash
pg_restore -U <yonetici> --no-owner --exit-on-error -d siber_olay_yonetimi siber.dump
psql -v ON_ERROR_STOP=1 -U <yonetici> -d siber_olay_yonetimi -f database/roles.sql
psql -U <yonetici> -d siber_olay_yonetimi        # içinde: \password siber_api
```

`roles.sql` yeniden çalıştırılabilir; hangi migrasyonların uygulandığını kendisi algılar ve yetkileri buna göre
yeniden verir. Sonunda *"Etkili yetkiler beklenen listeyle aynı"* notunu görmelisiniz; bir `WARNING` varsa
okuyun.

**B4. Kaynak veritabanında `004` hiç uygulanmadıysa** (yani yönetim sayfaları henüz kullanılmadıysa), hedefte
geri yüklemeden sonra bir kez uygulayın. Zaten uygulanmışsa dosya açık bir hata verip durur ve hiçbir şeyi
değiştirmez:

```bash
psql -v ON_ERROR_STOP=1 -U <yonetici> -d siber_olay_yonetimi -f database/migrations/004_analist_yonetimi.sql
```

**B5. Doğrulayın.** Aynı sorguyu kaynakta ve hedefte çalıştırıp çıktıları karşılaştırın:

```bash
for t in cihazlar olaylar kullanicilar analist_uzmanliklari olay_hareketleri; do
  echo -n "$t: "
  psql -U <yonetici> -At -d siber_olay_yonetimi \
       -c "SELECT count(*), md5(string_agg(x::text, '|' ORDER BY x::text)) FROM $t x"
done
```

Satır sayısı ve `md5` değerleri iki tarafta aynı olmalıdır (`004` hiçbir satırı değiştirmez, yalnızca bir kuralı
genişletir ve yetki verir; B4'ü uyguladıysanız da sayılar aynı kalır).

**Sürüm uyumu:** hedefteki PostgreSQL ana sürümü kaynaktakinden **düşük olmamalıdır** (yüksek olabilir). Aksi
halde `pg_restore` sürüm hatası verebilir; bu durumda hedefe kaynakla aynı ya da daha yeni sürümü kurun.

## 4. Uygulamayı yapılandırma ve başlatma

Ortam değişkenleri:

| Değişken | Zorunlu | Anlamı |
|---|---|---|
| `DATABASE_URL` | evet | `postgresql://siber_api@localhost:5432/siber_olay_yonetimi` (parola adreste yazılmaz) |
| `API_KEY` | evet | Ajanların `X-API-KEY` ile gönderdiği anahtar; ajanın `API_KEY`'i ile aynı olmalı |
| `SECRET_KEY` | giriş sayfaları için | Oturum çerezini imzalar; en az 32 karakter. Yoksa web arayüzü kapalı kalır |
| `COOKIE_SECURE` | hayır | `0` ise oturum çerezi düz HTTP'de de gider (yalnız HTTPS'siz deneme için; varsayılan: Secure) |
| `AUTO_ASSIGN_ENABLED` | hayır | `true` ise yeni olay uygun analiste otomatik atanır |
| `ANALYST_EVENTS_ENABLED` | hayır | `true` ise analist/yönetici olay ekranları **ve Analist Yönetimi / Yeniden Atama sayfaları** açılır. Kapalıyken bu sayfalar 404 verir |

Veritabanı parolasını adrese yazmak yerine `~/.pgpass` kullanın (izin `600` olmalı, yoksa PostgreSQL yok sayar):

```bash
printf '%s\n' 'localhost:5432:siber_olay_yonetimi:siber_api:<PAROLA>' >> ~/.pgpass
chmod 600 ~/.pgpass
```

Elle başlatma:

```bash
read -rs -p "API_KEY: " API_KEY; echo; export API_KEY
read -rs -p "SECRET_KEY: " SECRET_KEY; echo; export SECRET_KEY
export DATABASE_URL="postgresql://siber_api@localhost:5432/siber_olay_yonetimi"
export AUTO_ASSIGN_ENABLED=true ANALYST_EVENTS_ENABLED=true
python -m flask --app src.api.app:create_app run --host 127.0.0.1 --port 5000
```

Bu Flask geliştirme sunucusudur; internete açmayın (HTTPS ve WSGI sunucusu hazırlanmamıştır).

**Hazır demo betikleri** (`demo-baslat.sh`, `demo-saldiri.sh`) projenin dışındaki şu dosyaları bekler; bunlar
depoda **yoktur** ve gizlidir:

- `~/.config/siber-olay-demo/api_key`: yeni bir anahtar üretin (eskisini kopyalamak zorunda değilsiniz):
  `mkdir -p ~/.config/siber-olay-demo && python3 -c "import secrets; print(secrets.token_urlsafe(32))" > ~/.config/siber-olay-demo/api_key && chmod 600 ~/.config/siber-olay-demo/api_key`
- `~/.pgpass_siber`: `~/.pgpass` ile aynı biçimde, `chmod 600` (betik `PGPASSFILE` ile bunu kullanır).
- `~/.config/siber-olay-demo/nft_sunum_20261208.log`: yalnızca `demo-saldiri.sh` için; eski bilgisayardan
  `scp` ile kopyalayın.

## 5. Kurulum sonrası kontrol listesi

1. `curl -s http://127.0.0.1:5000/health` → `{"status":"ok"}`
2. Tarayıcıda `http://127.0.0.1:5000/giris` açılır; yönetici hesabıyla girilir.
3. Yönetici panelinde **Analist Yönetimi** ve **Olay Yeniden Atama** düğmeleri görünür (`ANALYST_EVENTS_ENABLED`).
4. **Analist Yönetimi**'nden bir analist oluşturun, uzmanlık verin; `Analist oluşturuldu.` bildirimi çıkmalı.
5. Ajanı `--kuru-calistirma` ile deneyin, sonra gerçek gönderimle olayın panelde göründüğünü doğrulayın.
6. Testleri **ayrı** bir test veritabanında çalıştırın (README "Testler" bölümü). Gerçek veritabanında
   çalıştırmayın: testler satır ekler, `siber_api` bunları silemez.

## 6. Sık karşılaşılan sorunlar

| Belirti | Neden / çözüm |
|---|---|
| Analist Yönetimi'nde "Veritabanı güncellemesi gerekli" (503) | `004_analist_yonetimi.sql` uygulanmamış (Bölüm 3, B4 / Yol A). |
| `/yonetici/analistler` 404 veriyor | `ANALYST_EVENTS_ENABLED=true` verilmemiş. |
| Girişte sürekli giriş sayfasına dönüyor | Düz HTTP'de Secure çerez gitmiyor: `COOKIE_SECURE=0` verin (yalnızca deneme için). |
| `role "siber_api" does not exist` (restore sırasında) | B2 adımı atlanmış; rolü oluşturup `pg_restore`'u temiz bir veritabanıyla yeniden çalıştırın. |
| `permission denied for table ...` | `roles.sql` çalıştırılmamış ya da `004` sonrası yetkiler eksik: `roles.sql`'i yeniden çalıştırın. |
| `FATAL: password authentication failed for user "siber_api"` | `\password siber_api` verilmemiş ya da `~/.pgpass` satırı/izni yanlış. |
| `pg_restore: error: unsupported version` | Hedef PostgreSQL, kaynaktan eski. Daha yeni sürüm kurun. |

## 7. Geri alma

Taşıma kaynağı değiştirmediği için kaynak sistem olduğu gibi çalışmaya devam eder. Hedefte vazgeçerseniz:
`DROP DATABASE siber_olay_yonetimi;` (yalnızca hedefte, taşınan kopyada) ve gerekirse `DROP ROLE siber_api;`.
`004`'ü geri almak için dosyanın sonundaki yorum satırlarındaki adımları, **önce yedek alarak** uygulayın.
