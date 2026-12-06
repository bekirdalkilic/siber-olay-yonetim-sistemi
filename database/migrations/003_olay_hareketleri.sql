-- 003: Olay hareketleri (olay inceleme geçmişi) için veritabanı altyapısı.
--
-- Bu dosya YALNIZCA veritabanı yapısını hazırlar. İnceleme, not ekleme ve kapatma işlemlerini
-- yapan kod (API/web tarafı) ayrı bir adımdır.
-- Yeni kurulum sırası: schema.sql -> roles.sql -> migrations/001_kullanicilar.sql
--                      -> migrations/002_olay_atama.sql -> migrations/003_olay_hareketleri.sql
-- Çalıştırma (veritabanı yöneticisi hesabıyla, hedef veritabanında):
--   psql -v ON_ERROR_STOP=1 -d <veritabani> -f database/migrations/003_olay_hareketleri.sql
--
-- Güvenlik ve veri koruma:
--  - Hiçbir tablo ya da sütun silinmez, mevcut hiçbir satır (olay, kullanıcı, cihaz, uzmanlık)
--    değişmez ya da silinmez. Yalnızca YENİ bir tablo eklenir; olaylar ve kullanicilar tablolarının
--    yapısı, yetkileri ve dosyaları aynı kalır.
--  - Tek işlemde (BEGIN/COMMIT) çalışır: bir adım başarısız olursa hiçbir şey değişmez.
--  - Dosya TEKRAR ÇALIŞTIRILMAZ. Zaten uygulanmışsa baştaki kontrol açık bir hata verip durur.
--  - Uygulamadan önce veritabanının yedeğini alın (pg_dump).
--
-- Tasarım:
--  - olay_hareketleri, bir olay üzerinde analistin yaptığı işlemlerin DEĞİŞTİRİLEMEZ geçmişidir
--    (kim, hangi olayda, ne zaman, ne yaptı, açıklaması ne). Her işlem yeni bir satırdır; satırlar
--    güncellenmez ve silinmez. Olayın BUGÜNKÜ durumu olaylar.durum sütununda durmaya devam eder.
--  - islem_turu: incelemeye_baslandi / not_eklendi / kapatildi.
--  - aciklama: incelemeye_baslandi için isteğe bağlı (NULL olabilir); not_eklendi ve kapatildi için
--    zorunlu. Hiçbir işlemde boş ("", "   ", yalnız satır sonu) olamaz ve en fazla 2000 KARAKTER
--    olabilir. Yalnızca boşluk, sekme ve satır sonu "boş" sayılır.
--  - Sonraki aşamada olay durumunu değiştiren UPDATE (olaylar.durum) ile bu tabloya INSERT AYNI
--    PostgreSQL işleminde yapılacaktır; biri başarısız olursa ikisi de geri alınır. Bu dosya, o
--    işlemin ihtiyaç duyduğu yetkileri ve kısıtları sağlar. Hangi durumdan hangisine geçilebileceği,
--    işlemi yapanın olaya atanmış analist olması gibi iş kuralları UYGULAMA tarafında denetlenir;
--    bu dosya bunları GARANTİ ETMEZ.
--  - Değiştirilemezlik, siber_api rolüne UPDATE/DELETE/TRUNCATE yetkisi verilmeyerek sağlanır.
--    Tablo sahibi ve veritabanı yöneticisi hâlâ değiştirebilir; bu, uygulama hesabına karşı bir korumadır.

BEGIN;

-- Kilit beklemesi uzarsa (örn. başka bir uzun işlem olaylar tablosunu tutuyorsa) dosya sonsuza
-- kadar beklemesin; 5 saniyede hata verip her şeyi geri alır.
SET LOCAL lock_timeout = '5s';

-- 0) Ön koşul kontrolleri: eksik ya da zaten uygulanmışsa açık bir mesajla dur.
DO $$
BEGIN
    IF to_regclass('public.olaylar') IS NULL OR to_regclass('public.cihazlar') IS NULL THEN
        RAISE EXCEPTION 'olaylar/cihazlar tabloları yok: önce database/schema.sql çalıştırılmalı.';
    END IF;
    IF to_regclass('public.kullanicilar') IS NULL THEN
        RAISE EXCEPTION 'kullanicilar tablosu yok: önce database/migrations/001_kullanicilar.sql çalıştırılmalı.';
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'siber_api') THEN
        RAISE EXCEPTION 'siber_api rolü yok: önce database/roles.sql çalıştırılmalı.';
    END IF;
    IF to_regclass('public.analist_uzmanliklari') IS NULL
       OR (SELECT count(*) FROM pg_attribute
           WHERE attrelid = 'public.olaylar'::regclass
             AND attname IN ('atanan_id', 'durum') AND NOT attisdropped) <> 2 THEN
        RAISE EXCEPTION '002_olay_atama.sql uygulanmamış (olaylar.atanan_id/durum ya da analist_uzmanliklari yok): önce database/migrations/002_olay_atama.sql çalıştırılmalı.';
    END IF;
    IF to_regclass('public.olay_hareketleri') IS NOT NULL THEN
        RAISE EXCEPTION '003_olay_hareketleri.sql zaten uygulanmış (olay_hareketleri tablosu var). Hiçbir şey değiştirilmedi.';
    END IF;
END
$$;

-- 1) Olay hareketleri: değiştirilemez inceleme geçmişi.
--  - id: GENERATED ALWAYS, uygulama id veremez; artan sıra aynı zamanda ekleme sırasıdır.
--  - olay_id / kullanici_id: yabancı anahtar, ON DELETE RESTRICT. Geçmişi olan olay ya da kullanıcı
--    silinemez (geçmiş kaybolmasın). Kullanıcılar zaten silinmez, pasifleştirilir.
--  - olusturulma: satır eklendiği anın saati (clock_timestamp), saat dilimli. now() kullanılmadı:
--    now() işlemin BAŞLADIĞI anı verir; satır kilit beklemesinden sonra eklenirse zaman sırası
--    ekleme sırasıyla çelişebilirdi. siber_api bu sütunu kendisi dolduramaz (aşağıdaki yetkiler).
CREATE TABLE public.olay_hareketleri (
    id            bigint      GENERATED ALWAYS AS IDENTITY,
    olay_id       bigint      NOT NULL,
    kullanici_id  bigint      NOT NULL,
    islem_turu    text        NOT NULL,
    aciklama      text,
    olusturulma   timestamptz NOT NULL DEFAULT clock_timestamp(),

    CONSTRAINT olay_hareketleri_pk
        PRIMARY KEY (id),
    CONSTRAINT olay_hareketleri_olay_fk
        FOREIGN KEY (olay_id) REFERENCES public.olaylar (id) ON DELETE RESTRICT,
    CONSTRAINT olay_hareketleri_kullanici_fk
        FOREIGN KEY (kullanici_id) REFERENCES public.kullanicilar (id) ON DELETE RESTRICT,
    CONSTRAINT olay_hareketleri_islem_turu_gecerli
        CHECK (islem_turu IN ('incelemeye_baslandi', 'not_eklendi', 'kapatildi')),
    -- Açıklama varsa boş olamaz (NULL = "açıklama yok"; "" ya da "   " açıklama sayılmaz).
    CONSTRAINT olay_hareketleri_aciklama_dolu
        CHECK (aciklama IS NULL OR btrim(aciklama, E' \t\r\n') <> ''),
    -- char_length KARAKTER sayar (bayt değil): "ş" 1 karakterdir.
    CONSTRAINT olay_hareketleri_aciklama_uzunluk
        CHECK (aciklama IS NULL OR char_length(aciklama) <= 2000),
    -- Not ekleme ve kapatma açıklamasız yapılamaz; yalnızca incelemeye başlama açıklamasız olabilir.
    CONSTRAINT olay_hareketleri_aciklama_zorunlu
        CHECK (islem_turu = 'incelemeye_baslandi' OR aciklama IS NOT NULL)
);

-- 2) İndeksler.
--  - (olay_id, olusturulma, id): bir olayın geçmişi zaman sırasıyla (eskiden yeniye ya da yeniden
--    eskiye) bu indeksten ayrıca sıralama yapılmadan okunur; olay_id yabancı anahtarını da kapsar.
--  - kullanici_id: yabancı anahtar sütunu otomatik indekslenmez (schema.sql'deki cihaz_id ile aynı gerekçe).
CREATE INDEX olay_hareketleri_olay_zaman_idx ON public.olay_hareketleri (olay_id, olusturulma, id);
CREATE INDEX olay_hareketleri_kullanici_id_idx ON public.olay_hareketleri (kullanici_id);

-- 3) siber_api yetkileri (en az yetki): yalnızca okuma ve yeni satır ekleme.
--  - SELECT: geçmişi okuma ve INSERT ... RETURNING için.
--  - INSERT yalnızca dört sütunda: id (otomatik) ve olusturulma (otomatik) uygulama tarafından
--    verilemez; geçmişin zamanı ve sırası sahtelenemez. (Tablo düzeyinde INSERT yoktur; bu bilerek
--    böyledir, olaylar tablosundaki INSERT yetkisiyle aynı yöntem.)
--  - UPDATE, DELETE, TRUNCATE ve REFERENCES YOK: geçmiş satırı değiştirilemez ve silinemez.
--  - Sequence yetkisi gerekmez (identity sütunu).
--  - olaylar.durum için UPDATE yetkisi 002 ile zaten verilmiştir; burada değişmez.
REVOKE ALL ON public.olay_hareketleri FROM siber_api;
GRANT SELECT ON public.olay_hareketleri TO siber_api;
GRANT INSERT (olay_id, kullanici_id, islem_turu, aciklama) ON public.olay_hareketleri TO siber_api;

COMMIT;

-- Geri alma (ELLE, yalnızca gerekirse; tüm olay geçmişini siler. Yedek almadan çalıştırmayın):
--   BEGIN;
--   DROP TABLE public.olay_hareketleri;
--   COMMIT;
-- (Tablo silinince indeksleri, kısıtları, identity sequence'i ve yetkileri de kalkar;
--  olaylar, kullanicilar ve diğer tablolar etkilenmez.)
