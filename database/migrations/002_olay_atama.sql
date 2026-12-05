-- 002: Olayların analistlere otomatik atanması için veritabanı altyapısı.
--
-- Bu dosya YALNIZCA veritabanı yapısını hazırlar. Atamayı yapan kod (API tarafı) ayrı bir adımdır.
-- Yeni kurulum sırası: schema.sql -> roles.sql -> migrations/001_kullanicilar.sql -> migrations/002_olay_atama.sql
-- Çalıştırma (veritabanı yöneticisi hesabıyla, hedef veritabanında):
--   psql -v ON_ERROR_STOP=1 -d <veritabani> -f database/migrations/002_olay_atama.sql
--
-- Güvenlik ve veri koruma:
--  - Hiçbir tablo ya da sütun silinmez, mevcut hiçbir satır değişmez ya da silinmez.
--  - Tek işlemde (BEGIN/COMMIT) çalışır: bir adım başarısız olursa hiçbir şey değişmez.
--  - Dosya TEKRAR ÇALIŞTIRILMAZ. Zaten uygulanmışsa baştaki kontrol açık bir hata verip durur.
--  - Mevcut olaylar "beklemede" durumuna ve atanan_id = NULL değerine sahip olur; kimseye atanmaz.
--  - kullanicilar tablosuna dokunulmaz (001_kullanicilar.sql değişmez).
--  - Uygulamadan önce veritabanının yedeğini alın (pg_dump).
--
-- Kurallar:
--  - durum: beklemede (analist yok) / atandi / inceleniyor / kapatildi.
--  - beklemede <=> atanan_id boş. Diğer üç durumda atanan_id dolu olmalı.
--  - "Açık olay" = atanan_id dolu ve durum kapatildi değil. Analist başına en fazla 5 açık olay
--    kuralını UYGULAMA koşullu atamasıyla korur; bu dosya yalnızca gerekli sütunları sağlar.
--  - Bir analistin uzmanlığı = olay türü (ssh_brute_force, port_scan). Birden fazlasına sahip
--    olabilir. Uzmanlıkları yönetici hesabı ekler; siber_api yalnızca okur.
--  - analist_uzmanliklari.kullanici_id'nin gerçekten analist (yetki = 0) olduğunu bu dosya
--    GARANTİ ETMEZ; atama sorgusu yetki = 0 ve aktif_mi koşullarını ayrıca arar.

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
    IF to_regclass('public.analist_uzmanliklari') IS NOT NULL
       OR EXISTS (SELECT 1 FROM pg_attribute
                  WHERE attrelid = 'public.olaylar'::regclass
                    AND attname IN ('atanan_id', 'durum') AND NOT attisdropped) THEN
        RAISE EXCEPTION '002_olay_atama.sql zaten uygulanmış (analist_uzmanliklari tablosu ya da olaylar.atanan_id/durum var). Hiçbir şey değiştirilmedi.';
    END IF;
END
$$;

-- 1) Analist uzmanlıkları: hangi analist hangi olay türünde uzman.
-- Birincil anahtar (kullanici_id, olay_turu) aynı uzmanlığın iki kez eklenmesini engeller
-- ve kullanici_id yabancı anahtarını da indekslemiş olur.
-- Liste, schema.sql içindeki olaylar_olay_turu_gecerli ile aynı olmalı.
CREATE TABLE public.analist_uzmanliklari (
    kullanici_id  bigint NOT NULL,
    olay_turu     text   NOT NULL,

    CONSTRAINT analist_uzmanliklari_pk
        PRIMARY KEY (kullanici_id, olay_turu),
    CONSTRAINT analist_uzmanliklari_kullanici_fk
        FOREIGN KEY (kullanici_id) REFERENCES public.kullanicilar (id) ON DELETE RESTRICT,
    CONSTRAINT analist_uzmanliklari_olay_turu_gecerli
        CHECK (olay_turu IN ('ssh_brute_force', 'port_scan'))
);

-- 2) Olaylara atama bilgisi. ADD COLUMN sabit varsayılanla tabloyu yeniden yazmaz;
-- var olan satırlar otomatik olarak durum = 'beklemede', atanan_id = NULL olur.
-- Bu hâliyle tutarlılık kuralı (aşağıda) mevcut satırlar için de sağlanır.
ALTER TABLE public.olaylar
    ADD COLUMN atanan_id bigint,
    ADD COLUMN durum     text NOT NULL DEFAULT 'beklemede',
    ADD CONSTRAINT olaylar_atanan_fk
        FOREIGN KEY (atanan_id) REFERENCES public.kullanicilar (id) ON DELETE RESTRICT,
    ADD CONSTRAINT olaylar_durum_gecerli
        CHECK (durum IN ('beklemede', 'atandi', 'inceleniyor', 'kapatildi')),
    ADD CONSTRAINT olaylar_durum_atama_tutarli
        CHECK (   (durum =  'beklemede' AND atanan_id IS NULL)
               OR (durum <> 'beklemede' AND atanan_id IS NOT NULL));

-- Yabancı anahtar sütunu otomatik indekslenmez (schema.sql'deki cihaz_id ile aynı gerekçe);
-- analist başına açık olay sayımı bu indeksi kullanır.
CREATE INDEX olaylar_atanan_id_idx ON public.olaylar (atanan_id);

-- 3) siber_api yetkileri (en az yetki). Aynı yetkiler roles.sql içinde de korunur,
-- çünkü roles.sql yeniden çalıştırılınca olaylar tablosundaki yetkileri baştan kurar.
--  - Yeni tablo: yalnızca SELECT. Uzmanlıkları yönetici hesabı ekler/siler.
--  - olaylar: yalnızca atanan_id ve durum sütunlarında UPDATE. INSERT yetkisi EKLENMEZ:
--    yeni olay her zaman 'beklemede' doğar, kayıt sırasında önceden atanamaz.
--    DELETE ve TRUNCATE yok. SELECT zaten tablo düzeyinde var (yeni sütunları da kapsar).
REVOKE ALL ON public.analist_uzmanliklari FROM siber_api;
GRANT SELECT ON public.analist_uzmanliklari TO siber_api;
GRANT UPDATE (atanan_id, durum) ON public.olaylar TO siber_api;

COMMIT;

-- Geri alma (ELLE, yalnızca gerekirse; atama verisini siler. Yedek almadan çalıştırmayın):
--   BEGIN;
--   DROP INDEX public.olaylar_atanan_id_idx;
--   ALTER TABLE public.olaylar DROP COLUMN atanan_id, DROP COLUMN durum;
--   DROP TABLE public.analist_uzmanliklari;
--   COMMIT;
-- (Sütunlar silinince onlara bağlı kısıtlar ve sütun yetkileri de kalkar.)
