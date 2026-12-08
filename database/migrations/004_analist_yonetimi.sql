-- 004: Analist yönetimi (yönetici paneli) ve olay yeniden atama için veritabanı altyapısı.
--
-- Bu dosya YALNIZCA yapıyı ve yetkileri hazırlar. Kodu çalıştıran taraf (src/api/analist_yonetimi.py) ayrıdır.
-- Yeni kurulum sırası: schema.sql -> roles.sql -> migrations/001 -> 002 -> 003 -> 004
-- Çalıştırma (veritabanı yöneticisi hesabıyla, hedef veritabanında):
--   psql -v ON_ERROR_STOP=1 -d <veritabani> -f database/migrations/004_analist_yonetimi.sql
--
-- Güvenlik ve veri koruma:
--  - Hiçbir tablo ya da sütun silinmez, hiçbir satır değişmez ya da silinmez (olaylar, kullanıcılar, geçmiş aynen kalır).
--  - Tek işlemde (BEGIN/COMMIT) çalışır: bir adım başarısız olursa hiçbir şey değişmez.
--  - Dosya TEKRAR ÇALIŞTIRILMAZ. Zaten uygulanmışsa baştaki kontrol açık bir hata verip durur.
--  - Uygulamadan önce veritabanının yedeğini alın (pg_dump).
--
-- Yaptıkları:
--  1) olay_hareketleri.islem_turu kuralına 'yeniden_atandi' eklenir (yönetici bir olayı başka analiste verdiğinde
--     geçmişe yazılır). Kural yalnızca GENİŞLER: var olan satırların hepsi yeni kurala da uyar.
--  2) siber_api rolüne web arayüzündeki Analist Yönetimi için gereken EN DAR yetkiler verilir:
--       kullanicilar          : INSERT (kullanici_adi, parola_hash, yetki, aktif_mi)  -> yeni analist
--                               UPDATE (aktif_mi)                                    -> aktif/pasif yapma
--       analist_uzmanliklari  : INSERT ve DELETE                                     -> uzmanlık ekleme/çıkarma
--     kullanicilar için DELETE ve TRUNCATE YOKTUR: hesaplar silinmez, yalnızca pasifleştirilir, geçmiş korunur.
--     id, hatali_giris ve kilit_bitis için INSERT yetkisi yoktur (varsayılanlar kullanılır).
--
-- Dikkat (bilinçli ödün): siber_api artık kullanicilar tablosuna satır ekleyebilir. Veritabanı, eklenen satırın
-- analist (yetki = 0) olduğunu GARANTİ ETMEZ; bunu uygulama zorlar (INSERT sorgusunda yetki sabit 0, UPDATE sorgusunda
-- "yetki = 0" koşulu vardır ve yalnızca yönetici oturumu bu işlemleri çağırabilir). Yönetici hesapları yine
-- scripts/kullanici_olustur.py ile veritabanı yöneticisi tarafından oluşturulur.

BEGIN;

-- Kilit beklemesi uzarsa dosya sonsuza kadar beklemesin; 5 saniyede hata verip her şeyi geri alır.
SET LOCAL lock_timeout = '5s';

-- 0) Ön koşul kontrolleri: eksik ya da zaten uygulanmışsa açık bir mesajla dur.
DO $$
BEGIN
    IF to_regclass('public.kullanicilar') IS NULL
       OR to_regclass('public.analist_uzmanliklari') IS NULL
       OR to_regclass('public.olay_hareketleri') IS NULL THEN
        RAISE EXCEPTION 'Önceki migrasyonlar eksik: 001, 002 ve 003 sırayla uygulanmış olmalı.';
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'siber_api') THEN
        RAISE EXCEPTION 'siber_api rolü yok: önce database/roles.sql çalıştırılmalı.';
    END IF;
    IF EXISTS (SELECT 1 FROM pg_constraint
               WHERE conrelid = to_regclass('public.olay_hareketleri')
                 AND conname = 'olay_hareketleri_islem_turu_gecerli'
                 AND pg_get_constraintdef(oid) LIKE '%yeniden_atandi%') THEN
        RAISE EXCEPTION '004_analist_yonetimi.sql zaten uygulanmış (islem_turu kuralında yeniden_atandi var). Hiçbir şey değiştirilmedi.';
    END IF;
END
$$;

-- 1) islem_turu: kural aynı adla, bir değer eklenmiş hâliyle yeniden kurulur (aynı işlemde).
ALTER TABLE public.olay_hareketleri
    DROP CONSTRAINT olay_hareketleri_islem_turu_gecerli,
    ADD CONSTRAINT olay_hareketleri_islem_turu_gecerli
        CHECK (islem_turu IN ('incelemeye_baslandi', 'not_eklendi', 'kapatildi', 'yeniden_atandi'));

-- 2) siber_api yetkileri (en az yetki). Aynıları roles.sql içinde (2d) de korunur, çünkü roles.sql
-- yeniden çalıştırılınca tablolardaki yetkileri baştan kurar.
GRANT INSERT (kullanici_adi, parola_hash, yetki, aktif_mi) ON public.kullanicilar TO siber_api;
GRANT UPDATE (aktif_mi) ON public.kullanicilar TO siber_api;
GRANT INSERT, DELETE ON public.analist_uzmanliklari TO siber_api;

COMMIT;

-- Geri alma (ELLE, yalnızca gerekirse). Önce 'yeniden_atandi' satırı OLMADIĞINI doğrulayın (varsa kural geri
-- konamaz ve geçmişi silmek gerekir; bunu yapmayın, bu adımı atlayın). Yedek almadan çalıştırmayın:
--   BEGIN;
--   REVOKE INSERT, DELETE ON public.analist_uzmanliklari FROM siber_api;
--   REVOKE UPDATE (aktif_mi) ON public.kullanicilar FROM siber_api;
--   REVOKE INSERT (kullanici_adi, parola_hash, yetki, aktif_mi) ON public.kullanicilar FROM siber_api;
--   ALTER TABLE public.olay_hareketleri
--       DROP CONSTRAINT olay_hareketleri_islem_turu_gecerli,
--       ADD CONSTRAINT olay_hareketleri_islem_turu_gecerli
--           CHECK (islem_turu IN ('incelemeye_baslandi', 'not_eklendi', 'kapatildi'));
--   COMMIT;
