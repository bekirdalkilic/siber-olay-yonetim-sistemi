-- 005: Kapatılmış olayın yeni bir tespitle otomatik YENİDEN AÇILMASI için veritabanı altyapısı.
--
-- Bu dosya YALNIZCA yapıyı hazırlar; yeniden açma mantığı src/api/db.py içindedir.
-- Yeni kurulum sırası: schema.sql -> roles.sql -> migrations/001 -> 002 -> 003 -> 004 -> 005
-- Çalıştırma (veritabanı yöneticisiyle, hedef veritabanında):
--   psql -v ON_ERROR_STOP=1 -d <veritabani> -f database/migrations/005_olay_yeniden_acma.sql
--
-- Güvenlik ve veri koruma:
--  - Hiçbir tablo/sütun silinmez, hiçbir satır değişmez ya da silinmez (004 de DEĞİŞMEZ; bu dosya ayrı bir adımdır).
--  - Tek işlemde çalışır; hata olursa hiçbir şey değişmez. TEKRAR ÇALIŞTIRILMAZ (baştaki kontrol durdurur).
--  - YENİ YETKİ VERİLMEZ: siber_api'nin olay_hareketleri INSERT (olay_id, kullanici_id, islem_turu, aciklama) ve
--    olaylar UPDATE (atanan_id, durum, ...) yetkileri 002/003'ten zaten vardır.
--  - Uygulamadan önce yedek alın (pg_dump).
--
-- Yaptıkları:
--  1) olay_hareketleri.islem_turu kuralına 'yeniden_acildi' eklenir (genişler; var olan satırlar uyar).
--  2) olay_hareketleri.kullanici_id NULL olabilir hâle gelir: sistem kaynaklı hareketin "kullanıcısı" yoktur;
--     sahte bir analist/yönetici kimliğine bağlanmaz.
--  3) NULL'a YALNIZCA yeniden_acildi için izin veren kural eklenir (ve tersi): diğer tüm hareketler kullanıcı
--     ister, yeniden_acildi ise kullanıcı taşıyamaz. Böylece NOT NULL korumasının gevşemesi bu tek türle sınırlıdır.
-- Not: kullanici_id yabancı anahtarı (ON DELETE RESTRICT) aynen kalır; NULL değer yabancı anahtarı sağlar.

BEGIN;

SET LOCAL lock_timeout = '5s';

DO $$
BEGIN
    IF to_regclass('public.olay_hareketleri') IS NULL THEN
        RAISE EXCEPTION 'olay_hareketleri tablosu yok: önce 001-004 sırayla uygulanmalı.';
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_constraint
                   WHERE conrelid = to_regclass('public.olay_hareketleri')
                     AND conname = 'olay_hareketleri_islem_turu_gecerli'
                     AND pg_get_constraintdef(oid) LIKE '%yeniden_atandi%') THEN
        RAISE EXCEPTION '004_analist_yonetimi.sql uygulanmamış: önce o çalıştırılmalı.';
    END IF;
    IF EXISTS (SELECT 1 FROM pg_constraint
               WHERE conrelid = to_regclass('public.olay_hareketleri')
                 AND conname = 'olay_hareketleri_islem_turu_gecerli'
                 AND pg_get_constraintdef(oid) LIKE '%yeniden_acildi%') THEN
        RAISE EXCEPTION '005_olay_yeniden_acma.sql zaten uygulanmış. Hiçbir şey değiştirilmedi.';
    END IF;
END
$$;

ALTER TABLE public.olay_hareketleri
    ALTER COLUMN kullanici_id DROP NOT NULL,
    DROP CONSTRAINT olay_hareketleri_islem_turu_gecerli,
    ADD CONSTRAINT olay_hareketleri_islem_turu_gecerli
        CHECK (islem_turu IN ('incelemeye_baslandi', 'not_eklendi', 'kapatildi', 'yeniden_atandi', 'yeniden_acildi')),
    ADD CONSTRAINT olay_hareketleri_sistem_kullanicisiz
        CHECK ((islem_turu = 'yeniden_acildi') = (kullanici_id IS NULL));

COMMIT;

-- Geri alma (ELLE, yalnızca gerekirse; önce 'yeniden_acildi' satırı OLMADIĞINI doğrulayın, yedek alın):
--   BEGIN;
--   ALTER TABLE public.olay_hareketleri
--       DROP CONSTRAINT olay_hareketleri_sistem_kullanicisiz,
--       DROP CONSTRAINT olay_hareketleri_islem_turu_gecerli,
--       ADD CONSTRAINT olay_hareketleri_islem_turu_gecerli
--           CHECK (islem_turu IN ('incelemeye_baslandi', 'not_eklendi', 'kapatildi', 'yeniden_atandi')),
--       ALTER COLUMN kullanici_id SET NOT NULL;
--   COMMIT;
