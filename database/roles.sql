-- siber_api: uygulamanın kullandığı düşük yetkili rol.
-- Parola veya bağlantı bilgisi BU DOSYADA YOKTUR.
--
-- Yeni kurulum sırası: schema.sql -> roles.sql -> migrations/001_kullanicilar.sql -> migrations/002_olay_atama.sql
--                      -> migrations/003_olay_hareketleri.sql -> migrations/004_analist_yonetimi.sql
-- (roles.sql tabloların var olmasını ister; 001, 002 ve 003 ise rolün var olmasını ister.)
-- Çalıştırma (veritabanı yöneticisi hesabıyla, hedef veritabanında):
--   psql -v ON_ERROR_STOP=1 -d <veritabani> -f database/roles.sql
-- Parola ayrıca psql içinde verilir:  \password siber_api
--
-- Dosya tekrar çalıştırılabilir.
-- Rol zaten varsa küme genelindeki rol özellikleri DEĞİŞTİRİLMEZ. Tehlikeli bir özellik
-- (SUPERUSER, CREATEDB, CREATEROLE, REPLICATION, BYPASSRLS) varsa hata verilir ve
-- hiçbir şey değişmez.
-- kullanicilar tablosunun yetkileri 001_kullanicilar.sql içindedir, burada tekrarlanmaz.
-- 002_olay_atama.sql uygulanmışsa onun yetkileri (2b) burada da verilir: aşağıdaki REVOKE ALL
-- olaylar tablosundaki sütun yetkilerini de sildiği için, bu dosya yeniden çalıştırılınca
-- atama yetkileri kaybolmasın.
-- 003_olay_hareketleri.sql uygulanmışsa onun yetkileri (2c) de aynı nedenle burada verilir: olay_hareketleri
-- tablosunda yalnızca SELECT ve dört sütunda INSERT (olay_id, kullanici_id, islem_turu, aciklama); id ve
-- olusturulma için INSERT, UPDATE, DELETE, TRUNCATE, REFERENCES ve TRIGGER yok. 003 uygulanmamışsa
-- bu adım atlanır (tablo yoksa hiçbir şey yapılmaz).
-- 004_analist_yonetimi.sql uygulanmışsa onun yetkileri (2d) de aynı nedenle burada verilir (uygulanmamışsa atlanır):
-- kullanicilar için dar INSERT/UPDATE (aktif_mi), analist_uzmanliklari için INSERT ve DELETE; kullanicilar DELETE yok.
-- Sonda etkili yetkiler (rol üyelikleri ve PUBLIC dahil) kontrol edilir. Fazlalık varsa
-- UYARI olarak listelenir; bu dosya üyelikleri ve PUBLIC yetkilerini değiştirmez.

BEGIN;

-- 1) Rol: yoksa oluştur. Varsa özelliklerini değiştirme, yalnızca kontrol et.
DO $$
DECLARE
    rol       pg_roles%ROWTYPE;
    tehlikeli text;
BEGIN
    SELECT * INTO rol FROM pg_roles WHERE rolname = 'siber_api';

    IF NOT FOUND THEN
        CREATE ROLE siber_api LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS;
        RAISE NOTICE 'siber_api rolü oluşturuldu. Parola yok: psql içinde password komutuyla verin.';
        RETURN;
    END IF;

    tehlikeli := concat_ws(', ',
        CASE WHEN rol.rolsuper       THEN 'SUPERUSER'   END,
        CASE WHEN rol.rolcreatedb    THEN 'CREATEDB'    END,
        CASE WHEN rol.rolcreaterole  THEN 'CREATEROLE'  END,
        CASE WHEN rol.rolreplication THEN 'REPLICATION' END,
        CASE WHEN rol.rolbypassrls   THEN 'BYPASSRLS'   END);

    IF tehlikeli <> '' THEN
        RAISE EXCEPTION 'siber_api rolünde tehlikeli özellik var: %', tehlikeli
            USING HINT = 'Bu dosya küme genelindeki rol özelliklerini değiştirmez. Rolü yönetici kontrol edip düzeltsin, sonra dosyayı yeniden çalıştırın. Hiçbir değişiklik yapılmadı.';
    END IF;

    IF NOT rol.rolcanlogin THEN
        RAISE WARNING 'siber_api rolünün LOGIN özelliği yok; uygulama bağlanamaz. Bu dosya özelliği değiştirmedi.';
    END IF;
END
$$;

-- 2) Yetkiler. Önce iki tablodaki eski doğrudan yetkileri temizle; sonuç her zaman bu liste olsun.
GRANT USAGE ON SCHEMA public TO siber_api;

REVOKE ALL ON public.cihazlar, public.olaylar FROM siber_api;

GRANT SELECT ON public.cihazlar TO siber_api;

GRANT SELECT ON public.olaylar TO siber_api;
GRANT INSERT (cihaz_id, kaynak_ip, hedef_ip, olay_turu, fingerprint,
              ilk_gorulme, son_gorulme, olay_zamani)
    ON public.olaylar TO siber_api;
GRANT UPDATE (tekrar_sayisi, ilk_gorulme, son_gorulme)
    ON public.olaylar TO siber_api;

-- 2b) 002_olay_atama.sql uygulanmışsa onun yetkilerini yeniden ver (uygulanmadıysa atlanır;
-- o zaman 002 kendi yetkilerini kendisi verir). Yeni tabloda yalnızca SELECT, olaylarda yalnızca
-- atanan_id ve durum için UPDATE; INSERT, DELETE ve TRUNCATE yok.
DO $$
BEGIN
    IF (SELECT count(*) FROM pg_attribute
        WHERE attrelid = 'public.olaylar'::regclass
          AND attname IN ('atanan_id', 'durum') AND NOT attisdropped) = 2 THEN
        GRANT UPDATE (atanan_id, durum) ON public.olaylar TO siber_api;
    END IF;
    IF to_regclass('public.analist_uzmanliklari') IS NOT NULL THEN
        REVOKE ALL ON public.analist_uzmanliklari FROM siber_api;
        GRANT SELECT ON public.analist_uzmanliklari TO siber_api;
    END IF;
END
$$;

-- 2c) 003_olay_hareketleri.sql uygulanmışsa onun yetkilerini yeniden ver (uygulanmadıysa atlanır; o zaman
-- 003 kendi yetkilerini kendisi verir). 003'ün verdiğiyle aynıdır: olay geçmişi yalnızca okunur ve yeni satır
-- eklenir; id ve olusturulma uygulama tarafından verilemez, geçmiş satırı değiştirilemez ve silinemez.
DO $$
BEGIN
    IF to_regclass('public.olay_hareketleri') IS NOT NULL THEN
        REVOKE ALL ON public.olay_hareketleri FROM siber_api;
        GRANT SELECT ON public.olay_hareketleri TO siber_api;
        GRANT INSERT (olay_id, kullanici_id, islem_turu, aciklama) ON public.olay_hareketleri TO siber_api;
    END IF;
END
$$;

-- 2d) 004_analist_yonetimi.sql uygulanmışsa onun yetkilerini yeniden ver (uygulanmadıysa atlanır; o zaman 004
-- kendi yetkilerini kendisi verir). Uygulandı mı? olay_hareketleri.islem_turu kuralında 'yeniden_atandi' var mı diye
-- bakılır. Yeni analist eklemek ve aktif/pasif yapmak için dar kullanicilar yetkileri; uzmanlık ekleme/çıkarma için
-- analist_uzmanliklari INSERT ve DELETE. kullanicilar için DELETE ve TRUNCATE yok.
DO $$
BEGIN
    IF to_regclass('public.olay_hareketleri') IS NOT NULL
       AND to_regclass('public.analist_uzmanliklari') IS NOT NULL
       AND EXISTS (SELECT 1 FROM pg_constraint
                   WHERE conrelid = to_regclass('public.olay_hareketleri')
                     AND conname = 'olay_hareketleri_islem_turu_gecerli'
                     AND pg_get_constraintdef(oid) LIKE '%yeniden_atandi%') THEN
        GRANT INSERT (kullanici_adi, parola_hash, yetki, aktif_mi) ON public.kullanicilar TO siber_api;
        GRANT UPDATE (aktif_mi) ON public.kullanicilar TO siber_api;
        GRANT INSERT, DELETE ON public.analist_uzmanliklari TO siber_api;
    END IF;
END
$$;

-- 3) Etkili yetki kontrolü. has_*_privilege doğrudan yetkilerin yanında rol üyeliklerinden
-- ve PUBLIC'ten gelenleri de sayar. Beklenenden fazlası varsa yalnızca uyarı verilir.
DO $$
DECLARE
    satir  record;
    uyelik text;
    fazla  text := '';
BEGIN
    SELECT string_agg(r.rolname, ', ' ORDER BY r.rolname) INTO uyelik
    FROM pg_roles r
    WHERE r.rolname <> 'siber_api' AND pg_has_role('siber_api', r.oid, 'MEMBER');

    -- Sütun düzeyinde etkili SELECT, INSERT, UPDATE, REFERENCES
    FOR satir IN
        SELECT c.relname AS tablo, p.yetki,
               string_agg(a.attname, ', ' ORDER BY a.attnum) AS sutunlar
        FROM pg_class c
        JOIN pg_attribute a ON a.attrelid = c.oid AND a.attnum > 0 AND NOT a.attisdropped
        CROSS JOIN (VALUES ('SELECT'), ('INSERT'), ('UPDATE'), ('REFERENCES')) AS p(yetki)
        WHERE c.relnamespace = 'public'::regnamespace
          AND c.relkind IN ('r', 'p')
          AND has_column_privilege('siber_api', c.oid, a.attnum, p.yetki)
          AND NOT (
                 (c.relname IN ('cihazlar', 'olaylar', 'kullanicilar', 'analist_uzmanliklari', 'olay_hareketleri')
                  AND p.yetki = 'SELECT')
              OR (c.relname = 'olaylar' AND p.yetki = 'INSERT' AND a.attname IN
                     ('cihaz_id', 'kaynak_ip', 'hedef_ip', 'olay_turu', 'fingerprint',
                      'ilk_gorulme', 'son_gorulme', 'olay_zamani'))
              OR (c.relname = 'olay_hareketleri' AND p.yetki = 'INSERT' AND a.attname IN
                     ('olay_id', 'kullanici_id', 'islem_turu', 'aciklama'))
              OR (c.relname = 'olaylar' AND p.yetki = 'UPDATE' AND a.attname IN
                     ('tekrar_sayisi', 'ilk_gorulme', 'son_gorulme', 'atanan_id', 'durum'))
              OR (c.relname = 'kullanicilar' AND p.yetki = 'UPDATE' AND a.attname IN
                     ('hatali_giris', 'kilit_bitis', 'aktif_mi'))
              OR (c.relname = 'kullanicilar' AND p.yetki = 'INSERT' AND a.attname IN
                     ('kullanici_adi', 'parola_hash', 'yetki', 'aktif_mi'))
              OR (c.relname = 'analist_uzmanliklari' AND p.yetki = 'INSERT')
          )
        GROUP BY c.relname, p.yetki
        ORDER BY c.relname, p.yetki
    LOOP
        fazla := fazla || format(E'\n  %s %s (%s)', satir.tablo, satir.yetki, satir.sutunlar);
    END LOOP;

    -- Tablo düzeyinde etkili DELETE, TRUNCATE, TRIGGER (MAINTAIN yalnızca PostgreSQL 17+)
    FOR satir IN
        SELECT c.relname AS tablo, p.yetki
        FROM pg_class c
        CROSS JOIN (VALUES ('DELETE'), ('TRUNCATE'), ('TRIGGER'), ('MAINTAIN')) AS p(yetki)
        WHERE c.relnamespace = 'public'::regnamespace
          AND c.relkind IN ('r', 'p')
          AND CASE WHEN p.yetki = 'MAINTAIN' AND current_setting('server_version_num')::int < 170000
                   THEN false
                   ELSE has_table_privilege('siber_api', c.oid, p.yetki) END
          AND NOT (c.relname = 'analist_uzmanliklari' AND p.yetki = 'DELETE')
        ORDER BY c.relname, p.yetki
    LOOP
        fazla := fazla || format(E'\n  %s %s (tablo düzeyi)', satir.tablo, satir.yetki);
    END LOOP;

    -- Identity sütunları sequence izni istemez; hiçbir sequence yetkisi beklenmez.
    FOR satir IN
        SELECT c.relname AS sekans, p.yetki
        FROM pg_class c
        CROSS JOIN (VALUES ('USAGE'), ('SELECT'), ('UPDATE')) AS p(yetki)
        WHERE c.relnamespace = 'public'::regnamespace
          AND c.relkind = 'S'
          AND has_sequence_privilege('siber_api', c.oid, p.yetki)
        ORDER BY c.relname, p.yetki
    LOOP
        fazla := fazla || format(E'\n  sequence %s %s', satir.sekans, satir.yetki);
    END LOOP;

    IF has_schema_privilege('siber_api', 'public', 'CREATE') THEN
        fazla := fazla || E'\n  şema public CREATE';
    END IF;
    IF has_database_privilege('siber_api', current_database(), 'CREATE') THEN
        fazla := fazla || E'\n  veritabanı CREATE';
    END IF;

    IF uyelik IS NOT NULL THEN
        RAISE WARNING 'siber_api şu rollerin üyesi: %. Üyelik etkili yetkiyi genişletebilir; bu dosya üyelikleri değiştirmez.', uyelik;
    END IF;
    IF fazla <> '' THEN
        RAISE WARNING E'EN AZ YETKİ SAĞLANAMADI. Beklenenden fazla etkili yetki (üyelik veya PUBLIC kaynaklı olabilir):%', fazla;
    ELSIF uyelik IS NULL THEN
        RAISE NOTICE 'Etkili yetkiler beklenen listeyle aynı (rol üyelikleri ve PUBLIC dahil). Bu kesin bir güvenlik garantisi değildir.';
    END IF;
END
$$;

COMMIT;
