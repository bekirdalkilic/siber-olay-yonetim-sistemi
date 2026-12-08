"""005_olay_yeniden_acma.sql: sıfırdan kurulum, veri korunumu, yeni yetki OLMAMASI, tekrar uygulanmama, ön koşullar.

Her test kendi geçici veritabanını kurar ve siler (test_migrasyon_004.py ile aynı yöntem); TEST_MIGRATION_ADMIN_URL gerekir.
"""
import os
import uuid
from pathlib import Path

import psycopg
import pytest
from psycopg import sql
from psycopg.conninfo import make_conninfo

YONETICI_URL = os.environ.get("TEST_MIGRATION_ADMIN_URL")
pytestmark = pytest.mark.skipif(not YONETICI_URL, reason="TEST_MIGRATION_ADMIN_URL tanımlı değil")

DB = Path(__file__).resolve().parents[1] / "database"
SIRA = ["schema.sql", "roles.sql", "migrations/001_kullanicilar.sql", "migrations/002_olay_atama.sql",
        "migrations/003_olay_hareketleri.sql", "migrations/004_analist_yonetimi.sql"]
M005 = "migrations/005_olay_yeniden_acma.sql"
SAHTE_HASH = "$argon2id$v=19$m=1024,t=1,p=1$c2FodGVfdHV6$c2FodGVfaGFzaF9kZWdlcmk"


def uygula(adres, *dosyalar):
    c = psycopg.connect(adres, autocommit=True)
    try:
        for d in dosyalar:
            c.execute((DB / d).read_text(encoding="utf-8"))
    finally:
        c.close()


def sorgu(adres, metin, p=None):
    with psycopg.connect(adres) as c:
        return c.execute(metin, p).fetchall()


@pytest.fixture
def yeni_veritabani():
    with psycopg.connect(YONETICI_URL, autocommit=True) as c:
        if c.execute("SELECT 1 FROM pg_roles WHERE rolname = 'siber_api'").fetchone() is None:
            pytest.skip("siber_api rolü yok")
    ad = "t_mig005_" + uuid.uuid4().hex[:10]
    with psycopg.connect(YONETICI_URL, autocommit=True) as c:
        c.execute(sql.SQL("CREATE DATABASE {}").format(sql.Identifier(ad)))
    yield make_conninfo(YONETICI_URL, dbname=ad)
    with psycopg.connect(YONETICI_URL, autocommit=True) as c:
        c.execute(sql.SQL("DROP DATABASE IF EXISTS {} WITH (FORCE)").format(sql.Identifier(ad)))


@pytest.fixture
def kurulu_004(yeni_veritabani):
    uygula(yeni_veritabani, *SIRA)
    return yeni_veritabani


def yetkiler(adres):
    """siber_api'nin tüm tablo ve sütun yetkileri (005 bunu DEĞİŞTİRMEMELİ)."""
    t = sorgu(adres, "SELECT c.relname, p.y FROM pg_class c, (VALUES ('SELECT'),('INSERT'),('UPDATE'),('DELETE'),('TRUNCATE')) p(y)"
                     " WHERE c.relnamespace = 'public'::regnamespace AND c.relkind = 'r'"
                     " AND has_table_privilege('siber_api', c.oid, p.y) ORDER BY 1, 2")
    k = sorgu(adres, "SELECT c.relname, a.attname, p.y FROM pg_class c JOIN pg_attribute a ON a.attrelid = c.oid"
                     " AND a.attnum > 0 AND NOT a.attisdropped, (VALUES ('INSERT'),('UPDATE')) p(y)"
                     " WHERE c.relnamespace = 'public'::regnamespace AND c.relkind = 'r'"
                     " AND has_column_privilege('siber_api', c.oid, a.attnum, p.y) ORDER BY 1, 2, 3")
    return t, k


def tablo_ozeti(adres):
    return {t: sorgu(adres, f"SELECT * FROM public.{t} ORDER BY 1, 2")
            for t in ("cihazlar", "olaylar", "kullanicilar", "analist_uzmanliklari", "olay_hareketleri")}


def veri_ekle(adres):
    with psycopg.connect(adres) as c:
        c.execute("INSERT INTO cihazlar (cihaz_adi, ip_adresi) VALUES ('fw', '192.0.2.1')")
        c.execute("INSERT INTO kullanicilar (kullanici_adi, parola_hash, yetki) VALUES ('ana', %s, 0)", (SAHTE_HASH,))
        c.execute("INSERT INTO analist_uzmanliklari VALUES (1, 'port_scan')")
        c.execute("INSERT INTO olaylar (cihaz_id, kaynak_ip, hedef_ip, olay_turu, fingerprint, ilk_gorulme, son_gorulme,"
                  " olay_zamani, atanan_id, durum) VALUES (1, '198.51.100.1', '192.0.2.9', 'port_scan', %s, now(), now(),"
                  " now(), 1, 'kapatildi')", ("b" * 64,))
        c.execute("INSERT INTO olay_hareketleri (olay_id, kullanici_id, islem_turu, aciklama) VALUES (1, 1, 'kapatildi', 'k')")


def test_005_veriyi_korur_yeni_yetki_vermez_kurallari_kurar(kurulu_004):
    veri_ekle(kurulu_004)
    once, yetki_once = tablo_ozeti(kurulu_004), yetkiler(kurulu_004)
    uygula(kurulu_004, M005)
    assert tablo_ozeti(kurulu_004) == once
    assert yetkiler(kurulu_004) == yetki_once                       # hiçbir yetki eklenmedi/çıkarılmadı
    assert sorgu(kurulu_004, "SELECT attnotnull FROM pg_attribute WHERE attrelid = 'public.olay_hareketleri'::regclass"
                             " AND attname = 'kullanici_id'") == [(False,)]
    tanim = sorgu(kurulu_004, "SELECT pg_get_constraintdef(oid) FROM pg_constraint WHERE conname = 'olay_hareketleri_islem_turu_gecerli'")[0][0]
    for tur in ("incelemeye_baslandi", "not_eklendi", "kapatildi", "yeniden_atandi", "yeniden_acildi"):
        assert tur in tanim
    with psycopg.connect(kurulu_004) as c:                          # sistem hareketi: kullanıcı NULL
        c.execute("INSERT INTO olay_hareketleri (olay_id, kullanici_id, islem_turu, aciklama)"
                  " VALUES (1, NULL, 'yeniden_acildi', 'sistem')")
    for kotu in ("(1, NULL, 'not_eklendi', 'x')", "(1, 1, 'yeniden_acildi', 'x')"):
        with pytest.raises(psycopg.errors.CheckViolation):
            with psycopg.connect(kurulu_004) as c:
                c.execute("INSERT INTO olay_hareketleri (olay_id, kullanici_id, islem_turu, aciklama) VALUES " + kotu)


def test_005_ikinci_kez_uygulanmaz(kurulu_004):
    uygula(kurulu_004, M005)
    once = tablo_ozeti(kurulu_004)
    with pytest.raises(psycopg.errors.RaiseException) as hata:
        uygula(kurulu_004, M005)
    assert "zaten uygulanmış" in str(hata.value) and tablo_ozeti(kurulu_004) == once


def test_005_004_olmadan_uygulanmaz(yeni_veritabani):
    uygula(yeni_veritabani, *SIRA[:-1])
    with pytest.raises(psycopg.errors.RaiseException) as hata:
        uygula(yeni_veritabani, M005)
    assert "004" in str(hata.value)
    assert sorgu(yeni_veritabani, "SELECT attnotnull FROM pg_attribute WHERE attrelid = 'public.olay_hareketleri'::regclass"
                                  " AND attname = 'kullanici_id'") == [(True,)]


def test_roles_sql_005ten_sonra_calisinca_yetkiler_ayni_ve_uyari_yok(kurulu_004):
    uygula(kurulu_004, M005)
    once = yetkiler(kurulu_004)
    c = psycopg.connect(kurulu_004, autocommit=True)
    bildirimler = []
    c.add_notice_handler(lambda d: bildirimler.append(f"{d.severity}: {d.message_primary}"))
    c.execute((DB / "roles.sql").read_text(encoding="utf-8"))
    c.close()
    assert not [b for b in bildirimler if b.startswith("WARNING")], bildirimler
    assert yetkiler(kurulu_004) == once


def test_004_dosyasi_degismedi():
    """Uygulanmış 004'e dokunulmaz: dosya hâlâ yalnızca 'yeniden_atandi' kuralını kurar."""
    metin = (DB / "migrations/004_analist_yonetimi.sql").read_text(encoding="utf-8")
    assert "yeniden_acildi" not in metin
