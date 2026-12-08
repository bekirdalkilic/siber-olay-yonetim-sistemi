"""004_analist_yonetimi.sql migration'ının kendisi: sıfırdan kurulum, mevcut verinin korunması, yetkiler,
tekrar uygulanmama, ön koşullar ve roles.sql ile uyum.

Her test KENDİ geçici veritabanını (t_mig004_<rastgele>) oluşturur, dosyaları orada uygular ve testten sonra
siler (test_migrasyon_003.py ile aynı yöntem). TEST_MIGRATION_ADMIN_URL tanımlı değilse bu testler atlanır.
Gerçek veritabanını göstermeyin.
"""
import os
import uuid
from pathlib import Path

import psycopg
import pytest
from psycopg import sql
from psycopg.conninfo import conninfo_to_dict, make_conninfo

YONETICI_URL = os.environ.get("TEST_MIGRATION_ADMIN_URL")
pytestmark = pytest.mark.skipif(
    not YONETICI_URL,
    reason="TEST_MIGRATION_ADMIN_URL tanımlı değil (migration uygulama testleri atlandı)",
)

DATABASE_DIZINI = Path(__file__).resolve().parents[1] / "database"
SEMA, ROLLER = "schema.sql", "roles.sql"
M001, M002, M003, M004 = ("migrations/001_kullanicilar.sql", "migrations/002_olay_atama.sql",
                          "migrations/003_olay_hareketleri.sql", "migrations/004_analist_yonetimi.sql")
SAHTE_HASH = "$argon2id$v=19$m=1024,t=1,p=1$c2FodGVfdHV6$c2FodGVfaGFzaF9kZWdlcmk"


def dosya_metni(ad):
    return (DATABASE_DIZINI / ad).read_text(encoding="utf-8")


def uygula(adres, *dosyalar, bildirimler=None):
    """Dosyaları sırayla yeni bir autocommit bağlantısında çalıştırır (bkz. test_migrasyon_003.uygula).
    bildirimler: verilen listeye NOTICE/WARNING metinleri eklenir."""
    conn = psycopg.connect(adres, autocommit=True)
    try:
        if bildirimler is not None:
            conn.add_notice_handler(lambda tani: bildirimler.append(f"{tani.severity}: {tani.message_primary}"))
        for dosya in dosyalar:
            conn.execute(dosya_metni(dosya))
    finally:
        conn.close()


def sorgu(adres, metin, parametreler=None):
    with psycopg.connect(adres) as conn:
        return conn.execute(metin, parametreler).fetchall()


@pytest.fixture
def yeni_veritabani():
    bilgi = conninfo_to_dict(YONETICI_URL)
    assert bilgi.get("dbname") != "siber_olay_yonetimi", "Gerçek veritabanını göstermeyin."
    with psycopg.connect(YONETICI_URL, autocommit=True) as conn:
        if conn.execute("SELECT 1 FROM pg_roles WHERE rolname = 'siber_api'").fetchone() is None:
            pytest.skip("siber_api rolü kümede yok; testler küme genelinde rol oluşturmaz")
    ad = "t_mig004_" + uuid.uuid4().hex[:10]
    with psycopg.connect(YONETICI_URL, autocommit=True) as conn:
        conn.execute(sql.SQL("CREATE DATABASE {}").format(sql.Identifier(ad)))
    yield make_conninfo(YONETICI_URL, dbname=ad)
    with psycopg.connect(YONETICI_URL, autocommit=True) as conn:
        conn.execute(sql.SQL("DROP DATABASE IF EXISTS {} WITH (FORCE)").format(sql.Identifier(ad)))


@pytest.fixture
def kurulu_003(yeni_veritabani):
    uygula(yeni_veritabani, SEMA, ROLLER, M001, M002, M003)
    return yeni_veritabani


def yetki_var_mi(adres, tablo, yetki):
    return sorgu(adres, "SELECT has_table_privilege('siber_api', %s, %s)", (f"public.{tablo}", yetki))[0][0]


def sutun_yetkileri(adres, tablo, yetki):
    return [s[0] for s in sorgu(
        adres,
        """SELECT a.attname FROM pg_attribute a
           WHERE a.attrelid = %s::regclass AND a.attnum > 0 AND NOT a.attisdropped
             AND has_column_privilege('siber_api', a.attrelid, a.attnum, %s) ORDER BY a.attnum""",
        (f"public.{tablo}", yetki))]


def veri_ekle(adres):
    """003 sonrası temsili veri: cihaz, yönetici, analist, uzmanlık, atanmış olay ve geçmiş."""
    with psycopg.connect(adres) as conn:
        conn.execute("INSERT INTO cihazlar (cihaz_adi, ip_adresi) VALUES ('fw-1', '192.0.2.1')")
        yonetici = conn.execute("INSERT INTO kullanicilar (kullanici_adi, parola_hash, yetki) VALUES ('yon', %s, 1)"
                                " RETURNING id", (SAHTE_HASH,)).fetchone()[0]
        analist = conn.execute("INSERT INTO kullanicilar (kullanici_adi, parola_hash, yetki) VALUES ('ana', %s, 0)"
                               " RETURNING id", (SAHTE_HASH,)).fetchone()[0]
        conn.execute("INSERT INTO analist_uzmanliklari VALUES (%s, 'port_scan')", (analist,))
        olay = conn.execute(
            """INSERT INTO olaylar (cihaz_id, kaynak_ip, hedef_ip, olay_turu, fingerprint, ilk_gorulme, son_gorulme,
                                    olay_zamani, atanan_id, durum)
               VALUES (1, '198.51.100.1', '192.0.2.9', 'port_scan', %s, now(), now(), now(), %s, 'inceleniyor')
               RETURNING id""", ("a" * 64, analist)).fetchone()[0]
        conn.execute("INSERT INTO olay_hareketleri (olay_id, kullanici_id, islem_turu, aciklama)"
                     " VALUES (%s, %s, 'not_eklendi', 'eski not')", (olay, analist))
    return yonetici, analist, olay


def tablo_ozeti(adres):
    """Korunması gereken tabloların tüm içeriği (sıralı)."""
    ozet = {}
    for tablo in ("cihazlar", "olaylar", "kullanicilar", "analist_uzmanliklari", "olay_hareketleri"):
        ozet[tablo] = sorgu(adres, f"SELECT * FROM public.{tablo} ORDER BY 1, 2")
    return ozet


# ---------- kurulum ve yetkiler ----------

def test_004_sifirdan_kurulum_sirasi_calisir_ve_islem_turu_genisler(kurulu_003):
    tanim_once = sorgu(kurulu_003, "SELECT pg_get_constraintdef(oid) FROM pg_constraint"
                                   " WHERE conname = 'olay_hareketleri_islem_turu_gecerli'")[0][0]
    assert "yeniden_atandi" not in tanim_once
    uygula(kurulu_003, M004)
    tanim = sorgu(kurulu_003, "SELECT pg_get_constraintdef(oid) FROM pg_constraint"
                              " WHERE conname = 'olay_hareketleri_islem_turu_gecerli'")[0][0]
    for tur in ("incelemeye_baslandi", "not_eklendi", "kapatildi", "yeniden_atandi"):
        assert tur in tanim


def test_004_mevcut_veri_aynen_korunur(kurulu_003):
    veri_ekle(kurulu_003)
    once = tablo_ozeti(kurulu_003)
    assert all(once[t] for t in once)               # her tabloda gerçekten satır var
    uygula(kurulu_003, M004)
    assert tablo_ozeti(kurulu_003) == once


def test_004_siber_api_yetkileri_en_dar_kalir(kurulu_003):
    uygula(kurulu_003, M004)
    # kullanicilar: yalnızca dört sütunda INSERT; id, hatali_giris ve kilit_bitis için yok.
    assert sutun_yetkileri(kurulu_003, "kullanicilar", "INSERT") == ["kullanici_adi", "parola_hash", "yetki", "aktif_mi"]
    assert sutun_yetkileri(kurulu_003, "kullanicilar", "UPDATE") == ["aktif_mi", "hatali_giris", "kilit_bitis"]
    for yetki in ("DELETE", "TRUNCATE", "REFERENCES", "TRIGGER"):
        assert not yetki_var_mi(kurulu_003, "kullanicilar", yetki)
    # analist_uzmanliklari: INSERT ve DELETE var, UPDATE yok.
    assert yetki_var_mi(kurulu_003, "analist_uzmanliklari", "INSERT")
    assert yetki_var_mi(kurulu_003, "analist_uzmanliklari", "DELETE")
    assert not yetki_var_mi(kurulu_003, "analist_uzmanliklari", "UPDATE")
    assert not yetki_var_mi(kurulu_003, "analist_uzmanliklari", "TRUNCATE")
    # olay_hareketleri değişmedi: değiştirilemez geçmiş.
    for yetki in ("UPDATE", "DELETE", "TRUNCATE"):
        assert not yetki_var_mi(kurulu_003, "olay_hareketleri", yetki)
    assert sutun_yetkileri(kurulu_003, "olay_hareketleri", "INSERT") == [
        "olay_id", "kullanici_id", "islem_turu", "aciklama"]


def test_004_sonrasi_yeniden_atandi_satiri_eklenebilir_bilinmeyen_tur_eklenemez(kurulu_003):
    yonetici, analist, olay = veri_ekle(kurulu_003)
    with pytest.raises(psycopg.errors.CheckViolation):
        with psycopg.connect(kurulu_003) as conn:
            conn.execute("INSERT INTO olay_hareketleri (olay_id, kullanici_id, islem_turu, aciklama)"
                         " VALUES (%s, %s, 'yeniden_atandi', 'x')", (olay, yonetici))
    uygula(kurulu_003, M004)
    with psycopg.connect(kurulu_003) as conn:
        conn.execute("INSERT INTO olay_hareketleri (olay_id, kullanici_id, islem_turu, aciklama)"
                     " VALUES (%s, %s, 'yeniden_atandi', 'ana -> baska')", (olay, yonetici))
    with pytest.raises(psycopg.errors.CheckViolation):
        with psycopg.connect(kurulu_003) as conn:
            conn.execute("INSERT INTO olay_hareketleri (olay_id, kullanici_id, islem_turu, aciklama)"
                         " VALUES (%s, %s, 'silindi', 'x')", (olay, yonetici))
    with pytest.raises(psycopg.errors.CheckViolation):      # açıklama zorunluluğu yeni türde de geçerli
        with psycopg.connect(kurulu_003) as conn:
            conn.execute("INSERT INTO olay_hareketleri (olay_id, kullanici_id, islem_turu)"
                         " VALUES (%s, %s, 'yeniden_atandi')", (olay, yonetici))


# ---------- tekrar uygulama ve ön koşullar ----------

def test_004_tekrar_uygulanmaz_ve_hicbir_sey_degismez(kurulu_003):
    veri_ekle(kurulu_003)
    uygula(kurulu_003, M004)
    once = tablo_ozeti(kurulu_003)
    with pytest.raises(psycopg.errors.RaiseException) as hata:
        uygula(kurulu_003, M004)
    assert "zaten uygulanmış" in str(hata.value)
    assert tablo_ozeti(kurulu_003) == once


@pytest.mark.parametrize("hazir", [(SEMA, ROLLER), (SEMA, ROLLER, M001), (SEMA, ROLLER, M001, M002)])
def test_004_oncekiler_olmadan_uygulanmaz(yeni_veritabani, hazir):
    uygula(yeni_veritabani, *hazir)
    with pytest.raises(psycopg.errors.RaiseException) as hata:
        uygula(yeni_veritabani, M004)
    assert "eksik" in str(hata.value) or "yok" in str(hata.value)
    if M001 in hazir:
        assert yetki_var_mi(yeni_veritabani, "kullanicilar", "INSERT") is False


def test_004_tek_transaction_icinde_ve_yikici_komut_icermez():
    metin = dosya_metni(M004)
    govde = "\n".join(satir for satir in metin.splitlines() if not satir.lstrip().startswith("--"))
    assert govde.count("BEGIN;") == 1 and govde.count("COMMIT;") == 1
    for yasak in ("DROP TABLE", "DROP COLUMN", "TRUNCATE", "DELETE FROM", "UPDATE public", "ALTER ROLE", "SUPERUSER"):
        assert yasak not in govde


# ---------- roles.sql ile uyum ----------

def test_roles_sql_004ten_sonra_yeniden_calisinca_yetkiler_kalir_ve_uyari_yok(kurulu_003):
    uygula(kurulu_003, M004)
    bildirimler = []
    uygula(kurulu_003, ROLLER, bildirimler=bildirimler)
    assert not [b for b in bildirimler if b.startswith("WARNING")], bildirimler
    assert sutun_yetkileri(kurulu_003, "kullanicilar", "INSERT") == ["kullanici_adi", "parola_hash", "yetki", "aktif_mi"]
    assert "aktif_mi" in sutun_yetkileri(kurulu_003, "kullanicilar", "UPDATE")
    assert yetki_var_mi(kurulu_003, "analist_uzmanliklari", "DELETE")


def test_roles_sql_004ten_once_calisinca_004_yetkilerini_vermez_uyari_da_vermez(kurulu_003):
    bildirimler = []
    uygula(kurulu_003, ROLLER, bildirimler=bildirimler)
    assert not [b for b in bildirimler if b.startswith("WARNING")], bildirimler
    assert sutun_yetkileri(kurulu_003, "kullanicilar", "INSERT") == []
    assert not yetki_var_mi(kurulu_003, "analist_uzmanliklari", "DELETE")


def test_roles_sql_004_yetkisi_disinda_fazlaligi_hala_uyarir(kurulu_003):
    uygula(kurulu_003, M004)
    with psycopg.connect(kurulu_003, autocommit=True) as conn:
        conn.execute("GRANT DELETE ON public.kullanicilar TO siber_api")     # 004'ün vermediği yetki
    bildirimler = []
    uygula(kurulu_003, ROLLER, bildirimler=bildirimler)
    # roles.sql kullanicilar tablosunu REVOKE etmez; fazlalık uyarı olarak listelenmeli.
    assert any("EN AZ YETK" in b for b in bildirimler), bildirimler
