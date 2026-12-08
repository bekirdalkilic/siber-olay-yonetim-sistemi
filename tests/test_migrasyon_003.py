"""003_olay_hareketleri.sql migration'ının kendisi: sıfırdan kurulum, eski veri, ön koşullar, atomiklik.

Her test KENDİ geçici veritabanını (t_mig003_<rastgele>) oluşturur, migration'ları orada uygular ve
testten sonra siler. Başka hiçbir veritabanına yazmaz.

Çalışması için TEST_MIGRATION_ADMIN_URL tanımlı olmalıdır: veritabanı oluşturup silebilen (CREATEDB)
bir hesabın bakım veritabanına (örn. postgres) bağlantı adresi. Tanımlı değilse bu dosyadaki testler atlanır.
Gerçek veritabanını göstermeyin. siber_api rolü kümede ZATEN var olmalıdır (testler küme genelinde rol
oluşturmaz); yoksa testler atlanır.

Dosyalar psycopg ile çalıştırılır (psql gerekmez). Bağlantı autocommit'tedir, dosyaların kendi
BEGIN/COMMIT'i geçerlidir. Bir dosya hata verirse (ya da COMMIT'i eksikse) işlem açık kalır; bu yüzden
her uygulama yeni bir bağlantıyla yapılır ve bağlantı kapanınca yarım işlem geri alınır (psql ile aynı).
"""
import os
import re
import time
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
M001, M002, M003 = ("migrations/001_kullanicilar.sql", "migrations/002_olay_atama.sql",
                    "migrations/003_olay_hareketleri.sql")
SAHTE_HASH = "$argon2id$v=19$m=1024,t=1,p=1$c2FodGVfdHV6$c2FodGVfaGFzaF9kZWdlcmk"
KORUNAN_TABLOLAR = ("cihazlar", "olaylar", "kullanicilar", "analist_uzmanliklari")


def dosya_metni(ad):
    return (DATABASE_DIZINI / ad).read_text(encoding="utf-8")


def uygula(adres, *dosyalar):
    """Dosyaları sırayla, yeni bir autocommit bağlantısında çalıştırır. Hata psycopg.Error olarak fırlar.

    DİKKAT: "with psycopg.connect(...)" kullanılmaz; çünkü çıkışında açık kalmış bir işlemi COMMIT eder
    ve dosyadaki eksik COMMIT'i gizlerdi. Burada bağlantı yalnızca kapatılır (açık işlem geri alınır),
    tıpkı psql'in dosya bitince çıkması gibi.
    """
    conn = psycopg.connect(adres, autocommit=True)
    try:
        for dosya in dosyalar:
            conn.execute(dosya_metni(dosya))
    finally:
        conn.close()


@pytest.fixture
def yeni_veritabani():
    """Boş bir geçici veritabanı üretir ve bağlantı adresini döndürür; test bitince veritabanını siler."""
    bilgi = conninfo_to_dict(YONETICI_URL)
    assert bilgi.get("dbname") != "siber_olay_yonetimi", "Gerçek veritabanını göstermeyin."
    with psycopg.connect(YONETICI_URL, autocommit=True) as conn:
        if conn.execute("SELECT 1 FROM pg_roles WHERE rolname = 'siber_api'").fetchone() is None:
            pytest.skip("siber_api rolü kümede yok; testler küme genelinde rol oluşturmaz")
    ad = "t_mig003_" + uuid.uuid4().hex[:10]
    with psycopg.connect(YONETICI_URL, autocommit=True) as conn:
        conn.execute(sql.SQL("CREATE DATABASE {}").format(sql.Identifier(ad)))
    yield make_conninfo(YONETICI_URL, dbname=ad)
    with psycopg.connect(YONETICI_URL, autocommit=True) as conn:
        conn.execute(sql.SQL("DROP DATABASE IF EXISTS {} WITH (FORCE)").format(sql.Identifier(ad)))


@pytest.fixture
def kurulu_002(yeni_veritabani):
    """schema -> roles -> 001 -> 002 uygulanmış (003 öncesi) veritabanı."""
    uygula(yeni_veritabani, SEMA, ROLLER, M001, M002)
    return yeni_veritabani


def sorgu(adres, metin, parametreler=None):
    with psycopg.connect(adres) as conn:
        return conn.execute(metin, parametreler).fetchall()


def tablo_var_mi(adres, ad="olay_hareketleri"):
    return sorgu(adres, "SELECT to_regclass(%s)", (f"public.{ad}",))[0][0] is not None


# ---------- sıfırdan kurulum ----------

def test_sifirdan_kurulum_sirasi_calisir(kurulu_002):
    assert not tablo_var_mi(kurulu_002)
    uygula(kurulu_002, M003)
    assert tablo_var_mi(kurulu_002)
    kisitlar = {satir[0] for satir in sorgu(
        kurulu_002, "SELECT conname FROM pg_constraint WHERE conrelid = 'public.olay_hareketleri'::regclass"
        " AND contype <> 'n'")}   # 'n' (NOT NULL kısıtı): PostgreSQL 18 bunları da pg_constraint'te listeler
    assert kisitlar == {
        "olay_hareketleri_pk", "olay_hareketleri_olay_fk", "olay_hareketleri_kullanici_fk",
        "olay_hareketleri_islem_turu_gecerli", "olay_hareketleri_aciklama_dolu",
        "olay_hareketleri_aciklama_uzunluk", "olay_hareketleri_aciklama_zorunlu",
    }


def test_003_sonrasi_siber_api_yetkileri(kurulu_002):
    uygula(kurulu_002, M003)
    yetkiler = dict(sorgu(
        kurulu_002,
        """SELECT p.yetki, has_table_privilege('siber_api', 'public.olay_hareketleri', p.yetki)
           FROM (VALUES ('SELECT'), ('INSERT'), ('UPDATE'), ('DELETE'), ('TRUNCATE'), ('REFERENCES'), ('TRIGGER'))
                AS p(yetki)"""))
    assert yetkiler == {"SELECT": True, "INSERT": False, "UPDATE": False, "DELETE": False,
                        "TRUNCATE": False, "REFERENCES": False, "TRIGGER": False}
    ekleme = sorgu(
        kurulu_002,
        """SELECT a.attname FROM pg_attribute a
           WHERE a.attrelid = 'public.olay_hareketleri'::regclass AND a.attnum > 0 AND NOT a.attisdropped
             AND has_column_privilege('siber_api', a.attrelid, a.attnum, 'INSERT') ORDER BY a.attnum""")
    assert [s[0] for s in ekleme] == ["olay_id", "kullanici_id", "islem_turu", "aciklama"]
    guncelleme = sorgu(
        kurulu_002,
        """SELECT count(*) FROM pg_attribute a
           WHERE a.attrelid = 'public.olay_hareketleri'::regclass AND a.attnum > 0
             AND has_column_privilege('siber_api', a.attrelid, a.attnum, 'UPDATE')""")
    assert guncelleme == [(0,)]


# ---------- eski veri ----------

def veri_ekle(adres):
    """003 öncesi durumu temsil eden veri: cihazlar, kullanıcılar, uzmanlıklar, farklı durumlarda olaylar."""
    with psycopg.connect(adres) as conn:
        for i in (1, 2, 3):
            conn.execute("INSERT INTO cihazlar (cihaz_adi, ip_adresi) VALUES (%s, %s)", (f"fw-{i}", f"10.0.0.{i}"))
        for ad, yetki in (("yonetici", 1), ("analist_a", 0), ("analist_b", 0)):
            conn.execute("INSERT INTO kullanicilar (kullanici_adi, parola_hash, yetki) VALUES (%s, %s, %s)",
                         (ad, SAHTE_HASH, yetki))
        conn.execute("INSERT INTO analist_uzmanliklari (kullanici_id, olay_turu) SELECT id, 'port_scan' FROM kullanicilar WHERE kullanici_adi = 'analist_a'")
        conn.execute("INSERT INTO analist_uzmanliklari (kullanici_id, olay_turu) SELECT id, 'ssh_brute_force' FROM kullanicilar WHERE kullanici_adi = 'analist_a'")
        for i, durum in enumerate(("beklemede", "atandi", "inceleniyor", "kapatildi", "atandi")):
            tur = "port_scan" if i % 2 else "ssh_brute_force"
            conn.execute(
                """INSERT INTO olaylar (cihaz_id, kaynak_ip, hedef_ip, olay_turu, fingerprint,
                                        ilk_gorulme, son_gorulme, olay_zamani)
                   SELECT c.id, %s, %s, %s, %s, now(), now(), now() FROM cihazlar c WHERE c.cihaz_adi = 'fw-1'""",
                (f"198.51.100.{i + 1}", "192.0.2.9" if tur == "port_scan" else None, tur, f"{i:064x}"))
            if durum != "beklemede":
                conn.execute("UPDATE olaylar SET durum = %s, atanan_id = (SELECT id FROM kullanicilar WHERE kullanici_adi = 'analist_a')"
                             " WHERE fingerprint = %s", (durum, f"{i:064x}"))


def anlik_goruntu(adres):
    """Mevcut tabloların içeriği (özet), fiziksel dosyası, yetkileri ve indeksleri."""
    durum = {}
    for tablo in KORUNAN_TABLOLAR:
        durum[tablo] = {
            "satirlar": sorgu(adres, f"SELECT count(*), md5(coalesce(string_agg(t::text, '|' ORDER BY t::text), '')) FROM public.{tablo} t"),
            "dosya": sorgu(adres, "SELECT relfilenode, relacl::text FROM pg_class WHERE oid = %s::regclass", (f"public.{tablo}",)),
            "sutunlar": sorgu(adres, "SELECT attname, atttypid::regtype::text, attnotnull, attacl::text FROM pg_attribute WHERE attrelid = %s::regclass AND attnum > 0 AND NOT attisdropped ORDER BY attnum", (f"public.{tablo}",)),
            "kisitlar": sorgu(adres, "SELECT conname, pg_get_constraintdef(oid) FROM pg_constraint WHERE conrelid = %s::regclass ORDER BY conname", (f"public.{tablo}",)),
            "indeksler": sorgu(adres, "SELECT indexname, indexdef FROM pg_indexes WHERE schemaname = 'public' AND tablename = %s ORDER BY indexname", (tablo,)),
        }
    return durum


def test_003_mevcut_veriyi_ve_yetkileri_degistirmez(kurulu_002):
    veri_ekle(kurulu_002)
    oncesi = anlik_goruntu(kurulu_002)
    tablolar_oncesi = sorgu(kurulu_002, "SELECT tablename FROM pg_tables WHERE schemaname = 'public' ORDER BY 1")
    assert oncesi["olaylar"]["satirlar"][0][0] == 5 and oncesi["kullanicilar"]["satirlar"][0][0] == 3

    uygula(kurulu_002, M003)

    assert anlik_goruntu(kurulu_002) == oncesi         # satırlar, dosya (rewrite yok), ACL, kısıtlar, indeksler aynı
    tablolar_sonrasi = sorgu(kurulu_002, "SELECT tablename FROM pg_tables WHERE schemaname = 'public' ORDER BY 1")
    assert sorted(set(tablolar_sonrasi) - set(tablolar_oncesi)) == [("olay_hareketleri",)]
    assert set(tablolar_oncesi) <= set(tablolar_sonrasi)
    assert sorgu(kurulu_002, "SELECT count(*) FROM public.olay_hareketleri") == [(0,)]


# ---------- ön koşullar ve tekrar uygulama ----------

def test_003_tekrar_uygulanmaz_ve_hicbir_sey_degismez(kurulu_002):
    uygula(kurulu_002, M003)
    oncesi = (anlik_goruntu(kurulu_002),
              sorgu(kurulu_002, "SELECT oid, relfilenode FROM pg_class WHERE oid = 'public.olay_hareketleri'::regclass"))
    with pytest.raises(psycopg.errors.RaiseException, match="003_olay_hareketleri.sql zaten uygulanmış"):
        uygula(kurulu_002, M003)
    assert (anlik_goruntu(kurulu_002),
            sorgu(kurulu_002, "SELECT oid, relfilenode FROM pg_class WHERE oid = 'public.olay_hareketleri'::regclass")) == oncesi


def test_003_002_olmadan_uygulanmaz(yeni_veritabani):
    uygula(yeni_veritabani, SEMA, ROLLER, M001)
    with pytest.raises(psycopg.errors.RaiseException, match="002_olay_atama.sql"):
        uygula(yeni_veritabani, M003)
    assert not tablo_var_mi(yeni_veritabani)


def test_003_001_olmadan_uygulanmaz(yeni_veritabani):
    uygula(yeni_veritabani, SEMA, ROLLER)
    with pytest.raises(psycopg.errors.RaiseException, match="001_kullanicilar.sql"):
        uygula(yeni_veritabani, M003)
    assert not tablo_var_mi(yeni_veritabani)


def test_003_sema_olmadan_uygulanmaz(yeni_veritabani):
    with pytest.raises(psycopg.errors.RaiseException, match="schema.sql"):
        uygula(yeni_veritabani, M003)
    assert not tablo_var_mi(yeni_veritabani)


# ---------- atomiklik ----------

def test_003_ortada_hata_verirse_hicbir_sey_kalmaz(kurulu_002):
    """Aynı adlı bir nesne önceden varsa CREATE INDEX hatası tablo oluşturulduktan SONRA gelir; hepsi geri alınır."""
    with psycopg.connect(kurulu_002, autocommit=True) as conn:
        conn.execute("CREATE TABLE public.olay_hareketleri_olay_zaman_idx (x int)")    # indeks adıyla çakışır
    oncesi = anlik_goruntu(kurulu_002)
    nesneler_oncesi = sorgu(kurulu_002, "SELECT relname FROM pg_class WHERE relnamespace = 'public'::regnamespace ORDER BY 1")
    with pytest.raises(psycopg.errors.DuplicateTable):
        uygula(kurulu_002, M003)
    assert not tablo_var_mi(kurulu_002)
    assert sorgu(kurulu_002, "SELECT relname FROM pg_class WHERE relnamespace = 'public'::regnamespace ORDER BY 1") == nesneler_oncesi
    assert anlik_goruntu(kurulu_002) == oncesi


def test_003_kilit_beklemesi_uzarsa_hata_verir_ve_hicbir_sey_kalmaz(kurulu_002):
    """Başka bir işlem olaylar tablosunu tutuyorsa 003 sonsuza kadar beklemez (lock_timeout = 5 sn)."""
    tutan = psycopg.connect(kurulu_002)
    try:
        tutan.execute("LOCK TABLE public.olaylar IN ROW EXCLUSIVE MODE")       # işlem açık, COMMIT yok
        baslangic = time.monotonic()
        with pytest.raises(psycopg.errors.LockNotAvailable):
            uygula(kurulu_002, M003)
        gecen = time.monotonic() - baslangic
    finally:
        tutan.close()
    assert 4 <= gecen <= 15, gecen
    assert not tablo_var_mi(kurulu_002)
    uygula(kurulu_002, M003)                                    # kilit kalkınca aynı dosya sorunsuz uygulanır
    assert tablo_var_mi(kurulu_002)


# ---------- roles.sql ile birlikte ----------

def test_roles_sql_yeniden_calisinca_003_yetkileri_silinmez(kurulu_002):
    """roles.sql 003'ten habersizdir ama olay_hareketleri'ne dokunmaz: yetkiler yerinde kalır."""
    uygula(kurulu_002, M003)
    uygula(kurulu_002, ROLLER)
    assert sorgu(kurulu_002, "SELECT has_table_privilege('siber_api', 'public.olay_hareketleri', 'SELECT'),"
                             " has_column_privilege('siber_api', 'public.olay_hareketleri', 'aciklama', 'INSERT')") == [(True, True)]


# ---------- dosyanın kendisi (statik kontroller) ----------

def yalniz_komutlar(metin):
    """SQL dosyasından '--' açıklama satırlarını ve satır sonu açıklamalarını çıkarır."""
    return "\n".join(re.sub(r"--.*$", "", satir) for satir in metin.splitlines())


def test_dosya_tek_islemde_ve_kilit_sinirli():
    komutlar = yalniz_komutlar(dosya_metni(M003))
    assert re.search(r"^\s*BEGIN;", komutlar, re.M) and re.search(r"^\s*COMMIT;", komutlar, re.M)
    assert komutlar.count("BEGIN;") == 1 and komutlar.count("COMMIT;") == 1
    assert "SET LOCAL lock_timeout = '5s';" in komutlar
    assert komutlar.index("BEGIN;") < komutlar.index("lock_timeout") < komutlar.index("CREATE TABLE")


def test_dosya_yikici_ya_da_veri_degistiren_komut_icermez():
    komutlar = yalniz_komutlar(dosya_metni(M003)).upper()
    for yasak in ("DROP ", "DELETE FROM", "TRUNCATE", "INSERT INTO", "UPDATE PUBLIC", "ALTER TABLE", "CASCADE"):
        assert yasak not in komutlar, yasak
    assert komutlar.count("CREATE TABLE") == 1


def test_dosya_siber_api_icin_yalnizca_select_ve_sutun_duzeyi_insert_verir():
    komutlar = yalniz_komutlar(dosya_metni(M003))
    verilenler = [" ".join(k.split()) for k in re.findall(r"(?:GRANT|REVOKE)[^;]*;", komutlar)]
    assert verilenler == [
        "REVOKE ALL ON public.olay_hareketleri FROM siber_api;",
        "GRANT SELECT ON public.olay_hareketleri TO siber_api;",
        "GRANT INSERT (olay_id, kullanici_id, islem_turu, aciklama) ON public.olay_hareketleri TO siber_api;",
    ]


def test_dosyada_yok_edici_geri_alma_notu_yalnizca_aciklamada():
    metin = dosya_metni(M003)
    assert "DROP TABLE public.olay_hareketleri" in metin                  # elle geri alma tarifi var...
    assert "DROP TABLE" not in yalniz_komutlar(metin)                     # ...ama çalıştırılan komut değil
