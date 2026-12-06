"""database/roles.sql'in 003_olay_hareketleri.sql ile uyumu: koşullu yetkiler, beyaz liste, tekrar çalıştırma.

Her veritabanı testi KENDİ geçici veritabanını (t_roles_<rastgele>) oluşturur, dosyaları orada uygular ve
testten sonra siler. Başka hiçbir veritabanına yazmaz. Çalışması için TEST_MIGRATION_ADMIN_URL tanımlı
olmalıdır (test_migrasyon_003.py ile aynı kural): veritabanı oluşturup silebilen (CREATEDB) bir hesabın bakım
veritabanına bağlantı adresi. Gerçek veritabanını göstermeyin. Tanımlı değilse yalnızca veritabanı testleri
atlanır; dosyanın metnine bakan statik testler her zaman çalışır. siber_api rolü kümede ZATEN var olmalıdır
(testler küme genelinde rol oluşturmaz); yoksa veritabanı testleri atlanır.

Dosyalar psycopg ile çalıştırılır (psql gerekmez). Bağlantı autocommit'tedir; dosyaların kendi BEGIN/COMMIT'i
geçerlidir. roles.sql'in verdiği WARNING/NOTICE iletileri bağlantıya bağlanan bir işleyiciyle toplanır.
"""
import os
import re
import uuid
from pathlib import Path

import psycopg
import pytest
from psycopg import sql
from psycopg.conninfo import conninfo_to_dict, make_conninfo

YONETICI_URL = os.environ.get("TEST_MIGRATION_ADMIN_URL")
veritabani_gerekli = pytest.mark.skipif(
    not YONETICI_URL,
    reason="TEST_MIGRATION_ADMIN_URL tanımlı değil (roles.sql veritabanı testleri atlandı)",
)

DATABASE_DIZINI = Path(__file__).resolve().parents[1] / "database"
SEMA, ROLLER = "schema.sql", "roles.sql"
M001, M002, M003 = ("migrations/001_kullanicilar.sql", "migrations/002_olay_atama.sql",
                    "migrations/003_olay_hareketleri.sql")
UYARI_BASLIGI = "EN AZ YETKİ SAĞLANAMADI"
TEMIZ_BILDIRIM = "Etkili yetkiler beklenen listeyle aynı"
DORT_SUTUN = ["olay_id", "kullanici_id", "islem_turu", "aciklama"]
TUM_SUTUNLAR = ["id", "olay_id", "kullanici_id", "islem_turu", "aciklama", "olusturulma"]


def dosya_metni(ad):
    return (DATABASE_DIZINI / ad).read_text(encoding="utf-8")


def yalniz_komutlar(metin):
    """SQL dosyasından '--' açıklama satırlarını ve satır sonu açıklamalarını çıkarır."""
    return "\n".join(re.sub(r"--.*$", "", satir) for satir in metin.splitlines())


def uygula(adres, *dosyalar):
    """Dosyaları sırayla yeni bir autocommit bağlantısında çalıştırır; (önem, ileti) listesini döndürür.

    DİKKAT: "with psycopg.connect(...)" kullanılmaz; çıkışında açık kalmış işlemi COMMIT eder ve dosyadaki eksik
    COMMIT'i gizlerdi. Bağlantı yalnızca kapatılır (açık işlem geri alınır), tıpkı psql gibi.
    """
    iletiler = []
    conn = psycopg.connect(adres, autocommit=True)
    conn.add_notice_handler(lambda d: iletiler.append((d.severity_nonlocalized or d.severity, d.message_primary)))
    try:
        for dosya in dosyalar:
            conn.execute(dosya_metni(dosya))
    finally:
        conn.close()
    return iletiler


def yonetici_calistir(adres, *komutlar):
    with psycopg.connect(adres, autocommit=True) as conn:
        for komut in komutlar:
            conn.execute(komut)


def sorgu(adres, metin, parametreler=None):
    with psycopg.connect(adres) as conn:
        return conn.execute(metin, parametreler).fetchall()


def uyarilar(iletiler):
    return [m for onem, m in iletiler if onem == "WARNING"]


def fazla_yetki_metni(iletiler):
    """EN AZ YETKİ uyarısının tam metni (yoksa boş metin)."""
    return "\n".join(m for m in uyarilar(iletiler) if UYARI_BASLIGI in m)


@pytest.fixture
def yeni_veritabani():
    """Boş bir geçici veritabanı üretir ve bağlantı adresini döndürür; test bitince veritabanını siler."""
    bilgi = conninfo_to_dict(YONETICI_URL)
    assert bilgi.get("dbname") != "siber_olay_yonetimi", "Gerçek veritabanını göstermeyin."
    with psycopg.connect(YONETICI_URL, autocommit=True) as conn:
        if conn.execute("SELECT 1 FROM pg_roles WHERE rolname = 'siber_api'").fetchone() is None:
            pytest.skip("siber_api rolü kümede yok; testler küme genelinde rol oluşturmaz")
    ad = "t_roles_" + uuid.uuid4().hex[:10]
    with psycopg.connect(YONETICI_URL, autocommit=True) as conn:
        conn.execute(sql.SQL("CREATE DATABASE {}").format(sql.Identifier(ad)))
    yield make_conninfo(YONETICI_URL, dbname=ad)
    with psycopg.connect(YONETICI_URL, autocommit=True) as conn:
        conn.execute(sql.SQL("DROP DATABASE IF EXISTS {} WITH (FORCE)").format(sql.Identifier(ad)))


@pytest.fixture
def kurulu_002(yeni_veritabani):
    """schema -> roles -> 001 -> 002 uygulanmış, 003 UYGULANMAMIŞ veritabanı."""
    uygula(yeni_veritabani, SEMA, ROLLER, M001, M002)
    return yeni_veritabani


@pytest.fixture
def kurulu_003(yeni_veritabani):
    """schema -> roles -> 001 -> 002 -> 003 uygulanmış veritabanı (roles.sql 003'ten ÖNCE bir kez çalışmış)."""
    uygula(yeni_veritabani, SEMA, ROLLER, M001, M002, M003)
    return yeni_veritabani


def siber_api_yetkileri(adres, tablo=None):
    """siber_api'nin ETKİLİ yetkileri (rol üyelikleri ve PUBLIC dahil): {(tablo, sütun-ya-da-None, yetki)}.

    Sütun yetkileri has_column_privilege ile (tablo düzeyindeki yetki de sayılır), tablo düzeyindeki
    DELETE/TRUNCATE/TRIGGER ayrıca has_table_privilege ile, sequence yetkileri has_sequence_privilege ile okunur.
    """
    sutun = sorgu(adres, """
        SELECT c.relname, a.attname, p.yetki
        FROM pg_class c
        JOIN pg_attribute a ON a.attrelid = c.oid AND a.attnum > 0 AND NOT a.attisdropped
        CROSS JOIN (VALUES ('SELECT'), ('INSERT'), ('UPDATE'), ('REFERENCES')) AS p(yetki)
        WHERE c.relnamespace = 'public'::regnamespace AND c.relkind IN ('r', 'p')
          AND has_column_privilege('siber_api', c.oid, a.attnum, p.yetki)""")
    tablo_duzeyi = sorgu(adres, """
        SELECT c.relname, p.yetki
        FROM pg_class c
        CROSS JOIN (VALUES ('DELETE'), ('TRUNCATE'), ('TRIGGER')) AS p(yetki)
        WHERE c.relnamespace = 'public'::regnamespace AND c.relkind IN ('r', 'p')
          AND has_table_privilege('siber_api', c.oid, p.yetki)""")
    sekans = sorgu(adres, """
        SELECT c.relname, p.yetki
        FROM pg_class c
        CROSS JOIN (VALUES ('USAGE'), ('SELECT'), ('UPDATE')) AS p(yetki)
        WHERE c.relnamespace = 'public'::regnamespace AND c.relkind = 'S'
          AND has_sequence_privilege('siber_api', c.oid, p.yetki)""")
    sonuc = {(t, s, y) for t, s, y in sutun}
    sonuc |= {(t, None, y) for t, y in tablo_duzeyi}
    sonuc |= {("sequence:" + t, None, y) for t, y in sekans}
    return {k for k in sonuc if tablo is None or k[0] == tablo}


def acl_metinleri(adres, tablo):
    """Tablonun ve sütunlarının ham ACL metinleri (tam bir 'hiçbir şey değişmedi' karşılaştırması için)."""
    tablo_acl = sorgu(adres, "SELECT relacl::text FROM pg_class WHERE oid = %s::regclass", (f"public.{tablo}",))
    sutun_acl = sorgu(adres, """SELECT attname, attacl::text FROM pg_attribute
                                WHERE attrelid = %s::regclass AND attnum > 0 AND NOT attisdropped
                                ORDER BY attnum""", (f"public.{tablo}",))
    return tablo_acl, sutun_acl


BEKLENEN_HAREKET_YETKILERI = (
    {("olay_hareketleri", s, "SELECT") for s in TUM_SUTUNLAR}
    | {("olay_hareketleri", s, "INSERT") for s in DORT_SUTUN}
)


# ======================================================================
# Statik kontroller (veritabanı gerekmez)
# ======================================================================

def test_baslik_kurulum_sirasi_003u_de_icerir():
    satirlar = dosya_metni(ROLLER).splitlines()
    ilk = next(i for i, s in enumerate(satirlar) if s.startswith("-- Yeni kurulum sırası:"))
    son = next(i for i in range(ilk, len(satirlar)) if satirlar[i].startswith("-- (roles.sql"))
    satir = " ".join(satirlar[ilk:son])                                # kurulum sırası birkaç satıra sarılabilir
    sira = [satir.index(ad) for ad in ("schema.sql", "roles.sql", "001_kullanicilar.sql",
                                       "002_olay_atama.sql", "003_olay_hareketleri.sql")]
    assert sira == sorted(sira) and len(set(sira)) == 5, satir


def test_baslik_003_icin_rol_on_kosulunu_ve_tekrar_calistirmayi_anlatir():
    baslik = dosya_metni(ROLLER).split("BEGIN;")[0]
    assert "003" in baslik and "olay_hareketleri" in baslik
    assert "ister" in baslik          # 001, 002 ve 003 rolün var olmasını ister
    assert "atlan" in baslik          # 003 uygulanmamışsa yetkiler atlanır


def test_olay_hareketleri_icin_yalnizca_uc_grant_revoke_komutu_var():
    komutlar = yalniz_komutlar(dosya_metni(ROLLER))
    olay_hareketleri = [" ".join(k.split()) for k in re.findall(r"(?:GRANT|REVOKE)[^;]*;", komutlar)
                        if "olay_hareketleri" in k]
    assert olay_hareketleri == [
        "REVOKE ALL ON public.olay_hareketleri FROM siber_api;",
        "GRANT SELECT ON public.olay_hareketleri TO siber_api;",
        "GRANT INSERT (olay_id, kullanici_id, islem_turu, aciklama) ON public.olay_hareketleri TO siber_api;",
    ]


def test_olay_hareketleri_yetkileri_yalnizca_tablo_varsa_verilir():
    komutlar = yalniz_komutlar(dosya_metni(ROLLER))
    ilk = komutlar.index("REVOKE ALL ON public.olay_hareketleri")
    onceki_if = komutlar.rfind("IF ", 0, ilk)
    assert onceki_if != -1 and "to_regclass('public.olay_hareketleri') IS NOT NULL" in komutlar[onceki_if:ilk]
    assert komutlar[ilk:].index("END IF;") < komutlar[ilk:].index("COMMIT;")


def test_dosya_tek_islemde_kalir_ve_yikici_komut_eklenmez():
    komutlar = yalniz_komutlar(dosya_metni(ROLLER))
    assert komutlar.count("BEGIN;") == 1 and komutlar.count("COMMIT;") == 1
    assert komutlar.index("BEGIN;") < komutlar.index("REVOKE ALL ON public.olay_hareketleri") < komutlar.index("COMMIT;")
    ust = komutlar.upper()
    for yasak in ("DROP ", "DELETE FROM", "TRUNCATE ", "ALTER ROLE", "ALTER TABLE", "CREATE TABLE", "CASCADE",
                  "ALTER USER", "TO PUBLIC", "ALL PRIVILEGES", "WITH GRANT OPTION"):
        assert yasak not in ust, yasak
    assert "ENCRYPTED PASSWORD" not in ust and "PASSWORD '" not in ust      # dosyada parola yok


def test_kontrol_bolumu_hala_tum_yetki_turlerini_denetler():
    """Beyaz liste genişledi ama denetlenen yetki türleri azalmadı (güvenlik kontrolü gevşetilmedi)."""
    komutlar = yalniz_komutlar(dosya_metni(ROLLER))
    for parca in ("('SELECT'), ('INSERT'), ('UPDATE'), ('REFERENCES')", "('DELETE'), ('TRUNCATE'), ('TRIGGER'), ('MAINTAIN')",
                  "('USAGE'), ('SELECT'), ('UPDATE')", "has_column_privilege", "has_table_privilege",
                  "has_sequence_privilege", "has_schema_privilege", "has_database_privilege", "pg_has_role",
                  "EN AZ YETKİ SAĞLANAMADI"):
        assert parca in komutlar, parca
    # olay_hareketleri beyaz listede yalnızca SELECT (tablo düzeyi) ve dört sütunlu INSERT ile geçer.
    gecen = [" ".join(s.split()) for s in komutlar.splitlines() if "olay_hareketleri" in s and "GRANT" not in s
             and "REVOKE" not in s and "to_regclass" not in s]
    assert all("UPDATE" not in s and "DELETE" not in s and "TRUNCATE" not in s and "REFERENCES" not in s
               and "TRIGGER" not in s for s in gecen), gecen


# ======================================================================
# 003 UYGULANMAMIŞ veritabanları
# ======================================================================

@veritabani_gerekli
@pytest.mark.parametrize("asama", [(), (M001,), (M001, M002)], ids=["yalniz-sema", "001", "001+002"])
def test_003_yokken_roles_sql_sorunsuz_ve_uyarisiz_calisir(yeni_veritabani, asama):
    uygula(yeni_veritabani, SEMA, ROLLER, *asama)
    for _ in range(2):                                                  # ikinci çalıştırma da sorunsuz
        iletiler = uygula(yeni_veritabani, ROLLER)
        assert uyarilar(iletiler) == [], iletiler
        assert any(TEMIZ_BILDIRIM in m for _, m in iletiler)
    assert sorgu(yeni_veritabani, "SELECT to_regclass('public.olay_hareketleri')") == [(None,)]   # tabloyu roles.sql üretmez


@veritabani_gerekli
def test_003_yokken_001_ve_002_yetkileri_korunur(kurulu_002):
    oncesi = siber_api_yetkileri(kurulu_002)
    assert uyarilar(uygula(kurulu_002, ROLLER)) == []
    assert siber_api_yetkileri(kurulu_002) == oncesi
    assert ("olaylar", "durum", "UPDATE") in oncesi and ("olaylar", "atanan_id", "UPDATE") in oncesi        # 002
    assert ("analist_uzmanliklari", "kullanici_id", "SELECT") in oncesi                                      # 002
    assert ("kullanicilar", "hatali_giris", "UPDATE") in oncesi and ("kullanicilar", "id", "SELECT") in oncesi   # 001
    assert not any(t == "olay_hareketleri" for t, _, _ in oncesi)


@veritabani_gerekli
def test_003_yokken_siber_apinin_olay_hareketleri_yetkisi_yok(kurulu_002):
    assert siber_api_yetkileri(kurulu_002, "olay_hareketleri") == set()


# ======================================================================
# 003 UYGULANMIŞ veritabanları
# ======================================================================

@veritabani_gerekli
def test_003_sonrasi_roles_sql_fazla_yetki_uyarisi_vermez(kurulu_003):
    iletiler = uygula(kurulu_003, ROLLER)
    assert uyarilar(iletiler) == [], iletiler                           # meşru yetkiler beyaz listede
    assert any(TEMIZ_BILDIRIM in m for _, m in iletiler)


@veritabani_gerekli
def test_003_sonrasi_etkili_yetkiler_tam_olarak_select_ve_dort_sutun_insert(kurulu_003):
    uygula(kurulu_003, ROLLER)
    assert siber_api_yetkileri(kurulu_003, "olay_hareketleri") == BEKLENEN_HAREKET_YETKILERI


@veritabani_gerekli
def test_id_ve_olusturulma_icin_insert_yok_ve_gecmis_degistirilemez(kurulu_003):
    uygula(kurulu_003, ROLLER)
    yetkiler = siber_api_yetkileri(kurulu_003, "olay_hareketleri")
    for sutun in ("id", "olusturulma"):
        assert ("olay_hareketleri", sutun, "INSERT") not in yetkiler
    for yasak in ("UPDATE", "DELETE", "TRUNCATE", "REFERENCES", "TRIGGER"):
        assert not any(y == yasak for _, _, y in yetkiler), yasak
    tablo_duzeyi = dict(sorgu(
        kurulu_003,
        """SELECT p.yetki, has_table_privilege('siber_api', 'public.olay_hareketleri', p.yetki)
           FROM (VALUES ('SELECT'), ('INSERT'), ('UPDATE'), ('DELETE'), ('TRUNCATE'), ('REFERENCES'), ('TRIGGER'))
                AS p(yetki)"""))
    assert tablo_duzeyi == {"SELECT": True, "INSERT": False, "UPDATE": False, "DELETE": False,
                            "TRUNCATE": False, "REFERENCES": False, "TRIGGER": False}


@veritabani_gerekli
def test_roles_sql_ikinci_ve_ucuncu_kez_calisinca_hicbir_sey_degismez(kurulu_003):
    uygula(kurulu_003, ROLLER)
    ilk_yetki = siber_api_yetkileri(kurulu_003)
    ilk_acl = {t: acl_metinleri(kurulu_003, t) for t in ("olay_hareketleri", "olaylar", "cihazlar",
                                                          "kullanicilar", "analist_uzmanliklari")}
    for _ in range(2):
        iletiler = uygula(kurulu_003, ROLLER)
        assert uyarilar(iletiler) == [], iletiler
        assert siber_api_yetkileri(kurulu_003) == ilk_yetki
        assert {t: acl_metinleri(kurulu_003, t) for t in ilk_acl} == ilk_acl


@veritabani_gerekli
def test_roles_sql_003un_verdigi_yetkileri_birebir_korur(kurulu_003):
    """003'ün kendi GRANT'larından sonraki ham ACL, roles.sql tekrar çalışınca da aynıdır (001/002/003 yetkileri)."""
    once = {t: acl_metinleri(kurulu_003, t) for t in ("olay_hareketleri", "olaylar", "kullanicilar", "analist_uzmanliklari")}
    oncesi_yetki = siber_api_yetkileri(kurulu_003)
    uygula(kurulu_003, ROLLER)
    assert {t: acl_metinleri(kurulu_003, t) for t in once} == once
    assert siber_api_yetkileri(kurulu_003) == oncesi_yetki


@veritabani_gerekli
def test_yetkiler_elle_silinmisse_roles_sql_geri_verir(kurulu_003):
    yonetici_calistir(kurulu_003, "REVOKE ALL ON public.olay_hareketleri FROM siber_api")
    assert siber_api_yetkileri(kurulu_003, "olay_hareketleri") == set()
    iletiler = uygula(kurulu_003, ROLLER)
    assert uyarilar(iletiler) == []
    assert siber_api_yetkileri(kurulu_003, "olay_hareketleri") == BEKLENEN_HAREKET_YETKILERI


@veritabani_gerekli
def test_siber_apiye_dogrudan_verilmis_fazla_yetkiyi_roles_sql_geri_alir(kurulu_003):
    yonetici_calistir(kurulu_003,
                      "GRANT UPDATE, DELETE, TRUNCATE, REFERENCES, TRIGGER ON public.olay_hareketleri TO siber_api",
                      "GRANT INSERT (id, olusturulma) ON public.olay_hareketleri TO siber_api")
    assert len(siber_api_yetkileri(kurulu_003, "olay_hareketleri")) > len(BEKLENEN_HAREKET_YETKILERI)
    iletiler = uygula(kurulu_003, ROLLER)
    assert uyarilar(iletiler) == []                                      # doğrudan fazlalık temizlendi
    assert siber_api_yetkileri(kurulu_003, "olay_hareketleri") == BEKLENEN_HAREKET_YETKILERI


@veritabani_gerekli
def test_roles_sql_ilk_kez_003ten_sonra_calisinca_da_dogru(yeni_veritabani):
    """Sıra: schema -> roles -> 001 -> 002 -> 003 -> (roles.sql tekrar) ile 003 sonrası ilk roles.sql aynı sonucu verir."""
    uygula(yeni_veritabani, SEMA, ROLLER, M001, M002, M003)
    ilk = acl_metinleri(yeni_veritabani, "olay_hareketleri")
    iletiler = uygula(yeni_veritabani, ROLLER)
    assert uyarilar(iletiler) == []
    assert acl_metinleri(yeni_veritabani, "olay_hareketleri") == ilk


# ---------- beklenmeyen yetkiler HÂLÂ uyarı üretir ----------

@veritabani_gerekli
@pytest.mark.parametrize("komut, beklenen", [
    ("GRANT UPDATE ON public.olay_hareketleri TO PUBLIC", "olay_hareketleri UPDATE ("),
    ("GRANT DELETE ON public.olay_hareketleri TO PUBLIC", "olay_hareketleri DELETE (tablo düzeyi)"),
    ("GRANT TRUNCATE ON public.olay_hareketleri TO PUBLIC", "olay_hareketleri TRUNCATE (tablo düzeyi)"),
    ("GRANT TRIGGER ON public.olay_hareketleri TO PUBLIC", "olay_hareketleri TRIGGER (tablo düzeyi)"),
    ("GRANT REFERENCES ON public.olay_hareketleri TO PUBLIC", "olay_hareketleri REFERENCES ("),
    ("GRANT INSERT (id, olusturulma) ON public.olay_hareketleri TO PUBLIC", "olay_hareketleri INSERT (id, olusturulma)"),
    ("GRANT UPDATE (aciklama) ON public.olay_hareketleri TO PUBLIC", "olay_hareketleri UPDATE (aciklama)"),
    ("GRANT USAGE ON SEQUENCE public.olay_hareketleri_id_seq TO PUBLIC", "sequence olay_hareketleri_id_seq USAGE"),
    ("GRANT DELETE ON public.olaylar TO PUBLIC", "olaylar DELETE (tablo düzeyi)"),
    ("GRANT UPDATE (olay_turu) ON public.olaylar TO PUBLIC", "olaylar UPDATE (olay_turu)"),
    ("GRANT INSERT ON public.kullanicilar TO PUBLIC", "kullanicilar INSERT ("),
    ("GRANT SELECT ON public.olay_hareketleri_fazlalik TO PUBLIC", "olay_hareketleri_fazlalik SELECT ("),
    ("GRANT CREATE ON SCHEMA public TO PUBLIC", "şema public CREATE"),
])
def test_beklenmeyen_yetkiler_uyari_uretmeye_devam_eder(kurulu_003, komut, beklenen):
    yonetici_calistir(kurulu_003, "CREATE TABLE public.olay_hareketleri_fazlalik (a int)", komut)
    iletiler = uygula(kurulu_003, ROLLER)
    metin = fazla_yetki_metni(iletiler)
    assert beklenen in metin, iletiler
    assert not any(TEMIZ_BILDIRIM in m for _, m in iletiler)           # "her şey yolunda" denmez


@veritabani_gerekli
def test_mesru_yetkiler_uyaridan_cikarilir_fazlalar_listede_kalir(kurulu_003):
    """PUBLIC'ten fazlalık gelince uyarıda yalnızca fazlalık yazılır; meşru SELECT/INSERT yetkileri yazılmaz."""
    yonetici_calistir(kurulu_003, "GRANT UPDATE, DELETE ON public.olay_hareketleri TO PUBLIC")
    metin = fazla_yetki_metni(uygula(kurulu_003, ROLLER))
    assert "olay_hareketleri UPDATE (" in metin and "olay_hareketleri DELETE (tablo düzeyi)" in metin
    assert "olay_hareketleri SELECT" not in metin and "olay_hareketleri INSERT" not in metin
    assert "olaylar" not in metin and "kullanicilar" not in metin


@veritabani_gerekli
def test_uyarida_olsa_bile_roles_sql_islemini_tamamlar_ve_yetkileri_verir(kurulu_003):
    yonetici_calistir(kurulu_003, "GRANT DELETE ON public.olay_hareketleri TO PUBLIC",
                      "REVOKE ALL ON public.olay_hareketleri FROM siber_api")
    iletiler = uygula(kurulu_003, ROLLER)                               # hata fırlatmaz; yalnızca uyarır
    assert "olay_hareketleri DELETE (tablo düzeyi)" in fazla_yetki_metni(iletiler)
    kalan = {(s, y) for t, s, y in siber_api_yetkileri(kurulu_003, "olay_hareketleri") if y != "DELETE"}
    assert kalan == {(s, y) for _, s, y in BEKLENEN_HAREKET_YETKILERI}  # meşru yetkiler yine verildi


@veritabani_gerekli
def test_003_yokken_roles_sql_tabloyu_uretmez_sonradan_003_yetkileri_verir(kurulu_002):
    """003 uygulanmamışken roles.sql olay_hareketleri'ni oluşturmaz, yetkisini de vermez."""
    uygula(kurulu_002, ROLLER)
    assert sorgu(kurulu_002, "SELECT to_regclass('public.olay_hareketleri')") == [(None,)]
    uygula(kurulu_002, M003)                                            # sonra 003 sorunsuz uygulanır (tablo zaten yok sayılmıştı)
    assert siber_api_yetkileri(kurulu_002, "olay_hareketleri") == BEKLENEN_HAREKET_YETKILERI
    assert uyarilar(uygula(kurulu_002, ROLLER)) == []
