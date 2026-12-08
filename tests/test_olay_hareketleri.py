"""olay_hareketleri tablosu (003_olay_hareketleri.sql): kısıtlar, yetkiler, indeks, aynı-işlem kullanımı.

Bu testler SADECE gerçek bir test veritabanında çalışır; TEST_DATABASE_URL (siber_api) ve
TEST_ADMIN_DATABASE_URL (yönetici hesabı) tanımlı olmalıdır. Test veritabanında schema.sql, roles.sql,
001, 002 ve 003 uygulanmış, içinde "test-fw-01" cihazı olmalıdır. GERÇEK veritabanında ÇALIŞTIRMAYIN:
siber_api satır silemediği için test olayları orada kalır.

003 henüz uygulanmamışsa testler "atlandı" olarak görünür (hata vermez). Migration'ın kendisini
(sıfırdan kurulum, eski veri, tekrar uygulama, geri alma) test_migrasyon_003.py sınar.
"""
import hashlib
import os
import time
import uuid
from datetime import datetime, timezone

import psycopg
import pytest

TEST_URL = os.environ.get("TEST_DATABASE_URL")
ADMIN_URL = os.environ.get("TEST_ADMIN_DATABASE_URL")
veritabani_gerekli = pytest.mark.skipif(
    not (TEST_URL and ADMIN_URL),
    reason="TEST_DATABASE_URL ve TEST_ADMIN_DATABASE_URL tanımlı değil (gerçek SQL testleri atlandı)",
)
pytestmark = veritabani_gerekli

TEST_CIHAZ = "test-fw-01"
ON_EK = "test_hareket_"
# Hash'in içeriği önemli değil (bu testlerde giriş yapılmaz); 001'deki CHECK kuralına uyar.
SAHTE_HASH = "$argon2id$v=19$m=1024,t=1,p=1$c2FodGVfdHV6$c2FodGVfaGFzaF9kZWdlcmk"
TABLO = "public.olay_hareketleri"


@pytest.fixture(autouse=True)
def tablo_hazir():
    """003 uygulanmamışsa bu dosyadaki testler atlanır."""
    with psycopg.connect(ADMIN_URL) as conn:
        var = conn.execute("SELECT to_regclass(%s)", (TABLO,)).fetchone()[0]
    if var is None:
        pytest.skip("olay_hareketleri tablosu yok: 003_olay_hareketleri.sql bu test veritabanına uygulanmamış")


@pytest.fixture
def kullanici_uret():
    """Test kullanıcıları üretir; bitince onların geçmiş satırlarını siler ve hesapları pasifleştirir
    (siber_api satır silemez; temizliği yönetici hesabı yapar)."""
    olusturulan = []

    def uret():
        ad = ON_EK + uuid.uuid4().hex[:12]
        with psycopg.connect(ADMIN_URL) as conn:
            kimlik = conn.execute(
                "INSERT INTO kullanicilar (kullanici_adi, parola_hash, yetki, aktif_mi)"
                " VALUES (%s, %s, 0, TRUE) RETURNING id", (ad, SAHTE_HASH)
            ).fetchone()[0]
        olusturulan.append(kimlik)
        return kimlik

    yield uret

    with psycopg.connect(ADMIN_URL) as conn:
        conn.execute("DELETE FROM public.olay_hareketleri WHERE kullanici_id = ANY(%s)", (olusturulan,))
        conn.execute("UPDATE kullanicilar SET aktif_mi = FALSE WHERE id = ANY(%s)", (olusturulan,))


def olay_olustur(olay_turu="ssh_brute_force"):
    """Test veritabanına 'beklemede' bir olay ekler (siber_api ile, uygulamanın yaptığı gibi)."""
    simdi = datetime.now(timezone.utc)
    parmak_izi = hashlib.sha256(uuid.uuid4().bytes).hexdigest()
    with psycopg.connect(TEST_URL) as conn:
        cihaz_id = conn.execute("SELECT id FROM cihazlar WHERE cihaz_adi = %s", (TEST_CIHAZ,)).fetchone()[0]
        return conn.execute(
            """INSERT INTO olaylar (cihaz_id, kaynak_ip, hedef_ip, olay_turu, fingerprint,
                                    ilk_gorulme, son_gorulme, olay_zamani)
               VALUES (%s, %s, %s, %s, %s, %s, %s, %s) RETURNING id""",
            (cihaz_id, "198.51.100.7", "192.0.2.50" if olay_turu == "port_scan" else None,
             olay_turu, parmak_izi, simdi, simdi, simdi),
        ).fetchone()[0]


def ata(olay_id, analist_id, durum="atandi"):
    """Olayı doğrudan bir analiste verir (test hazırlığı; siber_api'nin UPDATE yetkisiyle)."""
    with psycopg.connect(TEST_URL) as conn:
        conn.execute("UPDATE olaylar SET atanan_id = %s, durum = %s WHERE id = %s", (analist_id, durum, olay_id))


HAREKET_SORGUSU = (
    "INSERT INTO olay_hareketleri (olay_id, kullanici_id, islem_turu, aciklama)"
    " VALUES (%s, %s, %s, %s) RETURNING id, olusturulma"
)


def hareket_ekle(olay_id, kullanici_id, islem_turu, aciklama=None):
    """Tek başına (kendi işleminde) hareket ekler; (id, olusturulma) döner. Kısıt hatası yukarı fırlar."""
    with psycopg.connect(TEST_URL) as conn:
        return conn.execute(HAREKET_SORGUSU, (olay_id, kullanici_id, islem_turu, aciklama)).fetchone()


def hareketler(olay_id):
    with psycopg.connect(TEST_URL) as conn:
        return conn.execute(
            "SELECT islem_turu, aciklama, kullanici_id FROM olay_hareketleri WHERE olay_id = %s ORDER BY id",
            (olay_id,)).fetchall()


def olay_durumu(olay_id):
    with psycopg.connect(TEST_URL) as conn:
        return conn.execute("SELECT durum, atanan_id FROM olaylar WHERE id = %s", (olay_id,)).fetchone()


@pytest.fixture
def olay_ve_analist(kullanici_uret):
    analist = kullanici_uret()
    olay = olay_olustur()
    ata(olay, analist)
    return olay, analist


# ---------- tablo yapısı ----------

def test_sutunlar_tipler_ve_bos_olabilirlik():
    # pg_attribute kullanılır (information_schema yalnızca hesabın yetkisi olan tabloları gösterir).
    with psycopg.connect(ADMIN_URL) as conn:
        satirlar = conn.execute(
            """SELECT attname, format_type(atttypid, atttypmod), attnotnull, attidentity
               FROM pg_attribute
               WHERE attrelid = 'public.olay_hareketleri'::regclass AND attnum > 0 AND NOT attisdropped
               ORDER BY attnum"""
        ).fetchall()
    # 005 (yeniden açma) uygulandıysa kullanici_id NULL olabilir (yalnızca sistem kaynaklı yeniden_acildi için; bunu
    # kısıt sınırlar, bkz. test_olay_yeniden_acma.py). Uygulanmadıysa NOT NULL kalır.
    with psycopg.connect(ADMIN_URL) as conn:
        kullanici_zorunlu = not conn.execute(
            "SELECT 1 FROM pg_constraint WHERE conrelid = 'public.olay_hareketleri'::regclass"
            " AND conname = 'olay_hareketleri_sistem_kullanicisiz'").fetchone()
    # attidentity: 'a' = GENERATED ALWAYS (uygulama id veremez), '' = identity değil
    assert satirlar == [
        ("id", "bigint", True, "a"),
        ("olay_id", "bigint", True, ""),
        ("kullanici_id", "bigint", kullanici_zorunlu, ""),
        ("islem_turu", "text", True, ""),
        ("aciklama", "text", False, ""),
        ("olusturulma", "timestamp with time zone", True, ""),
    ]


def test_birincil_anahtar_id_ve_yabanci_anahtarlar_restrict():
    with psycopg.connect(ADMIN_URL) as conn:
        kisitlar = conn.execute(
            """SELECT conname, contype, confrelid::regclass::text, confdeltype
               FROM pg_constraint WHERE conrelid = 'public.olay_hareketleri'::regclass
               ORDER BY conname"""
        ).fetchall()
        pk_sutunlari = conn.execute(
            """SELECT a.attname FROM pg_constraint c
               JOIN pg_attribute a ON a.attrelid = c.conrelid AND a.attnum = ANY (c.conkey)
               WHERE c.conrelid = 'public.olay_hareketleri'::regclass AND c.contype = 'p'"""
        ).fetchall()
    yabanci = {ad: (hedef, silme) for ad, tur, hedef, silme in kisitlar if tur == "f"}
    # 'r' = RESTRICT: geçmişi olan olay ya da kullanıcı silinemez.
    assert yabanci == {"olay_hareketleri_olay_fk": ("olaylar", "r"),
                       "olay_hareketleri_kullanici_fk": ("kullanicilar", "r")}
    assert pk_sutunlari == [("id",)]


def test_olusturulma_varsayilani_clock_timestamp():
    with psycopg.connect(ADMIN_URL) as conn:
        varsayilan = conn.execute(
            """SELECT pg_get_expr(d.adbin, d.adrelid) FROM pg_attrdef d
               JOIN pg_attribute a ON a.attrelid = d.adrelid AND a.attnum = d.adnum
               WHERE d.adrelid = 'public.olay_hareketleri'::regclass AND a.attname = 'olusturulma'"""
        ).fetchone()[0]
    assert varsayilan == "clock_timestamp()"


# ---------- geçerli kayıtlar ----------

GECERLI = [
    ("incelemeye_baslandi", None),                  # açıklama isteğe bağlı
    ("incelemeye_baslandi", "Kayıtlar incelenmeye başlandı."),
    ("not_eklendi", "Kaynak IP daha önce de görüldü."),
    ("kapatildi", "Yanlış alarm: planlı güvenlik taraması."),
    ("not_eklendi", "a" * 2000),                    # tam sınır
    ("kapatildi", "ş" * 2000),                      # 2000 KARAKTER (4000 bayt): sınır karakterle sayılır
    ("not_eklendi", "ilk satır\nikinci satır"),
]


@pytest.mark.parametrize("islem_turu, aciklama", GECERLI)
def test_gecerli_hareket_eklenir(olay_ve_analist, islem_turu, aciklama):
    olay, analist = olay_ve_analist
    hareket_ekle(olay, analist, islem_turu, aciklama)
    assert hareketler(olay) == [(islem_turu, aciklama, analist)]


def test_olusturulma_otomatik_saat_dilimli_ve_simdiki_zaman(olay_ve_analist):
    olay, analist = olay_ve_analist
    with psycopg.connect(TEST_URL) as conn:
        once = conn.execute("SELECT clock_timestamp()").fetchone()[0]
    _, olusturulma = hareket_ekle(olay, analist, "not_eklendi", "x")
    with psycopg.connect(TEST_URL) as conn:
        sonra = conn.execute("SELECT clock_timestamp()").fetchone()[0]
    assert olusturulma.tzinfo is not None
    assert once <= olusturulma <= sonra


def test_ayni_olaya_birden_fazla_hareket_eklenebilir_ve_id_artar(olay_ve_analist):
    olay, analist = olay_ve_analist
    birinci, _ = hareket_ekle(olay, analist, "incelemeye_baslandi")
    ikinci, _ = hareket_ekle(olay, analist, "not_eklendi", "not")
    ucuncu, _ = hareket_ekle(olay, analist, "kapatildi", "bitti")
    assert birinci < ikinci < ucuncu
    assert [h[0] for h in hareketler(olay)] == ["incelemeye_baslandi", "not_eklendi", "kapatildi"]


# ---------- geçersiz kayıtlar: veritabanı kısıtları ----------

def kisit_adi(olay, analist, islem_turu, aciklama, hata_sinifi=psycopg.errors.CheckViolation):
    """Eklemenin verilen hatayla reddedildiğini doğrular; ihlal edilen kısıtın adını döndürür."""
    with pytest.raises(hata_sinifi) as hata:
        hareket_ekle(olay, analist, islem_turu, aciklama)
    return hata.value.diag.constraint_name


@pytest.mark.parametrize("islem_turu", ["silindi", "KAPATILDI", "kapatıldı", "", " not_eklendi", "atandi", "beklemede"])
def test_gecersiz_islem_turu_reddedilir(olay_ve_analist, islem_turu):
    olay, analist = olay_ve_analist
    assert kisit_adi(olay, analist, islem_turu, "açıklama") == "olay_hareketleri_islem_turu_gecerli"
    assert hareketler(olay) == []


@pytest.mark.parametrize("islem_turu", ["not_eklendi", "kapatildi"])
def test_not_ve_kapatmada_aciklama_zorunlu(olay_ve_analist, islem_turu):
    olay, analist = olay_ve_analist
    assert kisit_adi(olay, analist, islem_turu, None) == "olay_hareketleri_aciklama_zorunlu"
    assert hareketler(olay) == []


@pytest.mark.parametrize("islem_turu", ["incelemeye_baslandi", "not_eklendi", "kapatildi"])
@pytest.mark.parametrize("bos", ["", " ", "     ", "\n", "\t", " \r\n\t ", "\n\n  \n"])
def test_bos_aciklama_hicbir_islemde_kabul_edilmez(olay_ve_analist, islem_turu, bos):
    """Boş metin "açıklama yok" yerine geçemez: açıklama yoksa NULL gönderilir (yalnızca incelemeye_baslandi'da)."""
    olay, analist = olay_ve_analist
    assert kisit_adi(olay, analist, islem_turu, bos) == "olay_hareketleri_aciklama_dolu"
    assert hareketler(olay) == []


@pytest.mark.parametrize("islem_turu", ["incelemeye_baslandi", "not_eklendi", "kapatildi"])
@pytest.mark.parametrize("uzun", ["a" * 2001, "ş" * 2001, "a" * 5000])
def test_2000_karakterden_uzun_aciklama_reddedilir(olay_ve_analist, islem_turu, uzun):
    olay, analist = olay_ve_analist
    assert kisit_adi(olay, analist, islem_turu, uzun) == "olay_hareketleri_aciklama_uzunluk"
    assert hareketler(olay) == []


def test_olmayan_olay_reddedilir(kullanici_uret):
    analist = kullanici_uret()
    assert kisit_adi(10**15, analist, "not_eklendi", "x",
                     psycopg.errors.ForeignKeyViolation) == "olay_hareketleri_olay_fk"


def test_olmayan_kullanici_reddedilir(olay_ve_analist):
    olay, _ = olay_ve_analist
    assert kisit_adi(olay, 10**15, "not_eklendi", "x",
                     psycopg.errors.ForeignKeyViolation) == "olay_hareketleri_kullanici_fk"
    assert hareketler(olay) == []


@pytest.mark.parametrize("sutun", ["olay_id", "kullanici_id", "islem_turu"])
def test_zorunlu_sutunlar_bos_olamaz(olay_ve_analist, sutun):
    olay, analist = olay_ve_analist
    degerler = {"olay_id": olay, "kullanici_id": analist, "islem_turu": "not_eklendi", "aciklama": "x"}
    degerler[sutun] = None
    # kullanici_id: 005 öncesi NOT NULL (NotNullViolation); 005 sonrası NULL yalnızca yeniden_acildi'ya özel kuralla
    # sınırlıdır, diğer türlerde CheckViolation ile reddedilir.
    with pytest.raises((psycopg.errors.NotNullViolation, psycopg.errors.CheckViolation)) as hata:
        hareket_ekle(degerler["olay_id"], degerler["kullanici_id"], degerler["islem_turu"], degerler["aciklama"])
    if isinstance(hata.value, psycopg.errors.NotNullViolation):
        assert hata.value.diag.column_name == sutun
    else:
        assert sutun == "kullanici_id" and hata.value.diag.constraint_name == "olay_hareketleri_sistem_kullanicisiz"


def test_gecmisi_olan_olay_ve_kullanici_silinemez(olay_ve_analist):
    """ON DELETE RESTRICT: yönetici bile geçmişi olan olayı/kullanıcıyı silerse hata alır (geçmiş korunur)."""
    olay, analist = olay_ve_analist
    hareket_ekle(olay, analist, "not_eklendi", "x")
    with psycopg.connect(ADMIN_URL) as conn:
        with pytest.raises(psycopg.errors.RestrictViolation):
            conn.execute("DELETE FROM olaylar WHERE id = %s", (olay,))
    with psycopg.connect(ADMIN_URL) as conn:
        with pytest.raises(psycopg.errors.RestrictViolation):
            conn.execute("DELETE FROM kullanicilar WHERE id = %s", (analist,))
    assert len(hareketler(olay)) == 1


# ---------- siber_api yetkileri: yalnızca SELECT ve INSERT ----------

SUTUNLAR = ["id", "olay_id", "kullanici_id", "islem_turu", "aciklama", "olusturulma"]
INSERT_SUTUNLARI = {"olay_id", "kullanici_id", "islem_turu", "aciklama"}


def test_siber_api_tablo_duzeyi_yetkileri():
    with psycopg.connect(ADMIN_URL) as conn:
        yetki = {
            islem: conn.execute("SELECT has_table_privilege('siber_api', %s, %s)", (TABLO, islem)).fetchone()[0]
            for islem in ("SELECT", "INSERT", "UPDATE", "DELETE", "TRUNCATE", "REFERENCES", "TRIGGER")
        }
    # INSERT tablo düzeyinde YOK (False): yalnızca dört sütuna verilmiştir (aşağıdaki test).
    assert yetki == {"SELECT": True, "INSERT": False, "UPDATE": False, "DELETE": False,
                     "TRUNCATE": False, "REFERENCES": False, "TRIGGER": False}


def test_siber_api_sutun_duzeyi_yetkileri():
    with psycopg.connect(ADMIN_URL) as conn:
        def var_mi(sutun, islem):
            return conn.execute("SELECT has_column_privilege('siber_api', %s, %s, %s)",
                                (TABLO, sutun, islem)).fetchone()[0]
        for sutun in SUTUNLAR:
            assert var_mi(sutun, "SELECT") is True, sutun
            assert var_mi(sutun, "UPDATE") is False, sutun            # hiçbir sütun değiştirilemez
            assert var_mi(sutun, "REFERENCES") is False, sutun
            assert var_mi(sutun, "INSERT") is (sutun in INSERT_SUTUNLARI), sutun
        # Sequence yetkisi gerekmez (identity sütunu): hiçbir sequence yetkisi verilmemiş olmalı.
        sekanslar = conn.execute(
            "SELECT pg_get_serial_sequence('public.olay_hareketleri', 'id')").fetchone()[0]
        assert sekanslar is not None
        for islem in ("USAGE", "SELECT", "UPDATE"):
            assert conn.execute("SELECT has_sequence_privilege('siber_api', %s, %s)",
                                (sekanslar, islem)).fetchone()[0] is False


def test_siber_api_gercekte_guncelleyemez_silemez_bosaltamaz(olay_ve_analist):
    olay, analist = olay_ve_analist
    hareket_ekle(olay, analist, "not_eklendi", "ilk")
    for sorgu in (
        "UPDATE olay_hareketleri SET aciklama = 'degisti' WHERE olay_id = %s",
        "UPDATE olay_hareketleri SET islem_turu = 'kapatildi' WHERE olay_id = %s",
        "UPDATE olay_hareketleri SET olusturulma = now() WHERE olay_id = %s",
        "DELETE FROM olay_hareketleri WHERE olay_id = %s",
    ):
        with psycopg.connect(TEST_URL) as conn:
            with pytest.raises(psycopg.errors.InsufficientPrivilege):
                conn.execute(sorgu, (olay,))
    with psycopg.connect(TEST_URL) as conn:
        with pytest.raises(psycopg.errors.InsufficientPrivilege):
            conn.execute("TRUNCATE olay_hareketleri")
    assert hareketler(olay) == [("not_eklendi", "ilk", analist)]     # hiçbir şey değişmedi


def test_siber_api_id_ve_zaman_damgasini_kendisi_veremez(olay_ve_analist):
    """Geçmiş sahtelenemez: id ve olusturulma yalnızca veritabanı tarafından üretilir."""
    olay, analist = olay_ve_analist
    with psycopg.connect(TEST_URL) as conn:
        with pytest.raises(psycopg.errors.InsufficientPrivilege):
            conn.execute(
                "INSERT INTO olay_hareketleri (olay_id, kullanici_id, islem_turu, aciklama, olusturulma)"
                " VALUES (%s, %s, 'not_eklendi', 'x', '2001-01-01T00:00:00Z')", (olay, analist))
    with psycopg.connect(TEST_URL) as conn:
        with pytest.raises(psycopg.errors.InsufficientPrivilege):
            conn.execute(
                "INSERT INTO olay_hareketleri (id, olay_id, kullanici_id, islem_turu, aciklama)"
                " OVERRIDING SYSTEM VALUE VALUES (1, %s, %s, 'not_eklendi', 'x')", (olay, analist))
    assert hareketler(olay) == []


# ---------- indeksler ----------

def indeks_sutunlari():
    with psycopg.connect(ADMIN_URL) as conn:
        satirlar = conn.execute(
            """SELECT i.indexrelid::regclass::text,
                      array_agg(a.attname ORDER BY k.sira)
               FROM pg_index i
               CROSS JOIN LATERAL unnest(i.indkey::int2[]) WITH ORDINALITY AS k(attnum, sira)
               JOIN pg_attribute a ON a.attrelid = i.indrelid AND a.attnum = k.attnum
               WHERE i.indrelid = 'public.olay_hareketleri'::regclass
               GROUP BY i.indexrelid"""
        ).fetchall()
    return {ad: sutunlar for ad, sutunlar in satirlar}


def test_indeksler():
    indeksler = indeks_sutunlari()
    assert indeksler["olay_hareketleri_olay_zaman_idx"] == ["olay_id", "olusturulma", "id"]
    assert indeksler["olay_hareketleri_kullanici_id_idx"] == ["kullanici_id"]
    assert [ad for ad, s in indeksler.items() if s == ["id"]], "birincil anahtar indeksi yok"
    assert len(indeksler) == 3


@pytest.mark.parametrize("siralama", ["ORDER BY olusturulma, id", "ORDER BY olusturulma DESC, id DESC LIMIT 50"])
def test_olayin_gecmisi_indeksle_ve_siralama_adimi_olmadan_okunur(olay_ve_analist, siralama):
    """Bir olayın geçmişi (eskiden yeniye ya da yeniden eskiye): indeks sırayı zaten verir, ayrıca sıralama gerekmez."""
    olay, analist = olay_ve_analist
    for i in range(3):
        hareket_ekle(olay, analist, "not_eklendi", f"not {i}")
    with psycopg.connect(TEST_URL) as conn:
        conn.execute("SET LOCAL enable_seqscan = off")     # küçük tabloda planlayıcı tablo taramasına kaçmasın
        conn.execute("SET LOCAL enable_bitmapscan = off")
        plan = "\n".join(satir[0] for satir in conn.execute(
            f"EXPLAIN SELECT id, islem_turu, aciklama, olusturulma FROM olay_hareketleri"
            f" WHERE olay_id = %s {siralama}", (olay,)).fetchall())
    assert "olay_hareketleri_olay_zaman_idx" in plan, plan
    assert "Sort" not in plan, plan


# ---------- sonraki aşama için: durum güncellemesi + geçmiş kaydı AYNI işlemde ----------

def test_ayni_islemde_durum_ve_gecmis_birlikte_kalici_olur(olay_ve_analist):
    olay, analist = olay_ve_analist
    with psycopg.connect(TEST_URL) as conn:                # with bloğu hatasız biterse COMMIT
        kilitli = conn.execute(
            "SELECT durum FROM olaylar WHERE id = %s AND atanan_id = %s FOR UPDATE", (olay, analist)).fetchone()
        assert kilitli == ("atandi",)
        guncellenen = conn.execute(
            "UPDATE olaylar SET durum = 'inceleniyor' WHERE id = %s AND atanan_id = %s AND durum = 'atandi'",
            (olay, analist)).rowcount
        assert guncellenen == 1
        conn.execute(HAREKET_SORGUSU, (olay, analist, "incelemeye_baslandi", None))
    assert olay_durumu(olay) == ("inceleniyor", analist)
    assert hareketler(olay) == [("incelemeye_baslandi", None, analist)]


def test_gecmis_kaydi_basarisizsa_durum_degisikligi_geri_alinir(olay_ve_analist):
    olay, analist = olay_ve_analist
    with pytest.raises(psycopg.errors.CheckViolation):
        with psycopg.connect(TEST_URL) as conn:
            conn.execute("UPDATE olaylar SET durum = 'kapatildi' WHERE id = %s", (olay,))
            conn.execute(HAREKET_SORGUSU, (olay, analist, "kapatildi", None))   # kapatmada açıklama zorunlu
    assert olay_durumu(olay) == ("atandi", analist)        # UPDATE de geri alındı
    assert hareketler(olay) == []


def test_durum_guncellemesi_basarisizsa_gecmis_kaydi_kalmaz(olay_ve_analist):
    olay, analist = olay_ve_analist
    with pytest.raises(psycopg.errors.CheckViolation):
        with psycopg.connect(TEST_URL) as conn:
            conn.execute(HAREKET_SORGUSU, (olay, analist, "not_eklendi", "geçmiş satırı"))
            conn.execute("UPDATE olaylar SET durum = 'gecersiz_durum' WHERE id = %s", (olay,))
    assert olay_durumu(olay) == ("atandi", analist)
    assert hareketler(olay) == []


def baglan_kilit_sinirli(saniye=2):
    conn = psycopg.connect(TEST_URL)
    conn.execute(f"SET lock_timeout = '{int(saniye)}s'")
    return conn


def test_gecmis_kaydi_durum_guncellemesini_bekletmez(olay_ve_analist):
    """İşlem A geçmiş satırı ekledi (henüz COMMIT yok); işlem B aynı olayın durumunu güncelleyebilir."""
    olay, analist = olay_ve_analist
    a, b = baglan_kilit_sinirli(), baglan_kilit_sinirli()
    try:
        a.execute(HAREKET_SORGUSU, (olay, analist, "not_eklendi", "A'nın notu"))
        baslangic = time.monotonic()
        b.execute("UPDATE olaylar SET durum = 'inceleniyor' WHERE id = %s", (olay,))   # LockNotAvailable olmamalı
        assert time.monotonic() - baslangic < 1.5
        b.commit()
        a.commit()
    finally:
        a.close()
        b.close()
    assert olay_durumu(olay) == ("inceleniyor", analist)
    assert len(hareketler(olay)) == 1


def test_durum_guncellemesi_gecmis_kaydi_eklemeyi_bekletmez(olay_ve_analist):
    """İşlem A olayın durumunu güncelledi (henüz COMMIT yok); işlem B aynı olaya not ekleyebilir."""
    olay, analist = olay_ve_analist
    a, b = baglan_kilit_sinirli(), baglan_kilit_sinirli()
    try:
        a.execute("UPDATE olaylar SET durum = 'inceleniyor' WHERE id = %s", (olay,))
        baslangic = time.monotonic()
        b.execute(HAREKET_SORGUSU, (olay, analist, "not_eklendi", "B'nin notu"))        # LockNotAvailable olmamalı
        assert time.monotonic() - baslangic < 1.5
        b.commit()
        a.commit()
    finally:
        a.close()
        b.close()
    assert olay_durumu(olay) == ("inceleniyor", analist)
    assert hareketler(olay) == [("not_eklendi", "B'nin notu", analist)]
