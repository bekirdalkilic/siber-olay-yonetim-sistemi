"""Analistin olay inceleme işlemleri (src/api/inceleme.py): incelemeye başlama, not ekleme, kapatma.

Üç bölüm:
  1. Saf doğrulama fonksiyonları (veritabanı gerekmez).
  2. Sahte bağlantı/imleçle: sorguların sırası, parametreleri, hata yönetimi (veritabanı gerekmez).
  3. Gerçek SQL, atomiklik ve eşzamanlılık: sadece TEST_DATABASE_URL (siber_api) ve
     TEST_ADMIN_DATABASE_URL tanımlıysa çalışır. AYRI bir test veritabanında çalıştırılmalıdır
     (schema.sql, roles.sql, 001, 002 ve 003 uygulanmış, içinde "test-fw-01" cihazı olan).
     GERÇEK veritabanında ÇALIŞTIRMAYIN: siber_api satır silemediği için test olayları orada kalır.
     003 uygulanmamışsa Bölüm 3 "atlandı" olarak görünür.
"""
import hashlib
import os
import threading
import time
import uuid
from datetime import datetime, timezone

import psycopg
import pytest

import src.api.inceleme as inceleme
from src.api.atama import olay_ata
from src.api.inceleme import (
    ACIKLAMA_AZAMI,
    DURUM_GUNCELLEME_SORGUSU,
    HAREKET_SORGUSU,
    KILIT_SURESI_SORGUSU,
    KULLANICI_SORGUSU,
    KURALLAR,
    OLAY_KILIDI_SORGUSU,
    OlayIslemHatasi,
    aciklama_temizle,
    incelemeye_basla,
    islemi_uygula,
    not_ekle,
    olayi_kapat,
)

ADRES = "postgresql://kullanici:cok-gizli-sifre@localhost/test"
ZAMAN = datetime(2026, 12, 6, 12, 0, 0, tzinfo=timezone.utc)


# ======================================================================
# Bölüm 1: saf fonksiyonlar
# ======================================================================

def test_aciklama_azami_2000():
    assert ACIKLAMA_AZAMI == 2000


def test_kurallar_tablosu():
    """(gerekli mevcut durum, yeni durum, açıklama zorunlu mu). Notta durum DEĞİŞMEZ (yeni durum None)."""
    assert KURALLAR == {
        "incelemeye_baslandi": ("atandi", "inceleniyor", False),
        "not_eklendi": ("inceleniyor", None, True),
        "kapatildi": ("inceleniyor", "kapatildi", True),
    }


@pytest.mark.parametrize("girdi, beklenen", [
    ("merhaba", "merhaba"),
    ("  kenar boşlukları atılır \n", "kenar boşlukları atılır"),
    ("a" * 2000, "a" * 2000),                         # tam sınır
    ("a" * 2000 + "\n\n", "a" * 2000),                # sınır, kırpıldıktan SONRA ölçülür
    ("ş" * 2000, "ş" * 2000),                         # karakter sayılır (bayt değil)
    ("👍" * 2000, "👍" * 2000),                         # emoji de 1 karakter
    ("birinci satır\nikinci satır", "birinci satır\nikinci satır"),
    ("sütun\tsütun", "sütun\tsütun"),
    ("x", "x"),
])
def test_aciklama_gecerli(girdi, beklenen):
    assert aciklama_temizle(girdi, zorunlu=True) == beklenen
    assert aciklama_temizle(girdi, zorunlu=False) == beklenen


GECERSIZ = [
    "a" * 2001, "ş" * 2001, "👍" * 2001, "a" * 5000,
    "​",                    # yalnızca görünmez karakter (sıfır genişlikli boşluk)
    "​​ ​",
    "x\x00y",                    # NUL karakteri PostgreSQL metninde olamaz
    "x\x1b[31mkırmızı",          # kaçış (ANSI) karakteri
    "x\x7fy", "x\x85y",          # DEL ve C1 denetim karakteri
    "\ud800",                    # çift olmayan vekil karakter: UTF-8'e çevrilemez
    "normal metin \ud800 devamı", # görünür metin içinde vekil: yalnızca UTF-8 denetimi yakalar
    "a\udfff",
    123, 1.5, True, b"bayt", ["a"], {"a": 1}, object(),
]


@pytest.mark.parametrize("girdi", GECERSIZ)
@pytest.mark.parametrize("zorunlu", [True, False])
def test_aciklama_gecersiz(girdi, zorunlu):
    with pytest.raises(OlayIslemHatasi) as hata:
        aciklama_temizle(girdi, zorunlu)
    assert hata.value.kod == "gecersiz_aciklama"


@pytest.mark.parametrize("bos", [None, "", " ", "   ", "\n", "\t", " \r\n\t ", " ", " "])
def test_bos_aciklama_zorunluysa_reddedilir_degilse_yok_sayilir(bos):
    with pytest.raises(OlayIslemHatasi) as hata:
        aciklama_temizle(bos, zorunlu=True)
    assert hata.value.kod == "gecersiz_aciklama"
    assert aciklama_temizle(bos, zorunlu=False) is None      # isteğe bağlı: boş = açıklama yok (NULL)


def test_hata_mesaji_degeri_icermez():
    with pytest.raises(OlayIslemHatasi) as hata:
        aciklama_temizle("gizli-bilgi" * 300, True)
    assert "gizli-bilgi" not in str(hata.value) and "gizli-bilgi" not in hata.value.mesaj
    assert str(hata.value) == hata.value.mesaj


# ======================================================================
# Bölüm 2: sahte imleç ve sahte bağlantı
# ======================================================================

class SahteImlec:
    """Çalıştırılan sorguları SIRAYLA kaydeder; fetchone için hazır cevapları sırayla verir."""

    def __init__(self, cevaplar, rowcount=1):
        self.cevaplar = list(cevaplar)
        self.rowcount = rowcount
        self.cagrilar = []

    def execute(self, sorgu, parametreler=None):
        self.cagrilar.append((sorgu, parametreler))

    def fetchone(self):
        return self.cevaplar.pop(0)

    def sorgular(self):
        return [sorgu for sorgu, _ in self.cagrilar]


def basarili_imlec(durum, **ek):
    # SET LOCAL (cevap yok) -> kullanıcı -> olay kilidi -> [UPDATE] -> INSERT ... RETURNING
    return SahteImlec([(0, True), (durum,), (77, ZAMAN)], **ek)


def test_incelemeye_basla_sorgu_sirasi_ve_parametreleri():
    cur = basarili_imlec("atandi")
    sonuc = islemi_uygula(cur, "incelemeye_baslandi", 5, 9, "  ilk bakış ")
    assert cur.cagrilar == [
        (KILIT_SURESI_SORGUSU, None),
        (KULLANICI_SORGUSU, (9,)),
        (OLAY_KILIDI_SORGUSU, (5, 9)),
        (DURUM_GUNCELLEME_SORGUSU, ("inceleniyor", 5, 9, "atandi")),
        (HAREKET_SORGUSU, (5, 9, "incelemeye_baslandi", "ilk bakış")),
    ]
    assert sonuc == {"hareket_id": 77, "olay_id": 5, "islem_turu": "incelemeye_baslandi",
                     "durum": "inceleniyor", "olusturulma": ZAMAN}


def test_kapat_durumu_ayni_islemde_guncelleyip_gecmise_yazar():
    cur = basarili_imlec("inceleniyor")
    sonuc = islemi_uygula(cur, "kapatildi", 5, 9, "Yanlış alarm.")
    assert cur.cagrilar[3:] == [
        (DURUM_GUNCELLEME_SORGUSU, ("kapatildi", 5, 9, "inceleniyor")),
        (HAREKET_SORGUSU, (5, 9, "kapatildi", "Yanlış alarm.")),
    ]
    assert sonuc["durum"] == "kapatildi"


def test_not_ekle_durumu_guncellemez_ama_olayi_kilitler():
    cur = basarili_imlec("inceleniyor")
    sonuc = islemi_uygula(cur, "not_eklendi", 5, 9, "Kaynak IP tanıdık.")
    assert cur.sorgular() == [KILIT_SURESI_SORGUSU, KULLANICI_SORGUSU, OLAY_KILIDI_SORGUSU, HAREKET_SORGUSU]
    assert cur.cagrilar[-1][1] == (5, 9, "not_eklendi", "Kaynak IP tanıdık.")
    assert sonuc["durum"] == "inceleniyor"


def test_incelemeye_basla_aciklamasiz_none_gonderir():
    cur = basarili_imlec("atandi")
    islemi_uygula(cur, "incelemeye_baslandi", 5, 9, "   ")
    assert cur.cagrilar[-1][1] == (5, 9, "incelemeye_baslandi", None)


def test_sorgularda_deger_gomulu_degil_hepsi_parametre():
    cur = basarili_imlec("inceleniyor")
    islemi_uygula(cur, "kapatildi", 424242, 313131, "gizli-aciklama'; DROP TABLE olaylar; --")
    for sorgu, _ in cur.cagrilar:
        for deger in ("424242", "313131", "gizli-aciklama", "DROP"):
            assert deger not in sorgu
    assert "FOR UPDATE" in OLAY_KILIDI_SORGUSU                       # satır kilidi
    assert "atanan_id = %s" in OLAY_KILIDI_SORGUSU                   # yalnızca kendi olayı
    assert "durum = %s" in DURUM_GUNCELLEME_SORGUSU                  # eski durum koşulu
    assert "atanan_id = %s" in DURUM_GUNCELLEME_SORGUSU
    assert "RETURNING" in HAREKET_SORGUSU


def yazma_var_mi(cur):
    return any(s in (DURUM_GUNCELLEME_SORGUSU, HAREKET_SORGUSU) for s in cur.sorgular())


@pytest.mark.parametrize("kullanici_satiri", [None, (1, True), (0, False), (2, False)])
def test_yetkisiz_kullanici_reddedilir_olay_kilitlenmez(kullanici_satiri):
    """Kullanıcı yok, yönetici (yetki 1) ya da pasif: olay satırına hiç dokunulmaz."""
    cur = SahteImlec([kullanici_satiri])
    with pytest.raises(OlayIslemHatasi) as hata:
        islemi_uygula(cur, "kapatildi", 5, 9, "x")
    assert hata.value.kod == "yetkisiz"
    assert cur.sorgular() == [KILIT_SURESI_SORGUSU, KULLANICI_SORGUSU]


def test_olay_yok_ya_da_baskasinin_ayni_hata():
    cur = SahteImlec([(0, True), None])           # kilit sorgusu satır döndürmedi
    with pytest.raises(OlayIslemHatasi) as hata:
        islemi_uygula(cur, "not_eklendi", 5, 9, "x")
    assert hata.value.kod == "olay_bulunamadi"
    assert not yazma_var_mi(cur)


@pytest.mark.parametrize("islem_turu, mevcut_durum", [
    ("incelemeye_baslandi", "inceleniyor"), ("incelemeye_baslandi", "kapatildi"), ("incelemeye_baslandi", "beklemede"),
    ("not_eklendi", "atandi"), ("not_eklendi", "kapatildi"), ("not_eklendi", "beklemede"),
    ("kapatildi", "atandi"), ("kapatildi", "kapatildi"), ("kapatildi", "beklemede"),
])
def test_yanlis_durum_reddedilir_hicbir_sey_yazilmaz(islem_turu, mevcut_durum):
    cur = SahteImlec([(0, True), (mevcut_durum,)])
    with pytest.raises(OlayIslemHatasi) as hata:
        islemi_uygula(cur, islem_turu, 5, 9, "açıklama")
    assert hata.value.kod == "gecersiz_durum"
    assert not yazma_var_mi(cur)


@pytest.mark.parametrize("islem_turu", ["not_eklendi", "kapatildi"])
@pytest.mark.parametrize("aciklama", [None, "", "  ", "a" * 2001, "x\x00"])
def test_gecersiz_aciklamada_veritabanina_hic_sorgu_gitmez(islem_turu, aciklama):
    cur = SahteImlec([])
    with pytest.raises(OlayIslemHatasi) as hata:
        islemi_uygula(cur, islem_turu, 5, 9, aciklama)
    assert hata.value.kod == "gecersiz_aciklama"
    assert cur.cagrilar == []


@pytest.mark.parametrize("olay_id", [0, -1, 2**63])
def test_aralik_disi_olay_id_sorgusuz_olay_bulunamadi(olay_id):
    cur = SahteImlec([])
    with pytest.raises(OlayIslemHatasi) as hata:
        islemi_uygula(cur, "incelemeye_baslandi", olay_id, 9, None)
    assert hata.value.kod == "olay_bulunamadi" and cur.cagrilar == []


@pytest.mark.parametrize("kullanici_id", [0, -1, 2**63])
def test_aralik_disi_kullanici_id_sorgusuz_yetkisiz(kullanici_id):
    cur = SahteImlec([])
    with pytest.raises(OlayIslemHatasi) as hata:
        islemi_uygula(cur, "incelemeye_baslandi", 5, kullanici_id, None)
    assert hata.value.kod == "yetkisiz" and cur.cagrilar == []


@pytest.mark.parametrize("gecersiz", [None, "5", 5.0, True, [5]])
def test_kimlik_tam_sayi_degilse_valueerror(gecersiz):
    for olay, kullanici in ((gecersiz, 9), (5, gecersiz)):
        cur = SahteImlec([])
        with pytest.raises(ValueError):
            islemi_uygula(cur, "incelemeye_baslandi", olay, kullanici, None)
        assert cur.cagrilar == []


def test_bilinmeyen_islem_turu_valueerror():
    for ad in ("silindi", "atandi", "", None, "KAPATILDI"):
        with pytest.raises(ValueError):
            islemi_uygula(SahteImlec([]), ad, 5, 9, "x")


def test_durum_guncellemesi_satir_etkilemezse_hata_ve_gecmis_yazilmaz():
    """Kilit sonrası bu olmamalı; olursa (savunma) işlem hata verir, geçmiş satırı yazılmaz."""
    cur = SahteImlec([(0, True), ("atandi",)], rowcount=0)
    with pytest.raises(OlayIslemHatasi) as hata:
        islemi_uygula(cur, "incelemeye_baslandi", 5, 9, None)
    assert hata.value.kod == "gecersiz_durum"
    assert HAREKET_SORGUSU not in cur.sorgular()


class SahteBaglanti:
    """psycopg.connect(...) yerine geçer; commit/rollback kararını (with bloğunun çıkışı) kaydeder."""

    def __init__(self, imlec, olaylar):
        self.imlec = imlec
        self.olaylar = olaylar

    def __enter__(self):
        return self

    def __exit__(self, tur, hata, iz):
        self.olaylar.append("rollback" if tur else "commit")
        return False

    def cursor(self):
        return self.imlec


class SahteImlecKapsayici(SahteImlec):
    def __enter__(self):
        return self

    def __exit__(self, *hata):
        return False


@pytest.fixture
def baglanti_kaydi(monkeypatch):
    kayit = type("Kayit", (), {})()
    kayit.olaylar = []
    kayit.adresler = []
    kayit.imlec = None

    def baglan(adres, **ayarlar):
        kayit.adresler.append((adres, ayarlar))
        return SahteBaglanti(kayit.imlec, kayit.olaylar)

    monkeypatch.setattr(inceleme.psycopg, "connect", baglan)
    return kayit


@pytest.mark.parametrize("islev, argumanlar, durum, yeni_durum", [
    (incelemeye_basla, (5, 9), "atandi", "inceleniyor"),
    (not_ekle, (5, 9, "bir not"), "inceleniyor", "inceleniyor"),
    (olayi_kapat, (5, 9, "bitti"), "inceleniyor", "kapatildi"),
])
def test_sarmalayici_baglanti_acar_ve_basarida_commit_eder(baglanti_kaydi, islev, argumanlar, durum, yeni_durum):
    baglanti_kaydi.imlec = SahteImlecKapsayici([(0, True), (durum,), (77, ZAMAN)])
    sonuc = islev(ADRES, *argumanlar)
    assert sonuc["durum"] == yeni_durum and sonuc["hareket_id"] == 77
    assert baglanti_kaydi.adresler == [(ADRES, {"connect_timeout": 5})]
    assert baglanti_kaydi.olaylar == ["commit"]


def test_sarmalayici_is_kurali_hatasinda_rollback(baglanti_kaydi):
    baglanti_kaydi.imlec = SahteImlecKapsayici([(0, True), ("kapatildi",)])
    with pytest.raises(OlayIslemHatasi) as hata:
        olayi_kapat(ADRES, 5, 9, "tekrar")
    assert hata.value.kod == "gecersiz_durum"
    assert baglanti_kaydi.olaylar == ["rollback"]


@pytest.mark.parametrize("hata_sinifi", [psycopg.OperationalError, psycopg.errors.DeadlockDetected,
                                          psycopg.errors.LockNotAvailable, psycopg.errors.UndefinedTable])
def test_sarmalayici_veritabani_hatasini_yutmaz_ve_rollback_yapar(baglanti_kaydi, hata_sinifi):
    class Patlayan(SahteImlecKapsayici):
        def execute(self, sorgu, parametreler=None):
            raise hata_sinifi("connection failed " + ADRES)

    baglanti_kaydi.imlec = Patlayan([])
    with pytest.raises(psycopg.Error) as hata:
        incelemeye_basla(ADRES, 5, 9)
    assert type(hata.value) is hata_sinifi            # çağıran (route) 503'e çevirebilsin diye aynen yukarı çıkar
    assert baglanti_kaydi.olaylar == ["rollback"]


def test_gecersiz_girdide_baglanti_hic_acilmaz(baglanti_kaydi):
    with pytest.raises(OlayIslemHatasi):
        not_ekle(ADRES, 5, 9, "   ")
    with pytest.raises(ValueError):
        olayi_kapat(ADRES, "5", 9, "x")
    assert baglanti_kaydi.adresler == []


def test_modul_gizli_bilgi_yazdirmaz_ve_loglamaz():
    kaynak = open(inceleme.__file__, encoding="utf-8").read()
    assert "print(" not in kaynak and "logging" not in kaynak and "logger" not in kaynak


# ======================================================================
# Bölüm 3: gerçek SQL, atomiklik ve eşzamanlılık (yalnızca izole test veritabanı)
# ======================================================================

TEST_URL = os.environ.get("TEST_DATABASE_URL")
ADMIN_URL = os.environ.get("TEST_ADMIN_DATABASE_URL")
veritabani_gerekli = pytest.mark.skipif(
    not (TEST_URL and ADMIN_URL),
    reason="TEST_DATABASE_URL ve TEST_ADMIN_DATABASE_URL tanımlı değil (gerçek SQL testleri atlandı)",
)
TEST_CIHAZ = "test-fw-01"
ON_EK = "test_inceleme_"
SAHTE_HASH = "$argon2id$v=19$m=1024,t=1,p=1$c2FodGVfdHV6$c2FodGVfaGFzaF9kZWdlcmk"


@pytest.fixture
def gercek_db():
    """Gerçek SQL testleri için ön koşul: 003 uygulanmamışsa testler atlanır."""
    with psycopg.connect(ADMIN_URL) as conn:
        var = conn.execute("SELECT to_regclass('public.olay_hareketleri')").fetchone()[0]
    if var is None:
        pytest.skip("olay_hareketleri tablosu yok: 003_olay_hareketleri.sql bu test veritabanına uygulanmamış")


@pytest.fixture
def kullanici_uret(gercek_db):
    """Test kullanıcıları üretir; bitince geçmiş satırlarını siler ve hesapları pasifleştirir."""
    olusturulan = []

    def uret(yetki=0, aktif=True, uzmanliklar=()):
        ad = ON_EK + uuid.uuid4().hex[:12]
        with psycopg.connect(ADMIN_URL) as conn:
            kimlik = conn.execute(
                "INSERT INTO kullanicilar (kullanici_adi, parola_hash, yetki, aktif_mi)"
                " VALUES (%s, %s, %s, %s) RETURNING id", (ad, SAHTE_HASH, yetki, aktif)
            ).fetchone()[0]
            for tur in uzmanliklar:
                conn.execute("INSERT INTO analist_uzmanliklari (kullanici_id, olay_turu) VALUES (%s, %s)", (kimlik, tur))
        olusturulan.append(kimlik)
        return kimlik

    yield uret

    with psycopg.connect(ADMIN_URL) as conn:
        conn.execute("DELETE FROM public.olay_hareketleri WHERE kullanici_id = ANY(%s)", (olusturulan,))
        conn.execute("UPDATE kullanicilar SET aktif_mi = FALSE WHERE id = ANY(%s)", (olusturulan,))


def olay_olustur(olay_turu="ssh_brute_force"):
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


def olay_hazirla(analist, durum="atandi"):
    """Verilen durumda, verilen analiste atanmış yeni bir olay döndürür (test hazırlığı)."""
    olay = olay_olustur()
    if durum != "beklemede":
        with psycopg.connect(TEST_URL) as conn:
            conn.execute("UPDATE olaylar SET atanan_id = %s, durum = %s WHERE id = %s", (analist, durum, olay))
    return olay


def durum_ve_atanan(olay):
    with psycopg.connect(TEST_URL) as conn:
        return conn.execute("SELECT durum, atanan_id FROM olaylar WHERE id = %s", (olay,)).fetchone()


def gecmis(olay):
    with psycopg.connect(TEST_URL) as conn:
        return conn.execute(
            "SELECT islem_turu, aciklama, kullanici_id FROM olay_hareketleri WHERE olay_id = %s ORDER BY id",
            (olay,)).fetchall()


def gecmis_tutarli_mi(olay):
    """Geçmişin sırası kurallara uyar mı ve son durumla uyuşuyor mu? (Yalnızca 'atandi' durumundan başlayıp
    tüm akışı bu modülün işlevleriyle geçen olaylar için.)
    Sıra: incelemeye_baslandi, sonra not_eklendi'ler, sonra kapatildi; kapatildi en fazla bir kez ve en sonda."""
    turler = [satir[0] for satir in gecmis(olay)]
    durum, _ = durum_ve_atanan(olay)
    if durum == "atandi":
        return turler == []
    if durum == "inceleniyor":
        return turler[:1] == ["incelemeye_baslandi"] and set(turler[1:]) <= {"not_eklendi"}
    if durum == "kapatildi":
        return (turler[:1] == ["incelemeye_baslandi"] and turler[-1] == "kapatildi"
                and set(turler[1:-1]) <= {"not_eklendi"})
    return False


ISLEMLER = {
    "incelemeye_baslandi": lambda url, olay, kullanici, aciklama="ilk bakış": incelemeye_basla(url, olay, kullanici, aciklama),
    "not_eklendi": lambda url, olay, kullanici, aciklama="bir not": not_ekle(url, olay, kullanici, aciklama),
    "kapatildi": lambda url, olay, kullanici, aciklama="kapatma nedeni": olayi_kapat(url, olay, kullanici, aciklama),
}
GEREKLI_DURUM = {"incelemeye_baslandi": "atandi", "not_eklendi": "inceleniyor", "kapatildi": "inceleniyor"}


# ---------- mutlu yol ----------

@veritabani_gerekli
def test_tam_akis_atandi_inceleniyor_notlar_kapatildi(kullanici_uret):
    analist = kullanici_uret()
    olay = olay_hazirla(analist)

    sonuc1 = incelemeye_basla(TEST_URL, olay, analist, "  Kayıtlar açıldı.  ")
    assert (sonuc1["durum"], sonuc1["islem_turu"], sonuc1["olay_id"]) == ("inceleniyor", "incelemeye_baslandi", olay)
    assert durum_ve_atanan(olay) == ("inceleniyor", analist)

    sonuc2 = not_ekle(TEST_URL, olay, analist, "Kaynak IP daha önce de görüldü.")
    sonuc3 = not_ekle(TEST_URL, olay, analist, "Aynı subnet'ten üç IP daha var.")
    assert sonuc2["durum"] == sonuc3["durum"] == "inceleniyor"
    assert durum_ve_atanan(olay) == ("inceleniyor", analist)

    sonuc4 = olayi_kapat(TEST_URL, olay, analist, "Planlı güvenlik taraması; kapatıldı.")
    assert sonuc4["durum"] == "kapatildi"
    assert durum_ve_atanan(olay) == ("kapatildi", analist)       # atanan_id korunur

    assert gecmis(olay) == [
        ("incelemeye_baslandi", "Kayıtlar açıldı.", analist),     # kenar boşlukları atıldı
        ("not_eklendi", "Kaynak IP daha önce de görüldü.", analist),
        ("not_eklendi", "Aynı subnet'ten üç IP daha var.", analist),
        ("kapatildi", "Planlı güvenlik taraması; kapatıldı.", analist),
    ]
    idler = [s["hareket_id"] for s in (sonuc1, sonuc2, sonuc3, sonuc4)]
    zamanlar = [s["olusturulma"] for s in (sonuc1, sonuc2, sonuc3, sonuc4)]
    assert idler == sorted(idler) and len(set(idler)) == 4
    assert zamanlar == sorted(zamanlar) and all(z.tzinfo is not None for z in zamanlar)
    assert gecmis_tutarli_mi(olay)


@veritabani_gerekli
def test_incelemeye_basla_aciklama_istege_bagli(kullanici_uret):
    analist = kullanici_uret()
    olay_a, olay_b, olay_c = (olay_hazirla(analist) for _ in range(3))
    incelemeye_basla(TEST_URL, olay_a, analist)                  # None
    incelemeye_basla(TEST_URL, olay_b, analist, "")              # boş metin = açıklama yok
    incelemeye_basla(TEST_URL, olay_c, analist, "   \n ")
    for olay in (olay_a, olay_b, olay_c):
        assert gecmis(olay) == [("incelemeye_baslandi", None, analist)]


@veritabani_gerekli
def test_not_ayni_not_tekrar_eklenebilir_her_biri_yeni_satir(kullanici_uret):
    """Bilinçli karar: not_eklendi durum değiştirmez; aynı metin iki kez eklenirse iki satır olur
    (çift gönderim koruması route/form aşamasında yapılır)."""
    analist = kullanici_uret()
    olay = olay_hazirla(analist, "inceleniyor")
    not_ekle(TEST_URL, olay, analist, "aynı not")
    not_ekle(TEST_URL, olay, analist, "aynı not")
    assert [s[1] for s in gecmis(olay)] == ["aynı not", "aynı not"]


# ---------- yetki kuralları ----------

@veritabani_gerekli
@pytest.mark.parametrize("islem", list(KURALLAR))
def test_baska_analistin_olayi_reddedilir_ve_degismez(kullanici_uret, islem):
    sahip, yabanci = kullanici_uret(), kullanici_uret()
    olay = olay_hazirla(sahip, GEREKLI_DURUM[islem])
    with pytest.raises(OlayIslemHatasi) as hata:
        ISLEMLER[islem](TEST_URL, olay, yabanci)
    assert hata.value.kod == "olay_bulunamadi"                   # "yok" ile aynı: varlığı sızmaz
    assert durum_ve_atanan(olay) == (GEREKLI_DURUM[islem], sahip)
    assert gecmis(olay) == []


@veritabani_gerekli
@pytest.mark.parametrize("islem", list(KURALLAR))
def test_atanmamis_ve_olmayan_olay_olay_bulunamadi(kullanici_uret, islem):
    analist = kullanici_uret()
    bekleyen = olay_hazirla(analist, "beklemede")
    for olay in (bekleyen, 10**15, 2**63 - 1):
        with pytest.raises(OlayIslemHatasi) as hata:
            ISLEMLER[islem](TEST_URL, olay, analist)
        assert hata.value.kod == "olay_bulunamadi"
    assert durum_ve_atanan(bekleyen) == ("beklemede", None) and gecmis(bekleyen) == []


@veritabani_gerekli
@pytest.mark.parametrize("islem", list(KURALLAR))
def test_yonetici_pasif_ya_da_olmayan_kullanici_yetkisiz(kullanici_uret, islem):
    """Olay doğrudan SQL ile bu kullanıcılara atanmış olsa bile işlem yapamazlar."""
    yonetici = kullanici_uret(yetki=1)
    pasif = kullanici_uret(aktif=False)
    for kimlik in (yonetici, pasif):
        olay = olay_hazirla(kimlik, GEREKLI_DURUM[islem])
        with pytest.raises(OlayIslemHatasi) as hata:
            ISLEMLER[islem](TEST_URL, olay, kimlik)
        assert hata.value.kod == "yetkisiz"
        assert durum_ve_atanan(olay) == (GEREKLI_DURUM[islem], kimlik) and gecmis(olay) == []
    analist = kullanici_uret()
    olay = olay_hazirla(analist, GEREKLI_DURUM[islem])
    with pytest.raises(OlayIslemHatasi) as hata:
        ISLEMLER[islem](TEST_URL, olay, 10**15)
    assert hata.value.kod == "yetkisiz"


@veritabani_gerekli
def test_islem_sirasinda_pasiflestirilen_analist_sonraki_islemi_yapamaz(kullanici_uret):
    analist = kullanici_uret()
    olay = olay_hazirla(analist)
    incelemeye_basla(TEST_URL, olay, analist)
    with psycopg.connect(ADMIN_URL) as conn:
        conn.execute("UPDATE kullanicilar SET aktif_mi = FALSE WHERE id = %s", (analist,))
    with pytest.raises(OlayIslemHatasi) as hata:
        not_ekle(TEST_URL, olay, analist, "geç kaldı")
    assert hata.value.kod == "yetkisiz"
    assert len(gecmis(olay)) == 1


# ---------- durum kuralları ----------

@veritabani_gerekli
@pytest.mark.parametrize("islem", list(KURALLAR))
@pytest.mark.parametrize("durum", ["atandi", "inceleniyor", "kapatildi"])
def test_durum_matrisi(kullanici_uret, islem, durum):
    """Her işlem yalnızca kendi izin verdiği durumda çalışır; diğer durumlarda reddedilir ve hiçbir şey değişmez."""
    analist = kullanici_uret()
    olay = olay_hazirla(analist, durum)
    if durum == GEREKLI_DURUM[islem]:
        sonuc = ISLEMLER[islem](TEST_URL, olay, analist)
        assert sonuc["islem_turu"] == islem and len(gecmis(olay)) == 1
    else:
        with pytest.raises(OlayIslemHatasi) as hata:
            ISLEMLER[islem](TEST_URL, olay, analist)
        assert hata.value.kod == "gecersiz_durum"
        assert durum_ve_atanan(olay) == (durum, analist) and gecmis(olay) == []


@veritabani_gerekli
def test_tekrarlanan_islemler_reddedilir(kullanici_uret):
    analist = kullanici_uret()
    olay = olay_hazirla(analist)
    incelemeye_basla(TEST_URL, olay, analist)
    with pytest.raises(OlayIslemHatasi) as hata:
        incelemeye_basla(TEST_URL, olay, analist)               # ikinci başlatma
    assert hata.value.kod == "gecersiz_durum"
    olayi_kapat(TEST_URL, olay, analist, "bitti")
    with pytest.raises(OlayIslemHatasi) as hata:
        olayi_kapat(TEST_URL, olay, analist, "bitti")           # ikinci kapatma
    assert hata.value.kod == "gecersiz_durum"
    assert [s[0] for s in gecmis(olay)] == ["incelemeye_baslandi", "kapatildi"]
    assert gecmis_tutarli_mi(olay)


@veritabani_gerekli
def test_kapanan_olay_yeniden_duzenlenemez_ve_yeniden_atanamaz(kullanici_uret):
    analist = kullanici_uret()
    olay = olay_hazirla(analist, "inceleniyor")
    olayi_kapat(TEST_URL, olay, analist, "kapatıldı")
    onceki = gecmis(olay)
    for islem in KURALLAR:
        with pytest.raises(OlayIslemHatasi) as hata:
            ISLEMLER[islem](TEST_URL, olay, analist)
        assert hata.value.kod == "gecersiz_durum"
    assert olay_ata(TEST_URL, olay) is None                      # otomatik atama da dokunmaz
    assert durum_ve_atanan(olay) == ("kapatildi", analist) and gecmis(olay) == onceki


# ---------- açıklama doğrulaması ----------

@veritabani_gerekli
@pytest.mark.parametrize("islem", ["not_eklendi", "kapatildi"])
@pytest.mark.parametrize("aciklama", [None, "", "   ", "\n\t", "​", "a" * 2001, "ş" * 2001, "x\x00y", 5])
def test_gecersiz_aciklama_reddedilir_ve_hicbir_sey_degismez(kullanici_uret, islem, aciklama):
    analist = kullanici_uret()
    olay = olay_hazirla(analist, "inceleniyor")
    with pytest.raises(OlayIslemHatasi) as hata:
        ISLEMLER[islem](TEST_URL, olay, analist, aciklama)
    assert hata.value.kod == "gecersiz_aciklama"
    assert durum_ve_atanan(olay) == ("inceleniyor", analist) and gecmis(olay) == []


@veritabani_gerekli
def test_incelemeye_basla_cok_uzun_aciklama_reddedilir(kullanici_uret):
    analist = kullanici_uret()
    olay = olay_hazirla(analist)
    with pytest.raises(OlayIslemHatasi) as hata:
        incelemeye_basla(TEST_URL, olay, analist, "a" * 2001)
    assert hata.value.kod == "gecersiz_aciklama"
    assert durum_ve_atanan(olay) == ("atandi", analist) and gecmis(olay) == []


@veritabani_gerekli
@pytest.mark.parametrize("islem", ["not_eklendi", "kapatildi"])
def test_tam_2000_karakterlik_aciklama_kabul_edilir(kullanici_uret, islem):
    analist = kullanici_uret()
    olay = olay_hazirla(analist, "inceleniyor")
    ISLEMLER[islem](TEST_URL, olay, analist, "ş" * 2000)
    assert gecmis(olay) == [(islem, "ş" * 2000, analist)]


# ---------- atomiklik: durum güncellemesi ve geçmiş kaydı ya birlikte ya hiç ----------

@veritabani_gerekli
@pytest.mark.parametrize("islem", ["incelemeye_baslandi", "kapatildi"])
def test_gecmis_kaydi_basarisizsa_durum_degisikligi_geri_alinir(kullanici_uret, monkeypatch, islem):
    analist = kullanici_uret()
    olay = olay_hazirla(analist, GEREKLI_DURUM[islem])
    # Geçmiş INSERT'ünü bilerek bozar: islem_turu geçersiz bir değere dönüşür -> CHECK ihlali (UPDATE'ten SONRA).
    monkeypatch.setattr(inceleme, "HAREKET_SORGUSU",
                        "INSERT INTO olay_hareketleri (olay_id, kullanici_id, islem_turu, aciklama)"
                        " VALUES (%s, %s, 'gecersiz_' || %s, %s) RETURNING id, olusturulma")
    with pytest.raises(psycopg.errors.CheckViolation):
        ISLEMLER[islem](TEST_URL, olay, analist)
    assert durum_ve_atanan(olay) == (GEREKLI_DURUM[islem], analist)      # UPDATE de geri alındı
    assert gecmis(olay) == []
    monkeypatch.undo()
    ISLEMLER[islem](TEST_URL, olay, analist)                              # kilit kalmadı: işlem sonra yapılabilir
    assert len(gecmis(olay)) == 1


@veritabani_gerekli
def test_durum_guncellemesi_basarisizsa_gecmis_kaydi_yazilmaz(kullanici_uret, monkeypatch):
    analist = kullanici_uret()
    olay = olay_hazirla(analist)
    monkeypatch.setattr(inceleme, "DURUM_GUNCELLEME_SORGUSU",
                        "UPDATE olaylar SET durum = %s || '_x' WHERE id = %s AND atanan_id = %s AND durum = %s")
    with pytest.raises(psycopg.errors.CheckViolation):
        incelemeye_basla(TEST_URL, olay, analist)
    assert durum_ve_atanan(olay) == ("atandi", analist) and gecmis(olay) == []


@veritabani_gerekli
def test_not_eklerken_gecmis_hatasi_olayi_degistirmez(kullanici_uret, monkeypatch):
    analist = kullanici_uret()
    olay = olay_hazirla(analist, "inceleniyor")
    monkeypatch.setattr(inceleme, "HAREKET_SORGUSU",
                        "INSERT INTO olay_hareketleri (olay_id, kullanici_id, islem_turu, aciklama)"
                        " VALUES (%s, %s, 'gecersiz_' || %s, %s) RETURNING id, olusturulma")
    with pytest.raises(psycopg.errors.CheckViolation):
        not_ekle(TEST_URL, olay, analist, "not")
    assert durum_ve_atanan(olay) == ("inceleniyor", analist) and gecmis(olay) == []


# ---------- eşzamanlılık ----------

def arka_planda(islev, *argumanlar):
    """İşlevi ayrı iş parçacığında çalıştırır; (iş parçacığı, sonuç sözlüğü) döner."""
    sonuc = {}

    def hedef():
        try:
            sonuc["deger"] = islev(*argumanlar)
        except BaseException as hata:         # noqa: BLE001 (testte her hatayı yakalayıp sonra denetliyoruz)
            sonuc["hata"] = hata

    parca = threading.Thread(target=hedef)
    parca.start()
    return parca, sonuc


@veritabani_gerekli
@pytest.mark.parametrize("ilk, ikinci, beklenen", [
    ("incelemeye_baslandi", "incelemeye_baslandi", "gecersiz_durum"),      # çift başlatma
    ("kapatildi", "kapatildi", "gecersiz_durum"),                          # çift kapatma
    ("kapatildi", "not_eklendi", "gecersiz_durum"),                        # kapanıştan sonra not
    ("not_eklendi", "kapatildi", None),                                    # not sonra kapatma: ikisi de geçerli
])
def test_ikinci_islem_ilkinin_bitmesini_bekler_ve_guncel_durumu_gorur(kullanici_uret, ilk, ikinci, beklenen):
    """İşlem A satırı kilitlemiş ve COMMIT etmemiş. İşlem B bekler; A bitince B GÜNCEL durumu görür."""
    analist = kullanici_uret()
    olay = olay_hazirla(analist, GEREKLI_DURUM[ilk])
    a = psycopg.connect(TEST_URL)
    try:
        with a.cursor() as cur:
            islemi_uygula(cur, ilk, olay, analist, "ilk işlem")
        parca, sonuc = arka_planda(ISLEMLER[ikinci], TEST_URL, olay, analist)
        parca.join(0.7)
        assert parca.is_alive(), "ikinci işlem satır kilidini beklemeliydi"
        assert gecmis(olay) == []                                          # A henüz COMMIT etmedi
        a.commit()
    finally:
        a.close()
    parca.join(10)
    assert not parca.is_alive()
    if beklenen is None:
        assert "hata" not in sonuc, sonuc
        assert [s[0] for s in gecmis(olay)] == [ilk, ikinci]
    else:
        assert sonuc["hata"].kod == beklenen
        assert [s[0] for s in gecmis(olay)] == [ilk]
    kapandi = "kapatildi" in (ilk, ikinci if beklenen is None else None)
    assert durum_ve_atanan(olay)[0] == ("kapatildi" if kapandi else "inceleniyor")


@veritabani_gerekli
def test_kilit_beklemesi_sinirli_ve_sonra_islem_yapilabilir(kullanici_uret, monkeypatch):
    analist = kullanici_uret()
    olay = olay_hazirla(analist)
    monkeypatch.setattr(inceleme, "KILIT_SURESI_SORGUSU", "SET LOCAL lock_timeout = '1s'")
    a = psycopg.connect(TEST_URL)
    try:
        with a.cursor() as cur:
            cur.execute("SELECT id FROM olaylar WHERE id = %s FOR UPDATE", (olay,))   # kilidi başka işlem tutuyor
        baslangic = time.monotonic()
        with pytest.raises(psycopg.errors.LockNotAvailable):
            incelemeye_basla(TEST_URL, olay, analist)
        assert 0.8 <= time.monotonic() - baslangic <= 6
    finally:
        a.rollback()
        a.close()
    assert durum_ve_atanan(olay) == ("atandi", analist) and gecmis(olay) == []
    incelemeye_basla(TEST_URL, olay, analist)
    assert durum_ve_atanan(olay) == ("inceleniyor", analist)


@veritabani_gerekli
def test_ayni_anda_iki_baslatma_yalnizca_biri_basarir(kullanici_uret):
    analist = kullanici_uret()
    for _ in range(10):
        olay = olay_hazirla(analist)
        bariyer = threading.Barrier(2)

        def baslat():
            bariyer.wait(5)
            return incelemeye_basla(TEST_URL, olay, analist)

        parcalar = [arka_planda(baslat) for _ in range(2)]
        for parca, _ in parcalar:
            parca.join(15)
        sonuclar = [s for _, s in parcalar]
        basarili = [s for s in sonuclar if "deger" in s]
        reddedilen = [s for s in sonuclar if "hata" in s]
        assert len(basarili) == 1 and len(reddedilen) == 1, sonuclar
        assert reddedilen[0]["hata"].kod == "gecersiz_durum"
        assert [s[0] for s in gecmis(olay)] == ["incelemeye_baslandi"]
        assert durum_ve_atanan(olay) == ("inceleniyor", analist)


@veritabani_gerekli
def test_ayni_anda_not_ve_kapatma_tutarli_sonuc_verir(kullanici_uret):
    analist = kullanici_uret()
    for _ in range(12):
        olay = olay_hazirla(analist, "inceleniyor")
        bariyer = threading.Barrier(2)

        def kapat():
            bariyer.wait(5)
            return olayi_kapat(TEST_URL, olay, analist, "kapat")

        def not_yaz():
            bariyer.wait(5)
            return not_ekle(TEST_URL, olay, analist, "not")

        (p1, kapatma), (p2, notu) = arka_planda(kapat), arka_planda(not_yaz)
        p1.join(15)
        p2.join(15)
        assert "deger" in kapatma, kapatma                                   # kapatma her durumda başarılı
        assert "deger" in notu or notu["hata"].kod == "gecersiz_durum"       # not ya geçti ya da kapanıştan sonra reddedildi
        turler = [s[0] for s in gecmis(olay)]
        assert turler[-1] == "kapatildi" and turler.count("kapatildi") == 1  # kapanıştan sonra hiçbir not yok
        assert durum_ve_atanan(olay) == ("kapatildi", analist)


@veritabani_gerekli
def test_ayni_anda_sekiz_not_hepsi_eklenir(kullanici_uret):
    analist = kullanici_uret()
    olay = olay_hazirla(analist, "inceleniyor")
    bariyer = threading.Barrier(8)

    def yaz(i):
        bariyer.wait(5)
        return not_ekle(TEST_URL, olay, analist, f"not {i}")

    parcalar = [arka_planda(yaz, i) for i in range(8)]
    for parca, _ in parcalar:
        parca.join(20)
    assert all("deger" in s for _, s in parcalar), [s for _, s in parcalar]
    assert sorted(s[1] for s in gecmis(olay)) == sorted(f"not {i}" for i in range(8))
    assert durum_ve_atanan(olay) == ("inceleniyor", analist)


# ---------- otomatik atama ile birlikte ----------

@veritabani_gerekli
def test_kapatilan_olay_analistin_kapasitesini_bosaltir(kullanici_uret):
    """Kapatılan olay açık olay sayılmaz: 5 açık olayı dolu analist birini kapatınca yeni olay atanabilir."""
    with psycopg.connect(ADMIN_URL) as conn:
        conn.execute("UPDATE kullanicilar SET aktif_mi = FALSE WHERE kullanici_adi LIKE %s", (ON_EK + "%",))
        baska = conn.execute(
            """SELECT count(*) FROM kullanicilar AS k
               WHERE k.aktif_mi AND k.yetki = 0
                 AND EXISTS (SELECT 1 FROM analist_uzmanliklari AS u WHERE u.kullanici_id = k.id)"""
        ).fetchone()[0]
    if baska:
        pytest.skip("Test veritabanında uzmanlığı olan başka aktif analist var; sonuçlar belirsiz olurdu.")
    analist = kullanici_uret(uzmanliklar=("ssh_brute_force",))
    olaylar = [olay_hazirla(analist, "inceleniyor") for _ in range(5)]      # 5 açık olay: dolu
    yeni = olay_hazirla(analist, "beklemede")
    assert olay_ata(TEST_URL, yeni) is None and durum_ve_atanan(yeni) == ("beklemede", None)

    olayi_kapat(TEST_URL, olaylar[0], analist, "kapatıldı")
    assert olay_ata(TEST_URL, yeni) == analist
    assert durum_ve_atanan(yeni) == ("atandi", analist)
    assert durum_ve_atanan(olaylar[0]) == ("kapatildi", analist)
