"""Analist yönetimi ve olay yeniden atama (src/api/analist_yonetimi.py).

Bölüm 1 veritabanı gerektirmez (girdi doğrulama, SQL sabitleri). Bölüm 2 gerçek SQL testleridir; yalnızca
TEST_DATABASE_URL (siber_api) ve TEST_ADMIN_DATABASE_URL (yönetici hesabı) tanımlıysa ve 004 uygulanmışsa çalışır.
AYRI bir test veritabanında çalıştırılmalıdır: schema.sql, roles.sql, 001-004 uygulanmış, içinde "test-fw-01" cihazı
olan. GERÇEK veritabanında ÇALIŞTIRMAYIN: testler hesap ve olay satırı ekler (bitişte kendi olaylarını ve hesaplarını
temizler; hesaplar silinemezse pasifleştirilir).
"""
import hashlib
import os
import threading
import uuid
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone

import psycopg
import pytest

from src.api import analist_yonetimi as ay
from src.api.analist_yonetimi import (
    AnalistIslemHatasi,
    analist_aktifligini_degistir,
    analist_olustur,
    analist_uzmanliklarini_guncelle,
    analistleri_listele,
    olayi_yeniden_ata,
    uygun_analistleri_getir,
    uzmanliklari_dogrula,
    yeniden_atanabilir_olay_getir,
    yeniden_atanabilir_olaylari_getir,
)
from src.api.atama import AZAMI_ACIK_OLAY, olay_ata
from src.api.db import analistin_olay_detayini_getir
from src.api.oncelik import ONCELIK_PUANI_SQL
from src.api.inceleme import OlayIslemHatasi, incelemeye_basla
from src.api.kullanici import giris_isle, kullanici_getir

# ---------- Bölüm 1: veritabanı gerekmez ----------

PAROLA = "guvenli-parola-123"


def test_uzmanlik_listesi_gecerli_turler_ve_yinelenenler():
    assert uzmanliklari_dogrula([]) == ()
    assert uzmanliklari_dogrula(["ssh_brute_force", "port_scan", "port_scan"]) == ("port_scan", "ssh_brute_force")


@pytest.mark.parametrize("kotu", ["port_scan", None, ["xss"], ["port_scan", "yok"], [1], [None], ["PORT_SCAN"]])
def test_uzmanlik_listesi_gecersiz_girdiyi_reddeder(kotu):
    with pytest.raises(AnalistIslemHatasi) as hata:
        uzmanliklari_dogrula(kotu)
    assert hata.value.kod == "gecersiz_uzmanlik"


@pytest.mark.parametrize("ad", ["", "ab", "a b", "x" * 51, "ali;DROP", "ışık", "ali\x00", None, 5])
def test_olustur_gecersiz_kullanici_adini_baglanmadan_reddeder(ad):
    with pytest.raises(AnalistIslemHatasi) as hata:
        analist_olustur("postgresql://yok/yok", ad, PAROLA, True, [])   # bağlanmaya çalışsa ayrı hata verirdi
    assert hata.value.kod == "gecersiz_kullanici_adi"


@pytest.mark.parametrize("parola", ["", "kisa", "x" * 9, "x" * 257, "a\x00" + "b" * 12, "analist.abc", None, 5])
def test_olustur_gecersiz_parolayi_baglanmadan_reddeder(parola):
    with pytest.raises(AnalistIslemHatasi) as hata:
        analist_olustur("postgresql://yok/yok", "analist.abc", parola, True, [])
    assert hata.value.kod == "gecersiz_parola"


def test_olustur_gecersiz_uzmanligi_baglanmadan_reddeder():
    with pytest.raises(AnalistIslemHatasi) as hata:
        analist_olustur("postgresql://yok/yok", "analist.abc", PAROLA, True, ["yok_tur"])
    assert hata.value.kod == "gecersiz_uzmanlik"


@pytest.mark.parametrize("islev, argumanlar", [
    (analist_aktifligini_degistir, (True,)),
    (analist_uzmanliklarini_guncelle, ([],)),
])
def test_kimlik_tam_sayi_degilse_programlama_hatasi(islev, argumanlar):
    for kotu in ("1", 1.5, None, True):
        with pytest.raises(ValueError):
            islev("postgresql://yok/yok", kotu, *argumanlar)


def test_kimlik_bigint_disindaysa_kayit_yok():
    for kimlik in (0, -1, 2**63):
        with pytest.raises(AnalistIslemHatasi) as hata:
            analist_aktifligini_degistir("postgresql://yok/yok", kimlik, False)
        assert hata.value.kod == "analist_bulunamadi"
        with pytest.raises(AnalistIslemHatasi) as hata:
            olayi_yeniden_ata("postgresql://yok/yok", 1, 1, kimlik)
        assert hata.value.kod == "analist_uygun_degil"
        with pytest.raises(AnalistIslemHatasi) as hata:
            olayi_yeniden_ata("postgresql://yok/yok", kimlik, 1, 1)
        assert hata.value.kod == "olay_bulunamadi"
        with pytest.raises(AnalistIslemHatasi) as hata:
            olayi_yeniden_ata("postgresql://yok/yok", 1, kimlik, 1)
        assert hata.value.kod == "yetkisiz"


def test_sorgularda_deger_gomulu_degil_ve_parola_hash_secilmez():
    sorgular = [getattr(ay, ad) for ad in dir(ay) if ad.endswith("_SORGUSU")]
    assert len(sorgular) >= 15
    for sorgu in sorgular:
        # İstisnalar: SET LOCAL lock_timeout sabiti ve sabit öncelik ifadesi (oncelik.ONCELIK_PUANI_SQL, girdi içermez).
        assert "'" not in sorgu.replace("'5s'", "").replace(ONCELIK_PUANI_SQL, "")
    assert "parola_hash" not in ay.ANALIST_LISTE_SORGUSU
    assert "parola_hash" in ay.KULLANICI_EKLE_SORGUSU  # yalnızca eklerken, özet olarak


def test_kullanici_eklerken_yetki_sabit_analisttir():
    # analist_olustur INSERT'e her zaman ANALIST_YETKISI verir; çağıran yetki veremez (imzada yetki parametresi yok).
    import inspect
    assert "yetki" not in inspect.signature(analist_olustur).parameters


def test_azami_acik_olay_atama_ile_ayni_sabit():
    assert ay.AZAMI_ACIK_OLAY == AZAMI_ACIK_OLAY == 5


# ---------- Bölüm 2: gerçek SQL ----------

TEST_URL = os.environ.get("TEST_DATABASE_URL")
ADMIN_URL = os.environ.get("TEST_ADMIN_DATABASE_URL")
veritabani_gerekli = pytest.mark.skipif(
    not (TEST_URL and ADMIN_URL),
    reason="TEST_DATABASE_URL ve TEST_ADMIN_DATABASE_URL tanımlı değil (gerçek SQL testleri atlandı)",
)

TEST_CIHAZ = "test-fw-01"
ON_EK = "ytest_"
SAHTE_HASH = "$argon2id$v=19$m=1024,t=1,p=1$c2FodGVfdHV6$c2FodGVfaGFzaF9kZWdlcmk"
SSH, PORT = "ssh_brute_force", "port_scan"


@pytest.fixture(autouse=True)
def sema_004_hazir(request):
    """Gerçek SQL testleri için 004 uygulanmış olmalı; değilse atlanır."""
    if request.node.get_closest_marker("sql") is None:
        return
    with psycopg.connect(ADMIN_URL) as conn:
        var = conn.execute(
            "SELECT 1 FROM pg_constraint WHERE conrelid = to_regclass('public.olay_hareketleri')"
            " AND conname = 'olay_hareketleri_islem_turu_gecerli' AND pg_get_constraintdef(oid) LIKE '%yeniden_atandi%'"
        ).fetchone()
    if var is None:
        pytest.skip("004_analist_yonetimi.sql bu test veritabanına uygulanmamış")


sql = pytest.mark.sql
VERI_TESTI = [veritabani_gerekli, sql]


def sql_testi(islev):
    for isaret in VERI_TESTI:
        islev = isaret(islev)
    return islev


@pytest.fixture
def sistem():
    """Test hesapları ve olayları üretir; bitişte KENDİ olaylarını, geçmişini ve uzmanlıklarını siler, hesapları
    pasifleştirir (yönetici hesabıyla; siber_api silemez)."""
    durum = type("Sistem", (), {})()
    durum.kullanicilar, durum.olaylar = [], []

    def kullanici(yetki=0, aktif=True, uzmanlik=(SSH, PORT)):
        ad = ON_EK + uuid.uuid4().hex[:12]
        with psycopg.connect(ADMIN_URL) as conn:
            kimlik = conn.execute(
                "INSERT INTO kullanicilar (kullanici_adi, parola_hash, yetki, aktif_mi) VALUES (%s, %s, %s, %s)"
                " RETURNING id", (ad, SAHTE_HASH, yetki, aktif)).fetchone()[0]
            for tur in uzmanlik:
                conn.execute("INSERT INTO analist_uzmanliklari (kullanici_id, olay_turu) VALUES (%s, %s)", (kimlik, tur))
        durum.kullanicilar.append(kimlik)
        return kimlik, ad

    def olay(olay_turu=SSH, analist=None, durum_adi=None):
        """Olay ekler (siber_api ile, uygulamanın yaptığı gibi); analist verilirse yönetici hesabıyla atar."""
        simdi = datetime.now(timezone.utc)
        parmak_izi = hashlib.sha256(uuid.uuid4().bytes).hexdigest()
        with psycopg.connect(TEST_URL) as conn:
            cihaz_id = conn.execute("SELECT id FROM cihazlar WHERE cihaz_adi = %s", (TEST_CIHAZ,)).fetchone()[0]
            kimlik = conn.execute(
                """INSERT INTO olaylar (cihaz_id, kaynak_ip, hedef_ip, olay_turu, fingerprint,
                                        ilk_gorulme, son_gorulme, olay_zamani)
                   VALUES (%s, %s, %s, %s, %s, %s, %s, %s) RETURNING id""",
                (cihaz_id, "198.51.100.9", "192.0.2.60" if olay_turu == PORT else None,
                 olay_turu, parmak_izi, simdi, simdi, simdi)).fetchone()[0]
        durum.olaylar.append(kimlik)
        if analist is not None:
            with psycopg.connect(ADMIN_URL) as conn:
                conn.execute("UPDATE olaylar SET atanan_id = %s, durum = %s WHERE id = %s",
                             (analist, durum_adi or "atandi", kimlik))
        return kimlik

    durum.kullanici, durum.olay = kullanici, olay
    yield durum

    with psycopg.connect(ADMIN_URL) as conn:
        conn.execute("DELETE FROM olay_hareketleri WHERE olay_id = ANY(%s) OR kullanici_id = ANY(%s)",
                     (durum.olaylar, durum.kullanicilar))
        conn.execute("DELETE FROM olaylar WHERE id = ANY(%s)", (durum.olaylar,))
        conn.execute("UPDATE kullanicilar SET aktif_mi = FALSE WHERE id = ANY(%s) OR kullanici_adi LIKE %s",
                     (durum.kullanicilar, ON_EK + "%"))


def olay_oku(olay_id):
    with psycopg.connect(ADMIN_URL) as conn:
        return conn.execute("SELECT atanan_id, durum FROM olaylar WHERE id = %s", (olay_id,)).fetchone()


def hareketler(olay_id):
    with psycopg.connect(ADMIN_URL) as conn:
        return conn.execute(
            "SELECT islem_turu, kullanici_id, aciklama FROM olay_hareketleri WHERE olay_id = %s ORDER BY id",
            (olay_id,)).fetchall()


def uzmanliklar_oku(kimlik):
    with psycopg.connect(ADMIN_URL) as conn:
        return sorted(r[0] for r in conn.execute(
            "SELECT olay_turu FROM analist_uzmanliklari WHERE kullanici_id = %s", (kimlik,)))


def yeni_ad():
    return ON_EK + uuid.uuid4().hex[:12]


def acik_olaylar_ekle(sistem, analist, sayi, durum_adi="atandi", olay_turu=SSH):
    return [sistem.olay(olay_turu, analist, durum_adi) for _ in range(sayi)]


# ----- analist oluşturma -----

@sql_testi
def test_olustur_analist_hesabi_uzmanlik_ve_aktiflik(sistem):
    ad = yeni_ad()
    kimlik = analist_olustur(TEST_URL, ad, PAROLA, True, [SSH, PORT])
    sistem.kullanicilar.append(kimlik)
    with psycopg.connect(ADMIN_URL) as conn:
        satir = conn.execute("SELECT kullanici_adi, yetki, aktif_mi, parola_hash, hatali_giris, kilit_bitis"
                             " FROM kullanicilar WHERE id = %s", (kimlik,)).fetchone()
    assert satir[:3] == (ad, 0, True)                     # yetki her zaman analist
    assert satir[3].startswith("$argon2id$") and PAROLA not in satir[3]
    assert satir[4:] == (0, None)
    assert uzmanliklar_oku(kimlik) == [PORT, SSH]
    # Parola gerçekten çalışır: mevcut giriş mekanizmasıyla giriş yapılabilir.
    assert giris_isle(TEST_URL, ad, PAROLA)["id"] == kimlik


@sql_testi
def test_olustur_pasif_ve_uzmanliksiz(sistem):
    ad = yeni_ad()
    kimlik = analist_olustur(TEST_URL, ad, PAROLA, False, [])
    sistem.kullanicilar.append(kimlik)
    assert uzmanliklar_oku(kimlik) == []
    assert giris_isle(TEST_URL, ad, PAROLA) is None        # pasif hesap giremez
    assert kullanici_getir(TEST_URL, kimlik) is None


@sql_testi
def test_olustur_tek_uzmanlik(sistem):
    kimlik = analist_olustur(TEST_URL, yeni_ad(), PAROLA, True, [PORT])
    sistem.kullanicilar.append(kimlik)
    assert uzmanliklar_oku(kimlik) == [PORT]


@sql_testi
def test_ayni_kullanici_adi_reddedilir_mevcut_hesaba_dokunulmaz(sistem):
    kimlik, ad = sistem.kullanici(uzmanlik=(SSH,))
    with psycopg.connect(ADMIN_URL) as conn:
        once = conn.execute("SELECT parola_hash, yetki, aktif_mi FROM kullanicilar WHERE id = %s", (kimlik,)).fetchone()
        sayi_once = conn.execute("SELECT count(*) FROM kullanicilar").fetchone()[0]
    with pytest.raises(AnalistIslemHatasi) as hata:
        analist_olustur(TEST_URL, ad, PAROLA, True, [PORT])
    assert hata.value.kod == "kullanici_adi_var"
    with psycopg.connect(ADMIN_URL) as conn:
        assert conn.execute("SELECT parola_hash, yetki, aktif_mi FROM kullanicilar WHERE id = %s",
                            (kimlik,)).fetchone() == once
        assert conn.execute("SELECT count(*) FROM kullanicilar").fetchone()[0] == sayi_once
    assert uzmanliklar_oku(kimlik) == [SSH]


@sql_testi
def test_buyuk_kucuk_harf_farkiyla_benzer_kullanici_adi_reddedilir(sistem):
    kimlik, ad = sistem.kullanici(uzmanlik=())
    with pytest.raises(AnalistIslemHatasi) as hata:
        analist_olustur(TEST_URL, ad.upper(), PAROLA, True, [])
    assert hata.value.kod == "kullanici_adi_var"
    with psycopg.connect(ADMIN_URL) as conn:
        assert conn.execute("SELECT count(*) FROM kullanicilar WHERE lower(kullanici_adi) = lower(%s)",
                            (ad,)).fetchone()[0] == 1


@sql_testi
def test_olustur_yarim_kalmaz_uzmanlik_hatasinda_hesap_da_olusmaz(sistem, monkeypatch):
    """Uzmanlık INSERT'i patlarsa hesap da geri alınır (tek transaction)."""
    ad = yeni_ad()
    monkeypatch.setattr(ay, "UZMANLIK_EKLE_SORGUSU", "INSERT INTO analist_uzmanliklari (yok_sutun) VALUES (%s)")
    with pytest.raises(psycopg.Error):
        analist_olustur(TEST_URL, ad, PAROLA, True, [SSH])
    with psycopg.connect(ADMIN_URL) as conn:
        assert conn.execute("SELECT count(*) FROM kullanicilar WHERE kullanici_adi = %s", (ad,)).fetchone()[0] == 0


@sql_testi
def test_sql_enjeksiyon_denemesi_kullanici_adinda_reddedilir(sistem):
    with pytest.raises(AnalistIslemHatasi):
        analist_olustur(TEST_URL, "x'); DROP TABLE kullanicilar;--", PAROLA, True, [])
    with psycopg.connect(ADMIN_URL) as conn:
        assert conn.execute("SELECT to_regclass('public.kullanicilar')").fetchone()[0] is not None


# ----- aktif / pasif -----

@sql_testi
@pytest.mark.parametrize("uygun_var", [True, False])
def test_pasiflestirme_kaydi_silmez_olay_ve_gecmisi_korur(sistem, uygun_var):
    analist, ad = sistem.kullanici()
    yonetici, _ = sistem.kullanici(yetki=1, uzmanlik=())
    hedef = sistem.kullanici(uzmanlik=(SSH,))[0] if uygun_var else None
    sistem.kullanici(uzmanlik=(PORT,))
    sistem.kullanici(aktif=False, uzmanlik=(SSH,))
    kapali = sistem.olay(SSH, analist, "kapatildi")
    olay = sistem.olay(SSH, analist, "inceleniyor")
    with psycopg.connect(ADMIN_URL) as conn:
        conn.execute("INSERT INTO olay_hareketleri (olay_id, kullanici_id, islem_turu) VALUES (%s, %s, 'incelemeye_baslandi')",
                     (olay, analist))
    analist_aktifligini_degistir(TEST_URL, analist, False, yonetici)
    assert kullanici_getir(TEST_URL, analist) is None
    with psycopg.connect(ADMIN_URL) as conn:
        assert conn.execute("SELECT aktif_mi FROM kullanicilar WHERE id = %s", (analist,)).fetchone() == (False,)
    assert olay_oku(olay) == (hedef, "atandi" if uygun_var else "beklemede")
    assert olay_oku(kapali) == (analist, "kapatildi")                  # olay hâlâ analistte
    assert [h[0] for h in hareketler(olay)] == ["incelemeye_baslandi", "yeniden_atandi"]
    assert hareketler(olay)[-1][1] == yonetici  # geçmiş duruyor
    assert uzmanliklar_oku(analist) == [PORT, SSH]                      # uzmanlık da duruyor
    analist_aktifligini_degistir(TEST_URL, analist, True)
    assert kullanici_getir(TEST_URL, analist) is not None


@sql_testi
def test_pasif_analist_listede_kalir_ve_yeni_olay_almaz(sistem):
    analist, ad = sistem.kullanici()
    analist_aktifligini_degistir(TEST_URL, analist, False)
    liste = {a["id"]: a for a in analistleri_listele(TEST_URL)}
    assert analist in liste and liste[analist]["aktif_mi"] is False


@sql_testi
def test_aktiflik_yonetici_hesabina_uygulanmaz(sistem):
    yonetici, _ = sistem.kullanici(yetki=1, uzmanlik=())
    with pytest.raises(AnalistIslemHatasi) as hata:
        analist_aktifligini_degistir(TEST_URL, yonetici, False)
    assert hata.value.kod == "analist_bulunamadi"
    assert kullanici_getir(TEST_URL, yonetici) is not None


@sql_testi
def test_aktiflik_olmayan_analist(sistem):
    with pytest.raises(AnalistIslemHatasi) as hata:
        analist_aktifligini_degistir(TEST_URL, 10**15, False)
    assert hata.value.kod == "analist_bulunamadi"


# ----- uzmanlık güncelleme -----

@sql_testi
def test_uzmanlik_ekle_cikar_ve_bosalt(sistem):
    analist, _ = sistem.kullanici(uzmanlik=(SSH,))
    analist_uzmanliklarini_guncelle(TEST_URL, analist, [PORT, SSH])
    assert uzmanliklar_oku(analist) == [PORT, SSH]
    analist_uzmanliklarini_guncelle(TEST_URL, analist, [PORT])
    assert uzmanliklar_oku(analist) == [PORT]
    analist_uzmanliklarini_guncelle(TEST_URL, analist, [PORT])          # değişiklik yok: hata yok
    assert uzmanliklar_oku(analist) == [PORT]
    analist_uzmanliklarini_guncelle(TEST_URL, analist, [])
    assert uzmanliklar_oku(analist) == []


@sql_testi
def test_uzmanlik_gecersizse_hicbir_sey_degismez(sistem):
    analist, _ = sistem.kullanici(uzmanlik=(SSH,))
    with pytest.raises(AnalistIslemHatasi) as hata:
        analist_uzmanliklarini_guncelle(TEST_URL, analist, [PORT, "yok_tur"])
    assert hata.value.kod == "gecersiz_uzmanlik"
    assert uzmanliklar_oku(analist) == [SSH]


@sql_testi
def test_uzmanlik_yonetici_ve_olmayan_hesapta_reddedilir(sistem):
    yonetici, _ = sistem.kullanici(yetki=1, uzmanlik=())
    for kimlik in (yonetici, 10**15):
        with pytest.raises(AnalistIslemHatasi) as hata:
            analist_uzmanliklarini_guncelle(TEST_URL, kimlik, [SSH])
        assert hata.value.kod == "analist_bulunamadi"
    assert uzmanliklar_oku(yonetici) == []


@sql_testi
def test_uzmanlik_degisikligi_acik_olaylari_etkilemez(sistem):
    analist, _ = sistem.kullanici(uzmanlik=(SSH,))
    olay = sistem.olay(SSH, analist)
    analist_uzmanliklarini_guncelle(TEST_URL, analist, [])
    assert olay_oku(olay) == (analist, "atandi")


# ----- listeleme -----

@sql_testi
def test_liste_analistleri_uzmanlik_ve_acik_olay_sayisiyla_dondurur(sistem):
    a1, ad1 = sistem.kullanici(uzmanlik=(SSH, PORT))
    a2, ad2 = sistem.kullanici(uzmanlik=(), aktif=False)
    yonetici, yonetici_ad = sistem.kullanici(yetki=1, uzmanlik=())
    acik_olaylar_ekle(sistem, a1, 2)
    acik_olaylar_ekle(sistem, a1, 1, "inceleniyor")
    acik_olaylar_ekle(sistem, a1, 1, "kapatildi")                      # kapalı olay sayılmaz
    liste = {a["id"]: a for a in analistleri_listele(TEST_URL)}
    assert yonetici not in liste                                       # yönetici listelenmez
    assert liste[a1] == {"id": a1, "kullanici_adi": ad1, "aktif_mi": True, "uzmanliklar": [PORT, SSH], "acik_olay": 3}
    assert liste[a2] == {"id": a2, "kullanici_adi": ad2, "aktif_mi": False, "uzmanliklar": [], "acik_olay": 0}
    assert all("parola_hash" not in a for a in liste.values())


# ----- yeniden atama: başarılı -----

@sql_testi
@pytest.mark.parametrize("onceki_durum", ["atandi", "inceleniyor"])
def test_yeniden_atama_basarili_durum_atandiya_doner_ve_gecmise_yazilir(sistem, onceki_durum):
    eski, eski_ad = sistem.kullanici()
    yeni, yeni_ad_ = sistem.kullanici()
    yonetici, _ = sistem.kullanici(yetki=1, uzmanlik=())
    olay = sistem.olay(SSH, eski, onceki_durum)
    sonuc = olayi_yeniden_ata(TEST_URL, olay, yonetici, yeni)
    assert sonuc["eski_analist"] == eski_ad and sonuc["yeni_analist"] == yeni_ad_ and sonuc["durum"] == "atandi"
    assert olay_oku(olay) == (yeni, "atandi")
    assert hareketler(olay) == [("yeniden_atandi", yonetici, f"{eski_ad} -> {yeni_ad_}")]


@sql_testi
def test_yeniden_atama_ayni_olay_birden_fazla_kez_ve_geri_alinabilir(sistem):
    a, _ = sistem.kullanici()
    b, _ = sistem.kullanici()
    yonetici, _ = sistem.kullanici(yetki=1, uzmanlik=())
    olay = sistem.olay(SSH, a)
    olayi_yeniden_ata(TEST_URL, olay, yonetici, b)
    olayi_yeniden_ata(TEST_URL, olay, yonetici, a)
    assert olay_oku(olay) == (a, "atandi")
    assert [h[0] for h in hareketler(olay)] == ["yeniden_atandi", "yeniden_atandi"]


@sql_testi
def test_dort_acik_olayi_olan_analist_besinciyi_alir_ve_kapali_olaylar_sayilmaz(sistem):
    eski, _ = sistem.kullanici()
    hedef, _ = sistem.kullanici()
    yonetici, _ = sistem.kullanici(yetki=1, uzmanlik=())
    acik_olaylar_ekle(sistem, hedef, 4)
    acik_olaylar_ekle(sistem, hedef, 3, "kapatildi")                   # 7 kayıt, ama 4 açık
    olay = sistem.olay(SSH, eski)
    olayi_yeniden_ata(TEST_URL, olay, yonetici, hedef)
    assert olay_oku(olay) == (hedef, "atandi")


@sql_testi
def test_yeniden_atama_sonrasi_eski_analist_goremez_yeni_analist_gecmisiyle_gorur(sistem):
    eski, _ = sistem.kullanici()
    yeni, _ = sistem.kullanici()
    yonetici, _ = sistem.kullanici(yetki=1, uzmanlik=())
    olay = sistem.olay(SSH, eski)
    incelemeye_basla(TEST_URL, olay, eski)
    olayi_yeniden_ata(TEST_URL, olay, yonetici, yeni)
    assert analistin_olay_detayini_getir(TEST_URL, eski, olay) is None
    detay = analistin_olay_detayini_getir(TEST_URL, yeni, olay)
    assert detay["olay"]["durum"] == "atandi"
    assert [h["islem_turu"] for h in detay["hareketler"]] == ["incelemeye_baslandi", "yeniden_atandi"]
    # Eski analistin artık sahibi olmadığı olayda işlem yapması reddedilir (başkasının olayı gibi).
    with pytest.raises(OlayIslemHatasi) as hata:
        incelemeye_basla(TEST_URL, olay, eski)
    assert hata.value.kod == "olay_bulunamadi"
    # Yeni analist incelemeyi kendisi başlatabilir.
    assert incelemeye_basla(TEST_URL, olay, yeni)["durum"] == "inceleniyor"


# ----- yeniden atama: reddedilenler (hiçbir şey yazılmaz) -----

def reddedilmeli(olay, kod, *argumanlar):
    """olayi_yeniden_ata'nın verilen kodla reddedildiğini ve olayın/geçmişin değişmediğini doğrular."""
    once_olay, once_gecmis = olay_oku(olay), hareketler(olay)
    with pytest.raises(AnalistIslemHatasi) as hata:
        olayi_yeniden_ata(TEST_URL, olay, *argumanlar)
    assert hata.value.kod == kod
    assert olay_oku(olay) == once_olay and hareketler(olay) == once_gecmis


@sql_testi
def test_kapatilmis_olay_yeniden_atanamaz(sistem):
    eski, _ = sistem.kullanici()
    yeni, _ = sistem.kullanici()
    yonetici, _ = sistem.kullanici(yetki=1, uzmanlik=())
    olay = sistem.olay(SSH, eski, "kapatildi")
    reddedilmeli(olay, "olay_kapali", yonetici, yeni)
    with pytest.raises(AnalistIslemHatasi) as hata:
        yeniden_atanabilir_olay_getir(TEST_URL, olay)
    assert hata.value.kod == "olay_kapali"


@sql_testi
def test_atanmamis_olay_yeniden_atanamaz(sistem):
    yeni, _ = sistem.kullanici()
    yonetici, _ = sistem.kullanici(yetki=1, uzmanlik=())
    olay = sistem.olay(SSH)                                            # beklemede
    reddedilmeli(olay, "olay_atanmamis", yonetici, yeni)


@sql_testi
def test_olmayan_olay(sistem):
    yeni, _ = sistem.kullanici()
    yonetici, _ = sistem.kullanici(yetki=1, uzmanlik=())
    with pytest.raises(AnalistIslemHatasi) as hata:
        olayi_yeniden_ata(TEST_URL, 10**15, yonetici, yeni)
    assert hata.value.kod == "olay_bulunamadi"


@sql_testi
def test_pasif_hedef_reddedilir(sistem):
    eski, _ = sistem.kullanici()
    pasif, _ = sistem.kullanici(aktif=False)
    yonetici, _ = sistem.kullanici(yetki=1, uzmanlik=())
    olay = sistem.olay(SSH, eski)
    reddedilmeli(olay, "analist_uygun_degil", yonetici, pasif)


@sql_testi
def test_yonetici_ya_da_olmayan_hesap_hedef_olamaz(sistem):
    eski, _ = sistem.kullanici()
    baska_yonetici, _ = sistem.kullanici(yetki=1, uzmanlik=(SSH,))     # uzmanlığı olsa bile
    yonetici, _ = sistem.kullanici(yetki=1, uzmanlik=())
    olay = sistem.olay(SSH, eski)
    reddedilmeli(olay, "analist_uygun_degil", yonetici, baska_yonetici)
    reddedilmeli(olay, "analist_uygun_degil", yonetici, 10**15)


@sql_testi
def test_olay_turunda_uzman_olmayan_hedef_reddedilir(sistem):
    eski, _ = sistem.kullanici()
    yalniz_port, _ = sistem.kullanici(uzmanlik=(PORT,))
    uzmanliksiz, _ = sistem.kullanici(uzmanlik=())
    yonetici, _ = sistem.kullanici(yetki=1, uzmanlik=())
    olay = sistem.olay(SSH, eski)
    reddedilmeli(olay, "uzman_degil", yonetici, yalniz_port)
    reddedilmeli(olay, "uzman_degil", yonetici, uzmanliksiz)
    port_olayi = sistem.olay(PORT, eski)
    olayi_yeniden_ata(TEST_URL, port_olayi, yonetici, yalniz_port)     # doğru türde uzman: olur
    assert olay_oku(port_olayi) == (yalniz_port, "atandi")


@sql_testi
def test_bes_acik_olayi_olan_hedef_reddedilir_inceleniyor_olaylar_da_sayilir(sistem):
    eski, _ = sistem.kullanici()
    dolu, _ = sistem.kullanici()
    yonetici, _ = sistem.kullanici(yetki=1, uzmanlik=())
    acik_olaylar_ekle(sistem, dolu, 3)
    acik_olaylar_ekle(sistem, dolu, 2, "inceleniyor")
    olay = sistem.olay(SSH, eski)
    reddedilmeli(olay, "analist_dolu", yonetici, dolu)


@sql_testi
def test_ayni_analiste_yeniden_atama_reddedilir(sistem):
    eski, _ = sistem.kullanici()
    yonetici, _ = sistem.kullanici(yetki=1, uzmanlik=())
    olay = sistem.olay(SSH, eski)
    reddedilmeli(olay, "ayni_analist", yonetici, eski)


@sql_testi
def test_islemi_yoneticiden_baska_biri_yapamaz(sistem):
    eski, _ = sistem.kullanici()
    yeni, _ = sistem.kullanici()
    pasif_yonetici, _ = sistem.kullanici(yetki=1, aktif=False, uzmanlik=())
    olay = sistem.olay(SSH, eski)
    reddedilmeli(olay, "yetkisiz", eski, yeni)                         # analist yeniden atayamaz (kendi olayını bile)
    reddedilmeli(olay, "yetkisiz", yeni, yeni)
    reddedilmeli(olay, "yetkisiz", pasif_yonetici, yeni)
    reddedilmeli(olay, "yetkisiz", 10**15, yeni)


@sql_testi
def test_uygun_analist_listesi_yalnizca_uygunlari_icerir(sistem):
    eski, _ = sistem.kullanici()
    uygun, uygun_ad = sistem.kullanici()
    pasif, _ = sistem.kullanici(aktif=False)
    yalniz_port, _ = sistem.kullanici(uzmanlik=(PORT,))
    dolu, _ = sistem.kullanici()
    yonetici, _ = sistem.kullanici(yetki=1, uzmanlik=(SSH,))
    acik_olaylar_ekle(sistem, dolu, 5)
    olay = sistem.olay(SSH, eski)
    kimlikler = {a["id"] for a in uygun_analistleri_getir(TEST_URL, olay)}
    assert uygun in kimlikler
    assert not kimlikler & {eski, pasif, yalniz_port, dolu, yonetici}
    # Listedeki herkes gerçekten atanabilir (liste ile asıl denetim aynı kuralları uygular).
    olayi_yeniden_ata(TEST_URL, olay, sistem.kullanici(yetki=1, uzmanlik=())[0], uygun)


@sql_testi
def test_yeniden_atanabilir_olay_listesi_kapali_ve_beklemedekileri_icermez(sistem):
    a, _ = sistem.kullanici()
    acik, inceleniyor = sistem.olay(SSH, a), sistem.olay(SSH, a, "inceleniyor")
    kapali, bekleyen = sistem.olay(SSH, a, "kapatildi"), sistem.olay(SSH)
    kimlikler = {o["id"] for o in yeniden_atanabilir_olaylari_getir(TEST_URL, limit=1000)}
    assert {acik, inceleniyor} <= kimlikler
    assert not kimlikler & {kapali, bekleyen}


# ----- öncelik sırası -----

@sql_testi
def test_yeniden_atanabilir_liste_once_yuksek_oncelikli_sonra_yeni(sistem):
    a, _ = sistem.kullanici()
    with psycopg.connect(ADMIN_URL) as conn:
        eski_kritiklik = conn.execute("SELECT kritiklik_seviyesi FROM cihazlar WHERE cihaz_adi = %s", (TEST_CIHAZ,)).fetchone()[0]
    try:
        # Aynı cihaz (orta, 1 puan): tekrar sayısı önceliği belirler. Sıra: 60 tekrar (3) > 12 tekrar (2) > 1 tekrar (1).
        dusuk, orta, yuksek = sistem.olay(SSH, a), sistem.olay(SSH, a), sistem.olay(SSH, a)
        with psycopg.connect(ADMIN_URL) as conn:
            conn.execute("UPDATE cihazlar SET kritiklik_seviyesi = 'orta' WHERE cihaz_adi = %s", (TEST_CIHAZ,))
            conn.execute("UPDATE olaylar SET tekrar_sayisi = 12 WHERE id = %s", (orta,))
            conn.execute("UPDATE olaylar SET tekrar_sayisi = 60 WHERE id = %s", (yuksek,))
        sirali = [o for o in yeniden_atanabilir_olaylari_getir(TEST_URL, limit=1000) if o["id"] in (dusuk, orta, yuksek)]
        assert [o["id"] for o in sirali] == [yuksek, orta, dusuk]
        assert [(o["oncelik_puani"], o["oncelik"]) for o in sirali] == [(3, "yuksek"), (2, "orta"), (1, "dusuk")]
        assert yeniden_atanabilir_olay_getir(TEST_URL, yuksek)["oncelik"] == "yuksek"
    finally:
        with psycopg.connect(ADMIN_URL) as conn:
            conn.execute("UPDATE cihazlar SET kritiklik_seviyesi = %s WHERE cihaz_adi = %s", (eski_kritiklik, TEST_CIHAZ))


# ----- eşzamanlılık -----

@sql_testi
def test_ayni_hedefe_ayni_anda_iki_yeniden_atama_siniri_asmaz(sistem):
    eski, _ = sistem.kullanici()
    hedef, _ = sistem.kullanici()
    yonetici, _ = sistem.kullanici(yetki=1, uzmanlik=())
    acik_olaylar_ekle(sistem, hedef, 4)
    olaylar = [sistem.olay(SSH, eski), sistem.olay(SSH, eski)]
    kapi = threading.Barrier(2)

    def dene(olay):
        kapi.wait()
        try:
            olayi_yeniden_ata(TEST_URL, olay, yonetici, hedef)
            return "tamam"
        except AnalistIslemHatasi as hata:
            return hata.kod

    with ThreadPoolExecutor(2) as havuz:
        sonuclar = sorted(havuz.map(dene, olaylar))
    assert sonuclar == ["analist_dolu", "tamam"]
    with psycopg.connect(ADMIN_URL) as conn:
        assert conn.execute("SELECT count(*) FROM olaylar WHERE atanan_id = %s AND durum <> 'kapatildi'",
                            (hedef,)).fetchone()[0] == 5


@sql_testi
def test_ayni_olaya_ayni_anda_iki_yeniden_atama_yalniz_biri_olur(sistem):
    eski, _ = sistem.kullanici()
    b, _ = sistem.kullanici()
    c, _ = sistem.kullanici()
    yonetici, _ = sistem.kullanici(yetki=1, uzmanlik=())
    olay = sistem.olay(SSH, eski)
    kapi = threading.Barrier(2)

    def dene(hedef):
        kapi.wait()
        try:
            olayi_yeniden_ata(TEST_URL, olay, yonetici, hedef)
            return "tamam"
        except AnalistIslemHatasi as hata:
            return hata.kod

    with ThreadPoolExecutor(2) as havuz:
        sonuclar = list(havuz.map(dene, [b, c]))
    # İkincisi ilkinin sonucunu görür: olay artık b ya da c'de; "ayni_analist" de olabilir ya da
    # (farklı hedefse) o da başarılı olabilir. Geçmişte olay başına tam olarak başarılı sayısı kadar kayıt olmalı.
    assert sonuclar.count("tamam") >= 1
    assert len(hareketler(olay)) == sonuclar.count("tamam")
    assert olay_oku(olay)[0] in (b, c)


@sql_testi
def test_yeniden_atama_ile_otomatik_atama_ayni_anda_siniri_asmaz(sistem):
    """Hedef analistin 4 açık olayı var: biri yeniden atama, biri otomatik atamayla aynı anda gelirse yalnızca biri alır."""
    eski, _ = sistem.kullanici(uzmanlik=(SSH,))
    hedef, _ = sistem.kullanici(uzmanlik=(PORT,))        # PORT olayı alabilen TEK aday: otomatik atama başka seçemez
    yonetici, _ = sistem.kullanici(yetki=1, uzmanlik=())
    acik_olaylar_ekle(sistem, hedef, 4, olay_turu=PORT)
    yeniden = sistem.olay(PORT, eski)                    # eski PORT'ta uzman olmasa da olay ona atanmış olabilir
    bekleyen = sistem.olay(PORT)
    kapi = threading.Barrier(2)

    def yeniden_ata():
        kapi.wait()
        try:
            olayi_yeniden_ata(TEST_URL, yeniden, yonetici, hedef)
            return "tamam"
        except AnalistIslemHatasi as hata:
            return hata.kod

    def otomatik():
        kapi.wait()
        return olay_ata(TEST_URL, bekleyen)

    with ThreadPoolExecutor(2) as havuz:
        f1, f2 = havuz.submit(yeniden_ata), havuz.submit(otomatik)
        sonuc1, sonuc2 = f1.result(), f2.result()
    with psycopg.connect(ADMIN_URL) as conn:
        assert conn.execute("SELECT count(*) FROM olaylar WHERE atanan_id = %s AND durum <> 'kapatildi'",
                            (hedef,)).fetchone()[0] == 5
    # Tam olarak biri kazanır: yeniden atama aldıysa otomatik atama kimseyi bulamaz, ya da tersi.
    assert (sonuc1, sonuc2) in (("tamam", None), ("analist_dolu", hedef))


# ----- mevcut otomatik atama bozulmadı -----

@sql_testi
def test_otomatik_atama_yeni_analisti_uzmanligiyla_kullanir_pasifi_atlar(sistem):
    pasif = analist_olustur(TEST_URL, yeni_ad(), PAROLA, False, [PORT])
    sistem.kullanicilar.append(pasif)
    aktif = analist_olustur(TEST_URL, yeni_ad(), PAROLA, True, [PORT])
    sistem.kullanicilar.append(aktif)
    for olay in (sistem.olay(PORT), sistem.olay(PORT)):
        assert olay_ata(TEST_URL, olay) == aktif
    assert olay_oku(olay)[1] == "atandi"
    # Uzmanlığı kaldırılınca otomatik atama o analisti artık seçmez.
    analist_uzmanliklarini_guncelle(TEST_URL, aktif, [SSH])
    assert olay_ata(TEST_URL, sistem.olay(PORT)) is None


@sql_testi
def test_siber_api_kullanicilarda_yetki_ve_parolaya_yazamaz_hesap_silemez(sistem):
    analist, _ = sistem.kullanici()
    for sorgu in ("UPDATE kullanicilar SET yetki = 1 WHERE id = %s",
                  "UPDATE kullanicilar SET parola_hash = 'x' WHERE id = %s",
                  "DELETE FROM kullanicilar WHERE id = %s",
                  "DELETE FROM olay_hareketleri WHERE kullanici_id = %s",
                  "UPDATE olay_hareketleri SET aciklama = 'x' WHERE kullanici_id = %s"):
        with psycopg.connect(TEST_URL) as conn:
            with pytest.raises(psycopg.errors.InsufficientPrivilege):
                conn.execute(sorgu, (analist,))
