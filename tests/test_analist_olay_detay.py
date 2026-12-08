"""Analist olay detayı ve geçmişi: GET /analist/olay/<olay_id> (sadece okuma).

Üç bölüm:
  1. analistin_olay_detayini_getir (sahte bağlantı; veritabanı gerekmez).
  2. Rota ve şablon (sahte veritabanı katmanı: yetkilendirme, bayrak, 404, 503, kaçışlama, görünüm).
  3. Gerçek SQL ve uçtan uca sayfa testleri: sadece TEST_DATABASE_URL ve TEST_ADMIN_DATABASE_URL
     tanımlıysa çalışır. AYRI bir test veritabanında çalıştırılmalıdır (schema.sql, roles.sql, 001, 002 ve
     003 uygulanmış, içinde "test-fw-01" cihazı olan). GERÇEK veritabanında ÇALIŞTIRMAYIN: siber_api satır
     silemediği için test olayları orada kalır. 003 uygulanmamışsa Bölüm 3 "atlandı" olarak görünür.
"""
import hashlib
import logging
import os
import re
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path

import psycopg
import pytest

from tests.dil_yardimcisi import dil_formsuz, eylemler, sayim

from src.api.app import create_app
from src.api.db import (
    OLAY_DETAY_SORGUSU,
    OLAY_GECMISI_LIMITI,
    OLAY_GECMISI_SORGUSU,
    analistin_olay_detayini_getir,
)
from src.api.inceleme import incelemeye_basla, not_ekle, olayi_kapat

ADRES = "postgresql://kullanici@localhost/test"
API_ANAHTARI = "test-api-anahtari"
DB_ADRESI = "postgresql://kullanici:cok-gizli-sifre@localhost/test"
SECRET_KEY = "x" * 40
SIR = f"connection failed {DB_ADRESI} cok-gizli-sifre"
PAROLALAR = {"yonetici1": "yonetici-parolasi-1", "analist1": "analist-parolasi-1", "analist2": "analist-parolasi-2"}

ILK = datetime(2026, 11, 24, 10, 0, 0, tzinfo=timezone.utc)        # ekranda 13:00:00
SON = datetime(2026, 11, 24, 10, 58, 18, tzinfo=timezone.utc)      # ekranda 13:58:18
ALARM = datetime(2026, 11, 24, 10, 0, 5, tzinfo=timezone.utc)      # ekranda 13:00:05
HAREKET_ZAMANI = datetime(2026, 11, 25, 7, 30, 0, tzinfo=timezone.utc)   # ekranda 2026-11-25 10:30:00
SCRIPT = "<script>alert(1)</script>"
SCRIPT_KACIS = "&lt;script&gt;alert(1)&lt;/script&gt;"


@pytest.fixture(autouse=True)
def ortam_temiz(monkeypatch):
    """Her test özellik bayrakları KAPALI başlar (gerçek ortam değişkeni testi etkilemesin)."""
    monkeypatch.delenv("ANALYST_EVENTS_ENABLED", raising=False)
    monkeypatch.delenv("AUTO_ASSIGN_ENABLED", raising=False)


@pytest.fixture
def bayrak_acik(monkeypatch):
    monkeypatch.setenv("ANALYST_EVENTS_ENABLED", "true")


# ======================================================================
# Bölüm 1: veritabanı fonksiyonu (sahte bağlantı)
# ======================================================================

OLAY_SATIRI = (5, "port_scan", "203.0.113.5", "10.0.0.2", "demo-fw-01", "inceleniyor", 3, ILK, SON, ALARM)
HAREKET_SATIRLARI = [
    (11, "incelemeye_baslandi", None, "analist1", HAREKET_ZAMANI),
    (12, "not_eklendi", "ilk not", "analist1", HAREKET_ZAMANI + timedelta(minutes=5)),
]


class SahteBaglanti:
    """psycopg.connect(...) yerine geçer: sorguları kaydeder, sorguya göre hazır satırları verir."""

    def __init__(self, durum):
        self.durum = durum
        self.read_only = None
        self.isolation_level = None
        self._sonuc = []

    def __enter__(self):
        return self

    def __exit__(self, *hata):
        return False

    def execute(self, sorgu, parametreler=None):
        self.durum.sorgular.append((sorgu, parametreler))
        if sorgu == OLAY_DETAY_SORGUSU:
            self._sonuc = [self.durum.olay_satiri] if self.durum.olay_satiri is not None else []
        elif sorgu == OLAY_GECMISI_SORGUSU:
            self._sonuc = list(self.durum.hareket_satirlari)
        else:
            raise AssertionError("beklenmeyen sorgu: " + sorgu)
        return self

    def fetchone(self):
        return self._sonuc[0] if self._sonuc else None

    def fetchall(self):
        return list(self._sonuc)


@pytest.fixture
def sahte_baglanti(monkeypatch):
    durum = type("Durum", (), {})()
    durum.olay_satiri = OLAY_SATIRI
    durum.hareket_satirlari = list(HAREKET_SATIRLARI)
    durum.sorgular = []
    durum.adresler = []
    durum.ayarlar = []
    durum.baglantilar = []

    def baglan(adres, **ayarlar):
        durum.adresler.append(adres)
        durum.ayarlar.append(ayarlar)
        baglanti = SahteBaglanti(durum)
        durum.baglantilar.append(baglanti)
        return baglanti

    monkeypatch.setattr("src.api.db.psycopg.connect", baglan)
    return durum


def test_satirlar_sozluklere_cevrilir(sahte_baglanti):
    sonuc = analistin_olay_detayini_getir(ADRES, 7, 5)
    assert sonuc == {
        "olay": {"id": 5, "olay_turu": "port_scan", "kaynak_ip": "203.0.113.5", "hedef_ip": "10.0.0.2",
                 "cihaz_adi": "demo-fw-01", "durum": "inceleniyor", "tekrar_sayisi": 3,
                 "ilk_gorulme": ILK, "son_gorulme": SON, "olay_zamani": ALARM},
        "hareketler": [
            {"id": 11, "islem_turu": "incelemeye_baslandi", "aciklama": None,
             "kullanici_adi": "analist1", "olusturulma": HAREKET_ZAMANI},
            {"id": 12, "islem_turu": "not_eklendi", "aciklama": "ilk not",
             "kullanici_adi": "analist1", "olusturulma": HAREKET_ZAMANI + timedelta(minutes=5)},
        ],
        "hareketler_kisaltildi": False,
    }
    assert sahte_baglanti.adresler == [ADRES]
    assert sahte_baglanti.ayarlar == [{"connect_timeout": 5}]


def test_olay_yoksa_ya_da_baskasininsa_none_ve_gecmis_sorgulanmaz(sahte_baglanti):
    sahte_baglanti.olay_satiri = None          # WHERE id AND atanan_id satır döndürmedi
    assert analistin_olay_detayini_getir(ADRES, 7, 5) is None
    assert [sorgu for sorgu, _ in sahte_baglanti.sorgular] == [OLAY_DETAY_SORGUSU]


def test_gecmisi_olmayan_olay_bos_liste(sahte_baglanti):
    sahte_baglanti.hareket_satirlari = []
    sonuc = analistin_olay_detayini_getir(ADRES, 7, 5)
    assert sonuc["hareketler"] == [] and sonuc["hareketler_kisaltildi"] is False


def test_sorgu_parametreleri_ve_sirasi(sahte_baglanti):
    analistin_olay_detayini_getir(ADRES, 7, 5)
    assert sahte_baglanti.sorgular == [
        (OLAY_DETAY_SORGUSU, (5, 7)),                                   # (olay_id, analist_id)
        (OLAY_GECMISI_SORGUSU, (5, 7, OLAY_GECMISI_LIMITI + 1)),
    ]


def test_olay_sorgusu_atanan_id_ile_suzer_ve_deger_gomulu_degil():
    assert "o.atanan_id = %s" in OLAY_DETAY_SORGUSU
    assert "o.id = %s" in OLAY_DETAY_SORGUSU
    assert "host(o.kaynak_ip)" in OLAY_DETAY_SORGUSU and "host(o.hedef_ip)" in OLAY_DETAY_SORGUSU
    for yasak in ("UPDATE", "INSERT", "DELETE", "FOR UPDATE", "fingerprint"):
        assert yasak not in OLAY_DETAY_SORGUSU and yasak not in OLAY_GECMISI_SORGUSU


def test_gecmis_sorgusu_da_sahipligi_olaylar_tablosundan_dogrular_ve_eskiden_yeniye_sirala():
    assert "JOIN olaylar AS o ON o.id = h.olay_id" in OLAY_GECMISI_SORGUSU
    assert "o.atanan_id = %s" in OLAY_GECMISI_SORGUSU
    assert "h.olay_id = %s" in OLAY_GECMISI_SORGUSU
    assert "ORDER BY h.olusturulma ASC, h.id ASC" in OLAY_GECMISI_SORGUSU
    assert "LIMIT %s" in OLAY_GECMISI_SORGUSU
    assert "k.kullanici_adi" in OLAY_GECMISI_SORGUSU
    assert "parola" not in OLAY_GECMISI_SORGUSU          # kullanıcı tablosundan yalnızca ad okunur


def test_baglanti_salt_okunur_ve_tutarli_goruntude_acilir(sahte_baglanti):
    analistin_olay_detayini_getir(ADRES, 7, 5)
    (baglanti,) = sahte_baglanti.baglantilar
    assert baglanti.read_only is True
    assert baglanti.isolation_level == psycopg.IsolationLevel.REPEATABLE_READ


def test_gecmis_siniri_asilirsa_kisaltildi_isaretlenir_ve_fazla_satir_atilir(sahte_baglanti):
    sahte_baglanti.hareket_satirlari = [
        (i, "not_eklendi", f"not {i}", "analist1", HAREKET_ZAMANI + timedelta(seconds=i))
        for i in range(1, OLAY_GECMISI_LIMITI + 2)          # sınırdan 1 fazla satır geldi
    ]
    sonuc = analistin_olay_detayini_getir(ADRES, 7, 5)
    assert len(sonuc["hareketler"]) == OLAY_GECMISI_LIMITI
    assert sonuc["hareketler"][0]["id"] == 1 and sonuc["hareketler"][-1]["id"] == OLAY_GECMISI_LIMITI
    assert sonuc["hareketler_kisaltildi"] is True


def test_gecmis_tam_sinirdaysa_kisaltildi_degil(sahte_baglanti):
    sahte_baglanti.hareket_satirlari = [
        (i, "not_eklendi", "n", "analist1", HAREKET_ZAMANI) for i in range(1, OLAY_GECMISI_LIMITI + 1)
    ]
    sonuc = analistin_olay_detayini_getir(ADRES, 7, 5)
    assert len(sonuc["hareketler"]) == OLAY_GECMISI_LIMITI and sonuc["hareketler_kisaltildi"] is False


def test_gecmis_siniri_parametre_ile_degistirilebilir(sahte_baglanti):
    sahte_baglanti.hareket_satirlari = [(i, "not_eklendi", "n", "a", HAREKET_ZAMANI) for i in range(1, 5)]
    sonuc = analistin_olay_detayini_getir(ADRES, 7, 5, gecmis_limiti=3)
    assert len(sonuc["hareketler"]) == 3 and sonuc["hareketler_kisaltildi"] is True
    assert sahte_baglanti.sorgular[1][1] == (5, 7, 4)


@pytest.mark.parametrize("olay_id", [0, -1, 2**63, 10**30])
def test_aralik_disi_olay_id_baglanti_acmadan_none(sahte_baglanti, olay_id):
    """bigint dışı bir id PostgreSQL'de DataError (503) üretirdi; böyle bir olay olamayacağı için 404 gibi davranır."""
    assert analistin_olay_detayini_getir(ADRES, 7, olay_id) is None
    assert sahte_baglanti.adresler == [] and sahte_baglanti.sorgular == []


@pytest.mark.parametrize("analist_id", [0, -1, 2**63])
def test_aralik_disi_analist_id_baglanti_acmadan_none(sahte_baglanti, analist_id):
    assert analistin_olay_detayini_getir(ADRES, analist_id, 5) is None
    assert sahte_baglanti.adresler == [] and sahte_baglanti.sorgular == []


@pytest.mark.parametrize("gecersiz", [None, "5", 5.0, True, [5]])
def test_kimlik_tam_sayi_degilse_valueerror_ve_baglanti_yok(sahte_baglanti, gecersiz):
    for analist, olay in ((gecersiz, 5), (7, gecersiz)):
        with pytest.raises(ValueError):
            analistin_olay_detayini_getir(ADRES, analist, olay)
    assert sahte_baglanti.adresler == []


@pytest.mark.parametrize("sinir", [0, -1, None, "5", True])
def test_gecmis_siniri_gecersizse_valueerror(sahte_baglanti, sinir):
    with pytest.raises(ValueError):
        analistin_olay_detayini_getir(ADRES, 7, 5, gecmis_limiti=sinir)
    assert sahte_baglanti.adresler == []


# ======================================================================
# Bölüm 2: rota ve şablon (sahte veritabanı katmanı)
# ======================================================================

def ornek_detay(id=5, atanan_id=2, hareketler=(), kisaltildi=False, **olay_alani):
    olay = {"id": id, "olay_turu": "port_scan", "kaynak_ip": "203.0.113.5", "hedef_ip": "10.0.0.2",
            "cihaz_adi": "demo-fw-01", "durum": "inceleniyor", "tekrar_sayisi": 3,
            "ilk_gorulme": ILK, "son_gorulme": SON, "olay_zamani": ALARM}
    olay.update(olay_alani)
    return {"olay": olay, "atanan_id": atanan_id, "hareketler": list(hareketler), "hareketler_kisaltildi": kisaltildi}


def hareket(id=1, islem_turu="not_eklendi", aciklama="bir not", kullanici_adi="analist1", zaman=HAREKET_ZAMANI):
    return {"id": id, "islem_turu": islem_turu, "aciklama": aciklama,
            "kullanici_adi": kullanici_adi, "olusturulma": zaman}


@pytest.fixture
def sistem(monkeypatch):
    """Sahte kullanıcı tablosu (1 yönetici, 2 ve 3 analist) ve sahte detay sorgusu."""
    durum = type("Durum", (), {})()
    durum.tablo = {
        1: {"id": 1, "kullanici_adi": "yonetici1", "yetki": 1},
        2: {"id": 2, "kullanici_adi": "analist1", "yetki": 0},
        3: {"id": 3, "kullanici_adi": "analist2", "yetki": 0},
    }
    durum.olaylar = []              # ornek_detay(...) sözlükleri (atanan_id ile)
    durum.detay_cagrilari = []      # (adres, analist_id, olay_id)
    durum.kullanici_cagrilari = []
    durum.liste_cagrilari = []

    def sahte_giris(database_url, kullanici_adi, parola):
        for k in durum.tablo.values():
            if k["kullanici_adi"] == kullanici_adi and PAROLALAR.get(kullanici_adi) == parola:
                return dict(k)
        return None

    def sahte_kullanici(url, kimlik):
        durum.kullanici_cagrilari.append(kimlik)
        return dict(durum.tablo[kimlik]) if kimlik in durum.tablo else None

    def sahte_detay(database_url, analist_id, olay_id, **ayar):
        durum.detay_cagrilari.append((database_url, analist_id, olay_id))
        for o in durum.olaylar:
            if o["olay"]["id"] == olay_id and o["atanan_id"] == analist_id:
                return {k: v for k, v in o.items() if k != "atanan_id"}
        return None

    def sahte_liste(database_url, analist_id, limit=50):
        durum.liste_cagrilari.append(analist_id)
        return [{"id": o["olay"]["id"], "olay_turu": o["olay"]["olay_turu"], "kaynak_ip": o["olay"]["kaynak_ip"],
                 "hedef_ip": o["olay"]["hedef_ip"], "cihaz_adi": o["olay"]["cihaz_adi"],
                 "durum": o["olay"]["durum"], "tekrar_sayisi": o["olay"]["tekrar_sayisi"],
                 "son_gorulme": o["olay"]["son_gorulme"]}
                for o in durum.olaylar if o["atanan_id"] == analist_id]

    monkeypatch.setattr("src.api.web.giris_isle", sahte_giris)
    monkeypatch.setattr("src.api.web.kullanici_getir", sahte_kullanici)
    monkeypatch.setattr("src.api.web.analistin_olay_detayini_getir", sahte_detay)
    monkeypatch.setattr("src.api.web.analistin_olaylarini_getir", sahte_liste)
    monkeypatch.setattr("src.api.web.son_olaylari_getir", lambda url: [])
    return durum


def uygulama_yap(**ekstra):
    ayar = {"API_KEY": API_ANAHTARI, "DATABASE_URL": DB_ADRESI, "SECRET_KEY": SECRET_KEY,
            "SESSION_COOKIE_SECURE": False}   # test istemcisi düz HTTP kullanır
    ayar.update(ekstra)
    return create_app(ayar)


@pytest.fixture
def istemci(sistem):
    return uygulama_yap().test_client()


def csrf_al(istemci):
    govde = istemci.get("/giris").get_data(as_text=True)
    return re.search(r'name="csrf_token" value="([0-9a-f]{64})"', govde).group(1)


def giris_yap(istemci, kullanici_adi):
    return istemci.post("/giris", data={"kullanici_adi": kullanici_adi, "parola": PAROLALAR[kullanici_adi],
                                        "csrf_token": csrf_al(istemci)})


def detay_sayfasi(istemci, olay_id=5, kullanici_adi="analist1", **istek):
    giris_yap(istemci, kullanici_adi)
    return istemci.get(f"/analist/olay/{olay_id}", **istek)


def alanlar(govde):
    """Olay bilgi listesini {etiket: metin} olarak döndürür (etiketler sıyrılır)."""
    return {re.sub(r"<[^>]+>", "", e).strip(): re.sub(r"<[^>]+>", "", d).strip()
            for e, d in re.findall(r"<dt[^>]*>(.*?)</dt>\s*<dd[^>]*>(.*?)</dd>", govde, re.S)}


def gecmis_satirlari(govde):
    """Geçmiş tablosunun gövde satırlarını [[hücre, ...], ...] olarak döndürür (etiketler sıyrılır)."""
    tbody = re.search(r"<tbody>(.*?)</tbody>", govde, re.S).group(1)
    return [[re.sub(r"<[^>]+>", "", h).strip() for h in re.findall(r"<td>(.*?)</td>", satir, re.S)]
            for satir in re.findall(r"<tr>(.*?)</tr>", tbody, re.S)]


# ---------- rota tanımı ----------

def test_rota_yalnizca_get_kabul_eder():
    kurallar = [k for k in uygulama_yap().url_map.iter_rules() if k.rule == "/analist/olay/<int:olay_id>"]
    assert len(kurallar) == 1
    assert kurallar[0].methods <= {"GET", "HEAD", "OPTIONS"}


# ---------- bayrak kapalı: rota devre dışı, hiçbir sorgu atılmaz ----------

@pytest.mark.parametrize("deger", [None, "", "0", "false", "evet", "off"])
def test_bayrak_kapaliyken_giris_yapmis_analist_icin_404_ve_hicbir_sorgu_yok(istemci, sistem, monkeypatch, deger):
    if deger is not None:
        monkeypatch.setenv("ANALYST_EVENTS_ENABLED", deger)
    sistem.olaylar = [ornek_detay()]
    giris_yap(istemci, "analist1")
    sistem.kullanici_cagrilari.clear()
    yanit = istemci.get("/analist/olay/5")
    govde = yanit.get_data(as_text=True)
    assert yanit.status_code == 404 and "Olay bulunamadı" in govde
    assert "demo-fw-01" not in govde and "203.0.113.5" not in govde
    assert sistem.detay_cagrilari == [] and sistem.kullanici_cagrilari == []


def test_bayrak_kapaliyken_oturumsuz_da_404(istemci, sistem):
    yanit = istemci.get("/analist/olay/5")
    assert yanit.status_code == 404
    assert sistem.detay_cagrilari == [] and sistem.kullanici_cagrilari == []


def test_bayrak_kapaliyken_veritabani_bozuk_olsa_bile_404(istemci, monkeypatch):
    def patlat(*a, **k):
        raise psycopg.OperationalError(SIR)

    monkeypatch.setattr("src.api.web.analistin_olay_detayini_getir", patlat)
    monkeypatch.setattr("src.api.web.kullanici_getir", patlat)
    yanit = istemci.get("/analist/olay/5")
    assert yanit.status_code == 404 and "cok-gizli-sifre" not in yanit.get_data(as_text=True)


def test_bayrak_kapaliyken_mevcut_analist_sayfasi_ayni_calisir(istemci, sistem):
    sistem.olaylar = [ornek_detay()]
    giris_yap(istemci, "analist1")
    govde = istemci.get("/analist").get_data(as_text=True)
    assert "Planlanan İşlemler" in govde and "/analist/olay/" not in govde and sistem.liste_cagrilari == []


# ---------- yetkilendirme (bayrak açık) ----------

def test_oturumsuz_kullanici_girise_yonlenir_ve_sorgu_atilmaz(istemci, sistem, bayrak_acik):
    sistem.olaylar = [ornek_detay()]
    yanit = istemci.get("/analist/olay/5")
    assert yanit.status_code == 302 and yanit.headers["Location"].endswith("/giris")
    assert "demo-fw-01" not in yanit.get_data(as_text=True)
    assert sistem.detay_cagrilari == []


@pytest.mark.parametrize("sahte_kimlik", ["2", 2.0, True, None, [2], {"id": 2}])
def test_oturumdaki_kimlik_tam_sayi_degilse_girise_yonlenir(istemci, sistem, bayrak_acik, sahte_kimlik):
    sistem.olaylar = [ornek_detay()]
    with istemci.session_transaction() as oturum:
        oturum["kullanici_id"] = sahte_kimlik
    yanit = istemci.get("/analist/olay/5")
    assert yanit.status_code == 302 and yanit.headers["Location"].endswith("/giris")
    assert sistem.detay_cagrilari == []


def test_yonetici_kendi_sayfasina_yonlenir_ve_olay_gormez(istemci, sistem, bayrak_acik):
    sistem.olaylar = [ornek_detay(atanan_id=1)]            # olay yöneticiye "atanmış" olsa bile
    yanit = detay_sayfasi(istemci, 5, "yonetici1")
    assert yanit.status_code == 302 and yanit.headers["Location"].endswith("/yonetici")
    assert "demo-fw-01" not in yanit.get_data(as_text=True)
    assert sistem.detay_cagrilari == []


def test_silinen_ya_da_pasif_kullanicinin_eski_oturumu_olay_gormez(istemci, sistem, bayrak_acik):
    sistem.olaylar = [ornek_detay()]
    giris_yap(istemci, "analist1")
    del sistem.tablo[2]                                     # hesap pasifleştirildi / silindi
    yanit = istemci.get("/analist/olay/5")
    assert yanit.status_code == 302 and yanit.headers["Location"].endswith("/giris")
    assert sistem.detay_cagrilari == []


def test_yetki_dogrulugu_her_istekte_veritabanindan_gelir(istemci, sistem, bayrak_acik):
    sistem.olaylar = [ornek_detay()]
    giris_yap(istemci, "analist1")
    assert istemci.get("/analist/olay/5").status_code == 200
    sistem.tablo[2]["yetki"] = 1                            # sonradan yönetici yapıldı
    sistem.detay_cagrilari.clear()
    yanit = istemci.get("/analist/olay/5")
    assert yanit.status_code == 302 and yanit.headers["Location"].endswith("/yonetici")
    assert sistem.detay_cagrilari == []


# ---------- analist kendi olayını görür; başkasınınki ve olmayan aynı 404 ----------

def test_analist_kendi_olayinin_detayini_gorur(istemci, sistem, bayrak_acik):
    sistem.olaylar = [ornek_detay(id=5)]
    yanit = detay_sayfasi(istemci, 5)
    govde = yanit.get_data(as_text=True)
    assert yanit.status_code == 200
    assert "Olay #5" in govde
    assert alanlar(govde) == {
        "Olay türü": "port_scan", "Durum": "İnceleniyor", "Cihaz": "demo-fw-01",
        "Kaynak IP": "203.0.113.5", "Hedef IP": "10.0.0.2", "Tekrar sayısı": "3",
        "İlk görülme": "2026-11-24 13:00:00", "Son görülme": "2026-11-24 13:58:18",
        "İlk alarm zamanı": "2026-11-24 13:00:05",
    }
    assert "UTC+03:00" in govde
    assert sistem.detay_cagrilari == [(DB_ADRESI, 2, 5)]


def test_hedef_ip_yoksa_tire_gosterilir(istemci, sistem, bayrak_acik):
    sistem.olaylar = [ornek_detay(olay_turu="ssh_brute_force", hedef_ip=None)]
    assert alanlar(detay_sayfasi(istemci).get_data(as_text=True))["Hedef IP"] == "-"


def test_baskasinin_olayi_ile_olmayan_olay_ayni_404(istemci, sistem, bayrak_acik):
    sistem.olaylar = [ornek_detay(id=5, atanan_id=2), ornek_detay(id=6, atanan_id=3, cihaz_adi="baskasinin-cihazi",
                                                                   kaynak_ip="198.51.100.66")]
    giris_yap(istemci, "analist1")
    baskasinin = istemci.get("/analist/olay/6")
    olmayan = istemci.get("/analist/olay/99")
    assert baskasinin.status_code == olmayan.status_code == 404
    assert baskasinin.get_data() == olmayan.get_data()              # gövde birebir aynı: varlık sızmaz
    assert baskasinin.headers.get("Content-Type") == olmayan.headers.get("Content-Type")
    govde = baskasinin.get_data(as_text=True)
    assert "baskasinin-cihazi" not in govde and "198.51.100.66" not in govde
    assert "Olay bulunamadı" in govde
    assert [c[1] for c in sistem.detay_cagrilari] == [2, 2]          # her iki istekte de oturumdaki analist


def test_baska_analist_kendi_oturumuyla_yalnizca_kendi_olayini_gorur(istemci, sistem, bayrak_acik):
    sistem.olaylar = [ornek_detay(id=5, atanan_id=2, cihaz_adi="analist1-cihazi"),
                      ornek_detay(id=6, atanan_id=3, cihaz_adi="analist2-cihazi")]
    ikinci = uygulama_yap().test_client()
    giris_yap(istemci, "analist1")
    giris_yap(ikinci, "analist2")
    assert istemci.get("/analist/olay/5").status_code == 200 and istemci.get("/analist/olay/6").status_code == 404
    assert ikinci.get("/analist/olay/6").status_code == 200 and ikinci.get("/analist/olay/5").status_code == 404
    assert "analist1-cihazi" not in ikinci.get("/analist/olay/6").get_data(as_text=True)


def test_analist_kimligi_url_form_baslik_ve_cerezden_alinmaz(istemci, sistem, bayrak_acik):
    sistem.olaylar = [ornek_detay(id=5, atanan_id=2), ornek_detay(id=6, atanan_id=3, cihaz_adi="baskasinin-cihazi")]
    giris_yap(istemci, "analist1")
    istemci.set_cookie("kullanici_id", "3")
    istemci.set_cookie("analist_id", "3")
    sorgu = "?analist_id=3&kullanici_id=3&atanan_id=3&id=3&user=3"
    basliklar = {"X-Kullanici-Id": "3", "X-Analist-Id": "3", "X-Forwarded-User": "analist2"}
    yanit = istemci.get("/analist/olay/6" + sorgu, headers=basliklar)
    assert yanit.status_code == 404 and "baskasinin-cihazi" not in yanit.get_data(as_text=True)
    yanit = istemci.get("/analist/olay/5" + sorgu, headers=basliklar)
    assert yanit.status_code == 200
    assert [c[1] for c in sistem.detay_cagrilari] == [2, 2]


@pytest.mark.parametrize("adres", ["/analist/olay/abc", "/analist/olay/-1", "/analist/olay/1.5", "/analist/olay/",
                                   "/analist/olay", "/analist/olay/5/", "/analist/olay/5/notlar", "/analist/olaylar/5"])
def test_gecersiz_adresler_404_ve_sorgu_yok(istemci, sistem, bayrak_acik, adres):
    sistem.olaylar = [ornek_detay()]
    giris_yap(istemci, "analist1")
    assert istemci.get(adres).status_code == 404
    assert sistem.detay_cagrilari == []


@pytest.mark.parametrize("yontem", ["post", "put", "patch", "delete"])
def test_detay_sayfasi_yazma_yontemlerini_kabul_etmez(istemci, sistem, bayrak_acik, yontem):
    sistem.olaylar = [ornek_detay()]
    giris_yap(istemci, "analist1")
    csrf = re.search(r'name="csrf_token" value="([0-9a-f]{64})"',
                     istemci.get("/analist/olay/5").get_data(as_text=True)).group(1)
    sistem.detay_cagrilari.clear()
    yanit = getattr(istemci, yontem)("/analist/olay/5", data={"csrf_token": csrf, "durum": "kapatildi", "aciklama": "x"})
    assert yanit.status_code == 405
    assert sistem.detay_cagrilari == []


# ---------- geçmiş tablosu ----------

def test_gecmis_eskiden_yeniye_verilen_sirada_ve_alanlariyla_gosterilir(istemci, sistem, bayrak_acik):
    # Hareket id'leri (41, 17, 99) bilerek sıra numarasından (1, 2, 3) farklı: "Sıra" sütunu id değil, sıradır.
    sistem.olaylar = [ornek_detay(hareketler=[
        hareket(41, "incelemeye_baslandi", None, "analist1", HAREKET_ZAMANI),
        hareket(17, "not_eklendi", "Kaynak IP tanıdık.", "analist1", HAREKET_ZAMANI + timedelta(minutes=5)),
        hareket(99, "kapatildi", "Planlı tarama.", "analist1", HAREKET_ZAMANI + timedelta(hours=1)),
    ])]
    govde = detay_sayfasi(istemci).get_data(as_text=True)
    for baslik in ("Sıra", "Zaman", "İşlem", "Kullanıcı", "Açıklama"):
        assert baslik in govde
    assert gecmis_satirlari(govde) == [
        ["1", "2026-11-25 10:30:00", "İncelemeye başlandı", "analist1", "-"],
        ["2", "2026-11-25 10:35:00", "Not eklendi", "analist1", "Kaynak IP tanıdık."],
        ["3", "2026-11-25 11:30:00", "Olay kapatıldı", "analist1", "Planlı tarama."],
    ]
    assert "Bu olay için henüz kayıtlı işlem yok." not in govde


def test_sablon_gelen_sirayi_degistirmez(istemci, sistem, bayrak_acik):
    sistem.olaylar = [ornek_detay(hareketler=[
        hareket(9, "not_eklendi", "ikinci verilen", zaman=HAREKET_ZAMANI + timedelta(days=1)),
        hareket(3, "not_eklendi", "birinci verilen", zaman=HAREKET_ZAMANI),
    ])]
    satirlar = gecmis_satirlari(detay_sayfasi(istemci).get_data(as_text=True))
    assert [s[4] for s in satirlar] == ["ikinci verilen", "birinci verilen"]   # sıralama SQL'in işi


def test_gecmis_bossa_mesaj_gosterilir(istemci, sistem, bayrak_acik):
    sistem.olaylar = [ornek_detay(durum="atandi")]
    govde = detay_sayfasi(istemci).get_data(as_text=True)
    assert "Bu olay için henüz kayıtlı işlem yok." in govde
    assert "<tbody>" not in govde


def test_gecmis_kisaltildiysa_uyari_gosterilir(istemci, sistem, bayrak_acik):
    sistem.olaylar = [ornek_detay(hareketler=[hareket()], kisaltildi=True)]
    govde = detay_sayfasi(istemci).get_data(as_text=True)
    assert f"yalnızca en eski {OLAY_GECMISI_LIMITI} kayıt gösteriliyor" in govde
    sistem.olaylar = [ornek_detay(hareketler=[hareket()], kisaltildi=False)]
    govde = istemci.get("/analist/olay/5").get_data(as_text=True)
    assert "yalnızca en eski" not in govde


def test_cok_satirli_aciklama_satir_sonlariyla_gosterilir(istemci, sistem, bayrak_acik):
    sistem.olaylar = [ornek_detay(hareketler=[hareket(aciklama="birinci\nikinci\r\nüçüncü")])]
    govde = detay_sayfasi(istemci).get_data(as_text=True)
    assert "birinci<br>ikinci<br>üçüncü" in govde


def test_satir_sonlu_aciklamada_html_yine_kacislanir(istemci, sistem, bayrak_acik):
    sistem.olaylar = [ornek_detay(hareketler=[hareket(aciklama="<b>a</b>\n<i>b</i>")])]
    govde = detay_sayfasi(istemci).get_data(as_text=True)
    assert "&lt;b&gt;a&lt;/b&gt;<br>&lt;i&gt;b&lt;/i&gt;" in govde
    assert "<b>a</b>" not in govde and "<i>b</i>" not in govde


@pytest.mark.parametrize("islem, etiket", [
    ("incelemeye_baslandi", "İncelemeye başlandı"), ("not_eklendi", "Not eklendi"), ("kapatildi", "Olay kapatıldı"),
])
def test_islem_turu_etiketleri(istemci, sistem, bayrak_acik, islem, etiket):
    sistem.olaylar = [ornek_detay(hareketler=[hareket(islem_turu=islem)])]
    assert gecmis_satirlari(detay_sayfasi(istemci).get_data(as_text=True))[0][2] == etiket


def test_bilinmeyen_islem_turu_ham_ama_kacislanmis(istemci, sistem, bayrak_acik):
    sistem.olaylar = [ornek_detay(hareketler=[hareket(islem_turu=SCRIPT)])]
    govde = detay_sayfasi(istemci).get_data(as_text=True)
    assert gecmis_satirlari(govde)[0][2] == SCRIPT_KACIS
    assert SCRIPT not in govde


@pytest.mark.parametrize("durum, etiket", [
    ("beklemede", "Beklemede"), ("atandi", "Atandı"), ("inceleniyor", "İnceleniyor"), ("kapatildi", "Kapatıldı"),
])
def test_durum_etiketleri(istemci, sistem, bayrak_acik, durum, etiket):
    sistem.olaylar = [ornek_detay(durum=durum)]
    assert alanlar(detay_sayfasi(istemci).get_data(as_text=True))["Durum"] == etiket


def test_bilinmeyen_durum_ham_ama_kacislanmis(istemci, sistem, bayrak_acik):
    sistem.olaylar = [ornek_detay(durum="yeni_durum")]
    assert alanlar(detay_sayfasi(istemci).get_data(as_text=True))["Durum"] == "yeni_durum"


# ---------- kaçışlama (XSS) ----------

@pytest.mark.parametrize("alan", ["olay_turu", "kaynak_ip", "hedef_ip", "cihaz_adi", "durum"])
def test_olay_alanlari_kacislanir(istemci, sistem, bayrak_acik, alan):
    sistem.olaylar = [ornek_detay(**{alan: SCRIPT})]
    govde = detay_sayfasi(istemci).get_data(as_text=True)
    assert SCRIPT not in govde and SCRIPT_KACIS in govde


@pytest.mark.parametrize("alan", ["islem_turu", "aciklama", "kullanici_adi"])
def test_gecmis_alanlari_kacislanir(istemci, sistem, bayrak_acik, alan):
    sistem.olaylar = [ornek_detay(hareketler=[hareket(**{alan: SCRIPT})])]
    govde = detay_sayfasi(istemci).get_data(as_text=True)
    assert SCRIPT not in govde and SCRIPT_KACIS in govde


def test_oznitelik_kirma_denemeleri_etkisiz(istemci, sistem, bayrak_acik):
    kotu = '"><img src=x onerror=alert(1)>'
    sistem.olaylar = [ornek_detay(cihaz_adi=kotu, hareketler=[hareket(aciklama=kotu, kullanici_adi=kotu)])]
    govde = detay_sayfasi(istemci).get_data(as_text=True)
    assert "<img" not in govde
    assert govde.count("&#34;&gt;&lt;img src=x onerror=alert(1)&gt;") == 3      # cihaz, açıklama, kullanıcı: üçü de kaçışlı


def test_sablonlarda_safe_filtresi_ve_otomatik_kacis_kapatma_yok():
    klasor = Path(__file__).resolve().parents[1] / "src" / "api" / "templates"
    for ad in ("olay_detay.html", "analist.html"):
        sablon = (klasor / ad).read_text(encoding="utf-8")
        assert "safe" not in sablon and "autoescape" not in sablon and "Markup" not in sablon, ad


def test_web_py_yeni_rotada_markup_kullanmaz():
    kaynak = (Path(__file__).resolve().parents[1] / "src" / "api" / "web.py").read_text(encoding="utf-8")
    assert "Markup" not in kaynak and "|safe" not in kaynak and "render_template_string" not in kaynak


# ---------- görünüm ----------

def test_sayfa_temel_tasarimi_kullanir_ve_geri_baglantisi_var(istemci, sistem, bayrak_acik):
    sistem.olaylar = [ornek_detay(hareketler=[hareket()])]
    govde = detay_sayfasi(istemci).get_data(as_text=True)
    assert 'name="viewport"' in govde and "bootstrap.min.css" in govde            # temel.html
    assert "Çıkış yap" in govde and "analist1" in govde                            # gezinme çubuğu
    assert 'class="table-responsive"' in govde and "table table-striped table-sm" in govde
    assert 'href="/analist"' in govde and "Atanan olaylarıma dön" in govde
    assert 'lang="tr"' in govde


@pytest.mark.parametrize("durum", ["kapatildi", "beklemede"])
def test_sayfa_salt_okunur_islem_formu_ve_dugmesi_yok(istemci, sistem, bayrak_acik, durum):
    # 'atandi' (İncelemeye Başla) ve 'inceleniyor' (Not Ekle) durumlarında işlem formu VARDIR; onlar
    # tests/test_analist_incelemeye_basla.py ve tests/test_analist_not_ekle.py dosyalarında sınanır.
    sistem.olaylar = [ornek_detay(hareketler=[hareket()], durum=durum)]
    govde = detay_sayfasi(istemci).get_data(as_text=True)
    assert sayim(govde, "<form") == 1 and 'action="/cikis"' in govde              # yalnızca gezinme çubuğundaki çıkış
    assert sayim(govde, "<button") == 1
    assert "<textarea" not in govde and "<input" not in dil_formsuz(govde).replace('<input type="hidden" name="csrf_token"', "")
    for yazma_metni in ("İncelemeye başla<", "Not ekle<", "Kapat<", "Yeniden ata", "Durumu değiştir", "Kaydet"):
        assert yazma_metni not in govde
    assert "salt okunur" in govde.lower()


def test_guvenlik_basliklari_detay_sayfasinda_da_var(istemci, sistem, bayrak_acik):
    sistem.olaylar = [ornek_detay()]
    yanit = detay_sayfasi(istemci)
    assert yanit.headers["Cache-Control"] == "no-store"
    assert "default-src 'self'" in yanit.headers["Content-Security-Policy"]
    assert yanit.headers["X-Frame-Options"] == "DENY"


# ---------- liste sayfasındaki "Detay" bağlantısı ----------

def test_liste_her_olay_icin_detay_baglantisi_gosterir(istemci, sistem, bayrak_acik):
    sistem.olaylar = [ornek_detay(id=9), ornek_detay(id=4), ornek_detay(id=7, atanan_id=3)]
    giris_yap(istemci, "analist1")
    govde = istemci.get("/analist").get_data(as_text=True)
    tbody = re.search(r"<tbody>(.*?)</tbody>", govde, re.S).group(1)
    assert re.findall(r'<a [^>]*href="([^"]*)"[^>]*>\s*Detay\s*</a>', tbody) == ["/analist/olay/9", "/analist/olay/4"]
    assert "Ayrıntı" in govde                                                      # sütun başlığı
    assert "/analist/olay/7" not in govde                                         # başkasının olayına bağlantı yok
    assert "<form" not in tbody and "<button" not in tbody


def test_liste_bos_ya_da_ozellik_kapaliyken_detay_baglantisi_yok(istemci, sistem, bayrak_acik, monkeypatch):
    giris_yap(istemci, "analist1")
    assert "/analist/olay/" not in istemci.get("/analist").get_data(as_text=True)
    monkeypatch.delenv("ANALYST_EVENTS_ENABLED")
    sistem.olaylar = [ornek_detay()]
    assert "/analist/olay/" not in istemci.get("/analist").get_data(as_text=True)


def test_detay_baglantisi_gercekten_detay_sayfasina_gider(istemci, sistem, bayrak_acik):
    sistem.olaylar = [ornek_detay(id=5)]
    giris_yap(istemci, "analist1")
    adres = re.search(r'href="(/analist/olay/\d+)"', istemci.get("/analist").get_data(as_text=True)).group(1)
    assert istemci.get(adres).status_code == 200


# ---------- veritabanı hataları ----------

@pytest.mark.parametrize("hata_sinifi", [
    psycopg.OperationalError, psycopg.errors.DataError, psycopg.errors.UndefinedColumn,
    psycopg.errors.UndefinedTable, psycopg.errors.InsufficientPrivilege, psycopg.errors.LockNotAvailable,
])
def test_detay_sorgusunda_veritabani_hatasi_503_sir_yok(istemci, monkeypatch, caplog, bayrak_acik, hata_sinifi):
    giris_yap(istemci, "analist1")

    def patlat(*a, **k):
        raise hata_sinifi(SIR)

    monkeypatch.setattr("src.api.web.analistin_olay_detayini_getir", patlat)
    with caplog.at_level(logging.DEBUG):
        yanit = istemci.get("/analist/olay/5")
    govde = yanit.get_data(as_text=True)
    assert yanit.status_code == 503 and "Hizmet kullanılamıyor" in govde
    for metin in (govde, caplog.text):
        assert "cok-gizli-sifre" not in metin and DB_ADRESI not in metin and "connection failed" not in metin
    for ic_ayrinti in ("olay_hareketleri", "atanan_id", "UndefinedTable", "Traceback", "SELECT"):
        assert ic_ayrinti not in govde
    assert hata_sinifi.__name__ in caplog.text           # sunucu logunda yalnızca sınıf adı + SQLSTATE


def test_kullanici_okunurken_veritabani_hatasi_503_ve_detay_sorgusu_yok(istemci, sistem, monkeypatch, bayrak_acik):
    giris_yap(istemci, "analist1")

    def patlat(*a):
        raise psycopg.OperationalError(SIR)

    monkeypatch.setattr("src.api.web.kullanici_getir", patlat)
    yanit = istemci.get("/analist/olay/5")
    assert yanit.status_code == 503 and "cok-gizli-sifre" not in yanit.get_data(as_text=True)
    assert sistem.detay_cagrilari == []


def test_psycopg_disindaki_hatalar_gizlenmez(istemci, monkeypatch, bayrak_acik):
    """Beklenmeyen (psycopg dışı) hata 503'e çevrilmez: programlama hatası sessizce yutulmasın."""
    giris_yap(istemci, "analist1")

    def patlat(*a, **k):
        raise RuntimeError("beklenmeyen")

    monkeypatch.setattr("src.api.web.analistin_olay_detayini_getir", patlat)
    istemci.application.testing = False
    assert istemci.get("/analist/olay/5").status_code == 500


# ---------- mevcut sayfalar bozulmadı ----------

def test_yonetici_paneli_ve_analist_listesi_degismedi(istemci, sistem, bayrak_acik):
    sistem.olaylar = [ornek_detay(id=5)]
    giris_yap(istemci, "yonetici1")
    assert istemci.get("/yonetici").status_code == 200
    assert istemci.get("/analist").status_code == 302
    yeni = uygulama_yap().test_client()
    giris_yap(yeni, "analist1")
    assert yeni.get("/analist").status_code == 200 and yeni.get("/yonetici").status_code == 302


# ======================================================================
# Bölüm 3: gerçek SQL ve uçtan uca (yalnızca izole test veritabanı)
# ======================================================================

TEST_URL = os.environ.get("TEST_DATABASE_URL")
ADMIN_URL = os.environ.get("TEST_ADMIN_DATABASE_URL")
veritabani_gerekli = pytest.mark.skipif(
    not (TEST_URL and ADMIN_URL),
    reason="TEST_DATABASE_URL ve TEST_ADMIN_DATABASE_URL tanımlı değil (gerçek SQL testleri atlandı)",
)
TEST_CIHAZ = "test-fw-01"
ON_EK = "test_detay_"
SAHTE_HASH = "$argon2id$v=19$m=1024,t=1,p=1$c2FodGVfdHV6$c2FodGVfaGFzaF9kZWdlcmk"


@pytest.fixture
def gercek_db():
    """003 uygulanmamışsa gerçek SQL testleri atlanır."""
    with psycopg.connect(ADMIN_URL) as conn:
        var = conn.execute("SELECT to_regclass('public.olay_hareketleri')").fetchone()[0]
    if var is None:
        pytest.skip("olay_hareketleri tablosu yok: 003_olay_hareketleri.sql bu test veritabanına uygulanmamış")


@pytest.fixture
def kullanici_uret(gercek_db):
    """Test kullanıcıları üretir; bitince geçmiş satırlarını siler ve hesapları pasifleştirir."""
    olusturulan = []

    def uret(yetki=0, aktif=True):
        ad = ON_EK + uuid.uuid4().hex[:12]
        with psycopg.connect(ADMIN_URL) as conn:
            kimlik = conn.execute(
                "INSERT INTO kullanicilar (kullanici_adi, parola_hash, yetki, aktif_mi)"
                " VALUES (%s, %s, %s, %s) RETURNING id", (ad, SAHTE_HASH, yetki, aktif)
            ).fetchone()[0]
        olusturulan.append(kimlik)
        return kimlik, ad

    yield uret

    with psycopg.connect(ADMIN_URL) as conn:
        conn.execute("DELETE FROM public.olay_hareketleri WHERE kullanici_id = ANY(%s)", (olusturulan,))
        conn.execute("UPDATE kullanicilar SET aktif_mi = FALSE WHERE id = ANY(%s)", (olusturulan,))


def olay_olustur(olay_turu="port_scan", kaynak_ip="198.51.100.7"):
    simdi = datetime.now(timezone.utc)
    parmak_izi = hashlib.sha256(uuid.uuid4().bytes).hexdigest()
    with psycopg.connect(TEST_URL) as conn:
        cihaz_id = conn.execute("SELECT id FROM cihazlar WHERE cihaz_adi = %s", (TEST_CIHAZ,)).fetchone()[0]
        return conn.execute(
            """INSERT INTO olaylar (cihaz_id, kaynak_ip, hedef_ip, olay_turu, fingerprint,
                                    ilk_gorulme, son_gorulme, olay_zamani)
               VALUES (%s, %s, %s, %s, %s, %s, %s, %s) RETURNING id""",
            (cihaz_id, kaynak_ip, "192.0.2.50" if olay_turu == "port_scan" else None,
             olay_turu, parmak_izi, simdi - timedelta(minutes=5), simdi, simdi - timedelta(minutes=5)),
        ).fetchone()[0]


def olay_hazirla(analist, durum="atandi", **kwargs):
    olay = olay_olustur(**kwargs)
    if durum != "beklemede":
        with psycopg.connect(TEST_URL) as conn:
            conn.execute("UPDATE olaylar SET atanan_id = %s, durum = %s WHERE id = %s", (analist, durum, olay))
    return olay


def hareket_yaz(olay, kullanici, islem_turu, aciklama, zaman):
    """Geçmişe, zamanı belirlenmiş bir satır ekler (yönetici hesabı; olusturulma siber_api ile verilemez)."""
    with psycopg.connect(ADMIN_URL) as conn:
        return conn.execute(
            "INSERT INTO public.olay_hareketleri (olay_id, kullanici_id, islem_turu, aciklama, olusturulma)"
            " VALUES (%s, %s, %s, %s, %s) RETURNING id", (olay, kullanici, islem_turu, aciklama, zaman)
        ).fetchone()[0]


TABAN = datetime(2021, 3, 4, 12, 0, 0, tzinfo=timezone.utc)


@veritabani_gerekli
def test_gercek_sql_kendi_olayinin_alanlari_dogru_tipte(kullanici_uret):
    analist, _ = kullanici_uret()
    olay = olay_hazirla(analist, "inceleniyor", olay_turu="port_scan", kaynak_ip="198.51.100.9")
    sonuc = analistin_olay_detayini_getir(TEST_URL, analist, olay)
    assert set(sonuc) == {"olay", "hareketler", "hareketler_kisaltildi"}
    o = sonuc["olay"]
    assert set(o) == {"id", "olay_turu", "kaynak_ip", "hedef_ip", "cihaz_adi", "durum", "tekrar_sayisi",
                      "ilk_gorulme", "son_gorulme", "olay_zamani"}          # atanan_id ve parmak izi sızmaz
    assert (o["id"], o["olay_turu"], o["kaynak_ip"], o["hedef_ip"]) == (olay, "port_scan", "198.51.100.9", "192.0.2.50")
    assert o["cihaz_adi"] == TEST_CIHAZ and o["durum"] == "inceleniyor"
    assert isinstance(o["tekrar_sayisi"], int) and o["tekrar_sayisi"] >= 1
    for alan in ("ilk_gorulme", "son_gorulme", "olay_zamani"):
        assert o[alan].tzinfo is not None
    assert o["ilk_gorulme"] <= o["son_gorulme"]
    assert sonuc["hareketler"] == [] and sonuc["hareketler_kisaltildi"] is False


@veritabani_gerekli
def test_gercek_sql_ssh_olayinda_hedef_ip_yok(kullanici_uret):
    analist, _ = kullanici_uret()
    olay = olay_hazirla(analist, olay_turu="ssh_brute_force")
    assert analistin_olay_detayini_getir(TEST_URL, analist, olay)["olay"]["hedef_ip"] is None


@veritabani_gerekli
def test_gercek_sql_baskasinin_beklemedeki_ve_olmayan_olay_none(kullanici_uret):
    a, _ = kullanici_uret()
    b, _ = kullanici_uret()
    benim, onun, bekleyen = olay_hazirla(a), olay_hazirla(b), olay_hazirla(a, "beklemede")
    hareket_yaz(onun, b, "incelemeye_baslandi", None, TABAN)
    assert analistin_olay_detayini_getir(TEST_URL, a, benim) is not None
    assert analistin_olay_detayini_getir(TEST_URL, a, onun) is None        # başkasının: geçmişi de gelmez
    assert analistin_olay_detayini_getir(TEST_URL, b, benim) is None
    assert analistin_olay_detayini_getir(TEST_URL, a, bekleyen) is None    # atanmamış olay kimsenin değil
    assert analistin_olay_detayini_getir(TEST_URL, b, bekleyen) is None
    assert analistin_olay_detayini_getir(TEST_URL, a, 10**12) is None
    assert analistin_olay_detayini_getir(TEST_URL, 10**12, benim) is None


@veritabani_gerekli
@pytest.mark.parametrize("olay_id", [0, -5, 2**63, 10**30])
def test_gercek_sql_aralik_disi_id_hata_vermez(kullanici_uret, olay_id):
    analist, _ = kullanici_uret()
    assert analistin_olay_detayini_getir(TEST_URL, analist, olay_id) is None


@veritabani_gerekli
def test_gercek_sql_gecmis_eskiden_yeniye_ve_esit_zamanda_id_sirasiyla(kullanici_uret):
    analist, ad = kullanici_uret()
    olay = olay_hazirla(analist, "inceleniyor")
    # Bilerek karışık sırada eklenir: en yeni önce, en eski sona, iki satır AYNI zamanda.
    yeni = hareket_yaz(olay, analist, "kapatildi", "son", TABAN + timedelta(hours=2))
    esit_1 = hareket_yaz(olay, analist, "not_eklendi", "eşit-1", TABAN + timedelta(hours=1))
    esit_2 = hareket_yaz(olay, analist, "not_eklendi", "eşit-2", TABAN + timedelta(hours=1))
    eski = hareket_yaz(olay, analist, "incelemeye_baslandi", None, TABAN)
    sonuc = analistin_olay_detayini_getir(TEST_URL, analist, olay)
    assert [h["id"] for h in sonuc["hareketler"]] == [eski, esit_1, esit_2, yeni]
    assert [h["aciklama"] for h in sonuc["hareketler"]] == [None, "eşit-1", "eşit-2", "son"]
    ilk = sonuc["hareketler"][0]
    assert set(ilk) == {"id", "islem_turu", "aciklama", "kullanici_adi", "olusturulma"}
    assert ilk["kullanici_adi"] == ad and ilk["olusturulma"] == TABAN and ilk["islem_turu"] == "incelemeye_baslandi"
    assert sonuc["hareketler_kisaltildi"] is False


@veritabani_gerekli
def test_gercek_sql_gecmiste_islemi_yapan_kullanici_adi_gelir(kullanici_uret):
    a, ad_a = kullanici_uret()
    b, ad_b = kullanici_uret()
    olay = olay_hazirla(a, "inceleniyor")
    hareket_yaz(olay, a, "not_eklendi", "a notu", TABAN)
    hareket_yaz(olay, b, "not_eklendi", "b notu", TABAN + timedelta(seconds=1))
    sonuc = analistin_olay_detayini_getir(TEST_URL, a, olay)
    assert [(h["aciklama"], h["kullanici_adi"]) for h in sonuc["hareketler"]] == [("a notu", ad_a), ("b notu", ad_b)]


@veritabani_gerekli
def test_gercek_sql_baska_olayin_gecmisi_karismaz(kullanici_uret):
    analist, _ = kullanici_uret()
    olay1, olay2 = olay_hazirla(analist, "inceleniyor"), olay_hazirla(analist, "inceleniyor")
    hareket_yaz(olay1, analist, "not_eklendi", "bir", TABAN)
    hareket_yaz(olay2, analist, "not_eklendi", "iki", TABAN)
    assert [h["aciklama"] for h in analistin_olay_detayini_getir(TEST_URL, analist, olay1)["hareketler"]] == ["bir"]
    assert [h["aciklama"] for h in analistin_olay_detayini_getir(TEST_URL, analist, olay2)["hareketler"]] == ["iki"]


@veritabani_gerekli
def test_gercek_sql_kapatilmis_olay_ve_gecmisi_gorulebilir(kullanici_uret):
    analist, _ = kullanici_uret()
    olay = olay_hazirla(analist, "atandi")
    incelemeye_basla(TEST_URL, olay, analist)
    olayi_kapat(TEST_URL, olay, analist, "kapatıldı")
    sonuc = analistin_olay_detayini_getir(TEST_URL, analist, olay)
    assert sonuc["olay"]["durum"] == "kapatildi"
    assert [h["islem_turu"] for h in sonuc["hareketler"]] == ["incelemeye_baslandi", "kapatildi"]


@veritabani_gerekli
def test_gercek_sql_gecmis_siniri_en_eski_kayitlari_tutar(kullanici_uret):
    analist, _ = kullanici_uret()
    olay = olay_hazirla(analist, "inceleniyor")
    idler = [hareket_yaz(olay, analist, "not_eklendi", f"n{i}", TABAN + timedelta(seconds=i)) for i in range(5)]
    sonuc = analistin_olay_detayini_getir(TEST_URL, analist, olay, gecmis_limiti=3)
    assert [h["id"] for h in sonuc["hareketler"]] == idler[:3] and sonuc["hareketler_kisaltildi"] is True
    sonuc = analistin_olay_detayini_getir(TEST_URL, analist, olay, gecmis_limiti=5)
    assert len(sonuc["hareketler"]) == 5 and sonuc["hareketler_kisaltildi"] is False


@veritabani_gerekli
def test_gercek_sql_fonksiyon_hicbir_sey_yazmaz(kullanici_uret):
    analist, _ = kullanici_uret()
    olay = olay_hazirla(analist, "inceleniyor")
    hareket_yaz(olay, analist, "not_eklendi", "x", TABAN)

    def sayilar():
        with psycopg.connect(ADMIN_URL) as conn:
            return (conn.execute("SELECT count(*) FROM olay_hareketleri WHERE olay_id = %s", (olay,)).fetchone()[0],
                    conn.execute("SELECT durum, atanan_id, tekrar_sayisi FROM olaylar WHERE id = %s", (olay,)).fetchone())

    once = sayilar()
    for _ in range(3):
        analistin_olay_detayini_getir(TEST_URL, analist, olay)
    assert sayilar() == once


@veritabani_gerekli
def test_gercek_sql_baglanti_salt_okunur_oldugu_icin_yazma_denemesi_reddedilir(kullanici_uret, monkeypatch):
    """Fonksiyonun bağlantısı gerçekten READ ONLY: araya zararlı bir yazma sorgusu girse bile PostgreSQL reddeder."""
    import src.api.db as db
    analist, _ = kullanici_uret()
    olay = olay_hazirla(analist, "inceleniyor")
    monkeypatch.setattr(db, "OLAY_GECMISI_SORGUSU",
                        "WITH x AS (UPDATE olaylar SET durum = 'kapatildi' WHERE id = %s RETURNING 1) "
                        "SELECT 1, 'a', 'b', 'c', now() FROM x WHERE %s IS NOT NULL AND %s > 0")
    with pytest.raises(psycopg.errors.ReadOnlySqlTransaction):
        analistin_olay_detayini_getir(TEST_URL, analist, olay)
    with psycopg.connect(TEST_URL) as conn:
        assert conn.execute("SELECT durum FROM olaylar WHERE id = %s", (olay,)).fetchone()[0] == "inceleniyor"


def gercek_uygulama():
    return create_app({"API_KEY": API_ANAHTARI, "DATABASE_URL": TEST_URL, "SECRET_KEY": SECRET_KEY,
                       "SESSION_COOKIE_SECURE": False})


def oturumlu_istemci(kimlik):
    istemci = gercek_uygulama().test_client()
    with istemci.session_transaction() as oturum:      # kimlik doğrulamasından geçmiş oturum
        oturum["kullanici_id"] = kimlik
    return istemci


@veritabani_gerekli
def test_uctan_uca_tam_akis_ekranda_gorunur(kullanici_uret, monkeypatch):
    monkeypatch.setenv("ANALYST_EVENTS_ENABLED", "true")
    analist, ad = kullanici_uret()
    olay = olay_hazirla(analist, "atandi", kaynak_ip="198.51.100.77")
    incelemeye_basla(TEST_URL, olay, analist, "Kayıtlar açıldı.")
    not_ekle(TEST_URL, olay, analist, "birinci satır\nikinci satır")
    not_ekle(TEST_URL, olay, analist, SCRIPT)
    olayi_kapat(TEST_URL, olay, analist, "Planlı tarama.")
    yanit = oturumlu_istemci(analist).get(f"/analist/olay/{olay}")
    govde = yanit.get_data(as_text=True)
    assert yanit.status_code == 200
    a = alanlar(govde)
    assert a["Kaynak IP"] == "198.51.100.77" and a["Durum"] == "Kapatıldı" and a["Cihaz"] == TEST_CIHAZ
    satirlar = gecmis_satirlari(govde)
    assert [s[2] for s in satirlar] == ["İncelemeye başlandı", "Not eklendi", "Not eklendi", "Olay kapatıldı"]
    assert [s[3] for s in satirlar] == [ad] * 4
    assert satirlar[0][4] == "Kayıtlar açıldı."
    zamanlar = [s[1] for s in satirlar]
    assert zamanlar == sorted(zamanlar)
    assert "birinci satır<br>ikinci satır" in govde
    assert SCRIPT not in govde and SCRIPT_KACIS in govde


@veritabani_gerekli
def test_uctan_uca_baskasinin_ve_olmayan_olay_ayni_404(kullanici_uret, monkeypatch):
    monkeypatch.setenv("ANALYST_EVENTS_ENABLED", "true")
    a, _ = kullanici_uret()
    b, _ = kullanici_uret()
    onun = olay_hazirla(b, kaynak_ip="198.51.100.88")
    istemci = oturumlu_istemci(a)
    baskasinin, olmayan = istemci.get(f"/analist/olay/{onun}"), istemci.get("/analist/olay/987654321")
    assert baskasinin.status_code == olmayan.status_code == 404
    assert baskasinin.get_data() == olmayan.get_data()
    assert "198.51.100.88" not in baskasinin.get_data(as_text=True)
    assert istemci.get("/analist/olay/99999999999999999999999").status_code == 404     # bigint dışı: 503 değil 404


@veritabani_gerekli
def test_uctan_uca_yonetici_pasif_ve_oturumsuz_olay_goremez(kullanici_uret, monkeypatch):
    monkeypatch.setenv("ANALYST_EVENTS_ENABLED", "true")
    analist, _ = kullanici_uret()
    yonetici, _ = kullanici_uret(yetki=1)
    pasif, _ = kullanici_uret(aktif=False)
    olay = olay_hazirla(analist, kaynak_ip="198.51.100.99")
    adres = f"/analist/olay/{olay}"
    yanit = oturumlu_istemci(yonetici).get(adres)
    assert yanit.status_code == 302 and yanit.headers["Location"].endswith("/yonetici")
    yanit = oturumlu_istemci(pasif).get(adres)
    assert yanit.status_code == 302 and yanit.headers["Location"].endswith("/giris")
    yanit = gercek_uygulama().test_client().get(adres)
    assert yanit.status_code == 302 and yanit.headers["Location"].endswith("/giris")
    assert "198.51.100.99" not in yanit.get_data(as_text=True)


@veritabani_gerekli
def test_uctan_uca_bayrak_kapaliyken_404(kullanici_uret):
    analist, _ = kullanici_uret()
    olay = olay_hazirla(analist)
    yanit = oturumlu_istemci(analist).get(f"/analist/olay/{olay}")
    assert yanit.status_code == 404 and "198.51.100.7" not in yanit.get_data(as_text=True)


@veritabani_gerekli
def test_uctan_uca_liste_detay_baglantisi_gercek_olaya_gider(kullanici_uret, monkeypatch):
    monkeypatch.setenv("ANALYST_EVENTS_ENABLED", "true")
    analist, _ = kullanici_uret()
    olay = olay_hazirla(analist, kaynak_ip="198.51.100.55")
    istemci = oturumlu_istemci(analist)
    govde = istemci.get("/analist").get_data(as_text=True)
    assert f'href="/analist/olay/{olay}"' in govde
    assert "198.51.100.55" in istemci.get(f"/analist/olay/{olay}").get_data(as_text=True)
