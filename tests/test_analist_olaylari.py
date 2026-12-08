"""Analist paneli: "Bana Atanan Olaylar" listesi (sadece okuma).

Üç bölüm:
  1. analistin_olaylarini_getir ve ANALYST_EVENTS_ENABLED bayrağı (sahte bağlantı, veritabanı gerekmez).
  2. /analist rotası (sahte veritabanı katmanı; yetkilendirme, bayrak, 503, kaçışlama).
  3. Gerçek SQL ve uçtan uca sayfa testleri: sadece TEST_DATABASE_URL ve TEST_ADMIN_DATABASE_URL
     tanımlıysa çalışır. AYRI bir test veritabanında çalıştırılmalıdır (schema.sql, roles.sql, 001 ve
     002 uygulanmış, içinde "test-fw-01" cihazı olan). Gerçek veritabanında ÇALIŞTIRMAYIN.
"""
import logging
import os
import random
import re
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path

import psycopg
import pytest

from tests.dil_yardimcisi import eylemler, sayim

from src.api.app import create_app
from src.api.db import (
    OLAY_LISTE_LIMITI,
    analist_olaylari_acik_mi,
    analistin_olaylarini_getir,
    olay_isle,
)
from src.api.validation import olay_dogrula

ZAMAN = datetime(2026, 11, 24, 10, 58, 18, tzinfo=timezone.utc)
ADRES = "postgresql://kullanici@localhost/test"
API_ANAHTARI = "test-api-anahtari"
DB_ADRESI = "postgresql://kullanici:cok-gizli-sifre@localhost/test"
SECRET_KEY = "x" * 40
SIR = f"connection failed {DB_ADRESI} cok-gizli-sifre"
PAROLALAR = {"yonetici1": "yonetici-parolasi-1", "analist1": "analist-parolasi-1", "analist2": "analist-parolasi-2"}


@pytest.fixture(autouse=True)
def ortam_temiz(monkeypatch):
    """Her test özellik bayrakları KAPALI başlar (gerçek ortam değişkeni testi etkilemesin)."""
    monkeypatch.delenv("ANALYST_EVENTS_ENABLED", raising=False)
    monkeypatch.delenv("AUTO_ASSIGN_ENABLED", raising=False)


@pytest.fixture
def bayrak_acik(monkeypatch):
    monkeypatch.setenv("ANALYST_EVENTS_ENABLED", "true")


# ======================================================================
# Bölüm 1: bayrak ve sorgu fonksiyonu (sahte bağlantı)
# ======================================================================

@pytest.mark.parametrize("deger", ["1", "true", "TRUE", "True", "yes", "on", "ON", " true ", "\ttrue\n"])
def test_bayrak_acik_degerlerle_acilir(monkeypatch, deger):
    monkeypatch.setenv("ANALYST_EVENTS_ENABLED", deger)
    assert analist_olaylari_acik_mi() is True


@pytest.mark.parametrize("deger", ["", " ", "0", "false", "no", "off", "evet", "2", "truee", "enabled"])
def test_bayrak_diger_her_degerde_kapali(monkeypatch, deger):
    monkeypatch.setenv("ANALYST_EVENTS_ENABLED", deger)
    assert analist_olaylari_acik_mi() is False


def test_bayrak_tanimli_degilse_kapali():
    assert analist_olaylari_acik_mi() is False


def test_bayrak_her_cagrida_okunur(monkeypatch):
    assert analist_olaylari_acik_mi() is False
    monkeypatch.setenv("ANALYST_EVENTS_ENABLED", "1")
    assert analist_olaylari_acik_mi() is True
    monkeypatch.setenv("ANALYST_EVENTS_ENABLED", "0")
    assert analist_olaylari_acik_mi() is False


def test_bayraklar_birbirinden_bagimsiz(monkeypatch):
    monkeypatch.setenv("AUTO_ASSIGN_ENABLED", "true")
    assert analist_olaylari_acik_mi() is False
    monkeypatch.delenv("AUTO_ASSIGN_ENABLED")
    monkeypatch.setenv("ANALYST_EVENTS_ENABLED", "true")
    from src.api.db import otomatik_atama_acik_mi
    assert otomatik_atama_acik_mi() is False


class SahteBaglanti:
    """psycopg.connect(...) yerine geçer: çalıştırılan sorguları kaydeder, hazır satırları verir."""

    def __init__(self, durum):
        self.durum = durum

    def __enter__(self):
        return self

    def __exit__(self, *hata):
        return False

    def execute(self, sorgu, parametreler=None):
        self.durum.sorgular.append((sorgu, parametreler))
        return self

    def fetchall(self):
        return self.durum.satirlar


@pytest.fixture
def sahte_baglanti(monkeypatch):
    durum = type("Durum", (), {})()
    durum.satirlar = []
    durum.sorgular = []
    durum.adresler = []

    def baglan(adres, **ayarlar):
        durum.adresler.append(adres)
        return SahteBaglanti(durum)

    monkeypatch.setattr("src.api.db.psycopg.connect", baglan)
    return durum


def test_satirlar_sozluklere_cevrilir(sahte_baglanti):
    sahte_baglanti.satirlar = [
        (9, "port_scan", "203.0.113.5", "10.0.0.2", "demo-fw-01", "atandi", 2, ZAMAN),
        (4, "ssh_brute_force", "2001:db8::1", None, "demo-fw-02", "inceleniyor", 1, ZAMAN),
    ]
    assert analistin_olaylarini_getir(ADRES, 7) == [
        {"id": 9, "olay_turu": "port_scan", "kaynak_ip": "203.0.113.5", "hedef_ip": "10.0.0.2",
         "cihaz_adi": "demo-fw-01", "durum": "atandi", "tekrar_sayisi": 2, "son_gorulme": ZAMAN},
        {"id": 4, "olay_turu": "ssh_brute_force", "kaynak_ip": "2001:db8::1", "hedef_ip": None,
         "cihaz_adi": "demo-fw-02", "durum": "inceleniyor", "tekrar_sayisi": 1, "son_gorulme": ZAMAN},
    ]
    assert sahte_baglanti.adresler == [ADRES]


def test_olay_yoksa_bos_liste(sahte_baglanti):
    assert analistin_olaylarini_getir(ADRES, 7) == []


def test_analist_id_ve_limit_parametre_olarak_gonderilir(sahte_baglanti):
    analistin_olaylarini_getir(ADRES, 7)
    analistin_olaylarini_getir(ADRES, 8, limit=10)
    assert OLAY_LISTE_LIMITI == 50
    assert [parametre for _, parametre in sahte_baglanti.sorgular] == [(7, 50), (8, 10)]


def test_sorgu_analisti_atanan_id_ile_suzer_ve_deger_gomulu_degil(sahte_baglanti):
    analistin_olaylarini_getir(ADRES, 123456, limit=77)
    sorgu, _ = sahte_baglanti.sorgular[0]
    metin = " ".join(sorgu.split())
    assert "WHERE o.atanan_id = %s" in metin
    assert "ORDER BY o.son_gorulme DESC, o.id DESC" in metin
    assert metin.endswith("LIMIT %s")
    assert "123456" not in sorgu and "77" not in sorgu    # değerler SQL metnine yapıştırılmaz
    assert sorgu.lower().lstrip().startswith("select")    # yalnızca okuma
    for yazma in ("insert", "update", "delete", "truncate", "drop", "alter"):
        assert yazma not in sorgu.lower()


@pytest.mark.parametrize("gecersiz", [None, "7", "7 OR 1=1", 7.0, True, [7], (7,)])
def test_analist_id_tam_sayi_degilse_sorgu_atilmaz(sahte_baglanti, gecersiz):
    with pytest.raises(ValueError):
        analistin_olaylarini_getir(ADRES, gecersiz)
    assert sahte_baglanti.sorgular == [] and sahte_baglanti.adresler == []


# ======================================================================
# Bölüm 2: /analist rotası (sahte veritabanı katmanı)
# ======================================================================

def ornek_olay(**degisiklik):
    olay = {"id": 1, "olay_turu": "ssh_brute_force", "kaynak_ip": "203.0.113.5", "hedef_ip": None,
            "cihaz_adi": "demo-fw-01", "durum": "atandi", "tekrar_sayisi": 3, "son_gorulme": ZAMAN,
            "atanan_id": 2}    # atanan_id yalnızca sahte tablonun süzmesi içindir; gerçek fonksiyon döndürmez
    olay.update(degisiklik)
    return olay


@pytest.fixture
def sistem(monkeypatch):
    """Sahte kullanıcı tablosu (1 yönetici, 2 ve 3 analist) ve sahte olay sorgusu."""
    durum = type("Durum", (), {})()
    durum.tablo = {
        1: {"id": 1, "kullanici_adi": "yonetici1", "yetki": 1},
        2: {"id": 2, "kullanici_adi": "analist1", "yetki": 0},
        3: {"id": 3, "kullanici_adi": "analist2", "yetki": 0},
    }
    durum.olaylar = []              # tüm olaylar (her birinde atanan_id var)
    durum.analist_cagrilari = []    # (adres, analist_id)
    durum.yonetici_cagrilari = []

    def sahte_giris(database_url, kullanici_adi, parola):
        for k in durum.tablo.values():
            if k["kullanici_adi"] == kullanici_adi and PAROLALAR.get(kullanici_adi) == parola:
                return dict(k)
        return None

    def sahte_analist_olaylari(database_url, analist_id, limit=OLAY_LISTE_LIMITI):
        durum.analist_cagrilari.append((database_url, analist_id))
        return [{k: v for k, v in o.items() if k != "atanan_id"}
                for o in durum.olaylar if o["atanan_id"] == analist_id]

    def sahte_yonetici_olaylari(database_url):
        durum.yonetici_cagrilari.append(database_url)
        return []

    monkeypatch.setattr("src.api.web.giris_isle", sahte_giris)
    monkeypatch.setattr("src.api.web.kullanici_getir",
                        lambda url, kimlik: dict(durum.tablo[kimlik]) if kimlik in durum.tablo else None)
    monkeypatch.setattr("src.api.web.analistin_olaylarini_getir", sahte_analist_olaylari)
    monkeypatch.setattr("src.api.web.son_olaylari_getir", sahte_yonetici_olaylari)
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


def analist_sayfasi(istemci, kullanici_adi="analist1", **istek):
    giris_yap(istemci, kullanici_adi)
    return istemci.get("/analist", **istek)


def tablo_satirlari(govde):
    """Olay tablosunun gövde satırlarını [[hücre, ...], ...] olarak döndürür (etiketler sıyrılır)."""
    tbody = re.search(r"<tbody>(.*?)</tbody>", govde, re.S).group(1)
    return [[re.sub(r"<[^>]+>", "", hucre).strip() for hucre in re.findall(r"<td>(.*?)</td>", satir, re.S)]
            for satir in re.findall(r"<tr>(.*?)</tr>", tbody, re.S)]


# ---------- bayrak kapalı: mevcut sayfa aynen çalışır, yeni sorgu atılmaz ----------

def test_bayrak_kapaliyken_mevcut_analist_sayfasi_calisir_ve_sorgu_atilmaz(istemci, sistem):
    sistem.olaylar = [ornek_olay()]
    yanit = analist_sayfasi(istemci)
    govde = yanit.get_data(as_text=True)
    assert yanit.status_code == 200
    assert "Analist Paneli" in govde and "analist1" in govde
    assert "Planlanan İşlemler" in govde and "henüz geliştirme aşamasındadır" in govde
    assert sistem.analist_cagrilari == []
    assert "Bana Atanan Olaylar" not in govde and "<table" not in govde
    assert "demo-fw-01" not in govde


@pytest.mark.parametrize("deger", ["", "0", "false", "evet", "enabled"])
def test_bayrak_acik_degilse_sorgu_atilmaz(istemci, sistem, monkeypatch, deger):
    monkeypatch.setenv("ANALYST_EVENTS_ENABLED", deger)
    sistem.olaylar = [ornek_olay()]
    yanit = analist_sayfasi(istemci)
    assert yanit.status_code == 200 and sistem.analist_cagrilari == []
    assert "Bana Atanan Olaylar" not in yanit.get_data(as_text=True)


def test_bayrak_kapaliyken_veritabani_hatasi_olsa_bile_sayfa_acilir(istemci, monkeypatch):
    """Eksik şemada (002 yok) bayrak kapalıyken sayfa yeni tabloya/sütuna hiç dokunmaz."""
    def patlat(*a, **k):
        raise psycopg.errors.UndefinedColumn(SIR)
    monkeypatch.setattr("src.api.web.analistin_olaylarini_getir", patlat)
    yanit = analist_sayfasi(istemci)
    assert yanit.status_code == 200 and "Analist Paneli" in yanit.get_data(as_text=True)


# ---------- bayrak açık: yalnızca kendi olayları ----------

def test_analist_kendi_olaylarini_tabloda_gorur(istemci, sistem, bayrak_acik):
    sistem.olaylar = [
        ornek_olay(id=9, olay_turu="port_scan", kaynak_ip="198.51.100.7", hedef_ip="10.0.0.2",
                   cihaz_adi="demo-fw-02", durum="inceleniyor", tekrar_sayisi=1),
        ornek_olay(id=4),
    ]
    yanit = analist_sayfasi(istemci)
    govde = yanit.get_data(as_text=True)
    assert yanit.status_code == 200
    assert "Bana Atanan Olaylar" in govde
    for baslik in ("Olay ID", "Olay türü", "Kaynak IP", "Hedef IP", "Cihaz", "Durum",
                   "Tekrar sayısı", "Son görülme"):
        assert baslik in govde
    # Sıra veritabanından geldiği gibi korunur; hedef IP'si olmayan olay "-" ile gösterilir;
    # zaman UTC+03:00 yazılır (10:58:18 UTC = 13:58:18); durum Türkçe etiketle gösterilir.
    assert tablo_satirlari(govde) == [
        ["9", "port_scan", "198.51.100.7", "10.0.0.2", "demo-fw-02", "İnceleniyor", "1", "2026-11-24 13:58:18"],
        ["4", "ssh_brute_force", "203.0.113.5", "-", "demo-fw-01", "Atandı", "3", "2026-11-24 13:58:18"],
    ]
    assert sistem.analist_cagrilari == [(DB_ADRESI, 2)]
    assert "Size atanmış olay bulunmuyor." not in govde


def test_analist_baska_analistin_olaylarini_gormez(istemci, sistem, bayrak_acik):
    sistem.olaylar = [
        ornek_olay(id=1, atanan_id=2, cihaz_adi="analist1-cihazi", kaynak_ip="198.51.100.1"),
        ornek_olay(id=2, atanan_id=3, cihaz_adi="analist2-cihazi", kaynak_ip="198.51.100.2"),
        ornek_olay(id=3, atanan_id=3, cihaz_adi="analist2-cihazi", kaynak_ip="198.51.100.3"),
    ]
    govde = analist_sayfasi(istemci, "analist1").get_data(as_text=True)
    assert [satir[0] for satir in tablo_satirlari(govde)] == ["1"]
    assert "analist2-cihazi" not in govde and "198.51.100.2" not in govde and "198.51.100.3" not in govde
    assert sistem.analist_cagrilari == [(DB_ADRESI, 2)]

    # Diğer analist kendi oturumuyla yalnızca kendininkileri görür.
    sistem.analist_cagrilari.clear()
    ikinci = uygulama_yap().test_client()
    govde = analist_sayfasi(ikinci, "analist2").get_data(as_text=True)
    assert sorted(satir[0] for satir in tablo_satirlari(govde)) == ["2", "3"]
    assert "analist1-cihazi" not in govde and "198.51.100.1" not in govde
    assert sistem.analist_cagrilari == [(DB_ADRESI, 3)]


def test_kullanici_kimligi_url_form_baslik_ve_cerezden_alinmaz(istemci, sistem, bayrak_acik):
    """Başka bir analistin id'sini URL, query, başlık ya da çerezle vermek sonucu değiştirmez."""
    sistem.olaylar = [
        ornek_olay(id=1, atanan_id=2, cihaz_adi="analist1-cihazi"),
        ornek_olay(id=2, atanan_id=3, cihaz_adi="baskasinin-cihazi"),
    ]
    giris_yap(istemci, "analist1")
    yanit = istemci.get(
        "/analist?analist_id=3&kullanici_id=3&atanan_id=3&id=3&user=3",
        headers={"X-Kullanici-Id": "3", "X-Analist-Id": "3", "X-Forwarded-User": "analist2"},
    )
    govde = yanit.get_data(as_text=True)
    assert yanit.status_code == 200
    assert [satir[0] for satir in tablo_satirlari(govde)] == ["1"]
    assert "baskasinin-cihazi" not in govde
    assert sistem.analist_cagrilari == [(DB_ADRESI, 2)]
    # Kimliğe göre yol da yok: başka analistin olaylarını açacak bir adres tanımlı değil.
    for adres in ("/analist/3", "/analist/olaylar/3", "/analist/olaylar?analist_id=3"):
        assert istemci.get(adres).status_code == 404
    assert sistem.analist_cagrilari == [(DB_ADRESI, 2)]


def test_analist_sayfasi_yazma_yontemlerini_kabul_etmez(istemci, sistem, bayrak_acik):
    giris_yap(istemci, "analist1")
    # Giriş yapılmış oturumun geçerli CSRF token'ı gezinme çubuğundaki çıkış formunda bulunur.
    csrf = re.search(r'name="csrf_token" value="([0-9a-f]{64})"', istemci.get("/analist").get_data(as_text=True)).group(1)
    sistem.analist_cagrilari.clear()
    for yontem in ("post", "put", "patch", "delete"):
        yanit = getattr(istemci, yontem)("/analist", data={"csrf_token": csrf, "durum": "kapatildi"})
        assert yanit.status_code == 405
    assert sistem.analist_cagrilari == []


# ---------- yetkilendirme (bayrak açıkken) ----------

def test_yonetici_analist_sayfasindan_yonetici_sayfasina_yonlenir(istemci, sistem, bayrak_acik):
    sistem.olaylar = [ornek_olay()]
    giris_yap(istemci, "yonetici1")
    yanit = istemci.get("/analist")
    assert yanit.status_code == 302 and yanit.headers["Location"].endswith("/yonetici")
    assert "demo-fw-01" not in yanit.get_data(as_text=True)
    assert sistem.analist_cagrilari == []          # yönetici için analist sorgusu hiç atılmaz


def test_oturumsuz_kullanici_girise_yonlenir_ve_sorgu_atilmaz(istemci, sistem, bayrak_acik):
    sistem.olaylar = [ornek_olay()]
    yanit = istemci.get("/analist")
    assert yanit.status_code == 302 and yanit.headers["Location"].endswith("/giris")
    assert "demo-fw-01" not in yanit.get_data(as_text=True)
    assert sistem.analist_cagrilari == []


def test_silinen_ya_da_pasif_kullanicinin_eski_oturumu_olay_gormez(istemci, sistem, bayrak_acik):
    sistem.olaylar = [ornek_olay()]
    giris_yap(istemci, "analist1")
    del sistem.tablo[2]                              # hesap pasifleştirildi / silindi
    yanit = istemci.get("/analist")
    assert yanit.status_code == 302 and yanit.headers["Location"].endswith("/giris")
    assert sistem.analist_cagrilari == []


def test_yetki_dogrulugu_her_istekte_veritabanindan_gelir(istemci, sistem, bayrak_acik):
    """Oturumdaki id'nin yetkisi sonradan yöneticiye çevrilirse analist listesi artık gösterilmez."""
    sistem.olaylar = [ornek_olay()]
    giris_yap(istemci, "analist1")
    sistem.tablo[2]["yetki"] = 1
    yanit = istemci.get("/analist")
    assert yanit.status_code == 302 and yanit.headers["Location"].endswith("/yonetici")
    assert sistem.analist_cagrilari == []


def test_yonetici_paneli_degismedi_ve_analist_sorgusu_kullanmaz(istemci, sistem, bayrak_acik):
    giris_yap(istemci, "yonetici1")
    yanit = istemci.get("/yonetici")
    assert yanit.status_code == 200 and "Yönetici Paneli" in yanit.get_data(as_text=True)
    assert sistem.yonetici_cagrilari == [DB_ADRESI] and sistem.analist_cagrilari == []


def test_analiste_yonetici_sayfasi_yine_kapali(istemci, sistem, bayrak_acik):
    giris_yap(istemci, "analist1")
    yanit = istemci.get("/yonetici")
    assert yanit.status_code == 302 and yanit.headers["Location"].endswith("/analist")
    assert sistem.yonetici_cagrilari == []


# ---------- boş liste ----------

def test_olay_yoksa_bos_liste_mesaji_gosterilir(istemci, bayrak_acik):
    yanit = analist_sayfasi(istemci)
    govde = yanit.get_data(as_text=True)
    assert yanit.status_code == 200
    assert "Size atanmış olay bulunmuyor." in govde
    assert "<table" not in govde


def test_baskasina_atanmis_olay_varken_bile_liste_bos_gorunur(istemci, sistem, bayrak_acik):
    sistem.olaylar = [ornek_olay(atanan_id=3, cihaz_adi="baskasinin-cihazi")]
    govde = analist_sayfasi(istemci).get_data(as_text=True)
    assert "Size atanmış olay bulunmuyor." in govde and "baskasinin-cihazi" not in govde


# ---------- liste sayfası işlemleri detay sayfasına yönlendirir; kendisi işlem yapmaz ----------

def test_liste_sayfasi_islemleri_detay_sayfasina_yonlendirir_ve_dugme_yok(istemci, sistem, bayrak_acik):
    sistem.olaylar = [ornek_olay()]
    govde = analist_sayfasi(istemci).get_data(as_text=True)
    # Metin gerçek işlevleri anlatır: işlemler vardır ve "Detay" sayfasından yapılır; "yalnızca görüntüleyebilirsiniz" yanlış olurdu.
    assert "yalnızca görüntüleyebilirsiniz" not in govde and "henüz geliştirme aşamasındadır" not in govde
    for islem in ("İncelemeyi başlatma", "not ekleme", "kapanış gerekçesiyle kapatma"):
        assert islem in govde
    assert "Detay" in govde and "sayfasından yapılır" in govde
    # Sayfada olay işlemi yapan form/düğme yok: yalnızca temel şablondaki "Çıkış yap" formu var.
    assert sayim(govde, "<form") == 1 and 'action="/cikis"' in govde
    assert sayim(govde, "<button") == 1
    tbody = re.search(r"<tbody>(.*?)</tbody>", govde, re.S).group(1)
    assert "<form" not in tbody and "<button" not in tbody
    # Tablodaki tek bağlantı, salt okunur olay detayı (GET) bağlantısıdır; yazma işlemi bağlantısı yok.
    assert re.findall(r'<a [^>]*href="([^"]*)"', tbody) == ["/analist/olay/1"]
    for yazma_metni in ("Kapat</", "Yeniden ata", "Durumu değiştir"):
        assert yazma_metni not in govde


# ---------- görünüm ve kaçışlama ----------

def test_tablo_mobil_uyumlu_ve_temel_tasarimi_kullanir(istemci, sistem, bayrak_acik):
    sistem.olaylar = [ornek_olay()]
    govde = analist_sayfasi(istemci).get_data(as_text=True)
    assert 'class="table-responsive"' in govde and "table table-striped table-sm" in govde
    assert 'name="viewport"' in govde and "bootstrap.min.css" in govde       # temel.html
    assert "Çıkış yap" in govde and "analist1" in govde                      # gezinme çubuğu


@pytest.mark.parametrize("alan", ["cihaz_adi", "kaynak_ip", "hedef_ip", "olay_turu", "durum"])
def test_kullanici_kaynakli_degerler_kacislanir(istemci, sistem, bayrak_acik, alan):
    sistem.olaylar = [ornek_olay(**{alan: "<script>alert(1)</script>"})]
    govde = analist_sayfasi(istemci).get_data(as_text=True)
    assert "<script>alert(1)</script>" not in govde
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in govde


def test_sablonda_safe_filtresi_yok():
    yol = Path(__file__).resolve().parents[1] / "src" / "api" / "templates" / "analist.html"
    sablon = yol.read_text(encoding="utf-8")
    assert "safe" not in sablon and "autoescape" not in sablon


@pytest.mark.parametrize("durum, etiket", [
    ("beklemede", "Beklemede"), ("atandi", "Atandı"), ("inceleniyor", "İnceleniyor"), ("kapatildi", "Kapatıldı"),
])
def test_durum_etiketleri(istemci, sistem, bayrak_acik, durum, etiket):
    sistem.olaylar = [ornek_olay(durum=durum)]
    govde = analist_sayfasi(istemci).get_data(as_text=True)
    assert tablo_satirlari(govde)[0][5] == etiket


def test_bilinmeyen_durum_ham_ama_kacislanmis_gosterilir(istemci, sistem, bayrak_acik):
    sistem.olaylar = [ornek_olay(durum="yeni_durum")]
    govde = analist_sayfasi(istemci).get_data(as_text=True)
    assert tablo_satirlari(govde)[0][5] == "yeni_durum"


# ---------- veritabanı hataları (bayrak açık) ----------

@pytest.mark.parametrize("hata_sinifi", [
    psycopg.OperationalError, psycopg.errors.DataError, psycopg.errors.UndefinedColumn,
    psycopg.errors.UndefinedTable, psycopg.errors.InsufficientPrivilege,
])
def test_olay_sorgusunda_veritabani_hatasi_503_sir_yok(istemci, monkeypatch, caplog, bayrak_acik, hata_sinifi):
    giris_yap(istemci, "analist1")

    def patlat(*a, **k):
        raise hata_sinifi(SIR)

    monkeypatch.setattr("src.api.web.analistin_olaylarini_getir", patlat)
    with caplog.at_level(logging.DEBUG):
        yanit = istemci.get("/analist")
    govde = yanit.get_data(as_text=True)
    assert yanit.status_code == 503 and "Hizmet kullanılamıyor" in govde
    for metin in (govde, caplog.text):
        assert "cok-gizli-sifre" not in metin and DB_ADRESI not in metin and "connection failed" not in metin
    for ic_ayrinti in ("atanan_id", "olaylar", "UndefinedColumn", "durum", "Traceback"):
        assert ic_ayrinti not in govde
    assert hata_sinifi.__name__ in caplog.text           # sunucu logunda yalnızca sınıf adı + SQLSTATE
    assert "Bana Atanan Olaylar" not in govde and "demo-fw-01" not in govde


def test_kullanici_okunurken_veritabani_hatasi_503_ve_olay_sorgusu_yok(istemci, sistem, monkeypatch, bayrak_acik):
    giris_yap(istemci, "analist1")

    def patlat(*a):
        raise psycopg.OperationalError(SIR)

    monkeypatch.setattr("src.api.web.kullanici_getir", patlat)
    yanit = istemci.get("/analist")
    assert yanit.status_code == 503 and "cok-gizli-sifre" not in yanit.get_data(as_text=True)
    assert sistem.analist_cagrilari == []


def test_olay_sorgusu_disindaki_hatalar_gizlenmez(istemci, monkeypatch, bayrak_acik):
    """Beklenmeyen (psycopg dışı) hata 503'e çevrilmez: programlama hatası sessizce yutulmasın."""
    giris_yap(istemci, "analist1")

    def patlat(*a, **k):
        raise RuntimeError("beklenmeyen")

    monkeypatch.setattr("src.api.web.analistin_olaylarini_getir", patlat)
    app = istemci.application
    app.testing = False
    assert istemci.get("/analist").status_code == 500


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
ON_EK = "test_analistolay_"
# Hash'in içeriği önemli değil (bu testlerde parola doğrulanmaz); schema'daki CHECK kuralına uyar.
SAHTE_HASH = "$argon2id$v=19$m=1024,t=1,p=1$c2FodGVfdHV6$c2FodGVfaGFzaF9kZWdlcmk"


@pytest.fixture
def analistler():
    """Test analistleri üretir (uzmanlık tanımlamaz, bu yüzden otomatik atamaya aday olmazlar);
    test bitince hepsini pasifleştirir (siber_api satır silemez)."""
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
        conn.execute("UPDATE kullanicilar SET aktif_mi = FALSE WHERE id = ANY(%s)", (olusturulan,))


def ms(n):
    return timedelta(milliseconds=n)


def eski_taban():
    # Geçmişte rastgele bir gün (öğlen 12:00 UTC: milisaniye farkları gün sınırını geçmez). Bu testlerin
    # satırları diğer testlerin "en yeni olaylar" sıralamasına karışmaz; sıralama testleri yalnızca
    # bu analistin satırlarına bakar (WHERE atanan_id).
    return datetime(2020, 1, 1, 12, tzinfo=timezone.utc) + timedelta(days=random.randint(0, 3000))


def olay_ekle(zaman, olay_turu="port_scan"):
    """Test veritabanına 'beklemede' bir olay ekler (uygulamanın yaptığı gibi); (olay_id, kaynak_ip) döner."""
    kaynak_ip = "10.{}.{}.{}".format(*(random.randint(1, 254) for _ in range(3)))
    temiz, hatalar = olay_dogrula({
        "cihaz_adi": TEST_CIHAZ, "olay_turu": olay_turu, "kaynak_ip": kaynak_ip,
        "hedef_ip": "192.0.2.50" if olay_turu == "port_scan" else None,
        "olay_zamani": zaman.isoformat(),
    })
    assert hatalar == {}
    olay_id, tekrar = olay_isle(TEST_URL, temiz)
    assert tekrar == 1
    return olay_id, kaynak_ip


def dogrudan_ata(olay_id, analist_id, durum="atandi"):
    """Atama algoritmasını kullanmadan olayı doğrudan bir analiste verir (test hazırlığı; siber_api)."""
    with psycopg.connect(TEST_URL) as conn:
        conn.execute("UPDATE olaylar SET atanan_id = %s, durum = %s WHERE id = %s", (analist_id, durum, olay_id))


@veritabani_gerekli
def test_gercek_sql_yalnizca_o_analistin_olaylarini_getirir(analistler):
    a, b = analistler(), analistler()
    taban = eski_taban()
    a1, _ = olay_ekle(taban)
    a2, _ = olay_ekle(taban + ms(1), olay_turu="ssh_brute_force")
    b1, _ = olay_ekle(taban + ms(2))
    bekleyen, _ = olay_ekle(taban + ms(3))             # kimseye atanmadı (beklemede)
    dogrudan_ata(a1, a)
    dogrudan_ata(a2, a, durum="inceleniyor")
    dogrudan_ata(b1, b)
    assert [o["id"] for o in analistin_olaylarini_getir(TEST_URL, a)] == [a2, a1]
    assert [o["id"] for o in analistin_olaylarini_getir(TEST_URL, b)] == [b1]
    gorulen = {o["id"] for kimlik in (a, b) for o in analistin_olaylarini_getir(TEST_URL, kimlik)}
    assert bekleyen not in gorulen                      # atanmamış olay hiçbir analistte görünmez


@veritabani_gerekli
def test_gercek_sql_olmayan_analist_icin_bos_liste():
    assert analistin_olaylarini_getir(TEST_URL, 10**12) == []


@veritabani_gerekli
def test_gercek_sql_son_gorulmeye_sonra_ide_gore_azalan_siralanir(analistler):
    a = analistler()
    taban = eski_taban()
    ilk, _ = olay_ekle(taban + ms(1))
    ssh, _ = olay_ekle(taban + ms(3), olay_turu="ssh_brute_force")
    orta, _ = olay_ekle(taban + ms(2))
    son, _ = olay_ekle(taban + ms(3))                   # ssh ile aynı zaman, sonra eklendi: id'si büyük
    for olay_id in (ilk, ssh, orta, son):
        dogrudan_ata(olay_id, a)
    assert [o["id"] for o in analistin_olaylarini_getir(TEST_URL, a)] == [son, ssh, orta, ilk]


@veritabani_gerekli
def test_gercek_sql_limit_uygulanir(analistler):
    a = analistler()
    taban = eski_taban()
    idler = [olay_ekle(taban + ms(i))[0] for i in range(4)]
    for olay_id in idler:
        dogrudan_ata(olay_id, a)
    assert [o["id"] for o in analistin_olaylarini_getir(TEST_URL, a, limit=3)] == idler[::-1][:3]
    assert len(analistin_olaylarini_getir(TEST_URL, a)) == 4


@veritabani_gerekli
def test_gercek_sql_alanlar_dogru_tipte(analistler):
    a = analistler()
    taban = eski_taban()
    port_id, _ = olay_ekle(taban, olay_turu="port_scan")
    ssh_id, ssh_ip = olay_ekle(taban + ms(1), olay_turu="ssh_brute_force")
    dogrudan_ata(port_id, a, durum="atandi")
    dogrudan_ata(ssh_id, a, durum="inceleniyor")
    ssh, port = analistin_olaylarini_getir(TEST_URL, a)
    assert set(ssh) == {"id", "olay_turu", "kaynak_ip", "hedef_ip", "cihaz_adi", "durum",
                        "tekrar_sayisi", "son_gorulme"}      # atanan_id ve başka sütun sızmaz
    assert ssh["kaynak_ip"] == ssh_ip and ssh["hedef_ip"] is None      # maskesiz metin, SSH'ta hedef yok
    assert ssh["olay_turu"] == "ssh_brute_force" and ssh["durum"] == "inceleniyor"
    assert port["olay_turu"] == "port_scan" and port["hedef_ip"] == "192.0.2.50" and port["durum"] == "atandi"
    for olay in (ssh, port):
        assert olay["cihaz_adi"] == TEST_CIHAZ
        assert isinstance(olay["tekrar_sayisi"], int) and olay["tekrar_sayisi"] >= 1
        assert olay["son_gorulme"].tzinfo is not None


@veritabani_gerekli
def test_gercek_sql_kapatilmis_olay_da_listelenir(analistler):
    """Bilinçli karar: "Bana atanan olaylar" kapatılmışları da gösterir (süzme sonraki aşamada)."""
    a = analistler()
    olay_id, _ = olay_ekle(eski_taban())
    dogrudan_ata(olay_id, a, durum="kapatildi")
    liste = analistin_olaylarini_getir(TEST_URL, a)
    assert [(o["id"], o["durum"]) for o in liste] == [(olay_id, "kapatildi")]


@veritabani_gerekli
def test_gercek_sql_tekrar_eden_olay_ayni_satirda_kalir(analistler):
    a = analistler()
    zaman = eski_taban()
    olay_id, ip = olay_ekle(zaman)
    dogrudan_ata(olay_id, a)
    temiz, _ = olay_dogrula({"cihaz_adi": TEST_CIHAZ, "olay_turu": "port_scan", "kaynak_ip": ip,
                             "hedef_ip": "192.0.2.50", "olay_zamani": (zaman + ms(5)).isoformat()})
    assert olay_isle(TEST_URL, temiz) == (olay_id, 2)
    (olay,) = analistin_olaylarini_getir(TEST_URL, a)
    assert olay["id"] == olay_id and olay["tekrar_sayisi"] == 2 and olay["durum"] == "atandi"


@veritabani_gerekli
def test_uctan_uca_sayfa_gercek_veritabanindan_yalnizca_kendi_olaylarini_gosterir(analistler, monkeypatch):
    monkeypatch.setenv("ANALYST_EVENTS_ENABLED", "true")
    a, b = analistler(), analistler()
    taban = eski_taban()
    a_id, a_ip = olay_ekle(taban)
    b_id, b_ip = olay_ekle(taban + ms(1))
    dogrudan_ata(a_id, a)
    dogrudan_ata(b_id, b)
    app = create_app({"API_KEY": API_ANAHTARI, "DATABASE_URL": TEST_URL, "SECRET_KEY": SECRET_KEY,
                      "SESSION_COOKIE_SECURE": False})

    def sayfa(kimlik):
        istemci = app.test_client()
        with istemci.session_transaction() as oturum:     # kimlik doğrulamasından geçmiş oturum
            oturum["kullanici_id"] = kimlik
        return istemci.get("/analist")

    govde = sayfa(a).get_data(as_text=True)
    assert a_ip in govde and b_ip not in govde and "Bana Atanan Olaylar" in govde
    govde = sayfa(b).get_data(as_text=True)
    assert b_ip in govde and a_ip not in govde


@veritabani_gerekli
def test_uctan_uca_atanmamis_analist_bos_mesaj_gorur(analistler, monkeypatch):
    monkeypatch.setenv("ANALYST_EVENTS_ENABLED", "true")
    a = analistler()
    app = create_app({"API_KEY": API_ANAHTARI, "DATABASE_URL": TEST_URL, "SECRET_KEY": SECRET_KEY,
                      "SESSION_COOKIE_SECURE": False})
    istemci = app.test_client()
    with istemci.session_transaction() as oturum:
        oturum["kullanici_id"] = a
    govde = istemci.get("/analist").get_data(as_text=True)
    assert "Size atanmış olay bulunmuyor." in govde and "<table" not in govde
