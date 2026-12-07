"""Yönetici paneli "Son Güvenlik Olayları" tablosu: Olay ID, durum ve atanan analist.

Üç bölüm:
  1. db.son_olaylari_getir: bayrağa göre iki sorgu (sahte bağlantı, veritabanı gerekmez).
  2. /yonetici sayfası: sütunlar, durum etiketleri, "Atanmadı", XSS, rol kontrolü, açıklama metni (sahte veritabanı katmanı).
  3. Gerçek SQL: sadece TEST_DATABASE_URL ve TEST_ADMIN_DATABASE_URL tanımlıysa ve 002 uygulanmışsa çalışır; AYRI bir test
     veritabanında çalıştırılmalıdır (GERÇEK veritabanında ÇALIŞTIRMAYIN: siber_api satır silemediği için test olayları
     orada kalır). 001'li ESKİ şema testleri TEST_MIGRATION_ADMIN_URL ister (kendi geçici veritabanını kurup siler).

Tasarım: "Olay ID" her zaman gösterilir (olaylar.id eski şemada da vardır). "Durum" ve "Atanan analist" 002 şemasını
(olaylar.atanan_id/durum) gerektirir; bu yüzden yalnızca ANALYST_EVENTS_ENABLED açıkken sorgulanır ve gösterilir.
Bayrak kapalıyken sorgu eski şemada da çalışır ve 002'ye hiç dokunmaz.
"""
import hashlib
import html
import logging
import os
import re
import uuid
from datetime import datetime, timedelta, timezone

import psycopg
import pytest
from psycopg import sql
from psycopg.conninfo import conninfo_to_dict, make_conninfo

import src.api.db as db
from src.api.app import create_app
from src.api.db import OLAY_LISTE_LIMITI, OLAY_LISTE_SORGUSU, son_olaylari_getir

try:                                    # yeni sorgu sabiti: uygulamadan önce import hatası da "kırmızı" sayılır
    from src.api.db import OLAY_LISTE_DURUMLU_SORGUSU
except ImportError:                     # pragma: no cover
    OLAY_LISTE_DURUMLU_SORGUSU = None

API_ANAHTARI = "test-api-anahtari"
DB_ADRESI = "postgresql://kullanici:cok-gizli-sifre@localhost/test"
SECRET_KEY = "x" * 40
SIR = f"connection failed {DB_ADRESI} cok-gizli-sifre"
PAROLALAR = {"yonetici1": "yonetici-parolasi-1", "analist1": "analist-parolasi-1"}
ZAMAN = datetime(2026, 11, 24, 10, 58, 18, tzinfo=timezone.utc)
ADRES = "postgresql://kullanici@localhost/test"
SCRIPT = "<script>alert(1)</script>"
SCRIPT_KACIS = "&lt;script&gt;alert(1)&lt;/script&gt;"
DURUMLAR = {  # durum -> (etiket, Bootstrap sınıfı); olay_detay.html ve analist.html ile aynı eşleme
    "beklemede": ("Beklemede", "text-bg-secondary"),
    "atandi": ("Atandı", "text-bg-primary"),
    "inceleniyor": ("İnceleniyor", "text-bg-warning"),
    "kapatildi": ("Kapatıldı", "text-bg-success"),
}
ESKI_BASLIKLAR = ["Olay ID", "Olay türü", "Kaynak IP", "Hedef IP", "Cihaz", "Son görülme (UTC+03:00)", "Tekrar sayısı"]
YENI_BASLIKLAR = ["Olay ID", "Olay türü", "Kaynak IP", "Hedef IP", "Cihaz", "Durum", "Atanan analist",
                  "Son görülme (UTC+03:00)", "Tekrar sayısı"]


@pytest.fixture(autouse=True)
def ortam_temiz(monkeypatch):
    """Bayraklar her test KAPALI başlar (kabukta açık kalmış olsa bile)."""
    monkeypatch.delenv("ANALYST_EVENTS_ENABLED", raising=False)
    monkeypatch.delenv("AUTO_ASSIGN_ENABLED", raising=False)


@pytest.fixture
def bayrak_acik(monkeypatch):
    monkeypatch.setenv("ANALYST_EVENTS_ENABLED", "true")


# ======================================================================
# Bölüm 1: db.son_olaylari_getir (sahte bağlantı)
# ======================================================================

class SahteBaglanti:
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
    monkeypatch.setattr("src.api.db.psycopg.connect", lambda adres, **ayar: SahteBaglanti(durum))
    return durum


ESKI_ANAHTARLAR = {"id", "olay_turu", "kaynak_ip", "hedef_ip", "cihaz_adi", "son_gorulme", "tekrar_sayisi"}


def test_bayrak_kapaliyken_eski_sorgu_ve_eski_sozluk_degismez(sahte_baglanti):
    sahte_baglanti.satirlar = [(5, "port_scan", "203.0.113.5", "10.0.0.2", "demo-fw-01", ZAMAN, 2)]
    sonuc = son_olaylari_getir(ADRES)
    assert sahte_baglanti.sorgular == [(OLAY_LISTE_SORGUSU, (50,))]
    assert set(sonuc[0]) == ESKI_ANAHTARLAR                              # yeni anahtar sızmaz
    for yasak in ("atanan_id", "durum", "kullanicilar", "LEFT JOIN"):
        assert yasak not in OLAY_LISTE_SORGUSU                           # eski şemada çalışan sorgu 002'ye dokunmaz


@pytest.mark.parametrize("deger", ["1", "true", "TRUE", " yes ", "on", "On"])
def test_bayrak_acikken_durumlu_sorgu_kullanilir(sahte_baglanti, monkeypatch, deger):
    monkeypatch.setenv("ANALYST_EVENTS_ENABLED", deger)
    son_olaylari_getir(ADRES)
    assert OLAY_LISTE_DURUMLU_SORGUSU is not None
    assert sahte_baglanti.sorgular == [(OLAY_LISTE_DURUMLU_SORGUSU, (50,))]


@pytest.mark.parametrize("deger", ["", "0", "false", "evet", "off", "2"])
def test_gecersiz_bayrak_degerlerinde_eski_sorgu(sahte_baglanti, monkeypatch, deger):
    monkeypatch.setenv("ANALYST_EVENTS_ENABLED", deger)
    son_olaylari_getir(ADRES)
    assert sahte_baglanti.sorgular == [(OLAY_LISTE_SORGUSU, (50,))]


def test_durumlu_sorgu_sozluge_durum_ve_atanan_kullanici_ekler(sahte_baglanti, bayrak_acik):
    sahte_baglanti.satirlar = [
        (5, "port_scan", "203.0.113.5", "10.0.0.2", "demo-fw-01", ZAMAN, 2, "inceleniyor", "analist1"),
        (4, "ssh_brute_force", "2001:db8::1", None, "demo-fw-02", ZAMAN, 1, "beklemede", None),
    ]
    assert son_olaylari_getir(ADRES) == [
        {"id": 5, "olay_turu": "port_scan", "kaynak_ip": "203.0.113.5", "hedef_ip": "10.0.0.2",
         "cihaz_adi": "demo-fw-01", "son_gorulme": ZAMAN, "tekrar_sayisi": 2,
         "durum": "inceleniyor", "atanan_kullanici": "analist1"},
        {"id": 4, "olay_turu": "ssh_brute_force", "kaynak_ip": "2001:db8::1", "hedef_ip": None,
         "cihaz_adi": "demo-fw-02", "son_gorulme": ZAMAN, "tekrar_sayisi": 1,
         "durum": "beklemede", "atanan_kullanici": None},
    ]


def test_durumlu_sorgu_left_join_parametreli_ve_siralama_ayni(sahte_baglanti, bayrak_acik):
    s = " ".join(OLAY_LISTE_DURUMLU_SORGUSU.split())
    assert "LEFT JOIN kullanicilar AS k ON k.id = o.atanan_id" in s    # atanmamış olay kaybolmaz
    assert "JOIN kullanicilar" not in s.replace("LEFT JOIN kullanicilar", "")   # INNER JOIN yok
    assert "JOIN cihazlar AS c ON c.id = o.cihaz_id" in s              # cihaz birleştirmesi eskisi gibi
    assert s.endswith("ORDER BY o.son_gorulme DESC, o.id DESC LIMIT %s")
    assert "ORDER BY o.son_gorulme DESC, o.id DESC LIMIT %s" in " ".join(OLAY_LISTE_SORGUSU.split())   # sıra eskisiyle aynı
    assert re.findall(r"%s", OLAY_LISTE_DURUMLU_SORGUSU) == ["%s"]      # tek parametre: limit
    son_olaylari_getir(ADRES)
    son_olaylari_getir(ADRES, limit=10)
    assert [p for _, p in sahte_baglanti.sorgular] == [(50,), (10,)]    # limit SQL'e yapıştırılmaz
    assert OLAY_LISTE_LIMITI == 50


def test_durumlu_sorgu_kullanicilar_tablosundan_yalniz_kullanici_adini_okur():
    """Parola özeti ya da başka kullanıcı sütunları listeye sızmasın."""
    kullanilan = set(re.findall(r"\bk\.(\w+)", OLAY_LISTE_DURUMLU_SORGUSU))
    assert kullanilan == {"id", "kullanici_adi"}                       # id yalnızca birleştirme koşulunda
    assert "parola" not in OLAY_LISTE_DURUMLU_SORGUSU.lower() and "SELECT *" not in OLAY_LISTE_DURUMLU_SORGUSU
    secilenler = OLAY_LISTE_DURUMLU_SORGUSU.split("FROM")[0]
    assert "k.kullanici_adi" in secilenler and "k.id" not in secilenler


def test_sorgu_degerleri_sql_metnine_yapistirilmaz():
    """İki sorgu da sabit metindir (f-string/format/% biçimlendirme yok): yalnızca %s yer tutucusu var."""
    for sorgu in (OLAY_LISTE_SORGUSU, OLAY_LISTE_DURUMLU_SORGUSU):
        assert "{" not in sorgu and "'" not in sorgu and '"' not in sorgu
    kaynak = open(db.__file__, encoding="utf-8").read()
    govde = kaynak.split("def son_olaylari_getir")[1].split("\ndef ")[0]
    assert "f\"" not in govde and "f'" not in govde and ".format(" not in govde and "% (" not in govde


def test_atama_ve_olay_isleme_kodu_bu_gorevde_degismedi():
    """Atama algoritması ve olay yazan sorgu (OLAY_SORGUSU) aynı kalır; yalnızca okuma sorgusu eklendi."""
    assert "ON CONFLICT (fingerprint) DO UPDATE" in db.OLAY_SORGUSU and "tekrar_sayisi + 1" in db.OLAY_SORGUSU
    assert "atanan_id" not in db.OLAY_SORGUSU
    import src.api.atama as atama
    assert atama.AZAMI_ACIK_OLAY == 5 and atama.KAPATILDI == "kapatildi"
    assert "durum <> %s" in atama.ACIK_SAYIM_SORGUSU                    # kapanan olay açık sayıdan düşer


# ======================================================================
# Bölüm 2: /yonetici sayfası (sahte veritabanı katmanı)
# ======================================================================

def ornek_olay(**alan):
    olay = {"id": 1, "olay_turu": "ssh_brute_force", "kaynak_ip": "203.0.113.5", "hedef_ip": None,
            "cihaz_adi": "demo-fw-01", "tekrar_sayisi": 3, "son_gorulme": ZAMAN,
            "durum": "beklemede", "atanan_kullanici": None}
    olay.update(alan)
    return olay


def eski_olay(**alan):
    olay = ornek_olay(**alan)
    del olay["durum"], olay["atanan_kullanici"]
    return olay


@pytest.fixture
def sistem(monkeypatch):
    durum = type("Durum", (), {})()
    durum.tablo = {1: {"id": 1, "kullanici_adi": "yonetici1", "yetki": 1},
                   2: {"id": 2, "kullanici_adi": "analist1", "yetki": 0}}
    durum.olaylar = []
    durum.olay_cagrilari = []
    durum.kullanici_cagrilari = []

    def sahte_giris(database_url, kullanici_adi, parola):
        for k in durum.tablo.values():
            if k["kullanici_adi"] == kullanici_adi and PAROLALAR.get(kullanici_adi) == parola:
                return dict(k)
        return None

    def sahte_kullanici(url, kimlik):
        durum.kullanici_cagrilari.append(kimlik)
        return dict(durum.tablo[kimlik]) if kimlik in durum.tablo else None

    def sahte_olaylar(database_url):
        durum.olay_cagrilari.append(database_url)
        return [dict(o) for o in durum.olaylar]

    monkeypatch.setattr("src.api.web.giris_isle", sahte_giris)
    monkeypatch.setattr("src.api.web.kullanici_getir", sahte_kullanici)
    monkeypatch.setattr("src.api.web.son_olaylari_getir", sahte_olaylar)
    monkeypatch.setattr("src.api.web.analistin_olaylarini_getir", lambda url, kimlik, limit=50: [])
    return durum


def uygulama_yap(**ekstra):
    ayar = {"API_KEY": API_ANAHTARI, "DATABASE_URL": DB_ADRESI, "SECRET_KEY": SECRET_KEY,
            "SESSION_COOKIE_SECURE": False}
    ayar.update(ekstra)
    return create_app(ayar)


@pytest.fixture
def istemci(sistem):
    return uygulama_yap().test_client()


def giris_yap(istemci, kullanici_adi):
    govde = istemci.get("/giris").get_data(as_text=True)
    token = re.search(r'name="csrf_token" value="([0-9a-f]{64})"', govde).group(1)
    return istemci.post("/giris", data={"kullanici_adi": kullanici_adi, "parola": PAROLALAR[kullanici_adi],
                                        "csrf_token": token})


def yonetici_sayfasi(istemci):
    giris_yap(istemci, "yonetici1")
    return istemci.get("/yonetici")


def basliklar(govde):
    thead = re.search(r"<thead>(.*?)</thead>", govde, re.S).group(1)
    return [re.sub(r"<[^>]+>", "", b).strip() for b in re.findall(r"<th[^>]*>(.*?)</th>", thead, re.S)]


def hucreler(govde):
    """Gövde satırlarını [[ham hücre html, ...], ...] olarak döndürür."""
    tbody = re.search(r"<tbody>(.*?)</tbody>", govde, re.S).group(1)
    return [[h.strip() for h in re.findall(r"<td[^>]*>(.*?)</td>", satir, re.S)]
            for satir in re.findall(r"<tr>(.*?)</tr>", tbody, re.S)]


def duz(hucre):
    return re.sub(r"<[^>]+>", "", hucre).strip()


# ---------- bayrak açık: yeni sütunlar ----------

def test_bayrak_acikken_tum_sutunlar_ve_satirlar(istemci, sistem, bayrak_acik):
    sistem.olaylar = [
        ornek_olay(id=12, olay_turu="port_scan", kaynak_ip="198.51.100.7", hedef_ip="10.0.0.2", cihaz_adi="demo-fw-02",
                   tekrar_sayisi=1, durum="inceleniyor", atanan_kullanici="analist1"),
        ornek_olay(id=7),
    ]
    yanit = yonetici_sayfasi(istemci)
    govde = yanit.get_data(as_text=True)
    assert yanit.status_code == 200
    assert basliklar(govde) == YENI_BASLIKLAR
    assert [[duz(h) for h in satir] for satir in hucreler(govde)] == [
        ["12", "port_scan", "198.51.100.7", "10.0.0.2", "demo-fw-02", "İnceleniyor", "analist1",
         "2026-11-24 13:58:18", "1"],
        ["7", "ssh_brute_force", "203.0.113.5", "-", "demo-fw-01", "Beklemede", "Atanmadı",
         "2026-11-24 13:58:18", "3"],
    ]
    assert sistem.olay_cagrilari == [DB_ADRESI]


@pytest.mark.parametrize("durum", list(DURUMLAR))
def test_her_durum_dogru_etiket_ve_bootstrap_sinifiyla_gosterilir(istemci, sistem, bayrak_acik, durum):
    atanan = None if durum == "beklemede" else "analist1"
    sistem.olaylar = [ornek_olay(durum=durum, atanan_kullanici=atanan)]
    govde = yonetici_sayfasi(istemci).get_data(as_text=True)
    etiket, sinif = DURUMLAR[durum]
    durum_hucresi = hucreler(govde)[0][5]
    assert durum_hucresi == f'<span class="badge {sinif}">{etiket}</span>'


def test_durum_etiketleri_diger_ekranlarla_ayni_eslemeyi_kullanir():
    """Aynı durum, analist listesi ve detay ekranında da aynı etiket + renkle gösterilir (tutarlılık)."""
    from pathlib import Path
    sablonlar = Path(__file__).resolve().parents[1] / "src" / "api" / "templates"
    for ad in ("analist.html", "olay_detay.html", "yonetici.html"):
        metin = (sablonlar / ad).read_text(encoding="utf-8")
        assert '"atandi": "text-bg-primary", "inceleniyor": "text-bg-warning", "kapatildi": "text-bg-success"' in metin, ad
        assert '"beklemede": "Beklemede", "atandi": "Atandı", "inceleniyor": "İnceleniyor", "kapatildi": "Kapatıldı"' in metin, ad


def test_atanmamis_olay_listeden_kaybolmaz_ve_atanmadi_yazar(istemci, sistem, bayrak_acik):
    sistem.olaylar = [ornek_olay(id=3, durum="beklemede", atanan_kullanici=None),
                      ornek_olay(id=2, durum="atandi", atanan_kullanici="analist1"),
                      ornek_olay(id=1, durum="kapatildi", atanan_kullanici="analist1")]
    satirlar = [[duz(h) for h in s] for s in hucreler(yonetici_sayfasi(istemci).get_data(as_text=True))]
    assert [s[0] for s in satirlar] == ["3", "2", "1"]                  # sıra veritabanından geldiği gibi
    assert [s[6] for s in satirlar] == ["Atanmadı", "analist1", "analist1"]


def test_atanmadi_yazisi_soluk_stille_ve_yalniz_atanmamislarda(istemci, sistem, bayrak_acik):
    sistem.olaylar = [ornek_olay(id=2, atanan_kullanici=None), ornek_olay(id=1, durum="atandi", atanan_kullanici="analist1")]
    hucre = [s[6] for s in hucreler(yonetici_sayfasi(istemci).get_data(as_text=True))]
    assert hucre[0] == '<span class="text-body-secondary">Atanmadı</span>' and hucre[1] == "analist1"


def test_kapanmis_olayin_atanani_gorunmeye_devam_eder(istemci, sistem, bayrak_acik):
    sistem.olaylar = [ornek_olay(durum="kapatildi", atanan_kullanici="analist1")]
    satir = hucreler(yonetici_sayfasi(istemci).get_data(as_text=True))[0]
    assert duz(satir[5]) == "Kapatıldı" and satir[6] == "analist1"


def test_bilinmeyen_durum_yalnizca_gri_etiketle_ve_kacislanir_gosterilir(istemci, sistem, bayrak_acik):
    sistem.olaylar = [ornek_olay(durum="yeni_durum"), ornek_olay(id=2, durum=SCRIPT)]
    satirlar = hucreler(yonetici_sayfasi(istemci).get_data(as_text=True))
    assert satirlar[0][5] == '<span class="badge text-bg-secondary">yeni_durum</span>'
    assert satirlar[1][5] == f'<span class="badge text-bg-secondary">{SCRIPT_KACIS}</span>'


@pytest.mark.parametrize("alan", ["atanan_kullanici", "cihaz_adi", "olay_turu", "kaynak_ip", "durum"])
def test_xss_tum_alanlarda_kacislanir(istemci, sistem, bayrak_acik, alan):
    sistem.olaylar = [ornek_olay(**{alan: SCRIPT})]
    govde = yonetici_sayfasi(istemci).get_data(as_text=True)
    assert SCRIPT not in govde and SCRIPT_KACIS in govde


def test_olay_id_sayi_olarak_yazilir_ve_baglanti_yok(istemci, sistem, bayrak_acik):
    """Yönetici ekranında olay ayrıntı sayfası yoktur (analist ekranına özeldir): ID düz metindir, bağlantı değildir."""
    sistem.olaylar = [ornek_olay(id=123456789)]
    govde = yonetici_sayfasi(istemci).get_data(as_text=True)
    assert hucreler(govde)[0][0] == "123456789"
    assert "/analist/olay/" not in govde and "<a " not in re.search(r"<tbody>(.*?)</tbody>", govde, re.S).group(1)


def test_tablo_satir_ici_stil_ya_da_script_icermez(istemci, sistem, bayrak_acik):
    """CSP satır içi stil/betiği engeller: tabloda style=, onclick vb. olmamalı."""
    sistem.olaylar = [ornek_olay(durum="inceleniyor", atanan_kullanici="analist1")]
    tablo = re.search(r"<table.*?</table>", yonetici_sayfasi(istemci).get_data(as_text=True), re.S).group(0)
    for yasak in ("style=", "onclick", "<script", "javascript:"):
        assert yasak not in tablo


def test_olay_yokken_bos_mesaj_bayrak_acikken_de(istemci, sistem, bayrak_acik):
    govde = yonetici_sayfasi(istemci).get_data(as_text=True)
    assert "Henüz kayıtlı güvenlik olayı yok." in govde and "<table" not in govde


# ---------- bayrak kapalı: eski şemada çalışan görünüm ----------

def test_bayrak_kapaliyken_olay_id_gosterilir_durum_ve_analist_gosterilmez(istemci, sistem):
    sistem.olaylar = [eski_olay(id=2, olay_turu="port_scan", kaynak_ip="198.51.100.7", hedef_ip="10.0.0.2",
                                cihaz_adi="demo-fw-02", tekrar_sayisi=1), eski_olay(id=1)]
    yanit = yonetici_sayfasi(istemci)
    govde = yanit.get_data(as_text=True)
    assert yanit.status_code == 200
    assert basliklar(govde) == ESKI_BASLIKLAR
    assert [[duz(h) for h in s] for s in hucreler(govde)] == [
        ["2", "port_scan", "198.51.100.7", "10.0.0.2", "demo-fw-02", "2026-11-24 13:58:18", "1"],
        ["1", "ssh_brute_force", "203.0.113.5", "-", "demo-fw-01", "2026-11-24 13:58:18", "3"],
    ]
    for olmamali in ("Atanmadı", "badge", "Atanan analist", ">Durum<"):
        assert olmamali not in re.search(r"<table.*?</table>", govde, re.S).group(0)


def test_bayrak_kapaliyken_sayfa_durum_sutunlarinin_neden_yok_oldugunu_soyler(istemci, sistem):
    sistem.olaylar = [eski_olay()]
    govde = yonetici_sayfasi(istemci).get_data(as_text=True)
    assert "Durum ve atanan analist sütunları" in govde and "gösterilmiyor" in govde


def test_bayrak_acikken_bu_aciklama_gorunmez(istemci, sistem, bayrak_acik):
    sistem.olaylar = [ornek_olay()]
    assert "gösterilmiyor" not in yonetici_sayfasi(istemci).get_data(as_text=True)


# ---------- açıklama ("Planlanan işlemler") metni ----------

def test_bayrak_acikken_olay_durum_takibi_artik_planlanan_islem_degil(istemci, sistem, bayrak_acik):
    sistem.olaylar = [ornek_olay()]
    govde = yonetici_sayfasi(istemci).get_data(as_text=True)
    ust = govde.split("Son Güvenlik Olayları")[0]
    assert "Kullanıcı hesaplarını yönetme" in ust and "Kayıtlı cihazları görüntüleme" in ust   # gerçekten planlananlar
    assert "Olay durumunu takip etme" not in ust                                                # artık gerçek
    assert "olay durum takibi henüz geliştirme" not in " ".join(ust.split())
    assert "Olay durumu ve atanan analist aşağıdaki tabloda izlenebilir" in " ".join(ust.split())
    assert "Kullanıcı yönetimi ve cihaz listesi henüz geliştirme aşamasındadır" in " ".join(ust.split())


def test_bayrak_kapaliyken_aciklama_metni_gercege_uygun_kalir(istemci, sistem):
    govde = " ".join(yonetici_sayfasi(istemci).get_data(as_text=True).split())
    assert "Olay durumunu takip etme" in govde                                  # durum takibi bu modda hâlâ planlanan
    assert "Kullanıcı yönetimi, cihaz listesi ve olay durum takibi henüz geliştirme aşamasındadır" in govde
    assert "aşağıdaki tabloda izlenebilir" not in govde


# ---------- rol kontrolü, hata davranışı ----------

@pytest.mark.parametrize("giris", [None, "analist1"])
def test_yetkisiz_istekte_sorgu_calismaz_ve_veri_gonderilmez(istemci, sistem, bayrak_acik, giris):
    sistem.olaylar = [ornek_olay(cihaz_adi="gizli-cihaz", atanan_kullanici="gizli-analist")]
    if giris:
        giris_yap(istemci, giris)
    yanit = istemci.get("/yonetici")
    assert yanit.status_code == 302 and sistem.olay_cagrilari == []
    govde = yanit.get_data(as_text=True)
    assert "gizli-cihaz" not in govde and "gizli-analist" not in govde
    sayfa = istemci.get("/yonetici", follow_redirects=True).get_data(as_text=True)
    assert "gizli-analist" not in sayfa and "Atanan analist" not in sayfa


def test_analist_sayfasi_yonetici_tablosunu_ve_baska_analistleri_gostermez(istemci, sistem, bayrak_acik):
    sistem.olaylar = [ornek_olay(atanan_kullanici="baska-analist")]
    giris_yap(istemci, "analist1")
    govde = istemci.get("/analist").get_data(as_text=True)
    assert "baska-analist" not in govde and "Atanan analist" not in govde and "Son Güvenlik Olayları" not in govde


@pytest.mark.parametrize("hata_sinifi", [psycopg.OperationalError, psycopg.errors.UndefinedColumn,
                                         psycopg.errors.UndefinedTable, psycopg.errors.InsufficientPrivilege])
def test_veritabani_hatasi_503_sir_ve_ic_ayrinti_sizmaz(istemci, monkeypatch, caplog, bayrak_acik, hata_sinifi):
    giris_yap(istemci, "yonetici1")

    def patlat(*a, **k):
        raise hata_sinifi(SIR + " olaylar.atanan_id kullanicilar")

    monkeypatch.setattr("src.api.web.son_olaylari_getir", patlat)
    with caplog.at_level(logging.DEBUG):
        yanit = istemci.get("/yonetici")
    govde = yanit.get_data(as_text=True)
    assert yanit.status_code == 503 and "Hizmet kullanılamıyor" in govde
    for metin in (govde, caplog.text):
        assert "cok-gizli-sifre" not in metin and DB_ADRESI not in metin and "atanan_id" not in metin
    assert hata_sinifi.__name__ in caplog.text


def test_bayrak_degisince_ayni_istemci_iki_gorunumu_de_gosterir(istemci, sistem, monkeypatch):
    sistem.olaylar = [ornek_olay(durum="atandi", atanan_kullanici="analist1")]
    giris_yap(istemci, "yonetici1")
    monkeypatch.setenv("ANALYST_EVENTS_ENABLED", "1")
    assert basliklar(istemci.get("/yonetici").get_data(as_text=True)) == YENI_BASLIKLAR
    monkeypatch.setenv("ANALYST_EVENTS_ENABLED", "0")
    assert basliklar(istemci.get("/yonetici").get_data(as_text=True)) == ESKI_BASLIKLAR


# ======================================================================
# Bölüm 3: gerçek SQL (002 şeması olan izole test veritabanı)
# ======================================================================

TEST_URL = os.environ.get("TEST_DATABASE_URL")
ADMIN_URL = os.environ.get("TEST_ADMIN_DATABASE_URL")
veritabani_gerekli = pytest.mark.skipif(
    not (TEST_URL and ADMIN_URL),
    reason="TEST_DATABASE_URL ve TEST_ADMIN_DATABASE_URL tanımlı değil (gerçek SQL testleri atlandı)",
)
TEST_CIHAZ = "test-fw-01"
ON_EK = "test_ytablo_"
SAHTE_HASH = "$argon2id$v=19$m=1024,t=1,p=1$c2FodGVfdHV6$c2FodGVfaGFzaF9kZWdlcmk"


@pytest.fixture
def gercek_db(bayrak_acik):
    """002 uygulanmamışsa gerçek testler atlanır."""
    with psycopg.connect(ADMIN_URL) as conn:
        var = conn.execute("""SELECT count(*) FROM information_schema.columns
                              WHERE table_name = 'olaylar' AND column_name IN ('atanan_id', 'durum')""").fetchone()[0]
    if var != 2:
        pytest.skip("olaylar.atanan_id/durum yok: 002_olay_atama.sql bu test veritabanına uygulanmamış")


@pytest.fixture
def kullanici_uret(gercek_db):
    """Test kullanıcıları üretir; bitince hesapları pasifleştirir (kullanıcı satırları silinmez)."""
    olusturulan = []

    def uret(yetki=0, ad=None):
        ad = ad or (ON_EK + uuid.uuid4().hex[:12])
        with psycopg.connect(ADMIN_URL) as conn:
            kimlik = conn.execute(
                "INSERT INTO kullanicilar (kullanici_adi, parola_hash, yetki) VALUES (%s, %s, %s) RETURNING id",
                (ad, SAHTE_HASH, yetki)).fetchone()[0]
        olusturulan.append(kimlik)
        return kimlik, ad

    yield uret
    with psycopg.connect(ADMIN_URL) as conn:
        conn.execute("UPDATE kullanicilar SET aktif_mi = FALSE WHERE id = ANY(%s)", (olusturulan,))


def olay_hazirla(analist=None, durum="beklemede", zaman=None):
    """Test veritabanına bir olay ekler; analist verilmişse atar.

    Zaman ŞİMDİKİ andır, gelecek değil: test_olay_listesi.py gibi testler kendi olaylarını uzak gelecekte ekleyip
    "en üstteki olaylar benimkiler" diye sıralama doğrular; bu testlerin artık satırları o sıralamayı bozmamalıdır.
    Bu yüzden burada listeler limit=1000 ile okunur ya da sayfa için limit yükseltilir (aşağıya bakın).
    """
    zaman = zaman or datetime.now(timezone.utc)
    parmak_izi = hashlib.sha256(uuid.uuid4().bytes).hexdigest()
    with psycopg.connect(ADMIN_URL) as conn:
        cihaz_id = conn.execute("SELECT id FROM cihazlar WHERE cihaz_adi = %s", (TEST_CIHAZ,)).fetchone()[0]
        olay = conn.execute(
            """INSERT INTO olaylar (cihaz_id, kaynak_ip, hedef_ip, olay_turu, fingerprint,
                                    ilk_gorulme, son_gorulme, olay_zamani)
               VALUES (%s, '198.51.100.9', NULL, 'ssh_brute_force', %s, %s, %s, %s) RETURNING id""",
            (cihaz_id, parmak_izi, zaman, zaman, zaman)).fetchone()[0]
        if analist is not None:
            conn.execute("UPDATE olaylar SET atanan_id = %s, durum = %s WHERE id = %s", (analist, durum, olay))
    return olay


def satir_bul(liste, olay_id):
    return next((o for o in liste if o["id"] == olay_id), None)


@veritabani_gerekli
def test_gercek_left_join_atanmamis_olay_listede_kalir(kullanici_uret, bayrak_acik):
    analist, ad = kullanici_uret()
    atanmamis, atanmis = olay_hazirla(), olay_hazirla(analist, "inceleniyor")
    liste = son_olaylari_getir(TEST_URL, limit=1000)
    bos = satir_bul(liste, atanmamis)
    assert bos is not None and bos["durum"] == "beklemede" and bos["atanan_kullanici"] is None
    dolu = satir_bul(liste, atanmis)
    assert dolu["durum"] == "inceleniyor" and dolu["atanan_kullanici"] == ad
    assert set(dolu) == ESKI_ANAHTARLAR | {"durum", "atanan_kullanici"}


@veritabani_gerekli
@pytest.mark.parametrize("durum", ["atandi", "inceleniyor", "kapatildi"])
def test_gercek_durumlar_ve_kullanici_adi_dogru_gelir(kullanici_uret, bayrak_acik, durum):
    analist, ad = kullanici_uret()
    olay = olay_hazirla(analist, durum)
    satir = satir_bul(son_olaylari_getir(TEST_URL, limit=1000), olay)
    assert satir["durum"] == durum and satir["atanan_kullanici"] == ad and satir["id"] == olay


@veritabani_gerekli
def test_gercek_left_join_satir_sayisini_ve_sirayi_degistirmez(kullanici_uret, bayrak_acik, monkeypatch):
    analist, _ = kullanici_uret()
    for i in range(4):
        olay_hazirla(analist if i % 2 else None, "atandi")
    yeni = [o["id"] for o in son_olaylari_getir(TEST_URL, limit=1000)]
    monkeypatch.delenv("ANALYST_EVENTS_ENABLED")
    eski = [o["id"] for o in son_olaylari_getir(TEST_URL, limit=1000)]
    assert yeni == eski and len(yeni) == len(set(yeni))                 # çoğalma ya da kayıp yok, sıra aynı


@veritabani_gerekli
def test_gercek_limit_ve_alan_tipleri(kullanici_uret, bayrak_acik):
    analist, _ = kullanici_uret()
    for _ in range(3):
        olay_hazirla(analist, "atandi")
    assert len(son_olaylari_getir(TEST_URL, limit=2)) == 2
    for o in son_olaylari_getir(TEST_URL, limit=3):
        assert isinstance(o["id"], int) and isinstance(o["tekrar_sayisi"], int) and o["son_gorulme"].tzinfo is not None
        assert o["durum"] in DURUMLAR and (o["atanan_kullanici"] is None or isinstance(o["atanan_kullanici"], str))


@veritabani_gerekli
def test_gercek_bayrak_kapaliyken_eski_sorgu_calisir(kullanici_uret, monkeypatch):
    analist, ad = kullanici_uret()
    olay = olay_hazirla(analist, "atandi")
    monkeypatch.delenv("ANALYST_EVENTS_ENABLED")
    satir = satir_bul(son_olaylari_getir(TEST_URL, limit=1000), olay)
    assert set(satir) == ESKI_ANAHTARLAR                                # durum/atanan bayrak kapalıyken dışarı çıkmaz


@veritabani_gerekli
def test_gercek_siber_api_rolu_kullanicilar_sorgusunu_calistirabilir(kullanici_uret, bayrak_acik):
    """TEST_DATABASE_URL uygulama rolüyle (siber_api) bağlanmalıdır: LEFT JOIN kullanicilar için gereken tablo SELECT
    yetkisi roles.sql/001 ile verilir. Yetki eksikse sorgu InsufficientPrivilege ile düşer."""
    kullanici_uret()
    with psycopg.connect(TEST_URL) as conn:
        satirlar = conn.execute(OLAY_LISTE_DURUMLU_SORGUSU, (5,)).fetchall()
    assert len(satirlar) == 5 and all(len(s) == 9 for s in satirlar)


@veritabani_gerekli
def test_gercek_uctan_uca_yonetici_sayfasi(kullanici_uret, bayrak_acik, monkeypatch):
    yonetici, _ = kullanici_uret(yetki=1)
    analist, analist_adi = kullanici_uret(ad=ON_EK + "xss<b>" + uuid.uuid4().hex[:6])
    atanmamis, kapali = olay_hazirla(), olay_hazirla(analist, "kapatildi")
    istemci = create_app({"API_KEY": API_ANAHTARI, "DATABASE_URL": TEST_URL, "SECRET_KEY": SECRET_KEY,
                          "SESSION_COOKIE_SECURE": False}).test_client()
    with istemci.session_transaction() as oturum:
        oturum["kullanici_id"] = yonetici
    # Sayfa varsayılan olarak en güncel 50 olayı gösterir; ortak test veritabanında bundan fazlası bulunabilir.
    # GERÇEK sorgu ve şablon çalışır; yalnızca limit yükseltilir ki test olaylarımız sayfada görünsün.
    monkeypatch.setattr("src.api.web.son_olaylari_getir", lambda url: son_olaylari_getir(url, limit=100000))
    yanit = istemci.get("/yonetici")
    govde = yanit.get_data(as_text=True)
    assert yanit.status_code == 200 and basliklar(govde) == YENI_BASLIKLAR
    satirlar = {duz(s[0]): [html.unescape(duz(h)) for h in s] for s in hucreler(govde)}
    assert satirlar[str(atanmamis)][5:7] == ["Beklemede", "Atanmadı"]
    assert satirlar[str(kapali)][5] == "Kapatıldı" and satirlar[str(kapali)][6] == analist_adi
    assert "<b>" not in govde.split("<tbody>")[1] and "&lt;b&gt;" in govde                  # kullanıcı adı kaçışlı
    monkeypatch.setenv("ANALYST_EVENTS_ENABLED", "false")
    govde = istemci.get("/yonetici").get_data(as_text=True)
    assert basliklar(govde) == ESKI_BASLIKLAR


@veritabani_gerekli
def test_gercek_analist_yonetici_tablosunu_goremez(kullanici_uret, bayrak_acik):
    analist, _ = kullanici_uret()
    olay_hazirla(analist, "atandi")
    istemci = create_app({"API_KEY": API_ANAHTARI, "DATABASE_URL": TEST_URL, "SECRET_KEY": SECRET_KEY,
                          "SESSION_COOKIE_SECURE": False}).test_client()
    with istemci.session_transaction() as oturum:
        oturum["kullanici_id"] = analist
    yanit = istemci.get("/yonetici")
    assert yanit.status_code == 302 and yanit.headers["Location"].endswith("/analist")
    assert "Atanan analist" not in yanit.get_data(as_text=True)


# ---------- ESKİ (001'li, 002'siz) şema: geçici veritabanı gerekir ----------

YONETICI_URL = os.environ.get("TEST_MIGRATION_ADMIN_URL")
eski_sema_gerekli = pytest.mark.skipif(
    not YONETICI_URL, reason="TEST_MIGRATION_ADMIN_URL tanımlı değil (eski şema testleri atlandı)")
DATABASE_DIZINI = os.path.join(os.path.dirname(os.path.abspath(__file__)), os.pardir, "database")


@pytest.fixture
def eski_sema():
    """schema + roles + 001 uygulanmış (002 YOK) geçici veritabanı; (adres, yonetici_id) döndürür, sonra siler."""
    assert conninfo_to_dict(YONETICI_URL).get("dbname") != "siber_olay_yonetimi", "Gerçek veritabanını göstermeyin."
    with psycopg.connect(YONETICI_URL, autocommit=True) as conn:
        if conn.execute("SELECT 1 FROM pg_roles WHERE rolname = 'siber_api'").fetchone() is None:
            pytest.skip("siber_api rolü kümede yok; testler küme genelinde rol oluşturmaz")
    ad = "t_ytablo_" + uuid.uuid4().hex[:10]
    with psycopg.connect(YONETICI_URL, autocommit=True) as conn:
        conn.execute(sql.SQL("CREATE DATABASE {}").format(sql.Identifier(ad)))
    adres = make_conninfo(YONETICI_URL, dbname=ad)
    try:
        conn = psycopg.connect(adres, autocommit=True)
        for dosya in ("schema.sql", "roles.sql", "migrations/001_kullanicilar.sql"):
            conn.execute(open(os.path.join(DATABASE_DIZINI, dosya), encoding="utf-8").read())
        yonetici = conn.execute(
            "INSERT INTO kullanicilar (kullanici_adi, parola_hash, yetki) VALUES ('eski_yonetici', %s, 1) RETURNING id",
            (SAHTE_HASH,)).fetchone()[0]
        cihaz = conn.execute("INSERT INTO cihazlar (cihaz_adi, ip_adresi) VALUES ('eski-fw', '192.0.2.1') RETURNING id").fetchone()[0]
        conn.execute("""INSERT INTO olaylar (cihaz_id, kaynak_ip, hedef_ip, olay_turu, fingerprint, ilk_gorulme, son_gorulme, olay_zamani)
                        VALUES (%s, '198.51.100.9', NULL, 'ssh_brute_force', %s, now(), now(), now())""",
                     (cihaz, hashlib.sha256(b"eski").hexdigest()))
        conn.close()
        yield adres, yonetici
    finally:
        with psycopg.connect(YONETICI_URL, autocommit=True) as conn:
            conn.execute(sql.SQL("DROP DATABASE IF EXISTS {} WITH (FORCE)").format(sql.Identifier(ad)))


def eski_sema_istemci(adres, yonetici):
    istemci = create_app({"API_KEY": API_ANAHTARI, "DATABASE_URL": adres, "SECRET_KEY": SECRET_KEY,
                          "SESSION_COOKIE_SECURE": False}).test_client()
    with istemci.session_transaction() as oturum:
        oturum["kullanici_id"] = yonetici
    return istemci


@eski_sema_gerekli
def test_eski_sema_bayrak_kapaliyken_yonetici_sayfasi_calisir(eski_sema):
    adres, yonetici = eski_sema
    liste = son_olaylari_getir(adres)
    assert len(liste) == 1 and set(liste[0]) == ESKI_ANAHTARLAR
    yanit = eski_sema_istemci(adres, yonetici).get("/yonetici")
    govde = yanit.get_data(as_text=True)
    assert yanit.status_code == 200 and basliklar(govde) == ESKI_BASLIKLAR and "eski-fw" in govde


@eski_sema_gerekli
def test_eski_sema_bayrak_yanlislikla_acilirsa_503_olur_ve_sir_sizmaz(eski_sema, bayrak_acik, caplog):
    """002 yokken bayrak açılırsa sorgu UndefinedColumn verir: sessiz yanlış veri yok, güvenli 503."""
    adres, yonetici = eski_sema
    with caplog.at_level(logging.DEBUG):
        yanit = eski_sema_istemci(adres, yonetici).get("/yonetici")
    govde = yanit.get_data(as_text=True)
    assert yanit.status_code == 503 and "Hizmet kullanılamıyor" in govde
    assert "atanan_id" not in govde and "UndefinedColumn" in caplog.text
