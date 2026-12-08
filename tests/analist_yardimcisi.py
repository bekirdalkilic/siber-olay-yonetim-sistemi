"""Analist olay testlerinin (kapat, not ekle, incelemeye başla) ortak sahte katmanı ve yardımcıları.

Gerçek veritabanı yoktur: giriş, kullanıcı ve olay okuma işlevleri web katmanında sahte olanlarla değiştirilir.
Her test dosyası kendi işlemini (olayi_kapat, not_ekle, incelemeye_basla) ayrıca taklit eder.
"""
import re
from datetime import datetime, timezone

import pytest

from src.api.app import create_app

API_ANAHTARI = "test-api-anahtari"
DB_ADRESI = "postgresql://kullanici:cok-gizli-sifre@localhost/test"
SECRET_KEY = "x" * 40
SIR = f"connection failed {DB_ADRESI} cok-gizli-sifre"
PAROLALAR = {"yonetici1": "yonetici-parolasi-1", "analist1": "analist-parolasi-1", "analist2": "analist-parolasi-2"}
ZAMAN = datetime(2026, 11, 24, 10, 58, 18, tzinfo=timezone.utc)
SCRIPT = "<script>alert(1)</script>"
SCRIPT_KACIS = "&lt;script&gt;alert(1)&lt;/script&gt;"
CSRF_DESENI = r'name="csrf_token" value="([0-9a-f]{64})"'


@pytest.fixture(autouse=True)
def ortam_temiz(monkeypatch):
    """Her test özellik bayrakları KAPALI başlar (gerçek ortam değişkeni testi etkilemesin)."""
    monkeypatch.delenv("ANALYST_EVENTS_ENABLED", raising=False)
    monkeypatch.delenv("AUTO_ASSIGN_ENABLED", raising=False)


@pytest.fixture
def bayrak_acik(monkeypatch):
    monkeypatch.setenv("ANALYST_EVENTS_ENABLED", "true")


def ornek_olay(id=5, atanan_id=2, durum="inceleniyor", hareketler=(), **alan):
    olay = {"id": id, "olay_turu": "port_scan", "kaynak_ip": "203.0.113.5", "hedef_ip": "10.0.0.2",
            "cihaz_adi": "demo-fw-01", "durum": durum, "tekrar_sayisi": 3,
            "ilk_gorulme": ZAMAN, "son_gorulme": ZAMAN, "olay_zamani": ZAMAN}
    olay.update(alan)
    return {"olay": olay, "atanan_id": atanan_id, "hareketler": list(hareketler)}


def sahte_sistem_kur(monkeypatch):
    """Sahte kullanıcı tablosu (1 yönetici, 2 ve 3 analist) ve sahte olaylar kurar; durum nesnesini döndürür.

    durum.tablo, durum.olaylar, durum.kullanici_cagrilari ve durum.bul(olay_id) vardır. Her test dosyası kendi
    sahte işlemini (örn. olayi_kapat) bu nesneye bağlar.
    """
    durum = type("Durum", (), {})()
    durum.tablo = {
        1: {"id": 1, "kullanici_adi": "yonetici1", "yetki": 1},
        2: {"id": 2, "kullanici_adi": "analist1", "yetki": 0},
        3: {"id": 3, "kullanici_adi": "analist2", "yetki": 0},
    }
    durum.olaylar = []
    durum.kullanici_cagrilari = []

    def sahte_giris(database_url, kullanici_adi, parola):
        for k in durum.tablo.values():
            if k["kullanici_adi"] == kullanici_adi and PAROLALAR.get(kullanici_adi) == parola:
                return dict(k)
        return None

    def sahte_kullanici(url, kimlik):
        durum.kullanici_cagrilari.append(kimlik)
        return dict(durum.tablo[kimlik]) if kimlik in durum.tablo else None

    def bul(olay_id):
        return next((o for o in durum.olaylar if o["olay"]["id"] == olay_id), None)

    def sahte_detay(database_url, analist_id, olay_id, **ayar):
        o = bul(olay_id)
        if o is None or o["atanan_id"] != analist_id:
            return None
        return {"olay": dict(o["olay"]), "hareketler": list(o["hareketler"]), "hareketler_kisaltildi": False}

    durum.bul = bul
    monkeypatch.setattr("src.api.web.giris_isle", sahte_giris)
    monkeypatch.setattr("src.api.web.kullanici_getir", sahte_kullanici)
    monkeypatch.setattr("src.api.web.analistin_olay_detayini_getir", sahte_detay)
    monkeypatch.setattr("src.api.web.analistin_olaylarini_getir", lambda url, kimlik, limit=50: [])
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
    return re.search(CSRF_DESENI, istemci.get("/giris").get_data(as_text=True)).group(1)


def giris_yap(istemci, kullanici_adi):
    return istemci.post("/giris", data={"kullanici_adi": kullanici_adi, "parola": PAROLALAR[kullanici_adi],
                                        "csrf_token": csrf_al(istemci)})


def sayfa_tokeni(istemci, adres="/analist/olay/5"):
    """Giriş yapmış oturumun CSRF token'ını sayfadaki formdan okur (tarayıcının yaptığı gibi)."""
    return re.search(CSRF_DESENI, istemci.get(adres).get_data(as_text=True)).group(1)
