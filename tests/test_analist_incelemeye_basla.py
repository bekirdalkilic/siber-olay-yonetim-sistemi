"""Analist "İncelemeye Başla" işlemi: POST /analist/olay/<olay_id>/incelemeye-basla.

Üç bölüm:
  1. Buton ve form görünümü (sahte veritabanı katmanı).
  2. POST rotası: bayrak, yetkilendirme, CSRF, yönlendirme, hata kodları, 503 (sahte veritabanı katmanı;
     iş mantığı src/api/inceleme.py'de ve orada ayrıca test edilir).
  3. Gerçek SQL ve uçtan uca: sadece TEST_DATABASE_URL ve TEST_ADMIN_DATABASE_URL tanımlıysa çalışır.
     AYRI bir test veritabanında çalıştırılmalıdır (schema.sql, roles.sql, 001, 002 ve 003 uygulanmış, içinde
     "test-fw-01" cihazı olan). GERÇEK veritabanında ÇALIŞTIRMAYIN: siber_api satır silemediği için test
     olayları orada kalır. 003 uygulanmamışsa Bölüm 3 "atlandı" olarak görünür.
"""
import hashlib
import logging
import os
import re
import threading
import time
import uuid
from datetime import datetime, timedelta, timezone

import psycopg
import pytest

import src.api.inceleme as inceleme
from src.api.app import create_app
from src.api.inceleme import OlayIslemHatasi

API_ANAHTARI = "test-api-anahtari"
DB_ADRESI = "postgresql://kullanici:cok-gizli-sifre@localhost/test"
SECRET_KEY = "x" * 40
SIR = f"connection failed {DB_ADRESI} cok-gizli-sifre"
PAROLALAR = {"yonetici1": "yonetici-parolasi-1", "analist1": "analist-parolasi-1", "analist2": "analist-parolasi-2"}
ZAMAN = datetime(2026, 11, 24, 10, 58, 18, tzinfo=timezone.utc)
SCRIPT = "<script>alert(1)</script>"
SCRIPT_KACIS = "&lt;script&gt;alert(1)&lt;/script&gt;"
BASLA_YAZISI = "İncelemeye Başla"


@pytest.fixture(autouse=True)
def ortam_temiz(monkeypatch):
    """Her test özellik bayrakları KAPALI başlar (gerçek ortam değişkeni testi etkilemesin)."""
    monkeypatch.delenv("ANALYST_EVENTS_ENABLED", raising=False)
    monkeypatch.delenv("AUTO_ASSIGN_ENABLED", raising=False)


@pytest.fixture
def bayrak_acik(monkeypatch):
    monkeypatch.setenv("ANALYST_EVENTS_ENABLED", "true")


# ======================================================================
# Sahte katman: kullanıcı tablosu, olaylar ve inceleme.py'nin davranışını taklit eden incelemeye_basla
# ======================================================================

def ornek_olay(id=5, atanan_id=2, durum="atandi", hareketler=(), **alan):
    olay = {"id": id, "olay_turu": "port_scan", "kaynak_ip": "203.0.113.5", "hedef_ip": "10.0.0.2",
            "cihaz_adi": "demo-fw-01", "durum": durum, "tekrar_sayisi": 3,
            "ilk_gorulme": ZAMAN, "son_gorulme": ZAMAN, "olay_zamani": ZAMAN}
    olay.update(alan)
    return {"olay": olay, "atanan_id": atanan_id, "hareketler": list(hareketler)}


@pytest.fixture
def sistem(monkeypatch):
    """Sahte kullanıcı tablosu (1 yönetici, 2 ve 3 analist), sahte olaylar ve sahte incelemeye_basla.

    Sahte incelemeye_basla, gerçeğin hata kodlarını taklit eder (olay_bulunamadi / gecersiz_durum) ve durumu
    değiştirir; böylece "tekrar tıklama" gibi akışlar rota seviyesinde de sınanabilir.
    """
    durum = type("Durum", (), {})()
    durum.tablo = {
        1: {"id": 1, "kullanici_adi": "yonetici1", "yetki": 1},
        2: {"id": 2, "kullanici_adi": "analist1", "yetki": 0},
        3: {"id": 3, "kullanici_adi": "analist2", "yetki": 0},
    }
    durum.olaylar = []
    durum.basla_cagrilari = []      # (args, kwargs)
    durum.kullanici_cagrilari = []
    durum.basla_hatasi = None       # doluysa incelemeye_basla bunu fırlatır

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

    def sahte_basla(*args, **kwargs):
        durum.basla_cagrilari.append((args, kwargs))
        if durum.basla_hatasi is not None:
            raise durum.basla_hatasi
        database_url, olay_id, kullanici_id = args[:3]
        o = bul(olay_id)
        if o is None or o["atanan_id"] != kullanici_id:
            raise OlayIslemHatasi("olay_bulunamadi", "Olay bulunamadı.")
        if o["olay"]["durum"] != "atandi":
            raise OlayIslemHatasi("gecersiz_durum", "Olay bu işlem için uygun durumda değil.")
        o["olay"]["durum"] = "inceleniyor"
        o["hareketler"].append({"id": len(o["hareketler"]) + 1, "islem_turu": "incelemeye_baslandi",
                                "aciklama": None, "kullanici_adi": durum.tablo[kullanici_id]["kullanici_adi"],
                                "olusturulma": ZAMAN})
        return {"hareket_id": 1, "olay_id": olay_id, "islem_turu": "incelemeye_baslandi",
                "durum": "inceleniyor", "olusturulma": ZAMAN}

    monkeypatch.setattr("src.api.web.giris_isle", sahte_giris)
    monkeypatch.setattr("src.api.web.kullanici_getir", sahte_kullanici)
    monkeypatch.setattr("src.api.web.analistin_olay_detayini_getir", sahte_detay)
    monkeypatch.setattr("src.api.web.incelemeye_basla", sahte_basla)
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


CSRF_DESENI = r'name="csrf_token" value="([0-9a-f]{64})"'


def csrf_al(istemci):
    return re.search(CSRF_DESENI, istemci.get("/giris").get_data(as_text=True)).group(1)


def giris_yap(istemci, kullanici_adi):
    return istemci.post("/giris", data={"kullanici_adi": kullanici_adi, "parola": PAROLALAR[kullanici_adi],
                                        "csrf_token": csrf_al(istemci)})


def sayfa_tokeni(istemci, adres="/analist/olay/5"):
    """Giriş yapmış oturumun CSRF token'ını sayfadaki formdan okur (tarayıcının yaptığı gibi)."""
    return re.search(CSRF_DESENI, istemci.get(adres).get_data(as_text=True)).group(1)


def basla(istemci, hedef_olay=5, token="__sayfadan__", **form):
    """İncelemeye Başla formunu gönderir. token verilmezse detay sayfasından okunur; None ise hiç gönderilmez.
    Ek anahtar sözcükler FORM ALANI olarak gönderilir (sahte kimlik denemeleri için)."""
    if token == "__sayfadan__":
        token = sayfa_tokeni(istemci, f"/analist/olay/{hedef_olay}")
    veri = dict(form)
    if token is not None:
        veri["csrf_token"] = token
    return istemci.post(f"/analist/olay/{hedef_olay}/incelemeye-basla", data=veri)


def form_alanlari(govde):
    """İncelemeye Başla formunun (action, metot, [input adları], düğme yazısı) bilgisini döndürür; yoksa None."""
    m = re.search(r'<form([^>]*incelemeye-basla[^>]*)>(.*?)</form>', govde, re.S)
    if m is None:
        return None
    ozellik, icerik = m.groups()
    return {
        "action": re.search(r'action="([^"]*)"', ozellik).group(1),
        "method": re.search(r'method="([^"]*)"', ozellik).group(1).lower(),
        "inputlar": re.findall(r'<input[^>]*name="([^"]*)"', icerik),
        "dugmeler": [re.sub(r"<[^>]+>", "", b).strip() for b in re.findall(r"<button[^>]*>(.*?)</button>", icerik, re.S)],
    }


# ======================================================================
# Bölüm 1: buton ve form görünümü
# ======================================================================

def test_atandi_durumunda_incelemeye_basla_butonu_gosterilir(istemci, sistem, bayrak_acik):
    sistem.olaylar = [ornek_olay(durum="atandi")]
    giris_yap(istemci, "analist1")
    govde = istemci.get("/analist/olay/5").get_data(as_text=True)
    form = form_alanlari(govde)
    assert form == {"action": "/analist/olay/5/incelemeye-basla", "method": "post",
                    "inputlar": ["csrf_token"], "dugmeler": [BASLA_YAZISI]}
    assert govde.count("<form") == 2 and govde.count("<button") == 2     # çıkış formu + bu form


def test_form_yalnizca_csrf_alani_tasir_kullanici_kimligi_yok(istemci, sistem, bayrak_acik):
    sistem.olaylar = [ornek_olay(durum="atandi")]
    giris_yap(istemci, "analist1")
    govde = istemci.get("/analist/olay/5").get_data(as_text=True)
    m = re.search(r'<form[^>]*incelemeye-basla[^>]*>(.*?)</form>', govde, re.S).group(1)
    assert re.findall(r'<(?:input|select|textarea)[^>]*>', m) == [
        '<input type="hidden" name="csrf_token" value="' + sayfa_tokeni(istemci) + '">']
    for yasak in ("kullanici", "analist", "olay_id", "atanan", "durum"):
        assert yasak not in m


def test_formdaki_csrf_degeri_oturumdaki_tokendir(istemci, sistem, bayrak_acik):
    sistem.olaylar = [ornek_olay()]
    giris_yap(istemci, "analist1")
    govde = istemci.get("/analist/olay/5").get_data(as_text=True)
    tokenler = set(re.findall(CSRF_DESENI, govde))
    assert len(tokenler) == 1                                  # çıkış formuyla aynı oturum token'ı


@pytest.mark.parametrize("durum", ["kapatildi", "beklemede", "yeni_durum"])
def test_atandi_disindaki_durumlarda_buton_ve_form_yok(istemci, sistem, bayrak_acik, durum):
    # ('inceleniyor' burada yok: o durumda Not Ekle formu var; İncelemeye Başla formunun yokluğu aşağıda ayrıca sınanır.)
    sistem.olaylar = [ornek_olay(durum=durum)]
    giris_yap(istemci, "analist1")
    govde = istemci.get("/analist/olay/5").get_data(as_text=True)
    assert form_alanlari(govde) is None and BASLA_YAZISI not in govde
    assert govde.count("<form") == 1 and govde.count("<button") == 1       # yalnızca gezinme çubuğundaki çıkış
    assert "incelemeye-basla" not in govde


def test_buton_adresi_olay_numarasindan_uretilir(istemci, sistem, bayrak_acik):
    sistem.olaylar = [ornek_olay(id=5), ornek_olay(id=123456)]
    giris_yap(istemci, "analist1")
    assert form_alanlari(istemci.get("/analist/olay/123456").get_data(as_text=True))["action"] == \
        "/analist/olay/123456/incelemeye-basla"


def test_inceleniyor_sayfasinda_baslat_formu_yok_kapat_yalniz_inceleniyorda(istemci, sistem, bayrak_acik):
    giris_yap(istemci, "analist1")
    for durum in ("atandi", "inceleniyor"):
        sistem.olaylar = [ornek_olay(durum=durum)]
        govde = istemci.get("/analist/olay/5").get_data(as_text=True)
        assert re.findall(r'action="([^"]*)"', govde) == (
            ["/cikis", "/analist/olay/5/incelemeye-basla"] if durum == "atandi"
            else ["/cikis", "/analist/olay/5/not-ekle", "/analist/olay/5/kapat"])
        assert ("incelemeye-basla" in govde) == (durum == "atandi") and (BASLA_YAZISI in govde) == (durum == "atandi")
        # Olayı Kapat formu yalnızca 'inceleniyor' durumunda vardır (ayrıntısı tests/test_analist_olay_kapat.py'de).
        assert ("Olayı Kapat" in govde) == (durum == "inceleniyor") and ("/kapat" in govde) == (durum == "inceleniyor")


def test_atandi_sayfasinda_aciklama_metni_butonla_celismez(istemci, sistem, bayrak_acik):
    """İşlem formu varken (atandi, inceleniyor) sayfa "salt okunur" demez; form yokken (kapatildi) der."""
    sistem.olaylar = [ornek_olay(durum="atandi")]
    giris_yap(istemci, "analist1")
    assert "salt okunur" not in istemci.get("/analist/olay/5").get_data(as_text=True).lower()
    sistem.olaylar = [ornek_olay(durum="inceleniyor")]
    assert "salt okunur" not in istemci.get("/analist/olay/5").get_data(as_text=True).lower()
    sistem.olaylar = [ornek_olay(durum="kapatildi")]
    assert "salt okunur" in istemci.get("/analist/olay/5").get_data(as_text=True).lower()


# ======================================================================
# Bölüm 2: POST rotası (sahte katman)
# ======================================================================

def test_rota_yalnizca_post_kabul_eder():
    kurallar = [k for k in uygulama_yap().url_map.iter_rules() if k.rule == "/analist/olay/<int:olay_id>/incelemeye-basla"]
    assert len(kurallar) == 1 and kurallar[0].methods <= {"POST", "OPTIONS"}


@pytest.mark.parametrize("yontem", ["get", "put", "patch", "delete"])
def test_post_disindaki_yontemler_405_ve_islem_yapilmaz(istemci, sistem, bayrak_acik, yontem):
    sistem.olaylar = [ornek_olay()]
    giris_yap(istemci, "analist1")
    token = sayfa_tokeni(istemci)
    sistem.basla_cagrilari.clear()
    istek = getattr(istemci, yontem)
    yanit = istek("/analist/olay/5/incelemeye-basla", query_string={"csrf_token": token}) if yontem == "get" \
        else istek("/analist/olay/5/incelemeye-basla", data={"csrf_token": token})
    assert yanit.status_code == 405
    assert sistem.basla_cagrilari == [] and sistem.olaylar[0]["olay"]["durum"] == "atandi"


# ---------- bayrak kapalı ----------

@pytest.mark.parametrize("deger", [None, "", "0", "false", "evet", "off"])
def test_bayrak_kapaliyken_gecerli_oturum_ve_tokenla_bile_404_ve_hicbir_sorgu_yok(istemci, sistem, monkeypatch, deger):
    sistem.olaylar = [ornek_olay()]
    monkeypatch.setenv("ANALYST_EVENTS_ENABLED", "true")
    giris_yap(istemci, "analist1")
    token = sayfa_tokeni(istemci)                      # bayrak açıkken alınmış geçerli token
    if deger is None:
        monkeypatch.delenv("ANALYST_EVENTS_ENABLED")
    else:
        monkeypatch.setenv("ANALYST_EVENTS_ENABLED", deger)
    sistem.kullanici_cagrilari.clear()
    yanit = basla(istemci, 5, token)
    assert yanit.status_code == 404 and "Olay bulunamadı" in yanit.get_data(as_text=True)
    assert sistem.basla_cagrilari == [] and sistem.kullanici_cagrilari == []
    assert sistem.olaylar[0]["olay"]["durum"] == "atandi"


def test_bayrak_kapaliyken_oturumsuz_da_404(istemci, sistem):
    yanit = istemci.post("/analist/olay/5/incelemeye-basla", data={"csrf_token": "a" * 64})
    assert yanit.status_code == 404
    assert sistem.basla_cagrilari == [] and sistem.kullanici_cagrilari == []


def test_bayrak_kapaliyken_veritabani_bozuk_olsa_bile_404(istemci, monkeypatch):
    def patlat(*a, **k):
        raise psycopg.OperationalError(SIR)

    monkeypatch.setattr("src.api.web.incelemeye_basla", patlat)
    monkeypatch.setattr("src.api.web.kullanici_getir", patlat)
    yanit = istemci.post("/analist/olay/5/incelemeye-basla", data={})
    assert yanit.status_code == 404 and "cok-gizli-sifre" not in yanit.get_data(as_text=True)


# ---------- yetkilendirme ----------

def test_oturumsuz_ziyaretci_girise_yonlenir_ve_islem_yapilmaz(istemci, sistem, bayrak_acik):
    sistem.olaylar = [ornek_olay()]
    yanit = istemci.post("/analist/olay/5/incelemeye-basla", data={"csrf_token": "a" * 64})
    assert yanit.status_code == 302 and yanit.headers["Location"].endswith("/giris")
    assert sistem.basla_cagrilari == [] and sistem.olaylar[0]["olay"]["durum"] == "atandi"


@pytest.mark.parametrize("sahte_kimlik", ["2", 2.0, True, None, [2]])
def test_oturumdaki_kimlik_tam_sayi_degilse_girise_yonlenir(istemci, sistem, bayrak_acik, sahte_kimlik):
    sistem.olaylar = [ornek_olay()]
    with istemci.session_transaction() as oturum:
        oturum["kullanici_id"] = sahte_kimlik
        oturum["csrf_token"] = "a" * 64
    yanit = istemci.post("/analist/olay/5/incelemeye-basla", data={"csrf_token": "a" * 64})
    assert yanit.status_code == 302 and yanit.headers["Location"].endswith("/giris")
    assert sistem.basla_cagrilari == []


def test_yonetici_yonetici_sayfasina_yonlenir_ve_islem_yapilmaz(istemci, sistem, bayrak_acik):
    sistem.olaylar = [ornek_olay(atanan_id=1)]               # olay yöneticiye "atanmış" olsa bile
    giris_yap(istemci, "yonetici1")
    token = sayfa_tokeni(istemci, "/yonetici")               # yöneticinin kendi geçerli CSRF token'ı
    yanit = basla(istemci, 5, token)
    assert yanit.status_code == 302 and yanit.headers["Location"].endswith("/yonetici")
    assert sistem.basla_cagrilari == [] and sistem.olaylar[0]["olay"]["durum"] == "atandi"


def test_silinen_ya_da_pasif_kullanicinin_eski_oturumu_islem_yapamaz(istemci, sistem, bayrak_acik):
    sistem.olaylar = [ornek_olay()]
    giris_yap(istemci, "analist1")
    token = sayfa_tokeni(istemci)
    del sistem.tablo[2]                                      # hesap pasifleştirildi / silindi
    yanit = basla(istemci, 5, token)
    assert yanit.status_code == 302 and yanit.headers["Location"].endswith("/giris")
    assert sistem.basla_cagrilari == [] and sistem.olaylar[0]["olay"]["durum"] == "atandi"


def test_yetki_her_istekte_veritabanindan_okunur(istemci, sistem, bayrak_acik):
    """Oturumdaki analist sonradan yönetici yapılırsa, elindeki geçerli token'la bile işlem yapamaz."""
    sistem.olaylar = [ornek_olay()]
    giris_yap(istemci, "analist1")
    token = sayfa_tokeni(istemci)
    sistem.tablo[2]["yetki"] = 1
    yanit = basla(istemci, 5, token)
    assert yanit.status_code == 302 and yanit.headers["Location"].endswith("/yonetici")
    assert sistem.basla_cagrilari == []


def test_baska_analist_kendi_olayini_baslatir_ama_baskasininkini_baslatamaz(istemci, sistem, bayrak_acik):
    sistem.olaylar = [ornek_olay(id=5, atanan_id=2), ornek_olay(id=6, atanan_id=3, cihaz_adi="baskasinin-cihazi")]
    giris_yap(istemci, "analist1")
    token = sayfa_tokeni(istemci)
    yanit = basla(istemci, 6, token)                         # başkasının olayı: geçerli token ve oturumla bile
    assert yanit.status_code == 404
    assert sistem.olaylar[1]["olay"]["durum"] == "atandi" and sistem.olaylar[1]["hareketler"] == []
    assert "baskasinin-cihazi" not in yanit.get_data(as_text=True)
    assert basla(istemci, 5, token).status_code == 303
    assert sistem.olaylar[0]["olay"]["durum"] == "inceleniyor" and sistem.olaylar[1]["olay"]["durum"] == "atandi"


# ---------- CSRF ----------

@pytest.mark.parametrize("token", [None, "", "0" * 64, "a" * 64, "ABCDEF" * 10 + "abcd", " ", "x" * 10000])
def test_gecersiz_ya_da_eksik_csrf_403_ve_islem_yapilmaz(istemci, sistem, bayrak_acik, token):
    sistem.olaylar = [ornek_olay()]
    giris_yap(istemci, "analist1")
    sayfa_tokeni(istemci)                                    # oturumun gerçek token'ı oluşsun
    yanit = basla(istemci, 5, token)
    govde = yanit.get_data(as_text=True)
    assert yanit.status_code == 403 and "Güvenlik doğrulaması başarısız" in govde
    assert sistem.basla_cagrilari == [] and sistem.olaylar[0]["olay"]["durum"] == "atandi"
    assert sistem.olaylar[0]["hareketler"] == []


def test_token_yalnizca_query_ya_da_baslikta_gecerli_degil(istemci, sistem, bayrak_acik):
    sistem.olaylar = [ornek_olay()]
    giris_yap(istemci, "analist1")
    token = sayfa_tokeni(istemci)
    yanit = istemci.post(f"/analist/olay/5/incelemeye-basla?csrf_token={token}", headers={"X-CSRFToken": token,
                                                                                          "X-CSRF-Token": token})
    assert yanit.status_code == 403 and sistem.basla_cagrilari == []


def test_baska_oturumun_tokeni_gecersiz(istemci, sistem, bayrak_acik):
    sistem.olaylar = [ornek_olay()]
    saldirgan = uygulama_yap().test_client()
    giris_yap(saldirgan, "analist2")
    yabanci_token = sayfa_tokeni(saldirgan, "/analist")
    giris_yap(istemci, "analist1")
    yanit = basla(istemci, 5, yabanci_token)
    assert yanit.status_code == 403 and sistem.basla_cagrilari == []


def test_oturumda_token_yokken_csrf_403(istemci, sistem, bayrak_acik):
    sistem.olaylar = [ornek_olay()]
    giris_yap(istemci, "analist1")
    with istemci.session_transaction() as oturum:
        oturum.pop("csrf_token", None)
    yanit = istemci.post("/analist/olay/5/incelemeye-basla", data={"csrf_token": ""})
    assert yanit.status_code == 403 and sistem.basla_cagrilari == []


def test_csrf_hatasi_sayfasi_olay_bilgisi_sizdirmaz_ve_geri_baglantisi_var(istemci, sistem, bayrak_acik):
    sistem.olaylar = [ornek_olay(cihaz_adi="gizli-cihaz")]
    giris_yap(istemci, "analist1")
    govde = basla(istemci, 5, "a" * 64).get_data(as_text=True)
    assert "gizli-cihaz" not in govde and 'href="/analist/olay/5"' in govde


# ---------- başarılı işlem ----------

def test_basarili_islem_303_ile_ayni_olayin_detayina_doner(istemci, sistem, bayrak_acik):
    sistem.olaylar = [ornek_olay(id=5)]
    giris_yap(istemci, "analist1")
    yanit = basla(istemci, 5)
    assert yanit.status_code == 303
    assert yanit.headers["Location"] == "/analist/olay/5"
    assert sistem.basla_cagrilari == [((DB_ADRESI, 5, 2), {})]          # tam olarak (adres, olay_id, oturum kullanıcısı)
    assert sistem.olaylar[0]["olay"]["durum"] == "inceleniyor"
    assert yanit.headers["Cache-Control"] == "no-store"


def test_yonlendirmeden_sonra_detay_yeni_durumu_ve_gecmisi_gosterir(istemci, sistem, bayrak_acik):
    sistem.olaylar = [ornek_olay(id=5)]
    giris_yap(istemci, "analist1")
    yanit = basla(istemci, 5)
    govde = istemci.get(yanit.headers["Location"]).get_data(as_text=True)
    assert "İnceleniyor" in govde and "İncelemeye başlandı" in govde
    assert form_alanlari(govde) is None and BASLA_YAZISI not in govde       # artık buton yok


def test_yonlendirme_adresi_istek_parametrelerinden_etkilenmez(istemci, sistem, bayrak_acik):
    sistem.olaylar = [ornek_olay(id=5)]
    giris_yap(istemci, "analist1")
    token = sayfa_tokeni(istemci)
    yanit = istemci.post("/analist/olay/5/incelemeye-basla?next=http://kotu.example/&geri=//kotu.example",
                         data={"csrf_token": token, "next": "http://kotu.example/", "geri": "//kotu.example",
                               "redirect": "https://kotu.example"},
                         headers={"Referer": "http://kotu.example/"})
    assert yanit.status_code == 303 and yanit.headers["Location"] == "/analist/olay/5"


def test_kullanici_ve_olay_kimligi_form_query_baslik_ve_cerezden_alinmaz(istemci, sistem, bayrak_acik):
    sistem.olaylar = [ornek_olay(id=5, atanan_id=2), ornek_olay(id=6, atanan_id=3)]
    giris_yap(istemci, "analist1")
    token = sayfa_tokeni(istemci)
    istemci.set_cookie("kullanici_id", "3")
    yanit = istemci.post(
        "/analist/olay/5/incelemeye-basla?kullanici_id=3&analist_id=3&olay_id=6&atanan_id=3",
        data={"csrf_token": token, "kullanici_id": "3", "analist_id": "3", "olay_id": "6", "atanan_id": "3",
              "aciklama": "form açıklaması", "durum": "kapatildi", "yeni_durum": "kapatildi"},
        headers={"X-Kullanici-Id": "3", "X-Analist-Id": "3", "X-Forwarded-User": "analist2"},
    )
    assert yanit.status_code == 303 and yanit.headers["Location"] == "/analist/olay/5"
    # Yalnızca (adres, URL'deki olay numarası, oturum kullanıcısı): açıklama ve başka hiçbir değer iletilmez.
    assert sistem.basla_cagrilari == [((DB_ADRESI, 5, 2), {})]
    assert sistem.olaylar[0]["olay"]["durum"] == "inceleniyor" and sistem.olaylar[1]["olay"]["durum"] == "atandi"


def test_fonksiyon_inceleme_modulunden_gelir_is_mantigi_web_katmaninda_yok():
    import src.api.web as web_modulu
    assert web_modulu.incelemeye_basla is inceleme.incelemeye_basla
    kaynak = open(web_modulu.__file__, encoding="utf-8").read()
    for yasak in ("UPDATE olaylar", "INSERT INTO olay_hareketleri", "olay_hareketleri (", "FOR UPDATE"):
        assert yasak not in kaynak


# ---------- tekrar tıklama, yanlış durum, yanlış olay ----------

def test_ikinci_tiklama_409_ve_durum_ile_gecmis_degismez(istemci, sistem, bayrak_acik):
    sistem.olaylar = [ornek_olay(id=5)]
    giris_yap(istemci, "analist1")
    token = sayfa_tokeni(istemci)
    assert basla(istemci, 5, token).status_code == 303
    ikinci = basla(istemci, 5, token)                         # aynı form yeniden gönderildi (çift tıklama / yenileme)
    govde = ikinci.get_data(as_text=True)
    assert ikinci.status_code == 409 and "Olay bu işlem için uygun durumda değil." in govde
    assert 'href="/analist/olay/5"' in govde
    assert sistem.olaylar[0]["olay"]["durum"] == "inceleniyor"
    assert len(sistem.olaylar[0]["hareketler"]) == 1


@pytest.mark.parametrize("durum", ["inceleniyor", "kapatildi"])
def test_yanlis_durumdaki_olay_409(istemci, sistem, bayrak_acik, durum):
    sistem.olaylar = [ornek_olay(durum=durum)]
    giris_yap(istemci, "analist1")
    token = sayfa_tokeni(istemci)
    yanit = basla(istemci, 5, token)
    assert yanit.status_code == 409
    assert sistem.olaylar[0]["olay"]["durum"] == durum and sistem.olaylar[0]["hareketler"] == []


def test_olmayan_olay_ile_baskasinin_olayi_ayni_404(istemci, sistem, bayrak_acik):
    sistem.olaylar = [ornek_olay(id=5, atanan_id=2), ornek_olay(id=6, atanan_id=3)]
    giris_yap(istemci, "analist1")
    token = sayfa_tokeni(istemci)
    baskasinin, olmayan = basla(istemci, 6, token), basla(istemci, 99, token)
    assert baskasinin.status_code == olmayan.status_code == 404
    assert baskasinin.get_data() == olmayan.get_data()
    # GET detay sayfasının 404'üyle de aynı gövde: iki rota arasında fark yok.
    assert baskasinin.get_data() == istemci.get("/analist/olay/6").get_data()


@pytest.mark.parametrize("olay_id", ["abc", "-1", "1.5", ""])
def test_gecersiz_olay_adresleri_404_ve_islem_yok(istemci, sistem, bayrak_acik, olay_id):
    sistem.olaylar = [ornek_olay()]
    giris_yap(istemci, "analist1")
    token = sayfa_tokeni(istemci)
    yanit = istemci.post(f"/analist/olay/{olay_id}/incelemeye-basla", data={"csrf_token": token})
    assert yanit.status_code in (404, 405) and sistem.basla_cagrilari == []


# ---------- hata kodları -> HTTP durumları ----------

@pytest.mark.parametrize("kod, durum_kodu", [
    ("gecersiz_aciklama", 422), ("yetkisiz", 403), ("olay_bulunamadi", 404), ("gecersiz_durum", 409),
])
def test_olay_islem_hatasi_kodlari_http_durumlarina_cevrilir(istemci, sistem, bayrak_acik, kod, durum_kodu):
    sistem.olaylar = [ornek_olay()]
    giris_yap(istemci, "analist1")
    token = sayfa_tokeni(istemci)
    sistem.basla_hatasi = OlayIslemHatasi(kod, "Özel mesaj " + SCRIPT)
    yanit = basla(istemci, 5, token)
    govde = yanit.get_data(as_text=True)
    assert yanit.status_code == durum_kodu
    assert SCRIPT not in govde                                           # hiçbir durumda kaçışsız basılmaz
    if kod == "olay_bulunamadi":
        assert "Olay bulunamadı" in govde and "Özel mesaj" not in govde  # 404 gövdesi her zaman aynı genel sayfa
    else:
        assert "Özel mesaj " + SCRIPT_KACIS in govde                     # sabit mesaj gösterilir, kaçışlanır
    assert "<h1" in govde and "Geri dön" in govde


def test_bilinmeyen_hata_kodu_gizlenmez(istemci, sistem, bayrak_acik):
    """Tanımsız bir kod 200/302 gibi sessizce geçmez; programlama hatası olarak 500 verir."""
    sistem.olaylar = [ornek_olay()]
    giris_yap(istemci, "analist1")
    token = sayfa_tokeni(istemci)
    sistem.basla_hatasi = OlayIslemHatasi("yeni_kod", "x")
    istemci.application.testing = False
    assert basla(istemci, 5, token).status_code == 500


# ---------- PostgreSQL hataları ----------

@pytest.mark.parametrize("hata_sinifi", [
    psycopg.OperationalError, psycopg.errors.DataError, psycopg.errors.UndefinedColumn,
    psycopg.errors.UndefinedTable, psycopg.errors.InsufficientPrivilege, psycopg.errors.LockNotAvailable,
    psycopg.errors.DeadlockDetected, psycopg.errors.CheckViolation,
])
def test_veritabani_hatasi_503_sir_yok(istemci, sistem, caplog, bayrak_acik, hata_sinifi):
    sistem.olaylar = [ornek_olay()]
    giris_yap(istemci, "analist1")
    token = sayfa_tokeni(istemci)
    sistem.basla_hatasi = hata_sinifi(SIR)
    with caplog.at_level(logging.DEBUG):
        yanit = basla(istemci, 5, token)
    govde = yanit.get_data(as_text=True)
    assert yanit.status_code == 503 and "Hizmet kullanılamıyor" in govde
    for metin in (govde, caplog.text):
        assert "cok-gizli-sifre" not in metin and DB_ADRESI not in metin and "connection failed" not in metin
    for ic_ayrinti in ("olay_hareketleri", "atanan_id", "UndefinedTable", "Traceback", "UPDATE", "INSERT"):
        assert ic_ayrinti not in govde
    assert hata_sinifi.__name__ in caplog.text           # sunucu logunda yalnızca sınıf adı + SQLSTATE


def test_kullanici_okunurken_veritabani_hatasi_503_ve_islem_yok(istemci, sistem, monkeypatch, bayrak_acik):
    sistem.olaylar = [ornek_olay()]
    giris_yap(istemci, "analist1")
    token = sayfa_tokeni(istemci)

    def patlat(*a):
        raise psycopg.OperationalError(SIR)

    monkeypatch.setattr("src.api.web.kullanici_getir", patlat)
    yanit = basla(istemci, 5, token)
    assert yanit.status_code == 503 and "cok-gizli-sifre" not in yanit.get_data(as_text=True)
    assert sistem.basla_cagrilari == []


def test_psycopg_disindaki_hatalar_gizlenmez(istemci, sistem, bayrak_acik):
    sistem.olaylar = [ornek_olay()]
    giris_yap(istemci, "analist1")
    token = sayfa_tokeni(istemci)
    sistem.basla_hatasi = RuntimeError("beklenmeyen")
    istemci.application.testing = False
    assert basla(istemci, 5, token).status_code == 500


# ---------- mevcut sayfalar bozulmadı ----------

def test_liste_ve_yonetici_sayfalari_degismedi(istemci, sistem, bayrak_acik):
    sistem.olaylar = [ornek_olay()]
    giris_yap(istemci, "analist1")
    assert istemci.get("/analist").status_code == 200
    assert istemci.get("/yonetici").status_code == 302
    yonetici = uygulama_yap().test_client()
    giris_yap(yonetici, "yonetici1")
    assert yonetici.get("/yonetici").status_code == 200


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
ON_EK = "test_basla_"
SAHTE_HASH = "$argon2id$v=19$m=1024,t=1,p=1$c2FodGVfdHV6$c2FodGVfaGFzaF9kZWdlcmk"


@pytest.fixture
def gercek_db(bayrak_acik):
    """Gerçek testlerde bayrak açık; 003 uygulanmamışsa testler atlanır."""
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
        return kimlik

    yield uret

    with psycopg.connect(ADMIN_URL) as conn:
        conn.execute("DELETE FROM public.olay_hareketleri WHERE kullanici_id = ANY(%s)", (olusturulan,))
        conn.execute("UPDATE kullanicilar SET aktif_mi = FALSE WHERE id = ANY(%s)", (olusturulan,))


def olay_hazirla(analist, durum="atandi", kaynak_ip="198.51.100.7"):
    simdi = datetime.now(timezone.utc)
    parmak_izi = hashlib.sha256(uuid.uuid4().bytes).hexdigest()
    with psycopg.connect(TEST_URL) as conn:
        cihaz_id = conn.execute("SELECT id FROM cihazlar WHERE cihaz_adi = %s", (TEST_CIHAZ,)).fetchone()[0]
        olay = conn.execute(
            """INSERT INTO olaylar (cihaz_id, kaynak_ip, hedef_ip, olay_turu, fingerprint,
                                    ilk_gorulme, son_gorulme, olay_zamani)
               VALUES (%s, %s, NULL, 'ssh_brute_force', %s, %s, %s, %s) RETURNING id""",
            (cihaz_id, kaynak_ip, parmak_izi, simdi - timedelta(minutes=5), simdi, simdi - timedelta(minutes=5)),
        ).fetchone()[0]
        if durum != "beklemede":
            conn.execute("UPDATE olaylar SET atanan_id = %s, durum = %s WHERE id = %s", (analist, durum, olay))
    return olay


def durum_ve_atanan(olay):
    with psycopg.connect(TEST_URL) as conn:
        return conn.execute("SELECT durum, atanan_id FROM olaylar WHERE id = %s", (olay,)).fetchone()


def gecmis(olay):
    with psycopg.connect(TEST_URL) as conn:
        return conn.execute("SELECT islem_turu, aciklama, kullanici_id FROM olay_hareketleri"
                            " WHERE olay_id = %s ORDER BY id", (olay,)).fetchall()


def gercek_uygulama():
    return create_app({"API_KEY": API_ANAHTARI, "DATABASE_URL": TEST_URL, "SECRET_KEY": SECRET_KEY,
                       "SESSION_COOKIE_SECURE": False})


def oturumlu_istemci(kimlik):
    istemci = gercek_uygulama().test_client()
    with istemci.session_transaction() as oturum:      # kimlik doğrulamasından geçmiş oturum
        oturum["kullanici_id"] = kimlik
    return istemci


@veritabani_gerekli
def test_gercek_tam_akis_durum_ve_gecmis_birlikte_guncellenir(kullanici_uret):
    analist = kullanici_uret()
    olay = olay_hazirla(analist, "atandi", kaynak_ip="198.51.100.31")
    istemci = oturumlu_istemci(analist)
    sayfa = istemci.get(f"/analist/olay/{olay}").get_data(as_text=True)
    assert form_alanlari(sayfa)["action"] == f"/analist/olay/{olay}/incelemeye-basla"       # buton gerçek veriyle çıkar
    assert durum_ve_atanan(olay) == ("atandi", analist) and gecmis(olay) == []

    yanit = basla(istemci, olay)
    assert yanit.status_code == 303 and yanit.headers["Location"] == f"/analist/olay/{olay}"
    assert durum_ve_atanan(olay) == ("inceleniyor", analist)                 # olaylar.durum
    assert gecmis(olay) == [("incelemeye_baslandi", None, analist)]          # olay_hareketleri: tek kayıt, açıklama yok

    sonra = istemci.get(yanit.headers["Location"]).get_data(as_text=True)
    assert "İnceleniyor" in sonra and "İncelemeye başlandı" in sonra
    assert form_alanlari(sonra) is None and BASLA_YAZISI not in sonra


@veritabani_gerekli
def test_gercek_ikinci_tiklama_409_ve_ikinci_kayit_olusmaz(kullanici_uret):
    analist = kullanici_uret()
    olay = olay_hazirla(analist)
    istemci = oturumlu_istemci(analist)
    token = sayfa_tokeni(istemci, f"/analist/olay/{olay}")
    assert basla(istemci, olay, token).status_code == 303
    for _ in range(2):
        assert basla(istemci, olay, token).status_code == 409
    assert durum_ve_atanan(olay) == ("inceleniyor", analist) and len(gecmis(olay)) == 1


@veritabani_gerekli
@pytest.mark.parametrize("durum", ["inceleniyor", "kapatildi"])
def test_gercek_yanlis_durum_409_ve_degisiklik_yok(kullanici_uret, durum):
    analist = kullanici_uret()
    olay = olay_hazirla(analist, durum)
    istemci = oturumlu_istemci(analist)
    token = sayfa_tokeni(istemci, f"/analist/olay/{olay}")
    assert basla(istemci, olay, token).status_code == 409
    assert durum_ve_atanan(olay) == (durum, analist) and gecmis(olay) == []


@veritabani_gerekli
def test_gercek_baskasinin_beklemedeki_ve_olmayan_olay_404(kullanici_uret):
    a, b = kullanici_uret(), kullanici_uret()
    onun, bekleyen = olay_hazirla(b), olay_hazirla(a, "beklemede")
    istemci = oturumlu_istemci(a)
    benimki = olay_hazirla(a)
    token = sayfa_tokeni(istemci, f"/analist/olay/{benimki}")
    yanitlar = [basla(istemci, kimlik, token) for kimlik in (onun, bekleyen, 987654321, 10**30)]
    assert [y.status_code for y in yanitlar] == [404] * 4
    assert len({y.get_data() for y in yanitlar}) == 1                       # dördünün gövdesi aynı
    assert durum_ve_atanan(onun) == ("atandi", b) and gecmis(onun) == []
    assert durum_ve_atanan(bekleyen) == ("beklemede", None) and gecmis(bekleyen) == []


@veritabani_gerekli
def test_gercek_yonetici_pasif_ve_oturumsuz_islem_yapamaz(kullanici_uret):
    analist = kullanici_uret()
    yonetici = kullanici_uret(yetki=1)
    pasif = kullanici_uret(aktif=False)
    olay = olay_hazirla(analist)
    adres = f"/analist/olay/{olay}/incelemeye-basla"

    istemci = oturumlu_istemci(yonetici)
    token = sayfa_tokeni(istemci, "/yonetici")
    yanit = istemci.post(adres, data={"csrf_token": token})
    assert yanit.status_code == 302 and yanit.headers["Location"].endswith("/yonetici")

    istemci = oturumlu_istemci(pasif)
    with istemci.session_transaction() as oturum:
        oturum["csrf_token"] = "a" * 64
    yanit = istemci.post(adres, data={"csrf_token": "a" * 64})
    assert yanit.status_code == 302 and yanit.headers["Location"].endswith("/giris")

    yanit = gercek_uygulama().test_client().post(adres, data={"csrf_token": "a" * 64})
    assert yanit.status_code == 302 and yanit.headers["Location"].endswith("/giris")
    assert durum_ve_atanan(olay) == ("atandi", analist) and gecmis(olay) == []


@veritabani_gerekli
def test_gercek_csrf_hatasinda_islem_yapilmaz(kullanici_uret):
    analist = kullanici_uret()
    olay = olay_hazirla(analist)
    istemci = oturumlu_istemci(analist)
    sayfa_tokeni(istemci, f"/analist/olay/{olay}")
    for token in (None, "", "b" * 64):
        assert basla(istemci, olay, token).status_code == 403
    assert durum_ve_atanan(olay) == ("atandi", analist) and gecmis(olay) == []


@veritabani_gerekli
def test_gercek_bayrak_kapaliyken_islem_yapilmaz(kullanici_uret, monkeypatch):
    analist = kullanici_uret()
    olay = olay_hazirla(analist)
    istemci = oturumlu_istemci(analist)
    token = sayfa_tokeni(istemci, f"/analist/olay/{olay}")
    monkeypatch.delenv("ANALYST_EVENTS_ENABLED")
    assert basla(istemci, olay, token).status_code == 404
    assert durum_ve_atanan(olay) == ("atandi", analist) and gecmis(olay) == []


@veritabani_gerekli
def test_gercek_form_alanlari_kullaniciyi_ve_olayi_degistiremez(kullanici_uret):
    a, b = kullanici_uret(), kullanici_uret()
    benim, onun = olay_hazirla(a), olay_hazirla(b)
    istemci = oturumlu_istemci(a)
    token = sayfa_tokeni(istemci, f"/analist/olay/{benim}")
    yanit = basla(istemci, benim, token, kullanici_id=str(b), analist_id=str(b), olay_id=str(onun),
                  aciklama="forma yazılan açıklama", durum="kapatildi")
    assert yanit.status_code == 303 and yanit.headers["Location"] == f"/analist/olay/{benim}"
    assert gecmis(benim) == [("incelemeye_baslandi", None, a)]               # kullanıcı a (oturum), açıklama yok
    assert durum_ve_atanan(benim) == ("inceleniyor", a)
    assert durum_ve_atanan(onun) == ("atandi", b) and gecmis(onun) == []


@veritabani_gerekli
def test_gercek_gecmis_kaydi_basarisizsa_durum_degisikligi_geri_alinir_ve_503(kullanici_uret, monkeypatch, caplog):
    analist = kullanici_uret()
    olay = olay_hazirla(analist)
    istemci = oturumlu_istemci(analist)
    token = sayfa_tokeni(istemci, f"/analist/olay/{olay}")
    # Geçmiş INSERT'ünü bilerek bozar: UPDATE'ten SONRA CHECK ihlali olur; UPDATE de geri alınmalı.
    orijinal_sorgu = inceleme.HAREKET_SORGUSU
    monkeypatch.setattr(inceleme, "HAREKET_SORGUSU",
                        "INSERT INTO olay_hareketleri (olay_id, kullanici_id, islem_turu, aciklama)"
                        " VALUES (%s, %s, 'gecersiz_' || %s, %s) RETURNING id, olusturulma")
    with caplog.at_level(logging.DEBUG):
        yanit = basla(istemci, olay, token)
    govde = yanit.get_data(as_text=True)
    assert yanit.status_code == 503 and "Hizmet kullanılamıyor" in govde
    assert "CheckViolation" in caplog.text and "gecersiz_" not in govde and "olay_hareketleri" not in govde
    assert durum_ve_atanan(olay) == ("atandi", analist) and gecmis(olay) == []
    monkeypatch.setattr(inceleme, "HAREKET_SORGUSU", orijinal_sorgu)       # (undo() bayrağı da geri alırdı)
    assert basla(istemci, olay, token).status_code == 303                    # kilit kalmadı, sonra yapılabilir
    assert durum_ve_atanan(olay) == ("inceleniyor", analist) and len(gecmis(olay)) == 1


@veritabani_gerekli
def test_gercek_kilit_beklemesi_dolarsa_503_ve_sonra_islem_yapilabilir(kullanici_uret, monkeypatch):
    analist = kullanici_uret()
    olay = olay_hazirla(analist)
    istemci = oturumlu_istemci(analist)
    token = sayfa_tokeni(istemci, f"/analist/olay/{olay}")
    monkeypatch.setattr(inceleme, "KILIT_SURESI_SORGUSU", "SET LOCAL lock_timeout = '1s'")
    tutan = psycopg.connect(TEST_URL)
    try:
        tutan.execute("SELECT id FROM olaylar WHERE id = %s FOR UPDATE", (olay,))    # kilidi başka işlem tutuyor
        baslangic = time.monotonic()
        yanit = basla(istemci, olay, token)
        assert yanit.status_code == 503 and 0.8 <= time.monotonic() - baslangic <= 6
    finally:
        tutan.rollback()
        tutan.close()
    assert durum_ve_atanan(olay) == ("atandi", analist) and gecmis(olay) == []
    assert basla(istemci, olay, token).status_code == 303


@veritabani_gerekli
def test_gercek_ayni_anda_iki_istek_yalnizca_biri_basarir(kullanici_uret):
    analist = kullanici_uret()
    for _ in range(8):
        olay = olay_hazirla(analist)
        bariyer = threading.Barrier(2)
        sonuclar = []

        def gonder():
            istemci = oturumlu_istemci(analist)
            with istemci.session_transaction() as oturum:
                oturum["csrf_token"] = "c" * 64
            bariyer.wait(5)
            sonuclar.append(istemci.post(f"/analist/olay/{olay}/incelemeye-basla",
                                         data={"csrf_token": "c" * 64}).status_code)

        parcalar = [threading.Thread(target=gonder) for _ in range(2)]
        for p in parcalar:
            p.start()
        for p in parcalar:
            p.join(20)
        assert sorted(sonuclar) == [303, 409], sonuclar
        assert durum_ve_atanan(olay) == ("inceleniyor", analist)
        assert [s[0] for s in gecmis(olay)] == ["incelemeye_baslandi"]


@veritabani_gerekli
def test_gercek_tanimsiz_rotalar_404(kullanici_uret):
    analist = kullanici_uret()
    olay = olay_hazirla(analist, "inceleniyor")
    istemci = oturumlu_istemci(analist)
    token = sayfa_tokeni(istemci, f"/analist/olay/{olay}")
    for yol in ("notlar", "kapatildi"):
        assert istemci.post(f"/analist/olay/{olay}/{yol}", data={"csrf_token": token, "aciklama": "x"}).status_code == 404
    assert durum_ve_atanan(olay) == ("inceleniyor", analist) and gecmis(olay) == []
