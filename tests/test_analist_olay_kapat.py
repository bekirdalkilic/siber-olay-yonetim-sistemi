"""Analist "Olayı Kapat" işlemi: POST /analist/olay/<olay_id>/kapat.

Üç bölüm:
  1. Form görünümü ve kapanmış olayın görünümü (sahte veritabanı katmanı).
  2. POST rotası: bayrak, yetkilendirme, CSRF, yönlendirme, hata kodları, 503, XSS (sahte veritabanı katmanı).
     Gerekçe doğrulaması (zorunlu, 2000 karakter, denetim karakterleri) ve durum kuralları src/api/inceleme.py'dedir ve
     orada ayrıca test edilir; buradaki sahte olayi_kapat, doğrulama için GERÇEK inceleme.girdiyi_dogrula işlevini
     çağırır (kural kopyalanmaz).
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
from src.api.atama import AZAMI_ACIK_OLAY, olay_ata
from src.api.inceleme import ACIKLAMA_AZAMI, OlayIslemHatasi

API_ANAHTARI = "test-api-anahtari"
DB_ADRESI = "postgresql://kullanici:cok-gizli-sifre@localhost/test"
SECRET_KEY = "x" * 40
SIR = f"connection failed {DB_ADRESI} cok-gizli-sifre"
PAROLALAR = {"yonetici1": "yonetici-parolasi-1", "analist1": "analist-parolasi-1", "analist2": "analist-parolasi-2"}
ZAMAN = datetime(2026, 11, 24, 10, 58, 18, tzinfo=timezone.utc)
SCRIPT = "<script>alert(1)</script>"
SCRIPT_KACIS = "&lt;script&gt;alert(1)&lt;/script&gt;"
KAPAT_YAZISI = "Olayı Kapat"
NOT_YAZISI = "Not Ekle"
BASLA_YAZISI = "İncelemeye Başla"
GEREKCE = "Kaynak IP engellendi; tekrar eden etkinlik görülmedi, olay çözüldü."


@pytest.fixture(autouse=True)
def ortam_temiz(monkeypatch):
    """Her test özellik bayrakları KAPALI başlar (gerçek ortam değişkeni testi etkilemesin)."""
    monkeypatch.delenv("ANALYST_EVENTS_ENABLED", raising=False)
    monkeypatch.delenv("AUTO_ASSIGN_ENABLED", raising=False)


@pytest.fixture
def bayrak_acik(monkeypatch):
    monkeypatch.setenv("ANALYST_EVENTS_ENABLED", "true")


# ======================================================================
# Sahte katman: kullanıcı tablosu, olaylar ve inceleme.olayi_kapat'ın davranışını taklit eden olayi_kapat
# ======================================================================

def ornek_olay(id=5, atanan_id=2, durum="inceleniyor", hareketler=(), **alan):
    olay = {"id": id, "olay_turu": "port_scan", "kaynak_ip": "203.0.113.5", "hedef_ip": "10.0.0.2",
            "cihaz_adi": "demo-fw-01", "durum": durum, "tekrar_sayisi": 3,
            "ilk_gorulme": ZAMAN, "son_gorulme": ZAMAN, "olay_zamani": ZAMAN}
    olay.update(alan)
    return {"olay": olay, "atanan_id": atanan_id, "hareketler": list(hareketler)}


@pytest.fixture
def sistem(monkeypatch):
    """Sahte kullanıcı tablosu (1 yönetici, 2 ve 3 analist), sahte olaylar ve sahte olayi_kapat.

    Sahte olayi_kapat: gerekçe doğrulamasını GERÇEK inceleme.girdiyi_dogrula ile yapar (kurallar kopyalanmaz), sonra
    gerçeğin hata kodlarını (olay_bulunamadi / gecersiz_durum) taklit eder, olayı kapatır ve geçmişe ekler.
    """
    durum = type("Durum", (), {})()
    durum.tablo = {
        1: {"id": 1, "kullanici_adi": "yonetici1", "yetki": 1},
        2: {"id": 2, "kullanici_adi": "analist1", "yetki": 0},
        3: {"id": 3, "kullanici_adi": "analist2", "yetki": 0},
    }
    durum.olaylar = []
    durum.kapat_cagrilari = []      # (args, kwargs)
    durum.kullanici_cagrilari = []
    durum.kapat_hatasi = None       # doluysa olayi_kapat bunu fırlatır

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

    def sahte_olayi_kapat(*args, **kwargs):
        durum.kapat_cagrilari.append((args, kwargs))
        if durum.kapat_hatasi is not None:
            raise durum.kapat_hatasi
        database_url, olay_id, kullanici_id, aciklama = args
        temiz = inceleme.girdiyi_dogrula("kapatildi", olay_id, kullanici_id, aciklama)   # gerçek doğrulama
        o = bul(olay_id)
        if o is None or o["atanan_id"] != kullanici_id:
            raise OlayIslemHatasi("olay_bulunamadi", "Olay bulunamadı.")
        if o["olay"]["durum"] != "inceleniyor":
            raise OlayIslemHatasi("gecersiz_durum", "Olay bu işlem için uygun durumda değil.")
        o["olay"]["durum"] = "kapatildi"
        o["hareketler"].append({"id": len(o["hareketler"]) + 1, "islem_turu": "kapatildi", "aciklama": temiz,
                                "kullanici_adi": durum.tablo[kullanici_id]["kullanici_adi"], "olusturulma": ZAMAN})
        return {"hareket_id": 1, "olay_id": olay_id, "islem_turu": "kapatildi",
                "durum": "kapatildi", "olusturulma": ZAMAN}

    monkeypatch.setattr("src.api.web.giris_isle", sahte_giris)
    monkeypatch.setattr("src.api.web.kullanici_getir", sahte_kullanici)
    monkeypatch.setattr("src.api.web.analistin_olay_detayini_getir", sahte_detay)
    monkeypatch.setattr("src.api.web.olayi_kapat", sahte_olayi_kapat)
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


def kapat_gonder(istemci, hedef_olay=5, aciklama=GEREKCE, token="__sayfadan__", **form):
    """Olayı Kapat formunu gönderir. token verilmezse detay sayfasından okunur; None ise hiç gönderilmez.
    aciklama None ise alan hiç gönderilmez. Ek anahtar sözcükler FORM ALANI olarak gönderilir."""
    if token == "__sayfadan__":
        token = sayfa_tokeni(istemci, f"/analist/olay/{hedef_olay}")
    veri = dict(form)
    if aciklama is not None:
        veri["aciklama"] = aciklama
    if token is not None:
        veri["csrf_token"] = token
    return istemci.post(f"/analist/olay/{hedef_olay}/kapat", data=veri)


def form_bilgisi(govde, parca):
    """Eylem adresinde `parca` geçen formun bilgilerini döndürür; yoksa None."""
    m = re.search(r'<form([^>]*' + re.escape(parca) + r'"[^>]*)>(.*?)</form>', govde, re.S)
    if m is None:
        return None
    ozellik, icerik = m.groups()
    textarea = re.search(r"<textarea([^>]*)>(.*?)</textarea>", icerik, re.S)
    return {
        "action": re.search(r'action="([^"]*)"', ozellik).group(1),
        "method": re.search(r'method="([^"]*)"', ozellik).group(1).lower(),
        "alanlar": re.findall(r'<(?:input|textarea|select)[^>]*name="([^"]*)"', icerik),
        "textarea": textarea.group(1) if textarea else None,
        "textarea_icerigi": textarea.group(2) if textarea else None,
        "dugmeler": [re.sub(r"<[^>]+>", "", b).strip() for b in re.findall(r"<button[^>]*>(.*?)</button>", icerik, re.S)],
        "etiket_for": re.findall(r'<label[^>]*for="([^"]*)"', icerik),
        "ham": icerik,
    }


def kapat_formu(govde):
    return form_bilgisi(govde, "/kapat")


def not_formu(govde):
    return form_bilgisi(govde, "/not-ekle")


def detay_govdesi(istemci, olay_id=5):
    return istemci.get(f"/analist/olay/{olay_id}").get_data(as_text=True)


# ======================================================================
# Bölüm 1: form görünümü ve kapanmış olayın görünümü
# ======================================================================

def test_inceleniyor_durumunda_kapat_formu_gosterilir(istemci, sistem, bayrak_acik):
    sistem.olaylar = [ornek_olay(durum="inceleniyor")]
    giris_yap(istemci, "analist1")
    govde = detay_govdesi(istemci)
    form = kapat_formu(govde)
    assert form["action"] == "/analist/olay/5/kapat" and form["method"] == "post"
    assert form["dugmeler"] == [KAPAT_YAZISI]
    assert form["alanlar"] == ["csrf_token", "aciklama"]
    assert re.findall(r'action="([^"]*)"', govde) == ["/cikis", "/analist/olay/5/not-ekle", "/analist/olay/5/kapat"]


def test_mevcut_not_ekle_formu_korunur(istemci, sistem, bayrak_acik):
    sistem.olaylar = [ornek_olay(durum="inceleniyor")]
    giris_yap(istemci, "analist1")
    form = not_formu(detay_govdesi(istemci))
    assert form["action"] == "/analist/olay/5/not-ekle" and form["dugmeler"] == [NOT_YAZISI]
    assert form["alanlar"] == ["csrf_token", "aciklama"]


def test_kapat_formu_kimlik_alani_tasimaz(istemci, sistem, bayrak_acik):
    sistem.olaylar = [ornek_olay()]
    giris_yap(istemci, "analist1")
    form = kapat_formu(detay_govdesi(istemci))
    for yasak in ("kullanici", "analist", "olay_id", "atanan", "durum"):
        assert yasak not in form["ham"]


def test_gerekce_alani_zorunlu_sinirli_ve_etiketli(istemci, sistem, bayrak_acik):
    """maxlength/required yalnızca kolaylıktır (son karar backend'de); sınır backend'den gelir. Alanın etiketi vardır."""
    sistem.olaylar = [ornek_olay()]
    giris_yap(istemci, "analist1")
    form = kapat_formu(detay_govdesi(istemci))
    assert f'maxlength="{ACIKLAMA_AZAMI}"' in form["textarea"] and ACIKLAMA_AZAMI == 2000
    assert re.search(r'\bname="aciklama"', form["textarea"]) and "required" in form["textarea"]
    kimlik = re.search(r'\bid="([^"]+)"', form["textarea"]).group(1)
    assert form["etiket_for"] == [kimlik] and "Kapanış gerekçesi" in form["ham"]
    assert f"en fazla {ACIKLAMA_AZAMI} karakter" in form["ham"]               # sınır kullanıcıya da söylenir
    not_kimligi = re.search(r'\bid="([^"]+)"', not_formu(detay_govdesi(istemci))["textarea"]).group(1)
    assert kimlik != not_kimligi                                             # iki formun alan kimlikleri çakışmaz


def test_kapat_formu_geri_alinamazligi_soyler(istemci, sistem, bayrak_acik):
    sistem.olaylar = [ornek_olay()]
    giris_yap(istemci, "analist1")
    ham = kapat_formu(detay_govdesi(istemci))["ham"]
    assert "yeni işlem yapılamaz" in ham


def test_textarea_baslangicta_bos_eski_metin_geri_basilmaz(istemci, sistem, bayrak_acik):
    sistem.olaylar = [ornek_olay(hareketler=[{"id": 1, "islem_turu": "not_eklendi", "aciklama": "eski-not-metni",
                                              "kullanici_adi": "analist1", "olusturulma": ZAMAN}])]
    giris_yap(istemci, "analist1")
    assert kapat_formu(detay_govdesi(istemci))["textarea_icerigi"] == ""


def test_formdaki_csrf_degeri_oturumdaki_tokendir(istemci, sistem, bayrak_acik):
    sistem.olaylar = [ornek_olay()]
    giris_yap(istemci, "analist1")
    assert len(set(re.findall(CSRF_DESENI, detay_govdesi(istemci)))) == 1       # tüm formlarda aynı oturum token'ı


def test_form_adresi_olay_numarasindan_uretilir(istemci, sistem, bayrak_acik):
    sistem.olaylar = [ornek_olay(id=5), ornek_olay(id=123456)]
    giris_yap(istemci, "analist1")
    assert kapat_formu(detay_govdesi(istemci, 123456))["action"] == "/analist/olay/123456/kapat"


@pytest.mark.parametrize("durum", ["atandi", "kapatildi", "beklemede", "yeni_durum"])
def test_inceleniyor_disindaki_durumlarda_kapat_formu_yok(istemci, sistem, bayrak_acik, durum):
    sistem.olaylar = [ornek_olay(durum=durum)]
    giris_yap(istemci, "analist1")
    govde = detay_govdesi(istemci)
    assert kapat_formu(govde) is None and KAPAT_YAZISI not in govde and "/kapat" not in govde
    assert "Kapanış gerekçesi" not in govde and "<textarea" not in govde
    assert govde.count("<form") == (2 if durum == "atandi" else 1)           # atandi: İncelemeye Başla formu var


def test_kapatilmis_olay_okunur_ama_hicbir_islem_formu_yok(istemci, sistem, bayrak_acik):
    sistem.olaylar = [ornek_olay(durum="kapatildi", hareketler=[
        {"id": 1, "islem_turu": "incelemeye_baslandi", "aciklama": None, "kullanici_adi": "analist1", "olusturulma": ZAMAN},
        {"id": 2, "islem_turu": "not_eklendi", "aciklama": "ara not", "kullanici_adi": "analist1", "olusturulma": ZAMAN},
        {"id": 3, "islem_turu": "kapatildi", "aciklama": GEREKCE, "kullanici_adi": "analist1", "olusturulma": ZAMAN}])]
    giris_yap(istemci, "analist1")
    yanit = istemci.get("/analist/olay/5")
    govde = yanit.get_data(as_text=True)
    assert yanit.status_code == 200
    assert "Kapatıldı" in govde and "Olay kapatıldı" in govde and GEREKCE in govde and "ara not" in govde
    assert "demo-fw-01" in govde and "203.0.113.5" in govde                  # detaylar okunur
    assert re.findall(r'action="([^"]*)"', govde) == ["/cikis"]               # çıkıştan başka form yok
    assert govde.count("<button") == 1 and "<textarea" not in govde
    assert "salt okunur" in govde.lower()
    for metin in (BASLA_YAZISI, NOT_YAZISI, KAPAT_YAZISI):
        assert metin not in govde


def test_aciklama_metni_duruma_gore_dogru(istemci, sistem, bayrak_acik):
    """Form varken (atandi, inceleniyor) sayfa "salt okunur" ve "henüz geliştirme" demez; kapanmışta salt okunur der."""
    giris_yap(istemci, "analist1")
    for durum, salt_okunur in (("atandi", False), ("inceleniyor", False), ("kapatildi", True), ("beklemede", True)):
        sistem.olaylar = [ornek_olay(durum=durum)]
        govde = detay_govdesi(istemci).lower()
        assert ("salt okunur" in govde) is salt_okunur, durum
        assert "henüz geliştirme" not in govde, durum                          # artık planlanan işlem kalmadı


# ======================================================================
# Bölüm 2: POST rotası (sahte katman)
# ======================================================================

def test_rota_yalnizca_post_kabul_eder():
    kurallar = [k for k in uygulama_yap().url_map.iter_rules() if k.rule == "/analist/olay/<int:olay_id>/kapat"]
    assert len(kurallar) == 1 and kurallar[0].methods <= {"POST", "OPTIONS"}


@pytest.mark.parametrize("yontem", ["get", "put", "patch", "delete"])
def test_post_disindaki_yontemler_405_ve_islem_yapilmaz(istemci, sistem, bayrak_acik, yontem):
    sistem.olaylar = [ornek_olay()]
    giris_yap(istemci, "analist1")
    token = sayfa_tokeni(istemci)
    istek = getattr(istemci, yontem)
    if yontem == "get":
        yanit = istek("/analist/olay/5/kapat", query_string={"csrf_token": token, "aciklama": GEREKCE})
    else:
        yanit = istek("/analist/olay/5/kapat", data={"csrf_token": token, "aciklama": GEREKCE})
    assert yanit.status_code == 405
    assert sistem.kapat_cagrilari == [] and sistem.olaylar[0]["olay"]["durum"] == "inceleniyor"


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
    yanit = kapat_gonder(istemci, 5, GEREKCE, token)
    assert yanit.status_code == 404 and "Olay bulunamadı" in yanit.get_data(as_text=True)
    assert sistem.kapat_cagrilari == [] and sistem.kullanici_cagrilari == []
    assert sistem.olaylar[0]["olay"]["durum"] == "inceleniyor"


def test_bayrak_kapaliyken_oturumsuz_da_404(istemci, sistem):
    yanit = istemci.post("/analist/olay/5/kapat", data={"csrf_token": "a" * 64, "aciklama": GEREKCE})
    assert yanit.status_code == 404
    assert sistem.kapat_cagrilari == [] and sistem.kullanici_cagrilari == []


def test_bayrak_kapaliyken_veritabani_bozuk_olsa_bile_404(istemci, monkeypatch):
    def patlat(*a, **k):
        raise psycopg.OperationalError(SIR)

    monkeypatch.setattr("src.api.web.olayi_kapat", patlat)
    monkeypatch.setattr("src.api.web.kullanici_getir", patlat)
    yanit = istemci.post("/analist/olay/5/kapat", data={"aciklama": GEREKCE})
    assert yanit.status_code == 404 and "cok-gizli-sifre" not in yanit.get_data(as_text=True)


# ---------- yetkilendirme ----------

def test_oturumsuz_ziyaretci_girise_yonlenir_ve_islem_yapilmaz(istemci, sistem, bayrak_acik):
    sistem.olaylar = [ornek_olay()]
    yanit = istemci.post("/analist/olay/5/kapat", data={"csrf_token": "a" * 64, "aciklama": GEREKCE})
    assert yanit.status_code == 302 and yanit.headers["Location"].endswith("/giris")
    assert sistem.kapat_cagrilari == [] and sistem.olaylar[0]["olay"]["durum"] == "inceleniyor"


@pytest.mark.parametrize("sahte_kimlik", ["2", 2.0, True, None, [2]])
def test_oturumdaki_kimlik_tam_sayi_degilse_girise_yonlenir(istemci, sistem, bayrak_acik, sahte_kimlik):
    sistem.olaylar = [ornek_olay()]
    with istemci.session_transaction() as oturum:
        oturum["kullanici_id"] = sahte_kimlik
        oturum["csrf_token"] = "a" * 64
    yanit = istemci.post("/analist/olay/5/kapat", data={"csrf_token": "a" * 64, "aciklama": GEREKCE})
    assert yanit.status_code == 302 and yanit.headers["Location"].endswith("/giris")
    assert sistem.kapat_cagrilari == []


def test_yonetici_yonetici_sayfasina_yonlenir_ve_islem_yapilmaz(istemci, sistem, bayrak_acik):
    sistem.olaylar = [ornek_olay(atanan_id=1)]               # olay yöneticiye "atanmış" olsa bile
    giris_yap(istemci, "yonetici1")
    token = sayfa_tokeni(istemci, "/yonetici")               # yöneticinin kendi geçerli CSRF token'ı
    yanit = kapat_gonder(istemci, 5, GEREKCE, token)
    assert yanit.status_code == 302 and yanit.headers["Location"].endswith("/yonetici")
    assert sistem.kapat_cagrilari == [] and sistem.olaylar[0]["olay"]["durum"] == "inceleniyor"


def test_silinen_ya_da_pasif_kullanicinin_eski_oturumu_islem_yapamaz(istemci, sistem, bayrak_acik):
    sistem.olaylar = [ornek_olay()]
    giris_yap(istemci, "analist1")
    token = sayfa_tokeni(istemci)
    del sistem.tablo[2]                                      # hesap pasifleştirildi / silindi
    yanit = kapat_gonder(istemci, 5, GEREKCE, token)
    assert yanit.status_code == 302 and yanit.headers["Location"].endswith("/giris")
    assert sistem.kapat_cagrilari == [] and sistem.olaylar[0]["olay"]["durum"] == "inceleniyor"


def test_yetki_her_istekte_veritabanindan_okunur(istemci, sistem, bayrak_acik):
    """Oturumdaki analist sonradan yönetici yapılırsa, elindeki geçerli token'la bile olay kapatamaz."""
    sistem.olaylar = [ornek_olay()]
    giris_yap(istemci, "analist1")
    token = sayfa_tokeni(istemci)
    sistem.tablo[2]["yetki"] = 1
    yanit = kapat_gonder(istemci, 5, GEREKCE, token)
    assert yanit.status_code == 302 and yanit.headers["Location"].endswith("/yonetici")
    assert sistem.kapat_cagrilari == []


def test_baska_analist_kendi_olayini_kapatir_baskasininkini_kapatamaz(istemci, sistem, bayrak_acik):
    sistem.olaylar = [ornek_olay(id=5, atanan_id=2), ornek_olay(id=6, atanan_id=3, cihaz_adi="baskasinin-cihazi")]
    giris_yap(istemci, "analist1")
    token = sayfa_tokeni(istemci)
    yanit = kapat_gonder(istemci, 6, GEREKCE, token)         # başkasının olayı: geçerli token ve oturumla bile
    assert yanit.status_code == 404
    assert sistem.olaylar[1]["olay"]["durum"] == "inceleniyor" and sistem.olaylar[1]["hareketler"] == []
    assert "baskasinin-cihazi" not in yanit.get_data(as_text=True)
    assert kapat_gonder(istemci, 5, GEREKCE, token).status_code == 303
    assert sistem.olaylar[0]["olay"]["durum"] == "kapatildi" and sistem.olaylar[1]["olay"]["durum"] == "inceleniyor"


# ---------- CSRF ----------

@pytest.mark.parametrize("token", [None, "", "0" * 64, "a" * 64, "ABCDEF" * 10 + "abcd", " ", "x" * 10000])
def test_gecersiz_ya_da_eksik_csrf_403_ve_islem_yapilmaz(istemci, sistem, bayrak_acik, token):
    sistem.olaylar = [ornek_olay()]
    giris_yap(istemci, "analist1")
    sayfa_tokeni(istemci)                                    # oturumun gerçek token'ı oluşsun
    yanit = kapat_gonder(istemci, 5, GEREKCE, token)
    govde = yanit.get_data(as_text=True)
    assert yanit.status_code == 403 and "Güvenlik doğrulaması başarısız" in govde
    assert sistem.kapat_cagrilari == [] and sistem.olaylar[0]["olay"]["durum"] == "inceleniyor"
    assert sistem.olaylar[0]["hareketler"] == [] and GEREKCE not in govde


def test_csrf_gerekce_dogrulamasindan_once_kontrol_edilir(istemci, sistem, bayrak_acik):
    """Geçersiz token + geçersiz (boş) gerekçe: 422 değil 403; olayi_kapat hiç çağrılmaz."""
    sistem.olaylar = [ornek_olay()]
    giris_yap(istemci, "analist1")
    sayfa_tokeni(istemci)
    assert kapat_gonder(istemci, 5, "", "a" * 64).status_code == 403
    assert kapat_gonder(istemci, 5, None, None).status_code == 403
    assert sistem.kapat_cagrilari == []


def test_token_yalnizca_query_ya_da_baslikta_gecerli_degil(istemci, sistem, bayrak_acik):
    sistem.olaylar = [ornek_olay()]
    giris_yap(istemci, "analist1")
    token = sayfa_tokeni(istemci)
    yanit = istemci.post(f"/analist/olay/5/kapat?csrf_token={token}", data={"aciklama": GEREKCE},
                         headers={"X-CSRFToken": token, "X-CSRF-Token": token})
    assert yanit.status_code == 403 and sistem.kapat_cagrilari == []


def test_baska_oturumun_tokeni_gecersiz(istemci, sistem, bayrak_acik):
    sistem.olaylar = [ornek_olay()]
    saldirgan = uygulama_yap().test_client()
    giris_yap(saldirgan, "analist2")
    yabanci_token = sayfa_tokeni(saldirgan, "/analist")
    giris_yap(istemci, "analist1")
    assert kapat_gonder(istemci, 5, GEREKCE, yabanci_token).status_code == 403
    assert sistem.kapat_cagrilari == []


def test_oturumda_token_yokken_csrf_403(istemci, sistem, bayrak_acik):
    sistem.olaylar = [ornek_olay()]
    giris_yap(istemci, "analist1")
    with istemci.session_transaction() as oturum:
        oturum.pop("csrf_token", None)
    yanit = istemci.post("/analist/olay/5/kapat", data={"csrf_token": "", "aciklama": GEREKCE})
    assert yanit.status_code == 403 and sistem.kapat_cagrilari == []


def test_csrf_hatasi_sayfasi_olay_bilgisi_sizdirmaz_ve_geri_baglantisi_var(istemci, sistem, bayrak_acik):
    sistem.olaylar = [ornek_olay(cihaz_adi="gizli-cihaz")]
    giris_yap(istemci, "analist1")
    govde = kapat_gonder(istemci, 5, GEREKCE, "a" * 64).get_data(as_text=True)
    assert "gizli-cihaz" not in govde and 'href="/analist/olay/5"' in govde


# ---------- başarılı işlem ----------

def test_basarili_islem_303_ile_ayni_olayin_detayina_doner(istemci, sistem, bayrak_acik):
    sistem.olaylar = [ornek_olay(id=5)]
    giris_yap(istemci, "analist1")
    yanit = kapat_gonder(istemci, 5, GEREKCE)
    assert yanit.status_code == 303 and yanit.headers["Location"] == "/analist/olay/5"
    assert sistem.kapat_cagrilari == [((DB_ADRESI, 5, 2, GEREKCE), {})]    # (adres, URL'deki olay, oturum kullanıcısı, gerekçe)
    assert sistem.olaylar[0]["olay"]["durum"] == "kapatildi"
    assert [h["islem_turu"] for h in sistem.olaylar[0]["hareketler"]] == ["kapatildi"]
    assert sistem.olaylar[0]["hareketler"][0]["aciklama"] == GEREKCE
    assert yanit.headers["Cache-Control"] == "no-store"


def test_yonlendirmeden_sonra_detay_kapali_durumu_ve_gerekceyi_gosterir(istemci, sistem, bayrak_acik):
    sistem.olaylar = [ornek_olay(id=5)]
    giris_yap(istemci, "analist1")
    yanit = kapat_gonder(istemci, 5, GEREKCE)
    govde = istemci.get(yanit.headers["Location"]).get_data(as_text=True)
    assert "Kapatıldı" in govde and "Olay kapatıldı" in govde and GEREKCE in govde and "analist1" in govde
    assert kapat_formu(govde) is None and not_formu(govde) is None             # artık hiçbir işlem formu yok


def test_web_katmani_gerekceyi_degistirmeden_iletir_dogrulama_backendde(istemci, sistem, bayrak_acik):
    """Boşluk kırpma, uzunluk ve karakter denetimi inceleme.py'nin işidir: web ham değeri aynen iletir."""
    sistem.olaylar = [ornek_olay()]
    giris_yap(istemci, "analist1")
    ham = "  çözüldü\r\nsebep: yanlış alarm\t\n  "
    assert kapat_gonder(istemci, 5, ham).status_code == 303
    assert sistem.kapat_cagrilari[-1][0][3] == ham
    assert sistem.olaylar[0]["hareketler"][-1]["aciklama"] == "çözüldü\r\nsebep: yanlış alarm"   # kırpmayı backend yaptı


def test_yonlendirme_adresi_istek_parametrelerinden_etkilenmez(istemci, sistem, bayrak_acik):
    sistem.olaylar = [ornek_olay(id=5)]
    giris_yap(istemci, "analist1")
    token = sayfa_tokeni(istemci)
    yanit = istemci.post("/analist/olay/5/kapat?next=http://kotu.example/&geri=//kotu.example",
                         data={"csrf_token": token, "aciklama": GEREKCE, "next": "http://kotu.example/",
                               "geri": "//kotu.example", "redirect": "https://kotu.example"},
                         headers={"Referer": "http://kotu.example/"})
    assert yanit.status_code == 303 and yanit.headers["Location"] == "/analist/olay/5"


def test_kullanici_ve_olay_kimligi_form_query_baslik_ve_cerezden_alinmaz(istemci, sistem, bayrak_acik):
    sistem.olaylar = [ornek_olay(id=5, atanan_id=2), ornek_olay(id=6, atanan_id=3)]
    giris_yap(istemci, "analist1")
    token = sayfa_tokeni(istemci)
    istemci.set_cookie("kullanici_id", "3")
    yanit = istemci.post(
        "/analist/olay/5/kapat?kullanici_id=3&analist_id=3&olay_id=6&atanan_id=3&aciklama=SORGUDAN-GELEN-GEREKCE",
        data={"csrf_token": token, "aciklama": GEREKCE, "kullanici_id": "3", "analist_id": "3", "olay_id": "6",
              "atanan_id": "3", "durum": "inceleniyor", "yeni_durum": "inceleniyor", "islem_turu": "not_eklendi"},
        headers={"X-Kullanici-Id": "3", "X-Analist-Id": "3", "X-Forwarded-User": "analist2",
                 "X-Aciklama": "BASLIKTAN-GELEN-GEREKCE"},
    )
    assert yanit.status_code == 303 and yanit.headers["Location"] == "/analist/olay/5"
    assert sistem.kapat_cagrilari == [((DB_ADRESI, 5, 2, GEREKCE), {})]   # gerekçe YALNIZCA form alanından
    assert sistem.olaylar[1]["hareketler"] == [] and sistem.olaylar[1]["olay"]["durum"] == "inceleniyor"
    assert sistem.olaylar[0]["olay"]["durum"] == "kapatildi"
    assert sistem.olaylar[0]["hareketler"][0]["kullanici_adi"] == "analist1"


def test_fonksiyon_inceleme_modulunden_gelir_is_mantigi_web_katmaninda_yok():
    import inspect
    import src.api.web as web_modulu
    assert web_modulu.olayi_kapat is inceleme.olayi_kapat
    kaynak = open(web_modulu.__file__, encoding="utf-8").read()
    for yasak in ("UPDATE olaylar", "INSERT INTO olay_hareketleri", "olay_hareketleri (", "FOR UPDATE"):
        assert yasak not in kaynak, yasak
    # Kapat rotasında gerekçeye hiçbir işlem yapılmaz: doğrulama/kırpma/uzunluk kontrolü backend'dedir.
    govde = inspect.getsource(web_modulu.analist_olay_kapat).split('"""')[2]       # docstring'den sonraki kod
    for yasak in ("strip(", "len(", "isprintable", "unicodedata", "aciklama_temizle", "girdiyi_dogrula",
                  "ACIKLAMA_AZAMI", "UPDATE", "durum"):
        assert yasak not in govde, yasak
    assert 'request.form.get("aciklama")' in govde and "olayi_kapat(" in govde and "olay_islemi_on_kontrol(olay_id)" in govde


# ---------- geçersiz gerekçe (422) ----------

@pytest.mark.parametrize("gerekce", [
    None, "", " ", " \t\r\n ", "​", "​ ​", "a\x00b", "bir\x1bgerekce", "x" * (ACIKLAMA_AZAMI + 1),
])
def test_gecersiz_gerekce_422_ve_olay_kapanmaz(istemci, sistem, bayrak_acik, gerekce):
    sistem.olaylar = [ornek_olay()]
    giris_yap(istemci, "analist1")
    token = sayfa_tokeni(istemci)
    yanit = kapat_gonder(istemci, 5, gerekce, token)
    govde = yanit.get_data(as_text=True)
    assert yanit.status_code == 422
    assert "Açıklama" in govde and 'href="/analist/olay/5"' in govde and "<h1" in govde
    assert sistem.olaylar[0]["hareketler"] == [] and sistem.olaylar[0]["olay"]["durum"] == "inceleniyor"
    assert len(sistem.kapat_cagrilari) == 1       # doğrulama backend'in işi: web ham değeri backend'e GÖNDERİR
    assert kapat_gonder(istemci, 5, GEREKCE, token).status_code == 303      # reddedilen deneme olayı tüketmedi


@pytest.mark.parametrize("uzunluk, kod", [(ACIKLAMA_AZAMI - 1, 303), (ACIKLAMA_AZAMI, 303), (ACIKLAMA_AZAMI + 1, 422)])
def test_2000_karakter_siniri(istemci, sistem, bayrak_acik, uzunluk, kod):
    sistem.olaylar = [ornek_olay()]
    giris_yap(istemci, "analist1")
    assert kapat_gonder(istemci, 5, "ş" * uzunluk).status_code == kod


def test_422_sayfasi_gonderilen_metni_geri_basmaz(istemci, sistem, bayrak_acik):
    sistem.olaylar = [ornek_olay()]
    giris_yap(istemci, "analist1")
    metin = "BENIM-OZEL-GEREKCEM " + SCRIPT + "x" * ACIKLAMA_AZAMI
    yanit = kapat_gonder(istemci, 5, metin)
    govde = yanit.get_data(as_text=True)
    assert yanit.status_code == 422 and "BENIM-OZEL-GEREKCEM" not in govde and SCRIPT not in govde


def test_cok_buyuk_govde_reddedilir_ve_olay_kapanmaz(istemci, sistem, bayrak_acik):
    """Werkzeug'un form boyutu sınırı (413) ya da backend'in uzunluk kuralı (422): hangisi olursa olsun olay kapanmaz."""
    sistem.olaylar = [ornek_olay()]
    giris_yap(istemci, "analist1")
    token = sayfa_tokeni(istemci)
    yanit = kapat_gonder(istemci, 5, "x" * 3_000_000, token)
    assert yanit.status_code in (413, 422)
    assert sistem.olaylar[0]["hareketler"] == [] and sistem.olaylar[0]["olay"]["durum"] == "inceleniyor"


# ---------- tekrar gönderim, yanlış durum, yanlış olay ----------

def test_ikinci_gonderim_409_ve_durum_ile_gecmis_degismez(istemci, sistem, bayrak_acik):
    sistem.olaylar = [ornek_olay()]
    giris_yap(istemci, "analist1")
    token = sayfa_tokeni(istemci)
    assert kapat_gonder(istemci, 5, GEREKCE, token).status_code == 303
    ikinci = kapat_gonder(istemci, 5, "başka gerekçe", token)         # aynı form yeniden gönderildi (çift tıklama / yenileme)
    govde = ikinci.get_data(as_text=True)
    assert ikinci.status_code == 409 and "Olay bu işlem için uygun durumda değil." in govde
    assert 'href="/analist/olay/5"' in govde
    assert sistem.olaylar[0]["olay"]["durum"] == "kapatildi"
    assert [h["aciklama"] for h in sistem.olaylar[0]["hareketler"]] == [GEREKCE]     # ikinci gerekçe KAYDEDİLMEDİ


@pytest.mark.parametrize("durum", ["atandi", "kapatildi", "beklemede"])
def test_inceleniyor_disindaki_durumda_409_ve_degisiklik_yok(istemci, sistem, bayrak_acik, durum):
    sistem.olaylar = [ornek_olay(durum=durum)]
    giris_yap(istemci, "analist1")
    token = sayfa_tokeni(istemci)
    yanit = kapat_gonder(istemci, 5, GEREKCE, token)
    govde = yanit.get_data(as_text=True)
    assert yanit.status_code == 409 and "Olay bu işlem için uygun durumda değil." in govde
    assert 'href="/analist/olay/5"' in govde and GEREKCE not in govde
    assert sistem.olaylar[0]["hareketler"] == [] and sistem.olaylar[0]["olay"]["durum"] == durum


def test_olmayan_olay_ile_baskasinin_olayi_ayni_404(istemci, sistem, bayrak_acik):
    sistem.olaylar = [ornek_olay(id=5, atanan_id=2), ornek_olay(id=6, atanan_id=3)]
    giris_yap(istemci, "analist1")
    token = sayfa_tokeni(istemci)
    baskasinin, olmayan = kapat_gonder(istemci, 6, GEREKCE, token), kapat_gonder(istemci, 99, GEREKCE, token)
    assert baskasinin.status_code == olmayan.status_code == 404
    assert baskasinin.get_data() == olmayan.get_data() == istemci.get("/analist/olay/6").get_data()


@pytest.mark.parametrize("olay_id", ["abc", "-1", "1.5", ""])
def test_gecersiz_olay_adresleri_404_ve_islem_yok(istemci, sistem, bayrak_acik, olay_id):
    sistem.olaylar = [ornek_olay()]
    giris_yap(istemci, "analist1")
    token = sayfa_tokeni(istemci)
    yanit = istemci.post(f"/analist/olay/{olay_id}/kapat", data={"csrf_token": token, "aciklama": GEREKCE})
    assert yanit.status_code in (404, 405) and sistem.kapat_cagrilari == []


def test_tanimsiz_rotalar_404(istemci, sistem, bayrak_acik):
    sistem.olaylar = [ornek_olay()]
    giris_yap(istemci, "analist1")
    token = sayfa_tokeni(istemci)
    for yol in ("kapat/x", "kapatildi", "kapat-", "notlar", "yeniden-ac", "ata"):
        assert istemci.post(f"/analist/olay/5/{yol}", data={"csrf_token": token, "aciklama": GEREKCE}).status_code == 404
    assert sistem.olaylar[0]["hareketler"] == [] and sistem.olaylar[0]["olay"]["durum"] == "inceleniyor"


# ---------- hata kodları -> HTTP durumları ----------

@pytest.mark.parametrize("kod, durum_kodu", [
    ("gecersiz_aciklama", 422), ("yetkisiz", 403), ("olay_bulunamadi", 404), ("gecersiz_durum", 409),
])
def test_olay_islem_hatasi_kodlari_http_durumlarina_cevrilir(istemci, sistem, bayrak_acik, kod, durum_kodu):
    sistem.olaylar = [ornek_olay()]
    giris_yap(istemci, "analist1")
    token = sayfa_tokeni(istemci)
    sistem.kapat_hatasi = OlayIslemHatasi(kod, "Özel mesaj " + SCRIPT)
    yanit = kapat_gonder(istemci, 5, GEREKCE, token)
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
    sistem.kapat_hatasi = OlayIslemHatasi("yeni_kod", "x")
    istemci.application.testing = False
    assert kapat_gonder(istemci, 5, GEREKCE, token).status_code == 500


# ---------- PostgreSQL hataları ----------

@pytest.mark.parametrize("hata_sinifi", [
    psycopg.OperationalError, psycopg.errors.DataError, psycopg.errors.UndefinedColumn,
    psycopg.errors.UndefinedTable, psycopg.errors.InsufficientPrivilege, psycopg.errors.LockNotAvailable,
    psycopg.errors.DeadlockDetected, psycopg.errors.CheckViolation,
])
def test_veritabani_hatasi_503_sir_ve_gerekce_metni_sizmaz(istemci, sistem, caplog, bayrak_acik, hata_sinifi):
    sistem.olaylar = [ornek_olay()]
    giris_yap(istemci, "analist1")
    token = sayfa_tokeni(istemci)
    sistem.kapat_hatasi = hata_sinifi(SIR)
    with caplog.at_level(logging.DEBUG):
        yanit = kapat_gonder(istemci, 5, "GIZLI-GEREKCE-METNI-123", token)
    govde = yanit.get_data(as_text=True)
    assert yanit.status_code == 503 and "Hizmet kullanılamıyor" in govde
    for metin in (govde, caplog.text):
        assert "cok-gizli-sifre" not in metin and DB_ADRESI not in metin and "connection failed" not in metin
        assert "GIZLI-GEREKCE-METNI-123" not in metin                 # yazılan gerekçe ne sayfada ne logda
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
    yanit = kapat_gonder(istemci, 5, GEREKCE, token)
    assert yanit.status_code == 503 and "cok-gizli-sifre" not in yanit.get_data(as_text=True)
    assert sistem.kapat_cagrilari == []


def test_psycopg_disindaki_hatalar_gizlenmez(istemci, sistem, bayrak_acik):
    sistem.olaylar = [ornek_olay()]
    giris_yap(istemci, "analist1")
    token = sayfa_tokeni(istemci)
    sistem.kapat_hatasi = RuntimeError("beklenmeyen")
    istemci.application.testing = False
    assert kapat_gonder(istemci, 5, GEREKCE, token).status_code == 500


# ---------- XSS ----------

KOTU_GEREKCELER = [
    SCRIPT,
    '"><img src=x onerror=alert(1)>',
    "'><svg onload=alert(1)>",
    "<b>kalın</b> &amp; &lt;i&gt; {{ 7*7 }} {% if 1 %}x{% endif %}",
    "javascript:alert(1)",
]


@pytest.mark.parametrize("kotu", KOTU_GEREKCELER)
def test_xss_gerekce_kaydedilir_ama_sayfada_kacislanir(istemci, sistem, bayrak_acik, kotu):
    sistem.olaylar = [ornek_olay()]
    giris_yap(istemci, "analist1")
    assert kapat_gonder(istemci, 5, kotu).status_code == 303
    govde = detay_govdesi(istemci)
    assert "<img" not in govde and "<svg" not in govde and SCRIPT not in govde and "<b>kalın" not in govde
    from markupsafe import escape
    assert str(escape(kotu)) in govde                 # metin görünür ve KAÇIŞLI biçimde var; {{ 7*7 }} çalıştırılmadı


def test_cok_satirli_gerekce_br_ile_gosterilir_her_satir_kacislanir(istemci, sistem, bayrak_acik):
    sistem.olaylar = [ornek_olay()]
    giris_yap(istemci, "analist1")
    assert kapat_gonder(istemci, 5, f"satır1\r\n{SCRIPT}\nsatır3").status_code == 303
    govde = detay_govdesi(istemci)
    assert f"satır1<br>{SCRIPT_KACIS}<br>satır3" in govde and SCRIPT not in govde


def test_kaynak_dosyalarda_kacisi_kapatan_yapi_yok():
    from pathlib import Path
    kok = Path(__file__).resolve().parents[1] / "src" / "api"
    web_kaynagi = (kok / "web.py").read_text(encoding="utf-8")
    sablon = (kok / "templates" / "olay_detay.html").read_text(encoding="utf-8")
    assert "Markup" not in web_kaynagi and "render_template_string" not in web_kaynagi
    assert "|safe" not in sablon and "| safe" not in sablon and "autoescape" not in sablon


# ---------- mevcut sayfalar ve işlemler bozulmadı ----------

def test_liste_ve_yonetici_sayfalari_degismedi(istemci, sistem, bayrak_acik):
    sistem.olaylar = [ornek_olay()]
    giris_yap(istemci, "analist1")
    assert istemci.get("/analist").status_code == 200
    assert istemci.get("/yonetici").status_code == 302
    yonetici = uygulama_yap().test_client()
    giris_yap(yonetici, "yonetici1")
    assert yonetici.get("/yonetici").status_code == 200


def test_liste_sayfasi_artik_yalnizca_goruntuleme_demez(istemci, sistem, bayrak_acik):
    giris_yap(istemci, "analist1")
    govde = istemci.get("/analist").get_data(as_text=True)
    assert "yalnızca görüntüleyebilirsiniz" not in govde and "henüz geliştirme aşamasındadır" not in govde
    for islem in ("İncelemeyi başlatma", "not ekleme", "kapanış gerekçesiyle kapatma"):
        assert islem in govde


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
ON_EK = "test_kapat_"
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
    """Test kullanıcıları üretir; bitince geçmiş satırlarını siler ve hesapları pasifleştirir (aday olmaktan çıkarır)."""
    olusturulan = []

    def uret(yetki=0, aktif=True, uzmanlik=False):
        ad = ON_EK + uuid.uuid4().hex[:12]
        with psycopg.connect(ADMIN_URL) as conn:
            kimlik = conn.execute(
                "INSERT INTO kullanicilar (kullanici_adi, parola_hash, yetki, aktif_mi)"
                " VALUES (%s, %s, %s, %s) RETURNING id", (ad, SAHTE_HASH, yetki, aktif)
            ).fetchone()[0]
            if uzmanlik:
                for tur in ("ssh_brute_force", "port_scan"):
                    conn.execute("INSERT INTO analist_uzmanliklari (kullanici_id, olay_turu) VALUES (%s, %s)", (kimlik, tur))
        olusturulan.append(kimlik)
        return kimlik

    yield uret

    with psycopg.connect(ADMIN_URL) as conn:
        conn.execute("DELETE FROM public.olay_hareketleri WHERE kullanici_id = ANY(%s)", (olusturulan,))
        conn.execute("UPDATE kullanicilar SET aktif_mi = FALSE WHERE id = ANY(%s)", (olusturulan,))


def olay_hazirla(analist, durum="inceleniyor", kaynak_ip="198.51.100.7"):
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


def acik_sayisi(analist):
    with psycopg.connect(TEST_URL) as conn:
        return conn.execute("SELECT count(*) FROM olaylar WHERE atanan_id = %s AND durum <> 'kapatildi'",
                            (analist,)).fetchone()[0]


def gercek_uygulama():
    return create_app({"API_KEY": API_ANAHTARI, "DATABASE_URL": TEST_URL, "SECRET_KEY": SECRET_KEY,
                       "SESSION_COOKIE_SECURE": False})


def oturumlu_istemci(kimlik):
    istemci = gercek_uygulama().test_client()
    with istemci.session_transaction() as oturum:      # kimlik doğrulamasından geçmiş oturum
        oturum["kullanici_id"] = kimlik
    return istemci


def islem_gonder(istemci, olay, yol, aciklama=None, token=None):
    """Herhangi bir olay işlemini (incelemeye-basla, not-ekle, kapat) gerçek rotaya gönderir."""
    token = token or sayfa_tokeni(istemci, f"/analist/olay/{olay}")
    veri = {"csrf_token": token}
    if aciklama is not None:
        veri["aciklama"] = aciklama
    return istemci.post(f"/analist/olay/{olay}/{yol}", data=veri)


@veritabani_gerekli
def test_gercek_tam_akis_durum_ve_gecmis_birlikte_guncellenir(kullanici_uret):
    analist = kullanici_uret()
    olay = olay_hazirla(analist, "inceleniyor")
    istemci = oturumlu_istemci(analist)
    sayfa = istemci.get(f"/analist/olay/{olay}").get_data(as_text=True)
    assert kapat_formu(sayfa)["action"] == f"/analist/olay/{olay}/kapat"             # form gerçek veriyle çıkar
    assert gecmis(olay) == []

    yanit = kapat_gonder(istemci, olay, GEREKCE)
    assert yanit.status_code == 303 and yanit.headers["Location"] == f"/analist/olay/{olay}"
    assert durum_ve_atanan(olay) == ("kapatildi", analist)                   # olaylar.durum; atanan korunur
    assert gecmis(olay) == [("kapatildi", GEREKCE, analist)]                 # olay_hareketleri: tek kayıt, doğru kullanıcı

    sonra = istemci.get(yanit.headers["Location"]).get_data(as_text=True)
    assert "Kapatıldı" in sonra and "Olay kapatıldı" in sonra and GEREKCE in sonra
    assert re.findall(r'action="([^"]*)"', sonra) == ["/cikis"] and "salt okunur" in sonra.lower()


@veritabani_gerekli
def test_gercek_atandidan_basla_not_ekle_kapat_uctan_uca(kullanici_uret):
    analist = kullanici_uret()
    olay = olay_hazirla(analist, "atandi")
    istemci = oturumlu_istemci(analist)
    assert kapat_formu(detay_govdesi(istemci, olay)) is None
    assert kapat_gonder(istemci, olay, GEREKCE).status_code == 409           # başlamadan kapatılamaz
    assert gecmis(olay) == []

    assert islem_gonder(istemci, olay, "incelemeye-basla").status_code == 303
    assert islem_gonder(istemci, olay, "not-ekle", "ara not").status_code == 303
    assert kapat_formu(detay_govdesi(istemci, olay)) is not None             # mevcut işlemler korundu, kapat formu açıldı
    assert islem_gonder(istemci, olay, "kapat", GEREKCE).status_code == 303
    assert [(t, a) for t, a, _ in gecmis(olay)] == [("incelemeye_baslandi", None), ("not_eklendi", "ara not"),
                                                      ("kapatildi", GEREKCE)]
    assert durum_ve_atanan(olay) == ("kapatildi", analist)

    # Kapanmış olay: detay ve geçmiş okunur, ama başlatma/not/tekrar kapatma 409 verir ve hiçbir şey değişmez.
    govde = detay_govdesi(istemci, olay)
    assert "Kapatıldı" in govde and "ara not" in govde and GEREKCE in govde
    assert re.findall(r'action="([^"]*)"', govde) == ["/cikis"]
    token = sayfa_tokeni(istemci, f"/analist/olay/{olay}")
    for yol, aciklama in (("incelemeye-basla", None), ("not-ekle", "yeni not"), ("kapat", "ikinci gerekçe")):
        assert islem_gonder(istemci, olay, yol, aciklama, token).status_code == 409, yol
    assert len(gecmis(olay)) == 3 and durum_ve_atanan(olay) == ("kapatildi", analist)

    # Kapanan olay listede kalır (Kapatıldı olarak) ve Detay bağlantısı çalışır.
    liste = istemci.get("/analist").get_data(as_text=True)
    assert f'href="/analist/olay/{olay}"' in liste and "Kapatıldı" in liste


@veritabani_gerekli
def test_gercek_gerekce_kirpilir_cok_satir_ve_cok_bayt_korunur(kullanici_uret):
    analist = kullanici_uret()
    ornekler = ["  çözüldü, yanlış alarm \n", "satır1\r\nsatır2", "ğ" * ACIKLAMA_AZAMI, "😀" * ACIKLAMA_AZAMI]
    beklenen = ["çözüldü, yanlış alarm", "satır1\r\nsatır2", "ğ" * ACIKLAMA_AZAMI, "😀" * ACIKLAMA_AZAMI]
    for ornek, bekle in zip(ornekler, beklenen):
        olay = olay_hazirla(analist)
        istemci = oturumlu_istemci(analist)
        assert kapat_gonder(istemci, olay, ornek).status_code == 303
        assert gecmis(olay) == [("kapatildi", bekle, analist)]


@veritabani_gerekli
@pytest.mark.parametrize("gerekce", [None, "", "  \n\t ", "​", "a\x00b", "x" * (ACIKLAMA_AZAMI + 1),
                                     "ğ" * (ACIKLAMA_AZAMI + 1)])
def test_gercek_gecersiz_gerekce_422_olay_kapanmaz_sonra_kapatilabilir(kullanici_uret, gerekce):
    analist = kullanici_uret()
    olay = olay_hazirla(analist)
    istemci = oturumlu_istemci(analist)
    token = sayfa_tokeni(istemci, f"/analist/olay/{olay}")
    assert kapat_gonder(istemci, olay, gerekce, token).status_code == 422
    assert gecmis(olay) == [] and durum_ve_atanan(olay) == ("inceleniyor", analist)
    assert kapat_gonder(istemci, olay, GEREKCE, token).status_code == 303      # reddedilen deneme olayı tüketmedi
    assert durum_ve_atanan(olay) == ("kapatildi", analist)


@veritabani_gerekli
def test_gercek_ikinci_gonderim_409_ve_ikinci_kayit_olusmaz(kullanici_uret):
    analist = kullanici_uret()
    olay = olay_hazirla(analist)
    istemci = oturumlu_istemci(analist)
    token = sayfa_tokeni(istemci, f"/analist/olay/{olay}")
    assert kapat_gonder(istemci, olay, GEREKCE, token).status_code == 303
    for _ in range(2):
        assert kapat_gonder(istemci, olay, "başka gerekçe", token).status_code == 409
    assert gecmis(olay) == [("kapatildi", GEREKCE, analist)] and durum_ve_atanan(olay) == ("kapatildi", analist)


@veritabani_gerekli
@pytest.mark.parametrize("durum", ["atandi", "kapatildi"])
def test_gercek_yanlis_durum_409_ve_degisiklik_yok(kullanici_uret, durum):
    analist = kullanici_uret()
    olay = olay_hazirla(analist, durum)
    istemci = oturumlu_istemci(analist)
    assert kapat_gonder(istemci, olay, GEREKCE).status_code == 409
    assert durum_ve_atanan(olay) == (durum, analist) and gecmis(olay) == []


@veritabani_gerekli
def test_gercek_baskasinin_beklemedeki_ve_olmayan_olay_404(kullanici_uret):
    a, b = kullanici_uret(), kullanici_uret()
    onun, bekleyen, benimki = olay_hazirla(b), olay_hazirla(a, "beklemede"), olay_hazirla(a)
    istemci = oturumlu_istemci(a)
    token = sayfa_tokeni(istemci, f"/analist/olay/{benimki}")
    yanitlar = [kapat_gonder(istemci, kimlik, GEREKCE, token) for kimlik in (onun, bekleyen, 987654321, 10**30)]
    assert [y.status_code for y in yanitlar] == [404] * 4
    assert len({y.get_data() for y in yanitlar}) == 1                       # dördünün gövdesi aynı
    assert gecmis(onun) == [] and gecmis(bekleyen) == []
    assert durum_ve_atanan(onun) == ("inceleniyor", b) and durum_ve_atanan(bekleyen) == ("beklemede", None)


@veritabani_gerekli
def test_gercek_yonetici_pasif_ve_oturumsuz_olay_kapatamaz(kullanici_uret):
    analist = kullanici_uret()
    yonetici = kullanici_uret(yetki=1)
    pasif = kullanici_uret(aktif=False)
    olay = olay_hazirla(analist)
    adres = f"/analist/olay/{olay}/kapat"

    istemci = oturumlu_istemci(yonetici)
    token = sayfa_tokeni(istemci, "/yonetici")
    yanit = istemci.post(adres, data={"csrf_token": token, "aciklama": GEREKCE})
    assert yanit.status_code == 302 and yanit.headers["Location"].endswith("/yonetici")

    istemci = oturumlu_istemci(pasif)
    with istemci.session_transaction() as oturum:
        oturum["csrf_token"] = "a" * 64
    yanit = istemci.post(adres, data={"csrf_token": "a" * 64, "aciklama": GEREKCE})
    assert yanit.status_code == 302 and yanit.headers["Location"].endswith("/giris")

    yanit = gercek_uygulama().test_client().post(adres, data={"csrf_token": "a" * 64, "aciklama": GEREKCE})
    assert yanit.status_code == 302 and yanit.headers["Location"].endswith("/giris")
    assert durum_ve_atanan(olay) == ("inceleniyor", analist) and gecmis(olay) == []


@veritabani_gerekli
def test_gercek_oturum_acikken_pasiflestirilen_analist_olay_kapatamaz(kullanici_uret):
    analist = kullanici_uret()
    olay = olay_hazirla(analist)
    istemci = oturumlu_istemci(analist)
    token = sayfa_tokeni(istemci, f"/analist/olay/{olay}")
    with psycopg.connect(ADMIN_URL) as conn:
        conn.execute("UPDATE kullanicilar SET aktif_mi = FALSE WHERE id = %s", (analist,))
    yanit = kapat_gonder(istemci, olay, GEREKCE, token)
    assert yanit.status_code == 302 and yanit.headers["Location"].endswith("/giris")
    assert gecmis(olay) == [] and durum_ve_atanan(olay) == ("inceleniyor", analist)


@veritabani_gerekli
def test_gercek_csrf_hatasinda_olay_kapanmaz(kullanici_uret):
    analist = kullanici_uret()
    olay = olay_hazirla(analist)
    istemci = oturumlu_istemci(analist)
    sayfa_tokeni(istemci, f"/analist/olay/{olay}")
    for token in (None, "", "b" * 64):
        assert kapat_gonder(istemci, olay, GEREKCE, token).status_code == 403
    assert gecmis(olay) == [] and durum_ve_atanan(olay) == ("inceleniyor", analist)


@veritabani_gerekli
def test_gercek_bayrak_kapaliyken_olay_kapanmaz(kullanici_uret, monkeypatch):
    analist = kullanici_uret()
    olay = olay_hazirla(analist)
    istemci = oturumlu_istemci(analist)
    token = sayfa_tokeni(istemci, f"/analist/olay/{olay}")
    monkeypatch.delenv("ANALYST_EVENTS_ENABLED")
    assert kapat_gonder(istemci, olay, GEREKCE, token).status_code == 404
    assert gecmis(olay) == [] and durum_ve_atanan(olay) == ("inceleniyor", analist)


@veritabani_gerekli
def test_gercek_form_alanlari_kullaniciyi_olayi_ve_durumu_degistiremez(kullanici_uret):
    a, b = kullanici_uret(), kullanici_uret()
    benim, onun = olay_hazirla(a), olay_hazirla(b)
    istemci = oturumlu_istemci(a)
    yanit = kapat_gonder(istemci, benim, GEREKCE, kullanici_id=str(b), analist_id=str(b), olay_id=str(onun),
                         durum="atandi", islem_turu="not_eklendi")
    assert yanit.status_code == 303 and yanit.headers["Location"] == f"/analist/olay/{benim}"
    assert gecmis(benim) == [("kapatildi", GEREKCE, a)]                      # kullanıcı a (oturum), işlem türü sabit
    assert durum_ve_atanan(benim) == ("kapatildi", a)
    assert gecmis(onun) == [] and durum_ve_atanan(onun) == ("inceleniyor", b)


@veritabani_gerekli
def test_gercek_xss_gerekcesi_saklanir_ama_kacislanir(kullanici_uret):
    analist = kullanici_uret()
    olay = olay_hazirla(analist)
    istemci = oturumlu_istemci(analist)
    kotu = f'{SCRIPT}\n"><img src=x onerror=alert(1)>\n{{{{ 7*7 }}}}'
    assert kapat_gonder(istemci, olay, kotu).status_code == 303
    assert gecmis(olay)[0][1] == kotu                                         # veritabanında ham metin (kaçış gösterimde)
    govde = istemci.get(f"/analist/olay/{olay}").get_data(as_text=True)
    assert SCRIPT not in govde and "<img" not in govde
    assert SCRIPT_KACIS in govde and "&lt;img src=x onerror=alert(1)&gt;" in govde
    assert "{{ 7*7 }}" in govde and "<br>" in govde


# ---------- atomiklik (rollback), kilit, eşzamanlılık ----------

@veritabani_gerekli
def test_gercek_gecmis_kaydi_basarisizsa_durum_guncellemesi_geri_alinir(kullanici_uret, monkeypatch, caplog):
    """Durum UPDATE'i başarılı, geçmiş INSERT'i hatalı: ikisi de geri alınır (olay kapanmaz), 503 döner."""
    analist = kullanici_uret()
    olay = olay_hazirla(analist)
    istemci = oturumlu_istemci(analist)
    token = sayfa_tokeni(istemci, f"/analist/olay/{olay}")
    orijinal_sorgu = inceleme.HAREKET_SORGUSU
    monkeypatch.setattr(inceleme, "HAREKET_SORGUSU",
                        "INSERT INTO olay_hareketleri (olay_id, kullanici_id, islem_turu, aciklama)"
                        " VALUES (%s, %s, 'gecersiz_' || %s, %s) RETURNING id, olusturulma")
    with caplog.at_level(logging.DEBUG):
        yanit = kapat_gonder(istemci, olay, "GIZLI-GEREKCE-METNI-123", token)
    govde = yanit.get_data(as_text=True)
    assert yanit.status_code == 503 and "Hizmet kullanılamıyor" in govde
    assert "CheckViolation" in caplog.text and "GIZLI-GEREKCE-METNI-123" not in govde + caplog.text
    assert "gecersiz_" not in govde and "olay_hareketleri" not in govde
    assert durum_ve_atanan(olay) == ("inceleniyor", analist) and gecmis(olay) == []    # UPDATE geri alındı
    monkeypatch.setattr(inceleme, "HAREKET_SORGUSU", orijinal_sorgu)         # (undo() bayrağı da geri alırdı)
    assert kapat_gonder(istemci, olay, GEREKCE, token).status_code == 303    # kilit kalmadı, sonra kapatılabilir
    assert durum_ve_atanan(olay) == ("kapatildi", analist) and len(gecmis(olay)) == 1


@veritabani_gerekli
def test_gercek_durum_guncellemesi_basarisizsa_gecmis_yazilmaz(kullanici_uret, monkeypatch):
    analist = kullanici_uret()
    olay = olay_hazirla(analist)
    istemci = oturumlu_istemci(analist)
    token = sayfa_tokeni(istemci, f"/analist/olay/{olay}")
    orijinal = inceleme.DURUM_GUNCELLEME_SORGUSU
    # Parametre sırası (yeni_durum, olay_id, kullanici_id, gerekli_durum) korunur; ama durum geçersiz bir değere
    # yazılmaya çalışılır: olaylar_durum_gecerli CHECK kuralı UPDATE sırasında patlar (geçmiş INSERT'üne hiç gelinmez).
    monkeypatch.setattr(inceleme, "DURUM_GUNCELLEME_SORGUSU",
                        "UPDATE olaylar SET durum = 'gecersiz_durum' WHERE %s::text IS NOT NULL"
                        " AND id = %s AND atanan_id = %s AND durum = %s")
    yanit = kapat_gonder(istemci, olay, GEREKCE, token)
    assert yanit.status_code == 503
    assert durum_ve_atanan(olay) == ("inceleniyor", analist) and gecmis(olay) == []
    monkeypatch.setattr(inceleme, "DURUM_GUNCELLEME_SORGUSU", orijinal)
    assert kapat_gonder(istemci, olay, GEREKCE, token).status_code == 303


@veritabani_gerekli
def test_gercek_kilit_beklemesi_dolarsa_503_ve_sonra_kapatilabilir(kullanici_uret, monkeypatch):
    analist = kullanici_uret()
    olay = olay_hazirla(analist)
    istemci = oturumlu_istemci(analist)
    token = sayfa_tokeni(istemci, f"/analist/olay/{olay}")
    monkeypatch.setattr(inceleme, "KILIT_SURESI_SORGUSU", "SET LOCAL lock_timeout = '1s'")
    tutan = psycopg.connect(TEST_URL)
    try:
        tutan.execute("SELECT id FROM olaylar WHERE id = %s FOR UPDATE", (olay,))    # kilidi başka işlem tutuyor
        baslangic = time.monotonic()
        yanit = kapat_gonder(istemci, olay, GEREKCE, token)
        assert yanit.status_code == 503 and 0.8 <= time.monotonic() - baslangic <= 6
    finally:
        tutan.rollback()
        tutan.close()
    assert gecmis(olay) == [] and durum_ve_atanan(olay) == ("inceleniyor", analist)
    assert kapat_gonder(istemci, olay, GEREKCE, token).status_code == 303


@veritabani_gerekli
def test_gercek_ayni_anda_iki_kapatma_yalnizca_biri_basarir(kullanici_uret):
    analist = kullanici_uret()
    for _ in range(8):
        olay = olay_hazirla(analist)
        bariyer = threading.Barrier(2)
        sonuclar = []

        def gonder(i):
            istemci = oturumlu_istemci(analist)
            with istemci.session_transaction() as oturum:
                oturum["csrf_token"] = "c" * 64
            bariyer.wait(5)
            sonuclar.append(istemci.post(f"/analist/olay/{olay}/kapat",
                                         data={"csrf_token": "c" * 64, "aciklama": f"gerekçe {i}"}).status_code)

        parcalar = [threading.Thread(target=gonder, args=(i,)) for i in range(2)]
        for p in parcalar:
            p.start()
        for p in parcalar:
            p.join(20)
        assert sorted(sonuclar) == [303, 409], sonuclar
        assert durum_ve_atanan(olay) == ("kapatildi", analist)
        assert [s[0] for s in gecmis(olay)] == ["kapatildi"]                   # tam bir kapanış kaydı


@veritabani_gerekli
def test_gercek_ayni_anda_kapatma_ve_not_kapanistan_sonra_not_kalmaz(kullanici_uret):
    """Kapatma ile not eşzamanlı gelirse: kapatma hep başarır; not ya kapanıştan ÖNCE kaydedilir ya da 409 alır."""
    analist = kullanici_uret()
    for _ in range(8):
        olay = olay_hazirla(analist)
        bariyer = threading.Barrier(2)
        sonuc = {}

        def gonder(ad, yol, aciklama):
            istemci = oturumlu_istemci(analist)
            with istemci.session_transaction() as oturum:
                oturum["csrf_token"] = "c" * 64
            bariyer.wait(5)
            sonuc[ad] = istemci.post(f"/analist/olay/{olay}/{yol}",
                                     data={"csrf_token": "c" * 64, "aciklama": aciklama}).status_code

        parcalar = [threading.Thread(target=gonder, args=("kapat", "kapat", "kapanış")),
                    threading.Thread(target=gonder, args=("not", "not-ekle", "yarışan not"))]
        for p in parcalar:
            p.start()
        for p in parcalar:
            p.join(20)
        turler = [s[0] for s in gecmis(olay)]
        assert sonuc["kapat"] == 303 and sonuc["not"] in (303, 409), sonuc
        assert turler == (["not_eklendi", "kapatildi"] if sonuc["not"] == 303 else ["kapatildi"]), (sonuc, turler)
        assert turler[-1] == "kapatildi" and durum_ve_atanan(olay) == ("kapatildi", analist)


# ---------- kapasite ve otomatik atama ----------

@veritabani_gerekli
def test_gercek_kapatilan_olay_acik_kapasiteden_duser_atama_yeniden_calisir(kullanici_uret):
    with psycopg.connect(ADMIN_URL) as conn:
        conn.execute("UPDATE kullanicilar SET aktif_mi = FALSE WHERE kullanici_adi LIKE %s", (ON_EK + "%",))
        baska = conn.execute(
            """SELECT count(*) FROM kullanicilar AS k
               WHERE k.aktif_mi AND k.yetki = 0
                 AND EXISTS (SELECT 1 FROM analist_uzmanliklari AS u WHERE u.kullanici_id = k.id)"""
        ).fetchone()[0]
    if baska:
        pytest.skip("Test veritabanında uzmanlığı olan başka aktif analist var; atama sonuçları belirsiz olurdu.")

    analist = kullanici_uret(uzmanlik=True)
    atananlar = [olay_hazirla(analist, "atandi") for _ in range(AZAMI_ACIK_OLAY - 1)]
    kapanacak = olay_hazirla(analist, "inceleniyor")
    assert acik_sayisi(analist) == AZAMI_ACIK_OLAY                          # kapasite dolu

    bekleyen = olay_hazirla(analist, "beklemede")
    assert olay_ata(TEST_URL, bekleyen) is None                              # dolu analiste yeni olay atanmaz
    assert durum_ve_atanan(bekleyen) == ("beklemede", None)

    istemci = oturumlu_istemci(analist)
    assert kapat_gonder(istemci, kapanacak, GEREKCE).status_code == 303
    assert acik_sayisi(analist) == AZAMI_ACIK_OLAY - 1                       # kapanan olay açık sayıdan düştü
    assert durum_ve_atanan(kapanacak) == ("kapatildi", analist)             # kapanan olay analistte kalır (geçmiş korunur)
    assert all(durum_ve_atanan(o) == ("atandi", analist) for o in atananlar)   # diğer olaylara dokunulmadı

    assert olay_ata(TEST_URL, bekleyen) == analist                           # yer açıldı: otomatik atama yine çalışır
    assert durum_ve_atanan(bekleyen) == ("atandi", analist) and acik_sayisi(analist) == AZAMI_ACIK_OLAY
    assert olay_ata(TEST_URL, kapanacak) is None                             # kapanan olay yeniden atanmaz
    assert durum_ve_atanan(kapanacak) == ("kapatildi", analist)


@veritabani_gerekli
def test_gercek_baska_analistin_kapasitesi_etkilenmez(kullanici_uret):
    a, b = kullanici_uret(), kullanici_uret()
    olay_a, olay_b = olay_hazirla(a), olay_hazirla(b)
    assert kapat_gonder(oturumlu_istemci(a), olay_a, GEREKCE).status_code == 303
    assert acik_sayisi(a) == 0 and acik_sayisi(b) == 1
    assert durum_ve_atanan(olay_b) == ("inceleniyor", b) and gecmis(olay_b) == []


@veritabani_gerekli
def test_gercek_tanimsiz_rotalar_404(kullanici_uret):
    analist = kullanici_uret()
    olay = olay_hazirla(analist)
    istemci = oturumlu_istemci(analist)
    token = sayfa_tokeni(istemci, f"/analist/olay/{olay}")
    for yol in ("kapatildi", "notlar", "yeniden-ac", "kapat/x"):
        assert istemci.post(f"/analist/olay/{olay}/{yol}", data={"csrf_token": token, "aciklama": "x"}).status_code == 404
    assert durum_ve_atanan(olay) == ("inceleniyor", analist) and gecmis(olay) == []
