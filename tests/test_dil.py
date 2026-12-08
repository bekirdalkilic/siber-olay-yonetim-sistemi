"""Dil seçici (Türkçe / İngilizce): POST /dil, oturumda kalıcılık, güvenli yönlendirme, çeviri tablosunun eksiksizliği.

Veritabanı gerekmez (sahte veri katmanı). "Eksik çeviri" testi İngilizce sayfaları gerçekten çizip Türkçe harf
(ç ğ ı ö ş ü İ) arar: sahte verideki kullanıcı verisi ASCII olduğu için bulunan her Türkçe harf çevrilmemiş sabit metindir.
"""
import ast
import re
from datetime import datetime, timezone
from pathlib import Path

import pytest

from src.api import dil as dil_modulu
from src.api.app import create_app
from src.api.dil import EN
from src.api.kullanici import PAROLA_MAX  # noqa: F401  (parola_hatasi sınırları ile aynı kaynak)
from scripts.kullanici_olustur import parola_hatasi

KOK = Path(__file__).resolve().parents[1]
DB = "postgresql://kullanici:cok-gizli-sifre@localhost/test"
PAROLALAR = {"yonetici1": "yonetici-parolasi-1", "analist1": "analist-parolasi-1"}
ZAMAN = datetime(2026, 11, 24, 10, 58, 18, tzinfo=timezone.utc)
TURKCE_HARF = re.compile("[çğıöşüÇĞİÖŞÜ]")


@pytest.fixture(autouse=True)
def bayrak(monkeypatch):
    monkeypatch.setenv("ANALYST_EVENTS_ENABLED", "true")


class Veri:
    durum = "inceleniyor"


@pytest.fixture
def veri(monkeypatch):
    v = Veri()
    kullanicilar = {1: {"id": 1, "kullanici_adi": "yonetici1", "yetki": 1},
                    2: {"id": 2, "kullanici_adi": "analist1", "yetki": 0}}

    def giris(url, ad, parola):
        for k in kullanicilar.values():
            if k["kullanici_adi"] == ad and PAROLALAR[ad] == parola:
                return dict(k)

    olay = {"id": 7, "olay_turu": "ssh_brute_force", "kaynak_ip": "198.51.100.7", "cihaz_adi": "fw-1",
            "durum": "inceleniyor", "atanan_kullanici": "analist1", "son_gorulme": ZAMAN, "tekrar_sayisi": 3,
            "oncelik": "yuksek", "oncelik_puani": 3}
    yon_olay = {"id": 7, "olay_turu": "port_scan", "kaynak_ip": "198.51.100.7", "hedef_ip": None, "cihaz_adi": "fw-1",
                "son_gorulme": ZAMAN, "tekrar_sayisi": 3, "durum": "atandi", "atanan_kullanici": None}

    def detay(url, analist_id, olay_id):
        return {"olay": {"id": 7, "olay_turu": "port_scan", "kaynak_ip": "198.51.100.7", "hedef_ip": "192.0.2.1",
                         "cihaz_adi": "fw-1", "durum": v.durum, "tekrar_sayisi": 3, "ilk_gorulme": ZAMAN,
                         "son_gorulme": ZAMAN, "olay_zamani": ZAMAN},
                "hareketler": [{"islem_turu": t, "aciklama": "x", "kullanici_adi": "analist1", "olusturulma": ZAMAN}
                               for t in ("incelemeye_baslandi", "not_eklendi", "kapatildi", "yeniden_atandi")]
                               + [{"islem_turu": "yeniden_acildi", "aciklama": "Kapatılmış olay yeni bir tespitle yeniden açıldı.",
                                   "kullanici_adi": None, "olusturulma": ZAMAN}],
                "hareketler_kisaltildi": True}

    monkeypatch.setattr("src.api.web.giris_isle", giris)
    monkeypatch.setattr("src.api.web.kullanici_getir", lambda url, k: dict(kullanicilar[k]) if k in kullanicilar else None)
    monkeypatch.setattr("src.api.web.son_olaylari_getir", lambda url: [yon_olay, dict(yon_olay, durum="kapatildi", atanan_kullanici="analist1")])
    monkeypatch.setattr("src.api.web.analistleri_listele", lambda url: [
        {"id": 2, "kullanici_adi": "analist1", "aktif_mi": True, "uzmanliklar": ["port_scan"], "acik_olay": 1},
        {"id": 3, "kullanici_adi": "pasif1", "aktif_mi": False, "uzmanliklar": [], "acik_olay": 0}])
    monkeypatch.setattr("src.api.web.yeniden_atanabilir_olaylari_getir", lambda url: [olay])
    monkeypatch.setattr("src.api.web.yeniden_atanabilir_olay_getir", lambda url, i: dict(olay))
    monkeypatch.setattr("src.api.web.uygun_analistleri_getir", lambda url, i: v.adaylar)
    monkeypatch.setattr("src.api.web.analistin_olaylarini_getir", lambda url, a: [
        {"id": 7, "olay_turu": "port_scan", "kaynak_ip": "198.51.100.7", "hedef_ip": None, "cihaz_adi": "fw-1",
         "durum": "atandi", "tekrar_sayisi": 3, "son_gorulme": ZAMAN}])
    monkeypatch.setattr("src.api.web.analistin_olay_detayini_getir", detay)
    v.adaylar = [{"id": 3, "kullanici_adi": "aday1", "acik_olay": 1}]
    return v


@pytest.fixture
def uygulama(veri):
    return create_app({"API_KEY": "k", "DATABASE_URL": DB, "SECRET_KEY": "x" * 40, "SESSION_COOKIE_SECURE": False})


def csrf_al(istemci):
    with istemci.session_transaction() as oturum:
        if "csrf_token" in oturum:
            return oturum["csrf_token"]
    govde = istemci.get("/giris").get_data(as_text=True)
    return re.search(r'name="csrf_token" value="([0-9a-f]{64})"', govde).group(1)


def giris(uygulama, ad, istemci=None):
    istemci = istemci or uygulama.test_client()
    yanit = istemci.post("/giris", data={"kullanici_adi": ad, "parola": PAROLALAR[ad], "csrf_token": csrf_al(istemci)})
    assert yanit.status_code == 302
    return istemci


def dil_sec(istemci, dil, donus="/giris", csrf="otomatik"):
    veri = {"dil": dil, "donus": donus}
    veri["csrf_token"] = csrf_al(istemci) if csrf == "otomatik" else csrf
    return istemci.post("/dil", data=veri)


def gorunen_metin(govde):
    """Etiketleri, script/style'ı ve yorumları atar; yalnızca kullanıcıya görünen metni bırakır."""
    govde = re.sub(r"<(script|style).*?</\1>", "", govde, flags=re.S)
    return re.sub(r"<[^>]+>", " ", govde)


# ---------- POST /dil ----------

def test_varsayilan_dil_turkce_html_lang_tr(uygulama):
    govde = uygulama.test_client().get("/giris").get_data(as_text=True)
    assert '<html lang="tr">' in govde and "Giriş yap" in govde


def test_giris_sayfasinda_secici_var_ve_dil_degisince_ingilizce(uygulama):
    istemci = uygulama.test_client()
    govde = istemci.get("/giris").get_data(as_text=True)
    assert 'action="/dil"' in govde and 'name="dil" value="en"' in govde and 'name="dil" value="tr"' in govde
    yanit = dil_sec(istemci, "en")
    assert yanit.status_code == 303 and yanit.headers["Location"] == "/giris"
    govde = istemci.get("/giris").get_data(as_text=True)
    assert '<html lang="en">' in govde and "Log in" in govde and "Username" in govde and "Giriş yap" not in govde
    dil_sec(istemci, "tr")
    assert "Giriş yap" in istemci.get("/giris").get_data(as_text=True)


def test_csrf_olmadan_dil_degismez(uygulama):
    istemci = uygulama.test_client()
    istemci.get("/giris")
    assert dil_sec(istemci, "en", csrf=None.__class__.__name__).status_code == 403   # geçersiz token metni
    assert dil_sec(istemci, "en", csrf="0" * 64).status_code == 403
    assert istemci.post("/dil", data={"dil": "en"}).status_code == 403
    assert "Giriş yap" in istemci.get("/giris").get_data(as_text=True)


@pytest.mark.parametrize("deger", ["", "de", "EN", "en ", "tr;en", None])
def test_gecersiz_dil_422_ve_dil_degismez(uygulama, deger):
    istemci = uygulama.test_client()
    veri = {"csrf_token": csrf_al(istemci), "donus": "/giris"}
    if deger is not None:
        veri["dil"] = deger
    assert istemci.post("/dil", data=veri).status_code == 422
    with istemci.session_transaction() as oturum:
        assert "dil" not in oturum


def test_dil_get_ile_degistirilemez(uygulama):
    assert uygulama.test_client().get("/dil?dil=en").status_code in (404, 405)


@pytest.mark.parametrize("donus", [
    "https://kotu.example/", "//kotu.example/", "/\\kotu.example", "/giris?x=1", "/giris#x", "javascript:alert(1)",
    "giris", "", "/olmayan/sayfa", "/cikis", "/dil", "/giris\r\nSet-Cookie: x=1", "/yonetici/olay/7/yeniden-ata/", None])
def test_donus_adresi_guvenli_degilse_giris_sayfasi(uygulama, donus):
    istemci = uygulama.test_client()
    veri = {"dil": "en", "csrf_token": csrf_al(istemci)}
    if donus is not None:
        veri["donus"] = donus
    yanit = istemci.post("/dil", data=veri)
    assert yanit.status_code == 303 and yanit.headers["Location"] == "/giris"


def test_donus_adresi_gecerli_sayfaysa_oraya_doner(uygulama):
    istemci = giris(uygulama, "yonetici1")
    for yol in ("/yonetici", "/yonetici/analistler", "/yonetici/yeniden-atama", "/yonetici/olay/7/yeniden-ata"):
        assert dil_sec(istemci, "en", donus=yol).headers["Location"] == yol


def test_dil_giris_ve_cikista_korunur(uygulama):
    istemci = uygulama.test_client()
    dil_sec(istemci, "en")
    giris(uygulama, "yonetici1", istemci)
    assert '<html lang="en">' in istemci.get("/yonetici").get_data(as_text=True)
    yanit = istemci.post("/cikis", data={"csrf_token": csrf_al(istemci)})
    assert yanit.status_code == 302
    assert '<html lang="en">' in istemci.get("/giris").get_data(as_text=True)


def test_dil_oturumlar_arasinda_karismaz(uygulama):
    a, b = uygulama.test_client(), uygulama.test_client()
    dil_sec(a, "en")
    assert '<html lang="en">' in a.get("/giris").get_data(as_text=True)
    assert '<html lang="tr">' in b.get("/giris").get_data(as_text=True)


def test_dil_cerezi_bozuksa_turkceye_doner(uygulama):
    istemci = uygulama.test_client()
    istemci.get("/giris")
    with istemci.session_transaction() as oturum:
        oturum["dil"] = "<script>"
    govde = istemci.get("/giris").get_data(as_text=True)
    assert '<html lang="tr">' in govde and "<script>" not in govde


# ---------- çeviri eksiksizliği ----------

SAYFALAR = [
    ("analist1", "/analist"), ("analist1", "/analist/olay/7"),
    ("yonetici1", "/yonetici"), ("yonetici1", "/yonetici/analistler"), ("yonetici1", "/yonetici/yeniden-atama"),
    ("yonetici1", "/yonetici/olay/7/yeniden-ata"),
]


@pytest.mark.parametrize("kullanici, adres", SAYFALAR)
@pytest.mark.parametrize("olay_durumu", ["atandi", "inceleniyor", "kapatildi", "beklemede"])
def test_ingilizce_sayfalarda_cevrilmemis_turkce_metin_kalmaz(uygulama, veri, kullanici, adres, olay_durumu):
    veri.durum = olay_durumu
    istemci = giris(uygulama, kullanici)
    dil_sec(istemci, "en", donus=adres)
    yanit = istemci.get(adres)
    assert yanit.status_code == 200
    govde = yanit.get_data(as_text=True)
    assert '<html lang="en">' in govde
    bulunan = TURKCE_HARF.findall(gorunen_metin(govde))
    assert not bulunan, re.findall(r".{30}[çğıöşüÇĞİÖŞÜ].{30}", gorunen_metin(govde))[:3]


def test_ingilizce_yonetici_paneli_bayraksiz_mod(uygulama, monkeypatch):
    istemci = giris(uygulama, "yonetici1")
    dil_sec(istemci, "en", donus="/yonetici")
    monkeypatch.delenv("ANALYST_EVENTS_ENABLED")
    govde = istemci.get("/yonetici").get_data(as_text=True)
    assert not TURKCE_HARF.findall(gorunen_metin(govde))


def test_ingilizce_analist_paneli_bayraksiz_mod(uygulama, monkeypatch):
    istemci = giris(uygulama, "analist1")
    dil_sec(istemci, "en", donus="/analist")
    monkeypatch.delenv("ANALYST_EVENTS_ENABLED")
    govde = istemci.get("/analist").get_data(as_text=True)
    assert "Analyst Panel" in govde and not TURKCE_HARF.findall(gorunen_metin(govde))


def test_ingilizce_hata_sayfalari_ve_bildirimler(uygulama, veri, monkeypatch):
    istemci = giris(uygulama, "yonetici1")
    dil_sec(istemci, "en", donus="/yonetici")
    # 403: CSRF hatası
    yanit = istemci.post("/yonetici/analistler/olustur", data={"kullanici_adi": "x"})
    govde = yanit.get_data(as_text=True)
    assert yanit.status_code == 403 and "Security check failed" in govde and not TURKCE_HARF.findall(gorunen_metin(govde))
    # 404: olmayan olay (yeniden atama formu)
    monkeypatch.setattr("src.api.web.yeniden_atanabilir_olay_getir",
                        lambda u, i: (_ for _ in ()).throw(__import__("src.api.analist_yonetimi", fromlist=["x"]).AnalistIslemHatasi("olay_kapali", "Kapatılmış olay yeniden atanamaz.")))
    yanit = istemci.get("/yonetici/olay/7/yeniden-ata")
    govde = yanit.get_data(as_text=True)
    assert yanit.status_code == 409 and "A closed incident cannot be reassigned." in govde
    assert not TURKCE_HARF.findall(gorunen_metin(govde))
    # Başarı bildirimi
    monkeypatch.setattr("src.api.web.olayi_yeniden_ata", lambda *a: None)
    istemci.post("/yonetici/olay/7/yeniden-ata", data={"csrf_token": csrf_al(istemci), "analist_id": "3"})
    govde = istemci.get("/yonetici/yeniden-atama").get_data(as_text=True)
    assert "Incident reassigned." in govde and not TURKCE_HARF.findall(gorunen_metin(govde))


def test_hata_sayfalarinda_dil_secici_yok(uygulama):
    govde = uygulama.test_client().post("/giris", data={}).get_data(as_text=True)    # 403 (CSRF yok)
    assert 'action="/dil"' not in govde


def test_ingilizce_giris_hatasi(uygulama):
    istemci = uygulama.test_client()
    dil_sec(istemci, "en")
    yanit = istemci.post("/giris", data={"kullanici_adi": "yonetici1", "parola": "yanlis-parola-x",
                                         "csrf_token": csrf_al(istemci)})
    assert yanit.status_code == 401 and "Incorrect username or password" in yanit.get_data(as_text=True)


# ---------- tablo ile kaynak senkronu ----------

def _sablon_metinleri():
    kullanilan = set()
    for yol in (KOK / "src/api/templates").glob("*.html"):
        kaynak = yol.read_text(encoding="utf-8")
        kullanilan.update(re.findall(r't\("([^"]+)"\)', kaynak))
        kullanilan.update(re.findall(r"t\('([^']+)'\)", kaynak))
        # sözlük değerleri (durum/öncelik/işlem etiketleri) cevir(...) ile çevrilir
        for blok in re.findall(r"\{% set \w+_etiketleri = \{(.*?)\} %\}", kaynak, re.S):
            kullanilan.update(re.findall(r'"[^"]+": "([^"]+)"', blok))
    return kullanilan


def test_sablonlardaki_her_t_metni_ingilizce_tabloda_var():
    eksik = sorted(m for m in _sablon_metinleri() if m not in EN)
    assert not eksik, eksik


def _py_mesajlari():
    """Kullanıcıya gösterilen sabit Türkçe sunucu mesajları (ast ile; docstring, SQL, log ve yorum hariç)."""
    mesajlar = set()
    for yol in ("src/api/web.py", "src/api/analist_yonetimi.py", "src/api/inceleme.py"):
        agac = ast.parse((KOK / yol).read_text(encoding="utf-8"))
        docstringler = {id(n.body[0].value) for n in ast.walk(agac)
                        if isinstance(n, (ast.Module, ast.FunctionDef, ast.ClassDef))
                        and n.body and isinstance(n.body[0], ast.Expr) and isinstance(n.body[0].value, ast.Constant)}
        for dugum in ast.walk(agac):
            if isinstance(dugum, ast.Call):
                ad = getattr(dugum.func, "id", getattr(dugum.func, "attr", ""))
                if ad in ("hata_sayfasi", "OlayIslemHatasi", "AnalistIslemHatasi", "_hata_gecersiz_aciklama", "flash"):
                    for arg in dugum.args:
                        if isinstance(arg, ast.Constant) and isinstance(arg.value, str) and id(arg) not in docstringler:
                            if TURKCE_HARF.search(arg.value) or arg.value.endswith("."):
                                mesajlar.add(arg.value)
    return mesajlar


def test_sunucu_mesajlarinin_hepsi_ingilizce_tabloda_var():
    mesajlar = _py_mesajli = _py_mesajlari()
    assert len(mesajlar) > 20
    # İstisnalar: kod adı (ilk argüman) olan "gecersiz_aciklama" gibi değerler zaten Türkçe harf/nokta içermez.
    eksik = sorted(m for m in mesajlar if m not in EN)
    assert not eksik, eksik


def test_parola_hatasi_mesajlari_ingilizce_tabloda_var():
    for parola, ad in (("kisa", "x"), ("x" * 300, "x"), ("a\x00" + "b" * 12, "x"), ("ayni.analist", "ayni.analist")):
        mesaj = parola_hatasi(parola, ad)
        assert mesaj in EN, mesaj


def _kaynak_sabitleri():
    """Sunucu kaynaklarındaki TÜM metin sabitleri (hata başlıkları, koşullu bildirimler dahil)."""
    sabitler = set()
    for yol in ("src/api/web.py", "src/api/analist_yonetimi.py", "src/api/inceleme.py", "src/api/db.py", "scripts/kullanici_olustur.py"):
        for dugum in ast.walk(ast.parse((KOK / yol).read_text(encoding="utf-8"))):
            if isinstance(dugum, ast.Constant) and isinstance(dugum.value, str):
                sabitler.add(dugum.value)
    return sabitler


def _dinamik_mesajlar():
    """f-string ile kurulan (ast'ta sabit görünmeyen) sunucu mesajlarının GERÇEK çıktısı."""
    from src.api.analist_yonetimi import AZAMI_ACIK_OLAY, AnalistIslemHatasi, yeniden_atama_uygula
    from src.api.inceleme import ACIKLAMA_AZAMI, OlayIslemHatasi, aciklama_temizle

    class Imlec:  # yalnızca analist_dolu yolunu çalıştırır
        def __init__(self):
            self.sonuclar = [None, (1, True), ("ssh_brute_force", "atandi", 5, "eski"), ("yeni", True), (1,), (AZAMI_ACIK_OLAY,)]
            self.son = None

        def execute(self, *a):
            self.son = self.sonuclar.pop(0) if self.sonuclar else None

        def fetchone(self):
            return self.son

    mesajlar = set()
    with pytest.raises(AnalistIslemHatasi) as hata:
        yeniden_atama_uygula(Imlec(), 1, 1, 9)
    assert hata.value.kod == "analist_dolu"
    mesajlar.add(hata.value.mesaj)
    with pytest.raises(OlayIslemHatasi) as hata:
        aciklama_temizle("x" * (ACIKLAMA_AZAMI + 1), True)
    mesajlar.add(hata.value.mesaj)
    for parola, ad in (("kisa", "x"), ("x" * 300, "x"), ("a\x00" + "b" * 12, "x"), ("ayni.analist", "ayni.analist")):
        mesajlar.add(parola_hatasi(parola, ad))
    return mesajlar


def test_dinamik_mesajlar_ingilizce_tabloda_var():
    dinamik = _dinamik_mesajlar()
    assert len(dinamik) >= 6
    assert not [m for m in dinamik if m not in EN], [m for m in dinamik if m not in EN]


def test_ingilizce_tabloda_kullanilmayan_anahtar_yok():
    """Ölü çeviri kalmasın: her anahtar bir şablonda ya da bir sunucu mesajında geçmeli."""
    kullanilan = _sablon_metinleri() | _kaynak_sabitleri() | _dinamik_mesajlar()
    kullanilmayan = sorted(a for a in EN if a not in kullanilan)
    assert not kullanilmayan, kullanilmayan


def test_ingilizce_degerler_dolu_ve_turkce_harf_icermez():
    for tr, en in EN.items():
        assert en.strip() and not TURKCE_HARF.search(en), (tr, en)


def test_cevir_bilinmeyen_metni_ve_kullanici_verisini_degistirmez(uygulama):
    with uygulama.test_request_context():
        from flask import session
        session["dil"] = "en"
        assert dil_modulu.cevir("Bu sözlükte yok") == "Bu sözlükte yok"
        assert dil_modulu.cevir("<b>x</b>") == "<b>x</b>"
        assert dil_modulu.cevir(5) == 5
        assert dil_modulu.cevir("Beklemede") == "Pending"
        session["dil"] = "tr"
        assert dil_modulu.cevir("Beklemede") == "Beklemede"


def test_kullanici_verisi_ingilizcede_de_cevrilmez(uygulama, veri, monkeypatch):
    """Kullanıcı adı "Beklemede" gibi bir çeviri anahtarıysa bile veri olarak aynen kalır."""
    monkeypatch.setattr("src.api.web.analistleri_listele", lambda url: [
        {"id": 2, "kullanici_adi": "Beklemede", "aktif_mi": True, "uzmanliklar": [], "acik_olay": 0}])
    istemci = giris(uygulama, "yonetici1")
    dil_sec(istemci, "en", donus="/yonetici/analistler")
    govde = istemci.get("/yonetici/analistler").get_data(as_text=True)
    assert "<td>Beklemede</td>" in govde


def test_yonetim_hata_basliklari_ingilizce_tabloda_var():
    from src.api.web import YONETIM_HATA_DURUMLARI
    assert not [b for b, _ in YONETIM_HATA_DURUMLARI.values() if b not in EN]
