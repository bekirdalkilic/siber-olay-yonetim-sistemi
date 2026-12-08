"""Yönetici web sayfaları: Analist Yönetimi ve Olay Yeniden Atama (veritabanı gerekmez).

İş mantığı (src/api/analist_yonetimi.py) sahte işlevlerle değişir; burada yalnızca web katmanı sınanır:
bayrak, oturum/rol, CSRF, form ayrıştırma, hata kodu -> HTTP durumu, yönlendirme, XSS kaçışı, sır sızıntısı.
Gerçek kurallar ve SQL test_analist_yonetimi.py'dedir.
"""
import re
from datetime import datetime, timezone

import psycopg
import pytest

from src.api.analist_yonetimi import AnalistIslemHatasi
from src.api.app import create_app

DB_ADRESI = "postgresql://kullanici:cok-gizli-sifre@localhost/test"
PAROLALAR = {"yonetici1": "yonetici-parolasi-1", "analist1": "analist-parolasi-1"}
ZAMAN = datetime(2026, 11, 24, 10, 58, 18, tzinfo=timezone.utc)
SCRIPT = "<script>alert(1)</script>"
SCRIPT_KACIS = "&lt;script&gt;alert(1)&lt;/script&gt;"


@pytest.fixture(autouse=True)
def bayrak_acik(monkeypatch):
    monkeypatch.setenv("ANALYST_EVENTS_ENABLED", "true")


class Sistem:
    def __init__(self):
        self.kullanicilar = {
            1: {"id": 1, "kullanici_adi": "yonetici1", "yetki": 1},
            2: {"id": 2, "kullanici_adi": "analist1", "yetki": 0},
        }
        self.cagrilar = []        # [(ad, argumanlar)]
        self.hata = {}            # işlev adı -> fırlatılacak istisna
        self.analistler = [
            {"id": 2, "kullanici_adi": "analist1", "aktif_mi": True, "uzmanliklar": ["port_scan"], "acik_olay": 2},
            {"id": 3, "kullanici_adi": "pasif1", "aktif_mi": False, "uzmanliklar": [], "acik_olay": 0},
        ]
        self.olaylar = [{"id": 7, "olay_turu": "ssh_brute_force", "kaynak_ip": "198.51.100.7", "cihaz_adi": "fw-1",
                         "durum": "inceleniyor", "atanan_kullanici": "analist1", "son_gorulme": ZAMAN,
                         "oncelik": "yuksek", "oncelik_puani": 3, "tekrar_sayisi": 12}]
        self.adaylar = [{"id": 3, "kullanici_adi": "aday1", "acik_olay": 1}]

    def kaydet(self, ad, *argumanlar):
        self.cagrilar.append((ad, argumanlar))
        if ad in self.hata:
            raise self.hata[ad]

    def yazan_cagrilar(self):
        return [c for c in self.cagrilar if c[0] in ("olustur", "aktiflik", "uzmanlik", "yeniden_ata")]


@pytest.fixture
def sistem(monkeypatch):
    s = Sistem()

    def sahte_giris(url, ad, parola):
        for k in s.kullanicilar.values():
            if k["kullanici_adi"] == ad and PAROLALAR.get(ad) == parola:
                return dict(k)
        return None

    monkeypatch.setattr("src.api.web.giris_isle", sahte_giris)
    monkeypatch.setattr("src.api.web.kullanici_getir",
                        lambda url, kimlik: dict(s.kullanicilar[kimlik]) if kimlik in s.kullanicilar else None)
    monkeypatch.setattr("src.api.web.son_olaylari_getir", lambda url: [])
    monkeypatch.setattr("src.api.web.analistleri_listele", lambda url: (s.kaydet("liste", url), list(s.analistler))[1])
    monkeypatch.setattr("src.api.web.analist_olustur",
                        lambda url, *a: s.kaydet("olustur", url, *a))
    monkeypatch.setattr("src.api.web.analist_aktifligini_degistir",
                        lambda url, *a: s.kaydet("aktiflik", url, *a))
    monkeypatch.setattr("src.api.web.analist_uzmanliklarini_guncelle",
                        lambda url, *a: s.kaydet("uzmanlik", url, *a))
    monkeypatch.setattr("src.api.web.yeniden_atanabilir_olaylari_getir",
                        lambda url: (s.kaydet("olaylar", url), list(s.olaylar))[1])
    monkeypatch.setattr("src.api.web.yeniden_atanabilir_olay_getir",
                        lambda url, olay_id: (s.kaydet("olay", url, olay_id), dict(s.olaylar[0]))[1])
    monkeypatch.setattr("src.api.web.uygun_analistleri_getir",
                        lambda url, olay_id: (s.kaydet("adaylar", url, olay_id), list(s.adaylar))[1])
    monkeypatch.setattr("src.api.web.olayi_yeniden_ata",
                        lambda url, *a: s.kaydet("yeniden_ata", url, *a))
    return s


@pytest.fixture
def uygulama(sistem):
    return create_app({"API_KEY": "k", "DATABASE_URL": DB_ADRESI, "SECRET_KEY": "x" * 40,
                       "SESSION_COOKIE_SECURE": False})


def csrf_al(istemci):
    govde = istemci.get("/giris").get_data(as_text=True)
    return re.search(r'name="csrf_token" value="([0-9a-f]{64})"', govde).group(1)


def giris(uygulama, kullanici_adi):
    istemci = uygulama.test_client()
    yanit = istemci.post("/giris", data={"kullanici_adi": kullanici_adi, "parola": PAROLALAR[kullanici_adi],
                                         "csrf_token": csrf_al(istemci)})
    assert yanit.status_code == 302
    return istemci


@pytest.fixture
def yonetici(uygulama):
    return giris(uygulama, "yonetici1")


def csrf(istemci):
    """Oturumdaki geçerli CSRF token'ı (giriş sonrası yönetici sayfasından)."""
    with istemci.session_transaction() as oturum:
        return oturum["csrf_token"]


YAZAN_ROTALAR = [
    ("/yonetici/analistler/olustur", {"kullanici_adi": "yeni.analist", "parola": "uzun-bir-parola-1"}),
    ("/yonetici/analistler/2/aktiflik", {"aktif": "0"}),
    ("/yonetici/analistler/2/uzmanlik", {"uzmanlik": "port_scan"}),
    ("/yonetici/olay/7/yeniden-ata", {"analist_id": "3"}),
]
OKUYAN_ROTALAR = ["/yonetici/analistler", "/yonetici/yeniden-atama", "/yonetici/olay/7/yeniden-ata"]
TUM_ROTALAR = [("get", r, None) for r in OKUYAN_ROTALAR] + [("post", r, v) for r, v in YAZAN_ROTALAR]


# ---------- erişim: bayrak, oturum, rol, CSRF ----------

@pytest.mark.parametrize("yontem, adres, veri", TUM_ROTALAR)
def test_bayrak_kapaliyken_rota_yokmus_gibi_404_ve_veritabanina_gidilmez(uygulama, sistem, monkeypatch, yontem, adres, veri):
    istemci = giris(uygulama, "yonetici1")
    monkeypatch.delenv("ANALYST_EVENTS_ENABLED")
    sistem.cagrilar.clear()
    yanit = getattr(istemci, yontem)(adres, data=veri and {**veri, "csrf_token": csrf(istemci)})
    assert yanit.status_code == 404 and sistem.cagrilar == []


@pytest.mark.parametrize("yontem, adres, veri", TUM_ROTALAR)
def test_girissiz_istek_giris_sayfasina_yonlenir(uygulama, sistem, yontem, adres, veri):
    yanit = getattr(uygulama.test_client(), yontem)(adres, data=veri)
    assert yanit.status_code == 302 and yanit.headers["Location"].endswith("/giris")
    assert sistem.cagrilar == []


@pytest.mark.parametrize("yontem, adres, veri", TUM_ROTALAR)
def test_analist_yonetici_sayfalarini_goremez_ve_islem_yapamaz(uygulama, sistem, yontem, adres, veri):
    istemci = giris(uygulama, "analist1")
    yanit = getattr(istemci, yontem)(adres, data=veri and {**veri, "csrf_token": csrf(istemci)})
    assert yanit.status_code == 302 and yanit.headers["Location"].endswith("/analist")
    assert sistem.cagrilar == []


@pytest.mark.parametrize("adres, veri", YAZAN_ROTALAR)
def test_csrf_olmadan_ya_da_yanlisken_islem_yapilmaz(yonetici, sistem, adres, veri):
    assert yonetici.post(adres, data=veri).status_code == 403
    assert yonetici.post(adres, data={**veri, "csrf_token": "0" * 64}).status_code == 403
    assert sistem.yazan_cagrilar() == []


@pytest.mark.parametrize("adres, veri", YAZAN_ROTALAR)
def test_yazan_rotalar_get_ile_calismaz(yonetici, sistem, adres, veri):
    yanit = yonetici.get(adres)      # ya rota yok (404/405) ya da yalnızca formu gösterir; hiçbir yazma olmaz
    assert yanit.status_code in (200, 404, 405) and yanit.status_code != 303
    assert sistem.yazan_cagrilar() == []


# ---------- Analist Yönetimi sayfası ----------

def test_sayfa_analistleri_gosterir_ve_formlari_csrf_ile_korur(yonetici, sistem):
    yanit = yonetici.get("/yonetici/analistler")
    govde = yanit.get_data(as_text=True)
    assert yanit.status_code == 200 and yanit.headers["Cache-Control"] == "no-store"
    assert "analist1" in govde and "pasif1" in govde and "Aktif" in govde and "Pasif" in govde
    assert 'name="parola"' in govde and 'type="password"' in govde and 'autocomplete="new-password"' in govde
    for tur in ("port_scan", "ssh_brute_force"):
        assert f'value="{tur}"' in govde
    # Her POST formunda CSRF alanı var.
    assert govde.count('method="post"') == govde.count('name="csrf_token"') >= 4
    assert 'action="/yonetici/analistler/2/aktiflik"' in govde and 'action="/yonetici/analistler/3/aktiflik"' in govde
    assert "Pasifleştir" in govde and "Aktifleştir" in govde


def test_sayfa_kullanici_adini_kacirir(yonetici, sistem):
    sistem.analistler[0]["kullanici_adi"] = SCRIPT
    govde = yonetici.get("/yonetici/analistler").get_data(as_text=True)
    assert SCRIPT not in govde and SCRIPT_KACIS in govde


def test_sayfa_parola_ozeti_ya_da_sir_icermez(yonetici, sistem):
    govde = yonetici.get("/yonetici/analistler").get_data(as_text=True)
    assert "argon2" not in govde and "cok-gizli-sifre" not in govde


def test_sayfa_veritabani_hatasinda_503_ve_sir_sizmaz(yonetici, sistem):
    sistem.hata["liste"] = psycopg.OperationalError(f"baglanti {DB_ADRESI}")
    yanit = yonetici.get("/yonetici/analistler")
    assert yanit.status_code == 503 and "cok-gizli-sifre" not in yanit.get_data(as_text=True)


def test_yonetici_panelinde_baglantilar_yalniz_bayrak_aciksa_gorunur(yonetici, sistem, monkeypatch):
    govde = yonetici.get("/yonetici").get_data(as_text=True)
    assert 'href="/yonetici/analistler"' in govde and 'href="/yonetici/yeniden-atama"' in govde
    monkeypatch.delenv("ANALYST_EVENTS_ENABLED")
    assert "/yonetici/analistler" not in yonetici.get("/yonetici").get_data(as_text=True)


# ---------- oluşturma ----------

def test_olustur_basarili_forma_gore_cagirir_ve_yonlendirir(yonetici, sistem):
    yanit = yonetici.post("/yonetici/analistler/olustur", data={
        "csrf_token": csrf(yonetici), "kullanici_adi": "  yeni.analist ", "parola": "uzun-bir-parola-1",
        "aktif": "1", "uzmanlik": ["port_scan", "ssh_brute_force"]})
    assert yanit.status_code == 303 and yanit.headers["Location"].endswith("/yonetici/analistler")
    assert sistem.yazan_cagrilar() == [("olustur", (DB_ADRESI, "yeni.analist", "uzun-bir-parola-1", True,
                                                    ["port_scan", "ssh_brute_force"]))]
    assert "Analist oluşturuldu." in yonetici.get("/yonetici/analistler").get_data(as_text=True)


def test_olustur_aktif_isaretli_degilse_pasif_uzmanliksiz(yonetici, sistem):
    yonetici.post("/yonetici/analistler/olustur", data={
        "csrf_token": csrf(yonetici), "kullanici_adi": "a.b.c", "parola": "uzun-bir-parola-1"})
    assert sistem.yazan_cagrilar()[0][1][3:] == (False, [])


def test_olustur_yetki_alani_gormezden_gelinir(yonetici, sistem):
    yonetici.post("/yonetici/analistler/olustur", data={
        "csrf_token": csrf(yonetici), "kullanici_adi": "a.b.c", "parola": "uzun-bir-parola-1", "yetki": "1"})
    assert len(sistem.yazan_cagrilar()[0][1]) == 5     # (url, ad, parola, aktif, uzmanlik): yetki parametresi yok


@pytest.mark.parametrize("kod, durum", [
    ("gecersiz_kullanici_adi", 422), ("gecersiz_parola", 422), ("gecersiz_uzmanlik", 422), ("kullanici_adi_var", 409)])
def test_olustur_hata_kodlari_http_durumuna_cevrilir_parola_yansitilmaz(yonetici, sistem, kod, durum):
    sistem.hata["olustur"] = AnalistIslemHatasi(kod, "Sabit mesaj.")
    yanit = yonetici.post("/yonetici/analistler/olustur", data={
        "csrf_token": csrf(yonetici), "kullanici_adi": "a.b.c", "parola": "uzun-bir-parola-1"})
    assert yanit.status_code == durum
    govde = yanit.get_data(as_text=True)
    assert "Sabit mesaj." in govde and "uzun-bir-parola-1" not in govde


def test_olustur_veritabani_hatasi_503_sir_sizmaz(yonetici, sistem):
    sistem.hata["olustur"] = psycopg.OperationalError(f"baglanti {DB_ADRESI}")
    yanit = yonetici.post("/yonetici/analistler/olustur", data={
        "csrf_token": csrf(yonetici), "kullanici_adi": "a.b.c", "parola": "uzun-bir-parola-1"})
    govde = yanit.get_data(as_text=True)
    assert yanit.status_code == 503 and "cok-gizli-sifre" not in govde and "uzun-bir-parola-1" not in govde


def test_yetki_hatasi_004_uygulanmamis_mesajini_verir(yonetici, sistem):
    sistem.hata["olustur"] = psycopg.errors.InsufficientPrivilege("permission denied for table kullanicilar")
    yanit = yonetici.post("/yonetici/analistler/olustur", data={
        "csrf_token": csrf(yonetici), "kullanici_adi": "a.b.c", "parola": "uzun-bir-parola-1"})
    govde = yanit.get_data(as_text=True)
    assert yanit.status_code == 503 and "004_analist_yonetimi.sql" in govde and "permission denied" not in govde


def test_bilinmeyen_hata_kodu_sessizce_gecmez(yonetici, sistem):
    sistem.hata["olustur"] = AnalistIslemHatasi("yeni_bilinmeyen_kod", "x")
    yonetici.application.config["PROPAGATE_EXCEPTIONS"] = False
    yanit = yonetici.post("/yonetici/analistler/olustur", data={
        "csrf_token": csrf(yonetici), "kullanici_adi": "a.b.c", "parola": "uzun-bir-parola-1"})
    assert yanit.status_code == 500


# ---------- aktif / pasif ve uzmanlık ----------

@pytest.mark.parametrize("deger, beklenen", [("1", True), ("0", False)])
def test_aktiflik_degeri_bool_olarak_iletilir(yonetici, sistem, deger, beklenen):
    yanit = yonetici.post("/yonetici/analistler/2/aktiflik", data={"csrf_token": csrf(yonetici), "aktif": deger})
    assert yanit.status_code == 303
    assert sistem.yazan_cagrilar() == [("aktiflik", (DB_ADRESI, 2, beklenen, 1))]


@pytest.mark.parametrize("deger", [None, "", "2", "true", "-1", "0 "])
def test_aktiflik_gecersiz_deger_422(yonetici, sistem, deger):
    veri = {"csrf_token": csrf(yonetici)}
    if deger is not None:
        veri["aktif"] = deger
    assert yonetici.post("/yonetici/analistler/2/aktiflik", data=veri).status_code == 422
    assert sistem.yazan_cagrilar() == []


def test_aktiflik_olmayan_analist_404(yonetici, sistem):
    sistem.hata["aktiflik"] = AnalistIslemHatasi("analist_bulunamadi", "Analist bulunamadı.")
    assert yonetici.post("/yonetici/analistler/99/aktiflik",
                         data={"csrf_token": csrf(yonetici), "aktif": "0"}).status_code == 404


def test_uzmanlik_formdaki_listeyi_iletir_bos_liste_de_gecerli(yonetici, sistem):
    yonetici.post("/yonetici/analistler/2/uzmanlik", data={"csrf_token": csrf(yonetici),
                                                           "uzmanlik": ["ssh_brute_force", "port_scan"]})
    yonetici.post("/yonetici/analistler/2/uzmanlik", data={"csrf_token": csrf(yonetici)})
    assert sistem.yazan_cagrilar() == [("uzmanlik", (DB_ADRESI, 2, ["ssh_brute_force", "port_scan"])),
                                       ("uzmanlik", (DB_ADRESI, 2, []))]


def test_uzmanlik_gecersiz_tur_422(yonetici, sistem):
    sistem.hata["uzmanlik"] = AnalistIslemHatasi("gecersiz_uzmanlik", "Geçersiz uzmanlık seçimi.")
    assert yonetici.post("/yonetici/analistler/2/uzmanlik",
                         data={"csrf_token": csrf(yonetici), "uzmanlik": "xx"}).status_code == 422


# ---------- yeniden atama ----------

def test_liste_sayfasi_olaylari_ve_baglantilari_gosterir(yonetici, sistem):
    govde = yonetici.get("/yonetici/yeniden-atama").get_data(as_text=True)
    assert 'href="/yonetici/olay/7/yeniden-ata"' in govde and "analist1" in govde and "İnceleniyor" in govde
    assert "Öncelik" in govde and "text-bg-warning" in govde and "Yüksek" in govde


def test_liste_sayfasi_bos(yonetici, sistem):
    sistem.olaylar = []
    assert "Yeniden atanabilecek açık olay yok." in yonetici.get("/yonetici/yeniden-atama").get_data(as_text=True)


def test_form_uygun_adaylari_listeler_ve_xss_kacar(yonetici, sistem):
    sistem.adaylar = [{"id": 3, "kullanici_adi": SCRIPT, "acik_olay": 1}]
    govde = yonetici.get("/yonetici/olay/7/yeniden-ata").get_data(as_text=True)
    assert 'action="/yonetici/olay/7/yeniden-ata"' in govde and 'name="analist_id"' in govde
    assert SCRIPT not in govde and SCRIPT_KACIS in govde and 'value="3"' in govde


def test_form_uygun_analist_yoksa_uyari_ve_form_yok(yonetici, sistem):
    sistem.adaylar = []
    govde = yonetici.get("/yonetici/olay/7/yeniden-ata").get_data(as_text=True)
    assert "uygun analist yok" in govde and 'name="analist_id"' not in govde


@pytest.mark.parametrize("kod, durum", [("olay_kapali", 409), ("olay_atanmamis", 409), ("olay_bulunamadi", 404)])
def test_form_uygun_olmayan_olay(yonetici, sistem, kod, durum):
    sistem.hata["olay"] = AnalistIslemHatasi(kod, "Sabit mesaj.")
    assert yonetici.get("/yonetici/olay/7/yeniden-ata").status_code == durum


def test_yeniden_ata_basarili_yoneticiyi_oturumdan_alir_formdan_degil(yonetici, sistem):
    yanit = yonetici.post("/yonetici/olay/7/yeniden-ata", data={
        "csrf_token": csrf(yonetici), "analist_id": "3", "yonetici_id": "999", "kullanici_id": "999"})
    assert yanit.status_code == 303 and yanit.headers["Location"].endswith("/yonetici/yeniden-atama")
    assert sistem.yazan_cagrilar() == [("yeniden_ata", (DB_ADRESI, 7, 1, 3))]   # 1 = oturumdaki yönetici
    assert "Olay yeniden atandı." in yonetici.get("/yonetici/yeniden-atama").get_data(as_text=True)


@pytest.mark.parametrize("deger", [None, "", "abc", "-3", "3.5", "3 ", "１２", "9" * 40, "3; DROP TABLE x"])
def test_yeniden_ata_gecersiz_analist_id_422(yonetici, sistem, deger):
    veri = {"csrf_token": csrf(yonetici)}
    if deger is not None:
        veri["analist_id"] = deger
    assert yonetici.post("/yonetici/olay/7/yeniden-ata", data=veri).status_code == 422
    assert sistem.yazan_cagrilar() == []


@pytest.mark.parametrize("kod, durum", [
    ("olay_kapali", 409), ("olay_atanmamis", 409), ("analist_uygun_degil", 409), ("ayni_analist", 409),
    ("uzman_degil", 409), ("analist_dolu", 409), ("olay_bulunamadi", 404), ("yetkisiz", 403)])
def test_yeniden_ata_hata_kodlari(yonetici, sistem, kod, durum):
    sistem.hata["yeniden_ata"] = AnalistIslemHatasi(kod, "Sabit mesaj.")
    yanit = yonetici.post("/yonetici/olay/7/yeniden-ata", data={"csrf_token": csrf(yonetici), "analist_id": "3"})
    assert yanit.status_code == durum and "Sabit mesaj." in yanit.get_data(as_text=True)


def test_yeniden_ata_veritabani_hatasi_503(yonetici, sistem):
    sistem.hata["yeniden_ata"] = psycopg.OperationalError(f"baglanti {DB_ADRESI}")
    yanit = yonetici.post("/yonetici/olay/7/yeniden-ata", data={"csrf_token": csrf(yonetici), "analist_id": "3"})
    assert yanit.status_code == 503 and "cok-gizli-sifre" not in yanit.get_data(as_text=True)


def test_yeniden_ata_check_hatasi_004_mesaji(yonetici, sistem):
    sistem.hata["yeniden_ata"] = psycopg.errors.CheckViolation("violates check constraint")
    yanit = yonetici.post("/yonetici/olay/7/yeniden-ata", data={"csrf_token": csrf(yonetici), "analist_id": "3"})
    assert yanit.status_code == 503 and "004_analist_yonetimi.sql" in yanit.get_data(as_text=True)


def test_olay_detay_sayfasinda_yeniden_atandi_etiketi_var():
    sablon = open("src/api/templates/olay_detay.html", encoding="utf-8").read()
    assert '"yeniden_atandi": "Yeniden atandı"' in sablon


def test_guvenlik_basliklari_yeni_sayfalarda_da_var(yonetici, sistem):
    for adres in OKUYAN_ROTALAR:
        basliklar = yonetici.get(adres).headers
        assert basliklar["X-Frame-Options"] == "DENY" and "default-src 'self'" in basliklar["Content-Security-Policy"]
