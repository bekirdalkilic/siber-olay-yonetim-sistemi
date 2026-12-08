"""Web arayüzü: giriş/çıkış, dil, yönetici ve analist sayfaları (Flask Blueprint).

Akış: /giris -> CSRF kontrolü -> giris_isle -> oturum -> /yonetici (yetki=1) ya da /analist (yetki=0).
Olay ve yönetim sayfaları ANALYST_EVENTS_ENABLED bayrağı açıkken çalışır; kapalıyken 404 verir.
İş mantığı (kurallar, SQL, transaction) inceleme.py ve analist_yonetimi.py'dedir; burada yalnızca yetki, CSRF,
yönlendirme ve hata kodunun HTTP durumuna çevrilmesi yapılır.
"""
import hmac
import secrets
from datetime import timedelta, timezone

import psycopg
from flask import Blueprint, current_app, flash, redirect, render_template, request, session, url_for

from src.api.db import (
    OLAY_GECMISI_LIMITI,
    analist_olaylari_acik_mi,
    analistin_olay_detayini_getir,
    analistin_olaylarini_getir,
    son_olaylari_getir,
)
from src.api.analist_yonetimi import (
    UZMANLIKLAR,
    AnalistIslemHatasi,
    analist_aktifligini_degistir,
    analist_olustur,
    analist_uzmanliklarini_guncelle,
    analistleri_listele,
    olayi_yeniden_ata,
    uygun_analistleri_getir,
    yeniden_atanabilir_olay_getir,
    yeniden_atanabilir_olaylari_getir,
)
from src.api.inceleme import ACIKLAMA_AZAMI, OlayIslemHatasi, incelemeye_basla, not_ekle, olayi_kapat
from src.api.dil import DILLER, aktif_dil, cevir
from src.api.kullanici import giris_isle, kullanici_getir

web = Blueprint("web", __name__)

ANALIST = 0
YONETICI = 1

# Her başarısızlıkta AYNI mesaj: farklı mesajlar hangi kullanıcı adlarının var olduğunu sızdırırdı.
GENEL_GIRIS_HATASI = "Kullanıcı adı veya parola hatalı ya da hesap geçici olarak kilitli."


# ---------- CSRF ----------
# CSRF: başka bir sitenin açık oturumunuzla form göndermesi. Önlem: her formda oturuma özel gizli token vardır.

def csrf_token():
    """Oturumdaki CSRF token'ı (yoksa üretir)."""
    if "csrf_token" not in session:
        session["csrf_token"] = secrets.token_hex(32)
    return session["csrf_token"]


def csrf_gecerli_mi():
    """Formdaki csrf_token oturumdakiyle aynı mı? (sabit sürede karşılaştırır)"""
    beklenen = session.get("csrf_token", "")
    gelen = request.form.get("csrf_token", "")
    if not beklenen:
        return False
    return hmac.compare_digest(gelen.encode("utf-8"), beklenen.encode("utf-8"))


@web.app_context_processor
def sablon_degiskenleri():
    # t ve cevir aynı işlevdir: düz metin (str) döner, Jinja'nın otomatik kaçışından geçer (kaçışı kapatan yapı yok).
    return {"csrf_token": csrf_token, "t": cevir, "cevir": cevir, "dil": aktif_dil()}


# Zamanlar veritabanında saat dilimli tutulur, panelde UTC+03:00 gösterilir.
GOSTERIM_SAAT_DILIMI = timezone(timedelta(hours=3))


@web.app_template_filter("zaman")
def zaman_yaz(zaman):
    """Zamanı "2026-11-24 13:58:18" biçiminde (UTC+03:00) yazar."""
    return zaman.astimezone(GOSTERIM_SAAT_DILIMI).strftime("%Y-%m-%d %H:%M:%S")


# ---------- yardımcılar ----------

def rol_sayfasi(yetki):
    """Yönetici -> /yonetici, analist -> /analist (sabit adres, açık yönlendirme yok)."""
    return url_for("web.yonetici") if yetki == YONETICI else url_for("web.analist")


def hata_sayfasi(baslik, mesaj, geri_url, durum):
    """hata.html sayfasını verilen HTTP durum koduyla (403, 503 gibi) döndürür."""
    sayfa = render_template("hata.html", baslik=cevir(baslik), mesaj=cevir(mesaj), geri_url=geri_url)
    return sayfa, durum


def oturumu_temizle():
    """Oturumu boşaltır; yalnızca dil tercihi korunur (kullanıcı verisi değildir)."""
    dil = session.get("dil")
    session.clear()
    if dil in DILLER:
        session["dil"] = dil


def csrf_hatasi_sayfasi(mesaj, geri_url):
    """CSRF doğrulaması başarısız olunca gösterilen 403 sayfası (tüm formlar aynı başlığı kullanır)."""
    return hata_sayfasi("Güvenlik doğrulaması başarısız", mesaj, geri_url, 403)


def veritabani_hatasi_sayfasi(hata):
    """Sabit 503 sayfası; hata metni sayfaya da loga da yazılmaz (bağlantı bilgisi sızmasın)."""
    current_app.logger.error(
        "Web: veritabanı hatası (hata: %s, sqlstate: %s)", type(hata).__name__, hata.sqlstate
    )
    return hata_sayfasi(
        "Hizmet kullanılamıyor",
        "Sistem şu an yanıt veremiyor. Lütfen daha sonra tekrar deneyin.",
        url_for("web.giris"),
        503,
    )


def oturumdaki_kullanici_id():
    """Oturumdaki kullanıcı id'si; yoksa ya da tam sayı değilse (bozuk oturum) None."""
    kullanici_id = session.get("kullanici_id")
    if isinstance(kullanici_id, int) and not isinstance(kullanici_id, bool):
        return kullanici_id
    return None


def yetkili_kullaniciyi_getir(en_az_yetki):
    """Kullanıcı sayfayı açabilir mi? (kullanici, None) ya da (None, hazır yanıt) döner.

    Oturum yoksa /giris'e, yetki yetmiyorsa kendi sayfasına yönlendirir. Kullanıcı HER istekte
    veritabanından okunur; çerezdeki bilgiye güvenilmez.
    """
    kullanici_id = oturumdaki_kullanici_id()
    if kullanici_id is None:
        return None, redirect(url_for("web.giris"))

    try:
        kullanici = kullanici_getir(current_app.config["DATABASE_URL"], kullanici_id)
    except psycopg.Error as hata:
        return None, veritabani_hatasi_sayfasi(hata)

    if kullanici is None:
        session.clear()
        return None, redirect(url_for("web.giris"))

    if kullanici["yetki"] < en_az_yetki:
        return None, redirect(rol_sayfasi(kullanici["yetki"]))

    return kullanici, None


# ---------- sayfalar ----------

@web.get("/")
def ana_sayfa():
    return redirect(url_for("web.giris"))


@web.route("/giris", methods=["GET", "POST"])
def giris():
    if request.method == "GET":
        # Zaten giriş yapılmışsa kendi sayfasına yolla.
        kullanici_id = oturumdaki_kullanici_id()
        if kullanici_id is not None:
            try:
                kullanici = kullanici_getir(current_app.config["DATABASE_URL"], kullanici_id)
            except psycopg.Error as hata:
                return veritabani_hatasi_sayfasi(hata)
            if kullanici is not None:
                return redirect(rol_sayfasi(kullanici["yetki"]))
            session.clear()  # kullanıcı yok ya da pasif
        csrf_token()  # oturumu ve token'ı hazırla
        return render_template("giris.html")

    if not csrf_gecerli_mi():
        return csrf_hatasi_sayfasi("Form süresi dolmuş olabilir. Giriş sayfasını yenileyip tekrar deneyin.", url_for("web.giris"))

    kullanici_adi = request.form.get("kullanici_adi", "").strip()
    parola = request.form.get("parola", "")
    try:
        kullanici = giris_isle(current_app.config["DATABASE_URL"], kullanici_adi, parola)
    except psycopg.Error as hata:
        return veritabani_hatasi_sayfasi(hata)

    if kullanici is None:
        # 401: parola forma geri yazılmaz.
        return render_template(
            "giris.html", hata=GENEL_GIRIS_HATASI, kullanici_adi=kullanici_adi
        ), 401

    oturumu_temizle()  # oturum sabitlemeye karşı eski oturumu at
    session.permanent = True  # PERMANENT_SESSION_LIFETIME (30 dk) geçerli olsun
    session["kullanici_id"] = kullanici["id"]
    csrf_token()  # yeni oturum için yeni token
    return redirect(rol_sayfasi(kullanici["yetki"]))


@web.post("/cikis")
def cikis():
    """Çıkış yalnızca POST + CSRF ile yapılır."""
    if not csrf_gecerli_mi():
        return csrf_hatasi_sayfasi("Çıkış yapılamadı. Sayfayı yenileyip tekrar deneyin.", url_for("web.giris"))
    oturumu_temizle()
    return redirect(url_for("web.giris"))


def guvenli_donus_adresi(adres):
    """Dil değişince dönülecek adres: yalnızca bu uygulamanın GET ile açılan bir sayfasının yolu kabul edilir
    (açık yönlendirme yok: başka site, "//", "\\", sorgu ve denetim karakterleri reddedilir). Aksi halde /giris."""
    varsayilan = url_for("web.giris")
    if not isinstance(adres, str) or not adres.startswith("/") or adres.startswith("//"):
        return varsayilan
    if "\\" in adres or "?" in adres or "#" in adres or any(ord(harf) < 32 or ord(harf) == 127 for harf in adres):
        return varsayilan
    try:
        current_app.url_map.bind("localhost").match(adres, method="GET")
    except Exception:  # NotFound, MethodNotAllowed, RequestRedirect: hepsi "geçerli sayfa değil"
        return varsayilan
    return adres


@web.post("/dil")
def dil_degistir():
    """Arayüz dilini değiştirir (POST + CSRF). Formdan "dil" (tr/en) ve "donus" (dönülecek yol) okunur."""
    if not csrf_gecerli_mi():
        return csrf_hatasi_sayfasi("İşlem yapılamadı. Sayfayı yenileyip tekrar deneyin.", url_for("web.giris"))
    dil = request.form.get("dil")
    if dil not in DILLER:
        return hata_sayfasi("Geçersiz istek", "Geçersiz dil.", url_for("web.giris"), 422)
    session["dil"] = dil
    return redirect(guvenli_donus_adresi(request.form.get("donus")), code=303)


@web.get("/yonetici")
def yonetici():
    kullanici, hata = yetkili_kullaniciyi_getir(YONETICI)
    if hata is not None:
        return hata
    try:
        olaylar = son_olaylari_getir(current_app.config["DATABASE_URL"])
    except psycopg.Error as db_hatasi:
        return veritabani_hatasi_sayfasi(db_hatasi)
    return render_template("yonetici.html", kullanici=kullanici, olaylar=olaylar,
                           olay_durumu_gorunur=analist_olaylari_acik_mi())


@web.get("/analist")
def analist():
    kullanici, hata = yetkili_kullaniciyi_getir(ANALIST)
    if hata is not None:
        return hata
    if kullanici["yetki"] == YONETICI:
        return redirect(url_for("web.yonetici"))
    if not analist_olaylari_acik_mi():
        # Özellik kapalı: yeni şemaya sorgu atılmaz.
        return render_template("analist.html", kullanici=kullanici, olaylar=None)
    try:
        # Analist kimliği yalnızca veritabanından doğrulanmış kullanıcıdan alınır (URL/form'dan değil).
        olaylar = analistin_olaylarini_getir(current_app.config["DATABASE_URL"], kullanici["id"])
    except psycopg.Error as db_hatasi:
        return veritabani_hatasi_sayfasi(db_hatasi)
    return render_template("analist.html", kullanici=kullanici, olaylar=olaylar)


def olay_bulunamadi_sayfasi():
    """Olay yok, başkasının ya da özellik kapalıysa HEPSİ aynı 404 (olayın varlığı sızmasın)."""
    return hata_sayfasi(
        "Olay bulunamadı",
        "İstediğiniz olay bulunamadı.",
        url_for("web.analist"),
        404,
    )


@web.get("/analist/olay/<int:olay_id>")
def analist_olay_detayi(olay_id):
    """Analistin KENDİ olayının detayı ve geçmişi (salt okunur). Sorgu atanan_id ile de süzer: sahiplik kontrolü."""
    if not analist_olaylari_acik_mi():
        # Özellik kapalı: rota yokmuş gibi 404.
        return olay_bulunamadi_sayfasi()
    kullanici, hata = yetkili_kullaniciyi_getir(ANALIST)
    if hata is not None:
        return hata
    if kullanici["yetki"] == YONETICI:
        return redirect(url_for("web.yonetici"))
    try:
        detay = analistin_olay_detayini_getir(current_app.config["DATABASE_URL"], kullanici["id"], olay_id)
    except psycopg.Error as db_hatasi:
        return veritabani_hatasi_sayfasi(db_hatasi)
    if detay is None:
        return olay_bulunamadi_sayfasi()
    return render_template(
        "olay_detay.html",
        kullanici=kullanici,
        olay=detay["olay"],
        hareketler=detay["hareketler"],
        hareketler_kisaltildi=detay["hareketler_kisaltildi"],
        gecmis_limiti=OLAY_GECMISI_LIMITI,
        not_azami=ACIKLAMA_AZAMI,
    )


def olay_islem_hatasi_sayfasi(hata, olay_id):
    """OlayIslemHatasi kodunu HTTP durumuna çevirir. Mesajlar inceleme.py'deki sabit metinlerdir.
    Tanımsız kod yeniden fırlatılır (500): yeni kod eklenip buraya yazılmazsa sessizce geçmesin."""
    if hata.kod == "olay_bulunamadi":
        return olay_bulunamadi_sayfasi()    # GET detay sayfasıyla aynı 404 (başkasının olayı sızmaz)
    detay_adresi = url_for("web.analist_olay_detayi", olay_id=olay_id)
    if hata.kod == "gecersiz_aciklama":
        return hata_sayfasi("Geçersiz açıklama", hata.mesaj, detay_adresi, 422)
    if hata.kod == "yetkisiz":
        return hata_sayfasi("Yetkisiz işlem", hata.mesaj, url_for("web.analist"), 403)
    if hata.kod == "gecersiz_durum":
        return hata_sayfasi("İşlem yapılamadı", hata.mesaj, detay_adresi, 409)
    raise hata


def olay_islemi_on_kontrol(olay_id):
    """Olay işlemi POST rotalarının ortak ön kontrolü: (kullanici, None) ya da (None, hazır yanıt).
    Sıra: bayrak -> oturum/rol (veritabanından) -> yönetici engeli -> CSRF. Analist kimliği yalnızca
    buradan dönen doğrulanmış kullanıcıdan alınır."""
    if not analist_olaylari_acik_mi():
        # Özellik kapalı: yeni şemaya sorgu atılmaz, oturuma bile bakılmaz; rota yokmuş gibi 404.
        return None, olay_bulunamadi_sayfasi()
    kullanici, hata = yetkili_kullaniciyi_getir(ANALIST)
    if hata is not None:
        return None, hata
    if kullanici["yetki"] == YONETICI:  # yönetici kendi sayfasına; işlem yapılmaz
        return None, redirect(url_for("web.yonetici"))
    if not csrf_gecerli_mi():
        return None, csrf_hatasi_sayfasi("İşlem yapılamadı. Olay sayfasını yenileyip tekrar deneyin.", url_for("web.analist_olay_detayi", olay_id=olay_id))
    return kullanici, None


@web.post("/analist/olay/<int:olay_id>/incelemeye-basla")
def analist_incelemeye_basla(olay_id):
    """Kendi 'atandi' olayını 'inceleniyor' yapar. Formdan yalnızca csrf_token okunur."""
    kullanici, hazir_yanit = olay_islemi_on_kontrol(olay_id)
    if hazir_yanit is not None:
        return hazir_yanit
    try:
        incelemeye_basla(current_app.config["DATABASE_URL"], olay_id, kullanici["id"])
    except OlayIslemHatasi as islem_hatasi:
        return olay_islem_hatasi_sayfasi(islem_hatasi, olay_id)
    except psycopg.Error as db_hatasi:
        return veritabani_hatasi_sayfasi(db_hatasi)
    return redirect(url_for("web.analist_olay_detayi", olay_id=olay_id), code=303)  # 303: yenilemede form tekrar gönderilmez


@web.post("/analist/olay/<int:olay_id>/not-ekle")
def analist_not_ekle(olay_id):
    """Kendi 'inceleniyor' olayına not ekler (durum değişmez). Metin doğrulaması inceleme.py'dedir."""
    kullanici, hazir_yanit = olay_islemi_on_kontrol(olay_id)
    if hazir_yanit is not None:
        return hazir_yanit
    try:
        not_ekle(current_app.config["DATABASE_URL"], olay_id, kullanici["id"], request.form.get("aciklama"))
    except OlayIslemHatasi as islem_hatasi:
        return olay_islem_hatasi_sayfasi(islem_hatasi, olay_id)
    except psycopg.Error as db_hatasi:
        return veritabani_hatasi_sayfasi(db_hatasi)
    return redirect(url_for("web.analist_olay_detayi", olay_id=olay_id), code=303)  # 303: yenilemede form tekrar gönderilmez


@web.post("/analist/olay/<int:olay_id>/kapat")
def analist_olay_kapat(olay_id):
    """Kendi 'inceleniyor' olayını zorunlu gerekçeyle kapatır. Gerekçeye burada dokunulmaz."""
    kullanici, hazir_yanit = olay_islemi_on_kontrol(olay_id)
    if hazir_yanit is not None:
        return hazir_yanit
    try:
        olayi_kapat(current_app.config["DATABASE_URL"], olay_id, kullanici["id"], request.form.get("aciklama"))
    except OlayIslemHatasi as islem_hatasi:
        return olay_islem_hatasi_sayfasi(islem_hatasi, olay_id)
    except psycopg.Error as db_hatasi:
        return veritabani_hatasi_sayfasi(db_hatasi)
    return redirect(url_for("web.analist_olay_detayi", olay_id=olay_id), code=303)  # 303: yenilemede form tekrar gönderilmez


# ---------- yönetici: analist yönetimi ve yeniden atama ----------
# Bu rotaların hepsi: bayrak (ANALYST_EVENTS_ENABLED) -> oturum/rol (veritabanından, yalnızca yönetici) -> (POST ise)
# CSRF sırasını izler. Yönetici kimliği YALNIZCA doğrulanmış kullanıcıdan alınır; formdan alınmaz.

# AnalistIslemHatasi kodu -> (başlık, HTTP durumu). Mesajlar analist_yonetimi.py'deki sabit metinlerdir.
YONETIM_HATA_DURUMLARI = {
    "gecersiz_kullanici_adi": ("Geçersiz kullanıcı adı", 422),
    "gecersiz_parola": ("Geçersiz parola", 422),
    "gecersiz_uzmanlik": ("Geçersiz uzmanlık", 422),
    "kullanici_adi_var": ("Kullanıcı adı kullanılıyor", 409),
    "analist_bulunamadi": ("Analist bulunamadı", 404),
    "olay_bulunamadi": ("Olay bulunamadı", 404),
    "yetkisiz": ("Yetkisiz işlem", 403),
    "olay_kapali": ("İşlem yapılamadı", 409),
    "olay_atanmamis": ("İşlem yapılamadı", 409),
    "analist_uygun_degil": ("İşlem yapılamadı", 409),
    "ayni_analist": ("İşlem yapılamadı", 409),
    "uzman_degil": ("İşlem yapılamadı", 409),
    "analist_dolu": ("İşlem yapılamadı", 409),
}


def yonetim_hata_sayfasi(hata, geri_url):
    """AnalistIslemHatasi'nı HTTP durumuna çevirir. Tanımsız kod yeniden fırlatılır (500): yeni kod eklenip
    buraya yazılması unutulursa sessizce geçmesin."""
    if hata.kod not in YONETIM_HATA_DURUMLARI:
        raise hata
    baslik, durum = YONETIM_HATA_DURUMLARI[hata.kod]
    return hata_sayfasi(baslik, hata.mesaj, geri_url, durum)


def yonetim_veritabani_hatasi(hata):
    """Yönetim işleminde veritabanı hatası. İzin/kural hatası (42501, 23514) 004 migrasyonunun uygulanmadığını
    gösterir: yöneticiye bunu söyleyen sabit bir 503 sayfası; diğer hatalar genel 503 sayfasıdır."""
    if getattr(hata, "sqlstate", None) in ("42501", "23514"):
        current_app.logger.error("Web: yönetim işlemi veritabanı izni/kuralı hatası (sqlstate: %s)", hata.sqlstate)
        return hata_sayfasi(
            "Veritabanı güncellemesi gerekli",
            "Bu işlem için database/migrations/004_analist_yonetimi.sql uygulanmış olmalı. "
            "Veritabanı yöneticisine başvurun.",
            url_for("web.yonetici"),
            503,
        )
    return veritabani_hatasi_sayfasi(hata)


def sayfa_bulunamadi():
    return hata_sayfasi("Sayfa bulunamadı", "İstediğiniz sayfa bulunamadı.", url_for("web.giris"), 404)


def yonetim_on_kontrol(post=False):
    """Yönetici sayfalarının ORTAK ön kontrolü: (kullanici, None) ya da (None, hazır yanıt)."""
    if not analist_olaylari_acik_mi():
        return None, sayfa_bulunamadi()      # özellik kapalı: rota yokmuş gibi 404, oturuma bile bakılmaz
    kullanici, hata = yetkili_kullaniciyi_getir(YONETICI)
    if hata is not None:
        return None, hata
    if post and not csrf_gecerli_mi():
        return None, csrf_hatasi_sayfasi("İşlem yapılamadı. Sayfayı yenileyip tekrar deneyin.", url_for("web.analist_yonetimi"))
    return kullanici, None


def yonetim_islemini_calistir(geri, islem, *argumanlar):
    """Yönetim işlemini çalıştırır. Hata varsa hazır hata sayfasını, yoksa None döndürür."""
    try:
        islem(current_app.config["DATABASE_URL"], *argumanlar)
    except AnalistIslemHatasi as islem_hatasi:
        return yonetim_hata_sayfasi(islem_hatasi, geri)
    except psycopg.Error as db_hatasi:
        return yonetim_veritabani_hatasi(db_hatasi)
    return None


def form_kimligi(deger):
    """Formdan gelen kimlik metnini int'e çevirir; rakam değilse ya da çok uzunsa None."""
    if isinstance(deger, str) and deger.isascii() and deger.isdigit() and len(deger) <= 19:
        return int(deger)
    return None


@web.get("/yonetici/analistler")
def analist_yonetimi():
    kullanici, hazir_yanit = yonetim_on_kontrol()
    if hazir_yanit is not None:
        return hazir_yanit
    try:
        analistler = analistleri_listele(current_app.config["DATABASE_URL"])
    except psycopg.Error as db_hatasi:
        return veritabani_hatasi_sayfasi(db_hatasi)
    return render_template("analist_yonetimi.html", kullanici=kullanici, analistler=analistler,
                           uzmanliklar=UZMANLIKLAR)


@web.post("/yonetici/analistler/olustur")
def analist_olustur_isle():
    """Yeni analist: kullanıcı adı, parola, aktiflik ve uzmanlık. Parola forma geri yazılmaz, loga girmez."""
    kullanici, hazir_yanit = yonetim_on_kontrol(post=True)
    if hazir_yanit is not None:
        return hazir_yanit
    geri = url_for("web.analist_yonetimi")
    hata_yaniti = yonetim_islemini_calistir(
        geri, analist_olustur,
        request.form.get("kullanici_adi", "").strip(),
        request.form.get("parola", ""),
        request.form.get("aktif") == "1",
        request.form.getlist("uzmanlik"),
    )
    if hata_yaniti is not None:
        return hata_yaniti
    flash("Analist oluşturuldu.")
    return redirect(geri, code=303)


@web.post("/yonetici/analistler/<int:analist_id>/aktiflik")
def analist_aktifligi_isle(analist_id):
    """Analisti aktif (aktif=1) ya da pasif (aktif=0) yapar. Kayıt silinmez."""
    kullanici, hazir_yanit = yonetim_on_kontrol(post=True)
    if hazir_yanit is not None:
        return hazir_yanit
    geri = url_for("web.analist_yonetimi")
    istek = request.form.get("aktif")
    if istek not in ("0", "1"):
        return hata_sayfasi("Geçersiz istek", "Geçersiz aktiflik değeri.", geri, 422)
    hata_yaniti = yonetim_islemini_calistir(geri, analist_aktifligini_degistir, analist_id, istek == "1", kullanici["id"])
    if hata_yaniti is not None:
        return hata_yaniti
    flash("Analist etkinleştirildi." if istek == "1" else "Analist pasifleştirildi.")
    return redirect(geri, code=303)


@web.post("/yonetici/analistler/<int:analist_id>/uzmanlik")
def analist_uzmanligi_isle(analist_id):
    """Analistin uzmanlıklarını formdaki işaretli türlere eşitler (hiçbiri işaretli değilse uzmanlık kalmaz)."""
    kullanici, hazir_yanit = yonetim_on_kontrol(post=True)
    if hazir_yanit is not None:
        return hazir_yanit
    geri = url_for("web.analist_yonetimi")
    hata_yaniti = yonetim_islemini_calistir(
        geri, analist_uzmanliklarini_guncelle, analist_id, request.form.getlist("uzmanlik")
    )
    if hata_yaniti is not None:
        return hata_yaniti
    flash("Uzmanlıklar güncellendi.")
    return redirect(geri, code=303)


@web.get("/yonetici/yeniden-atama")
def yeniden_atama_listesi():
    kullanici, hazir_yanit = yonetim_on_kontrol()
    if hazir_yanit is not None:
        return hazir_yanit
    try:
        olaylar = yeniden_atanabilir_olaylari_getir(current_app.config["DATABASE_URL"])
    except psycopg.Error as db_hatasi:
        return veritabani_hatasi_sayfasi(db_hatasi)
    return render_template("yeniden_atama_listesi.html", kullanici=kullanici, olaylar=olaylar)


@web.get("/yonetici/olay/<int:olay_id>/yeniden-ata")
def yeniden_atama_formu(olay_id):
    kullanici, hazir_yanit = yonetim_on_kontrol()
    if hazir_yanit is not None:
        return hazir_yanit
    geri = url_for("web.yeniden_atama_listesi")
    try:
        olay = yeniden_atanabilir_olay_getir(current_app.config["DATABASE_URL"], olay_id)
        adaylar = uygun_analistleri_getir(current_app.config["DATABASE_URL"], olay_id)
    except AnalistIslemHatasi as islem_hatasi:
        return yonetim_hata_sayfasi(islem_hatasi, geri)
    except psycopg.Error as db_hatasi:
        return veritabani_hatasi_sayfasi(db_hatasi)
    return render_template("yeniden_atama_formu.html", kullanici=kullanici, olay=olay, adaylar=adaylar)


@web.post("/yonetici/olay/<int:olay_id>/yeniden-ata")
def yeniden_atama_isle(olay_id):
    """Olayı seçilen analiste verir. Formdan yalnızca csrf_token ve "analist_id" okunur; uygunluk (aktif, uzman,
    5 açık olay sınırı, olay kapalı değil) olayi_yeniden_ata içinde TEK transaction'da yeniden denetlenir."""
    kullanici, hazir_yanit = yonetim_on_kontrol(post=True)
    if hazir_yanit is not None:
        return hazir_yanit
    geri = url_for("web.yeniden_atama_listesi")
    analist_id = form_kimligi(request.form.get("analist_id"))
    if analist_id is None:
        return hata_sayfasi("Geçersiz seçim", "Lütfen bir analist seçin.", url_for(
            "web.yeniden_atama_formu", olay_id=olay_id), 422)
    hata_yaniti = yonetim_islemini_calistir(geri, olayi_yeniden_ata, olay_id, kullanici["id"], analist_id)
    if hata_yaniti is not None:
        return hata_yaniti
    flash("Olay yeniden atandı.")
    return redirect(geri, code=303)


@web.after_request
def guvenlik_basliklari(yanit):
    # Sadece kendi sitemizden kaynak yükle; çerçevelenme, tür tahmini ve önbelleğe alma kapalı.
    yanit.headers["Content-Security-Policy"] = "default-src 'self'; frame-ancestors 'none'; form-action 'self'"
    yanit.headers["X-Frame-Options"] = "DENY"
    yanit.headers["X-Content-Type-Options"] = "nosniff"
    yanit.headers["Cache-Control"] = "no-store"
    return yanit
