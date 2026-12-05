"""Web arayüzü: giriş, çıkış ve rol bazlı sayfalar (Flask Blueprint).

Akış: /giris -> CSRF kontrolü -> giris_isle -> oturum -> /yonetici (yetki=1) ya da /analist (yetki=0)
/yonetici sayfası veritabanındaki son olayları tablo olarak listeler.
/analist sayfası (ANALYST_EVENTS_ENABLED açıksa) yalnızca giriş yapan analiste atanmış olayları listeler.
"""
import hmac
import secrets
from datetime import timedelta, timezone

import psycopg
from flask import Blueprint, current_app, redirect, render_template, request, session, url_for

from src.api.db import analist_olaylari_acik_mi, analistin_olaylarini_getir, son_olaylari_getir
from src.api.kullanici import giris_isle, kullanici_getir

web = Blueprint("web", __name__)

ANALIST = 0
YONETICI = 1

# Her başarısızlıkta AYNI mesaj: farklı mesajlar hangi kullanıcı adlarının var olduğunu sızdırırdı.
GENEL_GIRIS_HATASI = "Kullanıcı adı veya parola hatalı ya da hesap geçici olarak kilitli."


# ---------- CSRF ----------
# CSRF: başka bir sitenin, açık oturumunu kullanarak senin adına form göndermesi.
# Önlem: her formda oturuma özel gizli bir token olur; başka site bunu bilemez.

def csrf_token():
    """Oturumdaki CSRF token'ını döndürür (yoksa üretir). Şablonlarda da kullanılır."""
    if "csrf_token" not in session:
        session["csrf_token"] = secrets.token_hex(32)
    return session["csrf_token"]


def csrf_gecerli_mi():
    """Formdan gelen csrf_token oturumdakiyle aynı mı? (sabit sürede karşılaştırır)"""
    beklenen = session.get("csrf_token", "")
    gelen = request.form.get("csrf_token", "")
    if not beklenen:
        return False
    return hmac.compare_digest(gelen.encode("utf-8"), beklenen.encode("utf-8"))


@web.app_context_processor
def sablon_degiskenleri():
    return {"csrf_token": csrf_token}


# Veritabanında zamanlar saat dilimli tutulur; panelde Türkiye saatiyle (UTC+03:00) gösterilir.
GOSTERIM_SAAT_DILIMI = timezone(timedelta(hours=3))


@web.app_template_filter("zaman")
def zaman_yaz(zaman):
    """Saat dilimli datetime'ı "2026-11-24 13:58:18" biçiminde (UTC+03:00) yazar."""
    return zaman.astimezone(GOSTERIM_SAAT_DILIMI).strftime("%Y-%m-%d %H:%M:%S")


# ---------- yardımcılar ----------

def rol_sayfasi(yetki):
    """Rol sayfası: yönetici -> /yonetici, analist -> /analist (hep sabit adres, açık yönlendirme yok)."""
    return url_for("web.yonetici") if yetki == YONETICI else url_for("web.analist")


def hata_sayfasi(baslik, mesaj, geri_url, durum):
    """hata.html sayfasını verilen HTTP durum koduyla (403, 503 gibi) döndürür."""
    sayfa = render_template("hata.html", baslik=baslik, mesaj=mesaj, geri_url=geri_url)
    return sayfa, durum


def veritabani_hatasi_sayfasi(hata):
    """Veritabanı hatasında sabit bir 503 sayfası döner; hata metni ne sayfaya ne loga yazılır."""
    current_app.logger.error(
        "Web: veritabanı hatası (hata: %s, sqlstate: %s)", type(hata).__name__, hata.sqlstate
    )
    return hata_sayfasi(
        "Hizmet kullanılamıyor",
        "Sistem şu an yanıt veremiyor. Lütfen daha sonra tekrar deneyin.",
        url_for("web.giris"),
        503,
    )


def yetkili_kullaniciyi_getir(en_az_yetki):
    """Kullanıcı bu sayfayı açabilir mi? Açabilirse (kullanici, None), açamazsa (None, hazır yanıt) döner.

    Yanıt: oturum/kullanıcı yoksa /giris'e, yetki yetmiyorsa kendi sayfasına 302; veritabanı hatasında 503.
    Kullanıcı HER istekte veritabanından okunur; çerezdeki bilgiye güvenilmez.
    """
    kullanici_id = session.get("kullanici_id")
    if not isinstance(kullanici_id, int) or isinstance(kullanici_id, bool):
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
        # Zaten giriş yapılmışsa formu gösterme; güncel rolüne göre kendi sayfasına yolla.
        kullanici_id = session.get("kullanici_id")
        if isinstance(kullanici_id, int) and not isinstance(kullanici_id, bool):
            try:
                kullanici = kullanici_getir(current_app.config["DATABASE_URL"], kullanici_id)
            except psycopg.Error as hata:
                return veritabani_hatasi_sayfasi(hata)
            if kullanici is not None:
                return redirect(rol_sayfasi(kullanici["yetki"]))
            session.clear()  # kullanıcı artık yok ya da pasif: eski oturumu at
        csrf_token()  # oturumu ve token'ı hazırla
        return render_template("giris.html")

    if not csrf_gecerli_mi():
        return hata_sayfasi(
            "Güvenlik doğrulaması başarısız",
            "Form süresi dolmuş olabilir. Giriş sayfasını yenileyip tekrar deneyin.",
            url_for("web.giris"),
            403,
        )

    kullanici_adi = request.form.get("kullanici_adi", "").strip()
    parola = request.form.get("parola", "")
    try:
        kullanici = giris_isle(current_app.config["DATABASE_URL"], kullanici_adi, parola)
    except psycopg.Error as hata:
        return veritabani_hatasi_sayfasi(hata)

    if kullanici is None:
        # 401 Unauthorized: kimlik doğrulanamadı. Parola forma geri YAZILMAZ.
        return render_template(
            "giris.html", hata=GENEL_GIRIS_HATASI, kullanici_adi=kullanici_adi
        ), 401

    session.clear()  # eski oturum verisini at (oturum sabitleme saldırısına karşı)
    session.permanent = True  # PERMANENT_SESSION_LIFETIME (30 dk) geçerli olsun
    session["kullanici_id"] = kullanici["id"]
    csrf_token()  # yeni oturum için yeni token
    return redirect(rol_sayfasi(kullanici["yetki"]))


@web.post("/cikis")
def cikis():
    """Çıkış sadece POST + CSRF ile yapılır (bir link/resim ile tetiklenemesin)."""
    if not csrf_gecerli_mi():
        return hata_sayfasi(
            "Güvenlik doğrulaması başarısız",
            "Çıkış yapılamadı. Sayfayı yenileyip tekrar deneyin.",
            url_for("web.giris"),
            403,
        )
    session.clear()
    return redirect(url_for("web.giris"))


@web.get("/yonetici")
def yonetici():
    kullanici, hata = yetkili_kullaniciyi_getir(YONETICI)
    if hata is not None:
        return hata
    try:
        olaylar = son_olaylari_getir(current_app.config["DATABASE_URL"])
    except psycopg.Error as db_hatasi:
        return veritabani_hatasi_sayfasi(db_hatasi)
    return render_template("yonetici.html", kullanici=kullanici, olaylar=olaylar)


@web.get("/analist")
def analist():
    kullanici, hata = yetkili_kullaniciyi_getir(ANALIST)
    if hata is not None:
        return hata
    if kullanici["yetki"] == YONETICI:  # yönetici kendi sayfasına
        return redirect(url_for("web.yonetici"))
    if not analist_olaylari_acik_mi():
        # Özellik kapalı: yeni şemaya (atanan_id, durum) sorgu atılmaz; sayfa eskisi gibi açılır.
        return render_template("analist.html", kullanici=kullanici, olaylar=None)
    try:
        # Analist kimliği YALNIZCA yetkili_kullaniciyi_getir'in veritabanından doğruladığı
        # kullanıcıdan alınır; URL, form ve query parametrelerine bakılmaz.
        olaylar = analistin_olaylarini_getir(current_app.config["DATABASE_URL"], kullanici["id"])
    except psycopg.Error as db_hatasi:
        return veritabani_hatasi_sayfasi(db_hatasi)
    return render_template("analist.html", kullanici=kullanici, olaylar=olaylar)


@web.after_request
def guvenlik_basliklari(yanit):
    # Sadece kendi sitemizden kaynak yükle; çerçevelenme, tür tahmini ve önbelleğe alma kapalı.
    yanit.headers["Content-Security-Policy"] = "default-src 'self'; frame-ancestors 'none'; form-action 'self'"
    yanit.headers["X-Frame-Options"] = "DENY"
    yanit.headers["X-Content-Type-Options"] = "nosniff"
    yanit.headers["Cache-Control"] = "no-store"
    return yanit
