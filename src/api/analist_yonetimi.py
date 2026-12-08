"""Yönetici için analist yönetimi ve olay yeniden atama (web.py çağırır; yetki ve CSRF orada denetlenir).

Her yazan işlev kendi bağlantısını açar ve TEK transaction'da çalışır: hepsi birlikte COMMIT edilir ya da
birlikte geri alınır. Sorgular parametrelidir (%s). Parola yalnızca Argon2id özeti olarak yazılır.

Hatalar: AnalistIslemHatasi = iş kuralı reddi (kod -> HTTP durumu web.py'de; mesajlar sabit),
psycopg.Error = veritabanı hatası (route 503 verir), ValueError = programlama hatası (kimlik tam sayı değil).
"""
import psycopg

from scripts.kullanici_olustur import (
    kullanici_adi_gecerli_mi,
    parola_hashle,
    parola_hatasi,
)
from src.api.oncelik import ONCELIK_PUANI_SQL, oncelik_puani, oncelik_seviyesi
from src.api.atama import ANALIST_YETKISI, ATANDI, AZAMI_ACIK_OLAY, KAPATILDI, olayi_ata

YONETICI_YETKISI = 1
INCELENIYOR = "inceleniyor"
YENIDEN_ATANDI = "yeniden_atandi"
UZMANLIKLAR = ("port_scan", "ssh_brute_force")   # analist_uzmanliklari CHECK'iyle aynı liste
EN_BUYUK_ID = 2**63 - 1                          # PostgreSQL bigint sınırı


class AnalistIslemHatasi(Exception):
    """İş kuralı reddi. kod: route için kararlı kısa ad; mesaj: kullanıcıya gösterilebilecek sabit Türkçe metin."""

    def __init__(self, kod, mesaj):
        super().__init__(mesaj)
        self.kod = kod
        self.mesaj = mesaj


# ---------- sorgular ----------

KILIT_SURESI_SORGUSU = "SET LOCAL lock_timeout = '5s'"

# Tüm analistler (yetki 0), pasifler dahil; yönetici hesapları listelenmez. Uzmanlıklar ve açık olay sayısı
# alt sorgudur: JOIN yapılsaydı uzmanlığı olmayan analist satırı kaybolur, satırlar çoğalırdı.
# parola_hash seçilmez.
ANALIST_LISTE_SORGUSU = """
SELECT k.id, k.kullanici_adi, k.aktif_mi,
       ARRAY(SELECT u.olay_turu FROM analist_uzmanliklari AS u
             WHERE u.kullanici_id = k.id ORDER BY u.olay_turu),
       (SELECT count(*) FROM olaylar AS o WHERE o.atanan_id = k.id AND o.durum <> %s)
FROM kullanicilar AS k
WHERE k.yetki = %s
ORDER BY k.kullanici_adi
"""

# Büyük/küçük harf farkıyla "benzer" hesap (Yonetici1 / yonetici1) açılmasın diye ayrıca denetlenir; veritabanındaki
# UNIQUE kuralı büyük/küçük harfe duyarlıdır ve kesin (yarış durumunda da) koruma olarak kalır.
KULLANICI_VAR_SORGUSU = "SELECT 1 FROM kullanicilar WHERE lower(kullanici_adi) = lower(%s)"
KULLANICI_EKLE_SORGUSU = """
INSERT INTO kullanicilar (kullanici_adi, parola_hash, yetki, aktif_mi)
VALUES (%s, %s, %s, %s)
RETURNING id
"""
UZMANLIK_EKLE_SORGUSU = "INSERT INTO analist_uzmanliklari (kullanici_id, olay_turu) VALUES (%s, %s)"
UZMANLIK_SIL_SORGUSU = "DELETE FROM analist_uzmanliklari WHERE kullanici_id = %s AND olay_turu = %s"
UZMANLIK_OKU_SORGUSU = "SELECT olay_turu FROM analist_uzmanliklari WHERE kullanici_id = %s"

# Analist satırını KİLİTLER (yalnızca analist: yönetici hesabına bu yoldan dokunulamaz). Otomatik atama da aday
# analistleri aynı satırdan kilitler (atama.ADAY_KILIDI_SORGUSU); böylece aktiflik/uzmanlık değişikliği ile atama
# birbirini sıraya sokar.
ANALIST_KILIDI_SORGUSU = "SELECT aktif_mi FROM kullanicilar WHERE id = %s AND yetki = %s FOR UPDATE"
AKTIFLIK_SORGUSU = "UPDATE kullanicilar SET aktif_mi = %s WHERE id = %s AND yetki = %s"

# Yeniden atama.
YONETICI_SORGUSU = "SELECT yetki, aktif_mi FROM kullanicilar WHERE id = %s"
# Olay satırını KİLİTLER. Mevcut analistin adı için LEFT JOIN (beklemedeki olayda atanan_id NULL olur).
# FOR UPDATE OF o: yalnızca olay satırı kilitlenir; kullanıcı satırı bu sorguda kilitlenmez.
OLAY_KILIDI_SORGUSU = """
SELECT o.olay_turu, o.durum, o.atanan_id, k.kullanici_adi
FROM olaylar AS o
LEFT JOIN kullanicilar AS k ON k.id = o.atanan_id
WHERE o.id = %s
FOR UPDATE OF o
"""
HEDEF_KILIDI_SORGUSU = """
SELECT kullanici_adi, aktif_mi FROM kullanicilar
WHERE id = %s AND yetki = %s
FOR UPDATE
"""
UZMAN_MI_SORGUSU = "SELECT 1 FROM analist_uzmanliklari WHERE kullanici_id = %s AND olay_turu = %s"
ACIK_SAYIM_SORGUSU = "SELECT count(*) FROM olaylar WHERE atanan_id = %s AND durum <> %s"
# durum 'atandi'ya döner: yeni analist incelemeyi kendisi başlatır (olay_hareketleri geçmişi ona da görünür).
# WHERE'deki atanan_id ve durum koşulları kilitle birlikte ikinci güvencedir.
YENIDEN_ATAMA_SORGUSU = """
UPDATE olaylar SET atanan_id = %s, durum = %s
WHERE id = %s AND atanan_id = %s AND durum IN (%s, %s)
"""
HAREKET_SORGUSU = """
INSERT INTO olay_hareketleri (olay_id, kullanici_id, islem_turu, aciklama)
VALUES (%s, %s, %s, %s)
RETURNING id, olusturulma
"""

# Yeniden atanabilir olaylar: atanmış ve kapatılmamış (atandi / inceleniyor), son görülen önce.
# INNER JOIN kullanicilar güvenlidir: atandi/inceleniyor durumunda atanan_id her zaman doludur (002'deki CHECK).
YENIDEN_ATANABILIR_SORGUSU = f"""
SELECT o.id, o.olay_turu, host(o.kaynak_ip), c.cihaz_adi, o.durum, k.kullanici_adi, o.son_gorulme,
       c.kritiklik_seviyesi, o.tekrar_sayisi
FROM olaylar AS o
JOIN cihazlar AS c ON c.id = o.cihaz_id
JOIN kullanicilar AS k ON k.id = o.atanan_id
WHERE o.durum IN (%s, %s)
ORDER BY {ONCELIK_PUANI_SQL} DESC, o.son_gorulme DESC, o.id DESC
LIMIT %s
"""
YENIDEN_ATANABILIR_LIMITI = 100
OLAY_OZETI_SORGUSU = """
SELECT o.id, o.olay_turu, host(o.kaynak_ip), c.cihaz_adi, o.durum, k.kullanici_adi, o.son_gorulme,
       c.kritiklik_seviyesi, o.tekrar_sayisi
FROM olaylar AS o
JOIN cihazlar AS c ON c.id = o.cihaz_id
LEFT JOIN kullanicilar AS k ON k.id = o.atanan_id
WHERE o.id = %s
"""

# Yeniden atama formunda SEÇİLEBİLECEK analistler (yalnızca okur; asıl denetim olayi_yeniden_ata içinde yapılır).
# Aynı kurallar: aktif, analist, olay türünde uzman, mevcut sahibi değil, açık olay sayısı sınırın altında.
UYGUN_ANALIST_SORGUSU = """
SELECT k.id, k.kullanici_adi,
       (SELECT count(*) FROM olaylar AS a WHERE a.atanan_id = k.id AND a.durum <> %s) AS acik
FROM kullanicilar AS k
JOIN olaylar AS o ON o.id = %s
WHERE k.aktif_mi AND k.yetki = %s
  AND k.id IS DISTINCT FROM o.atanan_id
  AND EXISTS (SELECT 1 FROM analist_uzmanliklari AS u WHERE u.kullanici_id = k.id AND u.olay_turu = o.olay_turu)
  AND (SELECT count(*) FROM olaylar AS a WHERE a.atanan_id = k.id AND a.durum <> %s) < %s
ORDER BY acik, k.id
"""


# ---------- doğrulama (veritabanına gitmeden) ----------

def _tam_sayi_mi(deger):
    return isinstance(deger, int) and not isinstance(deger, bool)


def _kimlik_dogrula(deger, kod, mesaj):
    """Kimlik tam sayı olmalı (değilse programlama hatası); bigint aralığı dışındaysa böyle bir kayıt olamaz."""
    if not _tam_sayi_mi(deger):
        raise ValueError("kimlik tam sayı olmalı")
    if not 1 <= deger <= EN_BUYUK_ID:
        raise AnalistIslemHatasi(kod, mesaj)
    return deger


def uzmanliklari_dogrula(uzmanliklar):
    """Uzmanlık listesini doğrular; yinelenenleri atıp sıralı tuple döndürür. Bilinmeyen tür -> gecersiz_uzmanlik."""
    if isinstance(uzmanliklar, (str, bytes)) or uzmanliklar is None:
        raise AnalistIslemHatasi("gecersiz_uzmanlik", "Geçersiz uzmanlık seçimi.")
    secilen = set()
    for tur in uzmanliklar:
        if not isinstance(tur, str) or tur not in UZMANLIKLAR:
            raise AnalistIslemHatasi("gecersiz_uzmanlik", "Geçersiz uzmanlık seçimi.")
        secilen.add(tur)
    return tuple(sorted(secilen))


def analisti_kilitle(cur, analist_id):
    """Analist satırını kilitler (yönetici hesabı bulunamaz). Yoksa analist_bulunamadi."""
    cur.execute(KILIT_SURESI_SORGUSU)
    cur.execute(ANALIST_KILIDI_SORGUSU, (analist_id, ANALIST_YETKISI))
    if cur.fetchone() is None:
        raise AnalistIslemHatasi("analist_bulunamadi", "Analist bulunamadı.")


# ---------- işlemler ----------

def analistleri_listele(database_url):
    """[{id, kullanici_adi, aktif_mi, uzmanliklar (liste), acik_olay (sayı)}, ...] — kullanıcı adına göre sıralı."""
    with psycopg.connect(database_url, connect_timeout=5) as conn:
        satirlar = conn.execute(ANALIST_LISTE_SORGUSU, (KAPATILDI, ANALIST_YETKISI)).fetchall()
    return [
        {"id": kimlik, "kullanici_adi": ad, "aktif_mi": aktif, "uzmanliklar": list(uzmanliklar), "acik_olay": acik}
        for kimlik, ad, aktif, uzmanliklar, acik in satirlar
    ]


def analist_olustur(database_url, kullanici_adi, parola, aktif_mi, uzmanliklar):
    """Yeni analist hesabı açar ve uzmanlıklarını ekler (tek transaction). Yeni analistin id'sini döndürür.

    Kurallar scripts/kullanici_olustur.py ile aynıdır: kullanıcı adı 3-50 karakter (harf, rakam, '.', '_', '-');
    parola en az 10 karakter ve kullanıcı adından farklı. Yetki her zaman 0 (analist) olarak yazılır; dışarıdan
    verilemez. Aynı kullanıcı adı varsa kullanici_adi_var (mevcut hesaba dokunulmaz). Parola Argon2id özeti olarak saklanır.
    """
    if not isinstance(kullanici_adi, str) or not kullanici_adi_gecerli_mi(kullanici_adi):
        raise AnalistIslemHatasi(
            "gecersiz_kullanici_adi",
            "Kullanıcı adı 3-50 karakter olmalı; yalnızca harf, rakam, '.', '_' ve '-' içerebilir.",
        )
    if not isinstance(parola, str):
        raise AnalistIslemHatasi("gecersiz_parola", "Parola geçersiz.")
    neden = parola_hatasi(parola, kullanici_adi)
    if neden:
        raise AnalistIslemHatasi("gecersiz_parola", neden)
    if not isinstance(aktif_mi, bool):
        raise ValueError("aktif_mi bool olmalı")
    secilen = uzmanliklari_dogrula(uzmanliklar)

    parola_hash = parola_hashle(parola)
    try:
        with psycopg.connect(database_url, connect_timeout=5) as conn:
            with conn.cursor() as cur:
                cur.execute(KULLANICI_VAR_SORGUSU, (kullanici_adi,))
                if cur.fetchone() is not None:
                    raise AnalistIslemHatasi("kullanici_adi_var", "Bu kullanıcı adı zaten kullanılıyor.")
                cur.execute(KULLANICI_EKLE_SORGUSU, (kullanici_adi, parola_hash, ANALIST_YETKISI, aktif_mi))
                analist_id = cur.fetchone()[0]
                for tur in secilen:
                    cur.execute(UZMANLIK_EKLE_SORGUSU, (analist_id, tur))
                return analist_id
    except psycopg.errors.UniqueViolation:
        raise AnalistIslemHatasi("kullanici_adi_var", "Bu kullanıcı adı zaten kullanılıyor.") from None


def analist_aktifligini_degistir(database_url, analist_id, aktif_mi, yonetici_id=None):
    """Pasif analistin açık olaylarını uygun aktif analistlere aktarır."""
    analist_id = _kimlik_dogrula(analist_id, "analist_bulunamadi", "Analist bulunamadı.")
    if not isinstance(aktif_mi, bool):
        raise ValueError("aktif_mi bool olmalı")

    with psycopg.connect(database_url, connect_timeout=5) as conn:
        with conn.cursor() as cur:
            analisti_kilitle(cur, analist_id)
            cur.execute(AKTIFLIK_SORGUSU, (aktif_mi, analist_id, ANALIST_YETKISI))

            if aktif_mi:
                return

            cur.execute("""
                UPDATE olaylar
                SET atanan_id = NULL, durum = 'beklemede'
                WHERE atanan_id = %s
                  AND durum IN ('atandi', 'inceleniyor')
                RETURNING id
            """, (analist_id,))

            olay_idleri = sorted(satir[0] for satir in cur.fetchall())

            if not olay_idleri:
                return

            cur.execute(YONETICI_SORGUSU, (yonetici_id,))
            yonetici = cur.fetchone()
            if yonetici is None or yonetici[0] != YONETICI_YETKISI or not yonetici[1]:
                raise AnalistIslemHatasi("yetkisiz", "Bu işlem için yetkiniz yok.")

            for olay_id in olay_idleri:
                yeni_id = olayi_ata(cur, olay_id)

                aciklama = (
                    f"Analist {analist_id} pasiflestirildi. "
                    + (f"Yeni analist ID: {yeni_id}" if yeni_id is not None
                       else "Uygun analist yok; olay beklemede.")
                )

                cur.execute(HAREKET_SORGUSU, (
                    olay_id, yonetici_id, YENIDEN_ATANDI, aciklama
                ))
                cur.fetchone()


def analist_uzmanliklarini_guncelle(database_url, analist_id, uzmanliklar):
    """Analistin uzmanlık kümesini verilen listeye eşitler: eksikleri ekler, fazlaları çıkarır (tek transaction).

    Boş liste geçerlidir (analist hiçbir türde uzman değildir; yeni olay almaz). Yalnızca fark uygulanır:
    değişmeyen uzmanlık satırlarına dokunulmaz. Açık olaylar etkilenmez.
    """
    analist_id = _kimlik_dogrula(analist_id, "analist_bulunamadi", "Analist bulunamadı.")
    hedef = set(uzmanliklari_dogrula(uzmanliklar))
    with psycopg.connect(database_url, connect_timeout=5) as conn:
        with conn.cursor() as cur:
            analisti_kilitle(cur, analist_id)
            cur.execute(UZMANLIK_OKU_SORGUSU, (analist_id,))
            mevcut = {satir[0] for satir in cur.fetchall()}
            for tur in sorted(hedef - mevcut):
                cur.execute(UZMANLIK_EKLE_SORGUSU, (analist_id, tur))
            for tur in sorted(mevcut - hedef):
                cur.execute(UZMANLIK_SIL_SORGUSU, (analist_id, tur))


def _olay_sozlugu(satir):
    kimlik, olay_turu, kaynak_ip, cihaz_adi, durum, analist, son_gorulme, kritiklik, tekrar = satir
    puan = oncelik_puani(kritiklik, tekrar)
    return {"id": kimlik, "olay_turu": olay_turu, "kaynak_ip": kaynak_ip, "cihaz_adi": cihaz_adi,
            "durum": durum, "atanan_kullanici": analist, "son_gorulme": son_gorulme,
            "tekrar_sayisi": tekrar, "oncelik_puani": puan, "oncelik": oncelik_seviyesi(puan)}


def yeniden_atanabilir_olaylari_getir(database_url, limit=YENIDEN_ATANABILIR_LIMITI):
    """Yeniden atanabilecek (atandi / inceleniyor) olaylar: önce yüksek öncelikli, eşitse son görülen önce
    (öncelik için src/api/oncelik.py). Kapatılmış ve beklemedeki olaylar yoktur."""
    with psycopg.connect(database_url, connect_timeout=5) as conn:
        satirlar = conn.execute(YENIDEN_ATANABILIR_SORGUSU, (ATANDI, INCELENIYOR, limit)).fetchall()
    return [_olay_sozlugu(satir) for satir in satirlar]


def yeniden_atanabilir_olay_getir(database_url, olay_id):
    """Tek olayın özeti. Olay yoksa olay_bulunamadi, kapatılmışsa olay_kapali, atanmamışsa olay_atanmamis."""
    olay_id = _kimlik_dogrula(olay_id, "olay_bulunamadi", "Olay bulunamadı.")
    with psycopg.connect(database_url, connect_timeout=5) as conn:
        satir = conn.execute(OLAY_OZETI_SORGUSU, (olay_id,)).fetchone()
    if satir is None:
        raise AnalistIslemHatasi("olay_bulunamadi", "Olay bulunamadı.")
    olay = _olay_sozlugu(satir)
    if olay["durum"] == KAPATILDI:
        raise AnalistIslemHatasi("olay_kapali", "Kapatılmış olay yeniden atanamaz.")
    if olay["durum"] not in (ATANDI, INCELENIYOR):
        raise AnalistIslemHatasi("olay_atanmamis", "Olay henüz bir analiste atanmamış; yeniden atanamaz.")
    return olay


def uygun_analistleri_getir(database_url, olay_id):
    """Olayın yeniden atanabileceği analistler: [{id, kullanici_adi, acik_olay}, ...] (en az yüklü önce).

    Yalnızca okur ve form listesini doldurur; seçim POST'ta olayi_yeniden_ata tarafından yeniden denetlenir.
    """
    olay_id = _kimlik_dogrula(olay_id, "olay_bulunamadi", "Olay bulunamadı.")
    with psycopg.connect(database_url, connect_timeout=5) as conn:
        satirlar = conn.execute(
            UYGUN_ANALIST_SORGUSU, (KAPATILDI, olay_id, ANALIST_YETKISI, KAPATILDI, AZAMI_ACIK_OLAY)
        ).fetchall()
    return [{"id": kimlik, "kullanici_adi": ad, "acik_olay": acik} for kimlik, ad, acik in satirlar]


def yeniden_atama_uygula(cur, olay_id, yonetici_id, yeni_analist_id):
    """Yeniden atamayı yapar (cursor'ı ÇAĞIRAN transaction'a bağlar; COMMIT/ROLLBACK çağıranındır).

    Sıra: kilit süresi -> yönetici doğrulama -> olay kilidi ve durum -> hedef analist kilidi ve uygunluk -> UPDATE ->
    geçmiş INSERT. Reddedilen işlemde hiçbir YAZMA yapılmaz. Kilit sırası hep "önce olay, sonra analist" olduğundan
    iki yeniden atama birbirini kilitleyemez; otomatik atama ise önce kendi olayını, sonra analistleri id sırasıyla
    kilitler (birbirini bekleyen döngü oluşmaz).
    Döndürür: {"hareket_id", "olay_id", "eski_analist", "yeni_analist", "durum", "olusturulma"}.
    """
    cur.execute(KILIT_SURESI_SORGUSU)

    # 1) Yapan kişi: var, yönetici ve aktif olmalı (yetki işlem anında veritabanından okunur).
    cur.execute(YONETICI_SORGUSU, (yonetici_id,))
    yonetici = cur.fetchone()
    if yonetici is None or yonetici[0] != YONETICI_YETKISI or not yonetici[1]:
        raise AnalistIslemHatasi("yetkisiz", "Bu işlem için yetkiniz yok.")

    # 2) Olayı kilitle ve durumunu denetle.
    cur.execute(OLAY_KILIDI_SORGUSU, (olay_id,))
    olay = cur.fetchone()
    if olay is None:
        raise AnalistIslemHatasi("olay_bulunamadi", "Olay bulunamadı.")
    olay_turu, durum, eski_id, eski_ad = olay
    if durum == KAPATILDI:
        raise AnalistIslemHatasi("olay_kapali", "Kapatılmış olay yeniden atanamaz.")
    if durum not in (ATANDI, INCELENIYOR) or eski_id is None:
        # 'beklemede': henüz kimseye atanmamış; yeniden atama değil, otomatik atama konusudur.
        raise AnalistIslemHatasi("olay_atanmamis", "Olay henüz bir analiste atanmamış; yeniden atanamaz.")

    # 3) Hedef analist: var, analist (yetki 0) ve aktif olmalı; satırı kilitlenir (otomatik atamayla sıraya girer).
    cur.execute(HEDEF_KILIDI_SORGUSU, (yeni_analist_id, ANALIST_YETKISI))
    hedef = cur.fetchone()
    if hedef is None or not hedef[1]:
        raise AnalistIslemHatasi("analist_uygun_degil", "Seçilen analist atama için uygun değil.")
    yeni_ad = hedef[0]
    if yeni_analist_id == eski_id:
        raise AnalistIslemHatasi("ayni_analist", "Olay zaten bu analistte.")
    cur.execute(UZMAN_MI_SORGUSU, (yeni_analist_id, olay_turu))
    if cur.fetchone() is None:
        raise AnalistIslemHatasi("uzman_degil", "Seçilen analist bu olay türünde uzman değil.")
    # Kilit alındıktan SONRA sayılır: aynı analiste aynı anda yapılan başka atamayı görür.
    cur.execute(ACIK_SAYIM_SORGUSU, (yeni_analist_id, KAPATILDI))
    if cur.fetchone()[0] >= AZAMI_ACIK_OLAY:
        raise AnalistIslemHatasi(
            "analist_dolu", f"Seçilen analistin {AZAMI_ACIK_OLAY} açık olayı var; yeni olay alamaz."
        )

    # 4) Atama + geçmiş, aynı transaction'da.
    cur.execute(YENIDEN_ATAMA_SORGUSU, (yeni_analist_id, ATANDI, olay_id, eski_id, ATANDI, INCELENIYOR))
    if cur.rowcount != 1:
        raise AnalistIslemHatasi("olay_kapali", "Olay bu işlem için uygun durumda değil.")
    aciklama = f"{eski_ad} -> {yeni_ad}"    # iki ad da veritabanından gelir (doğrulanmış kullanıcı adları)
    cur.execute(HAREKET_SORGUSU, (olay_id, yonetici_id, YENIDEN_ATANDI, aciklama))
    hareket_id, olusturulma = cur.fetchone()
    return {
        "hareket_id": hareket_id,
        "olay_id": olay_id,
        "eski_analist": eski_ad,
        "yeni_analist": yeni_ad,
        "durum": ATANDI,
        "olusturulma": olusturulma,
    }


def olayi_yeniden_ata(database_url, olay_id, yonetici_id, yeni_analist_id):
    """Açık (atandi / inceleniyor) bir olayı başka bir uygun analiste atar; işlem geçmişine 'yeniden_atandi' yazar.

    Uygun analist: aktif, analist (yetki 0), olayın türünde uzman, olayın şimdiki sahibi değil ve açık olay
    sayısı AZAMI_ACIK_OLAY'ın (5) altında. Kapatılmış olay yeniden atanamaz (olay_kapali). Olayın durumu
    'atandi'ya döner (yeni analist incelemeyi kendisi başlatır); eski analistin notları geçmişte kalır.
    Hata kodları: yetkisiz, olay_bulunamadi, olay_kapali, olay_atanmamis, analist_uygun_degil, ayni_analist,
    uzman_degil, analist_dolu.
    """
    yonetici_id = _kimlik_dogrula(yonetici_id, "yetkisiz", "Bu işlem için yetkiniz yok.")
    olay_id = _kimlik_dogrula(olay_id, "olay_bulunamadi", "Olay bulunamadı.")
    yeni_analist_id = _kimlik_dogrula(yeni_analist_id, "analist_uygun_degil", "Seçilen analist atama için uygun değil.")
    with psycopg.connect(database_url, connect_timeout=5) as conn:
        with conn.cursor() as cur:
            return yeniden_atama_uygula(cur, olay_id, yonetici_id, yeni_analist_id)
