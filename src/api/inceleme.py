"""Analistin olay inceleme işlemleri: incelemeye başlama, not ekleme ve kapatma.

Kullanım (route'lar sonraki aşamada bu işlevleri çağıracak):

    incelemeye_basla(database_url, olay_id, kullanici_id, aciklama=None)   atandi    -> inceleniyor
    not_ekle(database_url, olay_id, kullanici_id, aciklama)                 inceleniyor (durum değişmez)
    olayi_kapat(database_url, olay_id, kullanici_id, aciklama)              inceleniyor -> kapatildi

kullanici_id, web katmanında oturumdan çıkıp VERİTABANINDA doğrulanmış kullanıcının id'si olmalıdır;
URL, form ya da query parametresinden ALINMAZ. Her işlev kendi bağlantısını açar ve TEK transaction'da çalışır:
olaylar.durum güncellemesi ile olay_hareketleri kaydı birlikte COMMIT edilir ya da birlikte geri alınır.

Dönüş: {"hareket_id", "olay_id", "islem_turu", "durum" (işlemden sonraki durum), "olusturulma"}.

Hatalar iki türlüdür:
  - OlayIslemHatasi: iş kuralı reddi. "kod" alanı route'un HTTP yanıtını seçmesi içindir:
        gecersiz_aciklama  açıklama boş/uzun/geçersiz            -> 422
        yetkisiz           kullanıcı yok, pasif ya da analist değil -> 403
        olay_bulunamadi    olay yok YA DA başka analistin          -> 404 (ikisi ayırt edilemez)
        gecersiz_durum     olay bu işlem için uygun durumda değil   -> 409 (tekrarlanan işlemler de buraya düşer)
    Mesajlar sabittir; kullanıcının gönderdiği değeri ya da veritabanı ayrıntısını içermez.
  - psycopg.Error: bağlantı/veritabanı hatası (kilit beklemesi dolması, deadlock dahil). Yutulmaz, aynen yukarı çıkar;
    route 503'e çevirmelidir. Bu modül hiçbir şey yazdırmaz ve kaydetmez, böylece gizli bilgi sızmaz.
  - ValueError: programlama hatası (kimlik tam sayı değil, bilinmeyen işlem türü).
"""
import unicodedata

import psycopg

from src.api.atama import ANALIST_YETKISI, ATANDI, KAPATILDI

INCELENIYOR = "inceleniyor"
ACIKLAMA_AZAMI = 2000      # olay_hareketleri.aciklama için karakter sınırı (003'teki CHECK ile aynı)
EN_BUYUK_ID = 2**63 - 1    # PostgreSQL bigint sınırı: bunun üstü hiçbir kayıt olamaz

# Her işlem türü için kural: (işlemden ÖNCE olayın olması gereken durum, işlemden SONRAKİ durum, açıklama zorunlu mu).
# Yeni durum None ise olayın durumu değişmez (not eklemek durumu değiştirmez).
KURALLAR = {
    "incelemeye_baslandi": (ATANDI, INCELENIYOR, False),
    "not_eklendi": (INCELENIYOR, None, True),
    "kapatildi": (INCELENIYOR, KAPATILDI, True),
}


class OlayIslemHatasi(Exception):
    """İş kuralı reddi. kod: route için kararlı kısa ad; mesaj: kullanıcıya gösterilebilecek sabit Türkçe metin."""

    def __init__(self, kod, mesaj):
        super().__init__(mesaj)
        self.kod = kod
        self.mesaj = mesaj


def _hata_gecersiz_aciklama(mesaj):
    return OlayIslemHatasi("gecersiz_aciklama", mesaj)


# Sorgularda değerler %s ile AYRI gönderilir (parametreli sorgu); SQL metnine hiçbir değer yapıştırılmaz.

# Kilit beklemesi uzarsa (başka bir işlem olayı tutuyorsa) istek sonsuza kadar asılı kalmasın:
# 5 saniyede LockNotAvailable hatası verir, işlem geri alınır. SET LOCAL yalnızca bu transaction için geçerlidir.
KILIT_SURESI_SORGUSU = "SET LOCAL lock_timeout = '5s'"

# 1) İşlemi yapan kullanıcı: yetki ve aktiflik AYNI transaction içinde, işlem anında okunur.
KULLANICI_SORGUSU = "SELECT yetki, aktif_mi FROM kullanicilar WHERE id = %s"

# 2) Olay satırını KİLİTLER. "WHERE ... atanan_id = %s": yalnızca kullanıcının KENDİ olayı bulunur; olay yoksa ya da
# başkasınınsa satır dönmez (ikisi aynı sonuç). FOR UPDATE: bu transaction bitene kadar aynı olay üzerinde başka işlem
# (ikinci tıklama, otomatik atama...) bekler; sırası gelince GÜNCEL durumu görür. Böylece iki işlem aynı anda
# "kapat" derse ikincisi kapanmış olayı görüp reddedilir.
OLAY_KILIDI_SORGUSU = """
SELECT durum FROM olaylar
WHERE id = %s AND atanan_id = %s
FOR UPDATE
"""

# 3) Durum güncellemesi. "AND durum = %s": olay beklenen durumdaysa güncellenir (kilit zaten bunu garanti eder;
# bu koşul ikinci güvencedir). Yalnızca durum sütunu değişir (siber_api'nin UPDATE yetkisi de bununla sınırlıdır).
DURUM_GUNCELLEME_SORGUSU = """
UPDATE olaylar
SET durum = %s
WHERE id = %s AND atanan_id = %s AND durum = %s
"""

# 4) Geçmiş kaydı. id ve olusturulma veritabanı tarafından verilir. Değerler 003'teki CHECK kurallarından da geçer.
HAREKET_SORGUSU = """
INSERT INTO olay_hareketleri (olay_id, kullanici_id, islem_turu, aciklama)
VALUES (%s, %s, %s, %s)
RETURNING id, olusturulma
"""


def aciklama_temizle(aciklama, zorunlu):
    """Açıklamayı doğrular ve temizlenmiş halini döndürür; geçersizse OlayIslemHatasi("gecersiz_aciklama").

    aciklama: kullanıcının yazdığı metin (ya da None). zorunlu: açıklama olmadan işlem yapılamıyor mu?
    Kurallar: baştaki/sondaki boşluk ve satır sonları atılır; kalan metin en fazla 2000 KARAKTER olabilir
    (bayt değil); en az bir görünür karakter bulunmalı (yalnızca boşluk ya da görünmez karakter olmaz);
    NUL ve diğer denetim karakterleri (satır sonu ve sekme hariç) olmaz.
    Boş metin: zorunluysa hata, değilse None döner (None = "açıklama yok", veritabanında NULL).
    """
    if aciklama is None:
        metin = ""
    elif isinstance(aciklama, str):
        metin = aciklama.strip()
    else:
        raise _hata_gecersiz_aciklama("Açıklama metin olmalı.")

    if metin == "":
        if zorunlu:
            raise _hata_gecersiz_aciklama("Açıklama boş olamaz.")
        return None
    if len(metin) > ACIKLAMA_AZAMI:
        raise _hata_gecersiz_aciklama(f"Açıklama en fazla {ACIKLAMA_AZAMI} karakter olabilir.")
    # "Cc" = denetim karakterleri (NUL, ESC, DEL...). Satır sonu ve sekme serbest.
    if any(unicodedata.category(harf) == "Cc" and harf not in "\t\n\r" for harf in metin):
        raise _hata_gecersiz_aciklama("Açıklama geçersiz karakter içeriyor.")
    # Yalnızca görünmez karakterlerden (örn. sıfır genişlikli boşluk) oluşan metin "boş" sayılır.
    if not any(harf.isprintable() and not harf.isspace() for harf in metin):
        raise _hata_gecersiz_aciklama("Açıklama boş olamaz.")
    try:
        metin.encode("utf-8")      # çift olmayan vekil (surrogate) karakterler PostgreSQL'e gönderilemez
    except UnicodeEncodeError:
        raise _hata_gecersiz_aciklama("Açıklama geçersiz karakter içeriyor.") from None
    return metin


def _tam_sayi_mi(deger):
    return isinstance(deger, int) and not isinstance(deger, bool)


def girdiyi_dogrula(islem_turu, olay_id, kullanici_id, aciklama):
    """Veritabanına gitmeden girdiyi denetler; temizlenmiş açıklamayı döndürür.

    ValueError: işlem türü bilinmiyor ya da kimlikler tam sayı değil (programlama hatası).
    OlayIslemHatasi: açıklama geçersiz (gecersiz_aciklama); kimlik bigint aralığı dışında
    (olay_bulunamadi / yetkisiz: böyle bir kayıt olamaz).
    """
    if islem_turu not in KURALLAR:
        raise ValueError("bilinmeyen islem_turu")
    if not _tam_sayi_mi(olay_id) or not _tam_sayi_mi(kullanici_id):
        raise ValueError("olay_id ve kullanici_id tam sayı olmalı")
    _, _, zorunlu = KURALLAR[islem_turu]
    temiz = aciklama_temizle(aciklama, zorunlu)
    if not 1 <= olay_id <= EN_BUYUK_ID:
        raise OlayIslemHatasi("olay_bulunamadi", "Olay bulunamadı.")
    if not 1 <= kullanici_id <= EN_BUYUK_ID:
        raise OlayIslemHatasi("yetkisiz", "Bu işlem için yetkiniz yok.")
    return temiz


def islemi_uygula(cur, islem_turu, olay_id, kullanici_id, aciklama=None):
    """Tek bir işlemi (durum güncellemesi + geçmiş kaydı) uygular; sonuç sözlüğünü döndürür.

    cur: açık psycopg cursor'ı. Transaction'ı ÇAĞIRAN yönetir (atama.olayi_ata ile aynı yöntem): kilitler ve
        yazılanlar çağıran COMMIT edene kadar sürer; hata olursa ya da çağıran ROLLBACK ederse hepsi geri alınır.
    Sıra (her adım bir öncekinden sonra): kilit süresi, kullanıcı doğrulama, olay satırını KİLİTLEME ve durum
    kontrolü, durum UPDATE'i (gerekiyorsa), geçmiş INSERT'i. Reddedilen işlemde bu adımlardan hiçbir YAZMA yapılmaz.
    """
    aciklama = girdiyi_dogrula(islem_turu, olay_id, kullanici_id, aciklama)
    gerekli_durum, yeni_durum, _ = KURALLAR[islem_turu]

    cur.execute(KILIT_SURESI_SORGUSU)

    # 1) Kullanıcı: var olmalı, analist (yetki 0) ve aktif olmalı. Olay satırına dokunmadan önce reddedilir.
    cur.execute(KULLANICI_SORGUSU, (kullanici_id,))
    kullanici = cur.fetchone()
    if kullanici is None or kullanici[0] != ANALIST_YETKISI or not kullanici[1]:
        raise OlayIslemHatasi("yetkisiz", "Bu işlem için yetkiniz yok.")

    # 2) Olayı kilitle. Satır yoksa: olay yok ya da başkasına atanmış (aynı hata: varlığı sızdırmaz).
    cur.execute(OLAY_KILIDI_SORGUSU, (olay_id, kullanici_id))
    olay = cur.fetchone()
    if olay is None:
        raise OlayIslemHatasi("olay_bulunamadi", "Olay bulunamadı.")
    mevcut_durum = olay[0]
    if mevcut_durum != gerekli_durum:
        # Kapanmış olay, tekrarlanan başlatma/kapatma ve yanlış sıra buraya düşer.
        raise OlayIslemHatasi("gecersiz_durum", "Olay bu işlem için uygun durumda değil.")

    # 3) Durum değişecekse güncelle (not eklemede durum değişmez).
    if yeni_durum is not None:
        cur.execute(DURUM_GUNCELLEME_SORGUSU, (yeni_durum, olay_id, kullanici_id, gerekli_durum))
        if cur.rowcount != 1:
            raise OlayIslemHatasi("gecersiz_durum", "Olay bu işlem için uygun durumda değil.")

    # 4) Geçmiş kaydı: aynı transaction'da. Bu adım hata verirse yukarıdaki UPDATE de geri alınır.
    cur.execute(HAREKET_SORGUSU, (olay_id, kullanici_id, islem_turu, aciklama))
    hareket_id, olusturulma = cur.fetchone()
    return {
        "hareket_id": hareket_id,
        "olay_id": olay_id,
        "islem_turu": islem_turu,
        "durum": yeni_durum if yeni_durum is not None else mevcut_durum,
        "olusturulma": olusturulma,
    }


def _islem_yap(database_url, islem_turu, olay_id, kullanici_id, aciklama):
    """Girdiyi (bağlantı açmadan) doğrular, sonra bağlantı açıp işlemi tek transaction'da uygular.

    "with psycopg.connect(...)" bloğu hatasız biterse COMMIT eder; içeride herhangi bir hata (iş kuralı reddi dahil)
    çıkarsa ROLLBACK eder ve bağlantıyı kapatır. database_url hiçbir yere yazdırılmaz.
    """
    aciklama = girdiyi_dogrula(islem_turu, olay_id, kullanici_id, aciklama)
    with psycopg.connect(database_url, connect_timeout=5) as conn:
        with conn.cursor() as cur:
            return islemi_uygula(cur, islem_turu, olay_id, kullanici_id, aciklama)


def incelemeye_basla(database_url, olay_id, kullanici_id, aciklama=None):
    """Kullanıcının KENDİNE atanmış 'atandi' durumundaki olayını 'inceleniyor' durumuna geçirir (açıklama isteğe bağlı)."""
    return _islem_yap(database_url, "incelemeye_baslandi", olay_id, kullanici_id, aciklama)


def not_ekle(database_url, olay_id, kullanici_id, aciklama):
    """'inceleniyor' durumundaki kendi olayına not ekler (1-2000 karakter, boş olamaz). Durum değişmez."""
    return _islem_yap(database_url, "not_eklendi", olay_id, kullanici_id, aciklama)


def olayi_kapat(database_url, olay_id, kullanici_id, aciklama):
    """'inceleniyor' durumundaki kendi olayını zorunlu kapanış açıklamasıyla 'kapatildi' durumuna geçirir.

    Kapanan olay bir daha değiştirilemez (incelemeye başlama, not ve kapatma 'gecersiz_durum' ile reddedilir).
    """
    return _islem_yap(database_url, "kapatildi", olay_id, kullanici_id, aciklama)
