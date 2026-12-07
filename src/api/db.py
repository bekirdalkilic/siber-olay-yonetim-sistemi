import hashlib
import logging
import os
from datetime import timezone

import psycopg

from src.api.atama import olay_ata

logger = logging.getLogger(__name__)

# Her iki sorguda da değerler %s ile AYRI gönderilir (parametreli sorgu):
# psycopg değeri SQL metnine yapıştırmaz, bu yüzden SQL injection olmaz.

# Cihaz adından id bulur. cihaz_adi UNIQUE olduğu için en fazla 1 satır döner.
CIHAZ_SORGUSU = "SELECT id FROM cihazlar WHERE cihaz_adi = %s"

# "Yoksa ekle, varsa güncelle" (upsert).
#  - ON CONFLICT (fingerprint): bu fingerprint zaten tabloda varsa hata verme...
#  - DO UPDATE: ...bunun yerine mevcut satırı güncelle.
#  - EXCLUDED: eklemeye çalıştığımız yeni satır; olaylar.xxx: tablodaki mevcut satır.
#  - LEAST/GREATEST: ilk_gorulme en erken, son_gorulme en geç zamanı korur.
#  - RETURNING: eklenen/güncellenen satırın id ve tekrar_sayisi'ni geri verir.
# Güncellenen sütunlar siber_api rolünün UPDATE yetkisi olan 3 sütunla sınırlıdır.
OLAY_SORGUSU = """
INSERT INTO olaylar
    (cihaz_id, kaynak_ip, hedef_ip, olay_turu, fingerprint,
     ilk_gorulme, son_gorulme, olay_zamani)
VALUES (%s, %s, %s, %s, %s, %s, %s, %s)
ON CONFLICT (fingerprint) DO UPDATE SET
    tekrar_sayisi = olaylar.tekrar_sayisi + 1,
    ilk_gorulme   = LEAST(olaylar.ilk_gorulme, EXCLUDED.ilk_gorulme),
    son_gorulme   = GREATEST(olaylar.son_gorulme, EXCLUDED.son_gorulme)
RETURNING id, tekrar_sayisi
"""

# Yönetici panelindeki olay listesi (sadece okur).
#  - JOIN: her olay satırını cihaz_id üzerinden cihazlar tablosundaki cihaz adıyla birleştirir.
#  - host(): IP'yi maskesiz metin yapar ("203.0.113.5"); hedef_ip NULL ise NULL kalır.
#  - ORDER BY: en son görülen olay en üstte; son_gorulme eşitse daha büyük id (daha yeni kayıt) önce.
#  - LIMIT %s: en fazla bu kadar satır (parametre olarak gönderilir).
OLAY_LISTE_SORGUSU = """
SELECT o.id, o.olay_turu, host(o.kaynak_ip), host(o.hedef_ip),
       c.cihaz_adi, o.son_gorulme, o.tekrar_sayisi
FROM olaylar AS o
JOIN cihazlar AS c ON c.id = o.cihaz_id
ORDER BY o.son_gorulme DESC, o.id DESC
LIMIT %s
"""
OLAY_LISTE_LIMITI = 50

# Yönetici listesinin DURUMLU hâli: aynı sorgu + olaylar.durum + atanan analistin kullanıcı adı.
# Yalnızca ANALYST_EVENTS_ENABLED açıkken kullanılır, çünkü olaylar.atanan_id ve olaylar.durum
# 002_olay_atama.sql ile eklenir (bayrak kapalıyken yukarıdaki sorgu eski şemada da çalışır).
#  - LEFT JOIN kullanicilar: atanmamış olayda atanan_id NULL'dur; INNER JOIN bu olayları listeden
#    düşürürdü. LEFT JOIN ile satır kalır ve k.kullanici_adi NULL gelir (sayfa "Atanmadı" yazar).
#  - kullanicilar tablosundan yalnızca kullanici_adi okunur (parola özeti vb. hiç seçilmez).
#  - kullanicilar.kullanici_adi UNIQUE ve k.id birincil anahtar: satır sayısı ve sıralama değişmez.
OLAY_LISTE_DURUMLU_SORGUSU = """
SELECT o.id, o.olay_turu, host(o.kaynak_ip), host(o.hedef_ip),
       c.cihaz_adi, o.son_gorulme, o.tekrar_sayisi,
       o.durum, k.kullanici_adi
FROM olaylar AS o
JOIN cihazlar AS c ON c.id = o.cihaz_id
LEFT JOIN kullanicilar AS k ON k.id = o.atanan_id
ORDER BY o.son_gorulme DESC, o.id DESC
LIMIT %s
"""

# Analist panelindeki "Bana Atanan Olaylar" listesi (sadece okur).
# Yönetici listesiyle aynı sıralama ve limit; fark: WHERE o.atanan_id = %s.
# Filtre SQL'de yapılır: başka analistin olayları Python'a hiç gelmez. Analist kimliği
# (ilk %s) web.py'de oturumdan çıkıp VERİTABANINDA doğrulanmış kullanıcının id'sidir.
# olaylar.atanan_id ve olaylar.durum sütunları 002_olay_atama.sql ile eklenir.
ANALIST_OLAY_SORGUSU = """
SELECT o.id, o.olay_turu, host(o.kaynak_ip), host(o.hedef_ip),
       c.cihaz_adi, o.durum, o.tekrar_sayisi, o.son_gorulme
FROM olaylar AS o
JOIN cihazlar AS c ON c.id = o.cihaz_id
WHERE o.atanan_id = %s
ORDER BY o.son_gorulme DESC, o.id DESC
LIMIT %s
"""

# Analistin tek bir olayının detayı (sadece okur).
# "WHERE o.id = %s AND o.atanan_id = %s": olay yalnızca bu analiste atanmışsa bulunur. Olay yoksa ya da
# başkasınınsa sorgu satır döndürmez; ikisi birbirinden ayırt edilemez (varlığı sızmaz).
# Parametre sırası: (olay_id, analist_id). Parmak izi (fingerprint) ve atanan_id seçilmez.
# olaylar.atanan_id ve olaylar.durum sütunları 002_olay_atama.sql ile eklenir.
OLAY_DETAY_SORGUSU = """
SELECT o.id, o.olay_turu, host(o.kaynak_ip), host(o.hedef_ip), c.cihaz_adi, o.durum,
       o.tekrar_sayisi, o.ilk_gorulme, o.son_gorulme, o.olay_zamani
FROM olaylar AS o
JOIN cihazlar AS c ON c.id = o.cihaz_id
WHERE o.id = %s AND o.atanan_id = %s
"""

# Olayın geçmişi (sadece okur), ESKİDEN YENİYE: önce zaman, eşitse id (003'teki indeksle aynı sıra).
#  - JOIN olaylar: sahiplik BU sorguda da doğrulanır (WHERE o.atanan_id = %s). Olay sorgusundan sonra
#    olay başkasına geçse bile geçmiş yanlış kişiye gösterilmez.
#  - JOIN kullanicilar: işlemi yapanın adı; parola_hash gibi diğer sütunlar seçilmez.
#  - LIMIT %s: sonsuz uzayan geçmiş sayfayı şişirmesin (kullanan fonksiyon sınırdan 1 fazlasını ister).
# Parametre sırası: (olay_id, analist_id, limit). olay_hareketleri tablosu 003_olay_hareketleri.sql ile gelir.
OLAY_GECMISI_SORGUSU = """
SELECT h.id, h.islem_turu, h.aciklama, k.kullanici_adi, h.olusturulma
FROM olay_hareketleri AS h
JOIN olaylar AS o ON o.id = h.olay_id
JOIN kullanicilar AS k ON k.id = h.kullanici_id
WHERE h.olay_id = %s AND o.atanan_id = %s
ORDER BY h.olusturulma ASC, h.id ASC
LIMIT %s
"""
OLAY_GECMISI_LIMITI = 500
EN_BUYUK_ID = 2**63 - 1    # PostgreSQL bigint sınırı: bunun üstü hiçbir kayıt olamaz


def parmak_izi_uret(cihaz_id, olay_turu, kaynak_ip, hedef_ip, olay_zamani):
    """Olayın günlük parmak izini (SHA-256, 64 küçük harfli hex) üretir.

    cihaz_id: olayı gören cihazın veritabanı numarası (int).
    olay_turu: "ssh_brute_force" ya da "port_scan".
    kaynak_ip: normalize edilmiş IP metni (olay_dogrula'dan gelir).
    hedef_ip: IP metni ya da None (SSH'ta olmayabilir; boş metin olarak katılır).
    olay_zamani: saat dilimli datetime. Gün, UTC'ye çevrilerek bulunur; böylece
        aynı anı farklı saat dilimleriyle gönderen iki istek aynı güne düşer.
    """
    gun = olay_zamani.astimezone(timezone.utc).date().isoformat()
    parcalar = [str(cihaz_id), olay_turu, kaynak_ip, hedef_ip or "", gun]
    return hashlib.sha256("|".join(parcalar).encode("utf-8")).hexdigest()


def cihaz_id_bul(cur, cihaz_adi):
    """cihaz_adi'na karşılık gelen cihaz id'sini döndürür; kayıtlı değilse None.

    cur: açık bir psycopg cursor'ı (SQL'i çalıştıran nesne).
    """
    cur.execute(CIHAZ_SORGUSU, (cihaz_adi,))
    satir = cur.fetchone()  # tek satır (id,) ya da hiç satır yoksa None
    if satir is None:
        return None
    return satir[0]


def olay_kaydet(cur, cihaz_id, olay):
    """Olayı ekler ya da (aynı parmak izi varsa) günceller; (olay_id, tekrar_sayisi) döner.

    cur: açık cursor. cihaz_id: cihaz_id_bul'dan gelen numara.
    olay: olay_dogrula'nın temiz sözlüğü (zamanlar saat dilimli datetime).
    """
    parmak_izi = parmak_izi_uret(
        cihaz_id,
        olay["olay_turu"],
        olay["kaynak_ip"],
        olay["hedef_ip"],
        olay["olay_zamani"],
    )
    cur.execute(
        OLAY_SORGUSU,
        (
            cihaz_id,
            olay["kaynak_ip"],
            olay["hedef_ip"],
            olay["olay_turu"],
            parmak_izi,
            olay["ilk_gorulme"],
            olay["olay_zamani"],  # son_gorulme: yeni olayda olay zamanıdır
            olay["olay_zamani"],
        ),
    )
    return cur.fetchone()


def otomatik_atama_acik_mi():
    """AUTO_ASSIGN_ENABLED ortam değişkeni AÇIKCA etkinleştirilmiş mi? Varsayılan: kapalı.

    "1", "true", "yes" ya da "on" (büyük/küçük harf fark etmez) açar. Değişken yoksa, boşsa
    ya da başka bir değerse (örn. "false", "evet") özellik kapalı kalır. Her çağrıda okunur.
    """
    return os.environ.get("AUTO_ASSIGN_ENABLED", "").strip().lower() in ("1", "true", "yes", "on")


def olayi_otomatik_ata(database_url, olay_id):
    """Kayıtlı yeni olayı olay_ata ile analiste atar; atanan analist id'si ya da None döner.

    Atama sırasında NE HATA ÇIKARSA ÇIKSIN (bağlantı, kilitlenme, beklenmeyen hata) hata
    yukarı fırlatılmaz: olay zaten kayıtlıdır ve API'nin başarılı yanıtı bozulmamalıdır.
    Olay "beklemede" kalır. Loga yalnızca olay id'si, hata sınıfı adı ve SQLSTATE yazılır;
    hata metni yazılmaz, çünkü içinde bağlantı bilgisi olabilir.
    """
    try:
        analist_id = olay_ata(database_url, olay_id)
    except Exception as hata:
        logger.error(
            "Otomatik atama başarısız, olay beklemede kaldı (olay_id: %s, hata: %s, sqlstate: %s)",
            olay_id,
            type(hata).__name__,
            getattr(hata, "sqlstate", None),
        )
        return None
    if analist_id is None:
        logger.info("Olay beklemede kaldı: uygun analist yok (olay_id: %s)", olay_id)
    else:
        logger.info("Olay atandı (olay_id: %s, analist_id: %s)", olay_id, analist_id)
    return analist_id


def olay_isle(database_url, olay):
    """Cihazı bulup olayı kaydeder. (olay_id, tekrar_sayisi) döner; cihaz yoksa None.

    database_url: bağlantı adresi. Parola URL içinde olabilir ya da boş bırakılıp
        libpq'nun ~/.pgpass dosyasından okunabilir. Hiçbir yere yazdırılmaz.
    olay: olay_dogrula'nın temiz sözlüğü.

    1. işlem (olay kaydı): "with psycopg.connect(...)" bloğu hatasız biterse COMMIT eder,
    içeride hata çıkarsa ROLLBACK eder (yarım kayıt kalmaz) ve bağlantıyı kapatır.
    Kayıt hataları psycopg.Error olarak yukarı (app.py'ye) fırlar.

    2. işlem (otomatik atama): kayıt COMMIT EDİLDİKTEN SONRA, AYRI bağlantı ve işlemle yapılır.
    Yalnızca AUTO_ASSIGN_ENABLED açıksa ve olay YENİ eklendiyse (tekrar_sayisi == 1) çalışır;
    tekrar eden olay yeniden atanmaz. Atama hatası olayı etkilemez (olayi_otomatik_ata).
    Dönüş değeri atamadan bağımsızdır.
    """
    with psycopg.connect(database_url, connect_timeout=5) as conn:
        with conn.cursor() as cur:
            cihaz_id = cihaz_id_bul(cur, olay["cihaz_adi"])
            if cihaz_id is None:
                return None
            sonuc = olay_kaydet(cur, cihaz_id, olay)
    # with bloğu bitti: olay kaydı COMMIT edildi ve bağlantı kapandı. Buradan sonraki hiçbir
    # hata kaydı geri alamaz.
    olay_id, tekrar_sayisi = sonuc
    if tekrar_sayisi == 1 and otomatik_atama_acik_mi():
        olayi_otomatik_ata(database_url, olay_id)
    return sonuc


def son_olaylari_getir(database_url, limit=OLAY_LISTE_LIMITI):
    """En son görülen olayları (cihaz adıyla birlikte) yeniden eskiye doğru döndürür.

    database_url: bağlantı adresi (olay_isle ile aynı). limit: en fazla kaç olay (varsayılan 50).
    Döndürür: sözlük listesi; olay yoksa boş liste. Her sözlükte id, olay_turu, kaynak_ip,
        hedef_ip (SSH'ta None), cihaz_adi, son_gorulme (saat dilimli datetime), tekrar_sayisi vardır.
    ANALYST_EVENTS_ENABLED açıksa (analist_olaylari_acik_mi) her sözlükte ayrıca durum (beklemede / atandi /
        inceleniyor / kapatildi) ve atanan_kullanici (atanan analistin kullanıcı adı; atanmamışsa None) bulunur
        ve olaylar.atanan_id ile kullanicilar.id LEFT JOIN ile eşleşir: atanmamış olaylar da listede kalır.
        Bayrak kapalıyken bu iki anahtar YOKTUR ve 002'ye hiç dokunulmaz (eski şemada da çalışır).
    Bayrak 002 uygulanmadan açılırsa psycopg.errors.UndefinedColumn yükselir (web.py 503 gösterir).
    Veritabanı hataları psycopg.Error olarak yukarı (web.py'ye) fırlar.
    """
    durumlu = analist_olaylari_acik_mi()
    sorgu = OLAY_LISTE_DURUMLU_SORGUSU if durumlu else OLAY_LISTE_SORGUSU
    with psycopg.connect(database_url, connect_timeout=5) as conn:
        satirlar = conn.execute(sorgu, (limit,)).fetchall()
    if durumlu:
        return [
            {
                "id": id_,
                "olay_turu": olay_turu,
                "kaynak_ip": kaynak_ip,
                "hedef_ip": hedef_ip,
                "cihaz_adi": cihaz_adi,
                "son_gorulme": son_gorulme,
                "tekrar_sayisi": tekrar_sayisi,
                "durum": durum,
                "atanan_kullanici": atanan_kullanici,
            }
            for (id_, olay_turu, kaynak_ip, hedef_ip, cihaz_adi, son_gorulme, tekrar_sayisi,
                 durum, atanan_kullanici) in satirlar
        ]
    return [
        {
            "id": id_,
            "olay_turu": olay_turu,
            "kaynak_ip": kaynak_ip,
            "hedef_ip": hedef_ip,
            "cihaz_adi": cihaz_adi,
            "son_gorulme": son_gorulme,
            "tekrar_sayisi": tekrar_sayisi,
        }
        for id_, olay_turu, kaynak_ip, hedef_ip, cihaz_adi, son_gorulme, tekrar_sayisi in satirlar
    ]


def analist_olaylari_acik_mi():
    """ANALYST_EVENTS_ENABLED ortam değişkeni AÇIKCA etkinleştirilmiş mi? Varsayılan: kapalı.

    "1", "true", "yes" ya da "on" (büyük/küçük harf fark etmez) açar. Değişken yoksa, boşsa ya da
    başka bir değerse (örn. "false", "evet") kapalı kalır. Her çağrıda okunur.
    Kapalıyken /analist yeni şemaya (002_olay_atama.sql) hiç sorgu atmaz; bayrak, 002 henüz
    uygulanmamış bir veritabanında yanlışlıkla açılmasın diye vardır. AUTO_ASSIGN_ENABLED'dan bağımsızdır.
    """
    return os.environ.get("ANALYST_EVENTS_ENABLED", "").strip().lower() in ("1", "true", "yes", "on")


def analistin_olaylarini_getir(database_url, analist_id, limit=OLAY_LISTE_LIMITI):
    """Yalnızca bu analiste atanmış olayları (cihaz adıyla) yeniden eskiye doğru döndürür.

    database_url: bağlantı adresi (olay_isle ile aynı).
    analist_id: analistin kullanıcı id'si (int). web.py'de oturumdan ve veritabanından doğrulanmış
        kullanıcıdan gelir; URL, form ya da query parametresinden ASLA alınmaz.
    limit: en fazla kaç olay (varsayılan 50).
    Döndürür: sözlük listesi; atanmış olay yoksa boş liste. Her sözlükte id, olay_turu, kaynak_ip,
        hedef_ip (SSH'ta None), cihaz_adi, durum, tekrar_sayisi, son_gorulme (saat dilimli datetime) vardır.
    analist_id tam sayı değilse ValueError yükselir ve veritabanına bağlanılmaz.
    Veritabanı hataları psycopg.Error olarak yukarı (web.py'ye) fırlar.
    """
    if not isinstance(analist_id, int) or isinstance(analist_id, bool):
        raise ValueError("analist_id tam sayı olmalı")
    with psycopg.connect(database_url, connect_timeout=5) as conn:
        satirlar = conn.execute(ANALIST_OLAY_SORGUSU, (analist_id, limit)).fetchall()
    return [
        {
            "id": id_,
            "olay_turu": olay_turu,
            "kaynak_ip": kaynak_ip,
            "hedef_ip": hedef_ip,
            "cihaz_adi": cihaz_adi,
            "durum": durum,
            "tekrar_sayisi": tekrar_sayisi,
            "son_gorulme": son_gorulme,
        }
        for id_, olay_turu, kaynak_ip, hedef_ip, cihaz_adi, durum, tekrar_sayisi, son_gorulme in satirlar
    ]


def _tam_sayi_mi(deger):
    return isinstance(deger, int) and not isinstance(deger, bool)


def analistin_olay_detayini_getir(database_url, analist_id, olay_id, gecmis_limiti=OLAY_GECMISI_LIMITI):
    """Analistin KENDİNE atanmış tek bir olayını ve geçmişini döndürür; olay yoksa ya da başkasınınsa None.

    database_url: bağlantı adresi (olay_isle ile aynı).
    analist_id: analistin kullanıcı id'si (int). web.py'de oturumdan ve veritabanından doğrulanmış
        kullanıcıdan gelir; URL, form ya da query parametresinden ASLA alınmaz.
    olay_id: URL'den gelen olay numarası (int). Tek başına yetki sağlamaz: sorgu atanan_id ile de süzer.
    gecmis_limiti: geçmişten en fazla kaç kayıt gösterilsin (varsayılan 500).
    Döndürür: None ya da
        {"olay": {id, olay_turu, kaynak_ip, hedef_ip (SSH'ta None), cihaz_adi, durum, tekrar_sayisi,
                  ilk_gorulme, son_gorulme, olay_zamani},
         "hareketler": [{id, islem_turu, aciklama (None olabilir), kullanici_adi, olusturulma}, ...]  eskiden yeniye,
         "hareketler_kisaltildi": True ise geçmiş sınırdan uzun; en eski kayıtlar gösterilir}.
    Kimlikler tam sayı değilse ya da gecmis_limiti pozitif tam sayı değilse ValueError (veritabanına bağlanılmaz).
    Kimlik bigint aralığı dışındaysa (örn. 10**30) böyle bir olay olamaz: bağlanmadan None döner. Aksi halde
    PostgreSQL "sayı aralık dışı" hatası verir ve sayfa 404 yerine 503 olurdu.
    Veritabanı hataları psycopg.Error olarak yukarı (web.py'ye) fırlar.

    İki sorgu da TEK bağlantıda, SALT OKUNUR ve REPEATABLE READ işlemde çalışır: bu fonksiyon yazamaz, ve olay ile
    geçmişi aynı anki tutarlı görüntüden okunur (araya giren bir işlem ikisini birbirinden ayırmaz).
    """
    if not _tam_sayi_mi(analist_id) or not _tam_sayi_mi(olay_id):
        raise ValueError("analist_id ve olay_id tam sayı olmalı")
    if not _tam_sayi_mi(gecmis_limiti) or gecmis_limiti < 1:
        raise ValueError("gecmis_limiti pozitif tam sayı olmalı")
    if not (1 <= analist_id <= EN_BUYUK_ID and 1 <= olay_id <= EN_BUYUK_ID):
        return None
    with psycopg.connect(database_url, connect_timeout=5) as conn:
        conn.read_only = True
        conn.isolation_level = psycopg.IsolationLevel.REPEATABLE_READ
        olay = conn.execute(OLAY_DETAY_SORGUSU, (olay_id, analist_id)).fetchone()
        if olay is None:
            return None            # yok ya da başkasının: geçmişe hiç bakılmaz
        # Bir fazlasını iste: fazla satır geldiyse geçmiş sınırdan uzundur.
        satirlar = conn.execute(OLAY_GECMISI_SORGUSU, (olay_id, analist_id, gecmis_limiti + 1)).fetchall()
    kisaltildi = len(satirlar) > gecmis_limiti
    (id_, olay_turu, kaynak_ip, hedef_ip, cihaz_adi, durum, tekrar_sayisi,
     ilk_gorulme, son_gorulme, olay_zamani) = olay
    return {
        "olay": {
            "id": id_, "olay_turu": olay_turu, "kaynak_ip": kaynak_ip, "hedef_ip": hedef_ip,
            "cihaz_adi": cihaz_adi, "durum": durum, "tekrar_sayisi": tekrar_sayisi,
            "ilk_gorulme": ilk_gorulme, "son_gorulme": son_gorulme, "olay_zamani": olay_zamani,
        },
        "hareketler": [
            {"id": h_id, "islem_turu": islem_turu, "aciklama": aciklama,
             "kullanici_adi": kullanici_adi, "olusturulma": olusturulma}
            for h_id, islem_turu, aciklama, kullanici_adi, olusturulma in satirlar[:gecmis_limiti]
        ],
        "hareketler_kisaltildi": kisaltildi,
    }
