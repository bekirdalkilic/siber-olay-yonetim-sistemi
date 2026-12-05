import psycopg

AZAMI_ACIK_OLAY = 5  # bir analistin aynı anda sahip olabileceği en fazla açık olay

# Olay durumları (olaylar.durum) ve analist yetkisi (kullanicilar.yetki). Değerler SQL'e
# metin olarak YAZILMAZ, %s ile ayrı gönderilir (parametreli sorgu); adlar burada tek yerde durur.
BEKLEMEDE = "beklemede"
ATANDI = "atandi"
KAPATILDI = "kapatildi"
ANALIST_YETKISI = 0

# 1) Olay satırını KİLİTLER. FOR UPDATE: bu işlem bitene kadar başka işlem bu olayı
# değiştiremez; aynı olay için ikinci bir atama denemesi burada bekler. Olay beklemede
# değilse (yok, zaten atanmış ya da kapatılmış) satır dönmez ve atama yapılmaz.
OLAY_KILIDI_SORGUSU = """
SELECT olay_turu FROM olaylar
WHERE id = %s AND durum = %s
FOR UPDATE
"""

# 2) Aday analistlerin satırlarını KİLİTLER. Aday = aktif, analist (yetki 0) ve bu olay
# türünde uzman. ORDER BY k.id: kilitler HER ZAMAN küçük id'den büyüğe alınır; böylece iki
# işlem aynı analistleri ters sırayla kilitleyip birbirini bekleyemez (kilitlenme/deadlock olmaz).
# Bu kilit "analist sayımı"nı sıraya sokar: ikinci işlem, ilki bitirene kadar burada bekler.
ADAY_KILIDI_SORGUSU = """
SELECT k.id
FROM kullanicilar AS k
WHERE k.aktif_mi
  AND k.yetki = %s
  AND EXISTS (SELECT 1 FROM analist_uzmanliklari AS u
              WHERE u.kullanici_id = k.id AND u.olay_turu = %s)
ORDER BY k.id
FOR UPDATE OF k
"""

# 3) Adayların açık olay sayısı: kapatılmamış olaylar. Açığı olmayan analist sonuçta görünmez
# (sayı 0 kabul edilir). Kilit alındıktan SONRA çalıştığı için başka işlemin yeni atamasını görür.
ACIK_SAYIM_SORGUSU = """
SELECT atanan_id, count(*)
FROM olaylar
WHERE atanan_id = ANY(%s) AND durum <> %s
GROUP BY atanan_id
"""

# 4) atanan_id ve durum AYNI UPDATE içinde değişir: yarım atama (biri dolu, biri boş) olmaz.
# "AND durum = beklemede": olay bu arada atanmışsa hiçbir satır güncellenmez.
ATAMA_SORGUSU = """
UPDATE olaylar
SET atanan_id = %s, durum = %s
WHERE id = %s AND durum = %s
"""


def analist_sec(adaylar, azami=AZAMI_ACIK_OLAY):
    """Adaylar arasından olayı alacak analistin kullanıcı id'sini döndürür; uygun yoksa None.

    adaylar: [(kullanici_id, acik_olay_sayisi), ...] listesi. Veritabanına DOKUNMAZ (saf fonksiyon).
    Kurallar: açık olay sayısı azami'ye ulaşmış aday uygun değildir. Uygunlar arasında
    en az açık olayı olan seçilir; eşitlikte küçük kullanıcı id'si kazanır.
    """
    uygunlar = [(sayi, kullanici_id) for kullanici_id, sayi in adaylar if sayi < azami]
    if not uygunlar:
        return None
    # Demetler soldan sağa karşılaştırılır: önce açık olay sayısı, eşitse kullanıcı id'si.
    sayi, kullanici_id = min(uygunlar)
    return kullanici_id


def olayi_ata(cur, olay_id):
    """Beklemedeki olayı uygun analiste atar; atanan analistin id'sini döndürür, atanamazsa None.

    cur: açık psycopg cursor'ı. İşlemi (transaction) ÇAĞIRAN yönetir: kilitler ve atama
        çağıran COMMIT edene kadar sürer, ROLLBACK ederse atama da geri alınır.
    None şu durumlarda döner: olay yok / zaten atanmış / kapatılmış, uygun analist yok,
    ya da uygun analistlerin hepsi 5 açık olayda. Bu durumlarda olay olduğu gibi kalır.
    """
    # 1) Olayı kilitle. Beklemede değilse ikinci kez atanmaz.
    cur.execute(OLAY_KILIDI_SORGUSU, (olay_id, BEKLEMEDE))
    satir = cur.fetchone()
    if satir is None:
        return None
    olay_turu = satir[0]

    # 2) Adayları id sırasıyla kilitle.
    cur.execute(ADAY_KILIDI_SORGUSU, (ANALIST_YETKISI, olay_turu))
    aday_idleri = [satir[0] for satir in cur.fetchall()]
    if not aday_idleri:
        return None

    # 3) Kilitler alındıktan sonra açık olayları say.
    cur.execute(ACIK_SAYIM_SORGUSU, (aday_idleri, KAPATILDI))
    acik_sayilari = dict(cur.fetchall())  # {analist_id: açık olay sayısı}; açığı olmayan yok
    adaylar = [(kimlik, acik_sayilari.get(kimlik, 0)) for kimlik in aday_idleri]

    # 4) Seç ve tek UPDATE ile ata.
    secilen = analist_sec(adaylar)
    if secilen is None:
        return None
    cur.execute(ATAMA_SORGUSU, (secilen, ATANDI, olay_id, BEKLEMEDE))
    if cur.rowcount != 1:
        return None
    return secilen


def olay_ata(database_url, olay_id):
    """Bağlantı açıp olayi_ata'yı tek işlemde çalıştırır; atanan analistin id'si ya da None.

    database_url: bağlantı adresi (db.olay_isle ile aynı). Hiçbir yere yazdırılmaz.
    Transaction: "with psycopg.connect(...)" bloğu hatasız biterse COMMIT eder, hata olursa
    ROLLBACK eder (yarım atama kalmaz). Bağlantı/veritabanı hataları psycopg.Error olarak
    yukarı fırlar; çağıran (sonraki aşamada db.py) bunu ele almalıdır.
    """
    with psycopg.connect(database_url, connect_timeout=5) as conn:
        with conn.cursor() as cur:
            return olayi_ata(cur, olay_id)
