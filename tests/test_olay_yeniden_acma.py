"""Kapatılmış olayın yeni tespitle otomatik yeniden açılması (db.kapali_olayi_yeniden_ac, olay_kaydet, olay_isle).

Bölüm 1: sahte imleç (veritabanı gerekmez). Bölüm 2: gerçek SQL ve eşzamanlılık; TEST_DATABASE_URL (siber_api) ve
TEST_ADMIN_DATABASE_URL gerekir, 005 uygulanmamışsa atlanır; AYRI test veritabanında çalıştırın. Bölüm 3: 005 OLMAYAN
veritabanında olay alımının bozulmadığını sınar (TEST_MIGRATION_ADMIN_URL ile kendi geçici veritabanını kurar).
Zamanlar sabit bir güne bağlanır (kapanış zamanı yönetici hesabıyla açıkça yazılır); saate bağlı kırılganlık yoktur.
"""
import os
import random
import threading
import uuid
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
from pathlib import Path

import psycopg
import pytest

from src.api import db
from src.api.db import (
    OlayKaydi,
    YENIDEN_ACILMA_ACIKLAMASI,
    kapali_olayi_yeniden_ac,
    olay_isle,
    olay_kaydet,
)

GUN = datetime(2026, 6, 15, tzinfo=timezone.utc)
KAPANIS = GUN + timedelta(hours=11)
IKINCI_KAPANIS = GUN + timedelta(hours=13)
FP = "a" * 64


@pytest.fixture(autouse=True)
def ortam_temiz(monkeypatch):
    monkeypatch.delenv("AUTO_ASSIGN_ENABLED", raising=False)


# ---------- Bölüm 1: sahte imleç ----------

class SahteImlec:
    def __init__(self, sonuclar, rowcount=1):
        self.sonuclar, self.rowcount, self.cagrilar, self._son = list(sonuclar), rowcount, [], None

    def execute(self, sorgu, parametreler=None):
        self.cagrilar.append((sorgu, parametreler))
        self._son = self.sonuclar.pop(0) if self.sonuclar else None

    def fetchone(self):
        return self._son


def yazanlar(imlec):
    return [c for c in imlec.cagrilar if c[0].lstrip().startswith(("UPDATE", "INSERT"))]


def test_olay_yoksa_ya_da_kapali_degilse_hicbir_sey_yazilmaz():
    for satir in (None, (5, "beklemede", GUN), (5, "atandi", GUN), (5, "inceleniyor", GUN)):
        imlec = SahteImlec([satir])
        assert kapali_olayi_yeniden_ac(imlec, FP, GUN + timedelta(hours=20)) is False
        assert yazanlar(imlec) == [] and len(imlec.cagrilar) == 1
        assert "FOR UPDATE" in imlec.cagrilar[0][0]


def test_eski_ya_da_ayni_tespit_acmaz():
    imlec = SahteImlec([(5, "kapatildi", GUN + timedelta(hours=10))])
    assert kapali_olayi_yeniden_ac(imlec, FP, GUN + timedelta(hours=10)) is False     # aynı log yeniden işlendi
    assert kapali_olayi_yeniden_ac(SahteImlec([(5, "kapatildi", GUN + timedelta(hours=10))]), FP, GUN) is False
    assert yazanlar(imlec) == []


def test_kapanistan_once_olan_tespit_acmaz():
    imlec = SahteImlec([(5, "kapatildi", GUN + timedelta(hours=9)), (KAPANIS,)])
    assert kapali_olayi_yeniden_ac(imlec, FP, GUN + timedelta(hours=10)) is False
    assert yazanlar(imlec) == []


def test_kapanis_sonrasi_tespit_acar_dogru_sorgularla():
    imlec = SahteImlec([(5, "kapatildi", GUN + timedelta(hours=9)), (KAPANIS,), None, None])
    assert kapali_olayi_yeniden_ac(imlec, FP, GUN + timedelta(hours=12)) is True
    kilit, kapanis, guncelle, hareket = imlec.cagrilar
    assert kilit[1] == (FP,) and kapanis[1] == (5, "kapatildi")
    assert guncelle[1] == ("beklemede", None, 5, "kapatildi")               # atanan_id NULL, yalnız kapalıysa
    assert hareket[1] == (5, None, "yeniden_acildi", YENIDEN_ACILMA_ACIKLAMASI)   # kullanıcı YOK
    for sorgu, parametreler in imlec.cagrilar:
        assert "'" not in sorgu and parametreler is not None               # değer gömülü değil


def test_kapanis_kaydi_yoksa_yalniz_son_gorulme_kurali_uygulanir():
    imlec = SahteImlec([(5, "kapatildi", GUN), (None,), None, None])
    assert kapali_olayi_yeniden_ac(imlec, FP, GUN + timedelta(hours=1)) is True


def test_guncelleme_satir_etkilemezse_hareket_yazilmaz():
    imlec = SahteImlec([(5, "kapatildi", GUN), (KAPANIS,), None], rowcount=0)
    assert kapali_olayi_yeniden_ac(imlec, FP, GUN + timedelta(hours=12)) is False
    assert not any("olay_hareketleri" in c[0] and c[0].lstrip().startswith("INSERT") for c in imlec.cagrilar)


def test_olay_kaydet_bayrak_kapaliyken_eski_davranis_ek_sorgu_yok():
    class Imlec(SahteImlec):
        connection = None   # bayrak kapalıyken dokunulmamalı

    imlec = Imlec([(5, 2)])
    olay = {"olay_turu": "port_scan", "kaynak_ip": "1.2.3.4", "hedef_ip": "5.6.7.8", "ilk_gorulme": GUN,
            "olay_zamani": GUN}
    sonuc = olay_kaydet(imlec, 1, olay)
    assert sonuc == (5, 2) and sonuc.yeniden_acildi is False and isinstance(sonuc, OlayKaydi)
    assert len(imlec.cagrilar) == 1 and "ON CONFLICT" in imlec.cagrilar[0][0]


def test_yeniden_acma_sorgulari_ve_sabitleri():
    assert db.YENIDEN_ACILDI == "yeniden_acildi"
    assert "kullanici_id" in db.YENIDEN_ACMA_HAREKET_SORGUSU and "yeniden_acildi" not in db.YENIDEN_ACMA_HAREKET_SORGUSU
    assert "LEFT JOIN kullanicilar AS k ON k.id = h.kullanici_id" in db.OLAY_GECMISI_SORGUSU


def test_migrasyon_005_dosyasi_yikici_komut_ve_yetki_icermez():
    metin = (Path(__file__).resolve().parents[1] / "database/migrations/005_olay_yeniden_acma.sql").read_text(encoding="utf-8")
    govde = "\n".join(s for s in metin.splitlines() if not s.lstrip().startswith("--"))
    assert govde.count("BEGIN;") == 1 and govde.count("COMMIT;") == 1
    for yasak in ("GRANT", "DROP TABLE", "DROP COLUMN", "TRUNCATE", "DELETE FROM", "UPDATE public", "ALTER ROLE"):
        assert yasak not in govde
    assert "004" in metin and "DEĞİŞMEZ" in metin


# ---------- Bölüm 2: gerçek SQL ----------

TEST_URL = os.environ.get("TEST_DATABASE_URL")
ADMIN_URL = os.environ.get("TEST_ADMIN_DATABASE_URL")
MIG_URL = os.environ.get("TEST_MIGRATION_ADMIN_URL")
TEST_CIHAZ = "test-fw-01"
ON_EK = "yacma_"
SAHTE_HASH = "$argon2id$v=19$m=1024,t=1,p=1$c2FodGVfdHV6$c2FodGVfaGFzaF9kZWdlcmk"
SSH, PORT = "ssh_brute_force", "port_scan"

veritabani_gerekli = pytest.mark.skipif(not (TEST_URL and ADMIN_URL), reason="TEST_DATABASE_URL/TEST_ADMIN_DATABASE_URL yok")


@pytest.fixture
def ortam(monkeypatch):
    """Otomatik atama AÇIK; 005 yoksa atlanır. Üretilen olay/hesapları bitişte temizler."""
    with psycopg.connect(ADMIN_URL) as conn:
        var = conn.execute(
            "SELECT 1 FROM pg_constraint WHERE conrelid = to_regclass('public.olay_hareketleri')"
            " AND conname = 'olay_hareketleri_islem_turu_gecerli' AND pg_get_constraintdef(oid) LIKE '%yeniden_acildi%'"
        ).fetchone()
        baska = conn.execute(
            """SELECT count(*) FROM kullanicilar k WHERE k.aktif_mi AND k.yetki = 0
               AND EXISTS (SELECT 1 FROM analist_uzmanliklari u WHERE u.kullanici_id = k.id)""").fetchone()[0]
    if var is None:
        pytest.skip("005_olay_yeniden_acma.sql bu test veritabanına uygulanmamış")
    if baska:
        pytest.skip("Test veritabanında uzmanlığı olan başka aktif analist var; sonuçlar belirsiz olurdu.")
    monkeypatch.setenv("AUTO_ASSIGN_ENABLED", "true")
    s = type("Ortam", (), {})()
    s.kullanicilar, s.olaylar = [], []

    def analist(uzmanlik=(SSH, PORT), aktif=True):
        with psycopg.connect(ADMIN_URL) as conn:
            kimlik = conn.execute(
                "INSERT INTO kullanicilar (kullanici_adi, parola_hash, yetki, aktif_mi) VALUES (%s, %s, 0, %s) RETURNING id",
                (ON_EK + uuid.uuid4().hex[:12], SAHTE_HASH, aktif)).fetchone()[0]
            for tur in uzmanlik:
                conn.execute("INSERT INTO analist_uzmanliklari VALUES (%s, %s)", (kimlik, tur))
        s.kullanicilar.append(kimlik)
        return kimlik

    s.analist = analist
    s.ip = lambda: f"198.51.{random.randint(1, 254)}.{random.randint(1, 254)}"
    yield s
    with psycopg.connect(ADMIN_URL) as conn:
        conn.execute("DELETE FROM olay_hareketleri WHERE olay_id = ANY(%s)", (s.olaylar,))
        conn.execute("DELETE FROM olaylar WHERE id = ANY(%s)", (s.olaylar,))
        conn.execute("UPDATE kullanicilar SET aktif_mi = FALSE WHERE id = ANY(%s)", (s.kullanicilar,))


def tespit(ip, saat, tur=SSH, ilk=None):
    zaman = GUN + timedelta(hours=saat)
    return {"cihaz_adi": TEST_CIHAZ, "olay_turu": tur, "kaynak_ip": ip, "hedef_ip": "192.0.2.77" if tur == PORT else None,
            "ilk_gorulme": ilk or zaman, "olay_zamani": zaman}


def al(ortam, olay, url=None):
    olay_id, tekrar = olay_isle(url or TEST_URL, olay)
    if olay_id not in ortam.olaylar:
        ortam.olaylar.append(olay_id)
    return olay_id, tekrar


def durum(olay_id):
    with psycopg.connect(ADMIN_URL) as conn:
        return conn.execute("SELECT durum, atanan_id, tekrar_sayisi, ilk_gorulme, son_gorulme, fingerprint FROM olaylar"
                            " WHERE id = %s", (olay_id,)).fetchone()


def gecmis(olay_id):
    with psycopg.connect(ADMIN_URL) as conn:
        return conn.execute("SELECT islem_turu, kullanici_id, aciklama FROM olay_hareketleri WHERE olay_id = %s ORDER BY id",
                            (olay_id,)).fetchall()


def kapat(olay_id, analist, zaman=KAPANIS, gerekce="Gerekçe: yanlış alarm"):
    """Olayı yönetici hesabıyla kapatır; kapanış hareketini AÇIK bir zamanla yazar (saate bağlılık olmasın)."""
    with psycopg.connect(ADMIN_URL) as conn:
        conn.execute("UPDATE olaylar SET atanan_id = %s, durum = 'kapatildi' WHERE id = %s", (analist, olay_id))
        conn.execute("INSERT INTO olay_hareketleri (olay_id, kullanici_id, islem_turu, aciklama, olusturulma)"
                     " VALUES (%s, %s, 'incelemeye_baslandi', NULL, %s), (%s, %s, 'not_eklendi', 'eski not', %s),"
                     " (%s, %s, 'kapatildi', %s, %s)",
                     (olay_id, analist, zaman - timedelta(minutes=30), olay_id, analist, zaman - timedelta(minutes=10),
                      olay_id, analist, gerekce, zaman))


def kapali_olay(ortam, analist, saat=10, tur=SSH):
    ip = ortam.ip()
    olay_id, _ = al(ortam, tespit(ip, saat, tur))
    kapat(olay_id, analist)
    return ip, olay_id


@veritabani_gerekli
def test_kapali_olay_yeni_tespitle_acilir_ve_otomatik_atanir_gecmis_korunur(ortam):
    a = ortam.analist()
    ip, olay_id = kapali_olay(ortam, a)
    once = durum(olay_id)
    sonuc = al(ortam, tespit(ip, 12))
    assert sonuc == (olay_id, 2)                                           # aynı olay id
    d, atanan, tekrar, ilk, son, parmak = durum(olay_id)
    assert (d, atanan, tekrar) == ("atandi", a, 2)                         # yeniden atandı (tek uygun analist)
    assert parmak == once[5]                                               # fingerprint aynı
    assert ilk == once[3] and son == GUN + timedelta(hours=12)             # ilk korunur, son güncellenir
    h = gecmis(olay_id)
    assert [x[0] for x in h] == ["incelemeye_baslandi", "not_eklendi", "kapatildi", "yeniden_acildi"]
    assert h[2][2] == "Gerekçe: yanlış alarm" and h[1][2] == "eski not"    # eski gerekçe/not aynen
    assert h[3] == ("yeniden_acildi", None, YENIDEN_ACILMA_ACIKLAMASI)    # sistem hareketi: kullanıcı YOK


@veritabani_gerekli
def test_uygun_analist_yoksa_olay_beklemede_kalir(ortam):
    a = ortam.analist()
    ip, olay_id = kapali_olay(ortam, a)
    with psycopg.connect(ADMIN_URL) as conn:
        conn.execute("UPDATE kullanicilar SET aktif_mi = FALSE WHERE id = %s", (a,))
    al(ortam, tespit(ip, 12))
    d = durum(olay_id)
    assert (d[0], d[1], d[2]) == ("beklemede", None, 2)
    assert gecmis(olay_id)[-1][0] == "yeniden_acildi"


@veritabani_gerekli
def test_uzmanlik_aktiflik_ve_bes_olay_kurallari_korunur(ortam):
    eski = ortam.analist()
    ip, olay_id = kapali_olay(ortam, eski)
    with psycopg.connect(ADMIN_URL) as conn:
        conn.execute("UPDATE kullanicilar SET aktif_mi = FALSE WHERE id = %s", (eski,))
    uzman_degil = ortam.analist(uzmanlik=(PORT,))
    pasif = ortam.analist(aktif=False)
    dolu = ortam.analist()
    for _ in range(5):
        o, _ = al(ortam, tespit(ortam.ip(), 10))
        with psycopg.connect(ADMIN_URL) as conn:
            conn.execute("UPDATE olaylar SET atanan_id = %s, durum = 'atandi' WHERE id = %s", (dolu, o))
    al(ortam, tespit(ip, 12))
    assert durum(olay_id)[:2] == ("beklemede", None)                        # hiçbiri uygun değil
    uygun = ortam.analist()
    ip2, olay2 = kapali_olay(ortam, eski)
    al(ortam, tespit(ip2, 12))
    assert durum(olay2)[1] == uygun                                        # yalnız uygun analist
    assert uzman_degil not in (durum(olay2)[1],) and pasif != durum(olay2)[1] and dolu != durum(olay2)[1]


@veritabani_gerekli
@pytest.mark.parametrize("onceki", ["beklemede", "atandi", "inceleniyor"])
def test_acik_olaylarda_eski_tekillestirme_davranisi_korunur(ortam, onceki):
    a = ortam.analist()
    ip = ortam.ip()
    olay_id, _ = al(ortam, tespit(ip, 10))
    with psycopg.connect(ADMIN_URL) as conn:
        conn.execute("UPDATE olaylar SET atanan_id = %s, durum = %s WHERE id = %s",
                     (None if onceki == "beklemede" else a, onceki, olay_id))
        # Otomatik atama zaten çalışmış olabilir: durumu açıkça kurduk.
    sonuc = al(ortam, tespit(ip, 12))
    d = durum(olay_id)
    assert sonuc == (olay_id, 2) and (d[0], d[1]) == ("atandi" if onceki == "beklemede" else onceki, a)
    assert "yeniden_acildi" not in [x[0] for x in gecmis(olay_id)]


@veritabani_gerekli
def test_kapanistan_once_olan_gecikmis_log_olayi_acmaz_ama_sayilir(ortam):
    a = ortam.analist()
    ip, olay_id = kapali_olay(ortam, a)                                    # kapanış 11:00, son_gorulme 10:00
    al(ortam, tespit(ip, 10, ilk=GUN + timedelta(hours=9)))                # aynı log tekrar (10:00)
    al(ortam, tespit(ip, 10) | {"olay_zamani": GUN + timedelta(hours=10, minutes=30)})   # kapanıştan önce
    d = durum(olay_id)
    assert (d[0], d[1], d[2]) == ("kapatildi", a, 3)
    assert [x[0] for x in gecmis(olay_id)][-1] == "kapatildi"


@veritabani_gerekli
def test_ayni_logun_yeniden_islenmesi_acilmis_olayi_kapaliyken_tekrar_acmaz(ortam):
    a = ortam.analist()
    ip, olay_id = kapali_olay(ortam, a)
    al(ortam, tespit(ip, 12))                                              # gerçek yeni tespit: açılır
    assert durum(olay_id)[0] == "atandi"
    kapat(olay_id, a, zaman=IKINCI_KAPANIS)                                # tekrar kapatıldı (13:00)
    al(ortam, tespit(ip, 12))                                              # aynı log yeniden işlendi
    assert durum(olay_id)[0] == "kapatildi"
    assert [x[0] for x in gecmis(olay_id)].count("yeniden_acildi") == 1
    al(ortam, tespit(ip, 14))                                              # gerçekten yeni: yine açılır
    assert [x[0] for x in gecmis(olay_id)].count("yeniden_acildi") == 2


@veritabani_gerekli
def test_ozellik_kapaliyken_kapali_olay_acilmaz(ortam, monkeypatch):
    a = ortam.analist()
    ip, olay_id = kapali_olay(ortam, a)
    monkeypatch.setenv("AUTO_ASSIGN_ENABLED", "false")
    al(ortam, tespit(ip, 12))
    assert durum(olay_id)[0] == "kapatildi" and durum(olay_id)[2] == 2


@veritabani_gerekli
def test_yeniden_acilan_olayi_yeni_analist_gecmisiyle_gorur_sistem_satirinda_kullanici_yok(ortam):
    from src.api.db import analistin_olay_detayini_getir
    a = ortam.analist()
    ip, olay_id = kapali_olay(ortam, a)
    al(ortam, tespit(ip, 12))
    detay = analistin_olay_detayini_getir(TEST_URL, a, olay_id)
    assert [h["islem_turu"] for h in detay["hareketler"]][-1] == "yeniden_acildi"
    assert detay["hareketler"][-1]["kullanici_adi"] is None and detay["olay"]["durum"] == "atandi"


@veritabani_gerekli
def test_kisitlar_sistem_hareketi_yalniz_yeniden_acildi_icin_kullanicisiz(ortam):
    a = ortam.analist()
    _, olay_id = kapali_olay(ortam, a)
    with pytest.raises(psycopg.errors.CheckViolation):
        with psycopg.connect(TEST_URL) as conn:      # siber_api bile diğer türlerde NULL kullanıcı yazamaz
            conn.execute("INSERT INTO olay_hareketleri (olay_id, kullanici_id, islem_turu, aciklama)"
                         " VALUES (%s, NULL, 'not_eklendi', 'x')", (olay_id,))
    with pytest.raises(psycopg.errors.CheckViolation):
        with psycopg.connect(TEST_URL) as conn:      # yeniden_acildi gerçek kullanıcıya bağlanamaz
            conn.execute("INSERT INTO olay_hareketleri (olay_id, kullanici_id, islem_turu, aciklama)"
                         " VALUES (%s, %s, 'yeniden_acildi', 'x')", (olay_id, a))
    with pytest.raises(psycopg.errors.InsufficientPrivilege):
        with psycopg.connect(TEST_URL) as conn:      # geçmiş yine değiştirilemez
            conn.execute("UPDATE olay_hareketleri SET kullanici_id = %s WHERE olay_id = %s", (a, olay_id))


@veritabani_gerekli
def test_eszamanli_ayni_tespitte_tek_yeniden_acma_ve_tek_atama(ortam):
    a = ortam.analist()
    ip, olay_id = kapali_olay(ortam, a)
    kapi = threading.Barrier(8)

    def gonder(_):
        kapi.wait()
        return olay_isle(TEST_URL, tespit(ip, 12))

    with ThreadPoolExecutor(8) as havuz:
        sonuclar = list(havuz.map(gonder, range(8)))
    assert {s[0] for s in sonuclar} == {olay_id} and sorted(s[1] for s in sonuclar) == list(range(2, 10))
    d = durum(olay_id)
    assert (d[0], d[1], d[2]) == ("atandi", a, 9)
    assert [x[0] for x in gecmis(olay_id)].count("yeniden_acildi") == 1       # çift açılma yok
    with psycopg.connect(ADMIN_URL) as conn:
        assert conn.execute("SELECT count(*) FROM olaylar WHERE atanan_id = %s AND durum <> 'kapatildi'",
                            (a,)).fetchone()[0] == 1                          # tek atama, tutarlı sayım


@veritabani_gerekli
def test_eszamanli_yeniden_acma_ve_analist_kapatmasi_tutarli_kalir(ortam):
    """Olay yeniden açılırken başka bir işlem aynı olayı kapatmaya çalışırsa: durum/atama çelişmez (CHECK korur)."""
    a = ortam.analist()
    ip, olay_id = kapali_olay(ortam, a)
    kapi = threading.Barrier(2)

    def ac():
        kapi.wait()
        return olay_isle(TEST_URL, tespit(ip, 12))

    def yaz():
        kapi.wait()
        with psycopg.connect(ADMIN_URL) as conn:
            conn.execute("UPDATE olaylar SET tekrar_sayisi = tekrar_sayisi WHERE id = %s", (olay_id,))

    with ThreadPoolExecutor(2) as havuz:
        f1, f2 = havuz.submit(ac), havuz.submit(yaz)
        f1.result(), f2.result()
    d = durum(olay_id)
    assert (d[0] == "beklemede") == (d[1] is None)                            # tutarlılık kuralı bozulmadı
    assert [x[0] for x in gecmis(olay_id)].count("yeniden_acildi") == 1


# ---------- Bölüm 3: 005 uygulanmamış veritabanı ----------

@pytest.mark.skipif(not MIG_URL, reason="TEST_MIGRATION_ADMIN_URL yok")
def test_005_yokken_olay_alimi_bozulmaz_eski_davranis_surer(monkeypatch):
    from psycopg import sql
    from psycopg.conninfo import make_conninfo
    kok = Path(__file__).resolve().parents[1] / "database"
    with psycopg.connect(MIG_URL, autocommit=True) as conn:
        if conn.execute("SELECT 1 FROM pg_roles WHERE rolname = 'siber_api'").fetchone() is None:
            pytest.skip("siber_api rolü yok")
    ad = "t_yacma_" + uuid.uuid4().hex[:10]
    with psycopg.connect(MIG_URL, autocommit=True) as conn:
        conn.execute(sql.SQL("CREATE DATABASE {}").format(sql.Identifier(ad)))
    adres = make_conninfo(MIG_URL, dbname=ad)
    try:
        c = psycopg.connect(adres, autocommit=True)
        for dosya in ("schema.sql", "roles.sql", "migrations/001_kullanicilar.sql", "migrations/002_olay_atama.sql",
                      "migrations/003_olay_hareketleri.sql", "migrations/004_analist_yonetimi.sql"):
            c.execute((kok / dosya).read_text(encoding="utf-8"))
        c.execute("INSERT INTO cihazlar (cihaz_adi, ip_adresi) VALUES ('test-fw-01', '192.0.2.1')")
        c.execute("INSERT INTO kullanicilar (kullanici_adi, parola_hash, yetki) VALUES ('a1', %s, 0)", (SAHTE_HASH,))
        c.execute("INSERT INTO analist_uzmanliklari VALUES (1, 'ssh_brute_force')")
        monkeypatch.setenv("AUTO_ASSIGN_ENABLED", "true")
        olay = tespit("198.51.100.5", 10)
        olay_id, _ = olay_isle(adres, olay)                                # yönetici hesabıyla (sahte: yalnız şema önemli)
        c.execute("UPDATE olaylar SET durum = 'kapatildi', atanan_id = 1 WHERE id = %s", (olay_id,))
        c.execute("INSERT INTO olay_hareketleri (olay_id, kullanici_id, islem_turu, aciklama, olusturulma)"
                  " VALUES (%s, 1, 'kapatildi', 'k', %s)", (olay_id, KAPANIS))
        sonuc = olay_isle(adres, tespit("198.51.100.5", 12))               # 005 yok: hata VERMEMELİ
        assert sonuc == (olay_id, 2)
        satir = c.execute("SELECT durum, atanan_id, tekrar_sayisi FROM olaylar WHERE id = %s", (olay_id,)).fetchone()
        assert satir == ("kapatildi", 1, 2)                                # eski davranış: yalnız tekrar sayısı
        assert c.execute("SELECT count(*) FROM olay_hareketleri").fetchone()[0] == 1
        c.close()
    finally:
        with psycopg.connect(MIG_URL, autocommit=True) as conn:
            conn.execute(sql.SQL("DROP DATABASE IF EXISTS {} WITH (FORCE)").format(sql.Identifier(ad)))
