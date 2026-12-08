"""Analist Yönetimi: gerçek Flask uygulaması + gerçek PostgreSQL (sahte işlev YOK).

TEST_DATABASE_URL (siber_api) ve TEST_ADMIN_DATABASE_URL tanımlı ve 004 uygulanmış olmalı (bkz.
test_analist_yonetimi.py); aksi halde atlanır. AYRI test veritabanında çalıştırın.
"""
import hashlib
import os
import re
import uuid
from datetime import datetime, timezone

import psycopg
import pytest
from argon2 import PasswordHasher

from src.api.app import create_app

TEST_URL = os.environ.get("TEST_DATABASE_URL")
ADMIN_URL = os.environ.get("TEST_ADMIN_DATABASE_URL")
pytestmark = pytest.mark.skipif(not (TEST_URL and ADMIN_URL), reason="TEST_DATABASE_URL/TEST_ADMIN_DATABASE_URL yok")

ON_EK = "uuctest_"
PAROLA = "uctan-uca-parola-1"


@pytest.fixture(autouse=True)
def hazir(monkeypatch):
    monkeypatch.setenv("ANALYST_EVENTS_ENABLED", "true")
    with psycopg.connect(ADMIN_URL) as conn:
        var = conn.execute(
            "SELECT 1 FROM pg_constraint WHERE conrelid = to_regclass('public.olay_hareketleri')"
            " AND conname = 'olay_hareketleri_islem_turu_gecerli' AND pg_get_constraintdef(oid) LIKE '%yeniden_atandi%'"
        ).fetchone()
    if var is None:
        pytest.skip("004 uygulanmamış")


@pytest.fixture
def ortam():
    uretilen = {"kullanicilar": [], "olaylar": []}
    yield uretilen
    with psycopg.connect(ADMIN_URL) as conn:
        conn.execute("DELETE FROM olay_hareketleri WHERE olay_id = ANY(%s) OR kullanici_id IN"
                     " (SELECT id FROM kullanicilar WHERE kullanici_adi LIKE %s)", (uretilen["olaylar"], ON_EK + "%"))
        conn.execute("DELETE FROM olaylar WHERE id = ANY(%s)", (uretilen["olaylar"],))
        conn.execute("UPDATE kullanicilar SET aktif_mi = FALSE WHERE kullanici_adi LIKE %s", (ON_EK + "%",))


def kullanici_ekle(ad, yetki, aktif=True, uzmanlik=()):
    with psycopg.connect(ADMIN_URL) as conn:
        kimlik = conn.execute("INSERT INTO kullanicilar (kullanici_adi, parola_hash, yetki, aktif_mi)"
                              " VALUES (%s, %s, %s, %s) RETURNING id",
                              (ad, PasswordHasher().hash(PAROLA), yetki, aktif)).fetchone()[0]
        for tur in uzmanlik:
            conn.execute("INSERT INTO analist_uzmanliklari VALUES (%s, %s)", (kimlik, tur))
    return kimlik


def olay_ekle(analist):
    simdi = datetime.now(timezone.utc)
    with psycopg.connect(TEST_URL) as conn:
        cihaz = conn.execute("SELECT id FROM cihazlar WHERE cihaz_adi = 'test-fw-01'").fetchone()[0]
        kimlik = conn.execute(
            "INSERT INTO olaylar (cihaz_id, kaynak_ip, olay_turu, fingerprint, ilk_gorulme, son_gorulme, olay_zamani)"
            " VALUES (%s, '198.51.100.20', 'ssh_brute_force', %s, %s, %s, %s) RETURNING id",
            (cihaz, hashlib.sha256(uuid.uuid4().bytes).hexdigest(), simdi, simdi, simdi)).fetchone()[0]
    with psycopg.connect(ADMIN_URL) as conn:
        conn.execute("UPDATE olaylar SET atanan_id = %s, durum = 'atandi' WHERE id = %s", (analist, kimlik))
    return kimlik


def giris(uygulama, ad):
    istemci = uygulama.test_client()
    govde = istemci.get("/giris").get_data(as_text=True)
    token = re.search(r'name="csrf_token" value="([0-9a-f]{64})"', govde).group(1)
    yanit = istemci.post("/giris", data={"kullanici_adi": ad, "parola": PAROLA, "csrf_token": token})
    return istemci, yanit


def csrf(istemci):
    with istemci.session_transaction() as oturum:
        return oturum["csrf_token"]


def test_yonetici_analist_olusturur_yeni_analist_giris_yapar_pasifleyince_giremez(ortam):
    uygulama = create_app({"API_KEY": "k", "DATABASE_URL": TEST_URL, "SECRET_KEY": "x" * 40,
                           "SESSION_COOKIE_SECURE": False})
    yonetici_ad = ON_EK + uuid.uuid4().hex[:8]
    kullanici_ekle(yonetici_ad, 1)
    yonetici, yanit = giris(uygulama, yonetici_ad)
    assert yanit.status_code == 302 and yanit.headers["Location"].endswith("/yonetici")

    ad = ON_EK + uuid.uuid4().hex[:8]
    yanit = yonetici.post("/yonetici/analistler/olustur", data={
        "csrf_token": csrf(yonetici), "kullanici_adi": ad, "parola": PAROLA, "aktif": "1", "uzmanlik": ["port_scan"]})
    assert yanit.status_code == 303
    sayfa = yonetici.get("/yonetici/analistler").get_data(as_text=True)
    assert ad in sayfa and "Analist oluşturuldu." in sayfa
    with psycopg.connect(ADMIN_URL) as conn:
        analist_id, yetki = conn.execute("SELECT id, yetki FROM kullanicilar WHERE kullanici_adi = %s", (ad,)).fetchone()
    assert yetki == 0

    # Aynı kullanıcı adı: 409 ve hesap tek kalır.
    assert yonetici.post("/yonetici/analistler/olustur", data={
        "csrf_token": csrf(yonetici), "kullanici_adi": ad, "parola": PAROLA}).status_code == 409

    # Uzmanlık güncelle.
    yonetici.post(f"/yonetici/analistler/{analist_id}/uzmanlik",
                  data={"csrf_token": csrf(yonetici), "uzmanlik": ["port_scan", "ssh_brute_force"]})
    with psycopg.connect(ADMIN_URL) as conn:
        assert sorted(r[0] for r in conn.execute("SELECT olay_turu FROM analist_uzmanliklari WHERE kullanici_id = %s",
                                                 (analist_id,))) == ["port_scan", "ssh_brute_force"]

    # Yeni analist giriş yapar; yönetici sayfalarına giremez.
    analist, yanit = giris(uygulama, ad)
    assert yanit.headers["Location"].endswith("/analist")
    assert analist.get("/yonetici/analistler").status_code == 302

    # Yönetici pasifleştirir: açık oturum bile bir sonraki istekte geçersiz, yeni giriş reddedilir; kayıt silinmez.
    assert yonetici.post(f"/yonetici/analistler/{analist_id}/aktiflik",
                         data={"csrf_token": csrf(yonetici), "aktif": "0"}).status_code == 303
    assert analist.get("/analist").status_code == 302
    assert giris(uygulama, ad)[1].status_code == 401
    with psycopg.connect(ADMIN_URL) as conn:
        assert conn.execute("SELECT aktif_mi FROM kullanicilar WHERE id = %s", (analist_id,)).fetchone() == (False,)


def test_yonetici_olayi_yeniden_atar_gecmise_yazilir_kapali_olay_reddedilir(ortam):
    uygulama = create_app({"API_KEY": "k", "DATABASE_URL": TEST_URL, "SECRET_KEY": "x" * 40,
                           "SESSION_COOKIE_SECURE": False})
    yonetici_ad, eski_ad, yeni_ad = (ON_EK + uuid.uuid4().hex[:8] for _ in range(3))
    kullanici_ekle(yonetici_ad, 1)
    eski = kullanici_ekle(eski_ad, 0, uzmanlik=("ssh_brute_force",))
    yeni = kullanici_ekle(yeni_ad, 0, uzmanlik=("ssh_brute_force",))
    olay = olay_ekle(eski)
    ortam["olaylar"].append(olay)
    yonetici, _ = giris(uygulama, yonetici_ad)

    form = yonetici.get(f"/yonetici/olay/{olay}/yeniden-ata").get_data(as_text=True)
    assert f'value="{yeni}"' in form and f'value="{eski}"' not in form       # mevcut sahip listede yok

    yanit = yonetici.post(f"/yonetici/olay/{olay}/yeniden-ata", data={"csrf_token": csrf(yonetici), "analist_id": str(yeni)})
    assert yanit.status_code == 303
    with psycopg.connect(ADMIN_URL) as conn:
        assert conn.execute("SELECT atanan_id, durum FROM olaylar WHERE id = %s", (olay,)).fetchone() == (yeni, "atandi")
        hareket = conn.execute("SELECT islem_turu, aciklama FROM olay_hareketleri WHERE olay_id = %s", (olay,)).fetchall()
    assert hareket == [("yeniden_atandi", f"{eski_ad} -> {yeni_ad}")]

    # Yeni analist olayı kendi panelinde görür, geçmişte "Yeniden atandı" yazar.
    analist, _ = giris(uygulama, yeni_ad)
    detay = analist.get(f"/analist/olay/{olay}").get_data(as_text=True)
    assert "Yeniden atandı" in detay

    # Olay kapanınca yeniden atanamaz (form 409, POST 409) ve hiçbir şey değişmez.
    with psycopg.connect(ADMIN_URL) as conn:
        conn.execute("UPDATE olaylar SET durum = 'kapatildi' WHERE id = %s", (olay,))
    assert yonetici.get(f"/yonetici/olay/{olay}/yeniden-ata").status_code == 409
    assert yonetici.post(f"/yonetici/olay/{olay}/yeniden-ata",
                         data={"csrf_token": csrf(yonetici), "analist_id": str(eski)}).status_code == 409
    with psycopg.connect(ADMIN_URL) as conn:
        assert conn.execute("SELECT atanan_id FROM olaylar WHERE id = %s", (olay,)).fetchone() == (yeni,)
        assert conn.execute("SELECT count(*) FROM olay_hareketleri WHERE olay_id = %s", (olay,)).fetchone() == (1,)
