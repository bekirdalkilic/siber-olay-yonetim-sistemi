"""olay_isle + otomatik atama entegrasyonu (AUTO_ASSIGN_ENABLED).

Akış: olay kaydı COMMIT edilir -> (özellik açıksa ve olay YENİYSE) ayrı işlemde olay_ata çalışır.
Bölüm 1 sahte bağlantıyla çalışır (veritabanı gerekmez). Bölüm 2 gerçek SQL kullanır; yalnızca
TEST_DATABASE_URL (siber_api) ve TEST_ADMIN_DATABASE_URL tanımlıysa çalışır ve AYRI bir test
veritabanında çalıştırılmalıdır (schema.sql, roles.sql, 001, 002 uygulanmış, "test-fw-01" cihazı var).
Gerçek veritabanında ÇALIŞTIRMAYIN: siber_api satır silemediği için test olayları orada kalır.

Bu testler tests/test_api_db.py içine eklenmedi: o dosyada henüz commit edilmemiş değişiklikler var.
"""
import logging
import os
import random
import uuid
from datetime import datetime, timezone

import psycopg
import pytest

from src.api import db
from src.api.app import create_app
from src.api.db import olay_isle, olayi_otomatik_ata, otomatik_atama_acik_mi
from src.api.validation import olay_dogrula

ADRES = "postgresql://kullanici:cok-gizli-sifre@localhost/test"
SIR = "cok-gizli-sifre"

# ---------- Bölüm 1: sahte bağlantı (veritabanı gerekmez) ----------


@pytest.fixture(autouse=True)
def ortam_temiz(monkeypatch):
    """Her test özellik KAPALI başlar (geliştiricinin kabuğunda değişken tanımlı olsa bile)."""
    monkeypatch.delenv("AUTO_ASSIGN_ENABLED", raising=False)


class SahteBaglanti:
    """psycopg.connect(...) yerine geçer; COMMIT/ROLLBACK ve atama çağrısını AYNI listeye yazar."""

    def __init__(self, olaylar):
        self.olaylar = olaylar

    def __call__(self, adres, **secenekler):
        self.olaylar.append(("baglan", adres))
        return self

    def __enter__(self):
        return self

    def __exit__(self, hata_sinifi, hata, iz):
        self.olaylar.append("rollback" if hata_sinifi else "commit")
        return False

    def cursor(self):
        return SahteImlec()


class SahteImlec:
    def __enter__(self):
        return self

    def __exit__(self, *hata):
        return False


class Kayit(list):
    """Sıralı olay listesi; sahte katmanların istenen sonuçlarını (.durum) da taşır."""


@pytest.fixture
def sahte(monkeypatch):
    """Kayıt katmanını ve olay_ata'yı sahteyle değiştirir; sıralı bir olay listesi döndürür."""
    olaylar = Kayit()
    durum = {"kaydet": (5, 1), "cihaz": 11, "atama": 3}

    def sahte_olay_kaydet(cur, cihaz_id, olay):
        olaylar.append("kaydet")
        if isinstance(durum["kaydet"], Exception):
            raise durum["kaydet"]
        return durum["kaydet"]

    def sahte_olay_ata(database_url, olay_id):
        olaylar.append(("atama", database_url, olay_id))
        if isinstance(durum["atama"], Exception):
            raise durum["atama"]
        return durum["atama"]

    monkeypatch.setattr(db.psycopg, "connect", SahteBaglanti(olaylar))
    monkeypatch.setattr(db, "cihaz_id_bul", lambda cur, ad: durum["cihaz"])
    monkeypatch.setattr(db, "olay_kaydet", sahte_olay_kaydet)
    monkeypatch.setattr(db, "olay_ata", sahte_olay_ata)
    olaylar.durum = durum
    return olaylar


def atama_cagrilari(olaylar):
    return [o for o in olaylar if isinstance(o, tuple) and o[0] == "atama"]


OLAY = {"cihaz_adi": "fw-01", "olay_turu": "port_scan"}


@pytest.mark.parametrize("deger", ["true", "TRUE", "1", " yes ", "on"])
def test_degisken_acikca_etkinlestirilince_acik(monkeypatch, deger):
    monkeypatch.setenv("AUTO_ASSIGN_ENABLED", deger)
    assert otomatik_atama_acik_mi() is True


@pytest.mark.parametrize("deger", [None, "", "false", "0", "no", "off", "evet", "tru", "2"])
def test_degisken_yoksa_bossa_ya_da_taninmiyorsa_kapali(monkeypatch, deger):
    if deger is not None:
        monkeypatch.setenv("AUTO_ASSIGN_ENABLED", deger)
    assert otomatik_atama_acik_mi() is False


@pytest.mark.parametrize("deger", [None, "", "false", "0"])
def test_ozellik_kapaliyken_yeni_olay_bile_atamaya_gitmez(sahte, monkeypatch, deger):
    if deger is not None:
        monkeypatch.setenv("AUTO_ASSIGN_ENABLED", deger)
    assert olay_isle(ADRES, OLAY) == (5, 1)
    assert atama_cagrilari(sahte) == []
    assert "commit" in sahte   # kayıt yine de yapıldı


def test_yeni_olay_acikken_commit_sonrasi_ayri_islemde_atanir(sahte, monkeypatch):
    monkeypatch.setenv("AUTO_ASSIGN_ENABLED", "true")
    assert olay_isle(ADRES, OLAY) == (5, 1)
    # Sıra: bağlan -> kaydet -> COMMIT -> (atama kendi bağlantısını olay_ata içinde açar)
    assert sahte == [("baglan", ADRES), "kaydet", "commit", ("atama", ADRES, 5)]


def test_tekrar_eden_olay_atamaya_gonderilir(sahte, monkeypatch):
    monkeypatch.setenv("AUTO_ASSIGN_ENABLED", "true")
    sahte.durum["kaydet"] = (5, 2)
    assert olay_isle(ADRES, OLAY) == (5, 2)
    assert [(c[0], c[2]) for c in atama_cagrilari(sahte)] == [("atama", 5)]


def test_bilinmeyen_cihazda_atama_olmaz(sahte, monkeypatch):
    monkeypatch.setenv("AUTO_ASSIGN_ENABLED", "true")
    sahte.durum["cihaz"] = None
    assert olay_isle(ADRES, OLAY) is None
    assert atama_cagrilari(sahte) == [] and "kaydet" not in sahte


def test_kayit_hatasinda_atama_denenmez_ve_hata_yukari_cikar(sahte, monkeypatch):
    monkeypatch.setenv("AUTO_ASSIGN_ENABLED", "true")
    sahte.durum["kaydet"] = psycopg.errors.DataError("kayıt hatası")
    with pytest.raises(psycopg.errors.DataError):
        olay_isle(ADRES, OLAY)
    assert "rollback" in sahte and "commit" not in sahte
    assert atama_cagrilari(sahte) == []


@pytest.mark.parametrize("hata", [
    psycopg.OperationalError(f"connection failed: password={SIR} host=localhost"),
    psycopg.errors.DeadlockDetected(f"deadlock {SIR}"),
    RuntimeError(f"beklenmeyen {SIR} {ADRES}"),
])
def test_atama_hatasi_olayi_kaybetmez_sonucu_degistirmez_ve_sir_loglamaz(sahte, monkeypatch, caplog, hata):
    monkeypatch.setenv("AUTO_ASSIGN_ENABLED", "true")
    sahte.durum["atama"] = hata
    with caplog.at_level(logging.DEBUG):
        sonuc = olay_isle(ADRES, OLAY)
    assert sonuc == (5, 1)                      # API'nin göreceği sonuç aynı
    assert "commit" in sahte and "rollback" not in sahte   # olay kaydı COMMIT edildi, geri alınmadı
    assert atama_cagrilari(sahte) != []
    hatalar = [k for k in caplog.records if k.levelno >= logging.ERROR]
    assert len(hatalar) == 1
    assert "olay_id: 5" in hatalar[0].getMessage()
    assert type(hata).__name__ in hatalar[0].getMessage()
    assert SIR not in caplog.text and ADRES not in caplog.text and "password" not in caplog.text


def test_uygun_analist_yoksa_hata_loglanmaz_olay_beklemede_kalir(sahte, monkeypatch, caplog):
    monkeypatch.setenv("AUTO_ASSIGN_ENABLED", "true")
    sahte.durum["atama"] = None
    with caplog.at_level(logging.DEBUG):
        assert olay_isle(ADRES, OLAY) == (5, 1)
    assert not [k for k in caplog.records if k.levelno >= logging.WARNING]


def test_basarili_atama_logu_analist_id_icerir_sir_icermez(sahte, monkeypatch, caplog):
    monkeypatch.setenv("AUTO_ASSIGN_ENABLED", "true")
    with caplog.at_level(logging.INFO, logger="src.api.db"):
        olay_isle(ADRES, OLAY)
    assert "olay_id: 5" in caplog.text and "analist_id: 3" in caplog.text
    assert SIR not in caplog.text and ADRES not in caplog.text


def test_olayi_otomatik_ata_hatayi_yutar_ve_none_doner(monkeypatch, caplog):
    def bozuk(database_url, olay_id):
        raise psycopg.OperationalError(f"{SIR}")
    monkeypatch.setattr(db, "olay_ata", bozuk)
    assert olayi_otomatik_ata(ADRES, 9) is None
    assert SIR not in caplog.text


# ---------- Bölüm 2: gerçek SQL ve API (yalnızca izole test veritabanı) ----------

TEST_URL = os.environ.get("TEST_DATABASE_URL")
ADMIN_URL = os.environ.get("TEST_ADMIN_DATABASE_URL")
veritabani_gerekli = pytest.mark.skipif(
    not (TEST_URL and ADMIN_URL),
    reason="TEST_DATABASE_URL ve TEST_ADMIN_DATABASE_URL tanımlı değil (gerçek SQL testleri atlandı)",
)
TEST_CIHAZ = "test-fw-01"
ON_EK = "test_atama_"   # tests/test_atama.py ile aynı önek: iki dosyanın artıkları birbirini bozmaz
SAHTE_HASH = "$argon2id$v=19$m=1024,t=1,p=1$c2FodGVfdHV6$c2FodGVfaGFzaF9kZWdlcmk"
API_ANAHTARI = "entegrasyon-test-anahtari"


@pytest.fixture
def analistler():
    """Test analistleri üretir; test bitince HEPSİNİ pasifleştirir (aday olmaktan çıkarır).

    Test veritabanında bu testlerin dışında aktif ve uzmanlığı olan bir analist varsa sonuçlar
    belirsiz olur; o durumda test atlanır (başkasının verisini değiştirmeyiz).
    """
    with psycopg.connect(ADMIN_URL) as conn:
        conn.execute("UPDATE kullanicilar SET aktif_mi = FALSE WHERE kullanici_adi LIKE %s", (ON_EK + "%",))
        baska = conn.execute(
            """SELECT count(*) FROM kullanicilar AS k
               WHERE k.aktif_mi AND k.yetki = 0
                 AND EXISTS (SELECT 1 FROM analist_uzmanliklari AS u WHERE u.kullanici_id = k.id)"""
        ).fetchone()[0]
    if baska:
        pytest.skip("Test veritabanında uzmanlığı olan başka aktif analist var; sonuçlar belirsiz olurdu.")

    olusturulan = []

    def uret(uzmanliklar=("ssh_brute_force", "port_scan")):
        ad = ON_EK + uuid.uuid4().hex[:12]
        with psycopg.connect(ADMIN_URL) as conn:
            kimlik = conn.execute(
                "INSERT INTO kullanicilar (kullanici_adi, parola_hash, yetki) VALUES (%s, %s, 0) RETURNING id",
                (ad, SAHTE_HASH),
            ).fetchone()[0]
            for tur in uzmanliklar:
                conn.execute("INSERT INTO analist_uzmanliklari (kullanici_id, olay_turu) VALUES (%s, %s)", (kimlik, tur))
        olusturulan.append(kimlik)
        return kimlik

    yield uret

    with psycopg.connect(ADMIN_URL) as conn:
        conn.execute("UPDATE kullanicilar SET aktif_mi = FALSE WHERE id = ANY(%s)", (olusturulan,))


def ham_olay(olay_turu="ssh_brute_force"):
    """API'ye gönderilecek (doğrulanmamış) olay sözlüğü; her çağrıda farklı kaynak IP."""
    return {
        "cihaz_adi": TEST_CIHAZ, "olay_turu": olay_turu,
        "kaynak_ip": "10.{}.{}.{}".format(*(random.randint(1, 254) for _ in range(3))),
        "hedef_ip": "192.0.2.50" if olay_turu == "port_scan" else None,
        "olay_zamani": datetime.now(timezone.utc).isoformat(),
    }


def temiz_olay(olay_turu="ssh_brute_force"):
    temiz, hatalar = olay_dogrula(ham_olay(olay_turu))
    assert hatalar == {}
    return temiz


def olay_durumu(olay_id):
    with psycopg.connect(TEST_URL) as conn:
        return conn.execute("SELECT durum, atanan_id, tekrar_sayisi FROM olaylar WHERE id = %s", (olay_id,)).fetchone()


@veritabani_gerekli
def test_gercek_db_ozellik_kapaliyken_olay_beklemede_kalir(analistler):
    analistler()
    olay_id, tekrar = olay_isle(TEST_URL, temiz_olay())
    assert tekrar == 1
    assert olay_durumu(olay_id) == ("beklemede", None, 1)


@veritabani_gerekli
def test_gercek_db_ozellik_aciksa_yeni_olay_atanir(analistler, monkeypatch):
    analist = analistler()
    monkeypatch.setenv("AUTO_ASSIGN_ENABLED", "true")
    olay_id, tekrar = olay_isle(TEST_URL, temiz_olay())
    assert tekrar == 1
    assert olay_durumu(olay_id) == ("atandi", analist, 1)


@veritabani_gerekli
def test_gercek_db_tekrar_eden_olay_yeniden_atanmaz(analistler, monkeypatch):
    ilk = analistler()
    monkeypatch.setenv("AUTO_ASSIGN_ENABLED", "true")
    olay = temiz_olay()
    olay_id, _ = olay_isle(TEST_URL, olay)
    assert olay_durumu(olay_id) == ("atandi", ilk, 1)
    ikinci = analistler()   # "en az yük" artık ikinci'yi seçerdi; tekrar gelen olay atanmamalı
    assert olay_isle(TEST_URL, olay) == (olay_id, 2)
    assert olay_durumu(olay_id) == ("atandi", ilk, 2)
    assert ikinci > ilk


@veritabani_gerekli
def test_gercek_db_onceden_beklemede_kalan_olay_tekrar_gelince_atanir(analistler, monkeypatch):
    # Yalnızca YENİ olaylar atamaya gider: özellik kapalıyken kaydedilen olay,
    # özellik açılınca tekrar gelse bile (tekrar_sayisi 2) bu yoldan atanmaz.
    analistler()
    olay = temiz_olay()
    olay_id, _ = olay_isle(TEST_URL, olay)
    monkeypatch.setenv("AUTO_ASSIGN_ENABLED", "true")
    assert olay_isle(TEST_URL, olay) == (olay_id, 2)
    durum, atanan, tekrar = olay_durumu(olay_id)
    assert durum == "atandi" and atanan is not None and tekrar == 2


@veritabani_gerekli
def test_gercek_db_uygun_analist_yoksa_olay_kayitli_ve_beklemede(analistler, monkeypatch):
    analistler(uzmanliklar=("port_scan",))   # ssh için uzman yok
    monkeypatch.setenv("AUTO_ASSIGN_ENABLED", "true")
    olay_id, tekrar = olay_isle(TEST_URL, temiz_olay("ssh_brute_force"))
    assert tekrar == 1
    assert olay_durumu(olay_id) == ("beklemede", None, 1)


@veritabani_gerekli
def test_gercek_db_atama_hatasinda_olay_kalici_sonuc_ayni(analistler, monkeypatch, caplog):
    analistler()
    monkeypatch.setenv("AUTO_ASSIGN_ENABLED", "true")

    def bozuk(database_url, olay_id):
        raise psycopg.OperationalError(f"connection failed {TEST_URL}")
    monkeypatch.setattr(db, "olay_ata", bozuk)
    olay_id, tekrar = olay_isle(TEST_URL, temiz_olay())
    assert tekrar == 1
    assert olay_durumu(olay_id) == ("beklemede", None, 1)   # olay kayıtlı, atanmamış
    assert TEST_URL not in caplog.text and "OperationalError" in caplog.text


# ---- API düzeyi: JSON yanıtları ve durum kodları değişmez ----


@pytest.fixture
def istemci():
    return create_app({"API_KEY": API_ANAHTARI, "DATABASE_URL": TEST_URL}).test_client()


def gonder(istemci, olay):
    import json
    return istemci.post("/api/v1/events", data=json.dumps(olay), headers={"X-API-KEY": API_ANAHTARI})


@veritabani_gerekli
@pytest.mark.parametrize("acik", [False, True])
def test_api_yanitlari_ozellik_acik_kapali_ayni(istemci, analistler, monkeypatch, acik):
    analist = analistler()
    if acik:
        monkeypatch.setenv("AUTO_ASSIGN_ENABLED", "true")
    olay = ham_olay()

    ilk = gonder(istemci, olay)
    assert ilk.status_code == 201
    govde = ilk.get_json()
    assert set(govde) == {"olay_id", "tekrar_sayisi", "yeni_olay"}   # yanıta atama bilgisi EKLENMEDİ
    assert govde["tekrar_sayisi"] == 1 and govde["yeni_olay"] is True
    assert olay_durumu(govde["olay_id"]) == (("atandi", analist, 1) if acik else ("beklemede", None, 1))

    tekrar = gonder(istemci, olay)
    assert tekrar.status_code == 200
    assert tekrar.get_json() == {"olay_id": govde["olay_id"], "tekrar_sayisi": 2, "yeni_olay": False}
    assert olay_durumu(govde["olay_id"]) == (("atandi", analist, 2) if acik else ("beklemede", None, 2))


@veritabani_gerekli
def test_api_atama_hatasinda_yine_201_ve_olay_kayitli(istemci, analistler, monkeypatch, caplog):
    analistler()
    monkeypatch.setenv("AUTO_ASSIGN_ENABLED", "true")

    def bozuk(database_url, olay_id):
        raise psycopg.errors.DeadlockDetected("deadlock")
    monkeypatch.setattr(db, "olay_ata", bozuk)
    yanit = gonder(istemci, ham_olay())
    assert yanit.status_code == 201
    govde = yanit.get_json()
    assert govde["tekrar_sayisi"] == 1 and govde["yeni_olay"] is True
    assert olay_durumu(govde["olay_id"]) == ("beklemede", None, 1)
    assert "DeadlockDetected" in caplog.text and API_ANAHTARI not in caplog.text and TEST_URL not in caplog.text


@veritabani_gerekli
def test_api_bilinmeyen_cihaz_yine_422_atama_yok(istemci, analistler, monkeypatch):
    analistler()
    monkeypatch.setenv("AUTO_ASSIGN_ENABLED", "true")
    olay = ham_olay()
    olay["cihaz_adi"] = "kayitsiz-cihaz-xyz"
    yanit = gonder(istemci, olay)
    assert yanit.status_code == 422 and yanit.get_json()["hata"] == "bilinmeyen_cihaz"
