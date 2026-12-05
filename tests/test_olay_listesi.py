"""son_olaylari_getir: yönetici panelindeki olay listesi sorgusu.

İlk iki test sahte bağlantı kullanır, veritabanı gerekmez. Gerçek SQL testleri sadece
TEST_DATABASE_URL tanımlıysa çalışır ve AYRI bir test veritabanında çalıştırılmalıdır
(schema.sql, roles.sql ve 001 uygulanmış, içinde "test-fw-01" cihazı olan). Gerçek
veritabanında ÇALIŞTIRMAYIN: siber_api satır silemediği için test satırları orada kalır.
"""
import os
import random
from datetime import datetime, timedelta, timezone

import pytest

from src.api.db import OLAY_LISTE_LIMITI, olay_isle, son_olaylari_getir
from src.api.validation import olay_dogrula

# ---------- veritabanı gerekmeyen testler (sahte bağlantı) ----------

ZAMAN = datetime(2026, 11, 24, 10, 58, 18, tzinfo=timezone.utc)
ADRES = "postgresql://kullanici@localhost/test"


class SahteBaglanti:
    """psycopg.connect(...) yerine geçer: çalıştırılan sorguları kaydeder, hazır satırları verir."""

    def __init__(self, durum):
        self.durum = durum

    def __enter__(self):
        return self

    def __exit__(self, *hata):
        return False

    def execute(self, sorgu, parametreler=None):
        self.durum.sorgular.append((sorgu, parametreler))
        return self

    def fetchall(self):
        return self.durum.satirlar


@pytest.fixture
def sahte_baglanti(monkeypatch):
    durum = type("Durum", (), {})()
    durum.satirlar = []
    durum.sorgular = []
    durum.adresler = []

    def baglan(adres, **ayarlar):
        durum.adresler.append(adres)
        return SahteBaglanti(durum)

    monkeypatch.setattr("src.api.db.psycopg.connect", baglan)
    return durum


def test_satirlar_sozluklere_cevrilir(sahte_baglanti):
    sahte_baglanti.satirlar = [
        (5, "port_scan", "203.0.113.5", "10.0.0.2", "demo-fw-01", ZAMAN, 2),
        (4, "ssh_brute_force", "2001:db8::1", None, "demo-fw-02", ZAMAN, 1),
    ]
    assert son_olaylari_getir(ADRES) == [
        {"id": 5, "olay_turu": "port_scan", "kaynak_ip": "203.0.113.5", "hedef_ip": "10.0.0.2",
         "cihaz_adi": "demo-fw-01", "son_gorulme": ZAMAN, "tekrar_sayisi": 2},
        {"id": 4, "olay_turu": "ssh_brute_force", "kaynak_ip": "2001:db8::1", "hedef_ip": None,
         "cihaz_adi": "demo-fw-02", "son_gorulme": ZAMAN, "tekrar_sayisi": 1},
    ]
    assert sahte_baglanti.adresler == [ADRES]


def test_varsayilan_limit_50_ve_limit_parametre_olarak_gonderilir(sahte_baglanti):
    son_olaylari_getir(ADRES)
    son_olaylari_getir(ADRES, limit=10)
    assert OLAY_LISTE_LIMITI == 50
    # Limit SQL metnine yapıştırılmaz, parametre olarak (%s) gönderilir.
    assert [parametre for _, parametre in sahte_baglanti.sorgular] == [(50,), (10,)]


# ---------- gerçek SQL testleri: sadece TEST_DATABASE_URL tanımlıysa ----------

TEST_URL = os.environ.get("TEST_DATABASE_URL")
veritabani_gerekli = pytest.mark.skipif(
    not TEST_URL, reason="TEST_DATABASE_URL tanımlı değil (gerçek SQL testleri atlandı)"
)
TEST_CIHAZ = "test-fw-01"


def rastgele_ip():
    # Her çalıştırmada farklı IP: eski çalıştırmaların satırlarıyla çakışmasın.
    return "10.{}.{}.{}".format(*(random.randint(1, 254) for _ in range(3)))


def gelecek_taban():
    # Her çalıştırma bir öncekinden daha ileri bir zaman kullanır, bu yüzden eski çalıştırmalarla
    # ya da diğer testlerin satırlarıyla sıralama karışmaz. Satırlar birkaç milisaniye aralıklıdır.
    return datetime.now(timezone.utc) + timedelta(days=36500)


def olay_ekle(zaman, olay_turu="port_scan"):
    """Test veritabanına bir olay ekler; olayın kaynak IP'sini döndürür."""
    kaynak_ip = rastgele_ip()
    temiz, hatalar = olay_dogrula({
        "cihaz_adi": TEST_CIHAZ, "olay_turu": olay_turu, "kaynak_ip": kaynak_ip,
        "hedef_ip": "192.0.2.50" if olay_turu == "port_scan" else None,
        "olay_zamani": zaman.isoformat(),
    })
    assert hatalar == {}
    assert olay_isle(TEST_URL, temiz) is not None
    return kaynak_ip


def ms(n):
    return timedelta(milliseconds=n)


@veritabani_gerekli
def test_olaylar_son_gorulmeye_sonra_ide_gore_azalan_siralanir():
    taban = gelecek_taban()
    a = olay_ekle(taban + ms(1))
    b = olay_ekle(taban + ms(3), olay_turu="ssh_brute_force")
    c = olay_ekle(taban + ms(2))
    d = olay_ekle(taban + ms(3))   # b ile aynı zaman, daha sonra eklendi: id'si daha büyük
    ilk_dortu = son_olaylari_getir(TEST_URL)[:4]
    assert [olay["kaynak_ip"] for olay in ilk_dortu] == [d, b, c, a]


@veritabani_gerekli
def test_cihaz_adi_join_ile_gelir_ve_alanlar_dogru_tipte():
    taban = gelecek_taban()
    olay_ekle(taban, olay_turu="port_scan")
    ssh_ip = olay_ekle(taban + ms(1), olay_turu="ssh_brute_force")
    ssh, port_taramasi = son_olaylari_getir(TEST_URL)[:2]
    assert ssh["kaynak_ip"] == ssh_ip and ssh["hedef_ip"] is None   # maskesiz metin, SSH'ta hedef yok
    assert ssh["olay_turu"] == "ssh_brute_force" and ssh["cihaz_adi"] == TEST_CIHAZ
    assert port_taramasi["olay_turu"] == "port_scan" and port_taramasi["hedef_ip"] == "192.0.2.50"
    for olay in (ssh, port_taramasi):
        assert isinstance(olay["tekrar_sayisi"], int) and olay["tekrar_sayisi"] >= 1
        assert olay["son_gorulme"].tzinfo is not None


@veritabani_gerekli
def test_limit_uygulanir_ve_varsayilan_en_fazla_50_satir_verir():
    taban = gelecek_taban()
    olay_ekle(taban)
    olay_ekle(taban + ms(1))
    assert len(son_olaylari_getir(TEST_URL, limit=2)) == 2
    liste = son_olaylari_getir(TEST_URL)
    assert 2 <= len(liste) <= 50
    anahtarlar = [(olay["son_gorulme"], olay["id"]) for olay in liste]
    assert anahtarlar == sorted(anahtarlar, reverse=True)
