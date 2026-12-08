"""Olay önceliği (src/api/oncelik.py): saf fonksiyonlar ve SQL ile Python'un aynı sonucu vermesi."""
import itertools
import os
import uuid

import psycopg
import pytest

from src.api.oncelik import (
    KRITIKLIK_PUANLARI,
    ONCELIK_PUANI_SQL,
    SEVIYELER,
    oncelik_puani,
    oncelik_seviyesi,
)


@pytest.mark.parametrize("kritiklik, tekrar, beklenen", [
    ("dusuk", 1, 0), ("orta", 1, 1), ("yuksek", 1, 2), ("kritik", 1, 3),
    ("dusuk", 9, 0), ("dusuk", 10, 1), ("dusuk", 49, 1), ("dusuk", 50, 2), ("dusuk", 10**6, 2),
    ("kritik", 50, 5), ("kritik", 10, 4), ("orta", 12, 2),
])
def test_puan(kritiklik, tekrar, beklenen):
    assert oncelik_puani(kritiklik, tekrar) == beklenen


def test_bilinmeyen_kritiklik_sifir_puan_sayilir():
    assert oncelik_puani("yok", 1) == 0 and oncelik_puani(None, 60) == 2


@pytest.mark.parametrize("puan, seviye", [(0, "dusuk"), (1, "dusuk"), (2, "orta"), (3, "yuksek"), (4, "yuksek"),
                                           (5, "kritik")])
def test_seviye(puan, seviye):
    assert oncelik_seviyesi(puan) == seviye


def test_seviye_puanla_azalmaz_ve_tum_seviyeler_ulasilabilir():
    seviyeler = [oncelik_seviyesi(p) for p in range(0, 6)]
    assert [SEVIYELER.index(s) for s in seviyeler] == sorted(SEVIYELER.index(s) for s in seviyeler)
    assert set(seviyeler) == set(SEVIYELER)


def test_daha_kritik_cihaz_ya_da_daha_cok_tekrar_onceligi_dusurmez():
    for kritiklik in KRITIKLIK_PUANLARI:
        puanlar = [oncelik_puani(kritiklik, t) for t in (1, 9, 10, 49, 50, 500)]
        assert puanlar == sorted(puanlar)
    for tekrar in (1, 10, 50):
        puanlar = [oncelik_puani(k, tekrar) for k in ("dusuk", "orta", "yuksek", "kritik")]
        assert puanlar == sorted(puanlar)


def test_kritiklik_listesi_semadaki_listeyle_ayni():
    sema = open("database/schema.sql", encoding="utf-8").read()
    for ad in KRITIKLIK_PUANLARI:
        assert f"'{ad}'" in sema


# ---------- SQL ile Python aynı sonucu vermeli ----------

TEST_URL = os.environ.get("TEST_DATABASE_URL")
ADMIN_URL = os.environ.get("TEST_ADMIN_DATABASE_URL")


@pytest.mark.skipif(not (TEST_URL and ADMIN_URL), reason="TEST_DATABASE_URL/TEST_ADMIN_DATABASE_URL yok")
def test_sql_puani_python_puaniyla_ayni():
    """Her kritiklik x tekrar sınır değeri için ONCELIK_PUANI_SQL == oncelik_puani. Yalnızca SELECT; veri yazmaz."""
    tekrarlar = (1, 9, 10, 49, 50, 51, 1000)
    degerler = list(itertools.product(KRITIKLIK_PUANLARI, tekrarlar))
    sorgu = (
        "SELECT v.kritiklik, v.tekrar, " + ONCELIK_PUANI_SQL + " FROM "
        "(SELECT %s::text AS kritiklik_seviyesi, %s::int AS tekrar_sayisi, %s::text AS kritiklik, %s::int AS tekrar) AS v,"
        " LATERAL (SELECT v.kritiklik_seviyesi AS kritiklik_seviyesi) AS c, LATERAL (SELECT v.tekrar_sayisi AS tekrar_sayisi) AS o"
    )
    with psycopg.connect(TEST_URL) as conn:
        for kritiklik, tekrar in degerler:
            _, _, sql_puani = conn.execute(sorgu, (kritiklik, tekrar, kritiklik, tekrar)).fetchone()
            assert sql_puani == oncelik_puani(kritiklik, tekrar), (kritiklik, tekrar)
