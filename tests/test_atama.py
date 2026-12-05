"""Otomatik atama: analist seçimi (saf fonksiyon) ve olayı analiste atama (veritabanı).

Bölüm 1 saf fonksiyonu sınar, veritabanı gerekmez. Bölüm 2 sahte imleç kullanır (veritabanı
gerekmez): hangi SQL'in hangi sırayla ve hangi parametrelerle çalıştığını doğrular.
Bölüm 3 gerçek SQL ve eşzamanlılık testleridir; yalnızca TEST_DATABASE_URL (siber_api) ve
TEST_ADMIN_DATABASE_URL (yönetici hesabı) tanımlıysa çalışır. AYRI bir test veritabanında
çalıştırılmalıdır: schema.sql, roles.sql, 001 ve 002 uygulanmış, içinde "test-fw-01" cihazı olan.
Gerçek veritabanında ÇALIŞTIRMAYIN: siber_api satır silemediği için test olayları orada kalır
(test analistleri bitişte pasifleştirilir, böylece sonraki testleri etkilemez).
"""
import hashlib
import os
import threading
import uuid
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone

import psycopg
import pytest

from src.api import atama
from src.api.atama import AZAMI_ACIK_OLAY, analist_sec, olay_ata, olayi_ata

# ---------- Bölüm 1: analist_sec (veritabanı gerekmez) ----------
# adaylar: [(kullanici_id, acik_olay_sayisi), ...]


def test_azami_acik_olay_5():
    assert AZAMI_ACIK_OLAY == 5


def test_aday_yoksa_none():
    assert analist_sec([]) is None


def test_tek_uygun_aday_secilir():
    assert analist_sec([(7, 0)]) == 7


def test_en_az_acik_olayi_olan_secilir():
    assert analist_sec([(1, 3), (2, 1), (3, 2)]) == 2


def test_esitlikte_kucuk_kullanici_id_secilir():
    assert analist_sec([(9, 2), (4, 2), (6, 2)]) == 4


def test_secim_liste_sirasina_bagli_degil():
    adaylar = [(5, 1), (2, 1), (8, 0), (3, 0)]
    assert analist_sec(adaylar) == 3
    assert analist_sec(list(reversed(adaylar))) == 3


def test_sinira_ulasan_aday_secilmez():
    # 5 açık olayı olan analiste yeni olay verilmez; 4 olanın üstüne 5. verilebilir.
    assert analist_sec([(1, 5), (2, 4)]) == 2


def test_hepsi_sinirda_ise_none():
    assert analist_sec([(1, 5), (2, 5), (3, 5)]) is None


def test_sinirdan_fazla_acik_olay_da_dolu_sayilir():
    assert analist_sec([(1, 6), (2, 9)]) is None


def test_az_yuklu_ama_dolu_olan_secilmez():
    # En az yük kuralı yalnızca UYGUN adaylar arasında geçerlidir.
    assert analist_sec([(1, 5), (2, 3)]) == 2


@pytest.mark.parametrize("adaylar, azami, beklenen", [
    ([(1, 1), (2, 0)], 1, 2),      # azami=1: 1 açık olayı olan dolu sayılır
    ([(1, 1), (2, 1)], 1, None),
    ([(1, 2), (2, 3)], 3, 1),      # azami=3: 3 olan dolu, 2 olan uygun
    ([(1, 3), (2, 3)], 3, None),
])
def test_azami_parametre_ile_degisir(adaylar, azami, beklenen):
    assert analist_sec(adaylar, azami) == beklenen


def test_aday_listesi_degistirilmez():
    adaylar = [(3, 2), (1, 2)]
    analist_sec(adaylar)
    assert adaylar == [(3, 2), (1, 2)]


# ---------- Bölüm 2: olayi_ata, sahte imleçle (veritabanı gerekmez) ----------


class SahteImlec:
    """cursor yerine geçer: çalıştırılan sorguları kaydeder, hazır sonuçları sırayla verir."""

    def __init__(self, sonuclar, rowcount=1):
        self.sonuclar = list(sonuclar)  # her execute için bir satır listesi
        self.rowcount = rowcount
        self.cagrilar = []              # [(sorgu, parametreler), ...]
        self._son = []

    def execute(self, sorgu, parametreler=None):
        self.cagrilar.append((sorgu, parametreler))
        self._son = self.sonuclar.pop(0) if self.sonuclar else []

    def __enter__(self):    # "with conn.cursor() as cur:" için
        return self

    def __exit__(self, *hata):
        return False

    def fetchone(self):
        return self._son[0] if self._son else None

    def fetchall(self):
        return list(self._son)


def test_olay_ata_sorgulari_dogru_sirada_ve_parametreyle_calisir():
    imlec = SahteImlec([
        [("ssh_brute_force",)],   # 1) olay satırı kilitlendi
        [(3,), (7,)],             # 2) aday analistler kilitlendi (id sırasıyla)
        [(3, 1)],                 # 3) açık olay sayıları: 3'ün 1'i var, 7'nin hiç yok
        [],                       # 4) UPDATE
    ])
    assert olayi_ata(imlec, 42) == 7   # 7: 0 açık olay < 3: 1 açık olay

    olay_kilidi, aday_kilidi, sayim, guncelle = imlec.cagrilar
    assert "FOR UPDATE" in olay_kilidi[0] and olay_kilidi[1] == (42, "beklemede")
    assert "FOR UPDATE OF k" in aday_kilidi[0] and "ORDER BY k.id" in aday_kilidi[0]
    assert aday_kilidi[1] == (0, "ssh_brute_force")   # (analist yetkisi, olay türü)
    assert "count(*)" in sayim[0] and sayim[1] == ([3, 7], "kapatildi")
    # atanan_id ve durum TEK UPDATE içinde, aynı anda değişir.
    assert guncelle[0].lstrip().startswith("UPDATE olaylar")
    assert "atanan_id = %s" in guncelle[0] and "durum = %s" in guncelle[0]
    assert guncelle[1] == (7, "atandi", 42, "beklemede")


def test_olay_beklemede_degilse_baska_sorgu_calismaz():
    # Olay yok / zaten atanmış / kapatılmış: ilk sorgu satır döndürmez.
    imlec = SahteImlec([[]])
    assert olayi_ata(imlec, 42) is None
    assert len(imlec.cagrilar) == 1


def test_aday_yoksa_update_calismaz():
    imlec = SahteImlec([[("port_scan",)], []])
    assert olayi_ata(imlec, 42) is None
    assert len(imlec.cagrilar) == 2
    assert not any("UPDATE olaylar" in sorgu for sorgu, _ in imlec.cagrilar)


def test_hepsi_doluysa_update_calismaz():
    imlec = SahteImlec([[("port_scan",)], [(3,), (7,)], [(3, 5), (7, 5)]])
    assert olayi_ata(imlec, 42) is None
    assert not any("UPDATE olaylar" in sorgu for sorgu, _ in imlec.cagrilar)


def test_sayimda_kapatilmis_olaylar_disarida_birakilir():
    imlec = SahteImlec([[("port_scan",)], [(3,)], [], []])
    assert olayi_ata(imlec, 1) == 3
    sayim = imlec.cagrilar[2]
    assert "durum <> %s" in sayim[0] and sayim[1][1] == "kapatildi"


def test_update_bir_satir_etkilemezse_none():
    imlec = SahteImlec([[("port_scan",)], [(3,)], [], []], rowcount=0)
    assert olayi_ata(imlec, 1) is None


def test_sorgularda_deger_gomulu_degil_hepsi_parametre():
    imlec = SahteImlec([[("ssh_brute_force",)], [(3,)], [], []])
    olayi_ata(imlec, 42)
    for sorgu, parametreler in imlec.cagrilar:
        assert "'" not in sorgu           # sorgu metninde değer (metin sabiti) yok
        assert parametreler is not None   # değerler ayrı gönderiliyor


class SahteBaglanti:
    """psycopg.connect(...) yerine geçer; imleci verir."""

    def __init__(self, imlec):
        self.imlec = imlec
        self.cagri = None

    def __call__(self, adres, **secenekler):
        self.cagri = (adres, secenekler)
        return self

    def __enter__(self):
        return self

    def __exit__(self, *hata):
        return False

    def cursor(self):
        return self.imlec


def test_olay_ata_baglanti_acar_ve_sonucu_dondurur(monkeypatch):
    imlec = SahteImlec([[("port_scan",)], [(3,)], [], []])
    sahte = SahteBaglanti(imlec)
    monkeypatch.setattr(atama.psycopg, "connect", sahte)
    assert olay_ata("postgresql://kullanici@localhost/test", 9) == 3
    assert sahte.cagri == ("postgresql://kullanici@localhost/test", {"connect_timeout": 5})


# ---------- Bölüm 3: gerçek SQL ve eşzamanlılık (yalnızca izole test veritabanı) ----------

TEST_URL = os.environ.get("TEST_DATABASE_URL")
ADMIN_URL = os.environ.get("TEST_ADMIN_DATABASE_URL")
veritabani_gerekli = pytest.mark.skipif(
    not (TEST_URL and ADMIN_URL),
    reason="TEST_DATABASE_URL ve TEST_ADMIN_DATABASE_URL tanımlı değil (gerçek SQL testleri atlandı)",
)
TEST_CIHAZ = "test-fw-01"
ON_EK = "test_atama_"
# Hash'in içeriği önemli değil (bu testlerde giriş yapılmaz); migration'daki CHECK kuralına uyar.
SAHTE_HASH = "$argon2id$v=19$m=1024,t=1,p=1$c2FodGVfdHV6$c2FodGVfaGFzaF9kZWdlcmk"


@pytest.fixture
def analistler():
    """Test analistleri üretir; test bitince HEPSİNİ pasifleştirir (aday olmaktan çıkarır).

    Test veritabanında bu testlerin dışında aktif ve uzmanlığı olan bir analist varsa sonuçlar
    belirsiz olur; o durumda test atlanır (başkasının verisini değiştirmeyiz).
    """
    with psycopg.connect(ADMIN_URL) as conn:
        # Önceki bir çalıştırmadan kalmış test analistlerini pasifleştir.
        conn.execute("UPDATE kullanicilar SET aktif_mi = FALSE WHERE kullanici_adi LIKE %s", (ON_EK + "%",))
        baska = conn.execute(
            """SELECT count(*) FROM kullanicilar AS k
               WHERE k.aktif_mi AND k.yetki = 0
                 AND EXISTS (SELECT 1 FROM analist_uzmanliklari AS u WHERE u.kullanici_id = k.id)"""
        ).fetchone()[0]
    if baska:
        pytest.skip("Test veritabanında uzmanlığı olan başka aktif analist var; sonuçlar belirsiz olurdu.")

    olusturulan = []

    def uret(uzmanliklar=("ssh_brute_force", "port_scan"), yetki=0, aktif=True):
        ad = ON_EK + uuid.uuid4().hex[:12]
        with psycopg.connect(ADMIN_URL) as conn:
            kimlik = conn.execute(
                "INSERT INTO kullanicilar (kullanici_adi, parola_hash, yetki, aktif_mi)"
                " VALUES (%s, %s, %s, %s) RETURNING id", (ad, SAHTE_HASH, yetki, aktif)
            ).fetchone()[0]
            for tur in uzmanliklar:
                conn.execute("INSERT INTO analist_uzmanliklari (kullanici_id, olay_turu) VALUES (%s, %s)", (kimlik, tur))
        olusturulan.append(kimlik)
        return kimlik

    yield uret

    with psycopg.connect(ADMIN_URL) as conn:
        conn.execute("UPDATE kullanicilar SET aktif_mi = FALSE WHERE id = ANY(%s)", (olusturulan,))


def olay_olustur(olay_turu="ssh_brute_force"):
    """Test veritabanına 'beklemede' bir olay ekler (siber_api ile, uygulamanın yaptığı gibi)."""
    simdi = datetime.now(timezone.utc)
    parmak_izi = hashlib.sha256(uuid.uuid4().bytes).hexdigest()
    with psycopg.connect(TEST_URL) as conn:
        cihaz_id = conn.execute("SELECT id FROM cihazlar WHERE cihaz_adi = %s", (TEST_CIHAZ,)).fetchone()[0]
        return conn.execute(
            """INSERT INTO olaylar (cihaz_id, kaynak_ip, hedef_ip, olay_turu, fingerprint,
                                    ilk_gorulme, son_gorulme, olay_zamani)
               VALUES (%s, %s, %s, %s, %s, %s, %s, %s) RETURNING id""",
            (cihaz_id, "198.51.100.7", "192.0.2.50" if olay_turu == "port_scan" else None,
             olay_turu, parmak_izi, simdi, simdi, simdi),
        ).fetchone()[0]


def dogrudan_ata(olay_id, analist_id, durum="atandi"):
    """Atama algoritmasını kullanmadan olayı doğrudan bir analiste verir (test hazırlığı)."""
    with psycopg.connect(TEST_URL) as conn:
        conn.execute("UPDATE olaylar SET atanan_id = %s, durum = %s WHERE id = %s", (analist_id, durum, olay_id))


def acik_olaylari_doldur(analist_id, sayi, durum="atandi"):
    for _ in range(sayi):
        dogrudan_ata(olay_olustur(), analist_id, durum)


def olay_durumu(olay_id):
    with psycopg.connect(TEST_URL) as conn:
        return conn.execute("SELECT durum, atanan_id FROM olaylar WHERE id = %s", (olay_id,)).fetchone()


def acik_sayisi(analist_id):
    with psycopg.connect(TEST_URL) as conn:
        return conn.execute(
            "SELECT count(*) FROM olaylar WHERE atanan_id = %s AND durum <> 'kapatildi'", (analist_id,)
        ).fetchone()[0]


@veritabani_gerekli
def test_en_az_acik_olayi_olan_analist_secilir(analistler):
    dolu, bos = analistler(), analistler()
    acik_olaylari_doldur(dolu, 2)
    olay = olay_olustur()
    assert olay_ata(TEST_URL, olay) == bos
    assert olay_durumu(olay) == ("atandi", bos)


@veritabani_gerekli
def test_esitlikte_kucuk_kullanici_id_secilir(analistler):
    ilk, ikinci = analistler(), analistler()
    assert ilk < ikinci
    olay = olay_olustur()
    assert olay_ata(TEST_URL, olay) == ilk


@veritabani_gerekli
def test_yalnizca_olay_turunde_uzman_analist_aday_olur(analistler):
    sadece_port = analistler(uzmanliklar=("port_scan",))
    sadece_ssh = analistler(uzmanliklar=("ssh_brute_force",))
    ikisi = analistler(uzmanliklar=("ssh_brute_force", "port_scan"))
    acik_olaylari_doldur(ikisi, 3)   # ikisi uzman ama yüklü
    ssh_olay, port_olay = olay_olustur("ssh_brute_force"), olay_olustur("port_scan")
    assert olay_ata(TEST_URL, ssh_olay) == sadece_ssh
    assert olay_ata(TEST_URL, port_olay) == sadece_port
    # sadece_ssh'in artık 1 olayı var, ikisi'nin 3: ssh olayı yine sadece_ssh'e gider.
    assert olay_ata(TEST_URL, olay_olustur("ssh_brute_force")) == sadece_ssh


@veritabani_gerekli
def test_birden_fazla_uzmanligi_olan_analist_iki_turde_de_aday_olur(analistler):
    ikisi = analistler()
    assert olay_ata(TEST_URL, olay_olustur("ssh_brute_force")) == ikisi
    assert olay_ata(TEST_URL, olay_olustur("port_scan")) == ikisi


@veritabani_gerekli
def test_uygun_analist_yoksa_olay_beklemede_kalir(analistler):
    analistler(uzmanliklar=("port_scan",))   # ssh için uzman yok
    olay = olay_olustur("ssh_brute_force")
    assert olay_ata(TEST_URL, olay) is None
    assert olay_durumu(olay) == ("beklemede", None)


@veritabani_gerekli
def test_pasif_ve_yonetici_hesaplar_aday_olmaz(analistler):
    analistler(aktif=False)
    analistler(yetki=1)
    olay = olay_olustur()
    assert olay_ata(TEST_URL, olay) is None
    assert olay_durumu(olay) == ("beklemede", None)


@veritabani_gerekli
def test_kapatilmis_olaylar_sayilmaz_diger_durumlar_sayilir(analistler):
    a, b = analistler(), analistler()
    acik_olaylari_doldur(a, 5, durum="kapatildi")   # 5 kapatılmış: a hâlâ boş sayılır
    acik_olaylari_doldur(b, 1, durum="inceleniyor")  # b'nin 1 açık olayı var
    assert olay_ata(TEST_URL, olay_olustur()) == a
    assert acik_sayisi(a) == 1


@veritabani_gerekli
def test_5_acik_olay_siniri_asilmaz_kapatinca_yer_acilir(analistler):
    tek = analistler()
    olaylar = [olay_olustur() for _ in range(6)]
    for olay in olaylar[:5]:
        assert olay_ata(TEST_URL, olay) == tek
    assert olay_ata(TEST_URL, olaylar[5]) is None
    assert olay_durumu(olaylar[5]) == ("beklemede", None)
    assert acik_sayisi(tek) == 5
    with psycopg.connect(TEST_URL) as conn:   # analist bir olayı kapatır
        conn.execute("UPDATE olaylar SET durum = 'kapatildi' WHERE id = %s", (olaylar[0],))
    assert olay_ata(TEST_URL, olaylar[5]) == tek
    assert acik_sayisi(tek) == 5


@veritabani_gerekli
def test_ayni_olay_ikinci_kez_atanmaz(analistler):
    ilk, ikinci = analistler(), analistler()
    olay = olay_olustur()
    assert olay_ata(TEST_URL, olay) == ilk
    # Saf bir "en az yük" seçimi şimdi ikinci'yi seçerdi; olay zaten atanmış, değişmemeli.
    assert olay_ata(TEST_URL, olay) is None
    assert olay_durumu(olay) == ("atandi", ilk)
    assert acik_sayisi(ilk) == 1 and acik_sayisi(ikinci) == 0


@veritabani_gerekli
def test_kapatilmis_ya_da_var_olmayan_olay_atanmaz(analistler):
    analist = analistler()
    kapali = olay_olustur()
    dogrudan_ata(kapali, analist, durum="kapatildi")
    assert olay_ata(TEST_URL, kapali) is None
    assert olay_durumu(kapali) == ("kapatildi", analist)
    assert olay_ata(TEST_URL, 2**62) is None


@veritabani_gerekli
def test_olayi_ata_cagiranin_islemini_kullanir_geri_alinirsa_atama_da_geri_alinir(analistler):
    analist = analistler()
    olay = olay_olustur()
    with psycopg.connect(TEST_URL) as conn:
        with conn.cursor() as cur:
            assert olayi_ata(cur, olay) == analist
        conn.rollback()                      # commit yok: atama geri alınır
    assert olay_durumu(olay) == ("beklemede", None)


# ---------- eşzamanlılık: 5 açık olay sınırı aşılmamalı ----------


@veritabani_gerekli
def test_iki_olay_ayni_anda_tek_bos_yer_icin_yarisir(analistler):
    # Analistin 4 açık olayı var: yalnızca TEK yer kaldı. Aynı anda iki olay gelirse
    # tam biri atanmalı, diğeri beklemede kalmalı. Kilit yoksa ikisi de 4 görür ve ikisi de atanır.
    for _ in range(8):   # şansa bırakmamak için birkaç tur
        analist = analistler()
        acik_olaylari_doldur(analist, 4)
        olaylar = [olay_olustur(), olay_olustur()]
        bariyer = threading.Barrier(2)
        sonuclar = []

        def calis(olay):
            bariyer.wait(timeout=10)
            sonuclar.append(olay_ata(TEST_URL, olay))

        isler = [threading.Thread(target=calis, args=(o,)) for o in olaylar]
        for is_ in isler:
            is_.start()
        for is_ in isler:
            is_.join(timeout=30)
        assert sorted(sonuclar, key=lambda x: x is None) == [analist, None]
        assert acik_sayisi(analist) == 5
        assert sorted(olay_durumu(o)[0] for o in olaylar) == ["atandi", "beklemede"]
        # Bu turun analisti dolu; sonraki tur temiz başlasın diye pasifleştirilir.
        with psycopg.connect(ADMIN_URL) as conn:
            conn.execute("UPDATE kullanicilar SET aktif_mi = FALSE WHERE id = %s", (analist,))


@veritabani_gerekli
def test_ayni_olay_ayni_anda_iki_kez_atanmaya_calisilirsa_tek_atama_olur(analistler):
    ilk, ikinci = analistler(), analistler()
    for _ in range(5):
        olay = olay_olustur()
        bariyer = threading.Barrier(2)
        sonuclar = []

        def calis():
            bariyer.wait(timeout=10)
            sonuclar.append(olay_ata(TEST_URL, olay))

        isler = [threading.Thread(target=calis) for _ in range(2)]
        for is_ in isler:
            is_.start()
        for is_ in isler:
            is_.join(timeout=30)
        atananlar = [s for s in sonuclar if s is not None]
        assert len(atananlar) == 1 and len(sonuclar) == 2
        assert olay_durumu(olay) == ("atandi", atananlar[0])
    # 5 olay, her biri tam bir kez atandı: iki analistin açık olayları toplamı 5.
    assert acik_sayisi(ilk) + acik_sayisi(ikinci) == 5


@veritabani_gerekli
def test_cok_olay_cok_is_parcacigi_hicbir_analist_5i_asmaz(analistler):
    a, b = analistler(), analistler()
    olaylar = [olay_olustur() for _ in range(14)]   # kapasite 10: 4 olay beklemede kalmalı
    with ThreadPoolExecutor(max_workers=7) as havuz:
        sonuclar = list(havuz.map(lambda o: olay_ata(TEST_URL, o), olaylar, timeout=60))
    assert sum(s is not None for s in sonuclar) == 10
    assert acik_sayisi(a) == 5 and acik_sayisi(b) == 5
    assert sum(olay_durumu(o)[0] == "beklemede" for o in olaylar) == 4


@veritabani_gerekli
def test_farkli_uzmanlikli_analistlerle_kilitlenme_olmaz_ve_uzmanlik_korunur(analistler):
    ikisi = analistler(uzmanliklar=("ssh_brute_force", "port_scan"))
    ssh = analistler(uzmanliklar=("ssh_brute_force",))
    port = analistler(uzmanliklar=("port_scan",))
    uzmanlik = {ikisi: {"ssh_brute_force", "port_scan"}, ssh: {"ssh_brute_force"}, port: {"port_scan"}}
    turler = ["ssh_brute_force", "port_scan"] * 8
    olaylar = [(olay_olustur(tur), tur) for tur in turler]
    with ThreadPoolExecutor(max_workers=8) as havuz:
        # result() hata (örn. DeadlockDetected) fırlatırsa test düşer.
        sonuclar = list(havuz.map(lambda ot: olay_ata(TEST_URL, ot[0]), olaylar, timeout=60))
    for analist in uzmanlik:
        assert acik_sayisi(analist) <= 5
    for (olay, tur), sonuc in zip(olaylar, sonuclar):
        if sonuc is not None:
            assert tur in uzmanlik[sonuc]
            assert olay_durumu(olay) == ("atandi", sonuc)
        else:
            assert olay_durumu(olay) == ("beklemede", None)
