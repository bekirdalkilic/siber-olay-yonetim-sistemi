import json
import threading
from datetime import datetime, timedelta
from pathlib import Path
from types import SimpleNamespace
from zoneinfo import ZoneInfo

import pytest
from werkzeug.serving import make_server

import src.ssh_ajan as ssh_ajan
from src import nft_ajan
from src.api.app import create_app
from src.api.validation import olay_dogrula
from src.nft_ajan import AjanHatasi, alarmi_olaya_cevir, main, nft_alarmlari_bul

VERI = Path(__file__).resolve().parents[1] / "data"
ORNEK_LOG = str(VERI / "nft_sample.log")
ANAHTAR = "ajan-test-anahtari"
YANLIS_ANAHTAR = "yanlis-ajan-anahtari"
# Sahte adres: testler gerçek (siber_olay_yonetimi) veritabanına HİÇ bağlanmaz.
DB_ADRESI = "postgresql://kullanici:cok-gizli-sifre@localhost/test"
ISTANBUL = ZoneInfo("Europe/Istanbul")


# ---------- gerçek HTTP sunucusu (DB sahte) ----------

@pytest.fixture
def sunucu(monkeypatch):
    """Gerçek Flask uygulamasını gerçek bir HTTP portunda çalıştırır; sadece
    veritabanı katmanı (olay_isle) sahtedir. Ajan -> HTTP -> Flask yolu gerçektir.

    sunucu.olaylar: API'nin DB katmanına ilettiği (doğrulanmış) olaylar.
    sunucu.cevap: istenirse (olay) -> (olay_id, tekrar_sayisi) ya da None döndüren fonksiyon.
    """
    durum = SimpleNamespace(olaylar=[], cevap=None, url=None)

    def sahte_olay_isle(database_url, olay):
        durum.olaylar.append(olay)
        if durum.cevap is not None:
            return durum.cevap(olay)
        return (len(durum.olaylar), 1)

    monkeypatch.setattr("src.api.app.olay_isle", sahte_olay_isle)
    app = create_app({"API_KEY": ANAHTAR, "DATABASE_URL": DB_ADRESI})
    srv = make_server("127.0.0.1", 0, app)
    kanal = threading.Thread(target=lambda: srv.serve_forever(poll_interval=0.02), daemon=True)
    kanal.start()
    durum.url = f"http://127.0.0.1:{srv.server_port}"
    yield durum
    srv.shutdown()
    kanal.join()


def ortam(**ekstra):
    o = {"API_KEY": ANAHTAR}
    o.update(ekstra)
    return o


def komut(sunucu, *ekstra, log=ORNEK_LOG):
    return ["--log", log, "--yil", "2026", "--cihaz-adi", "demo-fw-01",
            "--saat-dilimi", "Europe/Istanbul", "--api-url", sunucu.url, *ekstra]


def log_yaz(tmp_path, satir_sayisi, onek="NFT_LOG:", protokol="TCP", bayrak="SYN"):
    """Tek kaynaktan tek hedefe, her biri farklı portlu satır_sayisi satırlık log yazar."""
    satirlar = []
    for i in range(satir_sayisi):
        satirlar.append(
            f"Nov 21 10:30:{i // 2 + 1:02d} demo-host kernel: {onek} IN=eth0 OUT= "
            f"SRC=203.0.113.5 DST=10.0.0.2 LEN=60 PROTO={protokol} "
            f"SPT={43000 + i} DPT={1000 + i} WINDOW=64240 RES=0x00 {bayrak} URGP=0")
    yol = tmp_path / "nft.log"
    yol.write_text("\n".join(satirlar) + "\n", encoding="utf-8")
    return str(yol)


# ---------- nft_alarmlari_bul ----------

def test_ornek_logda_tek_alarm_var():
    alarmlar = nft_alarmlari_bul(ORNEK_LOG, 2026)
    assert len(alarmlar) == 1
    alarm = alarmlar[0]
    assert (alarm["kaynak_ip"], alarm["hedef_ip"]) == ("203.0.113.5", "10.0.0.2")
    assert alarm["olay_turu"] == "port_scan"
    assert alarm["farkli_port_sayisi"] == 11   # logda 12 port var ama alarm 11. portta üretilir
    assert alarm["ilk_gorulme"] == datetime(2026, 11, 21, 10, 30, 1)
    assert alarm["tespit_zamani"] == datetime(2026, 11, 21, 10, 30, 6)


def test_esigin_altinda_10_port_alarm_vermez_11_port_verir(tmp_path):
    assert nft_alarmlari_bul(log_yaz(tmp_path, 10), 2026) == []
    assert len(nft_alarmlari_bul(log_yaz(tmp_path, 11), 2026)) == 1


@pytest.mark.parametrize("ayar", [
    {"protokol": "UDP"},               # UDP taraması sayılmaz
    {"protokol": "ICMP"},              # ICMP sayılmaz
    {"onek": "IPT_DROP:"},             # NFT_LOG: öneki olmayan satır ayrışmaz
    {"bayrak": "ACK"},                 # SYN olmayan paket bağlantı denemesi değildir
])
def test_syn_olmayan_ya_da_yanlis_onekli_satirlar_alarm_vermez(tmp_path, ayar):
    assert nft_alarmlari_bul(log_yaz(tmp_path, 12, **ayar), 2026) == []


def test_log_dosyasi_yoksa_filenotfounderror():
    with pytest.raises(FileNotFoundError):
        nft_alarmlari_bul(str(VERI / "yok.log"), 2026)


# ---------- SSH ajanıyla ortak parçalar ----------

def test_ortak_fonksiyonlar_ssh_ajanindan_gelir():
    assert nft_ajan.olay_gonder is ssh_ajan.olay_gonder
    assert nft_ajan.zaman_dilimi_coz is ssh_ajan.zaman_dilimi_coz
    assert nft_ajan.AjanHatasi is ssh_ajan.AjanHatasi


# ---------- alarmi_olaya_cevir ----------

ALARM = {
    "kaynak_ip": "203.0.113.5", "hedef_ip": "10.0.0.2", "olay_turu": "port_scan",
    "farkli_port_sayisi": 11,
    "ilk_gorulme": datetime(2026, 11, 21, 10, 30, 1),
    "tespit_zamani": datetime(2026, 11, 21, 10, 30, 6),
}


def test_alarm_olaya_cevrilir_alti_alan_ve_saat_dilimi():
    olay = alarmi_olaya_cevir(ALARM, "demo-fw-01", ISTANBUL)
    assert olay == {
        "cihaz_adi": "demo-fw-01", "olay_turu": "port_scan",
        "kaynak_ip": "203.0.113.5", "hedef_ip": "10.0.0.2",
        "olay_zamani": "2026-11-21T10:30:06+03:00",
        "ilk_gorulme": "2026-11-21T10:30:01+03:00",
    }


def test_farkli_port_sayisi_json_a_konmaz():
    assert "farkli_port_sayisi" not in alarmi_olaya_cevir(ALARM, "demo-fw-01", ISTANBUL)


def test_verilen_saat_dilimi_iki_zamani_da_degistirir():
    utc = alarmi_olaya_cevir(ALARM, "demo-fw-01", ZoneInfo("UTC"))
    assert utc["olay_zamani"] == "2026-11-21T10:30:06+00:00"
    assert utc["ilk_gorulme"] == "2026-11-21T10:30:01+00:00"


def test_uretilen_json_api_dogrulamasindan_gecer():
    temiz, hatalar = olay_dogrula(alarmi_olaya_cevir(ALARM, "demo-fw-01", ISTANBUL))
    assert hatalar == {}
    assert temiz["hedef_ip"] == "10.0.0.2"
    assert temiz["ilk_gorulme"] <= temiz["olay_zamani"]


@pytest.mark.parametrize("alan", ["tespit_zamani", "ilk_gorulme"])
def test_zaten_saat_dilimli_alarm_reddedilir(alan):
    alarm = dict(ALARM, **{alan: ALARM[alan].replace(tzinfo=ISTANBUL)})
    with pytest.raises(AjanHatasi):
        alarmi_olaya_cevir(alarm, "demo-fw-01", ISTANBUL)


# ---------- main (komut satırı) ----------

def test_main_alarmi_gonderir_201_ve_konsolda_port_sayisi_gorunur(sunucu, capsys):
    kod = main(komut(sunucu), ortam())
    cikti = capsys.readouterr().out
    assert kod == 0
    assert "1 port taraması alarmı bulundu" in cikti
    assert "203.0.113.5 -> 10.0.0.2 (11 farklı port)" in cikti
    assert "HTTP 201 yeni olay" in cikti
    assert len(sunucu.olaylar) == 1


def test_main_api_ye_alti_alan_gider_farkli_port_sayisi_gitmez(sunucu):
    main(komut(sunucu), ortam())
    olay = sunucu.olaylar[0]
    assert olay["cihaz_adi"] == "demo-fw-01"
    assert olay["olay_turu"] == "port_scan"
    assert olay["kaynak_ip"] == "203.0.113.5"
    assert olay["hedef_ip"] == "10.0.0.2"
    assert "farkli_port_sayisi" not in olay


@pytest.mark.parametrize("saat_dilimi, olay_zamani, ilk_gorulme", [
    ("Europe/Istanbul", "2026-11-21T10:30:06+03:00", "2026-11-21T10:30:01+03:00"),
    ("UTC", "2026-11-21T10:30:06+00:00", "2026-11-21T10:30:01+00:00"),
    ("America/New_York", "2026-11-21T10:30:06-05:00", "2026-11-21T10:30:01-05:00"),
])
def test_main_ilk_gorulme_ve_olay_zamani_dogru_saat_diliminde_gonderilir(
        sunucu, saat_dilimi, olay_zamani, ilk_gorulme):
    argv = komut(sunucu)
    argv[argv.index("Europe/Istanbul")] = saat_dilimi
    assert main(argv, ortam()) == 0
    olay = sunucu.olaylar[0]    # API'nin doğrulayıp DB katmanına ilettiği değerler
    assert olay["olay_zamani"].isoformat() == olay_zamani
    assert olay["ilk_gorulme"].isoformat() == ilk_gorulme
    assert olay["olay_zamani"].utcoffset() == olay["ilk_gorulme"].utcoffset()
    assert olay["olay_zamani"] - olay["ilk_gorulme"] == timedelta(seconds=5)


def test_main_istanbul_ani_utc_ye_cevrilince_dogru(sunucu):
    main(komut(sunucu), ortam())
    olay = sunucu.olaylar[0]
    assert olay["olay_zamani"].astimezone(ZoneInfo("UTC")).hour == 7   # 10:30 +03:00 = 07:30 UTC
    assert olay["ilk_gorulme"].astimezone(ZoneInfo("UTC")).hour == 7


def test_main_tekrar_eden_olay_200_mesaji(sunucu, capsys):
    sunucu.cevap = lambda olay: (5, 3)
    assert main(komut(sunucu), ortam()) == 0
    assert "HTTP 200 mevcut olay güncellendi, olay_id=5, tekrar_sayisi=3" in capsys.readouterr().out


def test_main_yanlis_anahtar_cikis_1_anahtarlar_yazilmaz(sunucu, capsys):
    kod = main(komut(sunucu), ortam(API_KEY=YANLIS_ANAHTAR))
    kayit = capsys.readouterr()
    assert kod == 1
    assert "HTTP 401" in kayit.out
    for metin in (kayit.out, kayit.err):
        assert YANLIS_ANAHTAR not in metin
        assert ANAHTAR not in metin
    assert sunucu.olaylar == []


def test_main_bilinmeyen_cihaz_cikis_1(sunucu, capsys):
    sunucu.cevap = lambda olay: None
    assert main(komut(sunucu), ortam()) == 1
    assert "bilinmeyen_cihaz" in capsys.readouterr().out


def test_main_api_kapaliysa_cikis_1(capsys):
    argv = ["--log", ORNEK_LOG, "--yil", "2026", "--cihaz-adi", "demo-fw-01",
            "--saat-dilimi", "Europe/Istanbul", "--api-url", "http://127.0.0.1:1"]
    assert main(argv, ortam()) == 1
    kayit = capsys.readouterr()
    assert "API'ye ulaşılamadı" in kayit.err
    assert ANAHTAR not in kayit.out + kayit.err


def test_main_kuru_calistirma_gondermez_ve_anahtar_istemez(sunucu, capsys):
    kod = main(komut(sunucu, "--kuru-calistirma"), {})   # API_KEY bile yok
    cikti = capsys.readouterr().out
    assert kod == 0
    assert sunucu.olaylar == []
    assert cikti.count("gönderilmedi") == 1
    assert "(11 farklı port)" in cikti
    json_metni = cikti.split("gönderilmedi: ", 1)[1]
    olay = json.loads(json_metni)
    assert olay["olay_zamani"] == "2026-11-21T10:30:06+03:00"
    assert olay["ilk_gorulme"] == "2026-11-21T10:30:01+03:00"
    assert "farkli_port_sayisi" not in olay


def test_main_alarm_yoksa_hic_gondermez_cikis_0(sunucu, tmp_path, capsys):
    kod = main(komut(sunucu, log=log_yaz(tmp_path, 5)), ortam())
    assert kod == 0
    assert "0 port taraması alarmı bulundu" in capsys.readouterr().out
    assert sunucu.olaylar == []


def test_main_ayarlar_ortam_degiskenlerinden_de_okunur(sunucu):
    argv = ["--log", ORNEK_LOG, "--yil", "2026", "--api-url", sunucu.url]
    kod = main(argv, ortam(CIHAZ_ADI="demo-fw-01", LOG_SAAT_DILIMI="Europe/Istanbul"))
    assert kod == 0
    assert len(sunucu.olaylar) == 1


@pytest.mark.parametrize("silinecek, beklenen_mesaj", [
    ("--saat-dilimi", "saat dilimi"),
    ("--cihaz-adi", "Cihaz adı"),
])
def test_main_zorunlu_ayar_yoksa_hic_gondermez(sunucu, capsys, silinecek, beklenen_mesaj):
    argv = komut(sunucu)
    i = argv.index(silinecek)
    del argv[i:i + 2]
    assert main(argv, ortam()) == 2
    assert beklenen_mesaj in capsys.readouterr().err
    assert sunucu.olaylar == []


def test_main_api_anahtari_yoksa_hic_gondermez(sunucu, capsys):
    assert main(komut(sunucu), {}) == 2
    assert "API_KEY" in capsys.readouterr().err
    assert sunucu.olaylar == []


def test_main_log_yoksa_cikis_2(sunucu, capsys):
    argv = komut(sunucu, log=str(VERI / "yok.log"))
    assert main(argv, ortam()) == 2
    assert "bulunamadı" in capsys.readouterr().err


def test_main_yil_zorunlu(sunucu):
    argv = komut(sunucu)
    i = argv.index("--yil")
    del argv[i:i + 2]
    with pytest.raises(SystemExit) as cikis:   # argparse eksik bayrakta çıkış kodu 2 ile çıkar
        main(argv, ortam())
    assert cikis.value.code == 2
