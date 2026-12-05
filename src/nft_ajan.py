"""nftables log dosyasını okuyup port taraması alarmlarını API'ye gönderen komut.

Akış: log dosyası -> parser -> dedektör -> alarm -> JSON -> HTTP POST -> API -> PostgreSQL
Çalıştırma (proje klasöründen):
    python -m src.nft_ajan --log data/nft_sample.log --yil 2026 \\
        --cihaz-adi demo-fw-01 --saat-dilimi Europe/Istanbul
API anahtarı sadece API_KEY ortam değişkeninden okunur; ekrana yazılmaz.
Bu komut sadece log dosyası OKUR; firewall kurallarına dokunmaz.
"""
import argparse
import json
import os
import sys

from src.log_reader import read_log_lines
from src.nft_parser import parse_nft_line
from src.port_scan_detector import detect_port_scan
# Ortak parçalar SSH ajanından alınır (kopyalanmaz): aynı hata sınıfı, saat dilimi ve HTTP kodu.
from src.ssh_ajan import VARSAYILAN_API_URL, AjanHatasi, olay_gonder, zaman_dilimi_coz


def nft_alarmlari_bul(log_yolu, yil):
    """Log dosyasından port taraması alarmlarını üretir (mevcut modülleri çağırır).

    log_yolu: nftables log dosyasının yolu. Dosya yoksa FileNotFoundError yükselir.
    yil: syslog'da yıl olmadığı için dışarıdan verilen yıl (örn. 2026).
    Dönüş: detect_port_scan'in alarm sözlükleri listesi.
    """
    satirlar = read_log_lines(log_yolu)
    # Alakasız/bozuk satırlar için parse_nft_line None döner; dedektör None'ları atlar.
    olaylar = [parse_nft_line(satir["ham"]) for satir in satirlar]
    return detect_port_scan(olaylar, yil)


def zamani_saat_dilimli_yaz(zaman, saat_dilimi):
    """Saat dilimsiz zamana saat dilimini ekleyip ISO 8601 metni yapar.

    Örn. 10:30:06 + Europe/Istanbul -> 2026-11-21T10:30:06+03:00
    """
    if zaman.tzinfo is not None:
        raise AjanHatasi("Beklenmedik durum: alarm zamanı zaten saat dilimli.")
    return zaman.replace(tzinfo=saat_dilimi).isoformat()


def alarmi_olaya_cevir(alarm, cihaz_adi, saat_dilimi):
    """Dedektör alarmını API'nin kabul ettiği JSON sözlüğüne çevirir.

    alarm: detect_port_scan'in tek alarm sözlüğü (zamanları saat dilimsizdir).
    cihaz_adi: DB'deki cihazlar.cihaz_adi değeri (örn. "demo-fw-01").
    saat_dilimi: zaman_dilimi_coz'un döndürdüğü ZoneInfo.
    olay_zamani = alarmın üretildiği an, ilk_gorulme = penceredeki ilk SYN.
    farkli_port_sayisi JSON'a KONMAZ (DB'de sütunu yok); sadece konsolda gösterilir.
    """
    return {
        "cihaz_adi": cihaz_adi,
        "olay_turu": alarm["olay_turu"],
        "kaynak_ip": alarm["kaynak_ip"],
        "hedef_ip": alarm["hedef_ip"],
        "olay_zamani": zamani_saat_dilimli_yaz(alarm["tespit_zamani"], saat_dilimi),
        "ilk_gorulme": zamani_saat_dilimli_yaz(alarm["ilk_gorulme"], saat_dilimi),
    }


def argumanlari_oku(argv, ortam):
    ayristirici = argparse.ArgumentParser(
        prog="python -m src.nft_ajan",
        description="nftables log dosyasındaki port taraması alarmlarını API'ye gönderir.",
    )
    ayristirici.add_argument("--log", required=True, help="nftables log dosyası")
    ayristirici.add_argument("--yil", type=int, required=True,
                             help="logun yılı (syslog'da yıl yoktur), örn. 2026")
    ayristirici.add_argument("--cihaz-adi", default=ortam.get("CIHAZ_ADI"),
                             help="DB'deki cihaz adı (ya da CIHAZ_ADI ortam değişkeni)")
    ayristirici.add_argument("--saat-dilimi", default=ortam.get("LOG_SAAT_DILIMI"),
                             help="logun saat dilimi, örn. Europe/Istanbul (ya da LOG_SAAT_DILIMI)")
    ayristirici.add_argument("--api-url", default=ortam.get("API_URL", VARSAYILAN_API_URL),
                             help=f"API adresi (varsayılan {VARSAYILAN_API_URL})")
    ayristirici.add_argument("--kuru-calistirma", action="store_true",
                             help="sadece JSON'u yazdır, API'ye gönderme")
    return ayristirici.parse_args(argv)


def main(argv=None, ortam=None):
    """Komutu çalıştırır; çıkış kodu döndürür: 0 başarılı, 1 gönderim hatası, 2 ayar/dosya hatası."""
    ortam = os.environ if ortam is None else ortam
    args = argumanlari_oku(argv, ortam)
    api_anahtari = ortam.get("API_KEY", "")
    cihaz_adi = (args.cihaz_adi or "").strip()  # boşlukları at; verilmediyse ""

    try:
        saat_dilimi = zaman_dilimi_coz(args.saat_dilimi)
        if not cihaz_adi:
            raise AjanHatasi("Cihaz adı verilmedi (--cihaz-adi ya da CIHAZ_ADI).")
        if not args.kuru_calistirma and not api_anahtari.strip():
            raise AjanHatasi("API_KEY ortam değişkeni tanımlı değil.")
        alarmlar = nft_alarmlari_bul(args.log, args.yil)
    except AjanHatasi as hata:
        print(f"HATA: {hata}", file=sys.stderr)
        return 2
    except FileNotFoundError:
        print(f"HATA: log dosyası bulunamadı: {args.log}", file=sys.stderr)
        return 2

    print(f"{len(alarmlar)} port taraması alarmı bulundu ({args.log})")
    hatali = 0
    for sira, alarm in enumerate(alarmlar, start=1):
        olay = alarmi_olaya_cevir(alarm, cihaz_adi, saat_dilimi)
        ozet = (f"[{sira}] {olay['kaynak_ip']} -> {olay['hedef_ip']} "
                f"({alarm['farkli_port_sayisi']} farklı port)")
        if args.kuru_calistirma:
            print(f"{ozet} gönderilmedi: {json.dumps(olay, ensure_ascii=False)}")
            continue
        try:
            durum, yanit = olay_gonder(args.api_url, api_anahtari, olay)
        except AjanHatasi as hata:
            print(f"{ozet} -> HATA: {hata}", file=sys.stderr)
            return 1  # API'ye hiç ulaşılamıyorsa diğer alarmları denemenin anlamı yok
        if durum in (200, 201):
            tur = "yeni olay" if yanit.get("yeni_olay") else "mevcut olay güncellendi"
            print(f"{ozet} -> HTTP {durum} {tur}, olay_id={yanit.get('olay_id')}, "
                  f"tekrar_sayisi={yanit.get('tekrar_sayisi')}")
        else:
            hatali += 1
            print(f"{ozet} -> HTTP {durum} {yanit.get('hata', '?')}: {yanit.get('mesaj', '')}")
    return 1 if hatali else 0


if __name__ == "__main__":
    sys.exit(main())
