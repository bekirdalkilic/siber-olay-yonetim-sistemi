"""Olay önceliği: cihazın kritikliği ve olayın tekrar sayısından TÜRETİLİR (veritabanına yazılmaz).

Neden türetilmiş? Şema değişmez, mevcut olaylar otomatik olarak öncelik kazanır ve cihazın kritikliği
(cihazlar.kritiklik_seviyesi, daha önce hiçbir yerde kullanılmıyordu) güncellenince öncelik de güncellenir.

Puan = cihaz puanı + tekrar puanı
    cihaz puanı : dusuk 0, orta 1, yuksek 2, kritik 3
    tekrar puanı: tekrar_sayisi < 10 -> 0, 10-49 -> 1, 50 ve üstü -> 2
Seviye: 0-1 dusuk, 2 orta, 3-4 yuksek, 5 kritik.

Aynı kural iki yerde yazılır: Python (görüntüleme etiketi) ve SQL (ORDER BY için). İkisinin AYNI sonucu verdiği
tests/test_oncelik.py'de gerçek veritabanıyla sınanır. SQL parçası sabittir; kullanıcı girdisi içermez.
"""

KRITIKLIK_PUANLARI = {"dusuk": 0, "orta": 1, "yuksek": 2, "kritik": 3}
TEKRAR_ESIKLERI = ((50, 2), (10, 1))   # (en az bu kadar tekrar, puan); büyükten küçüğe
SEVIYELER = ("dusuk", "orta", "yuksek", "kritik")

# Sorguda o = olaylar, c = cihazlar takma adlarıyla kullanılır.
ONCELIK_PUANI_SQL = (
    "(CASE c.kritiklik_seviyesi WHEN 'kritik' THEN 3 WHEN 'yuksek' THEN 2 WHEN 'orta' THEN 1 ELSE 0 END"
    " + CASE WHEN o.tekrar_sayisi >= 50 THEN 2 WHEN o.tekrar_sayisi >= 10 THEN 1 ELSE 0 END)"
)


def oncelik_puani(kritiklik_seviyesi, tekrar_sayisi):
    """Cihaz kritikliği ve tekrar sayısından 0-5 arası puan. Bilinmeyen kritiklik 0 puan sayılır."""
    puan = KRITIKLIK_PUANLARI.get(kritiklik_seviyesi, 0)
    for esik, tekrar_puani in TEKRAR_ESIKLERI:
        if tekrar_sayisi >= esik:
            return puan + tekrar_puani
    return puan


def oncelik_seviyesi(puan):
    """Puanı seviye adına çevirir: dusuk / orta / yuksek / kritik."""
    if puan >= 5:
        return "kritik"
    if puan >= 3:
        return "yuksek"
    if puan >= 2:
        return "orta"
    return "dusuk"
