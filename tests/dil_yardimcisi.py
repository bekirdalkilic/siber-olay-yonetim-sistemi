"""Testler için: sayfadaki dil seçici formu (action="/dil") işlem formu sayılmaz.

Birçok test "sayfada çıkıştan başka form/düğme yok" gibi bir kural sınar. Dil seçici (POST /dil) her sayfada vardır
ve olay işlemi yapmaz; bu yardımcılar onu sayımdan çıkarır, böylece eski kurallar aynen geçerli kalır.
"""
import re

DIL_FORMU = re.compile(r'<form[^>]*action="/dil".*?</form>', re.S)


def dil_formsuz(govde):
    return DIL_FORMU.sub("", govde)


def sayim(govde, etiket):
    """govde içindeki etiket ("<form", "<button") sayısı; dil formu hariç."""
    return dil_formsuz(govde).count(etiket)


def eylemler(govde):
    """Sayfadaki tüm form action adresleri, dil formu hariç."""
    return re.findall(r'action="([^"]*)"', dil_formsuz(govde))
