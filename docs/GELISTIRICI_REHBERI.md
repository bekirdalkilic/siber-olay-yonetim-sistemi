# Geliştirici rehberi: "Şunu değiştirir misiniz?" sorularına hızlı cevap

Her satırda: **hangi dosya**, **hangi fonksiyon/değişken**, değişiklikten sonra **neyi güncelleyeceğiniz**
ve **hangi testin etkileneceği** yazılıdır. Dosya yolları proje kökünden başlar. Satır numarası yazılmadı
(kod değişince eskir); aramak için dosyada fonksiyon ya da değişken adını arayın.

Değişiklikten sonra her zaman: `python -m pytest -q` (veritabanı testleri için izole test veritabanı gerekir,
kurulum `docs/KURULUM_VE_TASIMA.md`). Gerçek veritabanında test çalıştırmayın.

## Genel akış (hangi dosya ne iş yapar)

    log dosyası -> src/log_reader.py -> src/ssh_parser.py | src/nft_parser.py
                -> src/ssh_detector.py | src/port_scan_detector.py   (alarm üretir)
                -> src/ssh_ajan.py | src/nft_ajan.py                  (JSON hazırlar, HTTP POST eder)
                -> src/api/app.py  POST /api/v1/events                (API anahtarı, JSON, doğrulama)
                -> src/api/validation.py                              (alan doğrulama)
                -> src/api/db.py   olay_isle / olay_kaydet            (kayıt, tekrar sayısı, yeniden açma)
                -> src/api/atama.py olayi_ata                         (otomatik atama)
    Web:  src/api/web.py (rotalar) -> src/api/inceleme.py (analist işlemleri)
                                   -> src/api/analist_yonetimi.py (yönetici işlemleri)
                                   -> src/api/kullanici.py (giriş, hesap kilidi)
          src/api/templates/*.html (ekranlar), src/api/dil.py (TR/EN metinler)

## 1. Analistin maksimum açık olay kapasitesi (şu an 5)

| Ne | Nerede |
|---|---|
| Sayıyı değiştir | `src/api/atama.py` -> `AZAMI_ACIK_OLAY`. Otomatik atama ve manuel yeniden atama aynı değeri kullanır (`analist_yonetimi.py` bunu `atama.py`'den alır). |
| Ekrandaki ve mesajlardaki "5" yazıları | Sabit metin olarak yazılıdır, **elle** güncelleyin: `src/api/dil.py` (EN sözlüğünde "5 açık olay" geçen 3 giriş), `src/api/templates/yeniden_atama_formu.html`, `yeniden_atama_listesi.html`. Türkçe metni değiştirirseniz `dil.py`'deki anahtarı da aynı şekilde değiştirin, yoksa İngilizce çeviri bulunamaz. |
| Etkilenen testler | `tests/test_atama.py`, `tests/test_analist_yonetimi.py` ("5" ve `AZAMI_ACIK_OLAY` sınırı). |

## 2. Yeni olay türü eklemek (örnek: `dns_tunnel`)

1. `src/` altında yeni parser ve dedektör (örnek: `src/ssh_detector.py` ve `src/ssh_parser.py`), ajan (örnek: `src/ssh_ajan.py`).
2. `src/api/validation.py` -> `OLAY_TURLERI` listesine ekleyin (API bu türü kabul etsin).
3. `src/api/analist_yonetimi.py` -> `UZMANLIKLAR` listesine ekleyin (analist uzmanlık seçimi).
4. **Veritabanı:** iki CHECK kuralı türü sınırlıyor (`olaylar` tablosu ve `analist_uzmanliklari` tablosu).
   Uygulanmış migration dosyalarını DEĞİŞTİRMEYİN; yeni bir `database/migrations/006_...sql` yazın ve eski
   kuralı silip yenisini ekleyin. `database/schema.sql` sıfırdan kurulum içindir.
5. Ekranda tür adı olduğu gibi yazılır; çeviri gerekiyorsa `src/api/dil.py`.
6. Etkilenen testler: `tests/test_api_validation.py`, `tests/test_analist_yonetimi.py`, migration testleri.

## 3. Olay tespit eşikleri

| Kural | Dosya | Değişken |
|---|---|---|
| SSH: 60 sn içinde 5'ten fazla başarısız giriş | `src/ssh_detector.py` | `ESIK = 6` ("6 ya da daha fazla" demektir) ve `PENCERE_SANIYE = 60` |
| Port taraması: 10 sn içinde 10'dan fazla farklı port | `src/port_scan_detector.py` | `ESIK = 11` ve `PENCERE_SANIYE = 10` |

Testler: `tests/test_ssh_detector.py`, `tests/test_port_scan_detector.py` (eşik sınırı denemeleri).

## 4. Hesap kilitleme süresi ve eşiği

`src/api/kullanici.py`: `HATALI_GIRIS_ESIGI = 5` (ardışık hatalı parola), `KILIT_SURESI = timedelta(minutes=15)`.
Karar mantığı `giris_sonucu_hesapla` fonksiyonundadır. Testler: `tests/test_kullanici.py`.
Oturum süresi (30 dk): `src/api/app.py` -> `PERMANENT_SESSION_LIFETIME`.

## 5. Öncelik hesaplama kuralları

`src/api/oncelik.py`. Kural **iki yerde** yazılıdır ve ikisi birlikte değişmelidir:
- Python: `KRITIKLIK_PUANLARI`, `TEKRAR_ESIKLERI`, `oncelik_seviyesi` (ekrandaki etiket).
- SQL: `ONCELIK_PUANI_SQL` (listeyi sıralamak için).
`tests/test_oncelik.py` ikisinin aynı sonucu verdiğini gerçek veritabanıyla sınar; birini unutursanız bu test kırılır.

## 6. Olay atama kuralları

- Aday seçimi (aktif, uzman, kilit sırası): `src/api/atama.py` -> `ADAY_KILIDI_SORGUSU`.
- Kim seçilsin (en az yüklü, eşitlikte küçük id): `analist_sec` fonksiyonu (saf Python, veritabanına dokunmaz).
- Atamanın yapılması: `olayi_ata`.
- Atamayı hangi durumda tetikleyeceği (yeni olay ya da yeniden açılan olay): `src/api/db.py` -> `olay_isle`.
- Otomatik atamayı açıp kapatma: ortam değişkeni `AUTO_ASSIGN_ENABLED` (`db.py` -> `otomatik_atama_acik_mi`).
- Yönetici manuel yeniden atama kuralları: `src/api/analist_yonetimi.py` -> `yeniden_atama_uygula`
  (formda gösterilen aday listesi: `UYGUN_ANALIST_SORGUSU`; ikisi aynı kuralları yazar, birlikte değiştirin).
Testler: `tests/test_atama.py`, `tests/test_olay_isle_atama.py`, `tests/test_analist_yonetimi.py`.

## 7. Yeni yönetici işlemi eklemek (örnek: "analistin parolasını sıfırla")

1. **İş mantığı:** `src/api/analist_yonetimi.py` içine yeni fonksiyon yazın. Kalıp: `analist_aktifligini_degistir`
   (kimlik doğrula -> `psycopg.connect` -> tek transaction -> parametreli SQL -> hata durumunda `AnalistIslemHatasi(kod, mesaj)`).
2. **Hata kodu -> HTTP durumu:** yeni bir `AnalistIslemHatasi` kodu kullandıysanız `src/api/web.py` ->
   `YONETIM_HATA_DURUMLARI` sözlüğüne ekleyin (eklemezseniz 500 verir; bilerek böyle).
3. **Rota:** `src/api/web.py` içine `@web.post("/yonetici/analistler/<int:analist_id>/...")` ekleyin. Kalıp:
   `analist_aktifligi_isle` (önce `yonetim_on_kontrol(post=True)`, sonra `yonetim_islemini_calistir(...)`, sonra `flash` ve 303 yönlendirme).
   CSRF, yönetici yetkisi ve bayrak kontrolü `yonetim_on_kontrol` içinde hazırdır.
4. **Buton/form:** `src/api/templates/analist_yonetimi.html` (formda `csrf_token` alanını unutmayın; örnek: aktiflik formu).
5. **Veritabanı izni:** yeni bir sütun/tabloya yazıyorsanız `database/roles.sql` içinde `siber_api` için en dar izni
   (`GRANT UPDATE (sütun)`) ekleyin ve yeni migration yazın. Mevcut tablolarda mevcut sütunlara yazıyorsanız izin gerekmez.
6. **Metinler:** madde 9. Testler: `tests/test_analist_yonetimi.py` (iş mantığı), `tests/test_web_analist_yonetimi.py` (rota).

## 8. Arayüze yeni sütun veya buton eklemek

- **Yönetici olay tablosuna sütun:** `src/api/db.py` -> `OLAY_LISTE_DURUMLU_SORGUSU` (SELECT'e sütunu ekleyin; sırası önemlidir),
  `DURUM_SUTUNLARI` (aynı sırayla sözlük anahtarı), sonra `src/api/templates/yonetici.html` (bir `<th>` ve bir `<td>`).
  Bayrak kapalıyken kullanılan sade sorgu için `OLAY_LISTE_SORGUSU` ve `LISTE_SUTUNLARI`.
  Test uyarısı: `tests/test_yonetici_olay_tablosu.py` tablonun başlık listesini birebir denetler; yeni sütun için başlık listesini güncelleyin.
- **Analist listesi:** `ANALIST_OLAY_SORGUSU` + `ANALIST_LISTE_SUTUNLARI` + `analist.html`. Detay sayfası: `OLAY_DETAY_SORGUSU` + `DETAY_SUTUNLARI` + `olay_detay.html`.
- **Buton:** form her zaman POST olmalı ve `csrf_token` içermeli (örnek: `olay_detay.html`'deki "Olayı Kapat" formu).
  Arkasına rota ve iş mantığı eklenir (madde 7 ya da `src/api/inceleme.py` kalıbı).
  Test uyarısı: birçok test sayfadaki form ve düğme sayısını denetler; yeni buton eklerseniz bu sayıları güncelleyin.

## 9. Yeni Türkçe/İngilizce metin eklemek

1. Şablonda: `{{ t("Türkçe metin") }}`. Sunucu mesajında: `hata_sayfasi("Başlık", "Mesaj", ...)` ya da `flash("Mesaj")` (otomatik çevrilir).
2. `src/api/dil.py` -> `EN` sözlüğüne `"Türkçe metin": "English text",` satırı ekleyin. **Anahtar, Türkçe metinle harfi harfine aynı olmalı.**
3. Uzun paragraflar için şablonda `{% if dil == "en" %}...{% else %}...{% endif %}` kullanılır.
4. Kontrol: `tests/test_dil.py` şablonlardaki ve sunucu mesajlarındaki her metnin `EN` içinde bulunduğunu otomatik denetler;
   eksik çeviri varsa test hangi metni eklemeniz gerektiğini yazar.
Kullanıcı verisi (kullanıcı adı, not, IP) asla çevrilmez.

## 10. Özellik bayrakları ve ayarlar

| Ortam değişkeni | Etkisi | Nerede okunur |
|---|---|---|
| `ANALYST_EVENTS_ENABLED` | Analist olay ekranları ve yönetici yönetim sayfaları | `src/api/db.py` -> `analist_olaylari_acik_mi` |
| `AUTO_ASSIGN_ENABLED` | Otomatik atama ve yeniden açma | `src/api/db.py` -> `otomatik_atama_acik_mi` |
| `API_KEY`, `DATABASE_URL`, `SECRET_KEY`, `COOKIE_SECURE` | Zorunlu ayarlar | `src/api/config.py` |

## Dokunmayın (güvenlik bağlı)
- `database/migrations/001-005`: uygulanmış migration'ları değiştirmeyin, yenisini ekleyin.
- Sorgularda değeri `%s` ile gönderin, SQL metnine f-string ile değer yapıştırmayın.
- Rotalarda `yetkili_kullaniciyi_getir` / `yonetim_on_kontrol` / `olay_islemi_on_kontrol` ve CSRF kontrollerini atlamayın.
- Şablonlarda `|safe`, `Markup`, `autoescape` kullanmayın (XSS koruması; testler bunu denetler).
