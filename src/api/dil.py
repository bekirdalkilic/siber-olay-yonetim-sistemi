"""Arayüz dili: Türkçe (varsayılan) ve İngilizce.

Nasıl çalışır: şablonlardaki ve sunucu mesajlarındaki metinlerin ANAHTARI Türkçe metnin kendisidir.
Dil "tr" iken metin olduğu gibi çıkar (çıktı çeviri sistemi yokmuş gibi aynıdır); dil "en" iken aşağıdaki
sözlükten İngilizcesi alınır, sözlükte yoksa Türkçesi gösterilir (sayfa bozulmaz). Dil tercihi oturumda ("dil")
tutulur ve POST /dil ile değişir. Kullanıcı verisi (kullanıcı adları, notlar, IP'ler) HİÇBİR ZAMAN çevrilmez.

Şablonlarda:  {{ t("Metin") }}            sabit şablon metni
              {{ cevir(degisken) }}       sunucu mesajı ya da etiket
              (ikisi de aynı işlevdir ve düz metin döner: çıktı Jinja'nın otomatik kaçışından geçer)
              {% if dil == "en" %}...{% else %}...{% endif %}   uzun paragraflar
"""
from flask import session

DILLER = ("tr", "en")
VARSAYILAN_DIL = "tr"

EN = {
    # --- genel / gezinme ---
    "Olay Yönetimi": "Incident Management",
    "Güvenlik Duvarı Olay Yönetimi": "Firewall Incident Management",
    "Yönetici": "Administrator",
    "Analist": "Analyst",
    "Çıkış yap": "Log out",
    "Dil": "Language",
    "Geri dön": "Go back",
    # --- giriş ---
    "Giriş": "Login",
    "Giriş yap": "Log in",
    "Kullanıcı adı": "Username",
    "Parola": "Password",
    "Kullanıcı adı veya parola hatalı ya da hesap geçici olarak kilitli.":
        "Incorrect username or password, or the account is temporarily locked.",
    "Güvenlik doğrulaması başarısız": "Security check failed",
    "Form süresi dolmuş olabilir. Giriş sayfasını yenileyip tekrar deneyin.":
        "The form may have expired. Reload the login page and try again.",
    "Çıkış yapılamadı. Sayfayı yenileyip tekrar deneyin.": "Could not log out. Reload the page and try again.",
    "İşlem yapılamadı. Olay sayfasını yenileyip tekrar deneyin.":
        "The action could not be completed. Reload the incident page and try again.",
    "İşlem yapılamadı. Sayfayı yenileyip tekrar deneyin.":
        "The action could not be completed. Reload the page and try again.",
    "Hizmet kullanılamıyor": "Service unavailable",
    "Sistem şu an yanıt veremiyor. Lütfen daha sonra tekrar deneyin.":
        "The system cannot respond right now. Please try again later.",
    "Veritabanı güncellemesi gerekli": "Database update required",
    "Bu işlem için database/migrations/004_analist_yonetimi.sql uygulanmış olmalı. Veritabanı yöneticisine başvurun.":
        "This action requires database/migrations/004_analist_yonetimi.sql to be applied. Contact the database administrator.",
    "Sayfa bulunamadı": "Page not found",
    "İstediğiniz sayfa bulunamadı.": "The page you requested was not found.",
    "Olay bulunamadı": "Incident not found",
    "İstediğiniz olay bulunamadı.": "The incident you requested was not found.",
    # --- durumlar ve işlem türleri ---
    "Beklemede": "Pending",
    "Atandı": "Assigned",
    "İnceleniyor": "Under review",
    "Kapatıldı": "Closed",
    "İncelemeye başlandı": "Review started",
    "Not eklendi": "Note added",
    "Olay kapatıldı": "Incident closed",
    "Yeniden atandı": "Reassigned",
    "Yeniden açıldı": "Reopened",
    "Sistem": "System",
    "Kapatılmış olay yeni bir tespitle yeniden açıldı.": "A closed incident was reopened by a new detection.",
    "Düşük": "Low",
    "Orta": "Medium",
    "Yüksek": "High",
    "Kritik": "Critical",
    # --- yönetici paneli ---
    "Yönetici Paneli": "Administrator Panel",
    "Hoş geldiniz,": "Welcome,",
    "Planlanan İşlemler": "Planned Features",
    "Kullanıcı hesaplarını yönetme": "Managing user accounts",
    "Kayıtlı cihazları görüntüleme": "Viewing registered devices",
    "Olay durumunu takip etme": "Tracking incident status",
    "Yönetim": "Management",
    "Analist Yönetimi": "Analyst Management",
    "Olay Yeniden Atama": "Incident Reassignment",
    "Son Güvenlik Olayları": "Latest Security Incidents",
    "Henüz kayıtlı güvenlik olayı yok.": "There are no recorded security incidents yet.",
    "Olay ID": "Incident ID",
    "Olay türü": "Incident type",
    "Kaynak IP": "Source IP",
    "Hedef IP": "Destination IP",
    "Cihaz": "Device",
    "Durum": "Status",
    "Atanan analist": "Assigned analyst",
    "Atanmadı": "Unassigned",
    "Son görülme (UTC+03:00)": "Last seen (UTC+03:00)",
    "Tekrar sayısı": "Repeat count",
    # --- analist paneli ---
    "Analist Paneli": "Analyst Panel",
    "Yapabilecekleriniz": "What you can do",
    "Size atanan olayların ayrıntılarını ve işlem geçmişini görüntüleme":
        "View the details and history of incidents assigned to you",
    "İncelemeyi başlatma": "Start a review",
    "İnceleme sırasında olaya not ekleme": "Add notes to the incident during the review",
    "İncelemesi biten olayı kapanış gerekçesiyle kapatma": "Close a reviewed incident with a closing reason",
    "Güvenlik olaylarını görüntüleme": "Viewing security incidents",
    "Olay detaylarını inceleme": "Reviewing incident details",
    "Olayların durumunu takip etme": "Tracking the status of incidents",
    "Bana Atanan Olaylar": "Incidents Assigned to Me",
    "Size atanmış olay bulunmuyor.": "No incidents are assigned to you.",
    "Ayrıntı": "Details",
    "Detay": "Details",
    # --- olay detayı ---
    "Olay": "Incident",
    "← Atanan olaylarıma dön": "← Back to my assigned incidents",
    "İlk görülme": "First seen",
    "Son görülme": "Last seen",
    "İlk alarm zamanı": "First alert time",
    "İncelemeye Başla": "Start Review",
    "Not": "Note",
    "Not Ekle": "Add Note",
    "Kapanış gerekçesi": "Closing reason",
    "Olayı Kapat": "Close Incident",
    "Olay Geçmişi": "Incident History",
    "İşlemler eskiden yeniye doğru sıralanır.": "Actions are listed from oldest to newest.",
    "Sıra": "No.",
    "Zaman (UTC+03:00)": "Time (UTC+03:00)",
    "İşlem": "Action",
    "Kullanıcı": "User",
    "Açıklama": "Description",
    "Bu olay için henüz kayıtlı işlem yok.": "There are no recorded actions for this incident yet.",
    "Zamanlar UTC+03:00 saatiyle gösterilir.": "Times are shown in UTC+03:00.",
    "Bu ekran salt okunurdur.": "This screen is read-only.",
    # --- analist yönetimi ---
    "Yeni analist": "New analyst",
    "3-50 karakter: harf, rakam, nokta, alt çizgi, tire.": "3-50 characters: letters, digits, dot, underscore, hyphen.",
    "En az 10 karakter; kullanıcı adından farklı olmalı.": "At least 10 characters; must differ from the username.",
    "Uzmanlık": "Expertise",
    "Port tarama": "Port scan",
    "SSH kaba kuvvet": "SSH brute force",
    "Aktif": "Active",
    "Pasif": "Inactive",
    "Analist oluştur": "Create analyst",
    "Analistler": "Analysts",
    "Açık olay": "Open incidents",
    "Kaydet": "Save",
    "Pasifleştir": "Deactivate",
    "Aktifleştir": "Activate",
    "Henüz analist yok.": "There are no analysts yet.",
    # --- yeniden atama ---
    "Öncelik": "Priority",
    "Yeniden ata": "Reassign",
    "Şimdiki analist": "Current analyst",
    "Seçin": "Select",
    "Yeniden atanabilecek açık olay yok.": "There are no open incidents that can be reassigned.",
    "Yalnızca aktif, bu olay türünde uzman ve 5 açık olayın altındaki analistler listelenir.":
        "Only active analysts who are experts in this incident type and have fewer than 5 open incidents are listed.",
    "Bu olay için uygun analist yok (aktif, uzman ve 5 açık olayın altında olan başka analist bulunamadı).":
        "There is no suitable analyst for this incident (no other active, expert analyst with fewer than 5 open incidents).",
    # --- bildirimler ---
    "Analist oluşturuldu.": "Analyst created.",
    "Analist etkinleştirildi.": "Analyst activated.",
    "Analist pasifleştirildi.": "Analyst deactivated.",
    "Uzmanlıklar güncellendi.": "Expertise updated.",
    "Olay yeniden atandı.": "Incident reassigned.",
    # --- hata sayfaları (başlık) ---
    "Geçersiz kullanıcı adı": "Invalid username",
    "Geçersiz parola": "Invalid password",
    "Geçersiz uzmanlık": "Invalid expertise",
    "Kullanıcı adı kullanılıyor": "Username already in use",
    "Analist bulunamadı": "Analyst not found",
    "Yetkisiz işlem": "Unauthorized action",
    "İşlem yapılamadı": "Action could not be completed",
    "Geçersiz istek": "Invalid request",
    "Geçersiz seçim": "Invalid selection",
    "Geçersiz açıklama": "Invalid description",
    "Geçersiz dil.": "Invalid language.",
    # --- hata sayfaları (mesaj) ---
    "Geçersiz aktiflik değeri.": "Invalid active value.",
    "Lütfen bir analist seçin.": "Please select an analyst.",
    "Kullanıcı adı 3-50 karakter olmalı; yalnızca harf, rakam, '.', '_' ve '-' içerebilir.":
        "The username must be 3-50 characters and may only contain letters, digits, '.', '_' and '-'.",
    "Parola geçersiz.": "Invalid password.",
    "Parola en az 10 karakter olmalı.": "The password must be at least 10 characters.",
    "Parola en fazla 256 karakter olabilir.": "The password can be at most 256 characters.",
    "Parola geçersiz karakter içeriyor.": "The password contains invalid characters.",
    "Parola kullanıcı adıyla aynı olamaz.": "The password cannot be the same as the username.",
    "Geçersiz uzmanlık seçimi.": "Invalid expertise selection.",
    "Bu kullanıcı adı zaten kullanılıyor.": "This username is already in use.",
    "Analist bulunamadı.": "Analyst not found.",
    "Olay bulunamadı.": "Incident not found.",
    "Bu işlem için yetkiniz yok.": "You are not authorized for this action.",
    "Kapatılmış olay yeniden atanamaz.": "A closed incident cannot be reassigned.",
    "Olay henüz bir analiste atanmamış; yeniden atanamaz.":
        "The incident has not been assigned to an analyst yet; it cannot be reassigned.",
    "Olay bu işlem için uygun durumda değil.": "The incident is not in a suitable state for this action.",
    "Seçilen analist atama için uygun değil.": "The selected analyst is not eligible for assignment.",
    "Olay zaten bu analistte.": "The incident already belongs to this analyst.",
    "Seçilen analist bu olay türünde uzman değil.": "The selected analyst is not an expert in this incident type.",
    "Seçilen analistin 5 açık olayı var; yeni olay alamaz.":
        "The selected analyst already has 5 open incidents and cannot take another.",
    "Açıklama boş olamaz.": "The description cannot be empty.",
    "Açıklama en fazla 2000 karakter olabilir.": "The description can be at most 2000 characters.",
    "Açıklama geçersiz karakter içeriyor.": "The description contains invalid characters.",
    "Açıklama metin olmalı.": "The description must be text.",
}


def aktif_dil():
    """Oturumdaki dil ("tr" ya da "en"); geçersiz ya da yoksa Türkçe."""
    dil = session.get("dil")
    return dil if dil in DILLER else VARSAYILAN_DIL


def cevir(metin):
    """Sabit bir Türkçe metni aktif dile çevirir; İngilizce sözlükte yoksa metin aynen döner (str)."""
    if aktif_dil() == "en" and isinstance(metin, str):
        return EN.get(metin, metin)
    return metin
