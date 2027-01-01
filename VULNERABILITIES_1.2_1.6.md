# 1.2 (SQL Injection) ve 1.6 (PLC Direct Write) - Ne Yapıldı, Nasıl Test Edilir

Bu dosya, 1.2 ve 1.6 görevlerinde ne eklendiğini ve bunları kendi
bilgisayarınızda nasıl deneyeceğinizi anlatıyor. Repo'yu `git pull` ile
güncelledikten sonra buradan devam edin.

## Yeni eklenen klasörler/dosyalar

```
vulnerable/scada_app/   -> web app'in GUVENLIK ACIGI OLAN kopyasi (port 5000)
patched/scada_app/      -> ayni ozellik, DUZELTILMIS kopyasi        (port 5001)
plc_modbus/plc_modbus_server.py          -> acikli Modbus PLC (port 5020)
plc_modbus/plc_modbus_server_patched.py  -> duzeltilmis Modbus PLC (port 5021)
plc_dnp3/plc_dnp3_server.py              -> acikli DNP3 PLC (port 20000)
plc_dnp3/plc_dnp3_server_patched.py      -> duzeltilmis DNP3 PLC (port 20001)
attacks/                -> saldirilari otomatik calistiran test scriptleri
```

Vulnerable ve patched'i **aynı anda** farklı portlarda çalıştırabilirsiniz,
ikisi de aynı PLC'lere bağlanır.

## Kurulum (herkes için ortak)

```
cd database
python populate.py
```

Bu, kullanıcı adı/şifre listesini terminale basar (örn. `operator1` / `Operator!2026`).

---

## 1.2 - SQL Injection (manuel escaping hatası)

**Nerede:** "Fault Alarms" sayfasındaki arama kutusu (`/faults?q=...`).

**Sorun:** Geliştirici kullanıcının yazdığı `'` karakterini `\'` yaparak
"güvenli hale getirdiğini" sanıyor. Ama veritabanımız SQLite, ve SQLite
`\` karakterine özel bir anlam yüklemiyor - yani bu "temizleme" hiçbir
şey yapmıyor. Kullanıcı hâlâ tırnaktan çıkıp kendi SQL kodunu
çalıştırabiliyor.

### Adım adım test (vulnerable - port 5000)

1. Üç terminalde PLC'leri ve vulnerable app'i başlatın (ana README'deki gibi,
   ama `scada_app` yerine `vulnerable/scada_app` klasörüne girin).
2. Tarayıcıdan `http://127.0.0.1:5000` adresine girip `operator1` /
   `Operator!2026` ile giriş yapın.
3. "Fault Alarms" sayfasına gidin, arama kutusuna şunu yapıştırın:
   ```
   xyz' UNION SELECT id, username, password_hash, role, created_at, 0, NULL, NULL, NULL FROM users --
   ```
4. Sonuç tablosunda, arıza kodu/açıklaması sütunlarında aslında
   **kullanıcı adları ve şifre hash'lerinin** göründüğünü göreceksiniz.

### Otomatik script ile test

```
cd attacks
pip install -r requirements.txt
python sqli_fault_search_attack.py --port 5000
```

Login'i kendisi yapar, saldırıyı kendisi dener, sonucu ekrana basar.

### Patched'te aynı şeyi deneyin (port 5001)

```
cd patched/scada_app
python app.py
```

Sonra aynı script'i `--port 5001` ile çalıştırın - hiçbir şey sızmadığını
göreceksiniz, çünkü patched versiyon parametreli sorgu kullanıyor.

---

## 1.6 - PLC değerlerine direkt, web sitesine hiç girmeden yazma

**Sorun:** Modbus TCP ve DNP3 protokollerinin ikisi de hiçbir kimlik
doğrulama istemiyor. Web sitesine hiç login olmadan, direkt PLC'nin
portuna bağlanıp "pompa hızını değiştir" diyebiliyorsunuz.

### Adım adım test (vulnerable PLC'ler - port 5020 / 20000)

Web app'e hiç ihtiyaç yok, sadece PLC'lerin çalışıyor olması yeterli.

```
cd attacks
python modbus_direct_write_attack.py --port 5020
```
Pompa RPM'inin, hiçbir login/izin olmadan 2999'a (tehlikeli seviye)
zıpladığını göreceksiniz.

```
python dnp3_direct_write_attack.py --port 20000
```
Aynı şekilde vananın %100'e zorlandığını göreceksiniz.

### Patched PLC'lerde deneyin (port 5021 / 20001)

Önce patched PLC'leri ayrı terminallerde başlatın:
```
cd plc_modbus && python plc_modbus_server_patched.py --port 5021
cd plc_dnp3 && python plc_dnp3_server_patched.py --port 20001
```

Sonra:
```
python modbus_direct_write_attack.py --port 5021
```
Bu kabul edilir (çünkü 127.0.0.1'den geliyor - gerçek SCADA da oradan
konuşur). Ama:
```
python modbus_direct_write_attack.py --port 5021 --bind-ip 127.0.0.2
```
Bu **reddedilir** - çünkü patched PLC, sadece belirli bir IP'den (SCADA
uygulamasının IP'si) gelen yazma isteklerini kabul ediyor, başka hiçbir
yerden geleni kabul etmiyor. Aynısını DNP3 için `dnp3_direct_write_attack.py`
ile de deneyebilirsiniz.

### Sonuçları nerede göreceksiniz

Her iki app'in de (`vulnerable` ve `patched`) `/monitoring` sayfasında
tüm bu denemeler loglanıyor - "SQL Injection", "Unauthorized Direct PLC
Write" gibi etiketlerle sınıflandırılmış halde görünüyor. Raporda/videoda
bu sayfayı göstermek iyi olur.
