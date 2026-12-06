# Reverse TCP Bağlantılarının Ağ Kayıtlarından Tespiti

**Amaç:** Beklenmeyen dış yönlü bağlantıları tanımak.
**Yöntem:** Rehberdeki (Pentest_Lab_Rehberi.pdf) örnek bağlantı kayıtlarını sentetik normal trafikle karşılaştırmak; bağlantı yönünü ve süresini analiz etmek.

Rapor: `Reverse_TCP_Tespit_Raporu.docx` (çevrimiçi sürüm: https://claude.ai/artifact/B66DYWhZcXgZ4ydJ8f9zo8).

## Klasör

| Dosya | Ne işe yarar |
|---|---|
| `Reverse_TCP_Tespit_Raporu.docx` | Teslim edilecek rapor (2 grafik, 1 çizim) |
| `veri/rehber_kayitlari.csv` | Rehberden alınan 4 reverse TCP oturumu (s.15/17, 22, 35, 40) |
| `veri/normal_trafik.csv` | 2000 satırlık sentetik normal trafik |
| `sentetik_uret.py` | Normal trafiği üretir (seed=42, her seferinde aynı veri) |
| `analiz.py` | Yön/port/süre puanlaması, iyileştirme deneyleri, testler |
| `cikti/sonuclar.csv` | Her bağlantının Y, P, S, H değerleri ve v1 alarmı |
| `cikti/deneyler.csv` | Tüm deneylerin TP, FN, FP, TN değerleri |

Çalıştırma (yalnız Python 3, ek kütüphane gerekmez):

```
python sentetik_uret.py
python analiz.py --test
python analiz.py
```

## Kavram

Reverse TCP'de bağlantıyı **kurban başlatır**. Metasploit çıktısı `10.0.2.4:4444 -> 10.0.2.5:49158` dinleyicinin bakış açısıdır. Ağ kaydında başlatan taraf görünür: `10.0.2.5:49158 -> 10.0.2.4:4444`.

Rehber yalnız IP ve port veriyor. Süre ve bayt değerleri varsayımdır (`kaynak` sütununda yazıyor).

## Özellikler

| Özellik | Kural |
|---|---|
| Y — beklenmeyen yön | Korunan makine başlatmış ve hedef politikada yok (iç DNS/NTP/web/SSH, dışarıya 80/443) |
| P — standart dışı port | Hedef port > 1023 ve 8080/8180/8443 değil |
| S — uzun süre | TCP süresi > normal TCP sürelerinin %95'lik dilimi (1280,5 s) |
| H — bilinmeyen iç hedef | Hedef iç ağda ama korunan makine veya ağ geçidi değil |

## Sonuçlar

| Deney | Kural | TP | FP |
|---|---|---|---|
| v1 | Y ve (P veya S) | 4/4 | 23 |
| v1 + 5228 politikada | Y ve (P veya S) | 4/4 | 12 |
| v1 + yalnız TCP | Y ve (P veya S) | 4/4 | 11 |
| v2 (ikisi birlikte) | Y ve (P veya S) | 4/4 | 0 |
| v2, yalnız Y ve S | Y ve S | 1/4 | 0 |
| v3 | Y ve (P veya S veya H) | 4/4 | 0 |

Kaçınma senaryoları (4 rehber oturumu değiştirilerek):

| Senaryo | v2 | v3 |
|---|---|---|
| LPORT=443 | 1/4 | 4/4 |
| Oturum 20 s | 4/4 | 4/4 |
| 443 + 20 s | 0/4 | 4/4 |
| Saldırgan internette, 443 | 0/4 | 0/4 |

Ana bulgu: yön en güçlü özellik, süre tek başına zayıf. Süre eşiğini 67 normal bağlantı aşıyor, 4 reverse oturumdan 3'ü eşiğin altında kalıyor. İnternetteki bir saldırgan 443 kullanırsa kayıt analizi yetmiyor; çıkış filtrelemesi ve proxy gerekir.

## Sınırlılıklar

- Normal trafik sentetik, reverse oturumların süreleri varsayım, yalnız 4 reverse örneği var.
- Gerçek lab kaydı alınmadı: ders kuralı hazır zararlı yazılımı yasaklıyor.

İsteğe bağlı gerçek kayıt (zararsız, kabuk açmaz; önce hocaya sorun):

```
# Kali (10.0.2.4)
sudo tcpdump -i eth0 -w reverse_ornek.pcap tcp port 4444
nc -lvnp 4444
# Metasploitable (10.0.2.3)
nc 10.0.2.4 4444
```

Wireshark'ta `Statistics > Conversations > TCP` yönü, portu ve süreyi verir.
