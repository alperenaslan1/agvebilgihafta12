"""Sentetik normal trafik kayitlari uretir (Zeek conn.log benzeri CSV).

Kullanim: python sentetik_uret.py [adet]   ->  veri/normal_trafik.csv
Ayni seed ile her calistirmada ayni veri cikar (rapor tekrarlanabilir olsun diye).
Dis IP'ler RFC 5737 dokumantasyon araliklarindan secilir; gercek adres yoktur.
"""
import csv
import random
import sys
from datetime import datetime, timedelta
from pathlib import Path

SEED = 42
GATEWAY = "10.0.2.1"          # DNS + NTP
SUNUCU = "10.0.2.3"           # Metasploitable 2: web 80, Tomcat 8180, SSH 22
ISTEMCILER = ["10.0.2.5"] + [f"10.0.2.{i}" for i in range(10, 30)]  # Win7 + sentetik is istasyonlari
ADMIN = "10.0.2.10"
DIS_AGLAR = ["203.0.113.", "198.51.100."]

rnd = random.Random(SEED)


def win_port():
    return rnd.randint(49152, 65535)      # Windows gecici port araligi


def linux_port():
    return rnd.randint(32768, 60999)      # Linux gecici port araligi


def dis_ip():
    return rnd.choice(DIS_AGLAR) + str(rnd.randint(1, 254))


def sure(medyan, en_az, en_cok):
    return round(min(max(rnd.lognormvariate(0, 1) * medyan, en_az), en_cok), 3)


# (agirlik, uretici) -> (src, sport, dst, dport, proto, sure, orig_bytes, resp_bytes, tur)
def dns():
    return rnd.choice(ISTEMCILER), win_port(), GATEWAY, 53, "udp", sure(0.03, 0.005, 0.5), rnd.randint(60, 90), rnd.randint(90, 400), "dns"


def ntp():
    return rnd.choice(ISTEMCILER), 123, GATEWAY, 123, "udp", sure(0.02, 0.005, 0.2), 48, 48, "ntp"


def https():
    return rnd.choice(ISTEMCILER), win_port(), dis_ip(), 443, "tcp", sure(6, 0.2, 300), rnd.randint(800, 20000), rnd.randint(5000, 2_000_000), "https"


def http():
    return rnd.choice(ISTEMCILER), win_port(), dis_ip(), 80, "tcp", sure(2, 0.1, 60), rnd.randint(300, 3000), rnd.randint(1000, 500_000), "http"


def ic_web():
    return rnd.choice(ISTEMCILER), win_port(), SUNUCU, rnd.choice([80, 8180]), "tcp", sure(3, 0.1, 120), rnd.randint(300, 5000), rnd.randint(1000, 300_000), "ic_web"


def admin_ssh():
    # uzun sureli ama IZINLI ve ICE dogru: sure tek basina alarm sebebi olmamali
    return ADMIN, win_port(), SUNUCU, 22, "tcp", sure(600, 30, 3600), rnd.randint(5000, 80000), rnd.randint(10000, 400000), "admin_ssh"


def websocket():
    # uzun sureli DIS YONLU ama 443: Teams/Slack benzeri, yanlis alarm adayi
    return rnd.choice(ISTEMCILER), win_port(), dis_ip(), 443, "tcp", sure(2400, 900, 7200), rnd.randint(20000, 200000), rnd.randint(50000, 900000), "websocket"


def sunucu_guncelleme():
    return SUNUCU, linux_port(), dis_ip(), 80, "tcp", sure(8, 1, 120), rnd.randint(500, 4000), rnd.randint(100_000, 5_000_000), "apt_update"


def push_5228():
    # mesru ama reverse shell'e cok benzeyen: dis yonlu, yuksek port, uzun sure (Google push bildirimi)
    return rnd.choice(ISTEMCILER), win_port(), dis_ip(), 5228, "tcp", sure(2400, 600, 7200), rnd.randint(5000, 40000), rnd.randint(5000, 60000), "push_5228"


def stun():
    # goruntulu gorusme NAT gecisi: dis yonlu, yuksek port, kisa, UDP
    return rnd.choice(ISTEMCILER), win_port(), dis_ip(), 3478, "udp", sure(0.5, 0.05, 5), rnd.randint(100, 600), rnd.randint(100, 600), "stun"


def git_ssh():
    # gelistirici: disari SSH (22), politikada yok ama dusuk port
    return rnd.choice(ISTEMCILER), win_port(), dis_ip(), 22, "tcp", sure(4, 0.5, 60), rnd.randint(2000, 20000), rnd.randint(5000, 2_000_000), "git_ssh"


URETICILER = [(30, dns), (3, ntp), (40, https), (8, http), (12, ic_web), (2, admin_ssh), (3, websocket),
              (2, sunucu_guncelleme), (0.5, push_5228), (0.5, stun), (0.5, git_ssh)]


def main():
    adet = int(sys.argv[1]) if len(sys.argv) > 1 else 2000
    agirlik = [a for a, _ in URETICILER]
    fonk = [f for _, f in URETICILER]
    baslangic = datetime(2026, 12, 1, 8, 0, 0)
    satirlar = []
    for _ in range(adet):
        src, sp, dst, dp, proto, d, ob, rb, tur = rnd.choices(fonk, agirlik)[0]()
        ts = baslangic + timedelta(seconds=rnd.uniform(0, 10 * 3600))  # 08:00-18:00 mesai
        satirlar.append([ts.isoformat(timespec="seconds"), src, sp, dst, dp, proto, d, ob, rb, "normal", tur])
    satirlar.sort(key=lambda r: r[0])

    cikis = Path(__file__).parent / "veri" / "normal_trafik.csv"
    cikis.parent.mkdir(exist_ok=True)
    with cikis.open("w", newline="", encoding="utf-8") as f:
        w = csv.writer(f)
        w.writerow(["ts", "src_ip", "src_port", "dst_ip", "dst_port", "proto", "duration_s", "orig_bytes", "resp_bytes", "etiket", "kaynak"])
        w.writerows(satirlar)
    print(f"{adet} normal kayit yazildi: {cikis}")


if __name__ == "__main__":
    main()
