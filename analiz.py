"""Reverse TCP baglantilarini yon + sure ile tespit eder.

Kullanim:
  python analiz.py          -> veri/*.csv okunur, cikti/sonuclar.csv yazilir, ozet basilir
  python analiz.py --test   -> kural mantigini ornek kayitlarla dogrular
Ayrica iyilestirme denemeleri cikti/deneyler.csv dosyasina yazilir.

Temel fikir: Reverse TCP'de baglantiyi KURBAN baslatir. Ag kaydinda
"ic makine -> beklenmeyen hedef:yuksek port, uzun sure" olarak gorunur.
Metasploit ciktisindaki "10.0.2.4:4444 -> 10.0.2.5:49158" dinleyicinin bakis acisidir;
TCP'yi baslatan taraf 10.0.2.5:49158'dir.
"""
import csv
import statistics
import sys
from pathlib import Path

KOK = Path(__file__).parent

# Politika: korunan makineler hangi hedeflere baslatabilir?
KORUNAN = {"10.0.2.3", "10.0.2.5"} | {f"10.0.2.{i}" for i in range(10, 30)}
IC_AG = "10.0.2."
GATEWAY = "10.0.2.1"
IZINLI_IC = {("10.0.2.1", 53), ("10.0.2.1", 123), ("10.0.2.3", 80), ("10.0.2.3", 8180), ("10.0.2.3", 22)}
IZINLI_DIS_PORT = {80, 443}
BILINEN_YUKSEK_PORT = {8080, 8180, 8443}
ESIK_YUZDELIK = 95  # sure esigi: normal TCP surelerinin %95'lik dilimi


def oku(yol):
    with open(yol, encoding="utf-8") as f:
        satirlar = list(csv.DictReader(f))
    for r in satirlar:
        r["src_port"], r["dst_port"] = int(r["src_port"]), int(r["dst_port"])
        r["duration_s"] = float(r["duration_s"])
    return satirlar


def izinli_mi(r, dis_port=IZINLI_DIS_PORT):
    if r["dst_ip"].startswith(IC_AG):
        return (r["dst_ip"], r["dst_port"]) in IZINLI_IC
    return r["dst_port"] in dis_port


def puanla(r, sure_esik, dis_port=IZINLI_DIS_PORT, sadece_tcp=False):
    """Ozellikler: Y=beklenmeyen yon (2 puan), P=standart disi yuksek hedef port (1), S=uzun sure (1).
    H (puana girmez, bilgi): hedef ic agda ama bilinen bir makine degil."""
    y = r["src_ip"] in KORUNAN and not izinli_mi(r, dis_port) and (r["proto"] == "tcp" or not sadece_tcp)
    p = r["dst_port"] > 1023 and r["dst_port"] not in BILINEN_YUKSEK_PORT
    s = r["proto"] == "tcp" and r["duration_s"] > sure_esik
    h = r["dst_ip"].startswith(IC_AG) and r["dst_ip"] not in KORUNAN and r["dst_ip"] != GATEWAY
    puan = 2 * y + p + s
    # alarm icin yon sart: sure/port tek basina alarm uretmez (websocket, ssh yanlis alarmlari)
    return {"Y": int(y), "P": int(p), "S": int(s), "H": int(h), "puan": puan, "alarm": int(y and puan >= 3)}


def sure_esigi(normal, yuzdelik=ESIK_YUZDELIK):
    tcp = sorted(r["duration_s"] for r in normal if r["proto"] == "tcp")
    return statistics.quantiles(tcp, n=100)[yuzdelik - 1]


def matris(sonuc):
    """sonuc: (etiket, alarm) ciftleri -> TP, FN, FP, TN"""
    tp = sum(1 for e, a in sonuc if a and e == "reverse")
    fn = sum(1 for e, a in sonuc if not a and e == "reverse")
    fp = sum(1 for e, a in sonuc if a and e == "normal")
    return tp, fn, fp, len(sonuc) - tp - fn - fp


V2_PORT = IZINLI_DIS_PORT | {5228}  # Google push politikaya eklendi
DENEYLER = [  # ad, izinli dis port, sadece tcp, sure yuzdeligi, alarm kurali
    ("1 Temel (v1)", IZINLI_DIS_PORT, False, 95, "Y ve (P veya S)"),
    ("2 Politikaya 5228 eklendi", V2_PORT, False, 95, "Y ve (P veya S)"),
    ("3 Yalniz TCP", IZINLI_DIS_PORT, True, 95, "Y ve (P veya S)"),
    ("4 v2 = 2 + 3", V2_PORT, True, 95, "Y ve (P veya S)"),
    ("5 v2, esik %90", V2_PORT, True, 90, "Y ve (P veya S)"),
    ("6 v2, esik %99", V2_PORT, True, 99, "Y ve (P veya S)"),
    ("7 v2, yalniz Y ve S", V2_PORT, True, 95, "Y ve S"),
    ("8 v2, yalniz Y ve H", V2_PORT, True, 95, "Y ve H"),
    ("9 v3 = v2 + H", V2_PORT, True, 95, "Y ve (P veya S veya H)"),
]
KACINMA_DENEYLERI = ("4", "9")


def kural(p, ad):
    if ad == "Y ve S":
        return p["Y"] and p["S"]
    if ad == "Y ve H":
        return p["Y"] and p["H"]
    if ad == "Y ve (P veya S veya H)":
        return p["Y"] and (p["P"] or p["S"] or p["H"])
    return p["alarm"]


def kacinma(rehber, **degisen):
    """Rehber kayitlarini saldirganin degistirebilecegi alanlarla kopyalar."""
    return [{**r, **degisen} for r in rehber]


def deneyler(normal, rehber):
    satirlar = []
    senaryolar = [("rehber", rehber),
                  ("LPORT=443", kacinma(rehber, dst_port=443)),
                  ("kisa oturum 20 s", kacinma(rehber, duration_s=20.0)),
                  ("443 + kisa", kacinma(rehber, dst_port=443, duration_s=20.0)),
                  ("dis saldirgan 443", kacinma(rehber, dst_ip="198.51.100.66", dst_port=443))]
    for ad, dis_port, tcp, yuzde, kural_ad in DENEYLER:
        esik = sure_esigi(normal, yuzde)
        for sen_ad, reverse in senaryolar:
            if sen_ad != "rehber" and not ad.startswith(KACINMA_DENEYLERI):
                continue  # kacinma senaryolari yalniz v2 icin
            sonuc = [(r["etiket"], kural(puanla(r, esik, dis_port, tcp), kural_ad)) for r in normal + reverse]
            tp, fn, fp, tn = matris(sonuc)
            satirlar.append({"deney": ad, "senaryo": sen_ad, "alarm_kurali": kural_ad, "sure_esigi_s": round(esik, 1),
                             "TP": tp, "FN": fn, "FP": fp, "TN": tn,
                             "tespit_orani": round(tp / (tp + fn), 3), "yanlis_alarm_orani": round(fp / (fp + tn), 4)})
    return satirlar


def ozet_tablo(baslik, gruplar):
    print(f"\n{baslik}")
    print(f"  {'grup':<13}{'adet':>6}{'medyan sure':>14}{'max sure':>11}{'beklenmeyen yon %':>19}")
    for ad, rs in gruplar.items():
        if not rs:
            continue
        sureler = [r["duration_s"] for r in rs]
        yon = sum(1 for r in rs if r["src_ip"] in KORUNAN and not izinli_mi(r)) / len(rs) * 100
        print(f"  {ad:<13}{len(rs):>6}{statistics.median(sureler):>14.1f}{max(sureler):>11.1f}{yon:>18.1f}%")


def main():
    normal = oku(KOK / "veri" / "normal_trafik.csv")
    rehber = oku(KOK / "veri" / "rehber_kayitlari.csv")
    esik = sure_esigi(normal)
    tum = normal + rehber

    for r in tum:
        r.update(puanla(r, esik))

    tp, fn, fp, tn = matris([(r["etiket"], r["alarm"]) for r in tum])

    print(f"Kayit: {len(normal)} normal + {len(rehber)} rehber (reverse)")
    print(f"Sure esigi (normal TCP %{ESIK_YUZDELIK}'lik dilim): {esik:.1f} s")
    ozet_tablo("Yon ve sure karsilastirmasi:", {
        "normal": [r for r in normal],
        "  uzun>esik": [r for r in normal if r["duration_s"] > esik],
        "reverse": rehber,
    })
    print("\nKarisiklik matrisi:")
    print(f"  TP={tp}  FN={fn}  FP={fp}  TN={tn}")
    print(f"  Tespit orani (recall) = {tp / (tp + fn):.2%}   Yanlis alarm orani = {fp / (fp + tn):.2%}")

    print("\nTek ozellik kullanilsaydi yanlis alarm sayisi:")
    for oz in "YPS":
        print(f"  yalniz {oz}: {sum(1 for r in normal if r[oz])} normal kayit isaretlenirdi")

    print("\nAlarmlar:")
    for r in tum:
        if r["alarm"]:
            print(f"  {r['ts']}  {r['src_ip']}:{r['src_port']} -> {r['dst_ip']}:{r['dst_port']}  "
                  f"{r['duration_s']:.0f}s  Y{r['Y']} P{r['P']} S{r['S']}  [{r['etiket']}]")

    cikis = KOK / "cikti" / "sonuclar.csv"
    cikis.parent.mkdir(exist_ok=True)
    with cikis.open("w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=list(tum[0].keys()))
        w.writeheader()
        w.writerows(tum)
    print(f"\nDetay: {cikis}")

    dn = deneyler(normal, rehber)
    print("\nIyilestirme denemeleri:")
    print(f"  {'deney':<28}{'senaryo':<18}{'esik s':>8}{'TP':>4}{'FN':>4}{'FP':>5}{'yanlis alarm':>14}")
    for d in dn:
        print(f"  {d['deney']:<28}{d['senaryo']:<18}{d['sure_esigi_s']:>8}{d['TP']:>4}{d['FN']:>4}{d['FP']:>5}"
              f"{d['yanlis_alarm_orani']:>13.2%}")
    cikis = KOK / "cikti" / "deneyler.csv"
    with cikis.open("w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=list(dn[0].keys()))
        w.writeheader()
        w.writerows(dn)
    print(f"Deneyler: {cikis}")


def test():
    def k(src, sp, dst, dp, d, proto="tcp"):
        return {"src_ip": src, "src_port": sp, "dst_ip": dst, "dst_port": dp, "duration_s": d, "proto": proto}

    e = 300
    assert puanla(k("10.0.2.5", 49158, "10.0.2.4", 4444, 1260), e)["alarm"] == 1   # rehber s.15
    assert puanla(k("10.0.2.5", 49210, "10.0.2.4", 4444, 20), e)["alarm"] == 1     # kisa ama yon+port
    assert puanla(k("10.0.2.5", 50000, "10.0.2.4", 443, 900), e)["alarm"] == 1     # LPORT=443 kacinma denemesi
    assert puanla(k("10.0.2.12", 50000, "203.0.113.9", 443, 5000), e)["alarm"] == 0  # uzun websocket
    assert puanla(k("10.0.2.10", 50000, "10.0.2.3", 22, 3000), e)["alarm"] == 0    # admin ssh
    assert puanla(k("10.0.2.4", 40000, "10.0.2.5", 445, 3), e)["alarm"] == 0       # gelen exploit: reverse degil
    push = k("10.0.2.13", 50000, "203.0.113.10", 5228, 1800)
    assert puanla(push, e)["alarm"] == 1 and puanla(push, e, V2_PORT, True)["alarm"] == 0  # v2: push izinli
    stun = k("10.0.2.12", 50000, "203.0.113.7", 3478, 2, "udp")
    assert puanla(stun, e)["alarm"] == 1 and puanla(stun, e, V2_PORT, True)["alarm"] == 0  # v2: yalniz tcp
    assert puanla(k("10.0.2.5", 49158, "10.0.2.4", 4444, 1260), e, V2_PORT, True)["H"] == 1  # Kali bilinmeyen ic makine
    assert matris([("reverse", 1), ("reverse", 0), ("normal", 1), ("normal", 0)]) == (1, 1, 1, 1)
    print("test: tum kontroller gecti")


if __name__ == "__main__":
    test() if "--test" in sys.argv else main()
