"""
SentinelLinux İP 3 Doğrulama ve Saldırı Simülasyon Betiği.
Root yetkisi gerektirmeden:
  1. Gerçek /proc ve /sys çekirdek telemetrisini ölçer (FG-1)
  2. Gerçek Linux inotify çekirdek API'si ile dosya bütünlüğü ihlalini milisaniye hassasiyetinde yakalar (FG-2)
  3. Örnek auth.log üzerinde 5 başarısız SSH girişi ve 1 sudo ihlalini tespit eder (FG-3)
  4. Ajanın kendi RAM tüketimini ve kuyruk mekanizmasını doğrular (FOG-1, Risk R3)
"""
import json
import os
import sys
import tempfile
import time

# Proje kök dizinini Python arama yoluna ekle
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

from agent.collectors.telemetry import KernelTelemetryCollector
from agent.collectors.fim_watcher import InotifyFIMWatcher
from agent.collectors.log_analyzer import AuthLogAnalyzer
from agent.transport.local_queue import LocalEventQueue


def run_validation() -> None:
    print("=" * 72)
    print("SENTINELLINUX - İP 3 ÇEKİRDEK AJANI GERÇEK DOĞRULAMA TESTİ")
    print("=" * 72)

    agent_id = "srv-linux-01"

    # --- TEST 1: Çekirdek Telemetrisi (FG-1) ---
    telemetry = KernelTelemetryCollector()
    time.sleep(0.3)
    sample = telemetry.collect(agent_id)
    self_res = telemetry.get_self_resource_usage()

    print("\n[1/4] FG-1 Çekirdek Telemetri Çıktısı (/proc & /sys):")
    print(json.dumps(sample, indent=2, ensure_ascii=False))

    # --- TEST 2: Gerçek Linux inotify FIM (FG-2) ---
    with tempfile.TemporaryDirectory() as tmpdir:
        mock_passwd = os.path.join(tmpdir, "passwd.sim")
        with open(mock_passwd, "w", encoding="utf-8") as f:
            f.write("root:x:0:0:root:/root:/bin/bash\n")

        fim = InotifyFIMWatcher(agent_id, [mock_passwd])
        t0 = time.perf_counter()
        with open(mock_passwd, "a", encoding="utf-8") as f:
            f.write("backdoor:x:0:0::/root:/bin/sh\n")
        fim_alerts = fim.poll_events(timeout_sec=0.5)
        fim_latency_ms = round((time.perf_counter() - t0) * 1000.0, 2)
        fim.close()

        print(f"\n[2/4] FG-2 Linux inotify FIM Testi (Tepki Süresi: {fim_latency_ms} ms):")
        print(json.dumps(fim_alerts, indent=2, ensure_ascii=False))

        # --- TEST 3: SSH Brute-Force & Yetki Yükseltme Analizi (FG-3) ---
        mock_auth = os.path.join(tmpdir, "auth.log.sim")
        open(mock_auth, "w", encoding="utf-8").close()

        analyzer = AuthLogAnalyzer(agent_id, log_path=mock_auth, threshold=5, window_sec=60, start_at_end=False)
        t1 = time.perf_counter()
        with open(mock_auth, "a", encoding="utf-8") as f:
            for i in range(1, 6):
                f.write(
                    f"Dec 18 14:22:0{i} srv-linux-01 sshd[412{i}]: "
                    "Failed password for root from 192.168.1.55 port 52314 ssh2\n"
                )
            f.write(
                "Dec 18 14:22:09 srv-linux-01 sudo: guest : user NOT in sudoers ; "
                "TTY=pts/1 ; PWD=/tmp ; USER=root ; COMMAND=/bin/bash\n"
            )
        log_alerts = analyzer.poll_new_lines()
        log_latency_ms = round((time.perf_counter() - t1) * 1000.0, 2)
        analyzer.close()

        print(f"\n[3/4] FG-3 SSH Brute-Force & Sudo Analizi (Tepki Süresi: {log_latency_ms} ms):")
        print(json.dumps(log_alerts, indent=2, ensure_ascii=False))

        # --- TEST 4: Offline Kuyruk (Risk R3) & Bellek Sınırı (FOG-1) ---
        q = LocalEventQueue(os.path.join(tmpdir, "queue.db"))
        for ev in fim_alerts + log_alerts:
            q.enqueue(ev)
        queued_count = q.count()
        batch = q.fetch_batch()
        q.acknowledge([row_id for row_id, _ in batch])
        after_ack = q.count()
        q.close()

        print("\n[4/4] FOG-1 & Risk R3 Özet Sonuçları:")
        summary = {
            "agent_ram_mb": self_res["agent_ram_mb"],
            "fog1_ram_limit_mb": 50.0,
            "fog1_ram_passed": self_res["agent_ram_mb"] < 50.0,
            "fim_detection_ms": fim_latency_ms,
            "ssh_detection_ms": log_latency_ms,
            "fog2_latency_limit_ms": 1000.0,
            "fog2_passed": (fim_latency_ms < 1000.0 and log_latency_ms < 1000.0),
            "r3_queue_buffered": queued_count,
            "r3_queue_after_sync": after_ack,
        }
        print(json.dumps(summary, indent=2, ensure_ascii=False))


if __name__ == "__main__":
    run_validation()
