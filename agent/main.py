"""
SentinelLinux Çekirdek Ajanı Ana Yürütücüsü (İP 3 Çıktısı).
Kullanım:
    python3 -m agent.main --once
    python3 -m agent.main --local-only
"""
import argparse
import json
import signal
import sys
import time

from agent.config import AgentConfig
from agent.collectors.telemetry import KernelTelemetryCollector
from agent.collectors.fim_watcher import InotifyFIMWatcher
from agent.collectors.log_analyzer import AuthLogAnalyzer
from agent.transport.local_queue import LocalEventQueue
from agent.transport.ws_client import AgentTransport


def main() -> None:
    parser = argparse.ArgumentParser(description="SentinelLinux Çekirdek Telemetri ve Güvenlik Ajanı")
    parser.add_argument("--once", action="store_true", help="Tek seferlik telemetri ölçümü yazdır ve çık")
    parser.add_argument("--local-only", action="store_true", help="Sunucuya bağlanmadan çıktıları terminale bas")
    args = parser.parse_args()

    cfg = AgentConfig()
    telemetry = KernelTelemetryCollector()

    if args.once:
        time.sleep(0.25)  # CPU delta ölçümü için kısa bekleme
        sample = telemetry.collect(cfg.agent_id)
        sample["agent_self"] = telemetry.get_self_resource_usage()
        print(json.dumps(sample, indent=2, ensure_ascii=False))
        return

    fim = InotifyFIMWatcher(cfg.agent_id, cfg.fim_targets)
    log_analyzer = AuthLogAnalyzer(
        agent_id=cfg.agent_id,
        log_path=cfg.auth_log_path,
        threshold=cfg.brute_force_threshold,
        window_sec=cfg.brute_force_window_sec,
    )
    queue = LocalEventQueue(cfg.queue_db_path)
    transport = AgentTransport(cfg.server_ws_url, cfg.agent_id, cfg.jwt_token, queue, local_only=args.local_only)

    running = True

    def handle_stop(signum, _frame):
        nonlocal running
        running = False

    signal.signal(signal.SIGTERM, handle_stop)
    signal.signal(signal.SIGINT, handle_stop)

    print(f"[SentinelLinux] Ajan başlatıldı | agent_id={cfg.agent_id} | poll={cfg.poll_interval_sec}s", file=sys.stderr)
    last_telemetry = 0.0

    try:
        while running:
            # 1. Olay güdümlü FIM kontrolü (blocking olmayan kısa select)
            for alert in fim.poll_events(timeout_sec=0.2):
                transport.send(alert)

            # 2. SSH / sudo log analizi
            for alert in log_analyzer.poll_new_lines():
                transport.send(alert)

            # 3. Periyodik donanım telemetrisi
            now = time.monotonic()
            if (now - last_telemetry) >= cfg.poll_interval_sec:
                sample = telemetry.collect(cfg.agent_id)
                transport.send(sample)
                last_telemetry = now
    finally:
        fim.close()
        log_analyzer.close()
        queue.close()
        print("[SentinelLinux] Ajan temiz şekilde durduruldu.", file=sys.stderr)


if __name__ == "__main__":
    main()
