"""
FG-1: Linux Çekirdek Telemetri Toplayıcı (/proc ve /sys).
Harici süreç (subprocess) veya üçüncü parti kütüphane kullanmadan
doğrudan Linux sanal dosya sistemlerini okuyarak CPU < %2, RAM < 50 MB
(FOG-1) hedefine uyumlu çalışır.
"""
import os
import time
from datetime import datetime, timezone
from typing import Dict, Tuple


class KernelTelemetryCollector:
    def __init__(self) -> None:
        self._prev_cpu = self._read_cpu_times()
        self._prev_disk = self._read_disk_sectors()
        self._prev_net = self._read_net_bytes()
        self._prev_time = time.monotonic()

    @staticmethod
    def _read_cpu_times() -> Tuple[int, int]:
        with open("/proc/stat", "r", encoding="utf-8") as f:
            parts = f.readline().split()
        # user, nice, system, idle, iowait, irq, softirq, steal
        values = [int(x) for x in parts[1:9]]
        idle = values[3] + values[4]
        total = sum(values)
        return idle, total

    @staticmethod
    def _read_memory_mb() -> Tuple[float, float, float]:
        meminfo: Dict[str, int] = {}
        with open("/proc/meminfo", "r", encoding="utf-8") as f:
            for line in f:
                if ":" not in line:
                    continue
                key, val = line.split(":", 1)
                meminfo[key.strip()] = int(val.strip().split()[0])
        total_kb = meminfo.get("MemTotal", 0)
        avail_kb = meminfo.get("MemAvailable", meminfo.get("MemFree", 0))
        used_kb = max(0, total_kb - avail_kb)
        total_mb = round(total_kb / 1024.0, 2)
        used_mb = round(used_kb / 1024.0, 2)
        pct = round((used_kb / total_kb) * 100.0, 2) if total_kb else 0.0
        return used_mb, total_mb, pct

    @staticmethod
    def _read_disk_sectors() -> Tuple[int, int]:
        read_sectors = 0
        write_sectors = 0
        if not os.path.exists("/proc/diskstats"):
            return 0, 0
        with open("/proc/diskstats", "r", encoding="utf-8") as f:
            for line in f:
                parts = line.split()
                if len(parts) < 10:
                    continue
                dev = parts[2]
                # Yalnızca ana blok aygıtlarını (loop/ram hariç) topla
                if dev.startswith(("loop", "ram", "sr")):
                    continue
                if dev[-1].isdigit() and not dev.startswith("nvme"):
                    continue
                read_sectors += int(parts[5])
                write_sectors += int(parts[9])
        return read_sectors, write_sectors

    @staticmethod
    def _read_net_bytes() -> Tuple[int, int]:
        rx_total = 0
        tx_total = 0
        net_dir = "/sys/class/net"
        if not os.path.isdir(net_dir):
            return 0, 0
        for iface in os.listdir(net_dir):
            if iface == "lo":
                continue
            rx_path = os.path.join(net_dir, iface, "statistics", "rx_bytes")
            tx_path = os.path.join(net_dir, iface, "statistics", "tx_bytes")
            try:
                with open(rx_path, "r", encoding="utf-8") as fr:
                    rx_total += int(fr.read().strip())
                with open(tx_path, "r", encoding="utf-8") as ft:
                    tx_total += int(ft.read().strip())
            except OSError:
                continue
        return rx_total, tx_total

    @staticmethod
    def _count_active_sockets() -> Dict[str, int]:
        established = 0
        listening = 0
        for proc_file in ("/proc/net/tcp", "/proc/net/tcp6"):
            if not os.path.exists(proc_file):
                continue
            try:
                with open(proc_file, "r", encoding="utf-8") as f:
                    next(f, None)  # Başlık satırını atla
                    for line in f:
                        parts = line.split()
                        if len(parts) < 4:
                            continue
                        state = parts[3]
                        if state == "01":      # TCP_ESTABLISHED
                            established += 1
                        elif state == "0A":    # TCP_LISTEN
                            listening += 1
            except OSError:
                continue
        return {"established": established, "listening": listening}

    def collect(self, agent_id: str) -> Dict:
        now = time.monotonic()
        elapsed = max(0.001, now - self._prev_time)

        # CPU %
        idle, total = self._read_cpu_times()
        d_idle = idle - self._prev_cpu[0]
        d_total = total - self._prev_cpu[1]
        cpu_pct = round((1.0 - (d_idle / d_total)) * 100.0, 2) if d_total > 0 else 0.0
        self._prev_cpu = (idle, total)

        # Bellek
        ram_used_mb, ram_total_mb, ram_pct = self._read_memory_mb()

        # Disk G/Ç (1 sektör = 512 byte)
        r_sec, w_sec = self._read_disk_sectors()
        disk_read_kbps = round(((r_sec - self._prev_disk[0]) * 512 / 1024.0) / elapsed, 2)
        disk_write_kbps = round(((w_sec - self._prev_disk[1]) * 512 / 1024.0) / elapsed, 2)
        self._prev_disk = (r_sec, w_sec)

        # Ağ Trafiği
        rx_b, tx_b = self._read_net_bytes()
        net_rx_kbps = round(((rx_b - self._prev_net[0]) / 1024.0) / elapsed, 2)
        net_tx_kbps = round(((tx_b - self._prev_net[1]) / 1024.0) / elapsed, 2)
        self._prev_net = (rx_b, tx_b)

        self._prev_time = now
        sockets = self._count_active_sockets()

        return {
            "type": "telemetry",
            "agent_id": agent_id,
            "recorded_at": datetime.now(timezone.utc).isoformat(),
            "cpu_percent": max(0.0, cpu_pct),
            "ram_used_mb": ram_used_mb,
            "ram_total_mb": ram_total_mb,
            "ram_percent": ram_pct,
            "disk_read_kbps": max(0.0, disk_read_kbps),
            "disk_write_kbps": max(0.0, disk_write_kbps),
            "net_rx_kbps": max(0.0, net_rx_kbps),
            "net_tx_kbps": max(0.0, net_tx_kbps),
            "active_sockets": sockets["established"] + sockets["listening"],
            "socket_breakdown": sockets,
        }

    @staticmethod
    def get_self_resource_usage() -> Dict[str, float]:
        """Ajanın kendi RSS bellek tüketimini (/proc/self/status) ölçer (FOG-1 doğrulaması)."""
        rss_kb = 0
        try:
            with open("/proc/self/status", "r", encoding="utf-8") as f:
                for line in f:
                    if line.startswith("VmRSS:"):
                        rss_kb = int(line.split()[1])
                        break
        except OSError:
            pass
        return {"agent_ram_mb": round(rss_kb / 1024.0, 2)}
