# SentinelLinux
**Linux Sunucular İçin Gerçek Zamanlı Anomali Tespiti, Sistem Telemetrisi ve Mobil Tabanlı Aktif Savunma Sistemi**

- **Öğrenci:** Abdallah Mahamat Khalil Bakhit (23110131416)
- **Danışman:** Doç. Dr. Hasan BADEM
- **Bölüm:** Kahramanmaraş Sütçü İmam Üniversitesi – Bilgisayar Mühendisliği (Bitirme Çalışması I)
- **Kapsam:** İP 2 (Veritabanı & Mimari), İP 3 (Linux Çekirdek Ajanı), İP 4 Başlangıç (Docker + FastAPI + TimescaleDB)

## Proje Yapısı

```text
sentinellinux/
├── database/
│   └── init.sql                     # İP 2: PostgreSQL + TimescaleDB Hypertable şeması
├── agent/                           # İP 3: Sıfır harici bağımlılıklı Linux çekirdek ajanı
│   ├── config.py                    # Yapılandırma ve eşik değerleri
│   ├── main.py                      # Ana servis yürütücüsü
│   ├── collectors/
│   │   ├── telemetry.py             # /proc ve /sys donanım/ağ telemetri okuyucu (FG-1)
│   │   ├── fim_watcher.py           # Linux inotify API + SHA-256 dosya bütünlüğü (FG-2)
│   │   └── log_analyzer.py          # SSH Brute-Force ve sudo yetki yükseltme analizörü (FG-3)
│   └── transport/
│       ├── local_queue.py           # Bağlantı kopması için SQLite yerel tampon (Risk R3)
│       └── ws_client.py             # FastAPI WebSocket istemcisi (JWT)
├── deploy/
│   └── sentinellinux-agent.service  # Systemd servis birimi (MemoryMax=50M, CPUQuota=5%)
├── backend/                         # İP 4 Başlangıç: FastAPI + WebSocket + JWT
│   ├── Dockerfile
│   ├── requirements.txt
│   └── app/
│       ├── main.py                  # REST API, Whitelist koruması (R2) ve WSS Broadcast
│       ├── models.py                # SQLAlchemy ORM modelleri
│       └── schemas.py               # Pydantic doğrulama şemaları
├── scripts/
│   └── simulate_attacks.py          # Root gerektirmeden İP 3 doğrulama & saldırı simülasyonu
└── docker-compose.yml               # İP 4: Tek komutla TimescaleDB + FastAPI kurulumu (FOG-4)
```

## Hızlı Çalıştırma (Linux)

### 1. İP 3 Ajan Doğrulama ve Saldırı Simülasyonu (Root Gerektirmez)
```bash
python3 scripts/simulate_attacks.py
```

### 2. Ajanı Tek Seferlik veya Canlı Modda Çalıştırma
```bash
# Tek anlık çekirdek telemetrisi al
python3 -m agent.main --once

# Sürekli izleme (yerel test modunda)
python3 -m agent.main --local-only
```

### 3. İP 4 Merkezi Sunucu ve TimescaleDB (Docker Compose)
```bash
docker compose up --build -d
# API Dokümantasyonu: http://localhost:8000/docs
```
