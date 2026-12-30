# switch-proxy

Лёгкая связка для автоматического подключения Nintendo Switch к локальному прокси на macOS — без ручного переключения настроек Wi-Fi на консоли.

## Архитектура

1. **macOS (`macos/SwitchProxy.app`)** — нативное приложение в меню-баре (трее) на Objective-C++ / Cocoa (`LSUIElement = true`, без окна и иконки в Dock, ~10 МБ RAM, 0% CPU в простое).
   - Слушает `<LAN_IP>:10809` и проксирует TCP-трафик на локальный туннель `127.0.0.1:10809`.
   - Раз в 2 секунды шлёт по локальной сети (явно привязанный к Wi-Fi/LAN-интерфейсу через `IP_BOUND_IF`, в обход TUN VPN на Mac) UDP-маячок на порт `45777`.
2. **Switch (`switch/sys-switchproxy`)** — фоновый Atmosphère sysmodule на чистом C (`libnx`, TID `4200000000005350`, `requires_reboot: false`, ~400 КБ RAM).
   - Слушает UDP-порт `45777`.
   - Получив `SWPROXY1 ON <ip> <port>`, автоматически прописывает адрес/порт в текущий Wi-Fi профиль через `nifm:a` (`nifmSetNetworkProfile`) и отвечает `SWPROXY1 ACK`.
   - При получении `SWPROXY1 OFF` или отсутствии маячка дольше 12 секунд автоматически выключает прокси (`enabled = 0`).

### Протокол (UDP `45777`)
- `SWPROXY1 ON <ip> <port>` — включить/обновить системный прокси на Switch.
- `SWPROXY1 OFF` — немедленно выключить системный прокси.
- `SWPROXY1 ACK` — подтверждение от Switch (для отображения статуса в меню на Mac).

## Сборка и установка

### macOS
```bash
make -C macos install
```
Опциональный конфиг `~/.config/switch-proxy/config`:
```ini
listen_port=10809
upstream_host=127.0.0.1
upstream_port=10809
beacon_port=45777
```

### Nintendo Switch (Atmosphère)
Локально через Docker (`devkitpro/devkita64`):
```bash
docker run --rm -v "$PWD:/work" -w /work devkitpro/devkita64:latest bash -c "make -C switch && make -C switch dist"
```
Либо скачать готовый артефакт `sys-switchproxy-sd` из GitHub Actions и скопировать `atmosphere/contents/4200000000005350/` на SD-карту.

## Git-поток
- Ветка `main` — стабильные релизы (`v1.0.0` и далее).
- Все изменения после `v1.0.0` делаются в отдельных ветках (`feat/...`, `fix/...`) с последующим слиянием в `main`.
