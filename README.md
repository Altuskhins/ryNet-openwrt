# ryNet для OpenWrt 24.10

Лёгкий клиент **ryNet** для роутеров на **OpenWrt 24.10** (nftables / fw4) с веб-интерфейсом **LuCI**, собранный на общем Rust-ядре [ryNet](https://rynet.app/) (`rv-core` / `rv-config` / `rv-rules` / `rv-vless` / `rv-tls` / `rv-net`).

Проект создан с упором на **экономию flash-памяти и RAM** и **выборочную маршрутизацию** без принудительного прогона всего трафика роутера через VPN.

---

## Возможности

- **Протоколы ядра ryNet (v1.22.0)**: VLESS (REALITY, TLS, XTLS Vision, XHTTP, gRPC, WebSocket, HTTPUpgrade), VMess AEAD, Trojan, Hysteria 2 (с опцией Keepalive), Shadowsocks (AEAD / 2022 / legacy), SOCKS, HTTP + цепочка из двух серверов (Multi-hop).
- **Поддержка WASM-плагинов ryNet (`.rnp` / `.wasm`)**:
  - Изолированная песочница `wasmi` прямо на роутере (архитектурно-независимые плагины TUIC, WireGuard/AmneziaWG, Mullvad, Simple-Obfs и др. без нативных бинарников).
  - Установка с файла (чанковая загрузка через LuCI) или по URL, проверка манифеста и опасных разрешений (`net_any`, `net_lan`, `memory`, `keepalive`), динамическая форма настроек, шифрование секретов ключом роутера (ChaCha20-Poly1305), импорт серверов из провайдер-плагинов и журнал плагина.
- **Раздельная маршрутизация по серверам**:
  - Приоритетные правила для доменов (`youtube.com`, `openai.com`, `geosite:`), подсетей (`CIDR`, `geoip:`) и LAN-устройств (MAC/IP) с назначением любого конкретного сервера из любой подписки, основного VPN, прямого маршрута или блокировки.
  - Можно привязать отдельное LAN-устройство целиком к своему серверу прямо во вкладке **Устройства** (работает по MAC даже при смене IP по DHCP).
  - Поддерживаются комбинированные правила «конкретное устройство + конкретные домены → свой сервер», а также одновременная работа с автобалансером.
- **Автовыбор лучшего сервера и проверка ИИ-сервисов**:
  - Автоматический подбор самого быстрого сервера в подписке или по всем подпискам, антифлаппинг-гистерезис, предпочтение транспортов (`REALITY`, `Hysteria2`, `XHTTP` и др.), моментальный failover при сбое.
  - Чанковый живой пинг больших подписок и проверка доступности **ChatGPT / Claude / Gemini** через выбранный сервер в 1 клик.
- **Выборочная маршрутизация и режим «в одну кнопку»**:
  - **Зарубежка → VPN, Россия → напрямую** (в 1 клик на «Обзоре» или «Маршрутизации»): автоматически загружает `geoip:ru` и `geosite:category-ru` в `/tmp` (0 байт flash), пропускает все российские подсети прямо в ядре (`nftables` + HWNAT, без нагрузки на CPU), а `.ru`/`.рф`/`.su`/Яндекс/ВК/банки/торренты пускает напрямую.
  - **Выборочный режим (Подсети + SNI)** — не трогает весь трафик роутера: через VPN идут только указанные домены (TLS SNI, HTTP Host, QUIC v1/v2 + 2-пакетный Chrome `X25519MLKEM768`) и подсети (IPv4/IPv6 CIDR в `nftables` с автослиянием интервалов).
  - **Только выбранные устройства** — VPN включается исключительно для указанных LAN-клиентов по MAC/IP.
  - Опциональный `dnsmasq nftset` для доменов и преднастроенные пресеты (YouTube, Discord, Telegram, OpenAI/Claude, Instagram и др.).
  - Трафик самого роутера (`OUTPUT`) **выключен по умолчанию** (`include_router=0`) и включается отдельной галочкой.
- **Полноценная работа с подписками**:
  - Поддержка форматов ryNet, Xray, sing-box, base64 и прямых ссылок.
  - Парсинг `Subscription-Userinfo` (трафик, лимит, срок действия), `Profile-Title` (`base64:`), `Announce`, `Profile-Update-Interval`, правил `happ://routing/...`, `HWID`, fallback User-Agent (`ryNet` → `Happ`).
  - Автообновление по cron, обновление через активный VPN-туннель, пинг серверов (`proxy` / `tcp` / `icmp`), ручной импорт ссылок.
- **Маршрутизация по устройствам LAN**:
  - Автообнаружение устройств из DHCP (`/tmp/dhcp.leases`) и ARP (`ip neigh`).
  - Политика для каждого клиента по MAC или IP/CIDR: `По умолчанию` / `Всё через VPN` / `По правилам` / `Напрямую (в обход)`.
- **Прозрачный TPROXY (TCP + UDP, IPv4 + IPv6)** без тяжёлого TUN/smoltcp:
  - Автоматический пропуск недостижимых маршрутов (`fib daddr type { unreachable, prohibit, blackhole } return`), чтобы на роутерах без IPv6 WAN браузеры мгновенно переходили на IPv4 без `ERR_QUIC_PROTOCOL_ERROR`.
  - Постоянный 4-tuple UDP-сокет на QUIC-сессию (`SO_REUSEPORT` + увеличенные буферы) — нулевые потери пакетов на HTTP/3.
  - Встроенная совместимость с **`zapret2` / `nfqws2`** (`SO_MARK = 0x400002d0` на туннель VPN по умолчанию).
- **Современный LuCI UI в стиле десктопного ryNet** (`Службы → ryNet`): 6 вкладок (**Обзор**, **Подписки и серверы**, **Маршрутизация**, **Устройства**, **Плагины**, **Настройки и журнал**) с категорийным меню настроек (DNS-пресеты, цепочка, пресеты фрагментации, автовыбор/пинг, маскировка подписок, экспорт/импорт JSON-бэкапа), совместимый с темами **Argon** и **Bootstrap**.

---

## Ресурсы (замеры на Xiaomi Mi Router AX3000T, OpenWrt 24.10.4)

| Метрика | Значение |
| :--- | :--- |
| Бинарник `/usr/bin/rynetd` (static musl `aarch64`) | ~**4,8 МБ** (~2,7 МБ в `.ipk`) |
| Реальный расход flash `/overlay` (UBIFS со сжатием, `rynet` + `luci-app-rynet`) | ~**3,1 МБ** |
| Оперативная память (`VmRSS`) под нагрузкой (140+ активных соединений, 8+ ч) | **4–13 МБ** |
| Временные данные (geo-списки, `nftables.nft`, логи/решения) | Только в RAM (`/tmp`), без износа flash |

---

## Требования

- **OpenWrt 24.10.x** (`fw4` / `nftables`)
- Пакеты ядра и системы (обычно уже есть или ставятся через `opkg`):
  - `kmod-nft-tproxy`, `kmod-nft-socket`, `nftables-json`, `ip-full`, `ca-bundle`, `curl`, `ucode`, `rpcd-mod-ucode`, `luci-base`

---

## Установка из Releases

1. Скачайте два `.ipk` файла со страницы **Releases** под архитектуру вашего роутера (узнать архитектуру: `opkg print-architecture`):
   - `rynet_<version>_<arch>.ipk`
   - `luci-app-rynet_<version>_all.ipk`
2. Скопируйте их в `/tmp/` на роутере и установите:

```sh
opkg update
opkg install kmod-nft-tproxy kmod-nft-socket ip-full ca-bundle curl
opkg install /tmp/rynet_*.ipk /tmp/luci-app-rynet_*_all.ipk
rm -f /tmp/rynet_*.ipk /tmp/luci-app-rynet_*_all.ipk
```

3. Перезапустите LuCI (если вкладка не появилась сразу):

```sh
rm -rf /tmp/luci-indexcache* /tmp/luci-modulecache
/etc/init.d/rpcd restart
/etc/init.d/uhttpd restart
```

4. Откройте в веб-интерфейсе роутера **Службы → ryNet**, добавьте подписку во вкладке **Подписки**, выберите сервер и нажмите **Запустить** на вкладке **Обзор**.

---

## Сборка из исходников

### Linux (с помощью Rust + Zig)

```bash
rustup target add aarch64-unknown-linux-musl
./openwrt/scripts/build-openwrt.sh aarch64-unknown-linux-musl aarch64_cortex-a53
```

Готовые пакеты появятся в `openwrt/dist/`.

### Windows (PowerShell + Rust + Zig)

```powershell
rustup target add aarch64-unknown-linux-musl
.\openwrt\scripts\build-openwrt.ps1 -ZigBin C:\path\to\zig.exe
```

### Сборка через OpenWrt SDK / ImageBuilder

В репозитории также есть стандартные OpenWrt feed-манифесты:
- [`openwrt/rynet/Makefile`](openwrt/rynet/Makefile)
- [`openwrt/luci-app-rynet/Makefile`](openwrt/luci-app-rynet/Makefile)

### Тесты ядра

```bash
cd core
cargo test -p rv-rules -p rv-openwrt
cargo test -p rv-core --lib sniff
```

---

## Структура репозитория

| Путь | Описание |
| :--- | :--- |
| [`core/`](core) | Общее Rust-ядро `ryNet` + крейт [`core/rv-openwrt`](core/rv-openwrt) (`rynetd`) |
| [`openwrt/rynet/`](openwrt/rynet) | Системный пакет OpenWrt (`procd` init, UCI-конфиг, hotplug, cron-обновление подписок) |
| [`openwrt/luci-app-rynet/`](openwrt/luci-app-rynet) | Веб-интерфейс LuCI 24.10 (JS + `rpcd-mod-ucode` backend) |
| [`openwrt/scripts/`](openwrt/scripts) | Скрипты кросс-сборки (`build-openwrt.sh`, `build-openwrt.ps1`) и упаковщик `.ipk` (`pack-ipk.py`) |

---

## Лицензия

Проект распространяется под лицензией **[GPL-3.0-or-later](LICENSE)** на базе исходного кода [ryNet](https://rynet.app/). Сторонние компоненты сохраняют свои оригинальные лицензии.
