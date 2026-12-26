# N8 Router Lists

Публичные списки сетей и доменов для sing-box. Репозиторий не требует доступа к роутеру.

| Провайдер | Файл для sing-box | Правила для просмотра |
|---|---|---|
| Amazon CloudFront | [SRS](https://raw.githubusercontent.com/maxvelikodnev/n8-router-lists/main/release/cloudfront.srs) | [JSON](release/cloudfront.json) |
| DigitalOcean | [SRS](https://raw.githubusercontent.com/maxvelikodnev/n8-router-lists/main/release/digitalocean.srs) | [JSON](release/digitalocean.json) |
| Hetzner | [SRS](https://raw.githubusercontent.com/maxvelikodnev/n8-router-lists/main/release/hetzner.srs) | [JSON](release/hetzner.json) |

Правила охватывают сети провайдера целиком, включая сторонние сайты на общей инфраструктуре. Выбор маршрута остаётся за пользователем.

## Обновления

GitHub Actions проверяет [источники](upstreams.json) каждые шесть часов, в 00:17, 06:17, 12:17 и 18:17 UTC. Возможен ручной запуск Sync upstreams. Проверка опирается на SHA-256 самих файлов. Изменения документации источника сборку не вызывают.

Сборщик удаляет повторы, сворачивает смежные и вложенные префиксы без расширения покрытия и отделяет домены от IP. Неизвестные условия, пропавшие домены и пустые ответы прерывают публикацию. После компиляции проверяется обратное преобразование. Все изменения публикуются одним коммитом. Сведения об исходных и итоговых файлах доступны в [манифесте](release/manifest.json).

## Источники

- [Tachyon Lists](https://github.com/Dushnilin/tachyon-lists) и [описание апстримов](https://github.com/Dushnilin/tachyon-lists/blob/main/sources.json).
- [Списки сообщества](https://github.com/itdoginfo/allow-domains), поставляемые через podkop.b-cdn.net.

Локальная сборка требует Python 3.11+, curl и sing-box 1.12.19 в PATH. Запустите `python3 build.py`. Для добавления категории вначале проверьте её семантику и условия распространения. Сборщик рассчитан только на диапазоны провайдера и один разрешённый доменный суффикс.
