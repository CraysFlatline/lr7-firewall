# ЛР №7 — Програмний брандмауер

Навчальний user-space TCP/UDP-проксі на Python (стандартна бібліотека) на основі шаблону викладача.

## Зміни відносно шаблону
- Маршрути переведено на loopback (`127.0.0.1:8080 -> 8000` TCP, `127.0.0.1:5353 -> 9000` UDP); додано локальні `tcp_server.py` і `udp_server.py`.
- Виправлено `POST /reload` через спільний `RuleSet.replace()` під `RLock`.
- Додано `LOG_LOCK`, часові мітки UTC ISO, поле `reason` (`matched_rule` / `implicit_allow`) та аудит `admin.*` у `logs/events.jsonl`.
- Уточнено HTTP-коди Admin API (`201` при додаванні, `409` при конфлікті, `400`/`404` при помилках) і перевірку `urlparse`.

## Обмеження
- Перевірка конфліктів охоплює лише точні дублікати та однакову специфічність (без перекриття підмереж CIDR і затінення).
- `analyze_logs_2.py` виконує базовий підрахунок подій, відмов і топ джерел разом із портом (без часових вікон та алертів).
- User-space проксі без автентифікації Admin API.

## Запуск
```bash
python3 tcp_server.py &
python3 udp_server.py &
python3 firewall.py --config config.json
python3 analyze_logs_2.py logs/events.jsonl
```
