# Состав комплекта

- `images/V315-application.region` — код приложения ROM и VIVA с пустым шаблоном белого списка. Для установки используйте пункт 4 в [i17.cmd](../i17.cmd).
- `images/V315-factory-clean.bin` и `.sha256` — заводские загрузочные блоки, ROM и VIVA с очищенным остатком памяти. Содержимое после VIVA заменено на `FF`. Контакты, SMS и индивидуальные данные из области NVRAM в шаблон не входят.
- `manifest.json` и `SHA256SUMS` — версия и контрольные суммы. Сверьте также сумму ZIP с отдельно полученным файлом `.zip.sha256`. Сумма из того же источника сама по себе не подтверждает происхождение архива.
- `cells/I17GSM.BIN` — необязательная база для microSD. После обновления проверяется формат текущей базы.
- `firmware_i17/`, `deps/` и `i17.cmd` — инструменты для Windows. После использования могут появиться личные файлы в `private/`. Не пересылайте рабочую папку целиком.

## Сторонние компоненты

- Заводская V315 для `BET_61D_WIFI_11C_HW` получена с аппарата владельца. Сборка экспериментальная, без подтверждения производителя.
- Чтение основано на [MTreader](https://github.com/bringupmre/mtreader) Luxferre. Для записи применяется агент из [Waybyte tool-pymtkflasher](https://github.com/waybyte/tool-pymtkflasher). Условия использования адаптированного кода приведены в [programmer.py](../firmware_i17/programmer.py).
- TLS использует [Mbed TLS](https://github.com/Mbed-TLS/mbedtls) и TF-PSA-Crypto. Включены тексты лицензий [Mbed TLS](../deps/LICENSE.MbedTLS) и [TF-PSA-Crypto](../deps/LICENSE.TF-PSA-Crypto).
- В разбор имён X.509 Mbed TLS добавлена поддержка полей ИНН и ОГРН в формате NumericString. Проверка подписей, сроков действия и имени сервера сохранена.
- Открытый сертификат Russian Trusted Root CA применяется только в [МАКС БОТ](max.md). SHA-256 файла DER — `d26d2d0231b7c39f92cc738512ba54103519e4405d68b5bd703e9788ca8ecf31`. Закрытых ключей бота в комплекте нет.
- База [OpenCellID](https://opencellid.org) распространяется по [CC BY-SA 4.0](https://creativecommons.org/licenses/by-sa/4.0/). [Источник, дата, отбор и изменения](../cells/README.md).
- Радио использует собственный набор открытых корней [ISRG Root X1 и X2](https://letsencrypt.org/certificates/) и [GTS Root R1 и R4](https://pki.goog/repository/). Плеер содержит адреса станций. Записей эфира в комплекте нет.

[К списку изменений](../README.md)
