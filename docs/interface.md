# Меню, клавиатура и мобильная связь

- **Органайзер → Фонарик** заменяет прежнюю подпись Torch Light.
- На главном экране при одной установленной SIM скрываются просьба вставить вторую SIM и индикатор её сети. Работает для любого слота. При двух SIM или без обеих сохранено штатное поведение.
- При включении появляется «Привет!» с подписью `x-crm.in`, при выключении — «Пока».
- **#** переключает ABC → abc → АБВ → абв → 123. **\*** открывает символы. В полях с ограниченным вводом набор вариантов зависит от назначения поля.
- Для интерфейса доступны русский и английский тексты. Остальные языковые позиции показывают английский.
- Ярлык JAVA убран. Место Facebook занял [МАКС БОТ](max.md). В заводском списке закладок остался только `http://google.com`. Пользовательские закладки и история из памяти телефона могут сохраниться.

## Java и игры

Заводская иконка JAVA открывала сайт `https://www.java.com/` в браузере. В V315 при загрузке пропускаются задачи JVM, JAM и JDAEMON. Штатного способа установить [игру Java ME](https://docs.oracle.com/javame/config/cldc/ref-impl/midp2.0/jsr118/javax/microedition/midlet/package-summary.html) с карты не обнаружено. Копирование JAR, JAD или настольной JRE на карту эту возможность не добавит.

«Змейка» встроена в прошивку. «Установки игры» меняют звук, вибрацию и громкость. В новой сборке бывший пункт JAVA используется для [интернет-радио](radio.md) в меню «Мультимедиа».

## Мобильный интернет

**Не вводите пароли и токены в штатном браузере.** В эмуляторе его клиент V315 предложил TLS 1.0 и пропустил проверку доверия к сертификату сайта. [МАКС БОТ](max.md) и [радио](radio.md) используют отдельный TLS 1.2/1.3 с проверкой имени и цепочки сертификатов.

Если подходящего профиля нет, телефон пробует добавить его по коду SIM. После установки проверьте **Установки → Возможности подключения → Учетные записи передачи данных**. Выберите профиль нужной SIM в **Службы → Услуга Интернет → Настройки → Учетная запись**. Для передачи данных оператор может списывать деньги.

В последнем столбце указан общий для логина и пароля параметр оператора. Прочерк означает, что оба поля пусты. Названия операторов ведут к источникам настроек. Сверка кодов проведена по [таблице AOSP для MCC 250](https://android.googlesource.com/device/sample/+/refs/heads/main/etc/apns-full-conf.xml#8082) и [справочнику сетей](https://mccmnc.com/en/network-codes).

| Код SIM | Оператор | APN | Логин и пароль |
|---|---|---|---|
| 25001 | [МТС](https://support.mts.ru/mts_mobilnyy_internet/nastroiki-mobilnogo-interneta/kak-nastroit-internet-na-telefone) | `internet.mts.ru` | `mts` |
| 25002 | [МегаФон](https://android.googlesource.com/device/sample/+/refs/heads/main/etc/apns-full-conf.xml#8119) | `internet` | — |
| 25011 | [Yota](https://android.googlesource.com/device/sample/+/refs/heads/main/etc/apns-full-conf.xml#8154) | `internet.yota` | — |
| 25020 | [t2](https://karta.t2.ru/help/article/android-setup) | `internet` | — |
| 25026 | [ВТБ Мобайл](https://vtbmobile.ru/media/document_file_attach/posekundnyii.pdf#page=1) | `vtb` | — |
| 25027 | [Летай](https://android.googlesource.com/device/sample/+/refs/heads/main/etc/apns-full-conf.xml#8235) | `internet.letai.ru` | — |
| 25032 | [Win Mobile](https://posetke.dmcar.ru/nastroit-mob-internet-vin-mobayl/) | `internet` | — |
| 25035 | [МОТИВ](https://img.motivtelecom.ru/docs/5za50so.pdf#page=2) | `inet.ycc.ru` | `motiv` |
| 25047 | [NEXT](https://nextmobile.ru/personal/faq/) | `next` | — |
| 25050 | [СберМобайл](https://sbermobile.ru/about/blog/kak-nastroit-mobilnyj-internet.html) | `internet.sberbank-tele.com` | — |
| 25060 | [Волна](https://www.mxwiki.com/ru/apn-volna-mobile-ru) | `internet` | `internet` |
| 25062 | [Т-Мобайл](https://www.tbank.ru/mobile-operator/help/communication/sim-card/choose-tariff/internet/) | `m.tinkoff` | — |
| 25099 | [билайн](https://innopolis.beeline.ru/customers/support/mobile/mobilniy-internet/nastrojki/nastrojka-telefona/) | `internet.beeline.ru` | `beeline` |

**Общие коды виртуальных операторов.** Например, [СберМобайл](https://android.googlesource.com/device/sample/+/refs/heads/main/etc/apns-full-conf.xml#8216) встречается и на `25020`, и на [`25050`](https://android.googlesource.com/device/sample/+/refs/heads/main/etc/apns-full-conf.xml#8272). Android дополнительно проверяет групповой идентификатор SIM (GID). В этой версии V315 используется только код сети. Для [собственного кода СберМобайла](https://mccmnc.com/en/russia/sberbank-telecom/25050) выбран профиль СберМобайла. Для `25020` выбран базовый профиль t2. Если такая SIM у виртуального оператора с другой точкой доступа, исправьте APN в меню «Установки → Возможности подключения → Учетные записи передачи данных». Выберите запись в «Службы → Услуга Интернет → Настройки → Учетная запись».

Старый код `25039` [связан с переходом сети к Tele2](https://messaggio.ru/messaging/mccmnc/25039/). По нему не назначается современный APN [Ростелекома](https://www.rt.ru/sites/default/files/doc/Manual_mobile_Internet_Android9_and_above.pdf#page=2) `internet.rtk.ru`. Для Win Mobile и Волны настройки взяты из вторичных источников и требуют сверки с оператором.

[К списку изменений](../README.md)
