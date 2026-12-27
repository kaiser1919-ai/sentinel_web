# Контракт подключения: agent-web/1

Исполняемые host extension и HTTP client находятся в `adapter/` и `src/`; их
проверки на fixtures не подтверждают совместимость конкретного работающего хоста.
Номер здесь — версия контракта, не версия существующего Gateway.

## Границы

Браузер → собственный защищённый web server → server-side adapter → приватный
Gateway существующего агента. AI, очередь, журнал исполнений, настройки, квоты
и привязки мессенджера остаются только у этого агента. Автоматический fallback
в новый CLI/модель запрещён. Bearer credential остаётся серверным.

Поддерживаются два проверяемых случая:

1. Gateway уже имеет весь обязательный web profile; устанавливается веб и клиент.
2. В Gateway есть точка `web` и необходимые host primitives; после показа и
   подтверждения точной composition-правки подключается отдельно поставляемый
   host extension из `adapter/`; интеграция с конкретным хостом ещё не подтверждена.

Иначе — `GATEWAY_INCOMPATIBLE`, без переписывания неизвестного runtime.

## Host extension

Существующий Gateway вызывает после Bearer-auth:

`web.handle({owner, method, url, body, session}) -> {status, body}`

`owner` берётся из доверенного principal, не из браузерного тела запроса.
Для разговоров extension должен использовать **те же объекты**, что мессенджер:

- `core.turns.store.read()` с каноническими conversations/turns;
- `core.submit(owner, request)`, `core.cancel(owner, turnId)`, `core.active`;
- `bindings.peek(identity)`, `select(identity, conversationId)`,
  `retireConversation(ownerScope, workspaceScope, conversationId)`;
- `metadataStore.read/transaction` только для web metadata, не второй AI-журнал;
- доверенный `getIdentity(owner)` и delivery/busy guard для удаления.

Не терять guard, который запрещает новой веб-беседе неявно подхватить старую
native-сессию. Удаление — подтверждённый tombstone/retire binding, не стирание
журналов агента. Settings/reauth/restart/files требуют отдельных host callbacks;
наличие conversation методов не подтверждает их совместимость.

## Обязательный приватный профиль

| Возможность | Маршруты |
|---|---|
| Беседы | GET/POST `/v1/web/topics` |
| Просмотр/правка/удаление | GET/PATCH/DELETE `/v1/web/topics/:id` |
| Подтверждение удаления | POST `/v1/web/topics/:id/delete-confirm` |
| Отправка | POST `/v1/web/topics/:id/messages` |
| Ход/остановка | GET `/v1/web/turns/:id`, POST `/v1/web/turns/:id/stop` |
| Подтверждения инструментов | POST `/v1/web/approvals/:id` |
| Вложения при включённой capability | POST `/v1/web/files`, GET `/v1/web/files/:id` |

Отправка: `{requestId,prompt,attachments:[opaqueId]}`. Изменение беседы:
`{title?,active:true?,expectedRevision?,seenAttentionToken?}`. Выбор меняет ту же
binding, которую использует следующий ход из мессенджера.

Conversation DTO: `{id,title,createdAt,updatedAt,revision,messages,files,turns}`.
Turn DTO: `{id,requestId,cursor,topicId,status,partial,error,notices,approvals}`.
Сообщение пользователя и автоматический заголовок используют отображаемый
текст, а не промпт исполнителя. Для канала `web` это scoped `messageInputs`;
для `telegram` и `voice` — отдельная доверенная проекция хоста. Если записи
нет, ход и ответ остаются в истории, а сообщение получает `channel: "unknown"`
и нейтральную отметку. Такая отметка не подтверждает браузерный pending-запрос.
Детальные schemas/лимиты должны быть зафиксированы и проверены на релизном runtime;
эта таблица не заменяет исполняемую conformance suite.

POST timeout означает неопределённый исход. Сохранять прежний requestId, запрашивать
его результат, не отправлять новый запрос автоматически. Reconnect восстанавливает
cursor/состояние, а не повторяет inference.

## Capability negotiation — требуется приёмка на конкретном хосте

Профиль реализует авторизованный `GET /v1/web/capabilities`;
состав и условия см. в `host-integration-independent.md`. GET `/topics` доказывает только
доступ к каталогу, не voice/models/controls/files. Fixture-проверки handshake
не являются полной conformance-проверкой реального хоста. Нельзя обозначать
все функции готовыми из одного HTTP 200.

Voice, steering, topic models, OAuth и restart — отдельные capabilities. Без
подтверждённого backend они отключены с объяснением. Проверка не должна запускать
модельный quota ping, STT, OAuth или иное расходующее/изменяющее действие.

## Файлы и безопасность

File browser grants отдельно от model sandbox. По умолчанию grants пусты. Сервер
проверяет roots/permissions, traversal, symlink/hardlink/special files, версии CAS,
лимиты и подтверждения удаления. Доступ владельца к обычным файлам не даёт AI
автоматического доступа к конфигам/секретам.

Вложения регистрируются opaque ID с проверенным snapshot и digest. Произвольный
путь из браузера не становится вложением. Автовыдача результата требует проверки
принадлежности ходу и существования файла. Не делиться global pending по имени.

### Повтор requestId для steering

Повтор того же requestId и содержимого в той же беседе должен возвращать то же
добавление без повторной доставки; повтор с иным текстом или вложениями —
конфликт. `steering.list` должен возвращать все ранее принятые добавления для
владельца и беседы, включая завершённые, а `accept` обязан обеспечивать
идемпотентность на стороне общего host-хранилища, включая конкурентные процессы
и неоднозначные исходы. Локальная предварительная проверка адаптера не является
атомарной транзакцией и не гарантирует глобальную уникальность requestId между
беседами. Если эти свойства host не доказаны тестами, steering нельзя объявлять
совместимой возможностью. После неопределённого ответа автоматический повтор
по-прежнему запрещён; ID сохраняется до сверки состояния.
Квитанция дополнения содержит только `requestId`, `parentTurnId` и
`id` дополнения, если он подтверждён. Документ выполнения хоста,
внутренний текст и пути вложений не входят в квитанцию.
