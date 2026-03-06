# Механизм тегирования данных

## Компания: «Медикаменте» | Рекомендации для To-Be

---

## Цель

Разработать систему тегирования (классификации) данных, которая позволит автоматически применять политики безопасности на основе меток, а не ручных настроек для каждого поля/файла.

---

## Схема тегирования

### Ось 1: Уровень чувствительности (Sensitivity)

| Тег | Описание | Примеры данных | Политики |
|-----|----------|----------------|----------|
| `PUBLIC` | Общедоступные данные | Адрес клиники, прайс-лист, перечень услуг | Без ограничений |
| `INTERNAL` | Для внутреннего использования | Расписание врачей, остатки на складе, шаблоны документов | RBAC (любой сотрудник), шифрование in transit |
| `CONFIDENTIAL` | Конфиденциальные данные | ФИО, контакты, паспортные данные, суммы оплат, зарплаты | RBAC (по роли), шифрование at rest + in transit, аудит |
| `RESTRICTED` | Данные с ограниченным доступом | Диагнозы, результаты анализов, мед. заключения | RBAC + ABAC (лечащий врач + пациент), шифрование at rest + in transit, аудит каждого доступа, маскирование в логах |

### Ось 2: Бизнес-домен (Domain)

| Тег | Домен | Основные роли доступа |
|-----|-------|-----------------------|
| `DOMAIN_MEDICAL` | Медицинские данные | Врач, пациент (свои) |
| `DOMAIN_FINANCIAL` | Финансовые данные | Бухгалтерия, кассир |
| `DOMAIN_HR` | Кадровые данные | HR, бухгалтерия |
| `DOMAIN_INVENTORY` | Складские данные | Склад, бухгалтерия |
| `DOMAIN_ANALYTICS` | Аналитические данные | Аналитик, руководство |

### Ось 3: Регуляторная категория (Regulatory)

| Тег | Категория по 152-ФЗ | Уровень защищённости |
|-----|---------------------|---------------------|
| `PDN_SPECIAL` | Специальные ПДн | УЗ-2 |
| `PDN_BIOMETRIC` | Биометрические ПДн | УЗ-2 |
| `PDN_GENERAL` | Иные ПДн | УЗ-3 / УЗ-4 |
| `PDN_NONE` | Не содержит ПДн | Базовые меры |

### Ось 4: Жизненный цикл (Retention)

| Тег | Срок хранения | Основание |
|-----|--------------|-----------|
| `RETENTION_25Y` | 25 лет | Медицинские карты (приказ Минздрава №834н) |
| `RETENTION_5Y` | 5 лет | Финансовые документы (НК РФ) |
| `RETENTION_1Y` | 1 год | Логи доступа |
| `RETENTION_SESSION` | До конца сессии | Временные данные |

### Ось 5: Допустимые операции (Processing)

| Тег | Описание |
|-----|----------|
| `ENCRYPT_AT_REST` | Обязательное шифрование при хранении |
| `ENCRYPT_IN_TRANSIT` | Обязательное шифрование при передаче |
| `MASK_IN_LOGS` | Маскирование в логах и трейсах |
| `NO_EXPORT` | Запрет на экспорт за пределы системы |
| `ANONYMIZE_FOR_ANALYTICS` | Обезличивать перед передачей в аналитику |
| `NO_CACHE` | Запрет кэширования |

---

## Примеры тегирования полей

### Сущность: Patient (Пациент)

```yaml
Patient:
  fields:
    id:
      type: UUID
      tags: [INTERNAL, PDN_NONE]
    full_name:
      type: String
      tags: [CONFIDENTIAL, DOMAIN_MEDICAL, PDN_GENERAL, RETENTION_25Y,
             ENCRYPT_AT_REST, ENCRYPT_IN_TRANSIT, MASK_IN_LOGS,
             ANONYMIZE_FOR_ANALYTICS]
    date_of_birth:
      type: Date
      tags: [CONFIDENTIAL, DOMAIN_MEDICAL, PDN_GENERAL, RETENTION_25Y,
             ENCRYPT_AT_REST, ANONYMIZE_FOR_ANALYTICS]
    phone:
      type: String
      tags: [CONFIDENTIAL, DOMAIN_MEDICAL, PDN_GENERAL, RETENTION_25Y,
             ENCRYPT_AT_REST, MASK_IN_LOGS]
    email:
      type: String
      tags: [CONFIDENTIAL, DOMAIN_MEDICAL, PDN_GENERAL,
             ENCRYPT_AT_REST, MASK_IN_LOGS]
    diagnosis:
      type: String
      tags: [RESTRICTED, DOMAIN_MEDICAL, PDN_SPECIAL, RETENTION_25Y,
             ENCRYPT_AT_REST, ENCRYPT_IN_TRANSIT, MASK_IN_LOGS,
             NO_EXPORT, ANONYMIZE_FOR_ANALYTICS]
    lab_results:
      type: String
      tags: [RESTRICTED, DOMAIN_MEDICAL, PDN_SPECIAL, RETENTION_25Y,
             ENCRYPT_AT_REST, ENCRYPT_IN_TRANSIT, MASK_IN_LOGS,
             NO_EXPORT, ANONYMIZE_FOR_ANALYTICS]
    payment_amount:
      type: Decimal
      tags: [CONFIDENTIAL, DOMAIN_FINANCIAL, PDN_NONE, RETENTION_5Y,
             ENCRYPT_AT_REST]
```

### Сущность: Employee (Сотрудник)

```yaml
Employee:
  fields:
    id:
      type: UUID
      tags: [INTERNAL, PDN_NONE]
    full_name:
      type: String
      tags: [CONFIDENTIAL, DOMAIN_HR, PDN_GENERAL, ENCRYPT_AT_REST]
    salary:
      type: Decimal
      tags: [RESTRICTED, DOMAIN_HR, PDN_GENERAL, RETENTION_5Y,
             ENCRYPT_AT_REST, MASK_IN_LOGS, NO_EXPORT]
    position:
      type: String
      tags: [INTERNAL, DOMAIN_HR, PDN_NONE]
```

---

## Автоматическое применение политик по тегам

### Правила (Policy Engine)

```
IF tag contains ENCRYPT_AT_REST
  → Хранилище MUST использовать AES-256 / TDE
  → При создании таблицы: column-level encryption для помеченных полей

IF tag contains ENCRYPT_IN_TRANSIT
  → API Gateway MUST требовать TLS 1.3
  → Межсервисное взаимодействие: mTLS

IF tag contains MASK_IN_LOGS
  → Logging framework MUST маскировать значение
  → Формат: первая буква + *** + последняя буква

IF tag contains RESTRICTED
  → Доступ MUST проверяться через ABAC (не только роль, но и связь с пациентом)
  → MUST логировать каждый доступ
  → MUST алертить при нетипичном паттерне доступа

IF tag contains ANONYMIZE_FOR_ANALYTICS
  → ETL pipeline MUST обезличивать перед загрузкой в аналитический слой
  → Движок классификации (Task6) проверяет на наличие ПДн

IF tag contains NO_EXPORT
  → API Gateway MUST блокировать bulk export
  → Data Loss Prevention (DLP) мониторит попытки выгрузки

IF tag contains RETENTION_*
  → Scheduler MUST проверять срок хранения
  → По истечении: soft delete → hard delete через 30 дней
```

### Проверка в CI/CD (финальное состояние)

```
PR содержит новое поле в API/сущности
  → CI проверяет: поле размечено тегами?
  → IF нет тегов → блокировка PR, уведомление разработчику
  → IF тег RESTRICTED → проверка: есть ли ABAC-правило для этого поля?
  → IF тег ENCRYPT_AT_REST → проверка: миграция БД включает шифрование?
  → IF все проверки пройдены → PR разрешён
```

---

## Поэтапное внедрение

### MVP (через пару месяцев)

- Ручная разметка тегами полей в новых сервисах (портал пациента, портал ресепшена)
- RBAC на основе доменных тегов (DOMAIN_MEDICAL, DOMAIN_FINANCIAL)
- Базовое логирование доступа к RESTRICTED-данным
- Шифрование at rest для новых хранилищ

### Промежуточное состояние (через полгода)

- Миграция данных из Excel в СУБД с тегированием на уровне колонок
- ABAC для сложных сценариев (врач → только свои пациенты)
- Маскирование в логах
- Retention-политики с автоматическим удалением

### Финальное состояние (через год)

- Автоматический движок классификации (см. [Task6](../Task6/)) для входящих данных
- CI/CD проверки на работу с тегированными данными
- Мониторинг и алертинг при нетипичном доступе к RESTRICTED-данным
- Data Lineage с propagation тегов
- DLP (Data Loss Prevention) на основе тегов

---

## Инструменты

| Этап | Инструмент | Назначение |
|------|-----------|------------|
| Каталог данных | Apache Atlas / DataHub | Хранение тегов, lineage |
| Policy Engine | OPA (Open Policy Agent) | Применение политик по тегам |
| Авторизация | Keycloak + Spring Security | RBAC/ABAC |
| Шифрование | HashiCorp Vault | Управление ключами |
| Маскирование в логах | Logback/Log4j2 custom layout | Маскирование по тегам |
| Автоклассификация | Microsoft Presidio + regex | Обнаружение ПДн в данных |
| DLP | OpenDLP / custom | Мониторинг утечек |
| CI/CD проверки | Custom linter / SonarQube plugin | Проверка тегирования в коде |
