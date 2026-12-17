pub fn translator(english: bool) -> fn(&'static str, &'static str) -> &'static str {
    if english { |_, en| en } else { |ru, _| ru }
}

// Map messages returned across the IPC boundary as well as local validation.
// Keep OS codes and paths intact.
pub fn message(text: &str, english: bool) -> String {
    if text.contains("expected 127.0.0.1 or [::1] with a nonzero port") {
        return translator(english)(
            "Чтобы использовать удалённый прокси, переустановите службу Windows в настройках easyproxy.",
            "Reinstall the Windows service in easyproxy settings to use a remote proxy.",
        )
        .into();
    }
    for (ru, en) in [
        ("Список не изменён. ", "No rules were changed. "),
        ("Прокси недоступен. ", "Proxy unavailable. "),
        ("TCP принят. UDP · ", "TCP accepted. UDP · "),
        ("UDP разрешён. CONNECT · ", "UDP accepted. CONNECT · "),
        ("CONNECT · ", "CONNECT · "),
    ] {
        if let Some(detail) = text.strip_prefix(ru) {
            return format!(
                "{}{}",
                translator(english)(ru, en),
                message(detail, english)
            );
        }
    }
    for (ru, en) in [
        (
            "Для фильтров адресов переустановите службу Windows в настройках",
            super::ipc::service::UPGRADE,
        ),
        (
            "В режиме «Только указанные» нужен хотя бы один адрес",
            "Add at least one address in Only listed mode",
        ),
        (
            "Введите IP-адрес или подсеть в формате CIDR",
            "Enter an IP address or CIDR subnet",
        ),
        (
            "Для автозапуска с правилами установите службу в настройках",
            super::ipc::service::REQUIRED,
        ),
        (
            "Служба easyproxy остановлена",
            super::ipc::service::UNAVAILABLE,
        ),
        (
            "Перенаправление уже включено в другом окне",
            "Routing is already active in another window",
        ),
        (
            "Не удалось сохранить настройки.",
            "Failed to save settings.",
        ),
        ("Ошибка чтения настроек.", "Could not load settings."),
        (
            "Несовместимая версия настроек",
            "Unsupported settings version",
        ),
        (
            "Не найден профиль Windows",
            "Windows user profile not found",
        ),
        (
            "Приложение уже в списке",
            "This application is already listed",
        ),
        (
            "Выберите исполняемый файл другого приложения",
            "Choose a different application executable",
        ),
        ("Сначала выберите приложение", "Select an application first"),
        (
            "Нет связи с сетевым процессом",
            "Cannot reach the routing process",
        ),
        (
            "Потеряна связь с сетевым процессом",
            "Lost connection to the routing process",
        ),
        ("Список не изменён.", "No rules were changed."),
        (
            "Не удалось получить список процессов.",
            "Could not list processes.",
        ),
        (
            "Запуск отменён в окне Windows",
            "Launch cancelled in Windows",
        ),
        (
            "Перенаправление уже включено в другом окне",
            "Routing is already enabled in another window",
        ),
        (
            "Сетевой процесс завершился до подключения",
            "Routing process exited before connecting",
        ),
        ("Неожиданный процесс в канале связи", "Unexpected IPC peer"),
        (
            "Слишком большой список приложений",
            "Application list is too large",
        ),
        (
            "Порт должен быть от 1 до 65535",
            "Port must be between 1 and 65535",
        ),
        ("Прокси недоступен.", "Proxy unavailable."),
        (
            "Введите IP-адрес или имя хоста прокси без порта и протокола",
            "Enter a valid proxy IP address or hostname",
        ),
        (
            "Не удалось определить IP-адрес прокси.",
            "Could not resolve proxy hostname.",
        ),
        (
            "Данные для входа сохранены для другого прокси",
            "proxy credentials do not match endpoint",
        ),
        (
            "Прокси вернул недопустимый адрес для UDP",
            "Invalid SOCKS5 UDP relay address",
        ),
        ("Некорректное имя сервера UDP", "invalid UDP relay hostname"),
        (
            "Адреса прокси и сервера UDP используют разные версии IP",
            "UDP relay address family mismatch",
        ),
        (
            "TCP CONNECT принят  ·  UDP через прокси блокируется",
            "TCP CONNECT accepted  ·  Proxied UDP is blocked",
        ),
        (
            "TCP CONNECT и UDP ASSOCIATE приняты",
            "TCP CONNECT and UDP ASSOCIATE accepted",
        ),
        ("UDP разрешён.", "UDP accepted."),
        ("TCP принят.", "TCP accepted."),
        (
            "Проверьте адрес и порт. Локальный прокси не найден",
            "expected exactly one local proxy listener",
        ),
        (
            "Нельзя выбрать сам прокси-сервер",
            "cannot proxy the proxy server itself",
        ),
        ("Нельзя выбрать easyproxy", "cannot proxy easyproxy itself"),
        (
            "Проверьте путь к файлу",
            "expected an absolute path to an existing .exe:",
        ),
        (
            "Обработчик WinDivert неожиданно завершился",
            "WinDivert receiver exited early",
        ),
        (
            "Не удалось определить процесс прокси",
            "cannot identify local proxy",
        ),
        (
            "Уже есть правило для этого имени или пути",
            "name and path rules overlap",
        ),
        ("Укажите логин и пароль", "enter username and password"),
        (
            "Логин HTTP не должен содержать двоеточий. Управляющие символы запрещены.",
            "invalid HTTP Basic credentials",
        ),
        ("Слишком длинные данные для входа", "credentials too long"),
        (
            "Логин и пароль SOCKS5 ограничены 255 байтами каждый",
            "SOCKS5 fields exceed 255 bytes",
        ),
        (
            "Прокси не принял метод входа SOCKS5",
            "SOCKS5 authentication method rejected",
        ),
        (
            "Прокси не принял логин или пароль",
            "SOCKS5 authentication failed",
        ),
        (
            "HTTP 407 · Проверьте логин и пароль",
            "HTTP 407: proxy authentication required",
        ),
        ("Не удалось создать значок в трее", "cannot add tray icon"),
        ("Не удалось включить трей", "cannot install tray handler"),
        (
            "Путь слишком длинный для автозапуска",
            "startup path too long",
        ),
    ] {
        let (from, to) = if english { (ru, en) } else { (en, ru) };
        if let Some(tail) = text.strip_prefix(from) {
            return format!("{to}{tail}");
        }
    }
    text.into()
}
