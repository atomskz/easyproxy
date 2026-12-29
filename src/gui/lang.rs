pub type Translate = fn(&'static str, &'static str) -> &'static str;

pub fn translator(english: bool) -> Translate {
    if english { |_, en| en } else { |ru, _| ru }
}

pub fn install_folder_exists(dir: &std::path::Path, english: bool) -> String {
    let tr = translator(english);
    let title = tr(
        "Папка для службы уже существует",
        "The service folder already exists",
    );
    let steps = tr(
        "1. В меню easyproxy в трее выберите «Выход».\n\
         2. Переименуйте эту папку, например в easyproxy_old.\n\
         3. Снова откройте easyproxy и нажмите «Установить».",
        "1. Select Exit from the easyproxy tray menu.\n\
         2. Rename this folder, for example to easyproxy_old.\n\
         3. Reopen easyproxy and click Install.",
    );
    format!("{title}\n{}\n{steps}", dir.display())
}

// Map messages returned across the IPC boundary as well as local validation.
// Keep OS codes and paths intact.
pub fn message(text: &str, english: bool) -> String {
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
    for &(ru, en) in MESSAGES {
        let (from, to) = if english { (ru, en) } else { (en, ru) };
        if let Some(tail) = text.strip_prefix(from) {
            return format!("{to}{tail}");
        }
    }
    text.into()
}

const MESSAGES: &[(&str, &str)] = &[
    (
        "Недоверенный сертификат прокси",
        "Untrusted proxy certificate",
    ),
    (
        "Сертификат прокси истёк или ещё не действует",
        "Proxy certificate expired or not yet valid",
    ),
    (
        "Имя или IP прокси не совпадает с сертификатом",
        "Proxy certificate does not match the host",
    ),
    (
        "Таймаут подключения к прокси по TLS",
        "Proxy TLS handshake timed out",
    ),
    (
        "Не удалось установить TLS-соединение с прокси",
        "Proxy TLS handshake failed",
    ),
    (
        "Нет доверенных корневых сертификатов Windows",
        "No trusted Windows roots available",
    ),
    ("Прокси отклонил CONNECT", "HTTP CONNECT refused"),
    ("Таймаут запроса CONNECT", "HTTP CONNECT timed out"),
    (
        "TLS и CONNECT приняты  ·  UDP через прокси блокируется",
        "TLS and CONNECT accepted  ·  Proxied UDP is blocked",
    ),
    (
        "Обновите службу Windows в настройках",
        super::ipc::service::UPDATE_REQUIRED,
    ),
    (
        "Служба новее. Обновите приложение easyproxy",
        super::ipc::service::NEWER_SERVICE,
    ),
    (
        "Служба недоступна. Переустановите службу Windows в настройках",
        super::ipc::service::PIPE_MISSING,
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
    ("Проверка прокси прервана", "Proxy check interrupted"),
    ("Мониторинг процессов остановлен", "Process monitor stopped"),
    ("Настройка службы прервана", "service setup interrupted"),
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
    (
        "Не удалось получить список процессов.",
        "Could not list processes.",
    ),
    (
        "Запуск отменён в окне Windows",
        "Launch cancelled in Windows",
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
];

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn messages_are_unambiguous_in_both_languages() {
        for &(ru, en) in MESSAGES {
            assert_eq!(message(ru, true), en);
            assert_eq!(message(en, false), ru);
        }
        assert_eq!(
            message("Список не изменён. Слишком большой список приложений", true),
            "No rules were changed. Application list is too large"
        );
    }
}
