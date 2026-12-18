use super::*;

impl Window {
    pub(super) fn proxy(&mut self, ui: &mut Ui, w: f32, p: Colors) {
        let tr = translator(self.config.prefs.english);
        card(ui, rect(20., 83., w - 40., 121.), p);
        text(
            ui,
            38.,
            108.,
            tr("Прокси-сервер", "Proxy server"),
            17.,
            p.text,
            true,
        );
        let enabled = self.state == State::Idle && self.checking.is_none();
        self.proxy_actions(ui, w, p, enabled);
        self.proxy_fields(ui, w, p, enabled);
    }

    fn proxy_actions(&mut self, ui: &mut Ui, w: f32, p: Colors, enabled: bool) {
        let tr = translator(self.config.prefs.english);
        let login = rect(w - 266., 92., 108., 32.);
        let auth = hit(ui, "auth", login, enabled).on_hover_text(tr(
            "Логин и пароль для этого типа прокси, адреса и порта",
            "Credentials for this proxy type, host and port",
        ));
        let saved = self.config.login().is_some();
        let col = if !enabled {
            p.gray
        } else if saved {
            p.teal
        } else {
            p.accent
        };
        if auth.hovered() || saved {
            ui.painter().rect_filled(login, 8, p.soft);
        }
        let ctr = login.left_center() + vec2(16., 0.);
        ui.painter().circle_stroke(ctr, 4., (1.7, col));
        line(ui, ctr + vec2(4., 0.), ctr + vec2(13., 0.), col, 1.7);
        line(ui, ctr + vec2(12., 0.), ctr + vec2(12., 4.), col, 1.7);
        middle(
            ui,
            login.translate(vec2(12., 0.)),
            if saved {
                tr("Задан", "Saved")
            } else {
                tr("Вход", "Login")
            },
            col,
            14.,
        );
        if enabled && auth.clicked() {
            self.open_login();
        }
        let check = rect(w - 153., 92., 116., 32.);
        let b = hit(ui, "check", check, enabled);
        if b.hovered() {
            ui.painter().rect_filled(check, 8, p.soft);
        }
        let col = if enabled { p.accent } else { p.gray };
        let at = check.left_center() + vec2(18., 0.);
        ui.painter().add(Shape::line(
            vec![
                at - vec2(8., 0.),
                at - vec2(4., 0.),
                at + vec2(-2., -5.),
                at + vec2(2., 5.),
                at + vec2(4., 0.),
                at + vec2(8., 0.),
            ],
            Stroke::new(1.7_f32, col),
        ));
        middle(
            ui,
            check.translate(vec2(10., 0.)),
            if self.checking.is_some() {
                tr("Проверка…", "Checking…")
            } else {
                tr("Проверить", "Check")
            },
            col,
            14.,
        );
        let check_tip = tr(
            "Проверка CONNECT через прокси. Для 127.0.0.1 и ::1 цель локальная, для других адресов — 1.1.1.1:443. HTTPS проверяет сертификат прокси, SOCKS5 — также UDP ASSOCIATE.",
            "Test CONNECT through the proxy. The target is local for loopback proxies and 1.1.1.1:443 otherwise. HTTPS checks the proxy certificate. SOCKS5 also tests UDP ASSOCIATE.",
        );
        if b.on_hover_text(check_tip).clicked() && enabled {
            self.check();
        }
    }

    fn proxy_fields(&mut self, ui: &mut Ui, w: f32, p: Colors, enabled: bool) {
        let tr = translator(self.config.prefs.english);
        let modes = [
            (Mode::Socks5, "SOCKS5"),
            (Mode::Http, "HTTP"),
            (Mode::Https, "HTTPS"),
        ];
        let segment = 59.;
        let width = modes.len() as f32 * segment;
        let host_x = 37. + width + 18.;
        let port_x = w - 112.;
        for (x, t) in [
            (38., tr("Тип", "Type")),
            (host_x, tr("Адрес", "Address")),
            (port_x, tr("Порт", "Port")),
        ] {
            text(ui, x, 136., t, 13., p.sub, false);
        }
        ui.painter()
            .rect_filled(rect(37., 150., width + 6., 38.), 9, p.bg);
        let slide = ui.ctx().animate_value_with_time(
            ui.id().with("protocol"),
            modes
                .iter()
                .position(|(mode, _)| *mode == self.config.mode)
                .unwrap() as f32,
            0.17,
        );
        ui.painter().rect(
            rect(40. + segment * slide, 153., segment, 32.),
            7,
            p.paper,
            (1., p.line),
            StrokeKind::Inside,
        );
        for (i, (mode, label)) in modes.into_iter().enumerate() {
            let r = rect(40. + i as f32 * segment, 153., segment, 32.);
            let active = self.config.mode == mode;
            let response = hit(ui, ("mode", i), r, enabled);
            if mode == Mode::Https {
                response.clone().on_hover_text(tr(
                    "TLS шифрует соединение до прокси. Имя или IP должны совпадать с сертификатом. Только TCP.",
                    "TLS encrypts the connection to the proxy. The hostname or IP must match its certificate. TCP only.",
                ));
            }
            middle(
                ui,
                r,
                label,
                if active || response.hovered() {
                    p.accent
                } else {
                    p.sub
                },
                13.,
            );
            if enabled && response.clicked() && !active {
                self.config.select_mode(mode);
                self.notice = None;
                self.save();
            }
        }
        self.endpoint_fields(ui, p, enabled, host_x, port_x);
    }
    fn endpoint_fields(&mut self, ui: &mut Ui, p: Colors, enabled: bool, host_x: f32, port_x: f32) {
        let tr = translator(self.config.prefs.english);
        let mut field = |key: &str, area: Rect, input: TextEdit<'_>| {
            let id = ui.id().with(key);
            let focused = enabled && ui.memory(|m| m.has_focus(id));
            ui.painter().rect(
                area,
                8,
                p.paper,
                (1., if focused { p.accent } else { p.line }),
                StrokeKind::Inside,
            );
            ui.put(
                area,
                input
                    .id(id)
                    .frame(false)
                    .interactive(enabled)
                    .font(FontId::proportional(15.))
                    .text_color(p.text),
            )
        };
        let host = field(
            "proxy-host",
            rect(host_x, 150., port_x - host_x - 12., 38.),
            text_input(&mut self.config.host)
                .hint_text(tr("IP или имя хоста", "IP or hostname"))
                .char_limit(260),
        );
        let host_changed = host.changed();
        host.on_hover_text(tr(
            "Введите IPv4, IPv6 или имя хоста без протокола. Можно вставить адрес с портом, например proxy.example.com:1080 или [::1]:10808. Для изменения остановите перенаправление.",
            "Enter an IPv4 address, IPv6 address or hostname without a protocol. You can paste a host and port together, such as proxy.example.com:1080 or [::1]:10808. Stop routing to edit.",
        ));
        let port = field(
            "port",
            rect(port_x, 150., 75., 38.),
            text_input(&mut self.config.port).char_limit(5),
        )
        .on_hover_text(tr(
            "Порт прокси от 1 до 65535",
            "Proxy port from 1 to 65535",
        ));
        if host_changed || port.changed() {
            self.config.port.retain(|c| c.is_ascii_digit());
            self.notice = None;
            if self.config.host.contains(['@', '/', '\\']) {
                self.config.host.clear();
                self.fail("Enter a valid proxy IP address or hostname");
            } else if host_changed
                && ui.input(|i| {
                    i.events
                        .iter()
                        .any(|e| matches!(e, Event::Paste(value) if value == &self.config.host))
                })
                && let Ok(endpoint) = self.config.host.parse::<Endpoint>()
            {
                let (host, port) = match endpoint {
                    Endpoint::Ip(ip) => (ip.ip().to_string(), ip.port()),
                    Endpoint::Host(name, port) => (name, port),
                };
                self.config.host = host;
                self.config.port = port.to_string();
            }
            self.save_at = Some(Instant::now() + Duration::from_millis(450));
        }
    }
}

impl Window {
    pub(super) fn open_login(&mut self) {
        let server = match self.config.server() {
            Ok(s) => s,
            Err(e) => {
                self.fail(e);
                return;
            }
        };
        self.login = Default::default();
        if let Some(locked) = self.config.login() {
            match locked.open(self.config.mode, server) {
                Ok(credentials) => self.login = credentials,
                Err(e) => self.dialog_error = Some(e.to_string()),
            }
        }
        self.dialog = Some(Dialog::Auth);
    }
    pub(super) fn auth_dialog(&mut self, ui: &mut Ui, p: Colors) {
        let tr = translator(self.config.prefs.english);
        let Ok(server) = self.config.server() else {
            return;
        };
        let mode = self.config.mode;
        let kind = match mode {
            Mode::Http => "HTTP Basic",
            Mode::Https => "HTTPS · Basic",
            Mode::Socks5 => "SOCKS5",
        };
        ui.colored_label(p.sub, format!("{kind}  ·  {server}"));
        ui.label(tr("Логин", "Username"));
        let username = ui.add_sized(
            [408., 34.],
            text_input(&mut self.login.username)
                .id(Id::new("login-name"))
                .hint_text(tr("Введите логин", "Enter username"))
                .char_limit(2048),
        );
        ui.label(tr("Пароль", "Password"));
        let password = ui.add_sized(
            [408., 34.],
            text_input(&mut self.login.password)
                .id(Id::new("login-password"))
                .hint_text(tr("Введите пароль", "Enter password"))
                .char_limit(2048)
                .password(true),
        );
        if username.changed() || password.changed() {
            self.dialog_error = None;
        }
        ui.colored_label(p.sub,tr("Windows шифрует сохранённые данные для вашего профиля. Они привязаны к типу прокси, адресу и порту.","Windows encrypts saved credentials for your profile. They apply only to this proxy type, host and port."));
        if mode == Mode::Https {
            ui.colored_label(
                p.sub,
                tr(
                    "Данные передаются по TLS после проверки сертификата прокси.",
                    "Credentials are sent over TLS after the proxy certificate is verified.",
                ),
            );
        } else if !matches!(&server, Endpoint::Ip(ip) if ip.ip().is_loopback()) {
            ui.colored_label(p.warn, tr("Пароль передаётся прокси без шифрования. Используйте защищённую сеть или туннель.","The connection to the proxy does not encrypt your password. Use a protected network or tunnel."));
        }
        ui.separator();
        ui.horizontal(|ui| {
            let save = ui
                .add_sized(
                    [200., 36.],
                    Button::new(RichText::new(tr("Сохранить", "Save")).color(WHITE)).fill(BLUE),
                )
                .clicked();
            let remove = ui
                .add_enabled(
                    self.config.login().is_some(),
                    Button::new(tr("Удалить данные", "Remove login")).min_size(vec2(200., 36.)),
                )
                .clicked();
            if !save && !remove {
                return;
            }
            let mut next = self.config.clone();
            let key = server.to_string();
            next.logins.retain(|c| c.server != key || c.mode != mode);
            if save {
                match easyproxy::ipc::vault::Locked::seal(&self.login, mode, server) {
                    Ok(locked) => next.logins.push(locked),
                    Err(e) => {
                        self.dialog_error =
                            Some(message(&e.to_string(), self.config.prefs.english));
                        return;
                    }
                }
            }
            if let Err(e) = next.save() {
                self.dialog_error = Some(e.to_string());
                return;
            }
            self.config = next;
            self.notice = None;
            self.dialog = None;
        });
    }
}
