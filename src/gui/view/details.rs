use super::*;

impl Window {
    pub(super) fn routing_info(&mut self, ui: &mut Ui, p: Colors, mut help: bool) {
        let english = self.config.prefs.english;
        let tr = translator(english);
        let start = ui.cursor().top();
        let stats = &self.usage;
        ui.columns(2, |cols| {
            active_card(
                &mut cols[0],
                p,
                tr("Активные TCP-соединения", "Active TCP connections"),
                stats.active_tcp,
                p.accent,
            );
            active_card(
                &mut cols[1],
                p,
                tr("Активные UDP-сессии", "Active UDP sessions"),
                stats.active_udp,
                p.teal,
            );
        });

        let d = stats.diagnostics;
        ui.scope(|ui| {
            ui.spacing_mut().item_spacing.y = 2.;
            for (label, value) in [
                (tr("Ошибки перенаправления", "Routing errors"), d.errors()),
                (
                    tr("Заблокировано UDP-пакетов", "Blocked UDP packets"),
                    d.blocked,
                ),
                (tr("Владелец не определён", "Unknown owner"), d.unknown),
            ] {
                ui.horizontal(|ui| {
                    ui.colored_label(p.sub, label);
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        ui.colored_label(
                            if value > 0 { p.warn } else { p.text },
                            RichText::new(value.to_string()).font(strong(14.)),
                        );
                    });
                });
            }
        });
        if let Some((note, error)) = &self.notice {
            ScrollArea::vertical()
                .id_salt("session-notice")
                .min_scrolled_height(48.)
                .max_height(48.)
                .show(ui, |ui| {
                    ui.colored_label(if *error { p.warn } else { p.teal }, note);
                });
        }

        ui.separator();
        ui.horizontal(|ui| {
            ui.spacing_mut().item_spacing.x = 5.;
            ui.spacing_mut().button_padding.x = 8.;
            if ui
                .selectable_value(&mut help, false, tr("Журнал событий", "Event log"))
                .changed()
            {
                self.dialog = Some(Dialog::Info);
            }
            if ui
                .selectable_value(&mut help, true, tr("Справка", "Help"))
                .changed()
            {
                self.dialog = Some(Dialog::Help);
            }
            if !help {
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    self.log_actions(ui, english);
                });
            }
        });
        // Leave space for the title, modal padding and window margins.
        let height = (ui.ctx().screen_rect().height() - 150. - (ui.cursor().top() - start))
            .clamp(100., 350.);
        Frame::new()
            .fill(p.bg)
            .corner_radius(10)
            .inner_margin(10)
            .show(ui, |ui| {
                ui.set_width(ui.available_width());
                let panel = ScrollArea::vertical()
                    .auto_shrink([false, false])
                    .min_scrolled_height(height)
                    .max_height(height);
                if help {
                    panel
                        .id_salt("routing-help")
                        .show(ui, |ui| self.routing_help(ui, p, tr));
                } else {
                    self.log_rows(ui, panel, height, p);
                }
            });
    }

    fn log_rows(&self, ui: &mut Ui, panel: ScrollArea, height: f32, p: Colors) {
        let english = self.config.prefs.english;
        let entries = self.journal.entries();
        if entries.is_empty() {
            let tr = translator(english);
            ui.allocate_ui_with_layout(
                vec2(ui.available_width(), height),
                Layout::centered_and_justified(Direction::TopDown),
                |ui| {
                    ui.colored_label(p.sub, tr("Журнал пуст", "No events yet"));
                },
            );
            return;
        }

        ui.spacing_mut().item_spacing.y = 4.;
        let row_height = ui
            .text_style_height(&TextStyle::Body)
            .max(ui.spacing().interact_size.y);
        panel.id_salt("event-log").stick_to_bottom(true).show_rows(
            ui,
            row_height,
            entries.len(),
            |ui, range| {
                for index in range {
                    let entry = &entries[index];
                    let color = if entry.event.warning() {
                        p.warn
                    } else {
                        p.text
                    };
                    ui.horizontal(|ui| {
                        ui.label(
                            RichText::new(&entry.time)
                                .monospace()
                                .size(12.)
                                .color(p.sub),
                        );
                        let message = entry.event.message(english);
                        ui.add(Label::new(RichText::new(&message).color(color)).truncate())
                            .on_hover_text(message);
                    });
                }
            },
        );
    }

    fn log_actions(&mut self, ui: &mut Ui, english: bool) {
        let tr = translator(english);
        let enabled = !self.journal.entries().is_empty();
        let id = ui.id().with("log-copied");
        if ui
            .add_enabled(enabled, Button::new(tr("Очистить", "Clear")))
            .clicked()
        {
            self.journal.clear();
            ui.data_mut(|data| data.remove::<f64>(id));
        }
        let now = ui.input(|input| input.time);
        let copied = ui.data(|data| data.get_temp::<f64>(id).is_some_and(|until| now < until));
        let label = if copied {
            tr("Скопировано", "Copied")
        } else {
            tr("Копировать", "Copy")
        };
        let button = Button::new(label).min_size(vec2(if english { 68. } else { 107. }, 0.));
        if ui.add_enabled(enabled, button).clicked() {
            ui.ctx().copy_text(self.journal.copy_text(english));
            ui.data_mut(|data| data.insert_temp(id, now + 1.5));
        }
    }

    fn routing_help(&self, ui: &mut Ui, p: Colors, tr: Translate) {
        ui.label(tr(
            "Счётчики активности показывают открытые соединения и сессии через прокси. Отказы по лимиту входят в число ошибок.",
            "Active counts include only established proxy connections and sessions. Routing errors include capacity rejections.",
        ));
        let capacity = crate::journal::CAPACITY;
        ui.label(if self.config.prefs.english {
            format!("The latest {capacity} events stay in memory until you exit easyproxy. Clearing the log leaves the counters unchanged.")
        } else {
            format!("До выхода из easyproxy в памяти хранятся последние {capacity} записей. Очистка журнала не сбрасывает счётчики.")
        });
        ui.label(tr("Зелёный индикатор означает, что приложение запущено. Синий переключатель включает правило для этого файла.","A green light means the app is running. The blue switch enables its rule."));
        ui.label(tr(
            "Если выключить все правила, сеанс продолжится. При повторном включении правила easyproxy закрывает подходящие прямые TCP-соединения при следующем обмене. Если приложение не подключилось само, повторите действие в нём.",
            "Turning off all rules keeps the session open. When you re-enable a rule, easyproxy closes matching direct TCP connections on their next activity. If the app does not reconnect automatically, retry the action in the app.",
        ));
        ui.label(tr("Фильтры адресов доступны в меню «…» приложения. Изменения действуют на новые TCP-соединения и следующие UDP-пакеты. Открытые TCP-соединения сохраняют маршрут.","Open an app’s … menu to set address filters. Changes apply to new TCP connections and subsequent UDP packets. Existing TCP connections keep their route."));
        if self.usage.diagnostics.unknown > 0 {
            ui.colored_label(
                p.warn,
                tr(
                    "Пакеты с неизвестным владельцем идут напрямую.",
                    "Packets with unknown owners go direct.",
                ),
            );
        }
        if self.config.mode == Mode::Http {
            ui.colored_label(
                p.warn,
                tr(
                    "HTTP CONNECT блокирует UDP только для адресов, направленных через прокси.",
                    "HTTP CONNECT blocks UDP only for destinations routed through the proxy.",
                ),
            );
        }
        ui.label(tr("Счётчики учитывают данные через прокси без служебных заголовков. Новый запуск обнуляет счётчики.","Counters measure proxied data without tunnel headers. Starting a new session resets them."));
    }
}

fn active_card(ui: &mut Ui, p: Colors, label: &str, value: u64, color: Color32) {
    Frame::new()
        .fill(p.bg)
        .corner_radius(10)
        .inner_margin(Margin::symmetric(10, 7))
        .show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.spacing_mut().item_spacing.y = 0.;
            ui.label(RichText::new(label).size(13.).color(p.sub));
            ui.label(
                RichText::new(value.to_string())
                    .font(strong(24.))
                    .color(color),
            );
        });
}
