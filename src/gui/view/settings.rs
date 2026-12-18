use super::*;
use easyproxy::ipc::service::{Action, State as Service};

// Reserve the full button height before laying out the first label.
// Short titles share a left-aligned column, longer translations may grow.
fn settings_row(ui: &mut Ui, title: impl Into<WidgetText>, controls: impl FnOnce(&mut Ui)) {
    let height = ui.text_style_height(&TextStyle::Button) + 2. * ui.spacing().button_padding.y;
    ui.allocate_ui_with_layout(
        vec2(ui.available_width(), height),
        Layout::left_to_right(Align::Center),
        |ui| {
            ui.scope(|ui| {
                ui.set_min_width(92.);
                ui.label(title);
            });
            controls(ui);
        },
    );
}

impl Window {
    pub(super) fn settings(&mut self, ui: &mut Ui, p: Colors) {
        let mut next = self.config.prefs.clone();
        let tr = translator(next.english);
        ui.spacing_mut().item_spacing = vec2(8., 8.);
        settings_row(ui, tr("Язык", "Language"), |ui| {
            ui.selectable_value(&mut next.english, false, "Русский");
            ui.selectable_value(&mut next.english, true, "English");
        });
        settings_row(ui, tr("Тема", "Theme"), |ui| {
            ui.selectable_value(&mut next.dark, None, tr("Системная", "System"));
            ui.selectable_value(&mut next.dark, Some(false), tr("Светлая", "Light"));
            ui.selectable_value(&mut next.dark, Some(true), tr("Тёмная", "Dark"));
        });
        settings_row(ui, tr("Масштаб", "Scale"), |ui| {
            if ui
                .add_enabled(next.scale > 80, Button::new("−").min_size(vec2(34., 32.)))
                .clicked()
            {
                next.scale = next.scale.saturating_sub(5).max(80);
            }
            ui.add_sized(
                [55., 32.],
                Label::new(RichText::new(format!("{}%", next.scale)).font(strong(15.))),
            );
            if ui
                .add_enabled(next.scale < 140, Button::new("+").min_size(vec2(34., 32.)))
                .clicked()
            {
                next.scale = (next.scale + 5).min(140);
            }
            if ui
                .add_enabled(next.scale != 100, Button::new(tr("Сбросить", "Reset")))
                .clicked()
            {
                next.scale = 100;
            }
        });
        ui.separator();
        self.startup_options(ui, p, &mut next);
        if let Some(action) = self.service_settings(ui, p) {
            self.change_service(action);
        }
        if next != self.config.prefs {
            self.dialog_error = self
                .preferences(next)
                .err()
                .map(|e| message(&e.to_string(), self.config.prefs.english));
        }
    }
    fn startup_options(&self, ui: &mut Ui, p: Colors, next: &mut crate::config::Preferences) {
        let tr = translator(next.english);
        let running = matches!(self.service, Ok(Service::Running(_)));
        ui.checkbox(
            &mut next.startup,
            tr("Запускать при входе в Windows", "Launch at Windows sign-in"),
        );
        ui.add_enabled_ui(next.startup, |ui| {
            ui.checkbox(
                &mut next.start_in_tray,
                tr("Запускать сразу в трее", "Start in the system tray"),
            )
            .on_hover_text(tr(
                "Левый щелчок открывает окно, правый — меню перенаправления.",
                "Click the tray icon to open the window. Right-click to control routing.",
            ));
            settings_row(ui, tr("Перенаправление", "Routing"), |ui| {
                ui.selectable_value(&mut next.start_active, false, tr("Выключено", "Off"));
                ui.selectable_value(&mut next.start_active, true, tr("Включено", "On"));
            });
        });
        if next.startup
            && next.start_active
            && !matches!(self.service, Ok(Service::UpdateRequired | Service::Newer))
        {
            if !running {
                ui.colored_label(
                    p.warn,
                    tr(
                        "Для автоматического включения нужна работающая служба.",
                        "Automatic routing requires the Windows service.",
                    ),
                );
            } else if self.config.mode.tcp_only() {
                ui.colored_label(
                    p.warn,
                    tr(
                        "HTTP и HTTPS блокируют UDP для адресов, направленных через прокси.",
                        "HTTP and HTTPS block UDP for destinations routed through the proxy.",
                    ),
                );
            } else {
                ui.colored_label(
                    p.teal,
                    tr(
                        "При входе служба включит правила без запроса UAC.",
                        "Routing will start at sign-in without a UAC prompt.",
                    ),
                );
            }
        }
    }
    pub(super) fn service_settings(&self, ui: &mut Ui, p: Colors) -> Option<Action> {
        let tr = translator(self.config.prefs.english);
        let missing = matches!(self.service, Ok(Service::Missing));
        let update = matches!(self.service, Ok(Service::UpdateRequired));
        let busy = self.service_job.is_some();
        let allowed = !busy && self.service.is_ok() && self.state == State::Idle;
        let mut selected = None;
        ui.separator();
        let (label, color) = match &self.service {
            Ok(Service::Running(_)) => (tr("Работает", "Running"), GREEN),
            Ok(Service::UpdateRequired) => (tr("Нужно обновить", "Update required"), p.warn),
            Ok(Service::Newer) => (tr("Версия новее", "Newer version"), p.warn),
            Ok(Service::Stopped) => (tr("Остановлена", "Stopped"), p.warn),
            Ok(Service::Missing) => (tr("Не установлена", "Not installed"), p.sub),
            Err(_) => (tr("Недоступна", "Unavailable"), p.warn),
        };
        settings_row(
            ui,
            RichText::new(tr("Служба Windows", "Windows service")).font(strong(14.)),
            |ui| {
                ui.colored_label(color, label);
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    if !update {
                        let (action, text) = if missing || self.service.is_err() {
                            (Action::Install, tr("Установить", "Install"))
                        } else {
                            (Action::Remove, tr("Удалить", "Uninstall"))
                        };
                        if ui.add_enabled(allowed, Button::new(text)).clicked() {
                            selected = Some(action);
                        }
                    }
                    if busy {
                        ui.spinner();
                    }
                });
            },
        );
        if update {
            ui.horizontal(|ui| {
                ui.add_enabled_ui(allowed, |ui| {
                    if ui.button(tr("Удалить", "Uninstall")).clicked() {
                        selected = Some(Action::Remove);
                    }
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        let button =
                            Button::new(RichText::new(tr("Обновить", "Update")).color(WHITE))
                                .fill(BLUE);
                        if ui.add(button).clicked() {
                            selected = Some(Action::Update);
                        }
                    });
                });
            });
        }
        if let Err(e) = &self.service {
            ui.colored_label(p.warn, e);
        } else if matches!(self.service, Ok(Service::Newer)) {
            ui.colored_label(
                p.warn,
                tr(
                    "Обновите приложение easyproxy.",
                    "Update the easyproxy desktop app.",
                ),
            );
        }
        if self.state != State::Idle {
            ui.colored_label(
                p.sub,
                tr(
                    "Для изменения службы остановите перенаправление.",
                    "Stop routing to change the service.",
                ),
            );
        } else if update {
            ui.colored_label(p.sub, tr(
                "Для перенаправления обновите службу. Windows запросит права администратора один раз.",
                "Update the service to use routing. Windows will ask for administrator approval once.",
            ));
        } else if missing {
            ui.colored_label(p.sub, tr(
                "Установите службу один раз с правами администратора для запуска без запроса UAC.",
                "Install once as administrator to start routing without further UAC prompts.",
            ));
        }
        selected
    }
}
