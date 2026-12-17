use super::*;

fn choose_exe(english: bool) -> Option<PathBuf> {
    let tr = translator(english);
    rfd::FileDialog::new()
        .set_title(tr("Выберите приложение", "Choose application"))
        .add_filter(tr("Приложения", "Applications"), &["exe"])
        .pick_file()
}

// Only retain the last painted frame. Closing can remove the selected row or
// clear a login immediately, and none of the controls should run a second time.
pub(crate) struct ClosingPopup {
    layer: LayerId,
    paint: layers::PaintList,
    started: f64,
}

impl ClosingPopup {
    fn show(&self, ctx: &Context) -> bool {
        let duration = ctx.style().animation_time;
        let elapsed = ctx.input(|i| (i.time - self.started) as f32);
        if elapsed >= duration || duration <= 0. {
            return false;
        }
        ctx.memory_mut(|memory| memory.set_modal_layer(self.layer));
        let mut painter = ctx.layer_painter(self.layer);
        painter.set_opacity(1. - emath::easing::quadratic_out(elapsed / duration));
        for entry in self.paint.all_entries() {
            painter.set_clip_rect(entry.clip_rect);
            painter.add(entry.shape.clone());
        }
        ctx.request_repaint();
        true
    }
}

fn close_button(ui: &mut Ui, p: Colors, label: &str) -> Response {
    let (area, response) = ui.allocate_exact_size(Vec2::splat(32.), Sense::click());
    response.widget_info(|| WidgetInfo::labeled(WidgetType::Button, ui.is_enabled(), label));
    let active = response.hovered() || response.has_focus();
    if active {
        ui.painter().rect_filled(area, 8, p.soft);
    }
    let color = if active { p.accent } else { p.sub };
    for dx in [-5., 5.] {
        let offset = vec2(dx, 5.);
        line(
            ui,
            area.center() - offset,
            area.center() + offset,
            color,
            1.8,
        );
    }
    response
        .on_hover_cursor(CursorIcon::PointingHand)
        .on_hover_text(label)
}

impl Window {
    pub(super) fn popup(&mut self, ctx: &Context, p: Colors) {
        let Some(dialog) = self.dialog else {
            if let Some(closing) = &self.closing_popup
                && !closing.show(ctx)
            {
                self.closing_popup = None;
            }
            return;
        };
        self.closing_popup = None;
        let modal = Modal::new(Id::new("popup")).frame(
            Frame::new()
                .fill(p.paper)
                .corner_radius(16)
                .inner_margin(20),
        );
        let response = modal.show(ctx, |ui| self.popup_body(dialog, ui, p));
        if response.should_close() {
            self.dialog = None;
        }
        if self.dialog.is_none() {
            let layer = response.response.layer_id;
            let started = ctx.input(|i| i.time);
            self.closing_popup =
                ctx.graphics(|g| g.get(layer).cloned())
                    .map(|paint| ClosingPopup {
                        layer,
                        paint,
                        started,
                    });
            ctx.request_repaint();
        }
    }

    fn popup_body(&mut self, dialog: Dialog, ui: &mut Ui, p: Colors) {
        let tr = translator(self.config.prefs.english);
        ui.set_width(408.);
        ui.style_mut().visuals.override_text_color = Some(p.text);
        ui.visuals_mut().extreme_bg_color = p.bg;
        ui.visuals_mut().widgets.inactive.bg_stroke = Stroke::new(1.0_f32, p.line);
        ui.allocate_ui_with_layout(
            vec2(ui.available_width(), 32.),
            Layout::left_to_right(Align::Center),
            |ui| {
                ui.heading(match dialog {
                    Dialog::Add => tr("Добавить приложение", "Add application"),
                    Dialog::Details(_) => tr("Приложение", "Application"),
                    Dialog::Filters(_) => tr("Фильтры адресов", "Address filters"),
                    Dialog::Info => tr("О сеансе", "Session details"),
                    Dialog::ConfirmHttp => tr("Только TCP", "TCP only"),
                    Dialog::Settings => tr("Настройки", "Settings"),
                    Dialog::Auth => tr("Вход на прокси", "Proxy login"),
                    Dialog::ByName => tr("По имени процесса", "By process name"),
                });
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    if close_button(ui, p, tr("Закрыть", "Close")).clicked() {
                        self.dialog = None;
                    }
                });
            },
        );
        ui.separator();
        if let Some(err) = &self.dialog_error {
            ui.colored_label(p.warn, err);
        }
        match dialog {
            Dialog::Settings => {
                // The modal's initial area can be shorter than the window.
                // Use the available screen height before enabling scrolling.
                let height = (ui.ctx().screen_rect().height() - 150.).max(250.);
                ScrollArea::vertical()
                    .id_salt("settings-scroll")
                    .min_scrolled_height(height)
                    .max_height(height)
                    .show(ui, |ui| self.settings(ui, p));
            }
            Dialog::ByName => self.name_dialog(ui, p),
            Dialog::Filters(i) => self.filter_dialog(ui, p, i),
            Dialog::Auth => self.auth_dialog(ui, p),
            Dialog::ConfirmHttp => self.confirm_http(ui),
            Dialog::Add => self.choose_application(ui, p),
            Dialog::Details(i) => self.application_details(ui, p, i),
            Dialog::Info => self.routing_info(ui, p),
        }
    }

    fn confirm_http(&mut self, ui: &mut Ui) {
        let tr = translator(self.config.prefs.english);
        ui.label(tr("HTTP CONNECT блокирует UDP для адресов, направленных через прокси. Исключения идут напрямую. Голос в Discord и QUIC могут перестать работать.","HTTP CONNECT blocks UDP for destinations routed through the proxy. Excluded addresses still connect directly. Discord voice and QUIC may stop working."));
        ui.label(tr(
            "Для передачи UDP выберите SOCKS5.",
            "Use SOCKS5 for UDP.",
        ));
        if ui
            .add_sized(
                [408., 36.],
                Button::new(
                    RichText::new(tr("Включить с блокировкой UDP", "Start with UDP blocked"))
                        .color(WHITE),
                )
                .fill(BLUE),
            )
            .clicked()
        {
            self.dialog = None;
            self.start(false);
        }
    }

    fn choose_application(&mut self, ui: &mut Ui, p: Colors) {
        let tr = translator(self.config.prefs.english);
        let input = ui.add_sized(
            [408., 34.],
            text_input(&mut self.query)
                .hint_text(tr("Поиск по имени или пути…", "Search by name or path…")),
        );
        if self.focus_search {
            input.request_focus();
            self.focus_search = false;
        }
        ui.label(RichText::new(tr("Запущенные процессы", "Running processes")).color(p.sub));
        let q = self.query.to_lowercase();
        let mut selected = None;
        ScrollArea::vertical()
            .id_salt("process-list")
            .max_height(218.)
            .min_scrolled_height(190.)
            .auto_shrink([false, false])
            .show(ui, |ui| {
                let mut found = false;
                for path in self.processes.iter().filter(|path| {
                    !self.config.contains(path)
                        && (q.is_empty() || path.to_string_lossy().to_lowercase().contains(&q))
                }) {
                    let (r, b) =
                        ui.allocate_exact_size(vec2(ui.available_width(), 46.), Sense::click());
                    found = true;
                    if !ui.is_rect_visible(r) {
                        continue;
                    }
                    if b.hovered() {
                        ui.painter().rect_filled(r, 8, p.soft);
                    }
                    lamp(ui, r.left() + 10., r.center().y, GREEN);
                    let name = r.shrink2(vec2(24., 0.));
                    clipped(
                        ui,
                        name.translate(vec2(0., -10.)),
                        &system::name(path),
                        p.text,
                        14.,
                    );
                    clipped(
                        ui,
                        name.translate(vec2(0., 10.)),
                        &path.to_string_lossy(),
                        p.sub,
                        11.,
                    );
                    if b.on_hover_cursor(CursorIcon::PointingHand)
                        .on_hover_text(path.display().to_string())
                        .clicked()
                    {
                        selected = Some(path.clone());
                    }
                }
                if !found {
                    ui.label(tr(
                        "Нет совпадений. Выберите файл или укажите имя.",
                        "No matches. Choose a file or enter a name below.",
                    ));
                }
            });
        ui.separator();
        ui.horizontal(|ui| {
            if ui
                .add_sized(
                    [200., 36.],
                    Button::new(tr("Выбрать файл .exe…", "Choose .exe file…")),
                )
                .clicked()
            {
                selected = choose_exe(self.config.prefs.english);
            }
            if ui
                .add_sized(
                    [200., 36.],
                    Button::new(
                        RichText::new(tr("По имени процесса", "By process name")).color(WHITE),
                    )
                    .fill(BLUE),
                )
                .clicked()
            {
                self.focus_search = true;
                self.dialog = Some(Dialog::ByName);
            }
        });
        if let Some(path) = selected {
            self.dialog = None;
            self.add(path);
        }
    }

    fn application_details(&mut self, ui: &mut Ui, p: Colors, i: usize) {
        let tr = translator(self.config.prefs.english);
        let path = &self.config.apps[i].path;
        ui.add(
            Label::new(RichText::new(system::name(path)).font(strong(16.)))
                .wrap()
                .selectable(true),
        );
        if is_name(path) {
            ui.colored_label(
                p.warn,
                tr(
                    "Любой каталог · все процессы с этим именем",
                    "All folders · every process with this name",
                ),
            );
        } else {
            ui.add(
                Label::new(RichText::new(path.display().to_string()).color(p.sub))
                    .wrap()
                    .selectable(true),
            );
        }
        let (rates, total) = self.usage.for_app(path);
        ui.separator();
        for (j, (t, c)) in [
            (tr("Получено", "Received"), p.teal),
            (tr("Отправлено", "Sent"), p.accent),
        ]
        .into_iter()
        .enumerate()
        {
            ui.colored_label(
                c,
                format!(
                    "{}   {}    ·    {}",
                    t,
                    amount(total[j] as f64, self.config.prefs.english),
                    speed(rates[j], self.config.prefs.english)
                ),
            );
        }
        ui.separator();
        if filters::settings_button(ui, &self.config.apps[i].filter, p, tr) {
            self.open_filters(i);
        }
        ui.separator();
        ui.allocate_ui_with_layout(
            vec2(ui.available_width(), 34.),
            Layout::right_to_left(Align::Center),
            |ui| {
                if ui
                    .button(
                        RichText::new(tr("Удалить из списка", "Remove from list")).color(
                            if ui.visuals().dark_mode {
                                rgb(0xff9ca7)
                            } else {
                                RED
                            },
                        ),
                    )
                    .clicked()
                {
                    self.dialog = None;
                    let mut next = self.config.apps.clone();
                    next.remove(i);
                    self.update_list(next);
                }
            },
        );
    }

    fn routing_info(&mut self, ui: &mut Ui, p: Colors) {
        let tr = translator(self.config.prefs.english);
        if let Some((note, error)) = &self.notice {
            ui.colored_label(if *error { RED } else { p.teal }, note);
            ui.separator();
        }
        ui.label(tr("Зелёный индикатор означает, что приложение запущено. Синий переключатель включает правило для этого файла.","A green light means the app is running. The blue switch enables its rule."));
        ui.label(tr("Фильтры адресов доступны в меню «…» приложения. Изменения действуют на новые TCP-соединения и следующие UDP-пакеты. Открытые TCP-соединения сохраняют маршрут.","Open an app’s … menu to set address filters. Changes apply to new TCP connections and subsequent UDP packets. Existing TCP connections keep their route."));
        if self.usage.unknown > 0 {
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
        ui.separator();
        let s = &self.usage;
        ui.label(format!(
            "{}   {}\n{}   {}\n{}   {}",
            tr("Ошибки перенаправления", "Routing errors"),
            s.errors,
            tr("UDP заблокировано", "Blocked UDP packets"),
            s.blocked,
            tr("Владелец не определён", "Unknown owner"),
            s.unknown
        ));
    }
}

impl Window {
    fn name_dialog(&mut self, ui: &mut Ui, p: Colors) {
        let tr = translator(self.config.prefs.english);
        ui.label(tr(
            "Введите имя EXE. Правило сохранится при смене каталога после обновления.",
            "Enter the executable name. The rule will still apply if an update changes the folder.",
        ));
        let edit = ui.add_sized(
            [408., 36.],
            text_input(&mut self.query)
                .hint_text("Discord.exe")
                .char_limit(255),
        );
        if self.focus_search {
            edit.request_focus();
            self.focus_search = false;
        }
        if edit.changed() {
            self.dialog_error = None;
        }
        let name = self.query.trim();
        let mut file = PathBuf::from(name);
        if !name.is_empty() && !name.to_ascii_lowercase().ends_with(".exe") {
            file = PathBuf::from(format!("{name}.exe"));
        }
        ui.colored_label(
            p.warn,
            tr(
                "Охватывает все одноимённые процессы вашей учётной записи в любом каталоге.",
                "Matches every process with this name under your Windows account, in any folder.",
            ),
        );
        let enter = edit.lost_focus() && ui.input(|i| i.key_pressed(Key::Enter));
        if ui
            .add_sized(
                [408., 36.],
                Button::new(RichText::new(tr("Сохранить", "Save")).color(WHITE)).fill(BLUE),
            )
            .clicked()
            || enter
        {
            if !is_name(&file) {
                self.dialog_error = Some(
                    tr(
                        "Укажите только имя EXE без пути и масок",
                        "Enter an EXE name without a path or wildcards",
                    )
                    .into(),
                );
                return;
            }
            self.add(file);
            if let Some((note, true)) = &self.notice {
                self.dialog_error = Some(note.clone());
                return;
            }
            self.dialog = None;
        }
    }
}
