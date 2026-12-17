use super::*;

enum RowAction {
    Details(usize),
    Filters(usize),
    Toggle(usize),
}

impl Window {
    pub(super) fn add_dialog(&mut self) {
        self.query.clear();
        self.focus_search = true;
        self.dialog = Some(Dialog::Add);
    }

    pub(super) fn list(&mut self, ui: &mut Ui, w: f32, h: f32, p: Colors) {
        let tr = translator(self.config.prefs.english);
        let enabled = self.editable();
        card(ui, rect(20., 218., w - 40., h - 394.), p);
        text(
            ui,
            38.,
            246.,
            tr("Приложения", "Applications"),
            17.,
            p.text,
            true,
        );
        let count = rect(155., 236., 33., 22.);
        ui.painter().rect_filled(count, 10, p.bg);
        middle(ui, count, &self.config.apps.len().to_string(), p.sub, 13.);
        let btn = rect(w - 158., 230., 121., 33.);
        let response = hit(ui, "add", btn, enabled);
        let a = btn.left_center() + vec2(18., 0.);
        let color = if enabled { p.accent } else { p.gray };
        ui.painter().rect_filled(btn, 8, p.soft);
        for v in [vec2(5., 0.), vec2(0., 5.)] {
            line(ui, a - v, a + v, color, 1.8);
        }
        middle(
            ui,
            btn.translate(vec2(9., 0.)),
            tr("Добавить", "Add"),
            color,
            14.,
        );
        if enabled && response.clicked() {
            self.add_dialog();
        }
        line(ui, pos2(38., 274.), pos2(w - 38., 274.), p.line, 1.);
        let box_r = rect(29., 278., w - 58., h - 462.);
        if self.config.apps.is_empty() {
            let action = hit(ui, "empty", box_r, enabled);
            middle(
                ui,
                box_r.translate(vec2(0., -13.)),
                tr(
                    "Выберите приложения для прокси",
                    "Choose apps to route through the proxy",
                ),
                p.text,
                16.,
            );
            middle(
                ui,
                box_r.translate(vec2(0., 13.)),
                tr(
                    "Из процессов, по имени или по файлу .exe",
                    "Pick a running process, an EXE file or a name",
                ),
                p.sub,
                14.,
            );
            if enabled && action.clicked() {
                self.add_dialog();
            }
            return;
        }
        let mut action = None;
        ui.scope_builder(
            UiBuilder::new()
                .max_rect(box_r)
                .layout(Layout::top_down(Align::Min)),
            |ui| {
                ui.spacing_mut().item_spacing = Vec2::ZERO;
                ScrollArea::vertical()
                    .id_salt("app-list")
                    .auto_shrink([false, false])
                    .show_rows(ui, 66., self.config.apps.len(), |ui, rows| {
                        for i in rows {
                            if let Some(clicked) = self.app_row(ui, i, p, enabled) {
                                action = Some(clicked);
                            }
                        }
                    });
            },
        );
        match action {
            Some(RowAction::Details(i)) => self.dialog = Some(Dialog::Details(i)),
            Some(RowAction::Filters(i)) => self.open_filters(i),
            Some(RowAction::Toggle(i)) => {
                let mut next = self.config.apps.clone();
                next[i].enabled = !next[i].enabled;
                self.update_list(next);
            }
            None => {}
        }
    }

    fn app_row(&mut self, ui: &mut Ui, i: usize, p: Colors, enabled: bool) -> Option<RowAction> {
        let tr = translator(self.config.prefs.english);
        let mut action = None;
        let item = &self.config.apps[i];
        let (r, _) = ui.allocate_exact_size(vec2(ui.available_width(), 66.), Sense::hover());
        let y = r.center().y;
        let path = &item.path;
        let running = self.processes.iter().find(|a| matches_exe(path, a));
        let active = running.is_some();
        let by_name = is_name(path);
        let right = r.right() - 11.;
        let more = rect(right - 24., y - 17., 26., 34.);
        let switch = rect(right - 78., y - 11., 40., 22.);
        let label = rect(r.left(), y - 29., switch.left() - r.left() - 6., 58.);
        let details = hit(ui, ("details", i), label, enabled).on_hover_text(format!(
            "{}\n{}",
            path.display(),
            tr(
                "Открыть сведения и фильтры адресов",
                "Open application details and address filters"
            )
        ));
        let menu = hit(ui, ("more", i), more, enabled).on_hover_text(tr(
            "Фильтры адресов, путь, трафик и удаление",
            "Address filters, path, traffic and removal",
        ));
        if details.hovered() || menu.hovered() {
            ui.painter().rect_filled(r.shrink(2.), 9, p.bg);
        }
        if enabled && (details.clicked() || menu.clicked()) {
            action = Some(RowAction::Details(i));
        }
        let icon = rect(r.left() + 10., y - 16., 32., 32.);
        let image_path = running.unwrap_or(path);
        let texture = self.icons.entry(image_path.clone()).or_insert_with(|| {
            if !image_path.is_absolute() {
                return None;
            }
            system::icon(image_path).map(|img| {
                ui.ctx()
                    .load_texture(path.to_string_lossy(), img, TextureOptions::LINEAR)
            })
        });
        if let Some(texture) = texture.as_ref() {
            ui.painter().image(
                texture.id(),
                icon,
                Rect::from_min_max(pos2(0., 0.), pos2(1., 1.)),
                WHITE,
            );
        } else {
            ui.painter().rect_filled(icon, 8, p.soft);
            middle(ui, icon, "exe", p.accent, 13.);
        }
        let tx = icon.right() + 12.;
        let stats = switch.left() - 183.;
        let filtered = !item.filter.is_default();
        let name_width = clipped(
            ui,
            rect(
                tx,
                y - 23.,
                stats - tx - if filtered { 44. } else { 8. },
                20.,
            ),
            &system::name(path),
            p.text,
            15.,
        );
        if filtered {
            let badge = rect(tx + name_width + 7., y - 24., 22., 22.);
            let response = hit(ui, ("filter", i), badge, enabled).on_hover_text(format!(
                "{}\n{}",
                tr("Фильтры адресов", "Address filters"),
                filters::summary(&item.filter, tr)
            ));
            filters::funnel(ui, badge, p, response.hovered());
            if enabled && response.clicked() {
                action = Some(RowAction::Filters(i));
            }
        }
        let (status, c) = if active {
            (tr("Запущен", "Running"), GREEN)
        } else if !by_name && !path.is_file() {
            (tr("Файл не найден", "File missing"), p.warn)
        } else {
            (tr("Не запущен", "Not running"), p.gray)
        };
        lamp(ui, tx + 5., y + 12., c);
        let sub = if by_name {
            format!("{} · {}", status, tr("по имени", "by name"))
        } else {
            status.into()
        };
        clipped(
            ui,
            rect(tx + 17., y + 1., stats - tx - 25., 20.),
            &sub,
            p.sub,
            11.5,
        );

        self.row_traffic(ui, path, stats, y, p);
        if rule_switch(ui, path, switch, item.enabled, enabled, p, tr) {
            action = Some(RowAction::Toggle(i));
        }
        for x in [-5., 0., 5.] {
            ui.painter()
                .circle_filled(more.center() + vec2(x, 0.), 1.6, p.sub);
        }
        if i + 1 < self.config.apps.len() {
            line(
                ui,
                pos2(r.left() + 9., r.bottom()),
                pos2(right, r.bottom()),
                p.line,
                1.,
            );
        }
        action
    }

    fn row_traffic(&self, ui: &Ui, path: &std::path::Path, stats: f32, y: f32, p: Colors) {
        let tr = translator(self.config.prefs.english);
        let (rates, totals) = self.usage.for_app(path);
        for (j, c) in [p.teal, p.accent].into_iter().enumerate() {
            let x = stats + 90. * j as f32;
            arrow(ui, pos2(x, y - 11.), j == 0, c);
            text(
                ui,
                x + 11.,
                y - 12.,
                speed(rates[j], self.config.prefs.english),
                13.,
                c,
                true,
            );
        }
        text(
            ui,
            stats - 4.,
            y + 11.,
            format!(
                "{}  {}",
                tr("Всего", "Total"),
                amount((totals[0] + totals[1]) as f64, self.config.prefs.english)
            ),
            13.,
            p.sub,
            false,
        );
    }
}

fn rule_switch(
    ui: &mut Ui,
    path: &std::path::Path,
    switch: Rect,
    checked: bool,
    enabled: bool,
    p: Colors,
    tr: Translate,
) -> bool {
    let response =
        hit(ui, ("switch", path), switch.expand(5.), enabled).on_hover_text(if checked {
            tr("Отключить правило", "Disable rule")
        } else {
            tr("Включить правило", "Enable rule")
        });
    let sliding = ui
        .ctx()
        .animate_bool_with_time(ui.id().with(("slider", path)), checked, 0.14);
    ui.painter()
        .rect_filled(switch, 11, p.gray.lerp_to_gamma(BLUE, sliding));
    ui.painter()
        .circle_filled(switch.center() + vec2(18. * sliding - 9., 0.), 8., WHITE);
    response.clicked() && enabled
}
