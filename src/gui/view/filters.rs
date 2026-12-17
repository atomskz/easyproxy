use super::*;
use easyproxy::filter::Destination;

#[derive(Default)]
pub(crate) struct FilterDraft {
    filter: AddressFilter,
    input: String,
    error: Option<&'static str>,
}

impl FilterDraft {
    fn add(&mut self, tr: Translate) -> bool {
        let Ok(address) = self.input.parse::<Destination>() else {
            self.error = Some(tr(
                "Введите IPv4, IPv6 или подсеть в формате CIDR.",
                "Enter an IPv4 address, IPv6 address or CIDR subnet.",
            ));
            return false;
        };
        if self.filter.addresses.contains(&address) {
            self.error = Some(tr(
                "Этот адрес уже в списке.",
                "This address is already listed.",
            ));
            return false;
        }
        self.filter.addresses.push(address);
        self.input.clear();
        self.error = None;
        true
    }
}

pub(super) fn funnel(ui: &Ui, r: Rect, p: Colors, hovered: bool) {
    let c = r.center();
    let stroke = if hovered { WHITE } else { p.accent };
    ui.painter()
        .rect_filled(r, 7., if hovered { BLUE } else { p.soft });
    let points = [
        (-6., -5.),
        (6., -5.),
        (6., -3.),
        (1.5, 1.5),
        (1.5, 5.),
        (-1.5, 6.),
        (-1.5, 1.5),
        (-6., -3.),
    ];
    ui.painter().add(Shape::closed_line(
        points.into_iter().map(|(x, y)| c + vec2(x, y)).collect(),
        Stroke::new(1.5_f32, stroke),
    ));
}

pub(super) fn summary(filter: &AddressFilter, tr: Translate) -> String {
    let mut parts = Vec::new();
    if filter.bypass_private {
        parts.push(tr("Частные сети напрямую", "Private networks direct").into());
    }
    if !filter.addresses.is_empty() {
        let label = match filter.mode {
            FilterMode::Exclude => tr("Исключения", "Exceptions"),
            FilterMode::Include => tr("Только указанные", "Only listed"),
        };
        parts.push(format!("{} ({})", label, filter.addresses.len()));
    }
    if parts.is_empty() {
        return tr("Все адреса через прокси", "All destinations via proxy").into();
    }
    parts.join("  ·  ")
}

pub(super) fn settings_button(
    ui: &mut Ui,
    filter: &AddressFilter,
    p: Colors,
    tr: Translate,
) -> bool {
    let (r, response) = ui.allocate_exact_size(vec2(ui.available_width(), 54.), Sense::click());
    let label = tr("Фильтры адресов", "Address filters");
    response.widget_info(|| WidgetInfo::labeled(WidgetType::Button, true, label));
    let hover = response.hovered() || response.has_focus();
    ui.painter()
        .rect_filled(r, 9., if hover { p.soft } else { p.bg });
    funnel(
        ui,
        Rect::from_center_size(r.left_center() + vec2(23., 0.), Vec2::splat(28.)),
        p,
        hover,
    );
    text(
        ui,
        r.left() + 48.,
        r.center().y - 10.,
        label,
        14.,
        p.text,
        true,
    );
    clipped(
        ui,
        rect(r.left() + 48., r.center().y + 1., r.width() - 78., 19.),
        &summary(filter, tr),
        p.sub,
        12.,
    );
    let a = r.right_center() - vec2(16., 0.);
    for dy in [-5., 5.] {
        line(ui, a - vec2(5., dy), a, p.accent, 1.8);
    }
    response
        .on_hover_cursor(CursorIcon::PointingHand)
        .on_hover_text(tr(
            "Выберите, какие IP-адреса использовать напрямую или через прокси.",
            "Choose which IP addresses connect directly or through the proxy.",
        ))
        .clicked()
}

impl Window {
    pub(crate) fn open_filters(&mut self, i: usize) {
        self.filters = FilterDraft {
            filter: self.config.apps[i].filter.clone(),
            ..Default::default()
        };
        self.dialog_error = None;
        self.dialog = Some(Dialog::Filters(i));
    }

    pub(super) fn filter_dialog(&mut self, ui: &mut Ui, p: Colors, i: usize) {
        let tr = translator(self.config.prefs.english);
        let editable = self.editable();
        let item = &self.config.apps[i];
        let draft = &mut self.filters;
        ui.spacing_mut().item_spacing = vec2(8., 8.);
        ui.add(Label::new(RichText::new(system::name(&item.path)).font(strong(16.))).truncate())
            .on_hover_text(item.path.display().to_string());
        ui.checkbox(&mut draft.filter.bypass_private, tr("Частные сети напрямую", "Bypass private networks"))
            .on_hover_text(tr(
                "Всегда напрямую, даже в режиме «Только указанные». Включает частные сети VPN.\n10.0.0.0/8 · 172.16.0.0/12 · 192.168.0.0/16 · fc00::/7",
                "Always direct, even in Only listed mode. Includes private VPN networks.\n10.0.0.0/8 · 172.16.0.0/12 · 192.168.0.0/16 · fc00::/7",
            ));
        draft.mode_selector(ui, p, i, tr);
        draft.addresses(ui, p, i, tr);
        let pending = !draft.input.trim().is_empty();
        let empty = !pending && draft.filter.validate().is_err();
        if let Some(error) = draft.error {
            ui.colored_label(p.warn, error);
        } else if empty {
            ui.colored_label(
                p.warn,
                tr("Добавьте хотя бы один адрес.", "Add at least one address."),
            );
        } else if draft.filter.bypass_private {
            ui.colored_label(
                p.sub,
                tr(
                    "Частные сети всегда идут напрямую, даже если они в списке.",
                    "Private networks always connect directly, even when listed.",
                ),
            );
        } else {
            ui.colored_label(
                p.sub,
                tr(
                    "Изменения действуют на новые TCP-соединения и следующие UDP-пакеты.",
                    "Changes apply to new TCP connections and subsequent UDP packets.",
                ),
            );
        }
        ui.separator();
        let apply = ui
            .horizontal(|ui| {
                if ui
                    .add_sized([200., 36.], Button::new(tr("Отмена", "Cancel")))
                    .clicked()
                {
                    self.dialog = Some(Dialog::Details(i));
                }
                let apply = ui
                    .add_enabled(
                        editable && !empty && (pending || draft.filter != item.filter),
                        Button::new(RichText::new(tr("Применить", "Apply")).color(WHITE))
                            .fill(BLUE)
                            .min_size(vec2(200., 36.)),
                    )
                    .on_hover_text(tr(
                        "Сохранить список вместе с введённым адресом. Перезапуск не нужен.",
                        "Save the list and any address in the input field. No restart needed.",
                    ));
                apply.clicked()
            })
            .inner;
        if apply && (!pending || draft.add(tr)) {
            self.dialog = None;
            let mut next = self.config.apps.clone();
            next[i].filter = draft.filter.clone();
            self.update_list(next);
        }
    }
}

impl FilterDraft {
    fn mode_selector(&mut self, ui: &mut Ui, p: Colors, i: usize, tr: Translate) {
        let (bar, _) = ui.allocate_exact_size(vec2(ui.available_width(), 38.), Sense::hover());
        ui.painter().rect_filled(bar, 9., p.bg);
        let width = (bar.width() - 6.) / 2.;
        let slide = ui.ctx().animate_bool_with_time(
            ui.id().with(("filter-mode", i)),
            self.filter.mode == FilterMode::Include,
            0.15,
        );
        let tab = |x: f32| rect(bar.left() + 3. + width * x, bar.top() + 3., width, 32.);
        ui.painter()
            .rect(tab(slide), 7., p.paper, (1., p.line), StrokeKind::Inside);
        for (index, (mode, label)) in [
            (FilterMode::Exclude, tr("Исключения", "Exceptions")),
            (FilterMode::Include, tr("Только указанные", "Only listed")),
        ]
        .into_iter()
        .enumerate()
        {
            let r = tab(index as f32);
            let response = hit(ui, ("filter-tab", index), r, true);
            response.widget_info(|| {
                WidgetInfo::selected(
                    WidgetType::SelectableLabel,
                    true,
                    mode == self.filter.mode,
                    label,
                )
            });
            if response.clicked() {
                self.filter.mode = mode;
            }
            middle(
                ui,
                r,
                label,
                if self.filter.mode == mode {
                    p.accent
                } else {
                    p.sub
                },
                14.,
            );
        }
        ui.colored_label(
            p.sub,
            match self.filter.mode {
                FilterMode::Exclude => tr(
                    "Адреса из списка идут напрямую, остальные через прокси.",
                    "Listed addresses connect directly. All others use the proxy.",
                ),
                FilterMode::Include => tr(
                    "Только адреса из списка идут через прокси, остальные напрямую.",
                    "Only listed addresses use the proxy. All others connect directly.",
                ),
            },
        );
    }
    fn addresses(&mut self, ui: &mut Ui, p: Colors, i: usize, tr: Translate) {
        let mut added = false;
        ui.horizontal(|ui| {
            let edit = ui.add_sized([294., 36.], text_input(&mut self.input)
                .id(Id::new(("filter-input", i)))
                .hint_text(tr("IP или подсеть, например 192.168.1.0/24", "IP or subnet, e.g. 192.168.1.0/24")))
                .on_hover_text(tr("Один IPv4, IPv6 или CIDR. У подсети сохраняется адрес сети. Нажмите Enter для добавления.", "Enter one IPv4, IPv6 or CIDR. Subnets are saved with their network address. Press Enter to add."));
            if edit.changed() {
                self.error = None;
            }
            let enter = edit.lost_focus() && ui.input(|input| input.key_pressed(Key::Enter));
            let add = ui.add_enabled(!self.input.trim().is_empty(),
                Button::new(tr("Добавить", "Add")).min_size(vec2(106.,36.)));
            if (enter || add.clicked()) && !self.input.trim().is_empty() {
                added = self.add(tr);
                edit.request_focus();
            }
        });
        let mut remove = None;
        let height = (ui.ctx().screen_rect().height() - 440.).clamp(72., 132.);
        Frame::new()
            .fill(p.bg)
            .corner_radius(9)
            .inner_margin(5)
            .show(ui, |ui| {
                ui.set_width(398.);
                ui.spacing_mut().item_spacing.y = 0.;
                if self.filter.addresses.is_empty() {
                    let (r, _) =
                        ui.allocate_exact_size(vec2(ui.available_width(), height), Sense::hover());
                    middle(ui, r, tr("Список пуст", "No addresses added"), p.sub, 14.);
                } else {
                    ScrollArea::vertical()
                        .id_salt(("destinations", i))
                        .max_height(height)
                        .auto_shrink([false, false])
                        .show(ui, |ui| {
                            for (index, address) in self.filter.addresses.iter().enumerate() {
                                let (row, _) = ui.allocate_exact_size(
                                    vec2(ui.available_width(), 32.),
                                    Sense::hover(),
                                );
                                if added && index + 1 == self.filter.addresses.len() {
                                    ui.scroll_to_rect(row, Some(Align::BOTTOM));
                                }
                                if !ui.is_rect_visible(row) {
                                    continue;
                                }
                                let r = Rect::from_center_size(
                                    row.right_center() - vec2(16., 0.),
                                    Vec2::splat(28.),
                                );
                                let response = hit(ui, ("remove-address", index), r, true)
                                    .on_hover_text(tr("Удалить адрес", "Remove address"));
                                let value = address.to_string();
                                let label = row.shrink2(vec2(9., 0.)).with_max_x(r.left() - 5.);
                                clipped(ui, label, &value, p.text, 13.);
                                ui.interact(
                                    label,
                                    ui.id().with(("address", index)),
                                    Sense::hover(),
                                )
                                .on_hover_text(&value);
                                let color = if response.hovered() || response.has_focus() {
                                    p.warn
                                } else {
                                    p.sub
                                };
                                for dx in [-4., 4.] {
                                    let v = vec2(dx, 4.);
                                    line(ui, r.center() - v, r.center() + v, color, 1.6);
                                }
                                if response.clicked() {
                                    remove = Some(index);
                                }
                            }
                        });
                }
            });
        if let Some(index) = remove {
            self.filter.addresses.remove(index);
            self.error = None;
        }
    }
}
