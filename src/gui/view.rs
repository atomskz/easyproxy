use super::lang::{message, translator};
use super::{Dialog, State, Window, system};
use easyproxy::divert::route::{is_name, matches_exe};
use easyproxy::filter::{AddressFilter, FilterMode};
use easyproxy::proxy::Endpoint;
use easyproxy::tunnel::Mode;
use eframe::egui::{self, *};
use std::{
    path::PathBuf,
    time::{Duration, Instant},
};

#[cfg(test)]
#[path = "popup_tests.rs"]
mod popup_tests;

#[path = "filters.rs"]
mod filters;
pub(super) use filters::FilterDraft;

const BLUE: Color32 = Color32::from_rgb(44, 100, 232);
const GREEN: Color32 = Color32::from_rgb(21, 182, 124);
const RED: Color32 = Color32::from_rgb(207, 60, 78);
const WHITE: Color32 = Color32::WHITE;

#[derive(Clone, Copy)]
struct Colors {
    bg: Color32,
    paper: Color32,
    text: Color32,
    sub: Color32,
    line: Color32,
    soft: Color32,
    accent: Color32,
    teal: Color32,
    gray: Color32,
    warn: Color32,
}
fn rgb(hex: u32) -> Color32 {
    Color32::from_rgb((hex >> 16) as u8, (hex >> 8) as u8, hex as u8)
}
impl Colors {
    fn new(dark: bool) -> Self {
        let c = |light, d| rgb(if dark { d } else { light });
        Self {
            bg: c(0xf3f6fb, 0x101622),
            paper: c(0xffffff, 0x1b2434),
            text: c(0x14223c, 0xedf2ff),
            sub: c(0x5e6d85, 0xa7b5cb),
            line: c(0xdfe6f0, 0x303d52),
            soft: c(0xeaf0ff, 0x223861),
            accent: c(0x255cda, 0x86b2ff),
            teal: c(0x008477, 0x55dac6),
            gray: c(0x9ca9be, 0x8390a7),
            warn: c(0x995900, 0xffc674),
        }
    }
}

pub fn fonts(ctx: &Context) {
    let mut fonts = FontDefinitions::default();
    let dir = PathBuf::from(std::env::var_os("SystemRoot").unwrap_or_else(|| "C:\\Windows".into()))
        .join("Fonts");
    for (name, file, family) in [
        ("Segoe", "segoeui.ttf", FontFamily::Proportional),
        (
            "SegoeBold",
            "seguisb.ttf",
            FontFamily::Name("strong".into()),
        ),
    ] {
        if let Ok(data) = std::fs::read(dir.join(file)) {
            fonts
                .font_data
                .insert(name.into(), FontData::from_owned(data).into());
            let mut list = fonts.families[&FontFamily::Proportional].clone();
            list.insert(0, name.into());
            fonts.families.insert(family, list);
        }
    }
    let fallback = fonts.families[&FontFamily::Proportional].clone();
    fonts
        .families
        .entry(FontFamily::Name("strong".into()))
        .or_insert(fallback);
    ctx.set_fonts(fonts);
    ctx.all_styles_mut(|s| {
        s.text_styles
            .insert(TextStyle::Body, FontId::proportional(14.));
        s.text_styles.insert(TextStyle::Button, strong(14.));
        s.text_styles.insert(TextStyle::Heading, strong(19.));
        s.spacing.item_spacing = vec2(8., 7.);
        s.spacing.button_padding = vec2(12., 7.);
        s.visuals.widgets.active.corner_radius = 8.into();
        s.visuals.widgets.hovered.corner_radius = 8.into();
        s.visuals.widgets.inactive.corner_radius = 8.into();
    });
}
fn strong(size: f32) -> FontId {
    FontId::new(size, FontFamily::Name("strong".into()))
}
fn rect(x: f32, y: f32, w: f32, h: f32) -> Rect {
    Rect::from_min_size(pos2(x, y), vec2(w, h))
}
fn text(ui: &Ui, x: f32, y: f32, t: impl ToString, size: f32, c: Color32, bold: bool) {
    ui.painter().text(
        pos2(x, y),
        Align2::LEFT_CENTER,
        t.to_string(),
        if bold {
            strong(size)
        } else {
            FontId::proportional(size)
        },
        c,
    );
}
fn middle(ui: &Ui, r: Rect, t: &str, c: Color32, size: f32) {
    ui.painter()
        .text(r.center(), Align2::CENTER_CENTER, t, strong(size), c);
}
fn clipped(ui: &Ui, r: Rect, t: &str, c: Color32, size: f32) -> f32 {
    let mut job = egui::text::LayoutJob::simple_singleline(t.into(), strong(size), c);
    job.wrap.max_width = r.width();
    job.wrap.max_rows = 1;
    job.wrap.break_anywhere = true;
    let galley = ui.painter().layout_job(job);
    let width = galley.size().x;
    ui.painter()
        .galley(r.left_center() - vec2(0., galley.size().y * 0.5), galley, c);
    width
}
fn card(ui: &Ui, r: Rect, p: Colors) {
    ui.painter()
        .rect_filled(r.translate(vec2(0., 1.5)), 14, Color32::from_black_alpha(6));
    ui.painter()
        .rect(r, 14, p.paper, (1., p.line), StrokeKind::Inside);
}
fn line(ui: &Ui, a: Pos2, b: Pos2, c: Color32, w: f32) {
    ui.painter().line_segment([a, b], (w, c));
}
fn hit(ui: &mut Ui, id: impl std::hash::Hash, r: Rect, enabled: bool) -> Response {
    let response = ui.interact(
        r,
        ui.id().with(id),
        if enabled {
            Sense::click()
        } else {
            Sense::hover()
        },
    );
    if response.has_focus() {
        ui.painter()
            .rect_stroke(r.expand(2.), 9, (1.5, BLUE), StrokeKind::Outside);
    }
    if enabled {
        response.on_hover_cursor(CursorIcon::PointingHand)
    } else {
        response
    }
}
fn lamp(ui: &Ui, x: f32, y: f32, color: Color32) {
    ui.painter()
        .circle_filled(pos2(x, y), 6., color.gamma_multiply(0.17));
    ui.painter().circle_filled(pos2(x, y), 3.7, color);
}
fn arrow(ui: &Ui, at: Pos2, down: bool, c: Color32) {
    let v = if down { 1. } else { -1. };
    let tip = at + vec2(0., 6. * v);
    line(ui, at - vec2(0., 6. * v), tip, c, 1.8);
    for a in [-1., 1.] {
        line(ui, tip, tip + vec2(a * 5., -5. * v), c, 1.8);
    }
}
fn amount(v: f64, english: bool) -> String {
    let mut n = v;
    let units = if english {
        ["B", "KB", "MB", "GB", "TB"]
    } else {
        ["Б", "КБ", "МБ", "ГБ", "ТБ"]
    };
    let mut i = 0;
    while n >= 1024. && i < 4 {
        n /= 1024.;
        i += 1;
    }
    let unit = units[i];
    let s = if i == 0 || n >= 100. {
        format!("{n:.0} {unit}")
    } else {
        format!("{n:.1} {unit}")
    };
    if english { s } else { s.replace('.', ",") }
}
fn speed(v: f64, english: bool) -> String {
    format!("{}/{}", amount(v, english), if english { "s" } else { "с" })
}
fn duration(d: Duration) -> String {
    let t = d.as_secs();
    format!("{:02}:{:02}:{:02}", t / 3600, t / 60 % 60, t % 60)
}

fn logo(ui: &Ui, r: Rect) {
    let p = ui.painter();
    p.rect_filled(r, 13, BLUE);
    let at = |x: f32, y: f32| r.min + vec2(x, y);
    p.add(Shape::line(
        vec![at(12., 31.), at(12., 24.), at(31., 18.), at(31., 11.)],
        Stroke::new(3.2_f32, WHITE),
    ));
    for (pt, c) in [(at(12., 31.), rgb(0x9ffff1)), (at(31., 11.), WHITE)] {
        p.circle_filled(pt, 5., c);
        p.circle_filled(pt, 2., BLUE);
    }
}
pub fn app_icon() -> IconData {
    colored_icon(BLUE)
}

pub(super) fn colored_icon(background: Color32) -> IconData {
    let mut rgba = Vec::new();
    for y in 0..64 {
        for x in 0..64 {
            let (x, y) = (x as f32 / 64. * 44., y as f32 / 64. * 44.);
            let corner = vec2((x - 22.).abs() - 10., (y - 22.).abs() - 10.).max(Vec2::ZERO);
            let mut c = if corner.length() > 12. {
                Color32::TRANSPARENT
            } else {
                background
            };
            if ((x - 12.).abs() < 1.6 && (24.0..=31.0).contains(&y))
                || ((x - 31.).abs() < 1.6 && (11.0..=18.0).contains(&y))
                || ((12.0..=31.0).contains(&x) && (y - 24. + (x - 12.) * 6. / 19.).abs() < 1.6)
            {
                c = WHITE;
            }
            for (u, v) in [(12., 31.), (31., 11.)] {
                let d = vec2(x - u, y - v).length();
                if d < 5. {
                    c = if d < 2. { background } else { WHITE };
                }
            }
            rgba.extend(c.to_array());
        }
    }
    IconData {
        rgba,
        width: 64,
        height: 64,
    }
}

impl Window {
    pub(super) fn view(&mut self, ctx: &Context) {
        let p = Colors::new(ctx.style().visuals.dark_mode);
        CentralPanel::default()
            .frame(Frame::NONE.fill(p.bg))
            .show(ctx, |ui| {
                let (w, h) = (ui.max_rect().width(), ui.max_rect().height());
                self.header(ui, w, p);
                self.proxy(ui, w, p);
                self.list(ui, w, h, p);
                self.traffic(ui, w, h, p);
                self.footer(ui, w, h, p);
            });
        self.popup(ctx, p);
    }

    fn header(&mut self, ui: &mut Ui, w: f32, p: Colors) {
        let tr = translator(self.config.prefs.english);
        logo(ui, rect(22., 20., 44., 44.));
        text(ui, 79., 29., "easyproxy", 25., p.text, true);
        let label = self.state.label(self.config.prefs.english);
        let color = match self.state {
            State::Idle => p.gray,
            State::Running => GREEN,
            _ => p.warn,
        };
        lamp(ui, 85., 55., color);
        text(ui, 96., 54., label, 13., p.sub, false);
        let gear = rect(w - 216., 21., 42., 42.);
        let g =
            hit(ui, "settings", gear, self.editable()).on_hover_text(tr("Настройки", "Settings"));
        let t = ui.ctx().animate_bool_with_time(g.id, g.hovered(), 0.15);
        ui.painter().rect(
            gear,
            10,
            p.paper.lerp_to_gamma(p.soft, t),
            (1., p.line),
            StrokeKind::Inside,
        );
        let c = gear.center();
        let col = p.sub.lerp_to_gamma(p.accent, t);
        ui.painter().circle_stroke(c, 7., (2., col));
        ui.painter().circle_stroke(c, 2.4, (2., col));
        for n in 0..8 {
            let v = Vec2::angled(n as f32 * std::f32::consts::FRAC_PI_4 + t * 0.42);
            line(ui, c + v * 7., c + v * 10.7, col, 3.0);
        }
        if g.clicked() && self.editable() {
            self.dialog = Some(Dialog::Settings);
        }
        let r = rect(w - 164., 21., 142., 42.);
        let idle = self.state == State::Idle;
        let enabled = self.routing_action().is_some();
        let b = hit(ui, "start", r, enabled);
        let color = if !enabled {
            p.gray
        } else if !idle {
            RED
        } else if b.hovered() {
            rgb(0x174dcc)
        } else {
            BLUE
        };
        ui.painter().rect_filled(r, 10, color);
        let ctr = r.left_center() + vec2(24., 0.);
        if idle {
            ui.painter().add(Shape::convex_polygon(
                vec![
                    ctr + vec2(-4., -6.),
                    ctr + vec2(6., 0.),
                    ctr + vec2(-4., 6.),
                ],
                WHITE,
                Stroke::NONE,
            ));
        } else {
            ui.painter()
                .rect_filled(Rect::from_center_size(ctr, vec2(11., 11.)), 2, WHITE);
        }
        middle(
            ui,
            r.translate(vec2(11., 0.)),
            if idle {
                tr("Включить", "Start")
            } else {
                tr("Остановить", "Stop")
            },
            WHITE,
            15.,
        );
        if b.clicked() && enabled {
            if idle && self.config.mode == Mode::Http {
                self.dialog = Some(Dialog::ConfirmHttp);
            } else if idle {
                self.start(false);
            } else {
                self.stop();
            }
        }
    }

    fn proxy(&mut self, ui: &mut Ui, w: f32, p: Colors) {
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
            "Проверка CONNECT через прокси. Для 127.0.0.1 и ::1 цель локальная, для других адресов — 1.1.1.1:443. Для SOCKS5 также проверяется UDP ASSOCIATE.",
            "Test CONNECT through the proxy. The target is local for loopback proxies and 1.1.1.1:443 otherwise. SOCKS5 also tests UDP ASSOCIATE.",
        );
        if b.on_hover_text(check_tip).clicked() && enabled {
            self.check();
        }
        let segment = 78.;
        let host_x = 37. + 2. * segment + 18.;
        let port_x = w - 112.;
        for (x, t) in [
            (38., tr("Тип", "Type")),
            (host_x, tr("Адрес", "Address")),
            (port_x, tr("Порт", "Port")),
        ] {
            text(ui, x, 136., t, 13., p.sub, false);
        }
        ui.painter()
            .rect_filled(rect(37., 150., 2. * segment + 6., 38.), 9, p.bg);
        let slide = ui.ctx().animate_bool_with_time(
            ui.id().with("protocol"),
            self.config.mode == Mode::Http,
            0.17,
        );
        ui.painter().rect(
            rect(40. + segment * slide, 153., segment, 32.),
            7,
            p.paper,
            (1., p.line),
            StrokeKind::Inside,
        );
        for (i, (mode, label)) in [(Mode::Socks5, "SOCKS5"), (Mode::Http, "HTTP")]
            .into_iter()
            .enumerate()
        {
            let r = rect(40. + i as f32 * segment, 153., segment, 32.);
            let active = self.config.mode == mode;
            let response = hit(ui, ("mode", i), r, enabled);
            middle(
                ui,
                r,
                label,
                if active || response.hovered() {
                    p.accent
                } else {
                    p.sub
                },
                14.,
            );
            if enabled && response.clicked() && !active {
                self.config.select_mode(mode);
                self.notice = None;
                self.save();
            }
        }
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
    fn add_dialog(&mut self) {
        self.query.clear();
        self.focus_search = true;
        self.dialog = Some(Dialog::Add);
    }

    fn list(&mut self, ui: &mut Ui, w: f32, h: f32, p: Colors) {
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
        let mut toggle = None;
        let mut filter_click = None;
        ui.scope_builder(
            UiBuilder::new()
                .max_rect(box_r)
                .layout(Layout::top_down(Align::Min)),
            |ui| {
                ui.spacing_mut().item_spacing = Vec2::ZERO;
                ScrollArea::vertical()
                    .id_salt("app-list")
                    .auto_shrink([false, false])
                    .show(ui, |ui| {
                        for (i, item) in self.config.apps.iter().enumerate() {
                            let (r, _) = ui.allocate_exact_size(
                                vec2(ui.available_width(), 66.),
                                Sense::hover(),
                            );
                            if !ui.is_rect_visible(r) {
                                continue;
                            }
                            let y = r.center().y;
                            let path = &item.path;
                            let running = self.processes.iter().find(|a| matches_exe(path, a));
                            let active = running.is_some();
                            let by_name = is_name(path);
                            let right = r.right() - 11.;
                            let more = rect(right - 24., y - 17., 26., 34.);
                            let switch = rect(right - 78., y - 11., 40., 22.);
                            let label = rect(r.left(), y - 29., switch.left() - r.left() - 6., 58.);
                            let details =
                                hit(ui, ("details", i), label, enabled).on_hover_text(format!(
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
                                self.dialog = Some(Dialog::Details(i));
                            }
                            let icon = rect(r.left() + 10., y - 16., 32., 32.);
                            let image_path = running.unwrap_or(path);
                            let texture =
                                self.icons.entry(image_path.clone()).or_insert_with(|| {
                                    if !image_path.is_absolute() {
                                        return None;
                                    }
                                    system::icon(image_path).map(|img| {
                                        ui.ctx().load_texture(
                                            path.to_string_lossy(),
                                            img,
                                            TextureOptions::LINEAR,
                                        )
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
                                let response = hit(ui, ("filter", i), badge, enabled)
                                    .on_hover_text(format!(
                                        "{}\n{}",
                                        tr("Фильтры адресов", "Address filters"),
                                        filters::summary(&item.filter, tr)
                                    ));
                                filters::funnel(ui, badge, p, response.hovered());
                                if enabled && response.clicked() {
                                    filter_click = Some(i);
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
                                    amount(
                                        (totals[0] + totals[1]) as f64,
                                        self.config.prefs.english
                                    )
                                ),
                                13.,
                                p.sub,
                                false,
                            );
                            let response = hit(ui, ("switch", i), switch.expand(5.), enabled)
                                .on_hover_text(if item.enabled {
                                    tr("Отключить правило", "Disable rule")
                                } else {
                                    tr("Включить правило", "Enable rule")
                                });
                            let sliding = ui.ctx().animate_bool_with_time(
                                ui.id().with(("slider", path)),
                                item.enabled,
                                0.14,
                            );
                            ui.painter().rect_filled(
                                switch,
                                11,
                                p.gray.lerp_to_gamma(BLUE, sliding),
                            );
                            ui.painter().circle_filled(
                                switch.center() + vec2(18. * sliding - 9., 0.),
                                8.,
                                WHITE,
                            );
                            if response.clicked() && enabled {
                                toggle = Some(i);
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
                        }
                    });
            },
        );
        if let Some(i) = filter_click {
            self.open_filters(i);
        }
        if let Some(i) = toggle {
            let mut next = self.config.clone();
            next.apps[i].enabled = !next.apps[i].enabled;
            self.update_list(next);
        }
    }

    fn traffic(&self, ui: &mut Ui, w: f32, h: f32, p: Colors) {
        let tr = translator(self.config.prefs.english);
        let y = h - 162.;
        card(ui, rect(20., y, w - 40., 119.), p);
        text(
            ui,
            38.,
            y + 23.,
            tr("Трафик за сеанс", "Session traffic"),
            17.,
            p.text,
            true,
        );
        let timer = rect(w - 126., y + 11., 89., 25.);
        ui.painter().rect_filled(timer, 8, p.bg);
        middle(ui, timer, &duration(self.elapsed), p.sub, 13.);
        line(
            ui,
            pos2(w / 2., y + 50.),
            pos2(w / 2., y + 103.),
            p.line,
            1.,
        );
        for (i, (label, c)) in [
            (tr("Получено", "Received"), p.teal),
            (tr("Отправлено", "Sent"), p.accent),
        ]
        .into_iter()
        .enumerate()
        {
            let x = if i == 0 { 39. } else { w / 2. + 18. };
            let right = if i == 0 { w / 2. - 19. } else { w - 39. };
            arrow(ui, pos2(x + 6., y + 58.), i == 0, c);
            text(ui, x + 19., y + 57., label, 14., p.sub, false);
            text(
                ui,
                x,
                y + 87.,
                amount(self.usage.total[i] as f64, self.config.prefs.english),
                22.,
                p.text,
                true,
            );
            ui.painter().text(
                pos2(right, y + 88.),
                Align2::RIGHT_CENTER,
                speed(self.usage.speed[i], self.config.prefs.english),
                strong(14.),
                c,
            );
            let graph = rect(right - 78., y + 48., 78., 19.);
            let max = self.usage.recent.iter().map(|r| r[i]).fold(1., f64::max);
            let mut pts = vec![graph.left_bottom()];
            for (j, v) in self.usage.recent.iter().rev().enumerate().rev() {
                pts.push(
                    graph.right_bottom()
                        - vec2(
                            graph.width() * j as f32 / 60.,
                            graph.height() * (v[i] / max) as f32,
                        ),
                );
            }
            if pts.len() == 1 {
                pts.push(graph.right_bottom());
            }
            ui.painter().add(Shape::line(
                pts,
                Stroke::new(1.7_f32, c.gamma_multiply(0.7)),
            ));
        }
    }

    fn footer(&mut self, ui: &mut Ui, w: f32, h: f32, p: Colors) {
        let tr = translator(self.config.prefs.english);
        let y = h - 22.;
        let (msg, color) = if let Some((note, error)) = &self.notice {
            (note.as_str(), if *error { RED } else { p.teal })
        } else if self.state == State::Running && self.usage.snapshot.unknown > 0 {
            (
                tr(
                    "Часть соединений могла пройти напрямую",
                    "Some connections may have gone direct",
                ),
                p.warn,
            )
        } else if self.config.mode == Mode::Http {
            (
                tr(
                    "HTTP CONNECT · UDP через прокси блокируется",
                    "HTTP CONNECT · UDP routed to the proxy is blocked",
                ),
                p.warn,
            )
        } else if self.usage.snapshot.errors > 0 {
            (
                tr("Возникли ошибки перенаправления", "Routing errors detected"),
                p.warn,
            )
        } else {
            (
                tr(
                    "Остальные приложения идут напрямую",
                    "Other apps connect directly",
                ),
                p.sub,
            )
        };
        clipped(ui, rect(23., y - 11., w - 132., 22.), msg, color, 13.);
        let r = rect(w - 103., y - 13., 82., 26.);
        middle(ui, r, tr("Подробнее", "Details"), p.accent, 13.);
        if hit(ui, "info", r, true).clicked() {
            self.dialog = Some(Dialog::Info);
        }
    }
}

fn choose_exe(english: bool) -> Option<PathBuf> {
    let tr = translator(english);
    rfd::FileDialog::new()
        .set_title(tr("Выберите приложение", "Choose application"))
        .add_filter(tr("Приложения", "Applications"), &["exe"])
        .pick_file()
}

// Only retain the last painted frame. Closing can remove the selected row or
// clear a login immediately, and none of the controls should run a second time.
pub(super) struct ClosingPopup {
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

fn text_input(value: &mut String) -> TextEdit<'_> {
    TextEdit::singleline(value)
        .vertical_align(Align::Center)
        .margin(Margin::symmetric(10, 2))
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
    fn popup(&mut self, ctx: &Context, p: Colors) {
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
            Dialog::ConfirmHttp => {
                ui.label(tr("HTTP CONNECT блокирует UDP для адресов, направленных через прокси. Исключения идут напрямую. Голос в Discord и QUIC могут перестать работать.","HTTP CONNECT blocks UDP for destinations routed through the proxy. Excluded addresses still connect directly. Discord voice and QUIC may stop working."));
                ui.label(tr(
                    "Для передачи UDP выберите SOCKS5.",
                    "Use SOCKS5 for UDP.",
                ));
                if ui
                    .add_sized(
                        [408., 36.],
                        Button::new(
                            RichText::new(tr(
                                "Включить с блокировкой UDP",
                                "Start with UDP blocked",
                            ))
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
            Dialog::Add => {
                let input = ui.add_sized(
                    [408., 34.],
                    text_input(&mut self.query)
                        .hint_text(tr("Поиск по имени или пути…", "Search by name or path…")),
                );
                if self.focus_search {
                    input.request_focus();
                    self.focus_search = false;
                }
                ui.label(
                    RichText::new(tr("Запущенные процессы", "Running processes")).color(p.sub),
                );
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
                                && (q.is_empty()
                                    || path.to_string_lossy().to_lowercase().contains(&q))
                        }) {
                            let (r, b) = ui.allocate_exact_size(
                                vec2(ui.available_width(), 46.),
                                Sense::click(),
                            );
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
                                RichText::new(tr("По имени процесса", "By process name"))
                                    .color(WHITE),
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
            Dialog::Details(i) => {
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
                            let mut next = self.config.clone();
                            next.apps.remove(i);
                            self.update_list(next);
                        }
                    },
                );
            }
            Dialog::Info => {
                if let Some((note, error)) = &self.notice {
                    ui.colored_label(if *error { RED } else { p.teal }, note);
                    ui.separator();
                }
                ui.label(tr("Зелёный индикатор означает, что приложение запущено. Синий переключатель включает правило для этого файла.","A green light means the app is running. The blue switch enables its rule."));
                ui.label(tr("Фильтры адресов доступны в меню «…» приложения. Изменения действуют на новые TCP-соединения и следующие UDP-пакеты. Открытые TCP-соединения сохраняют маршрут.","Open an app’s … menu to set address filters. Changes apply to new TCP connections and subsequent UDP packets. Existing TCP connections keep their route."));
                if self.usage.snapshot.unknown > 0 {
                    ui.colored_label(
                        p.warn,
                        tr(
                            "Пакеты с неизвестным владельцем идут напрямую.",
                            "Packets with unknown owners go direct.",
                        ),
                    );
                }
                if self.config.mode == Mode::Http {
                    ui.colored_label(p.warn,tr("HTTP CONNECT блокирует UDP только для адресов, направленных через прокси.","HTTP CONNECT blocks UDP only for destinations routed through the proxy."));
                }
                ui.label(tr("Счётчики учитывают данные через прокси без служебных заголовков. Новый запуск обнуляет счётчики.","Counters measure proxied data without tunnel headers. Starting a new session resets them."));
                ui.separator();
                let s = &self.usage.snapshot;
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
    }
}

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
    fn settings(&mut self, ui: &mut Ui, p: Colors) {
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
        use super::ipc::service::State as Service;
        let installed = matches!(self.service, Ok(Service::Running(_) | Service::Stopped));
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
        if next.startup && next.start_active {
            if !running {
                ui.colored_label(
                    p.warn,
                    tr(
                        "Для автоматического включения нужна работающая служба.",
                        "Automatic routing requires the Windows service.",
                    ),
                );
            } else if self.config.mode == Mode::Http {
                ui.colored_label(
                    p.warn,
                    tr(
                        "HTTP блокирует UDP для адресов, направленных через прокси.",
                        "HTTP blocks UDP for destinations routed through the proxy.",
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
        ui.separator();
        let (label, color) = match &self.service {
            Ok(Service::Running(_)) => (tr("Работает", "Running"), GREEN),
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
                    let busy = self.service_job.is_some();
                    let action = if installed {
                        tr("Удалить", "Uninstall")
                    } else {
                        tr("Установить", "Install")
                    };
                    let allowed = !busy && self.service.is_ok() && self.state == State::Idle;
                    if ui.add_enabled(allowed, Button::new(action)).clicked() {
                        self.change_service(!installed);
                    }
                    if busy {
                        ui.spinner();
                    }
                });
            },
        );
        if let Err(e) = &self.service {
            ui.colored_label(p.warn, e);
        }
        if self.state != State::Idle {
            ui.colored_label(
                p.sub,
                tr(
                    "Для изменения службы остановите перенаправление.",
                    "Stop routing to change the service.",
                ),
            );
        } else if !installed {
            ui.colored_label(p.sub,tr("Установите службу один раз с правами администратора для запуска без запроса UAC.","Install once as administrator to start routing without further UAC prompts."));
        }
        if next != self.config.prefs {
            self.dialog_error = self
                .preferences(next)
                .err()
                .map(|e| message(&e.to_string(), self.config.prefs.english));
        }
    }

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
    fn open_login(&mut self) {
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
    fn auth_dialog(&mut self, ui: &mut Ui, p: Colors) {
        let tr = translator(self.config.prefs.english);
        let Ok(server) = self.config.server() else {
            return;
        };
        let mode = self.config.mode;
        let kind = if mode == Mode::Http {
            "HTTP Basic"
        } else {
            "SOCKS5"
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
        if !matches!(&server, Endpoint::Ip(ip) if ip.ip().is_loopback()) {
            ui.colored_label(p.warn, tr("Пароль передаётся прокси без шифрования. Используйте защищённую сеть или туннель.","The connection to the proxy does not encrypt your password. Use a protected network or tunnel."));
        }
        ui.separator();
        let mut next = self.config.clone();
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
            let key = server.to_string();
            next.logins.retain(|c| c.server != key || c.mode != mode);
            if save {
                match super::ipc::vault::Locked::seal(&self.login, mode, server) {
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
