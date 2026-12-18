use super::lang::{Translate, message, translator};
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

mod apps;
mod details;
mod dialogs;
mod filters;
mod proxy;
mod settings;
#[cfg(test)]
mod tests;
pub(super) use dialogs::ClosingPopup;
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
fn text(ui: &Ui, x: f32, y: f32, t: impl ToString, size: f32, c: Color32, bold: bool) -> Rect {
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
    )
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
        let title = text(ui, 79., 29., "easyproxy", 25., p.text, true);
        let version = text(
            ui,
            title.right() + 8.,
            title.center().y + 4.,
            concat!("v", env!("CARGO_PKG_VERSION")),
            13.,
            p.sub,
            false,
        );
        let link = hit(ui, "repository", version.expand(3.), true).on_hover_text(tr(
            "Открыть репозиторий easyproxy на GitHub",
            "Open the easyproxy repository on GitHub",
        ));
        if link.hovered() {
            line(ui, version.left_bottom(), version.right_bottom(), p.sub, 1.);
        }
        if link.clicked() {
            ui.ctx()
                .open_url(OpenUrl::new_tab(env!("CARGO_PKG_REPOSITORY")));
        }
        let status = self.tray_status(self.config.prefs.english);
        let color = match self.state {
            State::Idle => p.gray,
            State::Running if !status.all_off => GREEN,
            _ => p.warn,
        };
        lamp(ui, 85., 55., color);
        text(ui, 96., 54., status.label(), 13., p.sub, false);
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
            if idle && self.config.mode.tcp_only() {
                self.dialog = Some(Dialog::ConfirmHttp);
            } else if idle {
                self.start(false);
            } else {
                self.stop();
            }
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
        } else if self.state == State::Running && self.usage.diagnostics.unknown > 0 {
            (
                tr(
                    "Часть соединений могла пройти напрямую",
                    "Some connections may have gone direct",
                ),
                p.warn,
            )
        } else if self.usage.diagnostics.routing_errors() > 0 {
            (
                tr("Возникли ошибки перенаправления", "Routing errors detected"),
                p.warn,
            )
        } else if self.config.mode == Mode::Https {
            (
                tr(
                    "HTTPS · UDP через прокси блокируется",
                    "HTTPS · Proxied UDP is blocked",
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

fn text_input(value: &mut String) -> TextEdit<'_> {
    TextEdit::singleline(value)
        .vertical_align(Align::Center)
        .margin(Margin::symmetric(10, 2))
}
