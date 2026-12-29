use super::*;
use crate::{Command, Config, Controller, Item};
use std::sync::mpsc;

fn frame(ctx: &Context, app: &mut Window, time: f64, events: Vec<Event>) -> FullOutput {
    let input = RawInput {
        screen_rect: Some(Rect::from_min_size(Pos2::ZERO, vec2(556., 606.))),
        time: Some(time),
        events,
        ..Default::default()
    };
    ctx.run(input, |ctx| app.popup(ctx, Colors::new(false)))
}

fn click(pos: Pos2) -> Vec<Event> {
    let button = |pressed| Event::PointerButton {
        pos,
        button: PointerButton::Primary,
        pressed,
        modifiers: Modifiers::NONE,
    };
    vec![Event::PointerMoved(pos), button(true), button(false)]
}

#[test]
fn proxy_selector_fits_minimum_window_in_both_languages_at_scaled_dpi() {
    for english in [false, true] {
        for dpi in [0.8, 1., 1.25, 1.5, 2., 2.8] {
            let ctx = Context::default();
            fonts(&ctx);
            let mut app = Window::new(Config::default(), false);
            app.config.prefs.english = english;
            app.config.select_mode(Mode::Https);
            let mut input = RawInput {
                screen_rect: Some(Rect::from_min_size(Pos2::ZERO, crate::MIN)),
                ..Default::default()
            };
            input
                .viewports
                .get_mut(&ViewportId::ROOT)
                .unwrap()
                .native_pixels_per_point = Some(dpi);
            let frame = ctx.run(input, |ctx| app.view(ctx));
            for (i, label) in ["SOCKS5", "HTTP", "HTTPS"].iter().enumerate() {
                let area = rect(40. + i as f32 * 59., 153., 59., 32.);
                assert!(
                    area.contains_rect(text_rect(&frame, label)),
                    "{label} at {dpi}"
                );
            }
            let tr = translator(english);
            let login = text_rect(&frame, tr("Вход", "Login"));
            let check = text_rect(&frame, tr("Проверить", "Check"));
            assert!(login.right() < check.left() && check.right() < crate::MIN.x);
            assert!(
                text_rect(&frame, "HTTPS").right()
                    < text_rect(&frame, tr("Адрес", "Address")).left()
            );
        }
    }
}

#[test]
fn address_field_splits_pasted_endpoints_and_locks_while_routing() {
    for (paste, host, port) in [
        ("proxy.example.org:1080", "proxy.example.org", "1080"),
        ("[2001:db8::1]:3128", "2001:db8::1", "3128"),
        ("2001:db8::1", "2001:db8::1", "10808"),
        ("http://user:pass@proxy.example.org", "", "10808"),
    ] {
        let ctx = Context::default();
        fonts(&ctx);
        let mut app = Window::new(Config::default(), false);
        app.config.host.clear();
        let render = |app: &mut Window, events| {
            let input = RawInput {
                screen_rect: Some(Rect::from_min_size(Pos2::ZERO, crate::MIN)),
                events,
                ..Default::default()
            };
            let _ = ctx.run(input, |ctx| app.view(ctx));
        };
        render(&mut app, vec![]);
        render(&mut app, click(pos2(238., 169.)));
        render(&mut app, vec![Event::Paste(paste.into())]);
        assert_eq!(app.config.host, host);
        assert_eq!(app.config.port, port);
        assert!(app.save_at.is_some());
        app.state = State::Running;
        render(&mut app, vec![Event::Text("x".into())]);
        assert_eq!(app.config.host, host);
    }
}

fn open(dialog: Dialog) -> (Context, Window, Rect) {
    let ctx = Context::default();
    fonts(&ctx);
    let mut app = Window::new(Config::default(), false);
    app.config.apps.push(Item {
        path: "example.exe".into(),
        enabled: true,
        filter: Default::default(),
    });
    app.dialog = Some(dialog);
    // Let the area finish sizing, centering and fading in.
    for time in [0., 0.3, 0.6] {
        frame(&ctx, &mut app, time, vec![]);
    }
    let rect = ctx.memory(|m| m.area_rect(Id::new("popup")).unwrap());
    (ctx, app, rect)
}

#[test]
fn dialog_hints_and_carets_stay_centered_when_typing() {
    for (dialog, hint) in [
        (Dialog::Add, "Search by name or path…"),
        (Dialog::ByName, "Discord.exe"),
        (Dialog::Filters(0), "IP or subnet, e.g. 192.168.1.0/24"),
        (Dialog::Auth, "Enter username"),
        (Dialog::Auth, "Enter password"),
    ] {
        let (ctx, mut app, _) = open(dialog);
        let output = frame(&ctx, &mut app, 1., vec![]);
        let text = output
            .shapes
            .iter()
            .find_map(|s| match &s.shape {
                Shape::Text(t) if t.galley.text() == hint => {
                    Some(Rect::from_min_size(t.pos, t.galley.size()))
                }
                _ => None,
            })
            .expect("missing hint");
        frame(&ctx, &mut app, 1.1, click(text.center()));
        let typed = frame(&ctx, &mut app, 1.2, vec![Event::Text("a".into())]);
        let field = typed.platform_output.ime.expect("missing text input");
        let center = field.rect.center().y;
        assert!((text.center().y - center).abs() <= 1., "{hint}");
        assert!(
            (field.cursor_rect.center().y - center).abs() <= 1.,
            "{hint}"
        );
    }
}

#[test]
fn all_modals_close_from_the_top_right_and_fade_with_the_backdrop() {
    for dialog in [
        Dialog::Settings,
        Dialog::Add,
        Dialog::ByName,
        Dialog::Details(0),
        Dialog::Filters(0),
        Dialog::Info,
        Dialog::Diagnostics,
        Dialog::Help,
        Dialog::ConfirmHttp,
        Dialog::Auth,
    ] {
        let (ctx, mut app, rect) = open(dialog);
        let close = rect.right_top() + vec2(-36., 36.);
        frame(&ctx, &mut app, 1., click(close));
        assert!(app.dialog.is_none());
        let duration = f64::from(ctx.style().animation_time);
        let fading = frame(&ctx, &mut app, 1. + duration * 0.5, vec![]);
        assert!(fading.shapes.iter().any(|entry| matches!(&entry.shape,
            Shape::Rect(r) if r.rect == ctx.screen_rect() && (1..100).contains(&r.fill.a())
        )));
        assert!(
            fading
                .shapes
                .iter()
                .any(|entry| matches!(&entry.shape, Shape::Text(_)))
        );
        frame(&ctx, &mut app, 1. + duration * 2., vec![]);
        assert!(app.closing_popup.is_none());
    }
}

#[test]
fn escape_and_backdrop_also_start_the_fade() {
    let escape = Event::Key {
        key: Key::Escape,
        physical_key: None,
        pressed: true,
        repeat: false,
        modifiers: Modifiers::NONE,
    };
    for events in [vec![escape], click(pos2(10., 10.))] {
        let (ctx, mut app, _) = open(Dialog::Info);
        frame(&ctx, &mut app, 1., events);
        assert!(app.dialog.is_none());
        assert!(app.closing_popup.is_some());
    }
}

#[test]
fn toggling_the_only_rule_keeps_the_running_session() {
    let (commands, rx) = mpsc::channel();
    let (_tx, events) = mpsc::channel();
    let mut app = Window::new(Config::default(), false);
    app.config.apps = vec![Item {
        path: "example.exe".into(),
        enabled: true,
        filter: AddressFilter {
            bypass_private: true,
            ..Default::default()
        },
    }];
    app.worker = Some(Controller { commands, events });
    app.state = State::Running;
    for enabled in [false, true] {
        let mut next = app.config.apps.clone();
        next[0].enabled = enabled;
        app.update_list(next);
        assert_eq!(app.state, State::Updating);
        assert_eq!(app.config.apps[0].enabled, !enabled);
        let Command::Update(rules) = rx.try_recv().unwrap() else {
            panic!("toggling the only rule stopped routing");
        };
        assert_eq!(rules.len(), usize::from(enabled));
        if enabled {
            assert!(rules[0].filter.bypass_private);
        }
        // Acknowledge in memory without persisting the test profile.
        app.config.apps = app.pending.take().unwrap();
        app.state = State::Running;
        assert_eq!(app.routing_action(), Some(crate::RoutingAction::Stop));
    }
}

#[test]
fn remove_from_bottom_right_never_reuses_the_deleted_index() {
    let (ctx, mut app, rect) = open(Dialog::Details(0));
    // Keep the update in memory and never write the user's settings.
    let (commands, rx) = mpsc::channel();
    let (_tx, events) = mpsc::channel();
    app.worker = Some(Controller { commands, events });
    app.state = State::Running;
    let remove = rect.right_bottom() - vec2(55., 36.);
    frame(&ctx, &mut app, 1., click(remove));
    assert!(matches!(rx.try_recv(), Ok(Command::Stop)));
    app.config.apps = app.pending.take().unwrap();
    assert!(app.config.apps.is_empty());
    assert!(app.dialog.is_none());
    frame(&ctx, &mut app, 1.02, click(remove));
    assert!(app.closing_popup.is_some());
    assert!(rx.try_recv().is_err());
}

fn text_rect(output: &FullOutput, text: &str) -> Rect {
    output
        .shapes
        .iter()
        .find_map(|s| match &s.shape {
            Shape::Text(t) if t.galley.text() == text => {
                Some(Rect::from_min_size(t.pos, t.galley.size()))
            }
            _ => None,
        })
        .unwrap_or_else(|| panic!("missing label {text}"))
}

fn text_center(output: &FullOutput, text: &str) -> Pos2 {
    text_rect(output, text).center()
}

#[test]
fn service_folder_guidance_fits_minimum_settings_window_in_both_languages() {
    let path = std::path::Path::new(r"D:\Программы Windows\easyproxy");
    for english in [false, true] {
        let tr = translator(english);
        let ctx = Context::default();
        fonts(&ctx);
        let mut app = Window::new(Config::default(), false);
        app.config.prefs.english = english;
        app.dialog = Some(Dialog::Settings);
        app.service = Ok(easyproxy::ipc::service::State::Missing);
        let message = crate::lang::install_folder_exists(path, english);
        assert_eq!(message.lines().nth(1), path.to_str());
        assert!(message.contains(tr("Переименуйте", "Rename")));
        assert!(message.contains(tr("«Установить»", "Install")));
        app.dialog_error = Some(message.clone());
        let mut render = |time| {
            ctx.run(
                RawInput {
                    screen_rect: Some(Rect::from_min_size(Pos2::ZERO, crate::MIN)),
                    time: Some(time),
                    ..Default::default()
                },
                |ctx| app.popup(ctx, Colors::new(false)),
            )
        };
        render(0.);
        render(0.3);
        let output = render(0.6);
        let popup = ctx.memory(|m| m.area_rect(Id::new("popup")).unwrap());
        assert!(ctx.screen_rect().contains_rect(popup), "{popup:?}");
        let hint = text_rect(&output, &message);
        assert!(popup.shrink(16.).contains_rect(hint));
        assert!(hint.bottom() < text_rect(&output, tr("Язык", "Language")).top());
    }
}

#[test]
fn service_update_button_only_requests_an_update() {
    use easyproxy::ipc::service::{Action, State as Service};
    let ctx = Context::default();
    fonts(&ctx);
    let mut app = Window::new(Config::default(), false);
    app.service = Ok(Service::UpdateRequired);
    let render = |events| {
        let input = RawInput {
            screen_rect: Some(Rect::from_min_size(Pos2::ZERO, crate::MIN)),
            events,
            ..Default::default()
        };
        let mut selected = None;
        let output = ctx.run(input, |ctx| {
            CentralPanel::default().show(ctx, |ui| {
                ui.set_width(408.);
                selected = app.service_settings(ui, Colors::new(false));
            });
        });
        (output, selected)
    };
    let (output, action) = render(vec![]);
    assert_eq!(action, None);
    for (name, expected) in [("Update", Action::Update), ("Uninstall", Action::Remove)] {
        let (_, action) = render(click(text_center(&output, name)));
        assert_eq!(action, Some(expected));
    }
}

#[test]
fn service_update_keeps_both_actions_visible_and_blocks_changes_while_routing() {
    use easyproxy::ipc::service::State as Service;
    for (english, status, update, uninstall) in [
        (true, "Update required", "Update", "Uninstall"),
        (false, "Нужно обновить", "Обновить", "Удалить"),
    ] {
        let (ctx, mut app, _) = open(Dialog::Settings);
        app.config.prefs.english = english;
        app.service = Ok(Service::UpdateRequired);
        app.config.prefs.startup = true;
        app.config.prefs.start_active = true;
        app.state = State::Running;
        frame(&ctx, &mut app, 1., vec![]);
        let output = frame(&ctx, &mut app, 1.2, vec![]);
        let rect = ctx.memory(|m| m.area_rect(Id::new("popup")).unwrap());
        let button = text_rect(&output, update);
        assert!(rect.contains_rect(button));
        assert!(button.top() > text_rect(&output, status).bottom());
        assert!(button.left() > text_rect(&output, uninstall).right());
        frame(&ctx, &mut app, 1.4, click(button.center()));
        assert!(app.service_job.is_none());
    }
}

#[test]
fn version_fits_between_title_and_settings_at_minimum_width() {
    let ctx = Context::default();
    fonts(&ctx);
    let mut app = Window::new(Config::default(), false);
    let input = RawInput {
        screen_rect: Some(Rect::from_min_size(Pos2::ZERO, crate::MIN)),
        ..Default::default()
    };
    let output = ctx.run(input, |ctx| app.view(ctx));
    let title = text_rect(&output, "easyproxy");
    let version = text_rect(&output, concat!("v", env!("CARGO_PKG_VERSION")));
    assert!(version.left() > title.right());
    assert!(version.right() < crate::MIN.x - 216.);
    assert!(version.height() < title.height());
}

#[test]
fn clicking_the_version_opens_the_github_repository() {
    let ctx = Context::default();
    fonts(&ctx);
    let mut app = Window::new(Config::default(), false);
    let mut render = |events| {
        ctx.run(
            RawInput {
                screen_rect: Some(Rect::from_min_size(Pos2::ZERO, crate::MIN)),
                events,
                ..Default::default()
            },
            |ctx| app.view(ctx),
        )
    };
    let output = render(vec![]);
    let version = text_center(&output, concat!("v", env!("CARGO_PKG_VERSION")));
    let hover = render(vec![Event::PointerMoved(version)]);
    assert_eq!(hover.platform_output.cursor_icon, CursorIcon::PointingHand);
    let clicked = render(click(version));
    assert!(clicked.platform_output.commands.iter().any(|cmd| {
        matches!(cmd, OutputCommand::OpenUrl(url) if url.url == "https://github.com/atomskz/easyproxy")
    }));
}

#[test]
fn filtered_row_opens_its_editor_from_the_funnel() {
    let (ctx, mut app, _) = open(Dialog::Details(0));
    app.dialog = None;
    app.config.apps[0].filter.bypass_private = true;
    let render = |app: &mut Window, time, events| {
        ctx.run(
            RawInput {
                screen_rect: Some(Rect::from_min_size(Pos2::ZERO, crate::MIN)),
                events,
                time: Some(time),
                ..Default::default()
            },
            |ctx| app.view(ctx),
        )
    };
    render(&mut app, 1., vec![]);
    let output = render(&mut app, 1.1, vec![]);
    let badge = output
        .shapes
        .iter()
        .find_map(|s| match &s.shape {
            Shape::Rect(r) if r.rect.size() == vec2(22., 22.) && r.rect.top() > 270. => {
                Some(r.rect.center())
            }
            _ => None,
        })
        .unwrap();
    render(&mut app, 1.2, click(badge));
    assert!(matches!(app.dialog, Some(Dialog::Filters(0))));
}

#[test]
fn address_editor_checks_duplicates_and_removes_entries() {
    let (ctx, mut app, _) = open(Dialog::Filters(0));
    let mut time = 1.;
    let mut send = |events| {
        time += 0.1;
        frame(&ctx, &mut app, time, events);
        time += 0.1;
        frame(&ctx, &mut app, time, vec![])
    };
    let mut output = send(vec![]);
    for input in ["192.0.2.3/24", "192.0.2.0/24"] {
        send(click(text_center(
            &output,
            "IP or subnet, e.g. 192.168.1.0/24",
        )));
        output = send(vec![Event::Paste(input.into())]);
        output = send(click(text_center(&output, "Add")));
    }
    text_center(&output, "This address is already listed.");
    // The duplicate is still in the input. Click the row below it.
    let address = output
        .shapes
        .iter()
        .filter_map(|s| match &s.shape {
            Shape::Text(t) if t.galley.text() == "192.0.2.0/24" => {
                Some(t.pos + t.galley.size() * 0.5)
            }
            _ => None,
        })
        .max_by(|a, b| a.y.total_cmp(&b.y))
        .unwrap();
    let rect = ctx.memory(|m| m.area_rect(Id::new("popup")).unwrap());
    let output = send(click(pos2(rect.right() - 41., address.y)));
    text_center(&output, "No addresses added");
}

#[test]
fn live_filter_editor_validates_pending_changes_before_dispatch() {
    let (ctx, mut app, _) = open(Dialog::Details(0));
    let (commands, rx) = mpsc::channel();
    let (_tx, events) = mpsc::channel();
    app.worker = Some(Controller { commands, events });
    app.state = State::Running;
    let mut time = 1.;
    let mut send = |app: &mut Window, events| {
        time += 0.2;
        frame(&ctx, app, time, events);
        time += 0.2;
        frame(&ctx, app, time, vec![])
    };
    let mut output = send(&mut app, vec![]);
    for label in [
        "Address filters",
        "Only listed",
        "Apply",
        "Bypass private networks",
        "IP or subnet, e.g. 192.168.1.0/24",
    ] {
        let point = text_center(&output, label);
        output = send(&mut app, click(point));
    }
    assert!(matches!(app.dialog, Some(Dialog::Filters(0))));
    assert!(rx.try_recv().is_err());
    let output = send(&mut app, vec![Event::Paste("203.0.113.47/24".into())]);
    send(&mut app, click(text_center(&output, "Apply")));
    assert!(app.dialog.is_none());
    let Command::Update(rules) = rx.try_recv().unwrap() else {
        panic!("expected update")
    };
    assert!(app.config.apps[0].filter.is_default());
    assert_eq!(app.state, State::Updating);
    let filter = &rules[0].filter;
    assert!(filter.bypass_private);
    assert_eq!(filter.mode, FilterMode::Include);
    assert_eq!(filter.addresses[0].to_string(), "203.0.113.0/24");
    assert_eq!(app.pending.as_ref().unwrap()[0].filter, *filter);
}

#[test]
fn dismissing_the_filter_editor_discards_changes() {
    for cancel in [true, false] {
        let (ctx, mut app, _) = open(Dialog::Filters(0));
        let (commands, rx) = mpsc::channel();
        let (_tx, events) = mpsc::channel();
        app.worker = Some(Controller { commands, events });
        app.state = State::Running;
        let output = frame(&ctx, &mut app, 1., vec![]);
        frame(
            &ctx,
            &mut app,
            1.1,
            click(text_center(&output, "Bypass private networks")),
        );
        let output = frame(&ctx, &mut app, 1.2, vec![]);
        let pos = if cancel {
            text_center(&output, "Cancel")
        } else {
            ctx.memory(|m| m.area_rect(Id::new("popup")).unwrap())
                .right_top()
                + vec2(-36., 36.)
        };
        frame(&ctx, &mut app, 1.3, click(pos));
        assert!(!matches!(app.dialog, Some(Dialog::Filters(_))));
        assert!(rx.try_recv().is_err());
        assert!(app.config.apps[0].filter.is_default());
    }
}

#[test]
fn idle_only_does_not_raise_an_error_and_owner_warning_keeps_priority() {
    use easyproxy::divert::diagnostics::Cause;
    for english in [false, true] {
        let tr = translator(english);
        let ctx = Context::default();
        fonts(&ctx);
        let mut app = Window::new(Config::default(), false);
        app.config.prefs.english = english;
        app.config.mode = Mode::Socks5;
        app.state = State::Running;
        app.notice = None;
        let paint = |app: &mut Window| {
            ctx.run(
                RawInput {
                    screen_rect: Some(Rect::from_min_size(Pos2::ZERO, crate::MIN)),
                    ..Default::default()
                },
                |ctx| app.view(ctx),
            )
        };
        app.usage.diagnostics.tcp_errors = 78;
        app.usage.diagnostics.tcp[Cause::Idle] = 78;
        text_rect(
            &paint(&mut app),
            tr(
                "Остальные приложения идут напрямую",
                "Other apps connect directly",
            ),
        );
        app.usage.diagnostics.tcp_errors += 1;
        app.usage.diagnostics.tcp[Cause::OpeningTimeout] += 1;
        text_rect(
            &paint(&mut app),
            tr("Возникли ошибки перенаправления", "Routing errors detected"),
        );
        app.usage.diagnostics.unknown = 10;
        text_rect(
            &paint(&mut app),
            tr(
                "Часть соединений могла пройти напрямую",
                "Some connections may have gone direct",
            ),
        );
    }
}

#[test]
fn details_copy_all_events_and_clear_only_the_log() {
    use crate::LogEvent;
    for (english, size) in [(true, crate::MAX), (false, crate::MIN), (true, crate::MIN)] {
        let tr = translator(english);
        let ctx = Context::default();
        fonts(&ctx);
        let mut app = Window::new(Config::default(), false);
        app.config.prefs.english = english;
        app.dialog = Some(Dialog::Info);
        app.usage.active_tcp = 256;
        app.usage.active_udp = 193;
        app.usage.total = [777, 888];
        app.usage.diagnostics.tcp_errors = 7;
        app.notice = Some(("private.example.org ".repeat(24), true));
        app.journal.clear();
        for _ in 0..50 {
            app.journal.record(LogEvent::CheckPassed);
        }
        app.journal.record(LogEvent::Started);
        let render = |app: &mut Window, time, events| {
            let input = RawInput {
                screen_rect: Some(Rect::from_min_size(Pos2::ZERO, size)),
                time: Some(time),
                events,
                ..Default::default()
            };
            ctx.run(input, |ctx| app.popup(ctx, Colors::new(!english)))
        };
        for time in [0., 0.3, 0.6] {
            render(&mut app, time, vec![]);
        }
        let output = render(&mut app, 1., vec![]);
        let rect = ctx.memory(|m| m.area_rect(Id::new("popup")).unwrap());
        assert!(ctx.screen_rect().contains_rect(rect), "{size:?} {rect:?}");
        assert!(rect.width() <= 449., "{rect:?}");
        let tcp = text_rect(&output, "256");
        let udp = text_rect(&output, "193");
        assert!(tcp.right() < udp.left());
        assert!((tcp.top() - udp.top()).abs() < 1.);
        assert!(
            text_rect(
                &output,
                tr("Активные TCP-соединения", "Active TCP connections")
            )
            .height()
                < 22.
        );
        let last = text_rect(&output, tr("Перенаправление включено", "Routing enabled"));
        assert!(rect.shrink(16.).contains_rect(last), "{last:?} {rect:?}");
        let copy = text_center(&output, tr("Копировать", "Copy"));
        let clear = text_center(&output, tr("Очистить", "Clear"));
        let help = text_rect(&output, tr("Справка", "Help"));
        assert!(copy.x < clear.x && copy.y < help.top());
        let expected = app.journal.copy_text(english);
        assert_eq!(expected.lines().count(), 51);
        assert!(!expected.contains("private.example.org"));
        let copied = render(&mut app, 1.1, click(copy));
        assert!(
            copied
                .platform_output
                .commands
                .iter()
                .any(|cmd| { matches!(cmd, OutputCommand::CopyText(text) if text == &expected) })
        );
        let feedback = render(&mut app, 1.2, vec![]);
        text_rect(&feedback, tr("Скопировано", "Copied"));
        render(&mut app, 1.3, click(clear));
        let empty = render(&mut app, 1.4, vec![]);
        text_rect(&empty, tr("Журнал пуст", "No events yet"));
        assert!(app.journal.entries().is_empty());
        assert_eq!(app.usage.total, [777, 888]);
        assert_eq!(app.usage.diagnostics.errors(), 7);
        assert_eq!((app.usage.active_tcp, app.usage.active_udp), (256, 193));
        let disabled = render(&mut app, 1.5, click(copy));
        assert!(
            !disabled
                .platform_output
                .commands
                .iter()
                .any(|cmd| matches!(cmd, OutputCommand::CopyText(_)))
        );
        render(&mut app, 1.6, click(help.center()));
        assert!(matches!(app.dialog, Some(Dialog::Help)));
        let help_view = render(&mut app, 1.7, vec![]);
        let log = text_center(&help_view, tr("Журнал событий", "Event log"));
        render(&mut app, 1.8, click(log));
        assert!(matches!(app.dialog, Some(Dialog::Info)));
        let log_view = render(&mut app, 1.9, vec![]);
        let details = text_center(&log_view, tr("Статистика", "Statistics"));
        render(&mut app, 2., click(details));
        assert!(matches!(app.dialog, Some(Dialog::Diagnostics)));
        app.usage.sample(
            easyproxy::divert::route::Snapshot {
                apps: vec![easyproxy::divert::route::Traffic {
                    path: "private-name.exe".into(),
                    idle_timeouts: 7,
                    ..Default::default()
                }],
                ..Default::default()
            },
            std::time::Instant::now(),
        );
        app.usage.diagnostics.tcp_errors = 8;
        app.usage.diagnostics.tcp[easyproxy::divert::diagnostics::Cause::OpeningTimeout] = 1;
        app.usage.diagnostics.stale_syn_dropped = 1;
        app.usage.mode = Some(Mode::Socks5);
        app.usage.diagnostics.tcp_attempts = 100;
        app.usage.diagnostics.tcp_connected = 95;
        app.usage.diagnostics.tcp[easyproxy::divert::diagnostics::Cause::Idle] = 7;
        app.elapsed = Duration::from_secs(39_619);
        let report = render(&mut app, 2.1, vec![]);
        text_rect(&report, "private-name.exe");
        let copy = text_rect(&report, tr("Копировать отчёт", "Copy report"));
        assert!(rect.contains_rect(copy));
        assert!(text_rect(&report, tr("О сеансе", "Session details")).right() < copy.left());
        let copied = render(&mut app, 2.2, click(copy.center()));
        let text = copied
            .platform_output
            .commands
            .iter()
            .find_map(|cmd| match cmd {
                OutputCommand::CopyText(text) => Some(text.as_str()),
                _ => None,
            })
            .expect("report must be copyable even with an empty journal");
        assert!(text.contains("11:00:19") && text.contains("SOCKS5"));
        assert!(text.contains(tr("Таймауты простоя TCP\t7", "TCP idle timeouts\t7")));
        assert!(text.contains(tr("Ошибки перенаправления\t1", "Routing errors\t1")));
        assert!(text.contains(tr("Таймаут открытия TCP\t1", "TCP opening timeout\t1")));
        assert!(text.contains(tr("Отброшено устаревших SYN\t1", "Stale SYNs discarded\t1")));
        assert!(text.contains(tr("95,00%", "95.00%")));
        assert!(!text.contains("private-name.exe"));
        assert!(!text.contains("private.example.org"));
        assert!(!text.contains(&app.config.host));
        assert!(app.journal.entries().is_empty());
    }
}
