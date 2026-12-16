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
fn address_field_splits_pasted_endpoints_and_locks_while_routing() {
    for (paste, host, port) in [
        ("proxy.example.org:1080", "proxy.example.org", "1080"),
        ("[2001:db8::1]:3128", "2001:db8::1", "3128"),
        ("2001:db8::1", "2001:db8::1", "10808"),
        ("http://user:pass@proxy.example.org", "", "10808"),
    ] {
        let ctx = Context::default();
        fonts(&ctx);
        let mut app = Window::new(Config::default(), None, false);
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
    let mut app = Window::new(Config::default(), None, false);
    app.config.apps.push(Item {
        path: "example.exe".into(),
        enabled: true,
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
        Dialog::Info,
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
    app.config = app.pending.take().unwrap();
    assert!(app.config.apps.is_empty());
    assert!(app.dialog.is_none());
    frame(&ctx, &mut app, 1.02, click(remove));
    assert!(app.closing_popup.is_some());
    assert!(rx.try_recv().is_err());
}
