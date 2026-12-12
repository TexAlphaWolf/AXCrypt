//! AXCrypt GUI (egui/eframe), built entirely on `axcrypt_core`.
//!
//! Dark theme (black/greys) with orange accents, cards with a shadow, a
//! built-in password generator and a strength meter. Long operations run on
//! a background thread so the interface stays responsive. Text comes from
//! `axcrypt_i18n`; the language follows the system unless it is set in the
//! Settings tab.

#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod settings;

use std::fs;
use std::path::PathBuf;
use std::sync::mpsc::{channel, Receiver};
use std::thread;

use axcrypt_core as ax;
use axcrypt_i18n::{self as i18n, t, tf, Lang, Msg};
use eframe::egui::{self, Color32, CornerRadius, Stroke};
use walkdir::WalkDir;

use settings::{LangPref, Settings};

// ---- palette ----
const BG: Color32 = Color32::from_rgb(14, 14, 15);
const PANEL: Color32 = Color32::from_rgb(26, 26, 28);
const CARD: Color32 = Color32::from_rgb(23, 23, 26);
const WIDGET: Color32 = Color32::from_rgb(38, 38, 42);
const WIDGET_HOVER: Color32 = Color32::from_rgb(52, 52, 58);
const FIELD_BG: Color32 = Color32::from_rgb(12, 12, 13);
const TEXT: Color32 = Color32::from_rgb(222, 222, 226);
const TEXT_DIM: Color32 = Color32::from_rgb(150, 150, 156);
const ORANGE: Color32 = Color32::from_rgb(255, 138, 24);
const ORANGE_DIM: Color32 = Color32::from_rgb(200, 94, 16);
const BORDER: Color32 = Color32::from_rgb(58, 58, 64);
const RED: Color32 = Color32::from_rgb(230, 90, 80);
const AMBER: Color32 = Color32::from_rgb(230, 170, 60);
const GREEN: Color32 = Color32::from_rgb(120, 200, 120);

const LABEL_W: f32 = 150.0;
const FIELD_W: f32 = 320.0;

fn main() -> eframe::Result<()> {
    let settings = Settings::load();
    i18n::set_lang(settings.lang.resolve());
    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_inner_size([820.0, 640.0])
            .with_min_inner_size([640.0, 500.0]),
        ..Default::default()
    };
    eframe::run_native(
        "AXCrypt",
        options,
        Box::new(|cc| {
            apply_theme(&cc.egui_ctx);
            Ok(Box::new(App::new(settings)))
        }),
    )
}

fn apply_theme(ctx: &egui::Context) {
    use egui::{FontFamily::Proportional, FontId, TextStyle};
    let mut style = (*ctx.global_style()).clone();
    let mut v = egui::Visuals::dark();

    v.override_text_color = Some(TEXT);
    v.panel_fill = BG;
    v.window_fill = PANEL;
    v.extreme_bg_color = FIELD_BG;
    v.faint_bg_color = CARD;
    v.hyperlink_color = ORANGE;
    v.selection.bg_fill = ORANGE_DIM;
    v.selection.stroke = Stroke::new(1.0_f32, ORANGE);

    let rnd = CornerRadius::same(6);
    for w in [
        &mut v.widgets.noninteractive,
        &mut v.widgets.inactive,
        &mut v.widgets.hovered,
        &mut v.widgets.active,
        &mut v.widgets.open,
    ] {
        w.corner_radius = rnd;
    }
    v.widgets.noninteractive.bg_fill = PANEL;
    v.widgets.noninteractive.bg_stroke = Stroke::new(1.0_f32, BORDER);
    v.widgets.noninteractive.fg_stroke = Stroke::new(1.0_f32, TEXT);
    v.widgets.inactive.bg_fill = WIDGET;
    v.widgets.inactive.weak_bg_fill = WIDGET;
    v.widgets.inactive.bg_stroke = Stroke::new(1.0_f32, BORDER);
    v.widgets.inactive.fg_stroke = Stroke::new(1.0_f32, TEXT);
    v.widgets.hovered.bg_fill = WIDGET_HOVER;
    v.widgets.hovered.weak_bg_fill = WIDGET_HOVER;
    v.widgets.hovered.bg_stroke = Stroke::new(1.5_f32, ORANGE);
    v.widgets.hovered.fg_stroke = Stroke::new(1.0_f32, Color32::WHITE);
    v.widgets.active.bg_fill = ORANGE_DIM;
    v.widgets.active.weak_bg_fill = ORANGE_DIM;
    v.widgets.active.bg_stroke = Stroke::new(1.5_f32, ORANGE);
    v.widgets.active.fg_stroke = Stroke::new(1.0_f32, Color32::from_rgb(20, 20, 20));
    v.widgets.open.bg_fill = WIDGET;
    v.widgets.open.bg_stroke = Stroke::new(1.0_f32, ORANGE);

    v.window_corner_radius = CornerRadius::same(8);
    v.window_stroke = Stroke::new(1.0_f32, BORDER);

    style.visuals = v;
    style.spacing.item_spacing = egui::vec2(8.0, 8.0);
    style.spacing.button_padding = egui::vec2(12.0, 7.0);
    style.spacing.interact_size.y = 28.0;
    style.text_styles = [
        (TextStyle::Heading, FontId::new(18.0, Proportional)),
        (TextStyle::Body, FontId::new(14.0, Proportional)),
        (TextStyle::Button, FontId::new(14.0, Proportional)),
        (
            TextStyle::Monospace,
            FontId::new(13.5, egui::FontFamily::Monospace),
        ),
        (TextStyle::Small, FontId::new(11.0, Proportional)),
    ]
    .into();
    ctx.set_global_style(style);
}

#[derive(PartialEq, Eq, Clone, Copy)]
enum Tab {
    Pack,
    Unpack,
    Keys,
    Recovery,
    Settings,
}

enum TaskMsg {
    Done(Result<String, String>),
}

/// Password generator state (kept separate to avoid borrow conflicts).
struct GenState {
    open: bool,
    len: usize,
    lower: bool,
    upper: bool,
    digits: bool,
    symbols: bool,
    value: String,
    reveal: bool,
}

impl Default for GenState {
    fn default() -> Self {
        GenState {
            open: false,
            len: 20,
            lower: true,
            upper: true,
            digits: true,
            symbols: true,
            value: String::new(),
            reveal: false,
        }
    }
}

struct App {
    tab: Tab,

    pack_input: String,
    pack_output: String,
    pack_identity: String,
    pack_keyfile: String,
    pack_pw: String,
    pack_pw2: String,
    pack_reveal: bool,
    pack_level: i32,
    pack_make_rec: bool,
    pack_redundancy: u32,
    gen: GenState,

    un_archive: String,
    un_outdir: String,
    un_keyfile: String,
    un_trust: String,
    un_pw: String,

    kg_out: String,
    mk_out: String,
    cp_archive: String,
    cp_keyfile: String,
    cp_oldpw: String,
    cp_newpw: String,
    cp_newpw2: String,
    ak_archive: String,
    ak_keyfile: String,
    ak_existpw: String,
    ak_newpw: String,
    rk_archive: String,
    rk_keyfile: String,
    rk_authpw: String,
    rk_targetpw: String,

    pr_archive: String,
    pr_redundancy: u32,
    rp_archive: String,
    rp_rec: String,
    rp_out: String,

    busy: bool,
    status: String,
    status_ok: bool,
    rx: Option<Receiver<TaskMsg>>,

    settings: Settings,
}

impl App {
    fn new(settings: Settings) -> Self {
        App {
            tab: Tab::Pack,
            pack_input: String::new(),
            pack_output: String::new(),
            pack_identity: String::new(),
            pack_keyfile: String::new(),
            pack_pw: String::new(),
            pack_pw2: String::new(),
            pack_reveal: false,
            pack_level: 9,
            pack_make_rec: false,
            pack_redundancy: 10,
            gen: GenState::default(),
            un_archive: String::new(),
            un_outdir: String::new(),
            un_keyfile: String::new(),
            un_trust: String::new(),
            un_pw: String::new(),
            kg_out: String::new(),
            mk_out: String::new(),
            cp_archive: String::new(),
            cp_keyfile: String::new(),
            cp_oldpw: String::new(),
            cp_newpw: String::new(),
            cp_newpw2: String::new(),
            ak_archive: String::new(),
            ak_keyfile: String::new(),
            ak_existpw: String::new(),
            ak_newpw: String::new(),
            rk_archive: String::new(),
            rk_keyfile: String::new(),
            rk_authpw: String::new(),
            rk_targetpw: String::new(),
            pr_archive: String::new(),
            pr_redundancy: 10,
            rp_archive: String::new(),
            rp_rec: String::new(),
            rp_out: String::new(),
            busy: false,
            status: t(Msg::StatusReady).into(),
            status_ok: true,
            rx: None,
            settings,
        }
    }
}

// ---- core helpers ----

fn load_secret(keyfile: &str, pw: &str) -> Result<ax::Secret, String> {
    let kf = if keyfile.trim().is_empty() {
        None
    } else {
        Some(fs::read(keyfile).map_err(|e| tf(Msg::ErrKeyfile, &[&e]))?)
    };
    Ok(ax::Secret::new(pw.as_bytes().to_vec(), kf))
}

fn load_trust(path: &str) -> Result<Option<[u8; 32]>, String> {
    if path.trim().is_empty() {
        Ok(None)
    } else {
        ax::identity::load_public(path)
            .map(Some)
            .map_err(|e| i18n::error_text(&e))
    }
}

fn collect_files(input: &str) -> Result<Vec<ax::InputFile>, String> {
    let base = PathBuf::from(input);
    if base.is_file() {
        let name = base.file_name().unwrap().to_string_lossy().to_string();
        return Ok(vec![ax::InputFile {
            rel_path: name,
            abs_path: base,
            mode: 0,
        }]);
    }
    if !base.is_dir() {
        return Err(t(Msg::InvalidInput).into());
    }
    let mut out = Vec::new();
    for e in WalkDir::new(&base).into_iter().filter_map(|e| e.ok()) {
        if e.file_type().is_file() {
            let rel = e.path().strip_prefix(&base).unwrap_or(e.path());
            out.push(ax::InputFile {
                rel_path: rel.to_string_lossy().replace('\\', "/"),
                abs_path: e.path().to_path_buf(),
                mode: 0,
            });
        }
    }
    if out.is_empty() {
        return Err(t(Msg::NoFiles).into());
    }
    Ok(out)
}

impl App {
    fn run_task<F>(&mut self, f: F)
    where
        F: FnOnce() -> Result<String, String> + Send + 'static,
    {
        let (tx, rx) = channel();
        self.rx = Some(rx);
        self.busy = true;
        self.status = t(Msg::StatusWorking).into();
        thread::spawn(move || {
            let _ = tx.send(TaskMsg::Done(f()));
        });
    }

    fn poll(&mut self) {
        if let Some(rx) = &self.rx {
            if let Ok(TaskMsg::Done(res)) = rx.try_recv() {
                match res {
                    Ok(msg) => {
                        self.status = msg;
                        self.status_ok = true;
                    }
                    Err(e) => {
                        self.status = tf(Msg::ErrorPrefix, &[&e]);
                        self.status_ok = false;
                    }
                }
                self.busy = false;
                self.rx = None;
            }
        }
    }
}

// ---- widget helpers ----

#[derive(Clone, Copy)]
enum Pick {
    File,
    Folder,
    Save,
    /// A single file or a whole folder (two buttons).
    Input,
}

fn label(ui: &mut egui::Ui, text: &str) {
    ui.add_sized(
        [LABEL_W, 22.0],
        egui::Label::new(egui::RichText::new(text).color(TEXT_DIM)),
    );
}

fn path_row(ui: &mut egui::Ui, text: &str, value: &mut String, pick: Pick) {
    ui.horizontal(|ui| {
        label(ui, text);
        // With two buttons the field is shorter, so the row keeps its width.
        let width = if matches!(pick, Pick::Input) {
            FIELD_W - 64.0
        } else {
            FIELD_W
        };
        ui.add(egui::TextEdit::singleline(value).desired_width(width));
        let chosen = match pick {
            Pick::Input => {
                let mut c = None;
                if ui.button(t(Msg::BtnFile)).clicked() {
                    c = rfd::FileDialog::new().pick_file();
                }
                if ui.button(t(Msg::BtnFolder)).clicked() {
                    c = rfd::FileDialog::new().pick_folder();
                }
                c
            }
            Pick::File | Pick::Folder | Pick::Save => {
                if ui.button(t(Msg::BtnBrowse)).clicked() {
                    match pick {
                        Pick::File => rfd::FileDialog::new().pick_file(),
                        Pick::Folder => rfd::FileDialog::new().pick_folder(),
                        _ => rfd::FileDialog::new().save_file(),
                    }
                } else {
                    None
                }
            }
        };
        if let Some(p) = chosen {
            *value = p.display().to_string();
        }
    });
}

fn pw_row(ui: &mut egui::Ui, text: &str, value: &mut String) {
    ui.horizontal(|ui| {
        label(ui, text);
        ui.add(
            egui::TextEdit::singleline(value)
                .password(true)
                .desired_width(FIELD_W),
        );
    });
}

/// Password field with a show/hide button.
fn pw_row_reveal(ui: &mut egui::Ui, text: &str, value: &mut String, reveal: &mut bool) {
    ui.horizontal(|ui| {
        label(ui, text);
        ui.add(
            egui::TextEdit::singleline(value)
                .password(!*reveal)
                .desired_width(FIELD_W),
        );
        if ui
            .button(t(if *reveal { Msg::BtnHide } else { Msg::BtnShow }))
            .clicked()
        {
            *reveal = !*reveal;
        }
    });
}

/// Strength bar under a password field.
fn strength_bar(ui: &mut egui::Ui, pw: &str) {
    let bits = ax::estimate_entropy(pw);
    let (lbl, color) = if bits < 1.0 {
        ("—", TEXT_DIM)
    } else if bits < 50.0 {
        (t(Msg::StrengthWeak), RED)
    } else if bits < 80.0 {
        (t(Msg::StrengthFair), AMBER)
    } else if bits < 120.0 {
        (t(Msg::StrengthStrong), GREEN)
    } else {
        (t(Msg::StrengthExcellent), GREEN)
    };
    ui.horizontal(|ui| {
        ui.add_space(LABEL_W);
        let (rect, _) = ui.allocate_exact_size(egui::vec2(FIELD_W, 8.0), egui::Sense::hover());
        let p = ui.painter();
        p.rect_filled(rect, CornerRadius::same(4), WIDGET);
        let frac = (bits / 128.0).clamp(0.0, 1.0) as f32;
        if frac > 0.0 {
            let filled =
                egui::Rect::from_min_size(rect.min, egui::vec2(rect.width() * frac, rect.height()));
            p.rect_filled(filled, CornerRadius::same(4), color);
        }
        ui.label(
            egui::RichText::new(format!("{lbl} · {:.0} bit", bits))
                .small()
                .color(color),
        );
    });
}

/// Password generator. Returns `Some(pw)` when the user presses "Use".
fn password_generator(ui: &mut egui::Ui, g: &mut GenState) -> Option<String> {
    let mut chosen = None;
    ui.horizontal(|ui| {
        ui.add_space(LABEL_W);
        let resp =
            ui.button(egui::RichText::new(format!("     {}", t(Msg::GenTitle))).color(ORANGE));
        {
            // Hand-drawn arrow: does not depend on the fonts
            let r = resp.rect;
            let c = egui::pos2(r.left() + 13.0, r.center().y);
            let s = 4.0;
            let pts = if g.open {
                vec![
                    egui::pos2(c.x - s, c.y - s * 0.5),
                    egui::pos2(c.x + s, c.y - s * 0.5),
                    egui::pos2(c.x, c.y + s * 0.6),
                ]
            } else {
                vec![
                    egui::pos2(c.x - s * 0.5, c.y - s),
                    egui::pos2(c.x - s * 0.5, c.y + s),
                    egui::pos2(c.x + s * 0.6, c.y),
                ]
            };
            ui.painter()
                .add(egui::Shape::convex_polygon(pts, ORANGE, egui::Stroke::NONE));
        }
        if resp.clicked() {
            g.open = !g.open;
        }
    });
    if !g.open {
        return None;
    }
    ui.horizontal(|ui| {
        ui.add_space(LABEL_W);
        ui.vertical(|ui| {
            egui::Frame::NONE
                .fill(FIELD_BG)
                .stroke(Stroke::new(1.0_f32, BORDER))
                .corner_radius(CornerRadius::same(6))
                .inner_margin(egui::Margin::same(10))
                .outer_margin(egui::Margin {
                    bottom: 4,
                    ..Default::default()
                })
                .show(ui, |ui| {
                    ui.horizontal(|ui| {
                        ui.label(egui::RichText::new(t(Msg::GenLength)).color(TEXT_DIM));
                        ui.add(egui::Slider::new(&mut g.len, 8..=64));
                    });
                    ui.horizontal(|ui| {
                        ui.checkbox(&mut g.lower, "a-z");
                        ui.checkbox(&mut g.upper, "A-Z");
                        ui.checkbox(&mut g.digits, "0-9");
                        ui.checkbox(&mut g.symbols, "!@#");
                    });
                    ui.add_space(4.0);
                    ui.horizontal(|ui| {
                        if ui.button(t(Msg::GenGenerate)).clicked() {
                            let opts = ax::PwOptions {
                                length: g.len,
                                lower: g.lower,
                                upper: g.upper,
                                digits: g.digits,
                                symbols: g.symbols,
                            };
                            g.value = ax::generate_password(&opts);
                            g.reveal = true;
                        }
                        if !g.value.is_empty() {
                            if ui
                                .button(t(if g.reveal { Msg::BtnHide } else { Msg::BtnShow }))
                                .clicked()
                            {
                                g.reveal = !g.reveal;
                            }
                            if ui.button(t(Msg::GenCopy)).clicked() {
                                ui.ctx().copy_text(g.value.clone());
                            }
                            if ui.button(t(Msg::GenUse)).clicked() {
                                chosen = Some(g.value.clone());
                            }
                        }
                    });
                    if !g.value.is_empty() {
                        let shown = if g.reveal {
                            g.value.clone()
                        } else {
                            "•".repeat(g.value.chars().count())
                        };
                        ui.add_space(2.0);
                        ui.label(egui::RichText::new(shown).monospace().color(TEXT));
                        let bits = ax::estimate_entropy(&g.value);
                        let color = if bits < 80.0 { AMBER } else { GREEN };
                        ui.label(
                            egui::RichText::new(tf(Msg::GenStrength, &[&format!("{bits:.0}")]))
                                .small()
                                .color(color),
                        );
                    }
                });
        });
    });
    chosen
}

/// Card with a shadow, an orange border and an underlined title.
fn card(ui: &mut egui::Ui, title: &str, body: impl FnOnce(&mut egui::Ui)) {
    egui::Frame::NONE
        .fill(CARD)
        .stroke(Stroke::new(1.0_f32, ORANGE))
        .corner_radius(CornerRadius::same(8))
        .shadow(egui::epaint::Shadow {
            offset: [0, 3],
            blur: 10,
            spread: 0,
            color: Color32::from_black_alpha(90),
        })
        .inner_margin(egui::Margin::same(16))
        .outer_margin(egui::Margin {
            bottom: 12,
            ..Default::default()
        })
        .show(ui, |ui| {
            ui.label(egui::RichText::new(title).size(16.0).strong().color(ORANGE));
            let (rect, _) = ui.allocate_exact_size(egui::vec2(44.0, 3.0), egui::Sense::hover());
            ui.painter()
                .rect_filled(rect, CornerRadius::same(2), ORANGE);
            ui.add_space(10.0);
            body(ui);
        });
}

fn action(ui: &mut egui::Ui, text: &str) -> bool {
    let btn = egui::Button::new(
        egui::RichText::new(text)
            .strong()
            .color(Color32::from_rgb(20, 20, 20)),
    )
    .fill(ORANGE)
    .corner_radius(CornerRadius::same(6));
    ui.add_sized([ui.available_width().min(220.0), 32.0], btn)
        .clicked()
}

impl eframe::App for App {
    fn ui(&mut self, ui: &mut egui::Ui, _frame: &mut eframe::Frame) {
        self.poll();
        if self.busy {
            ui.ctx().request_repaint();
        }

        egui::Panel::left("side")
            .resizable(false)
            .exact_size(176.0)
            .frame(
                egui::Frame::NONE
                    .fill(PANEL)
                    .inner_margin(egui::Margin::same(16)),
            )
            .show(ui, |ui| {
                ui.add_space(4.0);
                ui.label(
                    egui::RichText::new("AXCrypt")
                        .size(24.0)
                        .strong()
                        .color(ORANGE),
                );
                ui.label(
                    egui::RichText::new(t(Msg::AppTagline))
                        .size(11.0)
                        .color(TEXT_DIM),
                );
                ui.add_space(20.0);
                self.tab_button(ui, Tab::Pack, t(Msg::TabPack));
                self.tab_button(ui, Tab::Unpack, t(Msg::TabUnpack));
                self.tab_button(ui, Tab::Keys, t(Msg::TabKeys));
                self.tab_button(ui, Tab::Recovery, t(Msg::TabRecovery));
                self.tab_button(ui, Tab::Settings, t(Msg::TabSettings));
            });

        egui::Panel::bottom("status")
            .frame(
                egui::Frame::NONE
                    .fill(PANEL)
                    .inner_margin(egui::Margin::symmetric(16, 9)),
            )
            .show(ui, |ui| {
                ui.horizontal(|ui| {
                    if self.busy {
                        ui.spinner();
                    }
                    let (dot, _) =
                        ui.allocate_exact_size(egui::vec2(10.0, 10.0), egui::Sense::hover());
                    ui.painter().circle_filled(
                        dot.center(),
                        4.5,
                        if self.status_ok { GREEN } else { RED },
                    );
                    ui.label(&self.status);
                });
            });

        egui::CentralPanel::default()
            .frame(
                egui::Frame::NONE
                    .fill(BG)
                    .inner_margin(egui::Margin::same(18)),
            )
            .show(ui, |ui| {
                egui::ScrollArea::vertical().show(ui, |ui| {
                    ui.add_enabled_ui(!self.busy, |ui| match self.tab {
                        Tab::Pack => self.ui_pack(ui),
                        Tab::Unpack => self.ui_unpack(ui),
                        Tab::Keys => self.ui_keys(ui),
                        Tab::Recovery => self.ui_recovery(ui),
                        Tab::Settings => self.ui_settings(ui),
                    });
                });
            });
    }
}

impl App {
    fn tab_button(&mut self, ui: &mut egui::Ui, tab: Tab, text: &str) {
        let selected = self.tab == tab;
        let rich = if selected {
            egui::RichText::new(text).strong().color(ORANGE)
        } else {
            egui::RichText::new(text).color(TEXT)
        };
        let btn = egui::Button::new(rich)
            .fill(if selected { CARD } else { PANEL })
            .stroke(if selected {
                Stroke::new(1.0_f32, ORANGE)
            } else {
                Stroke::NONE
            })
            .corner_radius(CornerRadius::same(6));
        if ui.add_sized([ui.available_width(), 34.0], btn).clicked() {
            self.tab = tab;
        }
        ui.add_space(5.0);
    }

    fn ui_pack(&mut self, ui: &mut egui::Ui) {
        card(ui, t(Msg::CardPack), |ui| {
            path_row(ui, t(Msg::FldInput), &mut self.pack_input, Pick::Input);
            path_row(ui, t(Msg::FldArchive), &mut self.pack_output, Pick::Save);
            path_row(ui, t(Msg::FldIdentity), &mut self.pack_identity, Pick::File);
            path_row(
                ui,
                t(Msg::FldKeyfileUsb),
                &mut self.pack_keyfile,
                Pick::File,
            );
            pw_row_reveal(
                ui,
                t(Msg::FldPassword),
                &mut self.pack_pw,
                &mut self.pack_reveal,
            );
            strength_bar(ui, &self.pack_pw);
            pw_row(ui, t(Msg::FldConfirmPassword), &mut self.pack_pw2);
            if let Some(pw) = password_generator(ui, &mut self.gen) {
                self.pack_pw = pw.clone();
                self.pack_pw2 = pw;
                self.pack_reveal = false;
            }
            ui.add_space(4.0);
            ui.horizontal(|ui| {
                label(ui, t(Msg::FldCompression));
                ui.add(egui::Slider::new(&mut self.pack_level, 1..=22).text("zstd"));
            });
            ui.horizontal(|ui| {
                ui.add_space(LABEL_W);
                ui.checkbox(&mut self.pack_make_rec, t(Msg::ChkMakeRec));
                if self.pack_make_rec {
                    ui.add(egui::Slider::new(&mut self.pack_redundancy, 1..=50).suffix("%"));
                }
            });
            ui.add_space(8.0);
            if action(ui, t(Msg::CardPack)) {
                let (input, output, identity, keyfile, pw, pw2) = (
                    self.pack_input.clone(),
                    self.pack_output.clone(),
                    self.pack_identity.clone(),
                    self.pack_keyfile.clone(),
                    self.pack_pw.clone(),
                    self.pack_pw2.clone(),
                );
                let (level, make_rec, redundancy) =
                    (self.pack_level, self.pack_make_rec, self.pack_redundancy);
                self.run_task(move || {
                    if pw != pw2 {
                        return Err(t(Msg::PasswordsMismatch).into());
                    }
                    let sk =
                        ax::identity::load_identity(&identity).map_err(|e| i18n::error_text(&e))?;
                    let secret = load_secret(&keyfile, &pw)?;
                    let files = collect_files(&input)?;
                    let outp = PathBuf::from(&output);
                    let stats = ax::pack_to_file(
                        &files,
                        &outp,
                        &secret,
                        &sk,
                        level,
                        &ax::ArgonParams::strong(),
                    )
                    .map_err(|e| i18n::error_text(&e))?;
                    let mut msg = tf(
                        Msg::MsgArchiveCreated,
                        &[
                            &files.len(),
                            &stats.chunk_count,
                            &stats.orig_size,
                            &stats.archive_size,
                        ],
                    );
                    if make_rec {
                        let rec = PathBuf::from(format!("{output}.rec"));
                        let rs = ax::protect(&outp, &rec, redundancy)
                            .map_err(|e| i18n::error_text(&e))?;
                        msg.push_str(&tf(Msg::MsgRecoveryParity, &[&rs.parity_count]));
                    }
                    Ok(msg)
                });
            }
        });
    }

    fn ui_unpack(&mut self, ui: &mut egui::Ui) {
        card(ui, t(Msg::CardUnpack), |ui| {
            path_row(ui, t(Msg::FldArchive), &mut self.un_archive, Pick::File);
            path_row(
                ui,
                t(Msg::FldDestination),
                &mut self.un_outdir,
                Pick::Folder,
            );
            path_row(ui, t(Msg::FldKeyfileUsb), &mut self.un_keyfile, Pick::File);
            path_row(ui, t(Msg::FldTrusted), &mut self.un_trust, Pick::File);
            pw_row(ui, t(Msg::FldPassword), &mut self.un_pw);
            ui.add_space(8.0);
            if action(ui, t(Msg::BtnExtract)) {
                let (archive, outdir, keyfile, trust, pw) = (
                    self.un_archive.clone(),
                    self.un_outdir.clone(),
                    self.un_keyfile.clone(),
                    self.un_trust.clone(),
                    self.un_pw.clone(),
                );
                self.run_task(move || {
                    let secret = load_secret(&keyfile, &pw)?;
                    let trusted = load_trust(&trust)?;
                    fs::create_dir_all(&outdir).map_err(|e| tf(Msg::ErrIo, &[&e]))?;
                    let w = ax::unpack_file(
                        &PathBuf::from(&archive),
                        &secret,
                        trusted.as_ref(),
                        &PathBuf::from(&outdir),
                    )
                    .map_err(|e| i18n::error_text(&e))?;
                    Ok(tf(Msg::Extracted, &[&w.len(), &outdir]))
                });
            }
        });
    }

    fn ui_keys(&mut self, ui: &mut egui::Ui) {
        card(ui, t(Msg::CardKeygen), |ui| {
            path_row(ui, t(Msg::FldIdentityFile), &mut self.kg_out, Pick::Save);
            ui.add_space(8.0);
            if action(ui, t(Msg::BtnKeygen)) {
                let out = self.kg_out.clone();
                self.run_task(move || {
                    let sk = ax::identity::generate();
                    ax::identity::save_identity(&out, &sk).map_err(|e| i18n::error_text(&e))?;
                    let pubp = format!("{out}.pub");
                    ax::identity::save_public(PathBuf::from(&pubp), &sk.verifying_key())
                        .map_err(|e| i18n::error_text(&e))?;
                    Ok(tf(Msg::MsgIdentityCreated, &[&out, &pubp]))
                });
            }
        });

        card(ui, t(Msg::CardMakeKeyfile), |ui| {
            path_row(ui, t(Msg::FldKeyfileFile), &mut self.mk_out, Pick::Save);
            ui.add_space(8.0);
            if action(ui, t(Msg::BtnMakeKeyfile)) {
                let out = self.mk_out.clone();
                self.run_task(move || {
                    fs::write(&out, ax::make_keyfile(32)).map_err(|e| tf(Msg::ErrIo, &[&e]))?;
                    Ok(tf(Msg::KeyfileCreated, &[&32, &out]))
                });
            }
        });

        card(ui, t(Msg::CardChangepw), |ui| {
            path_row(ui, t(Msg::FldArchive), &mut self.cp_archive, Pick::File);
            path_row(ui, t(Msg::FldKeyfile), &mut self.cp_keyfile, Pick::File);
            pw_row(ui, t(Msg::CurrentPassword), &mut self.cp_oldpw);
            pw_row(ui, t(Msg::NewPassword), &mut self.cp_newpw);
            strength_bar(ui, &self.cp_newpw);
            pw_row(ui, t(Msg::FldConfirmNew), &mut self.cp_newpw2);
            if let Some(pw) = password_generator(ui, &mut self.gen) {
                self.cp_newpw = pw.clone();
                self.cp_newpw2 = pw;
            }
            ui.add_space(8.0);
            if action(ui, t(Msg::CardChangepw)) {
                let (archive, keyfile, oldpw, newpw, newpw2) = (
                    self.cp_archive.clone(),
                    self.cp_keyfile.clone(),
                    self.cp_oldpw.clone(),
                    self.cp_newpw.clone(),
                    self.cp_newpw2.clone(),
                );
                self.run_task(move || {
                    if newpw != newpw2 {
                        return Err(t(Msg::NewPasswordsMismatch).into());
                    }
                    let old = load_secret(&keyfile, &oldpw)?;
                    let new = load_secret(&keyfile, &newpw)?;
                    ax::changepw(
                        &PathBuf::from(&archive),
                        &old,
                        &new,
                        &ax::ArgonParams::strong(),
                    )
                    .map_err(|e| i18n::error_text(&e))?;
                    Ok(t(Msg::PasswordUpdated).into())
                });
            }
        });

        card(ui, t(Msg::CardAddkey), |ui| {
            path_row(ui, t(Msg::FldArchive), &mut self.ak_archive, Pick::File);
            path_row(ui, t(Msg::FldKeyfile), &mut self.ak_keyfile, Pick::File);
            pw_row(ui, t(Msg::FldValidPassword), &mut self.ak_existpw);
            pw_row(ui, t(Msg::NewPassword), &mut self.ak_newpw);
            strength_bar(ui, &self.ak_newpw);
            ui.add_space(8.0);
            if action(ui, t(Msg::CardAddkey)) {
                let (archive, keyfile, existpw, newpw) = (
                    self.ak_archive.clone(),
                    self.ak_keyfile.clone(),
                    self.ak_existpw.clone(),
                    self.ak_newpw.clone(),
                );
                self.run_task(move || {
                    let existing = load_secret(&keyfile, &existpw)?;
                    let newsec = load_secret(&keyfile, &newpw)?;
                    ax::addkey(
                        &PathBuf::from(&archive),
                        &existing,
                        &newsec,
                        &ax::ArgonParams::strong(),
                    )
                    .map_err(|e| i18n::error_text(&e))?;
                    Ok(t(Msg::KeyAdded).into())
                });
            }
        });

        card(ui, t(Msg::CardRmkey), |ui| {
            path_row(ui, t(Msg::FldArchive), &mut self.rk_archive, Pick::File);
            path_row(ui, t(Msg::FldKeyfile), &mut self.rk_keyfile, Pick::File);
            pw_row(ui, t(Msg::AuthPassword), &mut self.rk_authpw);
            pw_row(ui, t(Msg::FldRemovePassword), &mut self.rk_targetpw);
            ui.add_space(8.0);
            if action(ui, t(Msg::CardRmkey)) {
                let (archive, keyfile, authpw, targetpw) = (
                    self.rk_archive.clone(),
                    self.rk_keyfile.clone(),
                    self.rk_authpw.clone(),
                    self.rk_targetpw.clone(),
                );
                self.run_task(move || {
                    let existing = load_secret(&keyfile, &authpw)?;
                    let target = load_secret(&keyfile, &targetpw)?;
                    ax::rmkey(&PathBuf::from(&archive), &existing, &target)
                        .map_err(|e| i18n::error_text(&e))?;
                    Ok(t(Msg::KeyRemoved).into())
                });
            }
        });
    }

    fn ui_recovery(&mut self, ui: &mut egui::Ui) {
        card(ui, t(Msg::CardProtect), |ui| {
            path_row(ui, t(Msg::FldArchive), &mut self.pr_archive, Pick::File);
            ui.horizontal(|ui| {
                label(ui, t(Msg::FldRedundancy));
                ui.add(egui::Slider::new(&mut self.pr_redundancy, 1..=50).suffix("%"));
            });
            ui.add_space(8.0);
            if action(ui, t(Msg::BtnProtect)) {
                let (archive, red) = (self.pr_archive.clone(), self.pr_redundancy);
                self.run_task(move || {
                    let rec = PathBuf::from(format!("{archive}.rec"));
                    let rs = ax::protect(&PathBuf::from(&archive), &rec, red)
                        .map_err(|e| i18n::error_text(&e))?;
                    Ok(tf(Msg::MsgRecCreated, &[&rs.data_count, &rs.parity_count]))
                });
            }
        });

        card(ui, t(Msg::CardRepair), |ui| {
            path_row(ui, t(Msg::FldArchive), &mut self.rp_archive, Pick::File);
            path_row(ui, t(Msg::FldRecFile), &mut self.rp_rec, Pick::File);
            path_row(ui, t(Msg::FldRepairedOut), &mut self.rp_out, Pick::Save);
            ui.add_space(8.0);
            if action(ui, t(Msg::BtnRepair)) {
                let (archive, rec, out) = (
                    self.rp_archive.clone(),
                    self.rp_rec.clone(),
                    self.rp_out.clone(),
                );
                self.run_task(move || {
                    let rec_path = if rec.trim().is_empty() {
                        PathBuf::from(format!("{archive}.rec"))
                    } else {
                        PathBuf::from(&rec)
                    };
                    let out_path = if out.trim().is_empty() {
                        PathBuf::from(format!("{archive}.repaired"))
                    } else {
                        PathBuf::from(&out)
                    };
                    let r = ax::repair(&PathBuf::from(&archive), &rec_path, &out_path)
                        .map_err(|e| i18n::error_text(&e))?;
                    if r.already_ok {
                        Ok(t(Msg::AlreadyIntact).into())
                    } else {
                        Ok(tf(Msg::MsgRepaired, &[&r.repaired, &out_path.display()]))
                    }
                });
            }
        });
    }

    fn ui_settings(&mut self, ui: &mut egui::Ui) {
        card(ui, t(Msg::CardSettings), |ui| {
            let mut pref = self.settings.lang;
            let name = |p: LangPref| match p {
                LangPref::Auto => t(Msg::LangAuto),
                LangPref::Fixed(lang) => lang.native_name(),
            };
            ui.horizontal(|ui| {
                label(ui, t(Msg::FldLanguage));
                egui::ComboBox::from_id_salt("language")
                    .width(FIELD_W)
                    .selected_text(name(pref))
                    .show_ui(ui, |ui| {
                        ui.selectable_value(&mut pref, LangPref::Auto, name(LangPref::Auto));
                        for lang in Lang::ALL {
                            let p = LangPref::Fixed(lang);
                            ui.selectable_value(&mut pref, p, name(p));
                        }
                    });
            });
            if pref != self.settings.lang {
                self.settings.lang = pref;
                i18n::set_lang(pref.resolve());
                match self.settings.save() {
                    Ok(()) => {
                        self.status = t(Msg::SettingsSaved).into();
                        self.status_ok = true;
                    }
                    Err(e) => {
                        self.status = tf(Msg::ErrorPrefix, &[&tf(Msg::SettingsSaveFailed, &[&e])]);
                        self.status_ok = false;
                    }
                }
            }
        });
    }
}
