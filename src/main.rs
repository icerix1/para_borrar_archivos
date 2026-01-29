use anyhow::Result;
use ignore::{WalkBuilder, WalkState};
use serde::{Deserialize, Serialize};
use slint::{Model, ModelNotify, ModelRc, SharedString, Timer, TimerMode, Weak};
use std::{
    cell::RefCell,
    collections::{HashMap, HashSet},
    env, fs,
    io::{BufRead, BufReader, BufWriter, Read, Write},
    path::{Path, PathBuf},
    process::Command,
    rc::Rc,
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicUsize, Ordering},
        mpsc,
    },
    thread,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

#[derive(Clone, Debug)]
struct FileEntry {
    path: PathBuf,
    path_display: String,
    name_lower: String,
    size: u64,
    size_display: String,
    ext: String,
    is_dir: bool,
    risk: RiskLevel,
    risk_label: &'static str,
    risk_reason: Option<String>,
}

#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
enum RiskLevel {
    Ok,
    Cuidado,
    NoBorrar,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct CacheEntry {
    path: String,
    size: u64,
    #[serde(default)]
    is_dir: bool,
    risk: RiskLevel,
    risk_reason: Option<String>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum JobKind {
    Scan,
    Refresh,
}

enum WorkerMsg {
    Batch(Vec<FileEntry>),
    Done,
    Error(String),
}

enum StartupMsg {
    CacheLoaded {
        entries: Vec<FileEntry>,
        ext_stats: HashMap<String, ExtStat>,
        cache_status: Option<String>,
    },
    StorageLoaded {
        total: u64,
        free: u64,
    },
}

#[derive(Default)]
struct FilterState {
    selected_ext: Option<String>,
    last_selected_ext: Option<String>,
    query: String,
    last_query: String,
    indices: Vec<usize>,
    last_len: usize,
}

#[derive(Clone, Copy, Default)]
struct ExtStat {
    count: u64,
    bytes: u64,
}

#[derive(Clone)]
struct ExtOption {
    ext: String,
    count: u64,
    bytes: u64,
}

struct ConfirmDelete {
    paths: Vec<PathBuf>,
    input: String,
    error: Option<String>,
    required_phrase: String,
    any_protected: bool,
    total_size: u64,
    preview: String,
}

struct App {
    allow_protected_delete: bool,

    scanning: bool,
    job_kind: Option<JobKind>,
    job_buffer: Vec<FileEntry>,
    auto_refresh_at: Option<Instant>,
    scan_started_at: Option<Instant>,
    scan_error: Option<String>,
    cache_status: Option<String>,
    cache_writer: Option<BufWriter<fs::File>>,
    startup_rx: Option<mpsc::Receiver<StartupMsg>>,

    rx: Option<mpsc::Receiver<WorkerMsg>>,
    stop: Option<Arc<AtomicBool>>,
    worker: Option<thread::JoinHandle<()>>,

    entries: Vec<FileEntry>,
    last_sort_at: Instant,
    sort_dirty: bool,

    storage_total: u64,
    storage_free: u64,
    storage_last_update: Instant,
    storage_status_text: String,
    ui_storage_dirty: bool,

    ext_stats: HashMap<String, ExtStat>,
    ext_options: Vec<ExtOption>,
    ext_options_dirty: bool,
    ext_options_last_build: Instant,
    ui_type_options_dirty: bool,

    filter: FilterState,
    selected_paths: HashSet<String>,
    path_to_index: HashMap<String, usize>,
    path_index_dirty: bool,
    confirm: Option<ConfirmDelete>,

    ui_needs_reset: bool,
}

impl Default for App {
    fn default() -> Self {
        Self {
            allow_protected_delete: false,
            scanning: false,
            job_kind: None,
            job_buffer: Vec::new(),
            auto_refresh_at: None,
            scan_started_at: None,
            scan_error: None,
            cache_status: Some("Cache: cargando...".to_string()),
            cache_writer: None,
            startup_rx: None,
            rx: None,
            stop: None,
            worker: None,
            entries: Vec::new(),
            last_sort_at: Instant::now(),
            sort_dirty: true,
            storage_total: 0,
            storage_free: 0,
            storage_last_update: Instant::now(),
            storage_status_text: String::new(),
            ui_storage_dirty: true,
            ext_stats: HashMap::new(),
            ext_options: Vec::new(),
            ext_options_dirty: true,
            ext_options_last_build: Instant::now(),
            ui_type_options_dirty: true,
            filter: FilterState::default(),
            selected_paths: HashSet::new(),
            path_to_index: HashMap::new(),
            path_index_dirty: true,
            confirm: None,
            ui_needs_reset: true,
        }
    }
}

impl App {
    fn start_scan(&mut self) {
        self.stop_scan(false);
        self.job_kind = Some(JobKind::Scan);
        self.job_buffer.clear();
        self.auto_refresh_at = None;

        let roots = default_roots();
        if roots.is_empty() {
            self.scan_error = Some("No se encontraron unidades/rutas para escanear".to_string());
            return;
        }

        self.entries.clear();
        self.path_to_index.clear();
        self.path_index_dirty = true;
        self.ext_stats.clear();
        self.ext_options.clear();
        self.ext_options_dirty = true;
        self.ui_type_options_dirty = true;
        self.filter.indices.clear();
        self.filter.last_len = 0;
        self.filter.selected_ext = None;
        self.filter.last_selected_ext = None;
        self.selected_paths.clear();
        self.confirm = None;
        self.scan_error = None;
        self.ui_needs_reset = true;
        self.cache_writer = create_cache_writer();
        self.cache_status = Some("Escaneo en progreso (guardando cache)".to_string());
        self.scan_started_at = Some(Instant::now());
        self.scanning = true;

        let (tx, rx) = mpsc::channel::<WorkerMsg>();
        let stop = Arc::new(AtomicBool::new(false));
        let stop_clone = stop.clone();
        let tx_err = tx.clone();
        let worker = thread::spawn(move || {
            if let Err(e) = scan_worker(&roots, None, tx, stop_clone) {
                let _ = tx_err.send(WorkerMsg::Error(e.to_string()));
            }
        });

        self.rx = Some(rx);
        self.stop = Some(stop);
        self.worker = Some(worker);
    }

    fn start_refresh(&mut self) {
        if self.entries.is_empty() {
            return;
        }
        self.stop_scan(false);
        self.job_kind = Some(JobKind::Refresh);
        self.job_buffer.clear();
        self.auto_refresh_at = None;

        let paths: Vec<PathBuf> = self.entries.iter().map(|e| e.path.clone()).collect();
        self.path_to_index.clear();
        self.path_index_dirty = true;
        self.ext_stats.clear();
        self.ext_options.clear();
        self.ext_options_dirty = true;
        self.ui_type_options_dirty = true;
        self.filter.indices.clear();
        self.filter.last_len = 0;
        self.filter.last_selected_ext = None;
        self.selected_paths.clear();
        self.confirm = None;
        self.scan_error = None;
        self.ui_needs_reset = true;
        self.cache_writer = create_cache_writer();
        self.cache_status = Some("Actualizando desde cache...".to_string());
        self.scan_started_at = Some(Instant::now());
        self.scanning = true;

        let (tx, rx) = mpsc::channel::<WorkerMsg>();
        let stop = Arc::new(AtomicBool::new(false));
        let stop_clone = stop.clone();
        let tx_err = tx.clone();
        let worker = thread::spawn(move || {
            if let Err(e) = refresh_worker(paths, tx, stop_clone) {
                let _ = tx_err.send(WorkerMsg::Error(e.to_string()));
            }
        });

        self.rx = Some(rx);
        self.stop = Some(stop);
        self.worker = Some(worker);
    }

    fn stop_scan(&mut self, wait: bool) {
        if let Some(stop) = &self.stop {
            stop.store(true, Ordering::Relaxed);
        }
        if wait {
            if let Some(worker) = self.worker.take() {
                let _ = worker.join();
            }
        } else {
            self.worker.take();
        }
        self.rx.take();
        self.stop.take();
        self.scanning = false;
        self.job_kind = None;
        self.job_buffer.clear();
        self.cache_writer = None;
        self.ui_needs_reset = true;
    }

    fn poll_startup(&mut self) {
        let Some(rx) = self.startup_rx.as_ref() else {
            return;
        };

        loop {
            match rx.try_recv() {
                Ok(StartupMsg::CacheLoaded {
                    entries,
                    ext_stats,
                    cache_status,
                }) => {
                    self.entries = entries;
                    self.path_to_index.clear();
                    self.path_index_dirty = true;
                    self.ext_stats = ext_stats;
                    self.ext_options.clear();
                    self.ext_options_dirty = true;
                    self.ui_type_options_dirty = true;

                    self.selected_paths.clear();
                    self.confirm = None;
                    self.scan_error = None;
                    self.cache_status = cache_status;

                    self.sort_dirty = true;
                    self.filter.last_len = 0;
                    self.ui_needs_reset = true;

                    if !self.entries.is_empty() && self.auto_refresh_at.is_none() {
                        self.auto_refresh_at = Some(Instant::now() + Duration::from_millis(1500));
                    }
                }
                Ok(StartupMsg::StorageLoaded { total, free }) => {
                    self.storage_total = total;
                    self.storage_free = free;
                    self.storage_last_update = Instant::now();
                    self.storage_status_text = if total > 0 {
                        let used = total.saturating_sub(free);
                        format!(
                            "Almacenamiento: total {} | libre {} | usado {}",
                            format_bytes(total),
                            format_bytes(free),
                            format_bytes(used)
                        )
                    } else {
                        String::new()
                    };
                    self.ui_storage_dirty = true;
                }
                Err(mpsc::TryRecvError::Empty) => break,
                Err(mpsc::TryRecvError::Disconnected) => {
                    self.startup_rx = None;
                    break;
                }
            }
        }
    }

    fn poll_worker(&mut self) {
        enum FinalState {
            Done,
            Error(String),
            Disconnected,
        }

        let final_state = {
            let Some(rx) = self.rx.as_ref() else {
                return;
            };

            let mut final_state: Option<FinalState> = None;
            loop {
                match rx.try_recv() {
                    Ok(WorkerMsg::Batch(batch)) => {
                        if !batch.is_empty() {
                            write_cache_batch(&mut self.cache_writer, &batch);
                            update_ext_stats(&mut self.ext_stats, &batch);
                            self.ext_options_dirty = true;

                            if self.job_kind == Some(JobKind::Refresh) {
                                self.job_buffer.extend(batch);
                            } else {
                                self.entries.extend(batch);
                            }
                            self.path_index_dirty = true;
                            self.sort_dirty = true;
                            self.filter.last_len = 0;
                            self.ui_needs_reset = true;
                        }
                    }
                    Ok(WorkerMsg::Done) => {
                        final_state = Some(FinalState::Done);
                        break;
                    }
                    Ok(WorkerMsg::Error(e)) => {
                        final_state = Some(FinalState::Error(e));
                        break;
                    }
                    Err(mpsc::TryRecvError::Empty) => break,
                    Err(mpsc::TryRecvError::Disconnected) => {
                        final_state = Some(FinalState::Disconnected);
                        break;
                    }
                }
            }
            final_state
        };

        match final_state {
            Some(FinalState::Done) => {
                self.scanning = false;
                self.cache_status = Some("Cache actualizado".to_string());
                if self.job_kind == Some(JobKind::Refresh) {
                    self.entries = std::mem::take(&mut self.job_buffer);
                    self.path_index_dirty = true;
                    self.sort_dirty = true;
                    self.filter.last_len = 0;
                    self.ui_needs_reset = true;
                }
                if let Some(mut w) = self.cache_writer.take() {
                    let _ = w.flush();
                }
                self.ext_options_dirty = true;
                self.rx.take();
                self.stop.take();
                self.worker.take();
                self.job_kind = None;
                self.ui_needs_reset = true;
            }
            Some(FinalState::Error(e)) => {
                self.scanning = false;
                self.scan_error = Some(e);
                self.cache_status = Some("No se pudo actualizar el cache".to_string());
                self.cache_writer = None;
                self.rx.take();
                self.stop.take();
                self.worker.take();
                self.job_kind = None;
                self.job_buffer.clear();
                self.ui_needs_reset = true;
            }
            Some(FinalState::Disconnected) => {
                self.scanning = false;
                self.cache_status = Some("Escaneo detenido".to_string());
                self.cache_writer = None;
                self.rx.take();
                self.stop.take();
                self.worker.take();
                self.job_kind = None;
                self.job_buffer.clear();
                self.ui_needs_reset = true;
            }
            None => {}
        }
    }

    fn ensure_sorted(&mut self) {
        if !self.sort_dirty {
            return;
        }
        if self.last_sort_at.elapsed() < Duration::from_millis(700) && self.entries.len() > 10_000 {
            return;
        }
        self.entries
            .sort_by(|a, b| b.size.cmp(&a.size).then_with(|| a.path.cmp(&b.path)));
        self.last_sort_at = Instant::now();
        self.sort_dirty = false;
        self.path_index_dirty = true;
        self.filter.last_len = 0;
        self.ui_needs_reset = true;
    }

    fn ensure_path_index(&mut self) {
        if !self.path_index_dirty {
            return;
        }
        self.path_to_index.clear();
        self.path_to_index.reserve(self.entries.len().min(200_000));
        for (i, e) in self.entries.iter().enumerate() {
            self.path_to_index.insert(e.path_display.clone(), i);
        }
        self.path_index_dirty = false;
    }

    fn ensure_ext_options(&mut self) {
        if !self.ext_options_dirty {
            return;
        }
        if self.ext_options_last_build.elapsed() < Duration::from_millis(400)
            && self.ext_stats.len() > 100
        {
            return;
        }

        let mut options: Vec<ExtOption> = self
            .ext_stats
            .iter()
            .map(|(ext, s)| ExtOption {
                ext: ext.clone(),
                count: s.count,
                bytes: s.bytes,
            })
            .collect();
        options.sort_by(|a, b| {
            b.bytes
                .cmp(&a.bytes)
                .then_with(|| b.count.cmp(&a.count))
                .then_with(|| a.ext.cmp(&b.ext))
        });

        self.ext_options = options;
        self.ext_options_dirty = false;
        self.ext_options_last_build = Instant::now();
        self.ui_type_options_dirty = true;
    }

    fn recompute_filter_if_needed(&mut self) {
        let ext = self.filter.selected_ext.clone();
        let query = self.filter.query.trim().to_lowercase();

        let active = ext.is_some() || !query.is_empty();
        if !active {
            let changed = !self.filter.indices.is_empty()
                || self.filter.last_len != self.entries.len()
                || self.filter.last_selected_ext.is_some()
                || self.filter.last_query != query;
            if changed {
                self.filter.indices.clear();
                self.filter.last_len = self.entries.len();
                self.filter.last_selected_ext = None;
                self.filter.last_query = query;
                self.ui_needs_reset = true;
            }
            return;
        }

        let needs = self.filter.last_len != self.entries.len()
            || self.filter.last_selected_ext != ext
            || self.filter.last_query != query;
        if !needs {
            return;
        }

        self.filter.indices = self
            .entries
            .iter()
            .enumerate()
            .filter_map(|(i, e)| {
                if let Some(ext) = ext.as_deref()
                    && e.ext != ext
                {
                    return None;
                }
                if !query.is_empty() && !e.name_lower.contains(&query) {
                    return None;
                }
                Some(i)
            })
            .collect();

        self.filter.last_len = self.entries.len();
        self.filter.last_selected_ext = ext;
        self.filter.last_query = query;
        self.ui_needs_reset = true;
    }
}

slint::slint! {
import { Button, CheckBox, ComboBox, HorizontalBox, LineEdit, ListView, ScrollView, TextEdit, VerticalBox } from "std-widgets.slint";

export struct EntryRow {
    risk: string,
    size: string,
    path: string,
    selected: bool,
    can_delete: bool,
}

export component MainWindow inherits Window {
    in property <bool> scanning;
    in property <bool> allow_protected_delete;

    in property <[string]> type_options;
    in-out property <string> type_current;
    in-out property <string> query;

    in property <string> cache_status;
    in property <string> storage_status;
    in property <string> error_text;
    in property <string> info_text;

    in property <int> selected_count;
    in property <int> total_count;

    in property <[EntryRow]> entries;

    in property <bool> confirm_visible;
    in property <string> confirm_required_phrase;
    in-out property <string> confirm_input;
    in property <string> confirm_error;
    in property <string> confirm_summary;
    in property <string> confirm_preview;
    in property <bool> confirm_delete_enabled;

    callback start_scan();
    callback stop_scan();
    callback start_refresh();
    callback toggle_allow_protected(bool);
    callback pick_type(string);
    callback query_changed(string);
    callback set_selected(string, bool);
    callback open_path(string);
    callback delete_one(string);
    callback open_batch_delete();
    callback confirm_input_changed(string);
    callback confirm_cancel();
    callback confirm_delete_now();

    title: "Borrador de archivos";
    width: 1100px;
    height: 720px;

    VerticalBox {
        spacing: 10px;
        padding: 12px;

        HorizontalBox {
            spacing: 10px;
            Button { text: "Escanear"; enabled: !root.scanning; clicked => { root.start_scan(); } }
            Button { text: "Detener"; enabled: root.scanning; clicked => { root.stop_scan(); } }
            Button { text: "Actualizar"; enabled: !root.scanning && root.total_count > 0; clicked => { root.start_refresh(); } }
            CheckBox { text: "Permitir borrar protegidos"; checked: root.allow_protected_delete; toggled => { root.toggle_allow_protected(self.checked); } }
        }

        HorizontalBox {
            spacing: 10px;
            Text { text: "Tipo:"; }
            ComboBox {
                model: root.type_options;
                current-value <=> root.type_current;
                enabled: !root.scanning;
                selected(value) => { root.pick_type(value); }
            }
            Text { text: "Buscar:"; }
            LineEdit {
                width: 300px;
                placeholder-text: "Buscar por nombre...";
                text <=> root.query;
                edited => { root.query_changed(self.text); }
            }
        }

        if (root.cache_status != "") : Text { text: root.cache_status; }
        if (root.storage_status != "") : Text { text: root.storage_status; }
        if (root.error_text != "") : Text { text: root.error_text; color: #EB5050; }

        HorizontalBox {
            spacing: 12px;
            Text { text: root.info_text; }
            Button { text: "Borrar seleccionados"; enabled: !root.scanning && root.selected_count > 0; clicked => { root.open_batch_delete(); } }
        }

        ScrollView {
            vertical-stretch: 1;
            ListView {
                for entry[i] in root.entries : HorizontalBox {
                    spacing: 10px;
                    CheckBox {
                        checked: entry.selected;
                        toggled => { root.set_selected(entry.path, self.checked); }
                    }
                    Text { text: entry.risk; width: 85px; }
                    Text { text: entry.size; width: 90px; }
                    Text { text: entry.path; horizontal-stretch: 1; }
                    Button { text: "Abrir"; clicked => { root.open_path(entry.path); } }
                    Button { text: "Borrar"; enabled: entry.can_delete && !root.scanning; clicked => { root.delete_one(entry.path); } }
                }
            }
        }
    }

    Rectangle {
        visible: root.confirm_visible;
        background: #00000088;
        x: 0; y: 0; width: parent.width; height: parent.height;

        Rectangle {
            width: 680px;
            x: (parent.width - self.width) / 2;
            y: 80px;
            background: #202020;

            VerticalBox {
                padding: 14px;
                spacing: 10px;

                Text { text: "Vas a borrar permanentemente (sin papelera):"; }
                Text { text: root.confirm_summary; }

                TextEdit {
                    read-only: true;
                    height: 160px;
                    text: root.confirm_preview;
                }

                Text { text: "Escribí para confirmar:"; }
                Text { text: root.confirm_required_phrase; font-weight: 700; }
                LineEdit { text <=> root.confirm_input; edited => { root.confirm_input_changed(self.text); } }

                if (root.confirm_error != "") : Text { text: root.confirm_error; color: #EB5050; }

                HorizontalBox {
                    spacing: 10px;
                    Button { text: "Borrar ahora"; enabled: root.confirm_delete_enabled; clicked => { root.confirm_delete_now(); } }
                    Button { text: "Cancelar"; clicked => { root.confirm_cancel(); } }
                }
            }
        }
    }
}
}

struct EntriesModel {
    app: Rc<RefCell<App>>,
    notify: ModelNotify,
}

impl EntriesModel {
    fn new(app: Rc<RefCell<App>>) -> Self {
        Self {
            app,
            notify: ModelNotify::default(),
        }
    }

    fn reset(&self) {
        self.notify.reset();
    }

    fn row_changed_for_path(&self, path: &str) {
        let row_opt = {
            let app = self.app.borrow();
            let entry_index_opt = app
                .path_to_index
                .get(path)
                .copied()
                .or_else(|| app.entries.iter().position(|e| e.path_display == path));
            let Some(entry_index) = entry_index_opt else {
                return;
            };
            if app.filter.selected_ext.is_some() || !app.filter.query.trim().is_empty() {
                app.filter.indices.iter().position(|i| *i == entry_index)
            } else {
                Some(entry_index)
            }
        };
        if let Some(row) = row_opt {
            self.notify.row_changed(row);
        }
    }
}

impl Model for EntriesModel {
    type Data = EntryRow;

    fn row_count(&self) -> usize {
        let app = self.app.borrow();
        if app.filter.selected_ext.is_some() || !app.filter.query.trim().is_empty() {
            app.filter.indices.len()
        } else {
            app.entries.len()
        }
    }

    fn row_data(&self, row: usize) -> Option<Self::Data> {
        let app = self.app.borrow();
        let entry_index =
            if app.filter.selected_ext.is_some() || !app.filter.query.trim().is_empty() {
                *app.filter.indices.get(row)?
            } else {
                row
            };
        let e = app.entries.get(entry_index)?;
        let selected = app.selected_paths.contains(&e.path_display);
        let can_delete = e.risk != RiskLevel::NoBorrar || app.allow_protected_delete;
        Some(EntryRow {
            risk: SharedString::from(e.risk_label),
            size: SharedString::from(e.size_display.as_str()),
            path: SharedString::from(e.path_display.as_str()),
            selected,
            can_delete,
        })
    }

    fn model_tracker(&self) -> &dyn slint::ModelTracker {
        &self.notify
    }

    fn as_any(&self) -> &dyn core::any::Any {
        self
    }
}

fn main() -> Result<()> {
    let app = Rc::new(RefCell::new(App::default()));

    let ui = MainWindow::new()?;
    let weak_ui: Weak<MainWindow> = ui.as_weak();
    let entries_model = Rc::new(EntriesModel::new(app.clone()));
    let entries_model_for_ui: Rc<dyn Model<Data = EntryRow>> = entries_model.clone();
    ui.set_entries(ModelRc::from(entries_model_for_ui));

    ui.set_allow_protected_delete(app.borrow().allow_protected_delete);
    ui.set_query(app.borrow().filter.query.clone().into());

    let update_type_options = |ui: &MainWindow, app: &App| {
        let mut options: Vec<SharedString> = Vec::with_capacity(app.ext_options.len() + 1);
        options.push("Todos".into());
        for opt in &app.ext_options {
            options
                .push(format!("{} ({} | {})", opt.ext, opt.count, format_bytes(opt.bytes)).into());
        }
        ui.set_type_options(options.as_slice().into());

        let current = app
            .filter
            .selected_ext
            .as_ref()
            .and_then(|ext| app.ext_options.iter().find(|o| &o.ext == ext))
            .map(|o| format!("{} ({} | {})", o.ext, o.count, format_bytes(o.bytes)))
            .unwrap_or_else(|| "Todos".to_string());
        ui.set_type_current(current.into());
    };

    {
        let a = app.borrow();
        update_type_options(&ui, &a);
    }

    {
        let (tx, rx) = mpsc::channel::<StartupMsg>();
        app.borrow_mut().startup_rx = Some(rx);
        thread::spawn(move || {
            let (entries, cache_status) = load_cache();
            let mut ext_stats: HashMap<String, ExtStat> = HashMap::new();
            update_ext_stats(&mut ext_stats, &entries);
            let _ = tx.send(StartupMsg::CacheLoaded {
                entries,
                ext_stats,
                cache_status,
            });

            let (total, free) = storage_info();
            let _ = tx.send(StartupMsg::StorageLoaded { total, free });
        });
    }

    ui.on_start_scan({
        let app = app.clone();
        let entries_model = entries_model.clone();
        move || {
            let mut a = app.borrow_mut();
            if !a.scanning {
                a.start_scan();
                entries_model.reset();
            }
        }
    });

    ui.on_stop_scan({
        let app = app.clone();
        let entries_model = entries_model.clone();
        move || {
            let mut a = app.borrow_mut();
            if a.scanning {
                a.stop_scan(false);
                entries_model.reset();
            }
        }
    });

    ui.on_start_refresh({
        let app = app.clone();
        let entries_model = entries_model.clone();
        move || {
            let mut a = app.borrow_mut();
            if !a.scanning {
                a.start_refresh();
                entries_model.reset();
            }
        }
    });

    ui.on_toggle_allow_protected({
        let app = app.clone();
        let entries_model = entries_model.clone();
        move |v| {
            app.borrow_mut().allow_protected_delete = v;
            entries_model.reset();
        }
    });

    ui.on_pick_type({
        let app = app.clone();
        move |v: SharedString| {
            let mut a = app.borrow_mut();
            if v == "Todos" {
                a.filter.selected_ext = None;
            } else {
                let ext = v.split_whitespace().next().unwrap_or("").to_string();
                if ext.is_empty() || ext == "Todos" {
                    a.filter.selected_ext = None;
                } else {
                    a.filter.selected_ext = Some(ext);
                }
            }
            a.filter.last_len = 0;
            a.ui_type_options_dirty = true;
        }
    });

    ui.on_query_changed({
        let app = app.clone();
        move |v: SharedString| {
            let mut a = app.borrow_mut();
            a.filter.query = v.to_string();
            a.filter.last_len = 0;
        }
    });

    ui.on_set_selected({
        let app = app.clone();
        let entries_model = entries_model.clone();
        move |path: SharedString, selected: bool| {
            let mut a = app.borrow_mut();
            let key = path.to_string();
            if selected {
                a.selected_paths.insert(key.clone());
            } else {
                a.selected_paths.remove(&key);
            }
            drop(a);
            entries_model.row_changed_for_path(&key);
        }
    });

    ui.on_open_path({
        let app = app.clone();
        move |path: SharedString| {
            let mut a = app.borrow_mut();
            match open_in_file_manager(Path::new(path.as_str())) {
                Ok(()) => a.scan_error = None,
                Err(msg) => a.scan_error = Some(msg),
            }
        }
    });

    ui.on_delete_one({
        let app = app.clone();
        move |path: SharedString| {
            let mut a = app.borrow_mut();
            a.ensure_path_index();
            let key = path.to_string();
            let p = PathBuf::from(key.as_str());
            let any_protected = a
                .path_to_index
                .get(&key)
                .and_then(|&i| a.entries.get(i))
                .is_some_and(|e| e.risk == RiskLevel::NoBorrar);
            let can_open_confirm = !any_protected || a.allow_protected_delete;
            if !can_open_confirm {
                return;
            }
            let total_size = a
                .path_to_index
                .get(&key)
                .and_then(|&i| a.entries.get(i))
                .map(|e| e.size)
                .unwrap_or(0);
            let preview = preview_for_paths(std::slice::from_ref(&p));
            a.confirm = Some(ConfirmDelete {
                paths: vec![p],
                input: String::new(),
                error: None,
                required_phrase: if any_protected {
                    RiskLevel::NoBorrar.required_phrase().to_string()
                } else {
                    RiskLevel::Ok.required_phrase().to_string()
                },
                any_protected,
                total_size,
                preview,
            });
        }
    });

    ui.on_open_batch_delete({
        let app = app.clone();
        move || {
            let mut a = app.borrow_mut();
            a.ensure_path_index();
            let mut keys: Vec<String> = a.selected_paths.iter().cloned().collect();
            keys.sort();
            let any_protected = keys.iter().any(|k| {
                a.path_to_index
                    .get(k)
                    .and_then(|&i| a.entries.get(i))
                    .is_some_and(|e| e.risk == RiskLevel::NoBorrar)
            });
            let can_open_confirm =
                !a.selected_paths.is_empty() && (!any_protected || a.allow_protected_delete);
            if !can_open_confirm {
                return;
            }
            let paths: Vec<PathBuf> = keys.iter().map(PathBuf::from).collect();
            let mut total_size: u64 = 0;
            for k in &keys {
                total_size = total_size.saturating_add(
                    a.path_to_index
                        .get(k)
                        .and_then(|&i| a.entries.get(i))
                        .map(|e| e.size)
                        .unwrap_or(0),
                );
            }
            let preview = preview_for_paths(&paths);
            a.confirm = Some(ConfirmDelete {
                paths,
                input: String::new(),
                error: None,
                required_phrase: if any_protected {
                    RiskLevel::NoBorrar.required_phrase().to_string()
                } else {
                    RiskLevel::Ok.required_phrase().to_string()
                },
                any_protected,
                total_size,
                preview,
            });
        }
    });

    ui.on_confirm_input_changed({
        let app = app.clone();
        move |v: SharedString| {
            if let Some(confirm) = &mut app.borrow_mut().confirm {
                confirm.input = v.to_string();
            }
        }
    });

    ui.on_confirm_cancel({
        let app = app.clone();
        move || {
            app.borrow_mut().confirm = None;
        }
    });

    ui.on_confirm_delete_now({
        let app = app.clone();
        move || {
            let mut a = app.borrow_mut();
            let (paths, required_phrase, input, any_protected) = match a.confirm.as_ref() {
                Some(c) => (
                    c.paths.clone(),
                    c.required_phrase.clone(),
                    c.input.clone(),
                    c.any_protected,
                ),
                None => return,
            };

            if input.trim() != required_phrase {
                return;
            }
            if any_protected && !a.allow_protected_delete {
                return;
            }

            let mut is_dir_by_path: HashMap<PathBuf, bool> = HashMap::new();
            a.ensure_path_index();
            for p in &paths {
                let key = p.to_string_lossy().to_string();
                let is_dir = a
                    .path_to_index
                    .get(&key)
                    .and_then(|&i| a.entries.get(i))
                    .map(|e| e.is_dir)
                    .unwrap_or_else(|| fs::metadata(p).map(|m| m.is_dir()).unwrap_or(false));
                is_dir_by_path.insert(p.clone(), is_dir);
            }

            let mut deleted: HashSet<PathBuf> = HashSet::new();
            let mut delete_error: Option<String> = None;
            for p in &paths {
                let is_dir = *is_dir_by_path.get(p).unwrap_or(&false);
                let res = if is_dir {
                    fs::remove_dir_all(p)
                } else {
                    fs::remove_file(p)
                };
                match res {
                    Ok(()) => {
                        deleted.insert(p.clone());
                    }
                    Err(err) => {
                        delete_error = Some(err.to_string());
                        break;
                    }
                }
            }

            if let Some(confirm) = a.confirm.as_mut() {
                confirm.error = delete_error.clone();
            }

            if !deleted.is_empty() {
                let deleted_keys: HashSet<String> = deleted
                    .iter()
                    .map(|p| p.to_string_lossy().to_string())
                    .collect();
                a.entries.retain(|e| !deleted.contains(&e.path));
                a.selected_paths.retain(|p| !deleted_keys.contains(p));
                let mut next_stats: HashMap<String, ExtStat> = HashMap::new();
                update_ext_stats(&mut next_stats, &a.entries);
                a.ext_stats = next_stats;
                a.ext_options_dirty = true;
                a.path_index_dirty = true;
                a.sort_dirty = true;
                a.filter.last_len = 0;
                a.ui_needs_reset = true;
            }

            if delete_error.is_none() {
                a.confirm = None;
            }
        }
    });

    let tick_timer = Timer::default();
    tick_timer.start(TimerMode::Repeated, Duration::from_millis(120), {
        let app = app.clone();
        let entries_model = entries_model.clone();
        move || {
            let Some(ui) = weak_ui.upgrade() else {
                return;
            };

            {
                let mut a = app.borrow_mut();
                a.poll_startup();

                if a.storage_last_update.elapsed() > Duration::from_secs(15) {
                    let (t, f) = storage_info();
                    a.storage_total = t;
                    a.storage_free = f;
                    a.storage_last_update = Instant::now();
                    a.storage_status_text = if t > 0 {
                        let used = t.saturating_sub(f);
                        format!(
                            "Almacenamiento: total {} | libre {} | usado {}",
                            format_bytes(t),
                            format_bytes(f),
                            format_bytes(used)
                        )
                    } else {
                        String::new()
                    };
                    a.ui_storage_dirty = true;
                }

                if a.auto_refresh_at.is_some()
                    && Instant::now() >= a.auto_refresh_at.unwrap()
                    && !a.scanning
                {
                    a.auto_refresh_at = None;
                    a.start_refresh();
                }

                a.poll_worker();
                a.ensure_sorted();
                a.ensure_path_index();
                a.ensure_ext_options();
                a.recompute_filter_if_needed();
            }

            let a = app.borrow();
            let type_dirty = a.ui_type_options_dirty;
            let storage_dirty = a.ui_storage_dirty;

            ui.set_scanning(a.scanning);
            ui.set_total_count(a.entries.len() as i32);
            ui.set_selected_count(a.selected_paths.len() as i32);
            ui.set_allow_protected_delete(a.allow_protected_delete);

            ui.set_cache_status(a.cache_status.clone().unwrap_or_default().into());
            if storage_dirty {
                ui.set_storage_status(a.storage_status_text.clone().into());
            }

            ui.set_error_text(a.scan_error.clone().unwrap_or_default().into());

            let elapsed = a
                .scan_started_at
                .map(|t| t.elapsed())
                .unwrap_or_else(|| Duration::from_secs(0));
            let mut info = format!(
                "Elementos: {} | Seleccionados: {}",
                a.entries.len(),
                a.selected_paths.len()
            );
            if a.scanning {
                info.push_str(&format!(" | Escaneando... {}s", elapsed.as_secs().max(1)));
            }
            ui.set_info_text(info.into());

            if type_dirty {
                update_type_options(&ui, &a);
            }

            if let Some(confirm) = &a.confirm {
                let summary = format!(
                    "{} elementos | Tamaño listado: {}",
                    confirm.paths.len(),
                    format_bytes(confirm.total_size)
                );

                let enabled = confirm.input.trim() == confirm.required_phrase
                    && (!confirm.any_protected || a.allow_protected_delete);

                ui.set_confirm_visible(true);
                ui.set_confirm_required_phrase(confirm.required_phrase.clone().into());
                ui.set_confirm_input(confirm.input.clone().into());
                ui.set_confirm_error(confirm.error.clone().unwrap_or_default().into());
                ui.set_confirm_summary(summary.into());
                ui.set_confirm_preview(confirm.preview.clone().into());
                ui.set_confirm_delete_enabled(enabled);
            } else {
                ui.set_confirm_visible(false);
                ui.set_confirm_required_phrase("".into());
                ui.set_confirm_input("".into());
                ui.set_confirm_error("".into());
                ui.set_confirm_summary("".into());
                ui.set_confirm_preview("".into());
                ui.set_confirm_delete_enabled(false);
            }

            if a.ui_needs_reset {
                drop(a);
                app.borrow_mut().ui_needs_reset = false;
                entries_model.reset();
                return;
            }

            drop(a);
            if type_dirty || storage_dirty {
                let mut a = app.borrow_mut();
                if type_dirty {
                    a.ui_type_options_dirty = false;
                }
                if storage_dirty {
                    a.ui_storage_dirty = false;
                }
            }
        }
    });

    ui.run()?;
    Ok(())
}

fn format_bytes(bytes: u64) -> String {
    const UNITS: [&str; 5] = ["B", "KB", "MB", "GB", "TB"];
    let mut v = bytes as f64;
    let mut u = 0usize;
    while v >= 1024.0 && u + 1 < UNITS.len() {
        v /= 1024.0;
        u += 1;
    }
    if u == 0 {
        format!("{bytes} {}", UNITS[u])
    } else {
        format!("{:.2} {}", v, UNITS[u])
    }
}

fn ext_key(path: &Path, is_dir: bool) -> String {
    if is_dir {
        return "<carpeta>".to_string();
    }
    let ext = path
        .extension()
        .and_then(|s| s.to_str())
        .unwrap_or("")
        .trim();
    if ext.is_empty() {
        "<sin ext>".to_string()
    } else {
        format!(".{}", ext.to_lowercase())
    }
}

fn entry_name_lower(path: &Path, path_display: &str) -> String {
    let name = path
        .file_name()
        .map(|s| s.to_string_lossy())
        .unwrap_or_else(|| std::borrow::Cow::Borrowed(path_display));
    name.to_lowercase()
}

fn preview_for_paths(paths: &[PathBuf]) -> String {
    let mut preview = String::new();
    for p in paths.iter().take(50) {
        preview.push_str(&p.to_string_lossy());
        preview.push('\n');
    }
    if paths.len() > 50 {
        preview.push_str(&format!("... y {} más\n", paths.len() - 50));
    }
    preview
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct CacheHeader {
    version: u32,
    generated_at: u64,
}

#[derive(Clone, Debug)]
struct RiskContext {
    windir: String,
    program_files: String,
    program_files_x86: String,
    program_data: String,
}

fn refresh_worker(
    paths: Vec<PathBuf>,
    tx: mpsc::Sender<WorkerMsg>,
    stop: Arc<AtomicBool>,
) -> Result<()> {
    let ctx = RiskContext {
        windir: env::var("WINDIR")
            .unwrap_or_else(|_| "C:\\Windows".to_string())
            .to_lowercase(),
        program_files: env::var("ProgramFiles")
            .unwrap_or_else(|_| "C:\\Program Files".to_string())
            .to_lowercase(),
        program_files_x86: env::var("ProgramFiles(x86)")
            .unwrap_or_else(|_| "C:\\Program Files (x86)".to_string())
            .to_lowercase(),
        program_data: env::var("ProgramData")
            .unwrap_or_else(|_| "C:\\ProgramData".to_string())
            .to_lowercase(),
    };

    let mut batch = Vec::with_capacity(512);

    for path in paths {
        if stop.load(Ordering::Relaxed) {
            break;
        }

        let meta = match fs::metadata(&path) {
            Ok(m) => m,
            Err(_) => continue,
        };
        let is_dir = meta.is_dir();
        if !(meta.is_file() || is_dir) {
            continue;
        }

        let size = if is_dir { 0 } else { meta.len() };
        let ext = ext_key(&path, is_dir);
        let (risk, risk_reason_for_cache) = classify_path(&path, &ctx);
        let file_entry_reason = risk_reason_for_cache.clone();
        let path_display = path.to_string_lossy().to_string();
        let name_lower = entry_name_lower(&path, &path_display);
        let size_display = if is_dir {
            "<DIR>".to_string()
        } else {
            format_bytes(size)
        };

        batch.push(FileEntry {
            path,
            path_display,
            name_lower,
            size,
            size_display,
            ext,
            is_dir,
            risk,
            risk_label: risk_label_for(risk),
            risk_reason: file_entry_reason,
        });

        if batch.len() >= 512 {
            let send = std::mem::take(&mut batch);
            if tx.send(WorkerMsg::Batch(send)).is_err() {
                return Ok(());
            }
        }
    }

    if !batch.is_empty() {
        let _ = tx.send(WorkerMsg::Batch(batch));
    }
    let _ = tx.send(WorkerMsg::Done);
    Ok(())
}

fn scan_worker(
    roots: &[PathBuf],
    max_files: Option<usize>,
    tx: mpsc::Sender<WorkerMsg>,
    stop: Arc<AtomicBool>,
) -> Result<()> {
    let ctx = Arc::new(RiskContext {
        windir: env::var("WINDIR")
            .unwrap_or_else(|_| "C:\\Windows".to_string())
            .to_lowercase(),
        program_files: env::var("ProgramFiles")
            .unwrap_or_else(|_| "C:\\Program Files".to_string())
            .to_lowercase(),
        program_files_x86: env::var("ProgramFiles(x86)")
            .unwrap_or_else(|_| "C:\\Program Files (x86)".to_string())
            .to_lowercase(),
        program_data: env::var("ProgramData")
            .unwrap_or_else(|_| "C:\\ProgramData".to_string())
            .to_lowercase(),
    });

    let max = max_files.unwrap_or(usize::MAX);
    let total = Arc::new(AtomicUsize::new(0));

    for root in roots {
        if stop.load(Ordering::Relaxed) {
            break;
        }

        let walker = WalkBuilder::new(root)
            .follow_links(false)
            .hidden(false)
            .ignore(false)
            .git_ignore(false)
            .git_exclude(false)
            .git_global(false)
            .parents(false)
            .build_parallel();

        let tx_root = tx.clone();
        let ctx_root = ctx.clone();
        let stop_root = stop.clone();
        let total_root = total.clone();

        walker.run(|| {
            struct ThreadBatch {
                tx: mpsc::Sender<WorkerMsg>,
                batch: Vec<FileEntry>,
            }
            impl ThreadBatch {
                fn flush(&mut self) {
                    if self.batch.is_empty() {
                        return;
                    }
                    let send = std::mem::take(&mut self.batch);
                    let _ = self.tx.send(WorkerMsg::Batch(send));
                }
            }
            impl Drop for ThreadBatch {
                fn drop(&mut self) {
                    self.flush();
                }
            }

            let tx = tx_root.clone();
            let ctx = ctx_root.clone();
            let stop = stop_root.clone();
            let total = total_root.clone();
            let mut state = ThreadBatch {
                tx,
                batch: Vec::with_capacity(512),
            };

            Box::new(move |res| {
                if stop.load(Ordering::Relaxed) {
                    return WalkState::Quit;
                }

                let dent = match res {
                    Ok(d) => d,
                    Err(_) => return WalkState::Continue,
                };

                let Some(ft) = dent.file_type() else {
                    return WalkState::Continue;
                };
                if ft.is_symlink() || !(ft.is_file() || ft.is_dir()) {
                    return WalkState::Continue;
                }

                let meta = match dent.metadata() {
                    Ok(m) => m,
                    Err(_) => return WalkState::Continue,
                };

                if total.load(Ordering::Relaxed) >= max {
                    stop.store(true, Ordering::Relaxed);
                    return WalkState::Quit;
                }

                let path = dent.path().to_path_buf();
                let is_dir = meta.is_dir();
                let size = if is_dir { 0 } else { meta.len() };
                let ext = ext_key(&path, is_dir);
                let (risk, risk_reason) = classify_path(&path, &ctx);
                let path_display = path.to_string_lossy().to_string();
                let name_lower = entry_name_lower(&path, &path_display);
                let size_display = if is_dir {
                    "<DIR>".to_string()
                } else {
                    format_bytes(size)
                };

                if total.fetch_add(1, Ordering::Relaxed) >= max {
                    stop.store(true, Ordering::Relaxed);
                    return WalkState::Quit;
                }

                state.batch.push(FileEntry {
                    path,
                    path_display,
                    name_lower,
                    size,
                    size_display,
                    ext,
                    is_dir,
                    risk,
                    risk_label: risk_label_for(risk),
                    risk_reason,
                });
                if state.batch.len() >= 512 {
                    state.flush();
                }

                WalkState::Continue
            })
        });

        if stop.load(Ordering::Relaxed) {
            break;
        }
    }

    let _ = tx.send(WorkerMsg::Done);
    Ok(())
}

fn default_roots() -> Vec<PathBuf> {
    #[cfg(windows)]
    {
        windows_roots()
    }
    #[cfg(not(windows))]
    {
        vec![PathBuf::from("/")]
    }
}

#[cfg(windows)]
fn windows_roots() -> Vec<PathBuf> {
    use windows::{
        Win32::Storage::FileSystem::{GetDriveTypeW, GetLogicalDrives},
        core::PCWSTR,
    };

    let mask = unsafe { GetLogicalDrives() };
    let mut roots = Vec::new();
    for i in 0..26u8 {
        if mask & (1u32 << i) == 0 {
            continue;
        }
        let letter = (b'A' + i) as char;
        let path = format!("{letter}:\\");

        let wide: Vec<u16> = path.encode_utf16().chain(std::iter::once(0)).collect();
        let drive_type = unsafe { GetDriveTypeW(PCWSTR(wide.as_ptr())) };
        if drive_type == 2 || drive_type == 3 {
            roots.push(PathBuf::from(path));
        }
    }
    roots
}

fn storage_info() -> (u64, u64) {
    #[cfg(windows)]
    {
        windows_storage_info()
    }
    #[cfg(not(windows))]
    {
        (0, 0)
    }
}

#[cfg(windows)]
fn windows_storage_info() -> (u64, u64) {
    use windows::{
        Win32::Storage::FileSystem::{GetDiskFreeSpaceW, GetDriveTypeW, GetLogicalDrives},
        core::PCWSTR,
    };

    let mut total_sum: u64 = 0;
    let mut free_sum: u64 = 0;

    let mask = unsafe { GetLogicalDrives() };
    for i in 0..26u8 {
        if mask & (1u32 << i) == 0 {
            continue;
        }
        let letter = (b'A' + i) as char;
        let root = format!("{letter}:\\");
        let wide: Vec<u16> = root.encode_utf16().chain(std::iter::once(0)).collect();
        let drive_type = unsafe { GetDriveTypeW(PCWSTR(wide.as_ptr())) };
        if drive_type != 3 {
            continue;
        }

        let mut sectors_per_cluster: u32 = 0;
        let mut bytes_per_sector: u32 = 0;
        let mut free_clusters: u32 = 0;
        let mut total_clusters: u32 = 0;
        let ok = unsafe {
            GetDiskFreeSpaceW(
                PCWSTR(wide.as_ptr()),
                Some(&mut sectors_per_cluster),
                Some(&mut bytes_per_sector),
                Some(&mut free_clusters),
                Some(&mut total_clusters),
            )
            .is_ok()
        };
        if !ok {
            continue;
        }

        let cluster_size = sectors_per_cluster as u64 * bytes_per_sector as u64;
        total_sum = total_sum.saturating_add(total_clusters as u64 * cluster_size);
        free_sum = free_sum.saturating_add(free_clusters as u64 * cluster_size);
    }

    (total_sum, free_sum)
}

fn open_in_file_manager(path: &std::path::Path) -> std::result::Result<(), String> {
    #[cfg(windows)]
    {
        let clean_for_explorer = |p: &std::path::Path| -> String {
            let mut s = p.to_string_lossy().replace('"', "").replace('/', "\\");
            if let Some(rest) = s.strip_prefix(r"\\?\UNC\") {
                s = format!(r"\\{}", rest);
            } else if let Some(rest) = s.strip_prefix(r"\\?\") {
                s = rest.to_string();
            }
            s
        };

        if path.is_dir() {
            Command::new("explorer")
                .arg(clean_for_explorer(path))
                .spawn()
                .map_err(|e| format!("No se pudo abrir Explorer: {e}"))?;
            Ok(())
        } else {
            if !path.exists() {
                return Err(format!("El archivo no existe: {}", path.to_string_lossy()));
            }

            let p = clean_for_explorer(path);
            Command::new("explorer")
                .arg("/select,")
                .arg(p)
                .spawn()
                .map_err(|e| format!("No se pudo abrir Explorer: {e}"))?;
            Ok(())
        }
    }
    #[cfg(target_os = "macos")]
    {
        let parent = path.parent().unwrap_or(path);
        Command::new("open")
            .arg(parent)
            .spawn()
            .map_err(|e| format!("No se pudo abrir el gestor de archivos: {e}"))?;
        Ok(())
    }
    #[cfg(all(not(windows), not(target_os = "macos")))]
    {
        let parent = path.parent().unwrap_or(path);
        Command::new("xdg-open")
            .arg(parent)
            .spawn()
            .map_err(|e| format!("No se pudo abrir el gestor de archivos: {e}"))?;
        Ok(())
    }
}

#[cfg(all(test, windows))]
mod tests {
    use super::*;

    #[test]
    fn open_location_missing_file_returns_error() {
        let p = std::path::Path::new(r"C:\__para_borrar_archivos__missing__\nope.txt");
        let r = open_in_file_manager(p);
        assert!(r.is_err());
    }
}

fn risk_label_for(risk: RiskLevel) -> &'static str {
    match risk {
        RiskLevel::Ok => "OK",
        RiskLevel::Cuidado => "Cuidado",
        RiskLevel::NoBorrar => "No borrar",
    }
}

impl RiskLevel {
    fn required_phrase(self) -> &'static str {
        match self {
            RiskLevel::Ok | RiskLevel::Cuidado => "BORRAR",
            RiskLevel::NoBorrar => "BORRAR PROTEGIDO",
        }
    }
}

fn classify_path(path: &std::path::Path, ctx: &RiskContext) -> (RiskLevel, Option<String>) {
    let s = path.to_string_lossy();
    let lower = s.to_lowercase();

    let mut risk = RiskLevel::Ok;
    let mut reason: Option<String> = None;

    set_risk(
        &mut risk,
        &mut reason,
        RiskLevel::NoBorrar,
        lower.starts_with(&ctx.windir),
        "Archivo de Windows",
    );
    set_risk(
        &mut risk,
        &mut reason,
        RiskLevel::Cuidado,
        lower.starts_with(&ctx.program_files) || lower.starts_with(&ctx.program_files_x86),
        "Programa instalado (Program Files)",
    );
    set_risk(
        &mut risk,
        &mut reason,
        RiskLevel::Cuidado,
        lower.starts_with(&ctx.program_data),
        "Datos compartidos del sistema (ProgramData)",
    );

    if lower.ends_with(".sys") {
        set_risk(
            &mut risk,
            &mut reason,
            RiskLevel::NoBorrar,
            true,
            "Archivo del sistema (.sys)",
        );
    }

    if lower.starts_with(&ctx.windir) && (lower.ends_with(".dll") || lower.ends_with(".exe")) {
        set_risk(
            &mut risk,
            &mut reason,
            RiskLevel::NoBorrar,
            true,
            "Binario de Windows",
        );
    }

    #[cfg(windows)]
    {
        if let Some(attrs) = windows_file_attributes(path) {
            use windows::Win32::Storage::FileSystem::{
                FILE_ATTRIBUTE_READONLY, FILE_ATTRIBUTE_SYSTEM,
            };
            if attrs & FILE_ATTRIBUTE_SYSTEM.0 != 0 {
                set_risk(
                    &mut risk,
                    &mut reason,
                    RiskLevel::NoBorrar,
                    true,
                    "Atributo SYSTEM",
                );
            } else if attrs & FILE_ATTRIBUTE_READONLY.0 != 0 {
                set_risk(
                    &mut risk,
                    &mut reason,
                    RiskLevel::Cuidado,
                    true,
                    "Solo lectura",
                );
            }
        }
    }

    (risk, reason)
}

fn set_risk(
    risk: &mut RiskLevel,
    reason: &mut Option<String>,
    next: RiskLevel,
    cond: bool,
    msg: &str,
) {
    if !cond {
        return;
    }
    if risk_rank(next) > risk_rank(*risk) {
        *risk = next;
        *reason = Some(msg.to_string());
    } else if risk_rank(next) == risk_rank(*risk) && reason.is_none() {
        *reason = Some(msg.to_string());
    }
}

fn risk_rank(r: RiskLevel) -> u8 {
    match r {
        RiskLevel::Ok => 0,
        RiskLevel::Cuidado => 1,
        RiskLevel::NoBorrar => 2,
    }
}

#[cfg(windows)]
fn windows_file_attributes(path: &std::path::Path) -> Option<u32> {
    use std::os::windows::ffi::OsStrExt;
    use windows::{
        Win32::Storage::FileSystem::{GetFileAttributesW, INVALID_FILE_ATTRIBUTES},
        core::PCWSTR,
    };

    let wide: Vec<u16> = path
        .as_os_str()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();
    let attrs = unsafe { GetFileAttributesW(PCWSTR(wide.as_ptr())) };
    if attrs == INVALID_FILE_ATTRIBUTES {
        None
    } else {
        Some(attrs)
    }
}

fn now_epoch_seconds() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_else(|_| Duration::from_secs(0))
        .as_secs()
}

fn cache_file_path() -> Option<PathBuf> {
    cache_file_path_bin()
}

fn cache_dir() -> Option<PathBuf> {
    #[cfg(windows)]
    {
        let base = env::var_os("LOCALAPPDATA")
            .or_else(|| env::var_os("APPDATA"))
            .map(PathBuf::from)?;
        Some(base.join("para_borrar_archivos"))
    }
    #[cfg(not(windows))]
    {
        let base = env::var_os("HOME").map(PathBuf::from)?;
        Some(base.join(".cache").join("para_borrar_archivos"))
    }
}

fn cache_file_path_bin() -> Option<PathBuf> {
    Some(cache_dir()?.join("scan_cache.bin"))
}

fn cache_file_path_ndjson() -> Option<PathBuf> {
    Some(cache_dir()?.join("scan_cache.ndjson"))
}

const CACHE_BIN_MAGIC: [u8; 8] = *b"PBACACHE";
const CACHE_BIN_VERSION: u32 = 1;

fn create_cache_writer() -> Option<BufWriter<fs::File>> {
    let path = cache_file_path()?;
    if let Some(parent) = path.parent() {
        let _ = fs::create_dir_all(parent);
    }
    let file = fs::File::create(path).ok()?;
    let mut writer = BufWriter::new(file);
    writer.write_all(&CACHE_BIN_MAGIC).ok()?;
    writer.write_all(&CACHE_BIN_VERSION.to_le_bytes()).ok()?;
    writer.write_all(&now_epoch_seconds().to_le_bytes()).ok()?;
    Some(writer)
}

fn write_cache_batch(writer: &mut Option<BufWriter<fs::File>>, batch: &[FileEntry]) {
    let Some(w) = writer.as_mut() else {
        return;
    };
    for e in batch {
        let path = e.path_display.as_str();
        if write_u32(w, path.len() as u32).is_err()
            || w.write_all(path.as_bytes()).is_err()
            || write_u64(w, e.size).is_err()
            || write_u8(w, if e.is_dir { 1 } else { 0 }).is_err()
            || write_u8(w, risk_to_u8(e.risk)).is_err()
        {
            *writer = None;
            break;
        }

        match &e.risk_reason {
            Some(reason) => {
                if write_u8(w, 1).is_err()
                    || write_u32(w, reason.len() as u32).is_err()
                    || w.write_all(reason.as_bytes()).is_err()
                {
                    *writer = None;
                    break;
                }
            }
            None => {
                if write_u8(w, 0).is_err() {
                    *writer = None;
                    break;
                }
            }
        }
    }
}

fn update_ext_stats(stats: &mut HashMap<String, ExtStat>, batch: &[FileEntry]) {
    for e in batch {
        let v = stats.entry(e.ext.clone()).or_default();
        v.count = v.count.saturating_add(1);
        v.bytes = v.bytes.saturating_add(e.size);
    }
}

fn load_cache() -> (Vec<FileEntry>, Option<String>) {
    if let Some(path) = cache_file_path_bin()
        && let Ok((entries, status)) = load_cache_bin(&path)
    {
        return (entries, status);
    }

    let Some(path) = cache_file_path_ndjson() else {
        return (Vec::new(), Some("Cache: no disponible".to_string()));
    };
    let file = match fs::File::open(&path) {
        Ok(f) => f,
        Err(_) => return (Vec::new(), Some("Cache: vacío".to_string())),
    };

    let mut reader = BufReader::new(file);
    let mut first = String::new();
    if reader.read_line(&mut first).is_err() {
        return (Vec::new(), Some("Cache: inválido".to_string()));
    }
    let _header: CacheHeader = match serde_json::from_str(first.trim()) {
        Ok(h) => h,
        Err(_) => return (Vec::new(), Some("Cache: inválido".to_string())),
    };

    let mut entries = Vec::new();
    for line in reader.lines().map_while(Result::ok) {
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        let ce: CacheEntry = match serde_json::from_str(line) {
            Ok(v) => v,
            Err(_) => continue,
        };
        let path = PathBuf::from(ce.path);
        let ext = ext_key(&path, ce.is_dir);
        let path_display = path.to_string_lossy().to_string();
        let name_lower = entry_name_lower(&path, &path_display);
        let size_display = if ce.is_dir {
            "<DIR>".to_string()
        } else {
            format_bytes(ce.size)
        };
        entries.push(FileEntry {
            path,
            path_display,
            name_lower,
            size: ce.size,
            size_display,
            ext,
            is_dir: ce.is_dir,
            risk: ce.risk,
            risk_label: risk_label_for(ce.risk),
            risk_reason: ce.risk_reason,
        });
    }

    let _ = write_cache_bin_all(&entries);
    let status = Some(format!("Cache cargado: {} archivos", entries.len()));
    (entries, status)
}

fn write_u8(w: &mut BufWriter<fs::File>, v: u8) -> std::io::Result<()> {
    w.write_all(&[v])
}

fn write_u32(w: &mut BufWriter<fs::File>, v: u32) -> std::io::Result<()> {
    w.write_all(&v.to_le_bytes())
}

fn write_u64(w: &mut BufWriter<fs::File>, v: u64) -> std::io::Result<()> {
    w.write_all(&v.to_le_bytes())
}

fn read_exact_opt(reader: &mut BufReader<fs::File>, buf: &mut [u8]) -> std::io::Result<bool> {
    match reader.read_exact(buf) {
        Ok(()) => Ok(true),
        Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => Ok(false),
        Err(e) => Err(e),
    }
}

fn read_u8(reader: &mut BufReader<fs::File>) -> std::io::Result<Option<u8>> {
    let mut b = [0u8; 1];
    if !read_exact_opt(reader, &mut b)? {
        return Ok(None);
    }
    Ok(Some(b[0]))
}

fn read_u32(reader: &mut BufReader<fs::File>) -> std::io::Result<Option<u32>> {
    let mut b = [0u8; 4];
    if !read_exact_opt(reader, &mut b)? {
        return Ok(None);
    }
    Ok(Some(u32::from_le_bytes(b)))
}

fn read_u64_required(reader: &mut BufReader<fs::File>) -> std::io::Result<u64> {
    let mut b = [0u8; 8];
    reader.read_exact(&mut b)?;
    Ok(u64::from_le_bytes(b))
}

fn risk_to_u8(r: RiskLevel) -> u8 {
    match r {
        RiskLevel::Ok => 0,
        RiskLevel::Cuidado => 1,
        RiskLevel::NoBorrar => 2,
    }
}

fn risk_from_u8(v: u8) -> RiskLevel {
    match v {
        1 => RiskLevel::Cuidado,
        2 => RiskLevel::NoBorrar,
        _ => RiskLevel::Ok,
    }
}

fn load_cache_bin(path: &Path) -> std::io::Result<(Vec<FileEntry>, Option<String>)> {
    let file = fs::File::open(path)?;
    let mut reader = BufReader::new(file);

    let mut magic = [0u8; 8];
    reader.read_exact(&mut magic)?;
    if magic != CACHE_BIN_MAGIC {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "magic inválido",
        ));
    }

    let mut vb = [0u8; 4];
    reader.read_exact(&mut vb)?;
    let version = u32::from_le_bytes(vb);
    if version != CACHE_BIN_VERSION {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "versión inválida",
        ));
    }

    let _generated_at = read_u64_required(&mut reader)?;

    let mut entries: Vec<FileEntry> = Vec::new();
    loop {
        let Some(path_len) = read_u32(&mut reader)? else {
            break;
        };
        let mut path_bytes = vec![0u8; path_len as usize];
        reader.read_exact(&mut path_bytes)?;
        let path_str = String::from_utf8_lossy(&path_bytes).to_string();

        let size = read_u64_required(&mut reader)?;
        let is_dir = read_u8(&mut reader)?
            .ok_or_else(|| std::io::Error::new(std::io::ErrorKind::UnexpectedEof, "EOF is_dir"))?
            != 0;
        let risk =
            risk_from_u8(read_u8(&mut reader)?.ok_or_else(|| {
                std::io::Error::new(std::io::ErrorKind::UnexpectedEof, "EOF risk")
            })?);
        let has_reason = read_u8(&mut reader)?.ok_or_else(|| {
            std::io::Error::new(std::io::ErrorKind::UnexpectedEof, "EOF reason flag")
        })? != 0;
        let risk_reason = if has_reason {
            let len = read_u32(&mut reader)?.ok_or_else(|| {
                std::io::Error::new(std::io::ErrorKind::UnexpectedEof, "EOF reason len")
            })? as usize;
            let mut bytes = vec![0u8; len];
            reader.read_exact(&mut bytes)?;
            Some(String::from_utf8_lossy(&bytes).to_string())
        } else {
            None
        };

        let path_display = path_str.clone();
        let path = PathBuf::from(path_str);
        let ext = ext_key(&path, is_dir);
        let size_display = if is_dir {
            "<DIR>".to_string()
        } else {
            format_bytes(size)
        };
        let name_lower = entry_name_lower(&path, &path_display);
        entries.push(FileEntry {
            path,
            path_display,
            name_lower,
            size,
            size_display,
            ext,
            is_dir,
            risk,
            risk_label: risk_label_for(risk),
            risk_reason,
        });
    }

    let count = entries.len();
    Ok((entries, Some(format!("Cache cargado: {} archivos", count))))
}

fn write_cache_bin_all(entries: &[FileEntry]) -> std::io::Result<()> {
    let Some(path) = cache_file_path_bin() else {
        return Ok(());
    };
    if let Some(parent) = path.parent() {
        let _ = fs::create_dir_all(parent);
    }
    let file = fs::File::create(path)?;
    let mut writer = BufWriter::new(file);
    writer.write_all(&CACHE_BIN_MAGIC)?;
    writer.write_all(&CACHE_BIN_VERSION.to_le_bytes())?;
    writer.write_all(&now_epoch_seconds().to_le_bytes())?;
    for e in entries {
        let path = e.path_display.as_str();
        write_u32(&mut writer, path.len() as u32)?;
        writer.write_all(path.as_bytes())?;
        write_u64(&mut writer, e.size)?;
        write_u8(&mut writer, if e.is_dir { 1 } else { 0 })?;
        write_u8(&mut writer, risk_to_u8(e.risk))?;
        match &e.risk_reason {
            Some(reason) => {
                write_u8(&mut writer, 1)?;
                write_u32(&mut writer, reason.len() as u32)?;
                writer.write_all(reason.as_bytes())?;
            }
            None => {
                write_u8(&mut writer, 0)?;
            }
        }
    }
    writer.flush()?;
    Ok(())
}
