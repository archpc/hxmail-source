use crossterm::event::{
    self, DisableMouseCapture, EnableMouseCapture, Event, KeyEventKind,
};
use crossterm::execute;
use crossterm::terminal::{
    disable_raw_mode, enable_raw_mode, EnterAlternateScreen, LeaveAlternateScreen,
};
use hxmail::app::App;
use hxmail::handoff::HandoffConfig;
use hxmail_core::demo::seed_demo_store;
use hxmail_core::local_files::{default_local_data_dir, import_local_files};
use hxmail_core::store::{default_store_path, Store};
use hxmail_core::width::GlyphMode;
use ratatui::backend::CrosstermBackend;
use ratatui::Terminal;
use std::io;
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::process::Command;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

const HELP_TEXT: &str = "\
hxmail — local-first terminal mail reader for Hermes

USAGE:
  hxmail [OPTIONS]

OPTIONS:
  --db <PATH>           Path to mail.db (default: ~/Library/Application Support/hxmail/mail.db)
  --local-dir <PATH>    Directory for plain-file notes & opened marks (default: ~/Library/Application Support/hxmail/local)
  --demo                Open an isolated demo/offline synthetic mailbox in scratch
  --push                Enable background RFC 8620 JMAP SSE push watcher
  --tmux                Open or focus the lazy `hx:mail` window inside tmux
  --quit-immediate      Exit on first `q` at top level without confirmation
  -h, --help            Print help
  -V, --version         Print version

NOTE:
  On macOS `/usr/bin/mail` is the standard POSIX mailx utility; `hxmail` is the
  conflict-free command name, and `hermes-tmux mail` opens the lazy `hx:mail` window.
  To connect a real read-only Fastmail account, run:
    hxmail-sync setup-token
    hxmail-sync run
";

fn open_in_tmux_window(extra_args: &[String]) -> i32 {
    // Prefer `hermes-tmux mail` when available inside tmux
    if std::env::var_os("TMUX").is_none() {
        eprintln!("hxmail --tmux: not inside a tmux session; run `hxmail` directly.");
        return 2;
    }
    if extra_args.is_empty() {
        if let Ok(st) = Command::new("hermes-tmux").arg("mail").status() {
            if st.success() {
                return 0;
            }
        }
    }
    let exe = std::env::current_exe().unwrap_or_else(|_| PathBuf::from("hxmail"));
    let mut cmd_str = format!("exec '{}'", exe.to_string_lossy().replace('\'', "'\\''"));
    for a in extra_args {
        cmd_str.push_str(&format!(" '{}'", a.replace('\'', "'\\''")));
    }
    // Check if `hx:mail` window already exists in current session
    if let Ok(out) = Command::new("tmux")
        .args(["list-windows", "-F", "#{window_id} #{window_name}"])
        .output()
    {
        if out.status.success() {
            for line in String::from_utf8_lossy(&out.stdout).lines() {
                if let Some((wid, wname)) = line.split_once(' ') {
                    if wname == "hx:mail" {
                        let _ = Command::new("tmux").args(["select-window", "-t", wid]).status();
                        return 0;
                    }
                }
            }
        }
    }
    let st = Command::new("tmux")
        .args(["new-window", "-n", "hx:mail", &cmd_str])
        .status();
    match st {
        Ok(s) if s.success() => 0,
        _ => 1,
    }
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let mut db_path: Option<PathBuf> = None;
    let mut local_dir: Option<PathBuf> = None;
    let mut demo_flag = false;
    let mut tmux_flag = false;
    let mut quit_immediate = false;
    let mut auto_sync_arg: Option<u64> = None;
    let mut push_arg = false;
    let mut forward_args = Vec::new();

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "-h" | "--help" => {
                print!("{}", HELP_TEXT);
                return;
            }
            "-V" | "--version" => {
                println!("hxmail {}", env!("CARGO_PKG_VERSION"));
                return;
            }
            "--demo" => {
                demo_flag = true;
                forward_args.push("--demo".into());
            }
            "--push" => {
                push_arg = true;
                forward_args.push("--push".into());
            }
            "--tmux" => {
                tmux_flag = true;
            }
            "--quit-immediate" => {
                quit_immediate = true;
                forward_args.push("--quit-immediate".into());
            }
            "--db" => {
                i += 1;
                if i >= args.len() {
                    eprintln!("hxmail: --db requires a path");
                    std::process::exit(2);
                }
                db_path = Some(PathBuf::from(&args[i]));
                forward_args.push("--db".into());
                forward_args.push(args[i].clone());
            }
            "--local-dir" => {
                i += 1;
                if i >= args.len() {
                    eprintln!("hxmail: --local-dir requires a path");
                    std::process::exit(2);
                }
                local_dir = Some(PathBuf::from(&args[i]));
                forward_args.push("--local-dir".into());
                forward_args.push(args[i].clone());
            }
            "--auto-sync" => {
                i += 1;
                if i >= args.len() {
                    eprintln!("hxmail: --auto-sync requires seconds");
                    std::process::exit(2);
                }
                let secs = args[i].parse::<u64>().unwrap_or_else(|_| {
                    eprintln!("hxmail: --auto-sync must be a non-negative integer");
                    std::process::exit(2);
                });
                auto_sync_arg = Some(secs);
                forward_args.push("--auto-sync".into());
                forward_args.push(args[i].clone());
            }
            other if other.starts_with('-') => {
                eprintln!("hxmail: unknown option '{}'\nRun `hxmail --help` for usage.", other);
                std::process::exit(2);
            }
            positional => {
                db_path = Some(PathBuf::from(positional));
                forward_args.push("--db".into());
                forward_args.push(positional.into());
            }
        }
        i += 1;
    }

    if tmux_flag {
        std::process::exit(open_in_tmux_window(&forward_args));
    }

    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(1794664800);

    let (resolved_db, resolved_local) = if demo_flag && db_path.is_none() && local_dir.is_none() {
        let scratch = std::env::var("TMPDIR")
            .map(PathBuf::from)
            .unwrap_or_else(|_| {
                PathBuf::from(std::env::var("HOME").unwrap_or_else(|_| ".".into()))
                    .join(".hermes/cache/scratch")
            });
        let demo_root = scratch.join("hxmail-demo");
        let _ = std::fs::create_dir_all(&demo_root);
        let _ = std::fs::set_permissions(&demo_root, std::fs::Permissions::from_mode(0o700));
        (demo_root.join("mail.db"), demo_root.join("local"))
    } else if demo_flag {
        let scratch = std::env::var("TMPDIR")
            .map(PathBuf::from)
            .unwrap_or_else(|_| {
                PathBuf::from(std::env::var("HOME").unwrap_or_else(|_| ".".into()))
                    .join(".hermes/cache/scratch")
            });
        let demo_root = scratch.join("hxmail-demo");
        (
            db_path.unwrap_or_else(|| demo_root.join("mail.db")),
            local_dir.unwrap_or_else(|| demo_root.join("local")),
        )
    } else {
        let env_db = std::env::var("HXMAIL_DB").ok().map(PathBuf::from);
        let env_local = std::env::var("HXMAIL_LOCAL_DIR").ok().map(PathBuf::from);
        (
            db_path.or(env_db).unwrap_or_else(default_store_path),
            local_dir.or(env_local).unwrap_or_else(default_local_data_dir),
        )
    };

    let hcfg = HandoffConfig::detect_default();
    hxmail::handoff::sweep_stale_run_dirs(
        &hcfg.scratch_dir,
        std::time::Duration::from_secs(15 * 60),
    );

    let store = if resolved_db.exists() {
        match Store::open_ui(&resolved_db) {
            Ok(s) => s,
            Err(e) => {
                eprintln!(
                    "hxmail: cannot open store at {}:\n  {}\nIf the store is corrupt, stop sync/mail, delete mail.db, run `hxmail-sync run`, and your notes in {} will be re-imported.",
                    resolved_db.display(),
                    e,
                    resolved_local.display()
                );
                std::process::exit(1);
            }
        }
    } else {
        let token_present = !demo_flag && App::probe_token_status() == "present";
        match Store::open_rw(&resolved_db) {
            Ok(s) => {
                if token_present {
                    let _ = s.put_mailboxes(&[(
                        "mb-inbox".to_string(),
                        "Inbox".to_string(),
                        Some("inbox".to_string()),
                        None,
                        10,
                    )]);
                    let _ = s.set_sync_note("demo_mode", "0");
                    let _ = s.set_sync_note(
                        "last_status",
                        "Fastmail token configured · press U or run `hxmail-sync run` to sync",
                    );
                } else if let Err(e) = seed_demo_store(&s, now) {
                    eprintln!("hxmail: failed to seed offline demo store: {}", e);
                    std::process::exit(1);
                }
                s
            }
            Err(e) => {
                eprintln!("hxmail: cannot initialize store at {}: {}", resolved_db.display(), e);
                std::process::exit(1);
            }
        }
    };

    // Re-import any plain-file notes/opened marks on startup if store was freshly rebuilt
    let _ = import_local_files(&resolved_local, &store);

    let glyph_mode = GlyphMode::detect();
    let mut app = match App::new(store, resolved_local, hcfg, glyph_mode) {
        Ok(a) => a,
        Err(e) => {
            eprintln!("hxmail: failed to load mailbox state: {}", e);
            std::process::exit(1);
        }
    };
    app.quit_without_confirm = quit_immediate;
    if let Some(secs) = auto_sync_arg {
        app.auto_sync_secs = secs;
    }
    if push_arg {
        app.push_enabled = true;
    }

    // Install panic hook so raw mode and alternate screen are ALWAYS restored
    let orig_hook = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        let _ = disable_raw_mode();
        let _ = execute!(io::stdout(), DisableMouseCapture, LeaveAlternateScreen);
        orig_hook(info);
    }));

    if let Err(e) = run_tui(&mut app) {
        eprintln!("hxmail: terminal error: {}", e);
        std::process::exit(1);
    }
}

fn run_tui(app: &mut App) -> io::Result<()> {
    enable_raw_mode()?;
    let mut stdout = io::stdout();
    execute!(stdout, EnterAlternateScreen, EnableMouseCapture)?;
    let backend = CrosstermBackend::new(stdout);
    let mut terminal = Terminal::new(backend)?;

    let res = event_loop(&mut terminal, app);

    let _ = disable_raw_mode();
    let _ = execute!(
        terminal.backend_mut(),
        DisableMouseCapture,
        LeaveAlternateScreen
    );
    let _ = terminal.show_cursor();
    res
}

#[cfg(target_os = "freebsd")]
fn make_kevent(ident: usize, filter: i16, flags: u16, fflags: u32, data: isize) -> libc::kevent {
    libc::kevent {
        ident,
        filter,
        flags,
        fflags,
        data: data as i64,
        udata: std::ptr::null_mut(),
        ext: [0; 4],
    }
}

#[cfg(not(target_os = "freebsd"))]
fn make_kevent(ident: usize, filter: i16, flags: u16, fflags: u32, data: isize) -> libc::kevent {
    libc::kevent {
        ident,
        filter,
        flags,
        fflags,
        data,
        udata: std::ptr::null_mut(),
    }
}

#[cfg(target_os = "macos")]
fn open_vnode_watch(path: &std::path::Path) -> Option<std::fs::File> {
    use std::os::unix::fs::OpenOptionsExt;
    std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_EVTONLY | libc::O_CLOEXEC)
        .open(path)
        .ok()
}

#[cfg(not(target_os = "macos"))]
fn open_vnode_watch(path: &std::path::Path) -> Option<std::fs::File> {
    use std::os::unix::fs::OpenOptionsExt;
    std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_CLOEXEC)
        .open(path)
        .ok()
}

fn next_timer_ms(app: &App) -> Option<i64> {
    if app.has_background_work() {
        return Some(80);
    }
    let mut best: Option<i64> = None;
    if app.push_enabled && !app.sync_summary.demo_mode && app.push_watcher.is_none() {
        if let Some(restart_at) = app.push_restart_at {
            let rem = restart_at.saturating_duration_since(std::time::Instant::now());
            best = Some((rem.as_millis() as i64).max(1));
        }
    }
    if app.auto_sync_secs > 0
        && !app.sync_summary.demo_mode
        && app.active_sync.is_none()
        && app.push_watcher.is_none()
    {
        let rem = app
            .last_auto_sync_at
            .map(|t| Duration::from_secs(app.auto_sync_secs).saturating_sub(t.elapsed()))
            .unwrap_or(Duration::ZERO);
        let auto_ms = (rem.as_millis() as i64).max(1);
        best = Some(best.map_or(auto_ms, |b| b.min(auto_ms)));
    }
    best
}

fn event_loop(
    terminal: &mut Terminal<CrosstermBackend<io::Stdout>>,
    app: &mut App,
) -> io::Result<()> {
    use std::os::unix::io::AsRawFd;

    let mut wake_fds = [0 as libc::c_int; 2];
    let has_pipe = unsafe { libc::pipe(wake_fds.as_mut_ptr()) } == 0;
    if has_pipe {
        unsafe {
            let _ = libc::fcntl(wake_fds[0], libc::F_SETFL, libc::O_NONBLOCK);
            let _ = libc::fcntl(wake_fds[1], libc::F_SETFL, libc::O_NONBLOCK);
            let _ = libc::fcntl(wake_fds[0], libc::F_SETFD, libc::FD_CLOEXEC);
            let _ = libc::fcntl(wake_fds[1], libc::F_SETFD, libc::FD_CLOEXEC);
        }
        app.wake_notifier.set_fd(wake_fds[1]);
    }
    app.ensure_push_watcher();

    let mut kq = unsafe { libc::kqueue() };
    if kq >= 0 {
        unsafe {
            let _ = libc::fcntl(kq, libc::F_SETFD, libc::FD_CLOEXEC);
        }
        let mut regs = vec![
            make_kevent(libc::STDIN_FILENO as usize, libc::EVFILT_READ, libc::EV_ADD, 0, 0),
            make_kevent(libc::SIGWINCH as usize, libc::EVFILT_SIGNAL, libc::EV_ADD, 0, 0),
        ];
        if has_pipe {
            regs.push(make_kevent(
                wake_fds[0] as usize,
                libc::EVFILT_READ,
                libc::EV_ADD,
                0,
                0,
            ));
        }
        let reg_rc = unsafe {
            libc::kevent(
                kq,
                regs.as_ptr(),
                regs.len() as libc::c_int,
                std::ptr::null_mut(),
                0,
                std::ptr::null(),
            )
        };
        if reg_rc < 0 {
            unsafe { libc::close(kq) };
            kq = -1;
        }
    }

    let wal_path = std::path::PathBuf::from(format!("{}-wal", app.store.path.display()));
    let (mut vnode_file, mut watching_wal) = match open_vnode_watch(&wal_path) {
        Some(f) => (Some(f), true),
        None => (open_vnode_watch(&app.store.path), false),
    };

    if kq >= 0 {
        if let Some(ref f) = vnode_file {
            let kev = make_kevent(
                f.as_raw_fd() as usize,
                libc::EVFILT_VNODE,
                libc::EV_ADD | libc::EV_CLEAR,
                libc::NOTE_WRITE | libc::NOTE_EXTEND | libc::NOTE_RENAME | libc::NOTE_DELETE,
                0,
            );
            unsafe {
                let _ = libc::kevent(kq, &kev, 1, std::ptr::null_mut(), 0, std::ptr::null());
            }
        }
    }

    let mut dirty = true;
    let mut last_store_reload = std::time::Instant::now() - Duration::from_secs(1);
    let res = (|| -> io::Result<()> {
        loop {
            if dirty {
                terminal.draw(|f| app.draw(f))?;
                dirty = false;
            }

            if kq < 0 {
                // Safety fallback if kqueue creation failed.
                let timeout = next_timer_ms(app)
                    .map(|ms| Duration::from_millis(ms as u64))
                    .unwrap_or_else(|| Duration::from_secs(5));
                if event::poll(timeout)? {
                    loop {
                        match event::read()? {
                            Event::Key(k) if k.kind == KeyEventKind::Press => {
                                dirty = true;
                                if !app.handle_key(k) {
                                    return Ok(());
                                }
                            }
                            Event::Mouse(m) => {
                                let sz = terminal.size()?;
                                app.handle_mouse(m, sz.width, sz.height);
                                dirty = true;
                            }
                            Event::Resize(_, _) => {
                                dirty = true;
                            }
                            _ => {}
                        }
                        if app.should_quit || !event::poll(Duration::ZERO)? {
                            break;
                        }
                    }
                }
                if app.should_quit {
                    return Ok(());
                }
                if app.poll_background_tasks() {
                    dirty = true;
                }
                let prev_dv = app.last_data_version;
                app.poll_store_changes();
                if app.last_data_version != prev_dv {
                    dirty = true;
                }
                continue;
            }

            // Arm one-shot EVFILT_TIMER ONLY when a background or auto-sync deadline exists.
            // When idle (or push-idle), zero timers are armed -> 0 wakeups/sec.
            if let Some(ms) = next_timer_ms(app) {
                #[cfg(target_os = "macos")]
                let (fflags, data) = (libc::NOTE_BACKGROUND, ms as isize);
                #[cfg(not(target_os = "macos"))]
                let (fflags, data) = (0u32, ms as isize);
                let kev = make_kevent(
                    1,
                    libc::EVFILT_TIMER,
                    libc::EV_ADD | libc::EV_ONESHOT,
                    fflags,
                    data,
                );
                unsafe {
                    let _ = libc::kevent(kq, &kev, 1, std::ptr::null_mut(), 0, std::ptr::null());
                }
            }

            let mut out_evs: [libc::kevent; 8] = unsafe { std::mem::zeroed() };
            let n = unsafe {
                libc::kevent(
                    kq,
                    std::ptr::null(),
                    0,
                    out_evs.as_mut_ptr(),
                    out_evs.len() as libc::c_int,
                    std::ptr::null(),
                )
            };
            if n < 0 {
                let err = io::Error::last_os_error();
                if err.kind() == io::ErrorKind::Interrupted {
                    continue;
                }
                return Err(err);
            }

            let mut check_wake = false;
            let mut check_vnode = false;
            let mut vnode_reopen = false;

            for ev in &out_evs[..n as usize] {
                if has_pipe && ev.filter == libc::EVFILT_READ && ev.ident == wake_fds[0] as usize {
                    check_wake = true;
                } else if ev.filter == libc::EVFILT_VNODE {
                    check_vnode = true;
                    if (ev.fflags & (libc::NOTE_RENAME | libc::NOTE_DELETE)) != 0 {
                        vnode_reopen = true;
                    }
                }
            }

            if check_wake && has_pipe {
                let mut buf = [0u8; 64];
                loop {
                    let r = unsafe { libc::read(wake_fds[0], buf.as_mut_ptr() as *mut libc::c_void, buf.len()) };
                    if r <= 0 {
                        break;
                    }
                }
            }

            if event::poll(Duration::ZERO)? {
                loop {
                    match event::read()? {
                        Event::Key(k) if k.kind == KeyEventKind::Press => {
                            dirty = true;
                            if !app.handle_key(k) {
                                return Ok(());
                            }
                        }
                        Event::Mouse(m) => {
                            let sz = terminal.size()?;
                            app.handle_mouse(m, sz.width, sz.height);
                            dirty = true;
                        }
                        Event::Resize(_, _) => {
                            dirty = true;
                        }
                        _ => {}
                    }
                    if app.should_quit || !event::poll(Duration::ZERO)? {
                        break;
                    }
                }
            }

            if app.should_quit {
                return Ok(());
            }

            if app.poll_background_tasks() {
                dirty = true;
            }

            if check_vnode && last_store_reload.elapsed() >= Duration::from_millis(150) {
                last_store_reload = std::time::Instant::now();
                let prev_dv = app.last_data_version;
                app.poll_store_changes();
                if app.last_data_version != prev_dv {
                    dirty = true;
                }
                if vnode_reopen || (!watching_wal && wal_path.exists()) {
                    let (nf, is_wal) = match open_vnode_watch(&wal_path) {
                        Some(f) => (Some(f), true),
                        None => (open_vnode_watch(&app.store.path), false),
                    };
                    if let Some(f) = nf {
                        watching_wal = is_wal;
                        let kev = make_kevent(
                            f.as_raw_fd() as usize,
                            libc::EVFILT_VNODE,
                            libc::EV_ADD | libc::EV_CLEAR,
                            libc::NOTE_WRITE | libc::NOTE_EXTEND | libc::NOTE_RENAME | libc::NOTE_DELETE,
                            0,
                        );
                        vnode_file = Some(f);
                        unsafe {
                            let _ = libc::kevent(kq, &kev, 1, std::ptr::null_mut(), 0, std::ptr::null());
                        }
                    }
                }
            }
        }
    })();

    app.wake_notifier.clear_fd();
    if kq >= 0 {
        unsafe { libc::close(kq) };
    }
    if has_pipe {
        unsafe {
            libc::close(wake_fds[0]);
            libc::close(wake_fds[1]);
        }
    }
    res
}
