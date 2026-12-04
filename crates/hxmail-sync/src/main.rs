//! `hxmail-sync` CLI: one-shot sync, status, token setup, verification.

use hxmail_core::demo::seed_demo_store;
use hxmail_core::store::{default_store_path, Store};
use hxmail_sync::jmap::RequestLogger;
use hxmail_sync::watch::{canonical_lock_path, make_watch_handle, run_watch, WatchConfig};
use hxmail_sync::{keychain, Engine, JmapClient, SyncError, DEFAULT_SESSION_URL};
use std::fs::OpenOptions;
use std::io::{BufRead, IsTerminal, Read, Write};
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::os::unix::io::{AsRawFd, RawFd};
use std::path::{Path, PathBuf};
use std::rc::Rc;
use std::sync::atomic::{AtomicI32, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

const EXIT_NO_TOKEN: i32 = 3;
const EXIT_SYNC_LOCKED: i32 = 4;

struct SyncFileLock {
    _file: std::fs::File,
}

impl SyncFileLock {
    fn try_acquire(store_path: &Path) -> Result<Option<Self>, std::io::Error> {
        if let Some(parent) = store_path.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent)?;
                let _ = std::fs::set_permissions(parent, std::fs::Permissions::from_mode(0o700));
            }
        }
        let lock_path = canonical_lock_path(store_path);
        let file = OpenOptions::new()
            .create(true)
            .read(true)
            .write(true)
            .truncate(false)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW)
            .open(&lock_path)?;
        let rc = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
        if rc == 0 {
            Ok(Some(Self { _file: file }))
        } else {
            let err = std::io::Error::last_os_error();
            if err.raw_os_error() == Some(libc::EWOULDBLOCK)
                || err.raw_os_error() == Some(libc::EAGAIN)
            {
                Ok(None)
            } else {
                Err(err)
            }
        }
    }
}

struct Args {
    store: PathBuf,
    session: String,
    id_page: usize,
    progress: bool,
    ping_secs: u64,
    poll_fallback_secs: u64,
    command: String,
}

fn usage() {
    eprintln!(
        "usage: hxmail-sync [--store|--db PATH] [--session URL] [--id-page N] [--ping-secs N] [--poll-fallback-secs N] [--progress] <command>\n\
         commands: run, watch, status, setup-token, token-status, verify, verify-readonly, seed-demo, reindex"
    );
}

fn parse_args() -> Result<Args, String> {
    let mut store = std::env::var("HXMAIL_DB")
        .ok()
        .map(PathBuf::from)
        .unwrap_or_else(default_store_path);
    let mut session = DEFAULT_SESSION_URL.to_string();
    let mut id_page = hxmail_sync::engine::DEFAULT_ID_PAGE;
    let mut progress = false;
    let mut ping_secs = 60u64;
    let mut poll_fallback_secs = 300u64;
    let mut command = None;
    let mut it = std::env::args().skip(1);
    while let Some(arg) = it.next() {
        match arg.as_str() {
            "--store" | "--db" => {
                store = PathBuf::from(it.next().ok_or("--store/--db needs a value")?);
            }
            "--session" => {
                session = it.next().ok_or("--session needs a value")?;
            }
            "--id-page" => {
                id_page = it
                    .next()
                    .ok_or("--id-page needs a value")?
                    .parse()
                    .map_err(|_| "--id-page must be a number")?;
            }
            "--ping-secs" => {
                ping_secs = it
                    .next()
                    .ok_or("--ping-secs needs a value")?
                    .parse()
                    .map_err(|_| "--ping-secs must be a number")?;
            }
            "--poll-fallback-secs" => {
                poll_fallback_secs = it
                    .next()
                    .ok_or("--poll-fallback-secs needs a value")?
                    .parse()
                    .map_err(|_| "--poll-fallback-secs must be a number")?;
            }
            "--progress" => {
                progress = true;
            }
            "-h" | "--help" => {
                usage();
                std::process::exit(0);
            }
            other if other.starts_with('-') => return Err(format!("unknown option {other}")),
            other => {
                if command.is_some() {
                    return Err("only one command may be given".into());
                }
                command = Some(other.to_string());
            }
        }
    }
    Ok(Args {
        store,
        session,
        id_page,
        progress,
        ping_secs,
        poll_fallback_secs,
        command: command.ok_or("missing command")?,
    })
}

fn now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

/// Read a token from the terminal with echo disabled, or from stdin when it is
/// piped. The value never appears in argv, the environment, or output.
fn read_secret() -> std::io::Result<String> {
    let stdin = std::io::stdin();
    if stdin.is_terminal() {
        let fd = libc::STDIN_FILENO;
        let mut original: libc::termios = unsafe { std::mem::zeroed() };
        if unsafe { libc::tcgetattr(fd, &mut original) } == 0 {
            eprint!("Fastmail read-only token: ");
            let _ = std::io::stderr().flush();
            let mut quiet = original;
            quiet.c_lflag &= !libc::ECHO;
            unsafe { libc::tcsetattr(fd, libc::TCSANOW, &quiet) };
            let mut line = String::new();
            let read = stdin.lock().read_line(&mut line);
            unsafe { libc::tcsetattr(fd, libc::TCSANOW, &original) };
            eprintln!();
            read?;
            return Ok(line.trim_end_matches(['\r', '\n']).to_string());
        }
    }
    let mut line = String::new();
    stdin.lock().read_line(&mut line)?;
    Ok(line.trim_end_matches(['\r', '\n']).to_string())
}

fn record_no_token(store_path: &Path) {
    if store_path.exists() {
        if let Ok(store) = Store::open_ui(store_path) {
            let _ = store.set_sync_note(
                "last_status",
                "no token configured (run: hxmail-sync setup-token)",
            );
        }
    }
}

static WATCH_SIG_WR_FD: AtomicI32 = AtomicI32::new(-1);

extern "C" fn watch_sig_handler(sig: libc::c_int) {
    let fd = WATCH_SIG_WR_FD.load(Ordering::Relaxed);
    if fd >= 0 {
        let byte: u8 = match sig {
            libc::SIGUSR1 => b'u',
            _ => b's',
        };
        unsafe {
            let _ = libc::write(fd, &byte as *const u8 as *const libc::c_void, 1);
        }
    }
}

fn run_watch_cmd(args: &Args) -> i32 {
    let token = match keychain::read_token() {
        Ok(t) => t,
        Err(err) => {
            record_no_token(&args.store);
            eprintln!("error: {err}");
            return EXIT_NO_TOKEN;
        }
    };
    let store = match Store::open_rw(&args.store) {
        Ok(s) => Rc::new(s),
        Err(err) => {
            eprintln!("cannot open store: {err}");
            return 1;
        }
    };
    let logger: Rc<dyn RequestLogger> = store.clone();
    let client = JmapClient::new(&args.session, &token).with_logger(logger);
    let mut engine = Engine::new(store, client);
    engine.id_page = args.id_page;
    if args.progress {
        engine.on_progress = Some(Box::new(|p| {
            if let Ok(line) = serde_json::to_string(p) {
                eprintln!("@@progress {line}");
            }
        }));
    }

    let handle = make_watch_handle();
    let mut fds = [0 as RawFd; 2];
    if unsafe { libc::pipe(fds.as_mut_ptr()) } == 0 {
        unsafe {
            let _ = libc::fcntl(fds[1], libc::F_SETFL, libc::O_NONBLOCK);
            let _ = libc::fcntl(fds[0], libc::F_SETFD, libc::FD_CLOEXEC);
            let _ = libc::fcntl(fds[1], libc::F_SETFD, libc::FD_CLOEXEC);
        }
        WATCH_SIG_WR_FD.store(fds[1], Ordering::Release);
        unsafe {
            libc::signal(libc::SIGTERM, watch_sig_handler as *const () as libc::sighandler_t);
            libc::signal(libc::SIGINT, watch_sig_handler as *const () as libc::sighandler_t);
            libc::signal(libc::SIGUSR1, watch_sig_handler as *const () as libc::sighandler_t);
        }
        let sig_handle = handle.clone();
        let rd_fd = fds[0];
        let _ = std::thread::Builder::new()
            .name("hxmail-watch-sig".into())
            .spawn(move || {
                let mut file =
                    unsafe { <std::fs::File as std::os::unix::io::FromRawFd>::from_raw_fd(rd_fd) };
                let mut buf = [0u8; 32];
                loop {
                    match file.read(&mut buf) {
                        Ok(0) | Err(_) => break,
                        Ok(n) => {
                            for &b in &buf[..n] {
                                if b == b'u' {
                                    sig_handle.trigger_sync();
                                } else {
                                    sig_handle.stop();
                                    return;
                                }
                            }
                        }
                    }
                }
            });
    }

    let cfg = WatchConfig {
        ping_secs: args.ping_secs.max(10),
        poll_fallback_secs: args.poll_fallback_secs.max(10),
        ..WatchConfig::default()
    };
    let res = run_watch(&mut engine, &args.store, cfg, handle.clone(), args.progress);
    handle.stop();
    let wr_fd = WATCH_SIG_WR_FD.swap(-1, Ordering::AcqRel);
    if wr_fd >= 0 {
        unsafe {
            libc::close(wr_fd);
        }
    }
    match res {
        Ok(()) => 0,
        Err(SyncError::Auth) => {
            eprintln!("error: authentication rejected");
            2
        }
        Err(SyncError::HostMismatch) => {
            eprintln!("error: origin mismatch");
            5
        }
        Err(err) => {
            eprintln!("watch error: {err}");
            1
        }
    }
}

fn main() {
    let args = match parse_args() {
        Ok(a) => a,
        Err(msg) => {
            eprintln!("{msg}");
            usage();
            std::process::exit(2);
        }
    };

    let code = match args.command.as_str() {
        "setup-token" => match read_secret() {
            Ok(secret) => match keychain::store_token(&secret) {
                Ok(()) => {
                    println!(
                        "stored token for service {} account {}",
                        keychain::SERVICE,
                        keychain::ACCOUNT
                    );
                    0
                }
                Err(err) => {
                    eprintln!("could not store token: {err}");
                    1
                }
            },
            Err(err) => {
                eprintln!("could not read token: {err}");
                1
            }
        },
        "token-status" => {
            let status = keychain::token_status();
            println!("{status}");
            if matches!(status, keychain::TokenStatus::Error(_)) {
                1
            } else {
                0
            }
        }
        "status" => match Store::open_ui(&args.store) {
            Ok(store) => match store.sync_status_summary(now()) {
                Ok(summary) => {
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&summary)
                            .unwrap_or_else(|_| "{\"error\":\"status unavailable\"}".into())
                    );
                    0
                }
                Err(err) => {
                    eprintln!("could not read status: {err}");
                    1
                }
            },
            Err(err) => {
                eprintln!("no usable store at {}: {err}", args.store.display());
                1
            }
        },
        "run" => {
            let _sync_lock = match SyncFileLock::try_acquire(&args.store) {
                Ok(Some(guard)) => guard,
                Ok(None) => {
                    eprintln!("sync already in progress");
                    std::process::exit(EXIT_SYNC_LOCKED);
                }
                Err(err) => {
                    eprintln!("cannot acquire sync lock for {}: {err}", args.store.display());
                    std::process::exit(1);
                }
            };
            let token = match keychain::read_token() {
                Ok(t) => t,
                Err(err) => {
                    record_no_token(&args.store);
                    match err {
                        keychain::KeychainError::Missing | keychain::KeychainError::Locked => {
                            eprintln!("no token configured (run: hxmail-sync setup-token)");
                        }
                        other => eprintln!("no token configured: {other}"),
                    }
                    std::process::exit(EXIT_NO_TOKEN);
                }
            };
            let store = match Store::open_rw(&args.store) {
                Ok(s) => Rc::new(s),
                Err(err) => {
                    eprintln!("cannot open store {}: {err}", args.store.display());
                    std::process::exit(1);
                }
            };
            let logger: Rc<dyn RequestLogger> = store.clone();
            let client = JmapClient::new(&args.session, &token).with_logger(logger);
            let mut engine = Engine::new(store.clone(), client);
            engine.id_page = args.id_page;
            if args.progress {
                engine.on_progress = Some(Box::new(|p| {
                    if let Ok(line) = serde_json::to_string(p) {
                        eprintln!("@@progress {line}");
                    }
                }));
            }
            match engine.run() {
                Ok(summary) => {
                    println!(
                        "{}",
                        serde_json::to_string(&summary).unwrap_or_else(|_| "{}".into())
                    );
                    0
                }
                Err(err) => {
                    let text = format!("error: {err}");
                    let _ = store.set_sync_note(
                        "last_status",
                        &hxmail_core::sanitize::sanitize_single_line(&text),
                    );
                    eprintln!("sync failed: {err}");
                    if matches!(err, SyncError::Auth) {
                        2
                    } else {
                        1
                    }
                }
            }
        }
        "verify" => {
            let token = match keychain::read_token() {
                Ok(t) => t,
                Err(err) => {
                    eprintln!("no token configured (run: hxmail-sync setup-token): {err}");
                    std::process::exit(EXIT_NO_TOKEN);
                }
            };
            let mut client = JmapClient::new(&args.session, &token);
            match client.verify_session_read() {
                Ok(info) => {
                    let ro = match info.is_read_only {
                        Some(true) => "true",
                        Some(false) => "false",
                        None => "unknown",
                    };
                    println!(
                        "connection verified: account={} isReadOnly={ro}",
                        info.account
                    );
                    0
                }
                Err(err) => {
                    eprintln!("connection verification failed: {err}");
                    1
                }
            }
        }
        "verify-readonly" => {
            let token = match keychain::read_token() {
                Ok(t) => t,
                Err(err) => {
                    eprintln!("no token configured (run: hxmail-sync setup-token): {err}");
                    std::process::exit(EXIT_NO_TOKEN);
                }
            };
            let mut client = JmapClient::new(&args.session, &token);
            match client.verify_readonly_server() {
                Ok(()) => {
                    println!("read-only verified: the server rejected Email/set");
                    0
                }
                Err(err) => {
                    eprintln!("read-only verification failed: {err}");
                    1
                }
            }
        }
        "watch" => run_watch_cmd(&args),
        "seed-demo" => {
            let _lock = match SyncFileLock::try_acquire(&args.store) {
                Ok(Some(lock)) => lock,
                Ok(None) => {
                    eprintln!("another sync is already running for {}", args.store.display());
                    std::process::exit(EXIT_SYNC_LOCKED);
                }
                Err(err) => {
                    eprintln!("cannot acquire sync lock: {err}");
                    std::process::exit(1);
                }
            };
            match Store::open_rw(&args.store) {
                Ok(store) => match seed_demo_store(&store, now()) {
                    Ok(()) => {
                        println!("seeded demo store at {}", args.store.display());
                        0
                    }
                    Err(err) => {
                        eprintln!("could not seed demo store: {err}");
                        1
                    }
                },
                Err(err) => {
                    eprintln!("cannot open store: {err}");
                    1
                }
            }
        }
        "reindex" => {
            let _lock = match SyncFileLock::try_acquire(&args.store) {
                Ok(Some(lock)) => lock,
                Ok(None) => {
                    eprintln!("another sync is already running for {}", args.store.display());
                    std::process::exit(EXIT_SYNC_LOCKED);
                }
                Err(err) => {
                    eprintln!("cannot acquire sync lock: {err}");
                    std::process::exit(1);
                }
            };
            match Store::open_rw(&args.store) {
                Ok(store) => match store.reindex() {
                    Ok(()) => {
                        println!("search index rebuilt");
                        0
                    }
                    Err(err) => {
                        eprintln!("reindex failed: {err}");
                        1
                    }
                },
                Err(err) => {
                    eprintln!("cannot open store: {err}");
                    1
                }
            }
        }
        other => {
            eprintln!("unknown command {other}");
            usage();
            2
        }
    };
    std::process::exit(code);
}
