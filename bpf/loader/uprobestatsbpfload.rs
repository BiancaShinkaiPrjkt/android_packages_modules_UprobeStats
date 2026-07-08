/*
 * Copyright (C) 2026 The Android Open Source Project
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *      http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

//! BPF loader for UprobeStats

use android_ids::AID_UPROBESTATS;
use android_logger::AndroidLogger;
use anyhow::{Result, anyhow};
use command_fds::inherited::{init_inherited_fds, take_fd_ownership};
use libbpf_rs_uprobestats::{AsRawLibbpf, MapCore, ObjectBuilder, PrintLevel, set_print};
use libc::{S_IRGRP, S_IRUSR, S_IRWXG, S_IRWXU, S_IWGRP, S_IWUSR};
use log::{Level, LevelFilter, Log, Metadata, Record, SetLoggerError, debug, error, info};
use nix::fcntl::{F_GETFD, F_SETFD, FdFlag, fcntl};
use nix::unistd::execve;
use rustutils::android::system_properties;
use std::ffi::CString;
use std::fs::{self, File, Permissions};
use std::io::Write;
use std::os::unix::fs::{PermissionsExt, chown};
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::{env, panic};
use uprobestats_flags_rust as flags;

enum KernelLevel {
    ERR = 3,
    WARNING = 4,
    INFO = 6,
    DEBUG = 7,
}

fn level_to_kern_level(level: &Level) -> u8 {
    (match level {
        Level::Error => KernelLevel::ERR,
        Level::Warn => KernelLevel::WARNING,
        Level::Info => KernelLevel::INFO,
        Level::Debug => KernelLevel::DEBUG,
        Level::Trace => KernelLevel::DEBUG,
    }) as u8
}

/// A logger implementation to enable bpfloader to write to kmsg on error as
/// bpfloader runs at early init prior to the availability of standard Android
/// logging.
pub struct BpfKmsgLogger {
    log_level: LevelFilter,
    tag: String,
    kmsg_writer: Arc<Mutex<Box<dyn Write + Send>>>,
    a_logger: AndroidLogger,
}

impl Log for BpfKmsgLogger {
    fn enabled(&self, metadata: &Metadata) -> bool {
        metadata.level() <= self.log_level || self.a_logger.enabled(metadata)
    }

    fn log(&self, record: &Record) {
        if !self.enabled(record.metadata()) {
            return;
        }

        if record.metadata().level() <= self.log_level {
            let mut writer = self.kmsg_writer.lock().unwrap();
            let _ = writeln!(
                writer,
                "<{}>{}: {}",
                level_to_kern_level(&record.level()),
                self.tag,
                record.args()
            );
            let _ = writer.flush();
        }
        self.a_logger.log(record);
    }

    fn flush(&self) {
        self.a_logger.flush();
    }
}

impl BpfKmsgLogger {
    /// Initialize the logger
    pub fn init(kmsg_file: File) -> Result<(), SetLoggerError> {
        let alog_level = LevelFilter::Debug;
        let kmsg_level = LevelFilter::Info;

        let log_config = android_logger::Config::default()
            .with_tag("UprobeStatsBpfLoad-rs")
            .with_max_level(alog_level)
            .with_log_buffer(android_logger::LogId::Main)
            .format(|buf, record| writeln!(buf, "{}", record.args()));

        let writer: Box<dyn Write + Send> = Box::new(kmsg_file);
        log::set_max_level(std::cmp::max(alog_level, kmsg_level));
        log::set_boxed_logger(Box::new(BpfKmsgLogger {
            log_level: kmsg_level,
            tag: "UprobeStatsBpfLoad-rs".to_string(),
            kmsg_writer: Arc::new(Mutex::new(writer)),
            a_logger: AndroidLogger::new(log_config),
        }))
    }
}

fn libbpf_print(level: PrintLevel, msg: String) {
    match level {
        PrintLevel::Warn => error!("libbpf: {msg}"),
        PrintLevel::Info => info!("libbpf: {msg}"),
        PrintLevel::Debug => debug!("libbpf: {msg}"),
    }
}

const PERM_GRW: libc::mode_t = S_IRUSR | S_IWUSR | S_IRGRP | S_IWGRP;
const PERM_UGR: libc::mode_t = S_IRUSR | S_IRGRP;

const BPF_FS_PATH: &str = "/sys/fs/bpf/uprobestats/";

// These are internal ELF sections used by libbpf to load global constants
// or runtime configs (like .kconfig). While libbpf must convert them into maps
// for the load process, they are just implementation details not needed
// by the daemon after startup.
//
// We skip pinning them to keep the filesystem clean and ensure we only
// expose the actual data maps we intend to interact with.
const OPTIONAL_SEC: &[&str] = &[".data", ".kconfig", ".rodata"];

struct MapDesc {
    name: &'static str,
    min_kver: Option<u32>,
    max_kver: Option<u32>,
}

struct ProgDesc {
    name: &'static str,
    min_kver: Option<u32>,
    max_kver: Option<u32>,
}

struct BpfFileDesc {
    filename: &'static str,
    maps: &'static [MapDesc],
    progs: &'static [ProgDesc],
}

fn get_file_vec() -> Vec<BpfFileDesc> {
    let mut files = vec![
        BpfFileDesc { filename: "Accessibility.bpf", maps: &[], progs: &[] },
        BpfFileDesc { filename: "Binder.bpf", maps: &[], progs: &[] },
        BpfFileDesc { filename: "BitmapAllocation.bpf", maps: &[], progs: &[] },
        BpfFileDesc { filename: "DisruptiveApp.bpf", maps: &[], progs: &[] },
        BpfFileDesc { filename: "GenericInstrumentation.bpf", maps: &[], progs: &[] },
        BpfFileDesc { filename: "KeepAlive.bpf", maps: &[], progs: &[] },
        BpfFileDesc { filename: "NfcTransceive.bpf", maps: &[], progs: &[] },
        BpfFileDesc { filename: "ProcessManagement.bpf", maps: &[], progs: &[] },
    ];

    if system_properties::read_bool("ro.debuggable", false).unwrap_or(false) {
        files.push(BpfFileDesc { filename: "ArtTest.bpf", maps: &[], progs: &[] });
    }

    if flags::generic_instrumentation() {
        files.push(BpfFileDesc { filename: "GenericInstrumentationV2.bpf", maps: &[], progs: &[] });
    }

    files
}

fn create_root_owned_dir() -> Result<()> {
    let dir_path = Path::new(BPF_FS_PATH);
    if dir_path.exists() {
        return Ok(());
    }
    fs::create_dir(dir_path)
        .map_err(|e| anyhow!("Failed to create {}: {e}", dir_path.display()))?;
    let perm = S_IRWXU;
    #[cfg(target_pointer_width = "32")]
    let perm = perm.into();
    fs::set_permissions(dir_path, Permissions::from_mode(perm))
        .map_err(|e| anyhow!("Failed to set permissions for {}: {e}", dir_path.display()))?;
    Ok(())
}

fn transfer_dir_ownership_to_uprobestats() -> Result<()> {
    let dir_path = Path::new(BPF_FS_PATH);
    info!("Setting owner and file permissions for {}", dir_path.display());
    let perm = S_IRWXU | S_IRWXG;
    #[cfg(target_pointer_width = "32")]
    let perm = perm.into();
    fs::set_permissions(dir_path, Permissions::from_mode(perm))
        .map_err(|e| anyhow!("Failed to restrict permissions on {}: {}", dir_path.display(), e))?;
    chown(dir_path, Some(AID_UPROBESTATS), Some(AID_UPROBESTATS))
        .map_err(|e| anyhow!("Failed to chown {} to uprobestats: {}", dir_path.display(), e))?;
    Ok(())
}

fn libbpf_worker(file_desc: &BpfFileDesc) -> Result<()> {
    let full_path_str =
        format!("/apex/com.android.uprobestats/etc/bpf/uprobestats/{}", file_desc.filename);
    info!("Loading {}", full_path_str);
    let filepath = Path::new(&full_path_str);
    if !filepath.exists() {
        return Err(anyhow!("File {} does not exist", filepath.display()));
    }
    let filename =
        filepath.file_stem().ok_or_else(|| anyhow!("Failed to parse stem from filename"))?;
    let filename = filename.to_str().ok_or_else(|| anyhow!("Failed to parse filename"))?;

    let mut ob = ObjectBuilder::default();
    let mut open_file = ob.open_file(filepath)?;

    set_skip_loading(&mut open_file, file_desc)?;

    let mut loaded_file = open_file.load()?;

    for mut map in loaded_file.maps_mut() {
        let name =
            map.name().to_str().ok_or_else(|| anyhow!("Failed to parse map name into UTF-8"))?;
        let name = String::from(name);

        // SAFETY: The pointer obtained from `map.as_libbpf_object().as_ptr()` is valid
        // because `map` is a valid reference to a map in a successfully loaded BPF object.
        // `bpf_map__autocreate` only reads a field from the struct and has no side effects.
        let autocreate =
            unsafe { libbpf_sys_uprobestats::bpf_map__autocreate(map.as_libbpf_object().as_ptr()) };
        if !autocreate {
            // This map is not loaded
            continue;
        }

        if OPTIONAL_SEC.iter().any(|&section| name.contains(section)) {
            info!("Skipping pinning of optional map: {name}");
            continue;
        }

        let pinpath_str = format!("{}map_{}_{}", BPF_FS_PATH, filename, name);
        let pinpath_sanitized_str = pinpath_str.replace('.', "_");
        let pinpath = Path::new(&pinpath_sanitized_str);

        debug!("Pinning map: {}", pinpath.display());
        map.pin(pinpath).map_err(|e| anyhow!("Failed to pin map {name}: {e}"))?;
        let perm = PERM_GRW;
        #[cfg(target_pointer_width = "32")]
        let perm = perm.into();
        fs::set_permissions(pinpath, Permissions::from_mode(perm)).map_err(|e| {
            anyhow!("Failed to set permissions 0660 on pinned map {}: {e}", pinpath.display())
        })?;
        chown(pinpath, Some(AID_UPROBESTATS), Some(AID_UPROBESTATS))
            .map_err(|e| anyhow!("Failed to chown {} to uprobestats: {e}", pinpath.display()))?;
    }

    for mut prog in loaded_file.progs_mut() {
        let name =
            prog.name().to_str().ok_or_else(|| anyhow!("Failed to parse prog name into UTF-8"))?;
        let name = String::from(name);

        if !prog.autoload() {
            // This program is not loaded
            continue;
        }

        let pinpath_str = format!("{}prog_{}_{}", BPF_FS_PATH, filename, name);
        let pinpath_sanitized_str = pinpath_str.replace('.', "_");
        let pinpath = Path::new(&pinpath_sanitized_str);

        debug!("Pinning program {}: {}", name, pinpath.display());
        prog.pin(pinpath).map_err(|e| anyhow!("Failed to pin prog {name}: {e}"))?;

        let perm = PERM_UGR;
        #[cfg(target_pointer_width = "32")]
        let perm = perm.into();
        fs::set_permissions(pinpath, Permissions::from_mode(perm)).map_err(|e| {
            anyhow!("Failed to set permissions 0440 on pinned prog {}: {e}", pinpath.display())
        })?;
        chown(pinpath, Some(AID_UPROBESTATS), Some(AID_UPROBESTATS))
            .map_err(|e| anyhow!("Failed to chown {} to uprobestats: {e}", pinpath.display()))?;
    }
    Ok(())
}

fn leading_number(str: &str) -> u32 {
    let mut num_str = String::new();
    for c in str.chars() {
        if c.is_ascii_digit() {
            num_str.push(c);
        } else {
            break;
        }
    }
    num_str.parse().unwrap_or(0)
}

fn parse_release(release: &str) -> (u32, u32, u32) {
    let mut iter = release.splitn(3, '.');
    let major = leading_number(iter.next().unwrap_or(""));
    let minor = leading_number(iter.next().unwrap_or(""));
    let sub = leading_number(iter.next().unwrap_or(""));
    (major, minor, sub)
}

const fn kver(a: u32, b: u32, c: u32) -> u32 {
    (a << 24) + (b << 16) + c
}

fn kernel_version() -> Result<u32> {
    let mut buf: std::mem::MaybeUninit<libc::utsname> = std::mem::MaybeUninit::zeroed();
    // SAFETY: The pointer passed to `uname` is valid because it points to a local
    // `MaybeUninit` buffer on the stack, which is large enough to hold the `utsname` struct.
    if unsafe { libc::uname(buf.as_mut_ptr()) } != 0 {
        return Err(anyhow!("Failed to call uname system call."));
    }
    // SAFETY: `uname` returned 0, so the buf is properly initialized.
    let buf = unsafe { buf.assume_init() };
    // SAFETY: The pointer obtained from `buf.release.as_ptr()` is valid because `buf`
    // was successfully initialized by `uname`, which guarantees that `release` is a
    // valid, null-terminated C string.
    let release_cstr = unsafe { std::ffi::CStr::from_ptr(buf.release.as_ptr()) };
    let release = release_cstr
        .to_str()
        .map_err(|e| anyhow!("utsname release string is not valid UTF-8: {}", e))?;

    let (major, minor, sub) = parse_release(release);
    Ok(kver(major, minor, sub))
}

fn set_skip_loading(
    open_file: &mut libbpf_rs_uprobestats::OpenObject,
    file_desc: &BpfFileDesc,
) -> Result<()> {
    let kvers = kernel_version()?;

    for mut map in open_file.maps_mut() {
        let name =
            map.name().to_str().ok_or_else(|| anyhow!("Failed to parse map name into UTF-8"))?;
        for map_desc in file_desc.maps {
            if map_desc.name == name {
                if let Some(min) = map_desc.min_kver {
                    if kvers < min {
                        info!("skipping map {} min_kver:{:x} kvers:{:x}", name, min, kvers);
                        map.set_autocreate(false)?;
                        break;
                    }
                }
                if let Some(max) = map_desc.max_kver {
                    if kvers >= max {
                        info!("skipping map {} max_kver:{:x} kvers:{:x}", name, max, kvers);
                        map.set_autocreate(false)?;
                        break;
                    }
                }
                break;
            }
        }
    }

    for mut prog in open_file.progs_mut() {
        let name =
            prog.name().to_str().ok_or_else(|| anyhow!("Failed to parse prog name into UTF-8"))?;
        for prog_desc in file_desc.progs {
            if prog_desc.name == name {
                if let Some(min) = prog_desc.min_kver {
                    if kvers < min {
                        info!("skipping program {} min_kver:{:x} kvers:{:x}", name, min, kvers);
                        prog.set_autoload(false);
                        break;
                    }
                }
                if let Some(max) = prog_desc.max_kver {
                    if kvers >= max {
                        info!("skipping program {} max_kver:{:x} kvers:{:x}", name, max, kvers);
                        prog.set_autoload(false);
                        break;
                    }
                }
                break;
            }
        }
    }

    Ok(())
}

fn main() -> Result<()> {
    // SAFETY: We are at the very beginning of the program, so we can claim ownership of inherited fds.
    unsafe {
        init_inherited_fds().map_err(|e| anyhow!("Failed to initialize inherited fds: {e}"))?;
    }

    let kmsg_fd = env::var("ANDROID_FILE__dev_kmsg")
        .map_err(|e| anyhow!("ANDROID_FILE__dev_kmsg not set: {e}"))?
        .parse::<i32>()
        .map_err(|e| anyhow!("Failed to parse ANDROID_FILE__dev_kmsg: {e}"))?;
    let kmsg_file = take_fd_ownership(kmsg_fd)
        .map_err(|e| anyhow!("Failed to take ownership of /dev/kmsg: {e}"))?;

    // Clear the FD_CLOEXEC flag immediately so the descriptor will persist across the final execve()
    // boundary to platform /system/bin/bpfloader.
    let flags =
        fcntl(&kmsg_file, F_GETFD).map_err(|e| anyhow!("F_GETFD failed on kmsg_fd: {e}"))?;
    fcntl(&kmsg_file, F_SETFD(FdFlag::from_bits_retain(flags) & !FdFlag::FD_CLOEXEC))
        .map_err(|e| anyhow!("F_SETFD failed to clear CLOEXEC on kmsg_fd: {e}"))?;

    // Set up a logger to write to /dev/kmsg for early init logging.
    // Takes ownership of the pre-configured file descriptor.
    if let Err(logger) = BpfKmsgLogger::init(kmsg_file.into()) {
        eprintln!("UprobeStatsBpfLoad-rs: log::setlogger failed: {logger}");
    }

    panic::set_hook(Box::new(|panic_info| {
        error!("{panic_info}");
    }));

    set_print(Some((PrintLevel::Debug, libbpf_print)));

    create_root_owned_dir()
        .map_err(|e| anyhow!("CRITICAL: Failed to prepare BPF FS directory: {e}"))?;

    info!("Loading libbpf programs for UprobeStats");
    let file_vec = get_file_vec();
    for file_desc in file_vec {
        if let Err(e) = libbpf_worker(&file_desc) {
            error!("Failed to load BPF file {}: {e}", file_desc.filename);
        }
    }

    transfer_dir_ownership_to_uprobestats()
        .map_err(|e| anyhow!("CRITICAL: Failed to complete directory handoff: {e}"))?;

    info!("Done loading UprobeStats BPF progs, daisy chaining to platform bpfloader");

    let bpfloader_path = CString::new("/system/bin/bpfloader").unwrap();
    let args = [bpfloader_path.clone()];
    let env_vars: Vec<CString> =
        env::vars().map(|(k, v)| CString::new(format!("{}={}", k, v)).unwrap()).collect();

    // The kmsg file had its CLOEXEC flag cleared earlier in main() and then ownership was passed
    // to the logger. Therefore, the underlying file descriptor will automatically persist
    // across this execve() boundary allowing the platform bpfloader to continue logging to it.
    execve(&bpfloader_path, &args, &env_vars)
        .map_err(|e| anyhow!("FATAL: execve('/system/bin/bpfloader') failed: {e}"))?;

    Ok(())
}
