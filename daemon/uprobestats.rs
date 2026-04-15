//! UProbestats executable.
use anyhow::{anyhow, Result};
use atrace::{atrace_begin, atrace_end, AtraceTag};
use binder::{register_lazy_service, BinderFeatures, ProcessState};
use log::{error, trace, LevelFilter};
use rustutils::android::system_properties;
use std::{
    cmp::{max, min},
    fs::File,
    io::Read,
    process::exit,
    str::FromStr,
    sync::{Arc, Mutex},
};
use uprobestats_android::{
    is_at_least_cinnamon_bun, is_user_build, task,
    uprobestats_service::{UprobeStatsService, UPROBESTATS_SERVICE_NAME},
};
use uprobestats_android_statsd::CodegenAtomWriter;
use uprobestats_core::atom::{
    AtomWriter, CodegenAtom, InternalErrorBuilder, UprobeStatsInternalErrorType,
    UprobeStatsInvocationType,
};
use uprobestats_service_aidl::aidl::com::android::uprobestats::IUprobeStatsService::BnUprobeStatsService;

fn main() {
    atrace_begin(AtraceTag::App, "uprobestats_rs::main");
    let log_tag_filter = level_filter_from_property_or_info("log.tag.uprobestats");
    let persist_log_tag_filter = level_filter_from_property_or_info("persist.log.tag.uprobestats");
    let log_level_filter = max(log_tag_filter, persist_log_tag_filter);

    logger::init(logger::Config::default().with_tag_on_device("uprobestats").with_max_level(
        if is_user_build() { min(LevelFilter::Info, log_level_filter) } else { log_level_filter },
    ));

    if let Err(e) = main_impl() {
        error!("{e}");
        atrace_end(AtraceTag::App);
        exit(1);
    };

    atrace_end(AtraceTag::App);
}

fn main_impl() -> Result<()> {
    trace!("started");

    CodegenAtomWriter::default().write(CodegenAtom::UprobeStatsInvocation {
        invocation_type: UprobeStatsInvocationType::ServiceStarted,
    });

    ProcessState::start_thread_pool();
    trace!("initial flag check done and tread pool started");

    handle_tasks()?;

    trace!("done");

    Ok(())
}

fn handle_tasks() -> Result<()> {
    let state = Arc::new(Mutex::new(None));

    // If the SDK level is less than 37, uprobestats is not allowed to run its binder service.
    // Thus, the client writes the config to the expected file
    // location and starts the uprobestats daemon via property.
    if !is_at_least_cinnamon_bun() {
        let config_bytes = file_path_to_bytes("/data/misc/uprobestats-configs/config")?;
        let task = task::resolve_config(&config_bytes).inspect_err(|e| {
            CodegenAtomWriter::default().write(
                InternalErrorBuilder::new(
                    UprobeStatsInternalErrorType::ConfigParseFailed,
                    e.task_id().unwrap_or(-1),
                )
                .build(),
            );
        })?;

        let mut state = state.lock().unwrap();

        task::update_polled_bpf_maps(&mut state, &task).inspect_err(|_| {
            CodegenAtomWriter::default().write(
                InternalErrorBuilder::new(UprobeStatsInternalErrorType::TaskConflict, task.id)
                    .build(),
            );
        })?;
        task::execute(&task);
        task::cleanup_polled_bpf_maps(&mut state, &task);

        return Ok(());
    };

    let service = BnUprobeStatsService::new_binder(
        UprobeStatsService::new(state.clone()),
        BinderFeatures::default(),
    );

    register_lazy_service(UPROBESTATS_SERVICE_NAME, service.as_binder())?;

    trace!("registered service - joining thread pool");
    ProcessState::join_thread_pool();
    trace!("join_thread_pool done");

    Ok(())
}

fn file_path_to_bytes(path: &str) -> Result<Vec<u8>> {
    let mut file = File::open(path).map_err(|e| anyhow!("Failed to open file: {e}"))?;
    let mut buffer = Vec::new();
    file.read_to_end(&mut buffer).map_err(|e| anyhow!("Failed to read file: {e}"))?;
    Ok(buffer)
}

fn level_filter_from_property_or_info(property: &str) -> LevelFilter {
    LevelFilter::from_str(
        system_properties::read(property).ok().flatten().unwrap_or("".to_string()).as_str(),
    )
    .unwrap_or(LevelFilter::Info)
}
