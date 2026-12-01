#[path = "../capsule_linux.rs"]
mod capsule_linux;
#[path = "../capsule_protocol.rs"]
mod capsule_protocol;

use capsule_linux::{
    CapsuleLinuxError, capsule_linux_reason, control_stream_from_fd,
    control_stream_from_systemd_stdin, run_landlock_self_test, run_supervisor,
};
use std::io;
use std::path::Path;

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let result = match args.as_slice() {
        [_, flag] if flag == "--control-stdin" => control_stream_from_systemd_stdin()
            .and_then(run_supervisor)
            .map(|status| status.code().unwrap_or(1)),
        [_, flag, fd] if flag == "--control-fd" => fd
            .parse::<i32>()
            .map_err(|_| CapsuleLinuxError::InvalidBootstrap)
            .and_then(control_stream_from_fd)
            .and_then(run_supervisor)
            .map(|status| status.code().unwrap_or(1)),
        [_, flag, workspace, denied]
            if flag == "--self-test-landlock" && cfg!(debug_assertions) =>
        {
            run_landlock_self_test(Path::new(workspace), Path::new(denied), None).map(|_| 0)
        }
        [_, flag, workspace, denied, marker]
            if flag == "--self-test-landlock" && cfg!(debug_assertions) =>
        {
            run_landlock_self_test(
                Path::new(workspace),
                Path::new(denied),
                Some(Path::new(marker)),
            )
            .map(|_| 0)
        }
        [_, flag] if flag == "--self-test-process-binding-claim" && cfg!(debug_assertions) => {
            let stdin = io::stdin();
            let mut locked = stdin.lock();
            capsule_protocol::read_process_binding_claim_frame(&mut locked)
                .map(|_| 0)
                .map_err(|_| CapsuleLinuxError::InvalidBootstrap)
        }
        _ => Err(CapsuleLinuxError::InvalidBootstrap),
    };

    match result {
        Ok(code) => std::process::exit(code),
        Err(error) => {
            eprintln!("bear-capsule-init:{}", capsule_linux_reason(error));
            std::process::exit(70);
        }
    }
}
