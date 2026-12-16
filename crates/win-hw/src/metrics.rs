use windows::Win32::System::ProcessStatus::{GetProcessMemoryInfo, PROCESS_MEMORY_COUNTERS_EX};
use windows::Win32::System::Threading::GetCurrentProcess;

/// Returns the current process's private working set (or working set) in bytes.
pub fn current_process_working_set_bytes() -> Option<u64> {
    unsafe {
        let mut pmc = PROCESS_MEMORY_COUNTERS_EX::default();
        pmc.cb = std::mem::size_of::<PROCESS_MEMORY_COUNTERS_EX>() as u32;
        let ok = GetProcessMemoryInfo(
            GetCurrentProcess(),
            &mut pmc as *mut PROCESS_MEMORY_COUNTERS_EX as *mut _,
            pmc.cb,
        );
        if ok.is_ok() {
            Some(pmc.PrivateUsage as u64)
        } else {
            None
        }
    }
}

/// Returns both `(private_bytes, working_set_bytes)` for detailed benchmarking.
pub fn current_process_memory_stats() -> Option<(u64, u64)> {
    unsafe {
        let mut pmc = PROCESS_MEMORY_COUNTERS_EX::default();
        pmc.cb = std::mem::size_of::<PROCESS_MEMORY_COUNTERS_EX>() as u32;
        let ok = GetProcessMemoryInfo(
            GetCurrentProcess(),
            &mut pmc as *mut PROCESS_MEMORY_COUNTERS_EX as *mut _,
            pmc.cb,
        );
        if ok.is_ok() {
            Some((pmc.PrivateUsage as u64, pmc.WorkingSetSize as u64))
        } else {
            None
        }
    }
}
