//! Idle detection hook (M3-T25).
//!
//! Windows reports the time since the last keyboard or mouse input; other platforms
//! return zero until their backend lands.

#[cfg(windows)]
pub fn idle_seconds() -> u64 {
    use windows::Win32::System::SystemInformation::GetTickCount64;
    use windows::Win32::UI::Input::KeyboardAndMouse::{GetLastInputInfo, LASTINPUTINFO};

    // SAFETY: both calls only read system counters; the struct is initialised first.
    unsafe {
        let mut info = LASTINPUTINFO {
            cbSize: std::mem::size_of::<LASTINPUTINFO>() as u32,
            dwTime: 0,
        };
        if GetLastInputInfo(&mut info).as_bool() {
            let now = GetTickCount64() as u32;
            let idle_ms = now.wrapping_sub(info.dwTime);
            return (idle_ms / 1000) as u64;
        }
    }
    0
}

#[cfg(not(windows))]
pub fn idle_seconds() -> u64 {
    0
}
