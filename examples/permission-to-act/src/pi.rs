//! Only an explicit apply-pi invocation can write the Pi's onboard activity LED.
//! No pin numbers, executable names or paths come from the network.
use super::*;
pub fn pulse() -> Result<()> {
    let model = fs::read("/proc/device-tree/model")?;
    if !cfg!(target_os = "linux") || !model.starts_with(b"Raspberry Pi 5 Model B") {
        return Err("unsupported board".into());
    }
    let led = Path::new("/sys/class/leds/ACT");
    let trigger = led.join("trigger");
    let value = led.join("brightness");
    let before = fs::read_to_string(&trigger)?;
    let previous = before
        .split_whitespace()
        .find_map(|s| s.strip_prefix('[')?.strip_suffix(']'))
        .ok_or("trigger not found")?;
    let initial = fs::read_to_string(&value)?;
    fs::write(&trigger, "none")?;
    let pulse = (|| -> std::io::Result<()> {
        fs::write(&value, "0")?;
        std::thread::sleep(std::time::Duration::from_millis(250));
        fs::write(&value, "1")?;
        std::thread::sleep(std::time::Duration::from_millis(750));
        fs::write(&value, "0")
    })();
    let restore_level = fs::write(&value, initial.trim());
    fs::write(trigger, previous)?;
    restore_level?;
    pulse?;
    Ok(())
}
