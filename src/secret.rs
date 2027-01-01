use anyhow::{Result, ensure};
#[cfg(windows)]
fn crypt(data: &[u8], encrypt: bool) -> Result<Vec<u8>> {
    use std::ptr::{null, null_mut};
    use windows_sys::Win32::{Foundation::LocalFree, Security::Cryptography::*};
    let input = CRYPT_INTEGER_BLOB {
        cbData: data.len().try_into()?,
        pbData: data.as_ptr().cast_mut(),
    };
    let mut out = CRYPT_INTEGER_BLOB {
        cbData: 0,
        pbData: null_mut(),
    };
    // DPAPI owns the output until LocalFree. No machine scope or interactive UI.
    unsafe {
        let ok = if encrypt {
            CryptProtectData(
                &input,
                null(),
                null(),
                null(),
                null(),
                CRYPTPROTECT_UI_FORBIDDEN,
                &mut out,
            )
        } else {
            CryptUnprotectData(
                &input,
                null_mut(),
                null(),
                null(),
                null(),
                CRYPTPROTECT_UI_FORBIDDEN,
                &mut out,
            )
        };
        ensure!(
            ok != 0 && !out.pbData.is_null(),
            "Windows account encryption unavailable"
        );
        let bytes = std::slice::from_raw_parts(out.pbData, out.cbData as usize).to_vec();
        LocalFree(out.pbData.cast());
        Ok(bytes)
    }
}
#[cfg(not(windows))]
fn crypt(_data: &[u8], _encrypt: bool) -> Result<Vec<u8>> {
    anyhow::bail!("Protected local storage requires Windows DPAPI")
}
pub fn seal(data: &[u8]) -> Result<Vec<u8>> {
    crypt(data, true)
}
pub fn open(data: &[u8]) -> Result<Vec<u8>> {
    crypt(data, false)
}
fn read(file: &str) -> Result<String> {
    let raw = std::fs::read_to_string(crate::state_dir()?.join(file))?;
    let s = raw.trim();
    ensure!(
        s.is_ascii() && s.len() % 2 == 0 && s.len() < 65536,
        "invalid encrypted login"
    );
    let bytes = (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16))
        .collect::<Result<Vec<_>, _>>()?;
    let buf = open(&bytes)?;
    ensure!(buf.len() % 2 == 0, "invalid protected text");
    Ok(String::from_utf16(
        &buf.as_chunks::<2>()
            .0
            .iter()
            .map(|b| u16::from_le_bytes([b[0], b[1]]))
            .collect::<Vec<_>>(),
    )?)
}
pub fn bridge_token() -> Result<String> {
    std::env::var("DOCKGE_MCP_TOKEN").or_else(|_| read("bridge.dpapi"))
}
pub fn metrics_token() -> Result<String> {
    read("metrics.dpapi")
}
#[test]
#[cfg(windows)]
fn roundtrip() {
    let c = seal(b"sample").unwrap();
    assert_ne!(c, b"sample");
    assert_eq!(open(&c).unwrap(), b"sample")
}
