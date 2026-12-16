//! Profile-bound Windows DPAPI. Only ciphertext goes into JSON and the IPC channel.
use easyproxy::{socks::Credentials, tunnel::Mode};
use serde::{Deserialize, Serialize};
use std::{io, ptr};
use windows_sys::Win32::{
    Foundation::LocalFree,
    Security::Cryptography::{
        CRYPT_INTEGER_BLOB, CRYPTPROTECT_UI_FORBIDDEN, CryptProtectData, CryptUnprotectData,
    },
};
use zeroize::{Zeroize, Zeroizing};

#[derive(Clone, Serialize, Deserialize)]
pub struct Locked {
    pub mode: Mode,
    pub server: String,
    ciphertext: Vec<u8>,
}
fn protect(input: &[u8], mode: Mode, server: &str, seal: bool) -> io::Result<Zeroizing<Vec<u8>>> {
    let key = format!("easyproxy/v1/{mode:?}/{server}");
    let blob = |v: &[u8]| CRYPT_INTEGER_BLOB {
        cbData: v.len() as u32,
        pbData: v.as_ptr().cast_mut(),
    };
    let mut output = CRYPT_INTEGER_BLOB::default();
    if input.is_empty() || input.len() > 65536 {
        return Err(io::Error::other("invalid credential data"));
    }
    // SAFETY: immutable input and entropy live throughout the call. DPAPI
    // returns a LocalAlloc buffer, which is erased and freed before returning.
    unsafe {
        let ok = if seal {
            CryptProtectData(
                &blob(input),
                ptr::null(),
                &blob(key.as_bytes()),
                ptr::null(),
                ptr::null(),
                CRYPTPROTECT_UI_FORBIDDEN,
                &mut output,
            )
        } else {
            CryptUnprotectData(
                &blob(input),
                ptr::null_mut(),
                &blob(key.as_bytes()),
                ptr::null(),
                ptr::null(),
                CRYPTPROTECT_UI_FORBIDDEN,
                &mut output,
            )
        };
        if ok == 0 || output.pbData.is_null() {
            return Err(io::Error::last_os_error());
        }
        let data = std::slice::from_raw_parts_mut(output.pbData, output.cbData as usize);
        let bytes = Zeroizing::new(data.to_vec());
        data.zeroize();
        LocalFree(output.pbData.cast());
        Ok(bytes)
    }
}
impl Locked {
    pub fn seal(auth: &Credentials, mode: Mode, server: impl ToString) -> io::Result<Self> {
        auth.validate(mode == Mode::Http)?;
        let server = server.to_string();
        let bytes = Zeroizing::new(serde_json::to_vec(&(&auth.username, &auth.password))?);
        Ok(Self {
            mode,
            ciphertext: protect(&bytes, mode, &server, true)?.to_vec(),
            server,
        })
    }
    pub fn open(&self, mode: Mode, server: impl ToString) -> io::Result<Credentials> {
        if self.mode != mode || self.server != server.to_string() {
            return Err(io::Error::other("proxy credentials do not match endpoint"));
        }
        let data = protect(&self.ciphertext, mode, &self.server, false)?;
        let (username, password) = serde_json::from_slice(&data)?;
        let c = Credentials { username, password };
        c.validate(mode == Mode::Http)?;
        Ok(c)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn encrypted_json_round_trip_is_endpoint_bound() -> io::Result<()> {
        let server: std::net::SocketAddr = "127.0.0.1:10808".parse().unwrap();
        let c = Credentials {
            username: "test-user".into(),
            password: "only-for-test".into(),
        };
        let locked = Locked::seal(&c, Mode::Socks5, server)?;
        let json = serde_json::to_string(&locked)?;
        assert!(!json.contains("only-for-test") && !json.contains("test-user"));
        let mut saved: Locked = serde_json::from_str(&json)?;
        let clear = saved.open(Mode::Socks5, server)?;
        assert!(clear.password == c.password && clear.username == c.username);
        assert!(saved.open(Mode::Http, server).is_err());
        saved.server = "127.0.0.1:1234".into();
        assert!(saved.open(Mode::Socks5, &saved.server).is_err());
        Ok(())
    }
}
