//! The name of `sp1-gpu-server`'s pipe on Windows.
//!
//! The SDK's client and the server it starts talk over a named pipe,
//! `\\.\pipe\<server>-<user>-<card>`. Pipe names are shared by every process of the machine, any
//! process may create one that does not exist yet, and the server must be the first to create its
//! own. That name was the same at every start, and anyone could write it down: a process that
//! created it first (another account's, or a guest that got out of another worker) kept the server
//! from listening for as long as it held the name. No request reached it (the SDK's client uses a
//! pipe only if the server it started serves it), but no SP1 proof was made either, on jobs
//! already measured and claimed: measuring starts no server.
//!
//! So this worker ends the name with a token of its own, drawn from the system's random source
//! before every server start ([`name_the_next_server`], in `build_prover`) and put in
//! [`TOKEN_ENV`], which the SDK's client reads and the server inherits. Nobody else knows the name
//! before the server listens on it. Once it does, the name can be seen (pipe names can be listed),
//! and that gives another account nothing: the server makes its pipe for this user and the system
//! only (the SDK's transport), so that account can neither open the pipe nor add an instance of
//! its own to it. A name seen is never used again: the next start has another.
//!
//! A guest that got out of another Low worker is this user at this worker's own integrity level.
//! It can no longer hold a name it knew in advance, which took one action and lasted. It can still
//! open the server's process itself, and end it (SECURITY.md, "Windows workers: Low integrity").
//!
//! A server that does not read the variable (one older than it, kept in place by
//! `ZKMINER_SP1_SERVER_INSTALL=0`) would listen at the old name, where this worker's client does
//! not look: SP1 is declined with such a server at the handshake (`SOCKET_FROM_ENV` in `main`).

/// The variable the SDK's client, and the server it starts, read the end of the pipe's name from
/// (`sp1_cuda::client::PIPE_TOKEN_ENV`). The server inherits it from this worker.
pub(crate) const TOKEN_ENV: &str = "SP1_GPU_SERVER_PIPE_TOKEN";

/// The random bytes in a token: 128 bits, which nobody guesses or runs through.
const TOKEN_BYTES: usize = 16;

/// The token made of these random bytes: their lowercase hexadecimal digits, 32 characters that a
/// pipe's name can hold (the SDK takes ASCII letters, digits, `-`, `_` and `.`).
fn token_of(random: &[u8; TOKEN_BYTES]) -> String {
    random.iter().map(|byte| format!("{byte:02x}")).collect()
}

/// [`TOKEN_BYTES`] bytes from the system's random source.
#[cfg(windows)]
fn random_bytes() -> Result<[u8; TOKEN_BYTES], String> {
    const BCRYPT_USE_SYSTEM_PREFERRED_RNG: u32 = 0x0000_0002;
    #[link(name = "bcrypt")]
    extern "system" {
        fn BCryptGenRandom(
            algorithm: *mut std::ffi::c_void,
            buffer: *mut u8,
            length: u32,
            flags: u32,
        ) -> i32;
    }
    let mut bytes = [0u8; TOKEN_BYTES];
    // SAFETY: with this flag the call takes no algorithm handle, and it writes `length` bytes into
    // `bytes`, which is that long.
    let status = unsafe {
        BCryptGenRandom(
            std::ptr::null_mut(),
            bytes.as_mut_ptr(),
            TOKEN_BYTES as u32,
            BCRYPT_USE_SYSTEM_PREFERRED_RNG,
        )
    };
    if status != 0 {
        return Err(format!(
            "the system's random source failed (BCryptGenRandom: NTSTATUS {status:#x})"
        ));
    }
    Ok(bytes)
}

/// A new token of [`TOKEN_BYTES`] random bytes, for any name nobody may know in advance.
#[cfg(windows)]
pub(crate) fn random_token() -> Result<String, String> {
    Ok(token_of(&random_bytes()?))
}

/// Before a server start: draws a new token and names it for the SDK's client and the server it
/// starts (see the module docs). An error, and no name, if the system gives no random bytes: the
/// caller then starts no server, rather than one at a name that could be known.
#[cfg(windows)]
pub(crate) fn name_the_next_server() -> Result<(), String> {
    let token = random_token()?;
    // SAFETY: on Windows the environment may be changed while other threads read it (std's
    // `set_var`), and nothing else in this worker writes this variable.
    unsafe { std::env::set_var(TOKEN_ENV, token) };
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::{token_of, TOKEN_BYTES, TOKEN_ENV};

    /// The variable is the SDK's, and a token is one the SDK takes: it ends the pipe's name as it
    /// is, beside the longest server name, user name and card number there are.
    #[test]
    fn a_token_ends_the_pipe_name_the_sdk_builds() {
        assert_eq!(TOKEN_ENV, sp1_cuda::client::PIPE_TOKEN_ENV);
        for random in [
            [0u8; TOKEN_BYTES],
            [0xff; TOKEN_BYTES],
            *b"\x00\x01\x7f\x80\xfe\xffzkminer-sp",
        ] {
            let token = token_of(&random);
            assert_eq!(token.len(), 2 * TOKEN_BYTES, "{token}");
            assert!(
                token
                    .chars()
                    .all(|c| c.is_ascii_digit() || ('a'..='f').contains(&c)),
                "{token}"
            );
            let name = sp1_cuda::client::windows_pipe_path(
                Some(&token),
                Some("sp1-gpu-server-sycl"),
                Some("u".repeat(300)),
                u32::MAX,
            )
            .expect("the SDK takes the token");
            assert!(name.ends_with(&format!("-{}-{token}", u32::MAX)), "{name}");
        }
        assert_eq!(
            token_of(b"\x00\x01\x7f\x80\xfe\xffzkminer-sp"),
            "00017f80feff7a6b6d696e65722d7370"
        );
        // Without a token the name is the one every host has, which is why there is one.
        assert_eq!(
            sp1_cuda::client::windows_pipe_path(None, None, Some("prover".to_string()), 0).unwrap(),
            r"\\.\pipe\sp1-cuda-prover-0"
        );
    }

    /// `build_prover` is the one place that starts a server, and it names the pipe before the SDK
    /// reads the name and starts the server that inherits it.
    #[test]
    fn every_server_start_names_its_pipe_first() {
        let source = include_str!("main.rs");
        assert_eq!(
            source.matches("ProverClient::builder().cuda()").count(),
            1,
            "a second place builds a CUDA prover: it must name the pipe too"
        );
        let build = source.split_once("\nfn build_prover(").unwrap().1;
        let build = &build[..build.find("\nfn ").unwrap()];
        let named = build
            .find("server_pipe::name_the_next_server()")
            .expect("build_prover names the pipe");
        let start = build
            .find(".build()")
            .expect("build_prover builds the prover");
        assert!(
            named < start,
            "the pipe must be named before the server starts"
        );
        // On Windows only, and never skipped there: the call is under that gate and its error
        // ends the start.
        let call = &build[..named];
        assert!(call.trim_end().ends_with("#[cfg(windows)]"), "{call}");
        assert!(build[named..start].contains("})?;"));
    }

    /// Each start has a token of its own, which the SDK's client then looks for.
    #[cfg(windows)]
    #[test]
    fn each_start_has_a_name_of_its_own() {
        let name = || {
            super::name_the_next_server().unwrap();
            let token = std::env::var(TOKEN_ENV).unwrap();
            assert_eq!(token.len(), 2 * TOKEN_BYTES, "{token}");
            let pipe = sp1_cuda::client::socket_path(7);
            assert!(
                pipe.to_string_lossy().ends_with(&format!("-7-{token}")),
                "{}",
                pipe.display()
            );
            token
        };
        let (first, second) = (name(), name());
        // SAFETY: as in `name_the_next_server`.
        unsafe { std::env::remove_var(TOKEN_ENV) };
        assert_ne!(first, second);
        assert_ne!(first, "0".repeat(2 * TOKEN_BYTES));
    }
}
