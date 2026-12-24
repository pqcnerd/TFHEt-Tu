//! The encrypted side: cracking a Caesar cipher without seeing it.
//!
//! * [`params`] — the LWE/GLWE instances everything rests on.
//! * [`layout`] — how letters, scores and the answer are laid out on the torus.
//! * [`client`] — key generation, encryption of letters, decryption of the answer.
//! * [`server`] — the blind computation.

pub mod client;
pub mod layout;
pub mod params;
pub mod server;

pub use client::ClientKey;
pub use layout::Verdict;
pub use params::Params;
pub use server::{
    EncryptedLetters, EncryptedScores, EncryptedVerdict, EvaluationKey, SeededEvaluationKey,
};

/// Most ciphertexts the server accepts in one request.
///
/// With the default parameters that is just under five thousand letters, far
/// more than frequency analysis needs. The cost to the server barely depends
/// on it; the limit only bounds the size of an upload.
pub const MAX_CIPHERTEXTS: usize = 128;

/// Size the thread pool that blind rotations run on, before anything uses it.
///
/// `None` means one thread per physical core. Rotations are passed between
/// threads as they go, so a thread that the operating system parks while it
/// holds one stalls that rotation; with every hyperthread in use that happens
/// whenever anything else wants the CPU. On the machine this was tuned on,
/// 12 to 20 threads of 24 measured the same and 24 measured a tenth slower.
///
/// Returns the size of the pool, which is unchanged if it already existed.
pub fn set_threads(count: Option<usize>) -> usize {
    let count = count.filter(|&c| c > 0).unwrap_or_else(physical_cores);
    let _ = rayon::ThreadPoolBuilder::new()
        .num_threads(count)
        .build_global();
    rayon::current_num_threads()
}

/// Physical cores this process may run on, as far as the system will say.
fn physical_cores() -> usize {
    let logical = std::thread::available_parallelism().map_or(1, |n| n.get());
    let mut cores = std::collections::HashSet::new();
    if let Ok(cpus) = std::fs::read_dir("/sys/devices/system/cpu") {
        for cpu in cpus.flatten() {
            let topology = cpu.path().join("topology");
            let read = |file: &str| std::fs::read_to_string(topology.join(file)).ok();
            if let (Some(package), Some(core)) = (read("physical_package_id"), read("core_id")) {
                cores.insert((package, core));
            }
        }
    }
    match cores.len() {
        0 => logical,
        physical => physical.min(logical),
    }
}

/// Why a request was refused.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Error {
    /// The upload contained no ciphertexts.
    Empty,
    /// The upload contained more than [`MAX_CIPHERTEXTS`] ciphertexts.
    TooLong { ciphertexts: usize },
    /// Something has the wrong shape for the agreed parameters.
    Malformed(&'static str),
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Error::Empty => write!(f, "no ciphertexts to analyse"),
            Error::TooLong { ciphertexts } => write!(
                f,
                "{ciphertexts} ciphertexts exceeds the limit of {MAX_CIPHERTEXTS}"
            ),
            Error::Malformed(what) => write!(f, "malformed input: {what}"),
        }
    }
}

impl std::error::Error for Error {}
