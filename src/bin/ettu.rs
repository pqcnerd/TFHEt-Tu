//! The client. Holds the only secret key.

use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::{Duration, Instant};

use clap::{Parser, Subcommand};
use serde::{Deserialize, Serialize};

use et_tu::fhe::client::random_id;
use et_tu::fhe::{ClientKey, Params, Verdict};
use et_tu::remote::{Answer, Remote};
use et_tu::{caesar, sample, scoring, vigenere, wire};

/// Have a Caesar cipher cracked by a server that cannot read it.
#[derive(Parser)]
#[command(version)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Send a Caesar ciphertext to a server, encrypted, and print what comes back.
    Crack {
        /// The server to ask.
        #[arg(long, default_value = "http://127.0.0.1:4403")]
        server: String,

        /// Where the client key lives. Created on first use.
        #[arg(long, default_value = "ettu.key")]
        key: PathBuf,

        /// Always send this many ciphertexts (39 letters each), so the upload
        /// size says nothing about the length of the text.
        #[arg(long, value_name = "CIPHERTEXTS")]
        pad: Option<usize>,

        /// Print this many candidate decryptions, most likely first. The
        /// candidates are the winners of the 13 first-round duels, so at most 13.
        #[arg(long, value_name = "COUNT", default_value_t = 1)]
        top: usize,

        /// The text is a Vigenère ciphertext with a keyword of this many
        /// letters. Each column goes to the server as a Caesar ciphertext of
        /// its own, so the server learns the period and nothing else.
        #[arg(long, value_name = "LETTERS", conflicts_with = "top")]
        period: Option<usize>,

        /// The ciphertext. Read from standard input if omitted.
        text: Vec<String>,
    },

    /// Apply a Caesar shift to some text. A negative shift undoes a positive one.
    Caesar {
        /// How many places to move each letter.
        #[arg(allow_negative_numbers = true)]
        shift: i32,

        /// The text. Read from standard input if omitted.
        text: Vec<String>,
    },

    /// Apply a Vigenère keyword to some text.
    Vigenere {
        /// Undo the keyword instead.
        #[arg(long)]
        decrypt: bool,

        /// The keyword. Only its letters count.
        keyword: String,

        /// The text. Read from standard input if omitted.
        text: Vec<String>,
    },

    /// Generate a client key.
    Keygen {
        /// Where to write it.
        #[arg(long, default_value = "ettu.key")]
        key: PathBuf,

        /// Replace an existing key.
        #[arg(long)]
        force: bool,
    },

    /// Play both parts in this process, no network, and show the timings.
    Demo {
        /// Plaintext to encipher with a random shift first. Defaults to
        /// Mark Antony's funeral oration.
        text: Vec<String>,
    },
}

/// The client key on disk.
#[derive(Serialize, Deserialize)]
struct KeyFile {
    /// Guards against using a key with a build that speaks something else.
    protocol: String,
    /// The name this key's evaluation key is registered under.
    id: u128,
    key: ClientKey,
}

type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;

fn read_text(words: Vec<String>) -> Result<String> {
    if words.is_empty() {
        let mut text = String::new();
        std::io::stdin().read_to_string(&mut text)?;
        Ok(text)
    } else {
        Ok(words.join(" "))
    }
}

fn generate_key(path: &Path) -> Result<KeyFile> {
    let start = Instant::now();
    let file = KeyFile {
        protocol: wire::PROTOCOL.to_owned(),
        id: random_id(),
        key: ClientKey::generate(Params::DEFAULT),
    };
    write_secret(path, &wire::encode(&file))?;
    eprintln!(
        "generated a client key in {:.0?}: {}",
        start.elapsed(),
        path.display()
    );
    Ok(file)
}

/// Write a file only its owner can read.
fn write_secret(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    use std::io::Write;
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    options.open(path)?.write_all(bytes)
}

fn load_or_generate_key(path: &Path) -> Result<KeyFile> {
    if !path.exists() {
        return generate_key(path);
    }
    let file: KeyFile = wire::decode(&std::fs::read(path)?)
        .map_err(|e| format!("{} is not a client key: {e}", path.display()))?;
    if file.protocol != wire::PROTOCOL {
        return Err(format!(
            "{} was made for {:?}, this build speaks {:?}",
            path.display(),
            file.protocol,
            wire::PROTOCOL
        )
        .into());
    }
    Ok(file)
}

/// What one request cost.
struct Asked {
    verdict: Verdict,
    ciphertexts: usize,
    compute: Option<Duration>,
}

/// Encrypt `letters`, have the server crack them, and decrypt its verdict.
fn ask(remote: &Remote, file: &KeyFile, pad: Option<usize>, letters: &[u8]) -> Result<Asked> {
    let client = &file.key;
    let encrypted = match pad {
        Some(count) => client.encrypt_letters_padded(letters, count),
        None => client.encrypt_letters(letters),
    };
    let answer: Answer = match remote.crack(file.id, &encrypted)? {
        Some(answer) => answer,
        None => {
            // First contact, or the server has dropped our key since.
            remote.check_protocol()?;
            let start = Instant::now();
            let sent = remote.register(file.id, &client.evaluation_key())?;
            eprintln!(
                "registered an evaluation key with the server: {:.1} MB in {:.0?}",
                sent as f64 / (1 << 20) as f64,
                start.elapsed()
            );
            remote
                .crack(file.id, &encrypted)?
                .ok_or("the server forgot the key it was just given")?
        }
    };
    let verdict = client
        .decrypt_verdict(&answer.verdict)
        .map_err(|_| "the server's answer does not decrypt to a verdict under this key")?;
    Ok(Asked {
        verdict,
        ciphertexts: encrypted.list.glwe_ciphertext_count().0,
        compute: answer.compute,
    })
}

fn crack(
    server: &str,
    key_path: &Path,
    pad: Option<usize>,
    top: usize,
    period: Option<usize>,
    ciphertext: &str,
) -> Result<()> {
    let letters = caesar::letters(ciphertext);
    if letters.is_empty() {
        return Err("there are no letters in that text".into());
    }
    if pad.is_some_and(|count| !(1..=et_tu::fhe::MAX_CIPHERTEXTS).contains(&count)) {
        return Err(format!(
            "--pad must be between 1 and {}",
            et_tu::fhe::MAX_CIPHERTEXTS
        )
        .into());
    }
    let period = period.unwrap_or(1);
    if !(1..=letters.len()).contains(&period) {
        return Err("--period must be between 1 and the number of letters".into());
    }
    let file = load_or_generate_key(key_path)?;
    let longest = letters.len().div_ceil(period);
    if longest > file.key.max_letters() {
        eprintln!(
            "using the first {} of {longest} letters{}",
            file.key.max_letters(),
            if period > 1 { " of each column" } else { "" }
        );
    }

    let remote = Remote::new(server);
    let start = Instant::now();
    let mut asked = Vec::with_capacity(period);
    for column in vigenere::columns(&letters, period) {
        asked.push(ask(&remote, &file, pad, &column)?);
    }
    let round_trip = start.elapsed();
    let key: Vec<u8> = asked.iter().map(|a| a.verdict.key()).collect();

    if top <= 1 {
        println!("{}", vigenere::decrypt(ciphertext, &key).trim_end());
    } else {
        for &candidate in asked[0].verdict.finalists().iter().take(top) {
            let text = caesar::decrypt(ciphertext, candidate);
            println!(
                "{candidate:>2}  {}",
                text.trim_end().replace('\n', "\n    ")
            );
        }
    }
    let ciphertexts: usize = asked.iter().map(|a| a.ciphertexts).sum();
    let plural = if ciphertexts == 1 { "" } else { "s" };
    if period == 1 {
        eprint!(
            "shift {} · {ciphertexts} ciphertext{plural} up, 1 down",
            key[0]
        );
    } else {
        eprint!(
            "keyword {} · {period} requests, {ciphertexts} ciphertexts up",
            vigenere::keyword(&key)
        );
    }
    let compute: Option<Duration> = asked.iter().map(|a| a.compute).sum();
    if let Some(compute) = compute {
        eprint!(" · server computed for {compute:.1?}");
    }
    eprintln!(" · round trip {round_trip:.1?}");
    Ok(())
}

fn demo(plaintext: &str) -> Result<()> {
    et_tu::fhe::set_threads(None);
    let shift = (random_id() % 26) as u8;
    let ciphertext = caesar::encrypt(plaintext, shift);
    let letters = caesar::letters(&ciphertext);
    if letters.is_empty() {
        return Err("there are no letters in that text".into());
    }
    let preview: String = ciphertext.chars().take(64).collect();
    println!("Caesar ciphertext    {}…", preview.replace('\n', " "));
    println!("                     ({} letters)\n", letters.len());

    let t = Instant::now();
    let client = ClientKey::generate(Params::DEFAULT);
    let seeded = client.evaluation_key();
    let key_bytes = wire::encode(&seeded).len();
    println!("client  keygen       {:>10.1?}", t.elapsed());
    let t = Instant::now();
    let encrypted = client.encrypt_letters(&letters);
    let upload = wire::encode(&encrypted).len();
    println!("client  encrypt      {:>10.1?}", t.elapsed());
    println!(
        "   ──►  evaluation key {:.1} MB (once), ciphertexts {:.0} kB",
        key_bytes as f64 / (1 << 20) as f64,
        upload as f64 / 1024.0
    );

    let t = Instant::now();
    let server = seeded.expand(Params::DEFAULT)?;
    println!("server  expand key   {:>10.1?}", t.elapsed());
    // Run once unmeasured so the thread pool and caches are warm.
    server.crack(&encrypted)?;
    let t = Instant::now();
    let scores = server.blind_scores(&encrypted)?;
    println!("server  blind scores {:>10.1?}", t.elapsed());
    let t = Instant::now();
    let answer = server.blind_verdict(&scores);
    println!("server  blind argmax {:>10.1?}", t.elapsed());
    println!(
        "   ◄──  answer {:.0} kB",
        wire::encode(&answer).len() as f64 / 1024.0
    );

    let t = Instant::now();
    let verdict = client.decrypt_verdict(&answer)?;
    let guess = verdict.key();
    println!("client  decrypt      {:>10.1?}\n", t.elapsed());

    let recovered = caesar::decrypt(&ciphertext, guess);
    let preview: String = recovered.chars().take(64).collect();
    let runners_up: Vec<String> = verdict.finalists()[1..4]
        .iter()
        .map(u8::to_string)
        .collect();
    println!(
        "the server's answer  shift {guess} (then {})",
        runners_up.join(", ")
    );
    println!("which decrypts to    {}…", preview.replace('\n', " "));
    println!(
        "the truth            shift {shift}; plaintext analysis says {}",
        scoring::crack(&letters)
    );
    Ok(())
}

fn run() -> Result<()> {
    match Cli::parse().command {
        Command::Crack {
            server,
            key,
            pad,
            top,
            period,
            text,
        } => crack(&server, &key, pad, top, period, &read_text(text)?),
        Command::Caesar { shift, text } => {
            let text = read_text(text)?;
            print!("{}", caesar::encrypt(&text, shift.rem_euclid(26) as u8));
            if !text.ends_with('\n') {
                println!();
            }
            Ok(())
        }
        Command::Vigenere {
            decrypt,
            keyword,
            text,
        } => {
            let key = caesar::letters(&keyword);
            if key.is_empty() {
                return Err("the keyword needs at least one letter".into());
            }
            let text = read_text(text)?;
            let apply = if decrypt {
                vigenere::decrypt
            } else {
                vigenere::encrypt
            };
            print!("{}", apply(&text, &key));
            if !text.ends_with('\n') {
                println!();
            }
            Ok(())
        }
        Command::Keygen { key, force } => {
            if key.exists() && !force {
                return Err(format!("{} exists; pass --force to replace it", key.display()).into());
            }
            generate_key(&key).map(|_| ())
        }
        Command::Demo { text } => {
            if text.is_empty() {
                demo(sample::ANTONY)
            } else {
                demo(&text.join(" "))
            }
        }
    }
}

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(why) => {
            eprintln!("ettu: {why}");
            ExitCode::FAILURE
        }
    }
}
