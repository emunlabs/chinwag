// Copyright 2026 Emun Labs, Inc.
// SPDX-License-Identifier: Apache-2.0
#![forbid(unsafe_code)]

mod pair;

use std::{
    env, fs,
    io::{self, Write},
    os::unix::fs::{OpenOptionsExt, PermissionsExt},
    path::PathBuf,
};

type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;

const HOST: &str = if cfg!(target_os = "macos") {
    "Mac"
} else {
    "host"
};

// The order is part of the v1 wire format. Only these labels can reach the report.
const TOOLS: [(&str, &str); 8] = [
    ("Codex", "codex"),
    ("Gemini CLI", "gemini"),
    ("Antigravity", "agy"),
    ("Grok Build", "grok"),
    ("Claude Code", "claude"),
    ("Ollama", "ollama"),
    ("Recursive", "rec"),
    ("MLX LM", "mlx_lm.generate"),
];

fn discover(paths: impl Iterator<Item = PathBuf>) -> u8 {
    let mut found = 0u8;
    for dir in paths.filter(|path| path.is_absolute()) {
        for (index, (_, name)) in TOOLS.iter().enumerate() {
            if fs::metadata(dir.join(name))
                .is_ok_and(|file| file.is_file() && file.permissions().mode() & 0o111 != 0)
            {
                found |= 1 << index;
            }
        }
    }
    found
}

fn matches(bits: u8) -> impl Iterator<Item = (&'static str, &'static str)> {
    TOOLS
        .into_iter()
        .enumerate()
        .filter_map(move |(i, tool)| (bits & (1 << i) != 0).then_some(tool))
}

fn labels(bits: u8) -> String {
    let tools = matches(bits).map(|(name, _)| name).collect::<Vec<_>>();
    if tools.is_empty() {
        "No matching commands".into()
    } else {
        tools.join(" · ")
    }
}

fn prompt(question: &str) -> Result<String> {
    print!("{question} ");
    io::stdout().flush()?;
    let mut line = String::new();
    io::stdin().read_line(&mut line)?;
    Ok(line.trim().to_owned())
}

fn rows(bits: u8) -> String {
    if bits == 0 {
        return "<p>No matching commands</p>".into();
    }
    let entries = matches(bits)
        .map(|(name, command)| format!("<div><dt>{name}</dt><dd><code>{command}</code></dd></div>"))
        .collect::<String>();
    format!("<dl>{entries}</dl>")
}

fn report(local: u8, remote: Option<u8>) -> Result<()> {
    let other = match remote {
        Some(bits) => format!(
            "<h2>Other host · {}</h2>{}<footer>Other inventory verified with ML-DSA-65</footer>",
            bits.count_ones(),
            rows(bits)
        ),
        None => "<footer>Local inventory · No messages sent</footer>".into(),
    };
    let html = include_str!("report.html")
        .replace("{{host}}", HOST)
        .replace("{{count}}", &local.count_ones().to_string())
        .replace("{{local}}", &rows(local))
        .replace("{{other}}", &other);
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open("everyone.html")?;
    file.write_all(html.as_bytes())?;
    println!("Open everyone.html to see the roll call. Keep the file private.");
    Ok(())
}

fn main() -> Result<()> {
    let (mut pairing, mut save) = (false, false);
    for arg in env::args().skip(1) {
        match arg.as_str() {
            "--pair" => pairing = true,
            "--report" => save = true,
            "--help" | "-h" => {
                println!(
                    "everyones-here [--pair] [--report]\n  --pair    Offer a signed exchange over a configured Chinwag bus\n  --report  Create everyone.html in this directory"
                );
                return Ok(());
            }
            _ => return Err("usage: everyones-here [--pair] [--report]".into()),
        }
    }
    println!("cw   chinwag  /  Everyone’s Here\n");
    println!("Dave   Mind if I see what you’ve got on this rig?");
    println!("I’ll check eight command names on PATH. I won’t run them or read your logins.");
    if prompt("Look now? [y/N]")? != "y" {
        println!("Skipped. Nothing scanned.");
        return Ok(());
    }
    if save && std::path::Path::new("everyone.html").try_exists()? {
        return Err("Choose a fresh directory for everyone.html before continuing".into());
    }
    let bits = discover(env::split_paths(&env::var_os("PATH").unwrap_or_default()));
    println!("\nThis {HOST}  ·  {}\n{}", bits.count_ones(), labels(bits));
    println!("These are command names. No agent has been contacted.");
    let peer = if pairing { pair::run(bits)? } else { None };
    if let Some(other) = peer {
        println!("\nOther host  ·  {}\n{}", other.count_ones(), labels(other));
        println!("Dave   I checked the other session’s ML-DSA-65 signature.");
    }
    if save {
        report(bits, peer)?;
    }
    Ok(())
}
