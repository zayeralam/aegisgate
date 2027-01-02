use std::io::{self, Read};
use ciphra_scanner::scan_text;

fn json_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let input = if args.len() > 1 && args[1] != "--stdin" {
        args[1..].join(" ")
    } else {
        let mut buf = String::new();
        if let Err(err) = io::stdin().read_to_string(&mut buf) {
            eprintln!("Failed to read stdin: {err}");
            std::process::exit(2);
        }
        buf
    };

    let report = scan_text(&input);
    let findings_json: Vec<String> = report
        .findings
        .iter()
        .map(|f| {
            format!(
                "{{\"kind\":{},\"severity\":{},\"masked_preview\":{}}}",
                json_escape(f.kind),
                json_escape(f.severity),
                json_escape(&f.masked_preview)
            )
        })
        .collect();

    let signals_json: Vec<String> = report
        .injection_signals
        .iter()
        .map(|s| json_escape(s))
        .collect();

    println!(
        "{{\"risk_score\":{},\"redacted_text\":{},\"findings\":[{}],\"injection_signals\":[{}]}}",
        report.risk_score,
        json_escape(&report.redacted_text),
        findings_json.join(","),
        signals_json.join(",")
    );
}
