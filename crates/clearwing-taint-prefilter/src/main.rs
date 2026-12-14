use std::env;
use std::fs;
use std::path::{Path, PathBuf};

const NOISE_DIRS: &[&str] = &[
    ".git",
    "node_modules",
    "vendor",
    "target",
    "__pycache__",
    ".venv",
    "dist",
    "build",
    "tests",
];

const SUPPORTED_EXTS: &[&str] = &[
    "py", "js", "ts", "go", "rs", "java", "php", "c", "cpp", "h", "rb", "sh", "sol",
];

const HOT_DIRS: &[&str] = &["routes", "handlers", "controllers", "auth", "admin", "api"];
const MAX_FILE_BYTES: u64 = 512 * 1024;

struct Hit {
    path: String,
    score: f64,
    sinks: Vec<&'static str>,
    has_source: bool,
    hot_dir: bool,
}

fn collect_files(root: &Path, dir: &Path, out: &mut Vec<PathBuf>) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    let mut paths: Vec<PathBuf> = entries.flatten().map(|e| e.path()).collect();
    paths.sort();
    for p in paths {
        if p.is_dir() {
            if let Some(name) = p.file_name().and_then(|n| n.to_str()) {
                if NOISE_DIRS.contains(&name) {
                    continue;
                }
            }
            collect_files(root, &p, out);
        } else if p.is_file() {
            let ext_ok = p
                .extension()
                .and_then(|e| e.to_str())
                .map(|e| SUPPORTED_EXTS.contains(&e.to_ascii_lowercase().as_str()))
                .unwrap_or(false);
            if !ext_ok {
                continue;
            }
            if let Ok(meta) = fs::metadata(&p) {
                if meta.len() <= MAX_FILE_BYTES {
                    out.push(p);
                }
            }
        }
    }
}

fn analyze_file(root: &Path, path: &Path) -> Option<Hit> {
    let text = fs::read_to_string(path).ok()?;
    let mut sinks = Vec::new();
    let mut score: f64 = 0.0;

    if text.contains("pickle.loads") || text.contains("yaml.load") || text.contains("unserialize") {
        sinks.push("deserialize");
        score += 0.90;
    }
    if text.contains("os.system")
        || text.contains("subprocess.Popen")
        || text.contains("subprocess.run")
        || text.contains("exec.Command")
    {
        sinks.push("os_exec");
        score += 0.85;
    }
    if text.contains(".execute(") || text.contains("rawQuery") {
        sinks.push("sql");
        score += 0.80;
    }
    if text.contains("eval(") || text.contains("exec(") {
        sinks.push("code_exec");
        score += 0.70;
    }
    if text.contains("send_file(") || text.contains("os.path.join(") {
        sinks.push("path");
        score += 0.70;
    }
    if text.contains("requests.get") || text.contains("urlopen") || text.contains("http.Get") {
        sinks.push("ssrf");
        score += 0.55;
    }
    if sinks.is_empty() {
        return None;
    }

    let has_source = text.contains("request.args")
        || text.contains("request.json")
        || text.contains("req.query")
        || text.contains("req.body")
        || text.contains("os.environ")
        || text.contains("sys.argv");
    if has_source {
        score += 0.50;
    }

    let rel = path.strip_prefix(root).ok()?;
    let hot_dir = rel
        .parent()
        .map(|p| {
            p.iter()
                .filter_map(|c| c.to_str())
                .any(|part| HOT_DIRS.contains(&part.to_ascii_lowercase().as_str()))
        })
        .unwrap_or(false);
    if hot_dir {
        score += 0.25;
    }

    Some(Hit {
        path: rel.to_string_lossy().replace('\\', "/"),
        score: (score * 1000.0).round() / 1000.0,
        sinks,
        has_source,
        hot_dir,
    })
}

fn json_escape(s: &str) -> String {
    s.replace('\\', "\\\\").replace('"', "\\\"")
}

fn main() {
    let args: Vec<String> = env::args().collect();
    let mut root = PathBuf::from(".");
    let mut shard_idx: usize = 0;
    let mut shard_total: usize = 1;
    let mut limit: usize = 100;

    let mut i = 1;
    while i + 1 < args.len() {
        match args[i].as_str() {
            "--root" => root = PathBuf::from(&args[i + 1]),
            "--shard-idx" => shard_idx = args[i + 1].parse().unwrap_or(0),
            "--shard-total" => shard_total = args[i + 1].parse().unwrap_or(1).max(1),
            "--limit" => limit = args[i + 1].parse().unwrap_or(100),
            _ => {}
        }
        i += 2;
    }

    let mut files = Vec::new();
    collect_files(&root, &root, &mut files);

    let mut hits: Vec<Hit> = files
        .into_iter()
        .enumerate()
        .filter(|(idx, _)| idx % shard_total == shard_idx)
        .filter_map(|(_, f)| analyze_file(&root, &f))
        .collect();

    hits.sort_by(|a, b| {
        b.score
            .partial_cmp(&a.score)
            .unwrap_or(std::cmp::Ordering::Equal)
            .then_with(|| a.path.cmp(&b.path))
    });
    hits.truncate(limit);

    print!("[");
    for (idx, h) in hits.iter().enumerate() {
        if idx > 0 {
            print!(",");
        }
        let sinks_json: Vec<String> = h.sinks.iter().map(|s| format!("\"{}\"", s)).collect();
        print!(
            "{{\"path\":\"{}\",\"score\":{:.3},\"sink_classes\":[{}],\"has_taint_source\":{},\"hot_dir\":{}}}",
            json_escape(&h.path),
            h.score,
            sinks_json.join(","),
            h.has_source,
            h.hot_dir
        );
    }
    println!("]");
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scores_os_exec_with_taint_source() {
        let dir = env::temp_dir().join("cw_prefilter_unit_test");
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(dir.join("routes")).unwrap();
        let file = dir.join("routes/exec.py");
        fs::write(&file, "import os\ncmd = request.args['c']\nos.system(cmd)\n").unwrap();
        let hit = analyze_file(&dir, &file).expect("expected hit");
        assert!(hit.has_source);
        assert!(hit.hot_dir);
        assert!(hit.score >= 1.5);
        let _ = fs::remove_dir_all(&dir);
    }
}
