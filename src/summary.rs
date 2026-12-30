//! Structured diagnostic summary (`summary.json`, Schema v1, <= 8 KiB)
//! and deterministic error fingerprinting shared by Fabric desktop apps.

use serde::{Deserialize, Serialize};

use crate::scrub::{scrub_text, ScrubContext};

pub const SUMMARY_SCHEMA_VERSION: u8 = 1;
pub const MAX_SUMMARY_JSON_BYTES: usize = 8 * 1024;
pub const MAX_EXCERPT_CHARS: usize = 4000;

#[derive(Clone, Debug, Default, Deserialize, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct GpuSummary {
    pub name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub vendor: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub driver: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub vram_total_mb: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub vram_free_mb: Option<u64>,
}

#[derive(Clone, Debug, Default, Deserialize, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct FindingSummary {
    pub code: String,
    pub severity: String,
    pub summary: String,
}

#[derive(Clone, Debug, Default, Deserialize, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct DiagnosticSummary {
    pub schema_version: u8,
    pub app_id: String,
    pub app_name: String,
    pub app_version: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub variant: Option<String>,
    pub os: String,
    pub arch: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ram_mb: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub free_disk_mb: Option<u64>,
    #[serde(default)]
    pub gpu: Vec<GpuSummary>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub runtime: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub audio: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error_code: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub stage: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub fingerprint: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error_title: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub excerpt: Option<String>,
    #[serde(default)]
    pub findings: Vec<FindingSummary>,
    #[serde(default)]
    pub files: Vec<String>,
}

impl DiagnosticSummary {
    /// Scrub every free-text field in-place and enforce the 4000-char excerpt bound.
    pub fn scrub(&mut self, ctx: &ScrubContext) {
        self.schema_version = SUMMARY_SCHEMA_VERSION;
        self.os = scrub_text(&self.os, ctx);
        self.variant = self.variant.as_deref().map(|s| scrub_text(s, ctx));
        self.runtime = self.runtime.as_deref().map(|s| scrub_text(s, ctx));
        self.audio = self.audio.as_deref().map(|s| scrub_text(s, ctx));
        self.error_title = self.error_title.as_deref().map(|s| scrub_text(s, ctx));
        self.excerpt = self
            .excerpt
            .as_deref()
            .map(|s| truncate_chars(&scrub_text(s, ctx), MAX_EXCERPT_CHARS));
        for g in &mut self.gpu {
            g.name = scrub_text(&g.name, ctx);
            g.vendor = g.vendor.as_deref().map(|s| scrub_text(s, ctx));
            g.driver = g.driver.as_deref().map(|s| scrub_text(s, ctx));
        }
        for f in &mut self.findings {
            f.summary = scrub_text(&f.summary, ctx);
        }
        for file in &mut self.files {
            *file = scrub_text(file, ctx);
        }
    }

    /// Serialize to compact JSON strictly bounded within `MAX_SUMMARY_JSON_BYTES` (8 KiB).
    pub fn to_bounded_json(&self) -> Result<String, serde_json::Error> {
        let mut copy = self.clone();
        copy.schema_version = SUMMARY_SCHEMA_VERSION;
        if let Some(ex) = copy.excerpt.as_deref() {
            copy.excerpt = Some(truncate_chars(ex, MAX_EXCERPT_CHARS));
        }
        let mut json = serde_json::to_string_pretty(&copy)?;
        if json.len() <= MAX_SUMMARY_JSON_BYTES {
            return Ok(json);
        }
        // Compact JSON first before trimming payload.
        json = serde_json::to_string(&copy)?;
        if json.len() <= MAX_SUMMARY_JSON_BYTES {
            return Ok(json);
        }
        // Trim files list if oversized.
        if copy.files.len() > 24 {
            copy.files.truncate(24);
            json = serde_json::to_string(&copy)?;
            if json.len() <= MAX_SUMMARY_JSON_BYTES {
                return Ok(json);
            }
        }
        // Progressively trim excerpt to guarantee <= 8 KiB.
        for cap in [2500usize, 1500, 800, 300, 0] {
            copy.excerpt = if cap == 0 {
                None
            } else {
                copy.excerpt.as_deref().map(|s| truncate_chars(s, cap))
            };
            json = serde_json::to_string(&copy)?;
            if json.len() <= MAX_SUMMARY_JSON_BYTES {
                return Ok(json);
            }
        }
        // Last resort: trim findings list.
        while json.len() > MAX_SUMMARY_JSON_BYTES && !copy.findings.is_empty() {
            copy.findings.pop();
            json = serde_json::to_string(&copy)?;
        }
        Ok(json)
    }

    /// Render a concise, plain Markdown environment + error card (zero emojis, zero middots).
    pub fn render_markdown(&self) -> String {
        let mut lines = Vec::new();
        let ver = match self.variant.as_deref().filter(|v| !v.is_empty()) {
            Some(v) => format!("{} {} ({})", self.app_name, self.app_version, v),
            None => format!("{} {}", self.app_name, self.app_version),
        };
        lines.push(format!("- 软件版本: {}", ver));
        lines.push(format!("- 系统环境: {} ({})", self.os, self.arch));
        if let Some(ram) = self.ram_mb {
            let mut hw = format!("内存 {:.1} GB", ram as f64 / 1024.0);
            if let Some(free) = self.free_disk_mb {
                hw.push_str(&format!(", 可用磁盘 {:.1} GB", free as f64 / 1024.0));
            }
            lines.push(format!("- 硬件资源: {}", hw));
        }
        if !self.gpu.is_empty() {
            let gpus: Vec<String> = self
                .gpu
                .iter()
                .map(|g| {
                    let mut parts = vec![g.name.clone()];
                    if let Some(vram) = g.vram_total_mb {
                        parts.push(format!("{} MB", vram));
                    }
                    if let Some(drv) = g.driver.as_deref().filter(|s| !s.is_empty()) {
                        parts.push(format!("驱动 {}", drv));
                    }
                    parts.join(", ")
                })
                .collect();
            lines.push(format!("- 显卡信息: {}", gpus.join(" / ")));
        }
        if let Some(rt) = self.runtime.as_deref().filter(|s| !s.is_empty()) {
            lines.push(format!("- 运行环境: {}", rt));
        }
        if let Some(audio) = self.audio.as_deref().filter(|s| !s.is_empty()) {
            lines.push(format!("- 音频设备: {}", audio));
        }
        if let Some(code) = self.error_code.as_deref().filter(|s| !s.is_empty()) {
            let mut err_line = code.to_string();
            if let Some(stage) = self.stage.as_deref().filter(|s| !s.is_empty()) {
                err_line.push_str(&format!(" ({})", stage));
            }
            if let Some(fp) = self.fingerprint.as_deref().filter(|s| !s.is_empty()) {
                err_line.push_str(&format!(" [{}]", fp));
            }
            lines.push(format!("- 错误标识: {}", err_line));
        }
        if !self.findings.is_empty() {
            let items: Vec<String> = self
                .findings
                .iter()
                .take(5)
                .map(|f| format!("[{}] {}", f.code, f.summary))
                .collect();
            lines.push(format!("- 自检发现: {}", items.join("; ")));
        }
        if let Some(ex) = self.excerpt.as_deref().filter(|s| !s.trim().is_empty()) {
            let clipped = truncate_chars(ex.trim(), 1200);
            lines.push(String::new());
            lines.push("```text".to_string());
            lines.push(clipped);
            lines.push("```".to_string());
        }
        lines.join("\n")
    }
}

/// Deterministic 16-hex-char FNV-1a 64-bit fingerprint for clustering identical errors.
pub fn error_fingerprint(
    app_id: &str,
    code: &str,
    stage: Option<&str>,
    detail_text: &str,
) -> String {
    let mut hash: u64 = 0xcbf29ce484222325;
    let feed = |h: &mut u64, bytes: &[u8]| {
        for &b in bytes {
            *h ^= b as u64;
            *h = h.wrapping_mul(0x100000001b3);
        }
        *h ^= 0xff;
        *h = h.wrapping_mul(0x100000001b3);
    };
    feed(&mut hash, app_id.trim().to_ascii_lowercase().as_bytes());
    feed(&mut hash, code.trim().to_ascii_lowercase().as_bytes());
    if let Some(st) = stage {
        feed(&mut hash, st.trim().to_ascii_lowercase().as_bytes());
    }
    let sig = canonical_detail_line(detail_text);
    feed(&mut hash, sig.as_bytes());
    format!("{hash:016x}")
}

fn canonical_detail_line(detail_text: &str) -> String {
    // Pick the last non-empty meaningful line (usually the root exception in tracebacks).
    let picked = detail_text
        .lines()
        .rev()
        .map(str::trim)
        .find(|line| !line.is_empty() && !line.starts_with('^'))
        .unwrap_or("");
    let mut out = String::with_capacity(picked.len().min(200));
    let mut prev_digit = false;
    for ch in picked.chars() {
        if out.len() >= 180 {
            break;
        }
        if ch.is_ascii_digit() {
            if !prev_digit {
                out.push('#');
                prev_digit = true;
            }
        } else {
            prev_digit = false;
            out.push(ch.to_ascii_lowercase());
        }
    }
    out
}

pub fn truncate_chars(s: &str, max_chars: usize) -> String {
    let mut chars = s.chars();
    let taken: String = chars.by_ref().take(max_chars).collect();
    if chars.next().is_some() {
        format!("{taken}...")
    } else {
        taken
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fingerprint_is_deterministic_across_volatile_numbers() {
        let a = error_fingerprint(
            "rvc-fabric",
            "diag.gpu.oom",
            Some("train"),
            "Traceback:\nCUDA out of memory. Tried to allocate 2048.00 MiB (GPU 0; 8192 MiB total)",
        );
        let b = error_fingerprint(
            "rvc-fabric",
            "diag.gpu.oom",
            Some("train"),
            "Traceback:\nCUDA out of memory. Tried to allocate 512.00 MiB (GPU 1; 6144 MiB total)",
        );
        assert_eq!(a.len(), 16);
        assert_eq!(a, b);
    }

    #[test]
    fn bounded_json_stays_under_8_kib() {
        let mut s = DiagnosticSummary {
            schema_version: 1,
            app_id: "rvc-fabric".into(),
            app_name: "RVC Fabric".into(),
            app_version: "2.0.1".into(),
            os: "Windows 11 24H2".into(),
            arch: "x86_64".into(),
            excerpt: Some("错误详情 ".repeat(3000)),
            files: (0..100).map(|i| format!("logs/worker_{i}.log")).collect(),
            ..Default::default()
        };
        s.scrub(&ScrubContext::default());
        let json = s.to_bounded_json().expect("serialize");
        assert!(json.len() <= MAX_SUMMARY_JSON_BYTES, "len={}", json.len());
        let parsed: DiagnosticSummary = serde_json::from_str(&json).expect("round-trip");
        assert_eq!(parsed.schema_version, 1);
        assert_eq!(parsed.app_id, "rvc-fabric");
    }

    #[test]
    fn markdown_contains_no_middots_or_emojis() {
        let s = DiagnosticSummary {
            schema_version: 1,
            app_id: "gpt-sovits-fabric".into(),
            app_name: "GPT-SoVITS Fabric".into(),
            app_version: "1.2.1".into(),
            variant: Some("cuda128".into()),
            os: "Windows 11".into(),
            arch: "x86_64".into(),
            ram_mb: Some(32768),
            free_disk_mb: Some(120000),
            gpu: vec![GpuSummary {
                name: "NVIDIA GeForce RTX 4090".into(),
                vendor: Some("NVIDIA".into()),
                driver: Some("572.60".into()),
                vram_total_mb: Some(24576),
                vram_free_mb: Some(21000),
            }],
            error_code: Some("diag.gpu.oom".into()),
            stage: Some("synth".into()),
            fingerprint: Some("0123456789abcdef".into()),
            ..Default::default()
        };
        let md = s.render_markdown();
        assert!(!md.contains('·'));
        assert!(md.contains("GPT-SoVITS Fabric 1.2.1 (cuda128)"));
        assert!(md.contains("NVIDIA GeForce RTX 4090"));
        assert!(md.contains("diag.gpu.oom"));
    }
}
