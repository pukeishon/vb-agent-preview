//! Deterministic content-type/magic-byte routing, HTML nesting-depth guard,
//! hidden/active node stripping, Readability + GFM Markdown conversion, and
//! 75%/25% head+tail truncation (REV1 §1.3 & §2.1).

use serde::{Deserialize, Serialize};

pub const MAX_HTML_NESTING_DEPTH: usize = 512;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum OutputFormat {
    #[default]
    Markdown,
    Text,
}

impl OutputFormat {
    pub fn parse(raw: &str) -> Result<Self, String> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "markdown" | "md" => Ok(Self::Markdown),
            "text" | "plain" => Ok(Self::Text),
            other => Err(format!(
                "invalid format {:?}; expected \"markdown\" or \"text\"",
                other
            )),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ExtractionStatus {
    Ok,
    NoTextLayer,
    UnsupportedBinary,
    EmptyExtraction,
    Error,
}

#[derive(Debug, Clone)]
pub struct ExtractedDocument {
    pub content_kind: String,
    pub extraction_status: ExtractionStatus,
    pub title: Option<String>,
    pub content: String,
    pub error: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SniffedKind {
    Pdf,
    Binary(&'static str),
    TextLike,
}

/// Sniff raw payload magic bytes BEFORE trusting `Content-Type`.
/// Catches MIME spoofing (e.g., ELF/ZIP/SQLite/image served as `text/html` or
/// `application/pdf`).
pub fn sniff_magic(bytes: &[u8]) -> SniffedKind {
    // PDF spec allows `%PDF-` anywhere within the first 1024 bytes.
    let head = &bytes[..bytes.len().min(1024)];
    if head.windows(5).any(|w| w == b"%PDF-") {
        return SniffedKind::Pdf;
    }
    if bytes.starts_with(b"\x7fELF") {
        return SniffedKind::Binary("elf");
    }
    if bytes.starts_with(b"SQLite format 3\0") {
        return SniffedKind::Binary("sqlite");
    }
    if bytes.starts_with(b"PK\x03\x04")
        || bytes.starts_with(b"PK\x05\x06")
        || bytes.starts_with(b"PK\x07\x08")
    {
        return SniffedKind::Binary("zip");
    }
    if bytes.starts_with(b"\x89PNG\r\n\x1a\n") {
        return SniffedKind::Binary("png");
    }
    if bytes.starts_with(&[0xff, 0xd8, 0xff]) {
        return SniffedKind::Binary("jpeg");
    }
    if bytes.starts_with(b"GIF87a") || bytes.starts_with(b"GIF89a") {
        return SniffedKind::Binary("gif");
    }
    if bytes.len() >= 12 && &bytes[0..4] == b"RIFF" && &bytes[8..12] == b"WEBP" {
        return SniffedKind::Binary("webp");
    }
    if bytes.starts_with(b"\x00asm") {
        return SniffedKind::Binary("wasm");
    }
    if bytes.starts_with(&[0x1f, 0x8b]) {
        return SniffedKind::Binary("gzip");
    }
    if bytes.starts_with(b"BZh") {
        return SniffedKind::Binary("bzip2");
    }
    if bytes.starts_with(&[0xfd, b'7', b'z', b'X', b'Z', 0x00]) {
        return SniffedKind::Binary("xz");
    }
    if bytes.starts_with(b"MZ") && bytes.len() >= 64 && bytes[..64].contains(&0) {
        return SniffedKind::Binary("pe-executable");
    }
    if bytes.len() >= 12 && &bytes[4..8] == b"ftyp" {
        return SniffedKind::Binary("mp4");
    }
    // Check for raw NUL bytes in first 4 KiB (excluding UTF-16 BOMs).
    let sample = &bytes[..bytes.len().min(4096)];
    let is_utf16_bom = sample.starts_with(&[0xfe, 0xff]) || sample.starts_with(&[0xff, 0xfe]);
    if !is_utf16_bom && sample.contains(&0) {
        return SniffedKind::Binary("octet-stream");
    }
    SniffedKind::TextLike
}

/// Normalize a `Content-Type` header down to its lowercase MIME essence.
pub fn mime_essence(content_type: Option<&str>) -> String {
    content_type
        .unwrap_or("")
        .split(';')
        .next()
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase()
}

/// Extract non-PDF content (Markdown, plain text/JSON/XML, HTML, or rejected binary).
/// PDF payloads MUST be routed to `crate::web::pdf` (separate killable worker).
pub fn extract_non_pdf(
    bytes: &[u8],
    content_type: Option<&str>,
    final_url: &str,
    format: OutputFormat,
) -> ExtractedDocument {
    match sniff_magic(bytes) {
        SniffedKind::Binary(kind) => {
            return ExtractedDocument {
                content_kind: kind.to_string(),
                extraction_status: ExtractionStatus::UnsupportedBinary,
                title: None,
                content: format!("[unsupported binary content: {}, {} bytes]", kind, bytes.len()),
                error: Some(format!("unsupported binary content ({})", kind)),
            };
        }
        SniffedKind::Pdf => {
            return ExtractedDocument {
                content_kind: "pdf".to_string(),
                extraction_status: ExtractionStatus::Error,
                title: None,
                content: String::new(),
                error: Some("internal routing error: PDF payload must use bounded pdf worker".into()),
            };
        }
        SniffedKind::TextLike => {}
    }

    let mime = mime_essence(content_type);
    if is_binary_mime(&mime) {
        return ExtractedDocument {
            content_kind: mime.clone(),
            extraction_status: ExtractionStatus::UnsupportedBinary,
            title: None,
            content: format!("[unsupported binary content: {}, {} bytes]", mime, bytes.len()),
            error: Some(format!("unsupported binary content ({})", mime)),
        };
    }

    let text = decode_text_bytes(bytes);

    // 1. Markdown pass-through (zero HTML parsing overhead).
    if matches!(mime.as_str(), "text/markdown" | "text/x-markdown") {
        let title = extract_markdown_heading(&text);
        return ExtractedDocument {
            content_kind: "markdown".to_string(),
            extraction_status: ExtractionStatus::Ok,
            title,
            content: normalize_whitespace(&text),
            error: None,
        };
    }

    // 2. Plain text / JSON / XML pass-through.
    if matches!(
        mime.as_str(),
        "text/plain"
            | "application/json"
            | "application/ld+json"
            | "application/xml"
            | "text/xml"
            | "application/rss+xml"
            | "application/atom+xml"
            | "text/csv"
    ) {
        return ExtractedDocument {
            content_kind: if mime.is_empty() {
                "text".to_string()
            } else {
                mime
            },
            extraction_status: ExtractionStatus::Ok,
            title: None,
            content: normalize_whitespace(&text),
            error: None,
        };
    }

    // 3. HTML / XHTML (or sniffed HTML when Content-Type is empty/generic).
    let looks_html = matches!(mime.as_str(), "text/html" | "application/xhtml+xml")
        || (mime.is_empty() && looks_like_html(&text));
    if looks_html {
        return extract_html(&text, final_url, format);
    }

    // Fallback: treat remaining text/* as plain text.
    if mime.starts_with("text/") || mime.is_empty() {
        return ExtractedDocument {
            content_kind: "text".to_string(),
            extraction_status: ExtractionStatus::Ok,
            title: None,
            content: normalize_whitespace(&text),
            error: None,
        };
    }

    ExtractedDocument {
        content_kind: mime.clone(),
        extraction_status: ExtractionStatus::UnsupportedBinary,
        title: None,
        content: format!("[unsupported binary content: {}, {} bytes]", mime, bytes.len()),
        error: Some(format!("unsupported content type ({})", mime)),
    }
}

fn is_binary_mime(mime: &str) -> bool {
    mime.starts_with("image/")
        || mime.starts_with("audio/")
        || mime.starts_with("video/")
        || mime.starts_with("font/")
        || matches!(
            mime,
            "application/octet-stream"
                | "application/zip"
                | "application/gzip"
                | "application/x-gzip"
                | "application/x-tar"
                | "application/x-7z-compressed"
                | "application/x-executable"
                | "application/wasm"
                | "application/vnd.sqlite3"
        )
}

fn looks_like_html(text: &str) -> bool {
    let sample: String = text.chars().take(512).collect();
    let lower = sample.to_ascii_lowercase();
    lower.contains("<!doctype html")
        || lower.contains("<html")
        || lower.contains("<head")
        || lower.contains("<body")
        || lower.contains("<article")
        || lower.contains("<main")
        || lower.contains("<p>")
        || lower.contains("<div")
}

fn decode_text_bytes(bytes: &[u8]) -> String {
    // Strip UTF-8 BOM if present; fall back to lossy UTF-8.
    let slice = bytes.strip_prefix(&[0xef, 0xbb, 0xbf]).unwrap_or(bytes);
    String::from_utf8_lossy(slice).into_owned()
}

fn extract_markdown_heading(md: &str) -> Option<String> {
    for line in md.lines().take(20) {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix("# ") {
            let t = rest.trim();
            if !t.is_empty() {
                return Some(t.to_string());
            }
        }
    }
    None
}

/// Fast single-pass lexical HTML nesting depth guard (DSH pattern, REV1 §2.1).
/// Rejects deeply nested adversarial HTML (> 512 levels) in milliseconds BEFORE
/// invoking `html5ever` / `dom_smoothie` / `htmd`.
pub fn check_html_nesting_depth(html: &str, max_depth: usize) -> Result<usize, String> {
    let bytes = html.as_bytes();
    let mut i = 0usize;
    let mut depth = 0usize;
    let mut max_seen = 0usize;
    let mut raw_text_end: Option<&'static [u8]> = None;

    while i < bytes.len() {
        if let Some(end_tag) = raw_text_end {
            if let Some(rel) = find_ascii_ci(&bytes[i..], end_tag) {
                i += rel + end_tag.len();
                while i < bytes.len() && bytes[i] != b'>' {
                    i += 1;
                }
                if i < bytes.len() {
                    i += 1;
                }
                depth = depth.saturating_sub(1);
                raw_text_end = None;
                continue;
            } else {
                break;
            }
        }

        if bytes[i] != b'<' {
            i += 1;
            continue;
        }
        if bytes[i..].starts_with(b"<!--") {
            if let Some(end) = find_subslice(&bytes[i + 4..], b"-->") {
                i += 4 + end + 3;
                continue;
            } else {
                break;
            }
        }
        if bytes[i..].starts_with(b"<!") || bytes[i..].starts_with(b"<?") {
            if let Some(gt) = bytes[i..].iter().position(|&b| b == b'>') {
                i += gt + 1;
                continue;
            } else {
                break;
            }
        }

        let is_close = i + 1 < bytes.len() && bytes[i + 1] == b'/';
        let name_start = if is_close { i + 2 } else { i + 1 };
        if name_start >= bytes.len() || !bytes[name_start].is_ascii_alphabetic() {
            i += 1;
            continue;
        }
        let mut name_end = name_start;
        while name_end < bytes.len()
            && (bytes[name_end].is_ascii_alphanumeric()
                || bytes[name_end] == b'-'
                || bytes[name_end] == b':')
        {
            name_end += 1;
        }
        let tag_lower = html[name_start..name_end].to_ascii_lowercase();

        // Advance to closing '>' respecting quoted attribute values.
        let mut j = name_end;
        let mut quote: Option<u8> = None;
        while j < bytes.len() {
            let b = bytes[j];
            if let Some(q) = quote {
                if b == q {
                    quote = None;
                }
            } else if b == b'"' || b == b'\'' {
                quote = Some(b);
            } else if b == b'>' {
                break;
            }
            j += 1;
        }
        if j >= bytes.len() {
            break;
        }
        let self_closing = !is_close && j > name_end && bytes[j - 1] == b'/';
        i = j + 1;

        if is_void_tag(&tag_lower) || self_closing {
            continue;
        }
        if is_close {
            depth = depth.saturating_sub(1);
        } else {
            depth += 1;
            if depth > max_seen {
                max_seen = depth;
            }
            if depth > max_depth {
                return Err(format!(
                    "WEB_EXTRACT_MALFORMED: HTML nesting depth exceeded limit ({} > {})",
                    depth, max_depth
                ));
            }
            if tag_lower == "script" {
                raw_text_end = Some(b"</script");
            } else if tag_lower == "style" {
                raw_text_end = Some(b"</style");
            }
        }
    }
    Ok(max_seen)
}

fn is_void_tag(tag: &str) -> bool {
    matches!(
        tag,
        "area"
            | "base"
            | "br"
            | "col"
            | "embed"
            | "hr"
            | "img"
            | "input"
            | "link"
            | "meta"
            | "param"
            | "source"
            | "track"
            | "wbr"
    )
}

fn is_stripped_active_tag(tag: &str) -> bool {
    matches!(
        tag,
        "script" | "style" | "noscript" | "template" | "iframe" | "object" | "embed"
    )
}

/// Strip active elements (`script`, `style`, `noscript`, `template`, `iframe`,
/// `object`, `embed`) and CSS/ARIA-hidden elements (`hidden`, `aria-hidden="true"`,
/// `style="...display:none..."`, `style="...visibility:hidden..."`) prior to
/// Readability and Markdown conversion.
pub fn strip_active_and_hidden_html(html: &str) -> String {
    let bytes = html.as_bytes();
    let mut out = String::with_capacity(html.len());
    let mut i = 0usize;
    // Stack of `(tag_name, depth_of_same_tag)` for currently suppressed subtrees.
    let mut skip_stack: Vec<String> = Vec::new();

    while i < bytes.len() {
        if bytes[i] != b'<' {
            let next_lt = bytes[i..]
                .iter()
                .position(|&b| b == b'<')
                .map(|p| i + p)
                .unwrap_or(bytes.len());
            if skip_stack.is_empty() {
                out.push_str(&html[i..next_lt]);
            }
            i = next_lt;
            continue;
        }

        // Comments: drop completely so hidden prompt comments cannot leak.
        if bytes[i..].starts_with(b"<!--") {
            if let Some(end) = find_subslice(&bytes[i + 4..], b"-->") {
                i += 4 + end + 3;
                continue;
            } else {
                break;
            }
        }

        // Doctype / declarations
        if bytes[i..].starts_with(b"<!") || bytes[i..].starts_with(b"<?") {
            let gt = bytes[i..]
                .iter()
                .position(|&b| b == b'>')
                .map(|p| i + p + 1)
                .unwrap_or(bytes.len());
            if skip_stack.is_empty() {
                out.push_str(&html[i..gt]);
            }
            i = gt;
            continue;
        }

        let is_close = i + 1 < bytes.len() && bytes[i + 1] == b'/';
        let name_start = if is_close { i + 2 } else { i + 1 };
        if name_start >= bytes.len() || !bytes[name_start].is_ascii_alphabetic() {
            if skip_stack.is_empty() {
                out.push('<');
            }
            i += 1;
            continue;
        }
        let mut name_end = name_start;
        while name_end < bytes.len()
            && (bytes[name_end].is_ascii_alphanumeric()
                || bytes[name_end] == b'-'
                || bytes[name_end] == b':')
        {
            name_end += 1;
        }
        let tag_lower = html[name_start..name_end].to_ascii_lowercase();

        // Find end of tag respecting quoted attributes.
        let mut j = name_end;
        let mut quote: Option<u8> = None;
        while j < bytes.len() {
            let b = bytes[j];
            if let Some(q) = quote {
                if b == q {
                    quote = None;
                }
            } else if b == b'"' || b == b'\'' {
                quote = Some(b);
            } else if b == b'>' {
                break;
            }
            j += 1;
        }
        if j >= bytes.len() {
            break;
        }
        let self_closing = !is_close && j > name_end && bytes[j - 1] == b'/';
        let attrs = &html[name_end..j];
        let tag_end = j + 1;

        if !skip_stack.is_empty() {
            if is_close {
                if skip_stack.last().is_some_and(|top| top == &tag_lower) {
                    skip_stack.pop();
                }
            } else if !self_closing
                && !is_void_tag(&tag_lower)
                && skip_stack.last().is_some_and(|top| top == &tag_lower)
            {
                // Track nested same-name element inside a suppressed subtree so
                // an inner `</div>` does not prematurely end an outer hidden `<div>`.
                skip_stack.push(tag_lower);
            }
            i = tag_end;
            continue;
        }

        if !is_close && (is_stripped_active_tag(&tag_lower) || attrs_indicate_hidden(attrs)) {
            if !self_closing && !is_void_tag(&tag_lower) {
                skip_stack.push(tag_lower);
            }
            i = tag_end;
            continue;
        }

        out.push_str(&html[i..tag_end]);
        i = tag_end;
    }

    out
}

fn attrs_indicate_hidden(attrs: &str) -> bool {
    if attrs.trim().is_empty() {
        return false;
    }
    let lower = attrs.to_ascii_lowercase();
    // 1. Standalone boolean `hidden` attribute (e.g., ` hidden`, ` hidden=""`, ` hidden="hidden"`).
    let bytes = lower.as_bytes();
    let mut pos = 0;
    while let Some(rel) = lower[pos..].find("hidden") {
        let abs = pos + rel;
        let before_ok = abs == 0 || bytes[abs - 1].is_ascii_whitespace();
        let after = abs + 6;
        let after_ok = after == bytes.len()
            || bytes[after].is_ascii_whitespace()
            || bytes[after] == b'='
            || bytes[after] == b'/';
        if before_ok && after_ok {
            return true;
        }
        pos = abs + 6;
    }
    // 2. `aria-hidden="true"` / `aria-hidden='true'` / `aria-hidden=true`
    let compact: String = lower.chars().filter(|c| !c.is_whitespace()).collect();
    if compact.contains("aria-hidden=\"true\"")
        || compact.contains("aria-hidden='true'")
        || compact.contains("aria-hidden=true")
    {
        return true;
    }
    // 3. Inline `style` containing `display:none` or `visibility:hidden`
    if compact.contains("display:none") || compact.contains("visibility:hidden") {
        return true;
    }
    false
}

fn extract_html(raw_html: &str, final_url: &str, format: OutputFormat) -> ExtractedDocument {
    if let Err(err) = check_html_nesting_depth(raw_html, MAX_HTML_NESTING_DEPTH) {
        return ExtractedDocument {
            content_kind: "html".to_string(),
            extraction_status: ExtractionStatus::Error,
            title: None,
            content: String::new(),
            error: Some(err),
        };
    }

    let cleaned = strip_active_and_hidden_html(raw_html);
    let fallback_title = extract_html_title(&cleaned);

    // Run `dom_smoothie` Readability extraction; fall back to cleaned HTML body
    // when a short/simple page has no article wrapper.
    let cfg = dom_smoothie::Config {
        max_elements_to_parse: 50_000,
        ..Default::default()
    };
    let (title, body_html, plain_text_fallback) =
        match dom_smoothie::Readability::new(cleaned.as_str(), Some(final_url), Some(cfg))
            .and_then(|mut r| r.parse())
        {
            Ok(article) => {
                let t = if article.title.trim().is_empty() {
                    fallback_title.clone()
                } else {
                    Some(article.title.trim().to_string())
                };
                let html_str = article.content.to_string();
                let txt_str = article.text_content.to_string();
                if txt_str.trim().is_empty() {
                    (t, cleaned.clone(), None)
                } else {
                    (t, html_str, Some(txt_str))
                }
            }
            Err(_) => (fallback_title, cleaned.clone(), None),
        };

    let converter = htmd::HtmlToMarkdown::builder()
        .skip_tags(vec![
            "script", "style", "noscript", "template", "iframe", "object", "embed",
        ])
        .build();

    let rendered = match format {
        OutputFormat::Markdown => match converter.convert(&body_html) {
            Ok(md) if !md.trim().is_empty() => md,
            _ => match converter.convert(&cleaned) {
                Ok(md) if !md.trim().is_empty() => md,
                _ => plain_text_fallback.unwrap_or_default(),
            },
        },
        OutputFormat::Text => {
            if let Some(txt) = plain_text_fallback.filter(|s| !s.trim().is_empty()) {
                txt
            } else {
                converter.convert(&cleaned).unwrap_or_default()
            }
        }
    };

    ExtractedDocument {
        content_kind: match format {
            OutputFormat::Markdown => "markdown".to_string(),
            OutputFormat::Text => "text".to_string(),
        },
        extraction_status: ExtractionStatus::Ok,
        title,
        content: normalize_whitespace(&rendered),
        error: None,
    }
}

fn extract_html_title(html: &str) -> Option<String> {
    let bytes = html.as_bytes();
    let start = find_ascii_ci(bytes, b"<title")?;
    let after_open = bytes[start..].iter().position(|&b| b == b'>')? + start + 1;
    let end = find_ascii_ci(&bytes[after_open..], b"</title>")? + after_open;
    let raw = html[after_open..end].trim();
    if raw.is_empty() {
        None
    } else {
        Some(raw.split_whitespace().collect::<Vec<_>>().join(" "))
    }
}

fn normalize_whitespace(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut blank_run = 0usize;
    for line in s.lines() {
        let trimmed_end = line.trim_end();
        if trimmed_end.is_empty() {
            blank_run += 1;
            if blank_run <= 2 && !out.is_empty() {
                out.push('\n');
            }
        } else {
            blank_run = 0;
            out.push_str(trimmed_end);
            out.push('\n');
        }
    }
    out.trim().to_string()
}

/// Deterministic 75% head / 25% tail line-snapped truncation (Hermes pattern, REV1 §1.3).
pub fn truncate_head_tail(
    content: &str,
    char_limit: usize,
    artifact_id: &str,
    total_lines: usize,
) -> (String, bool) {
    let total_chars = content.chars().count();
    if total_chars <= char_limit {
        return (content.to_string(), false);
    }

    let head_budget = (char_limit * 3) / 4;
    let tail_budget = char_limit.saturating_sub(head_budget);

    let head_byte = char_index_to_byte(content, head_budget);
    // Snap head backward to a newline boundary if within the last 20% of head_budget.
    let snapped_head_end = content[..head_byte]
        .rfind('\n')
        .filter(|&pos| pos >= head_byte.saturating_mul(4) / 5)
        .unwrap_or(head_byte);

    let tail_start_char = total_chars.saturating_sub(tail_budget);
    let tail_byte = char_index_to_byte(content, tail_start_char).max(snapped_head_end);
    // Snap tail forward to a newline boundary if within the first 20% of tail_budget.
    let snapped_tail_start = content[tail_byte..]
        .find('\n')
        .map(|rel| tail_byte + rel + 1)
        .filter(|&pos| pos <= content.len() && pos.saturating_sub(tail_byte) <= (content.len() - tail_byte) / 5 + 1)
        .unwrap_or(tail_byte);

    let omitted_chars = content[snapped_head_end..snapped_tail_start].chars().count();
    let head_lines = content[..snapped_head_end].lines().count();
    let marker = format!(
        "\n\n[... truncated {} chars; full content ({} lines) spilled to artifact_id={}. Use web_artifact_read(artifact_id=\"{}\", offset_line={}, limit_lines=200) to inspect omitted middle ...]\n\n",
        omitted_chars,
        total_lines,
        artifact_id,
        artifact_id,
        head_lines + 1
    );

    let mut out = String::with_capacity(
        snapped_head_end + marker.len() + (content.len() - snapped_tail_start),
    );
    out.push_str(&content[..snapped_head_end]);
    out.push_str(&marker);
    out.push_str(&content[snapped_tail_start..]);
    (out, true)
}

fn char_index_to_byte(s: &str, char_idx: usize) -> usize {
    s.char_indices()
        .nth(char_idx)
        .map(|(b, _)| b)
        .unwrap_or(s.len())
}

fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || needle.len() > haystack.len() {
        return None;
    }
    haystack.windows(needle.len()).position(|w| w == needle)
}

fn find_ascii_ci(haystack: &[u8], needle_lower: &[u8]) -> Option<usize> {
    if needle_lower.is_empty() || needle_lower.len() > haystack.len() {
        return None;
    }
    haystack
        .windows(needle_lower.len())
        .position(|w| w.eq_ignore_ascii_case(needle_lower))
}
