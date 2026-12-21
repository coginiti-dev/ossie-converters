// Licensed to the Apache Software Foundation (ASF) under one
// or more contributor license agreements.  See the NOTICE file
// distributed with this work for additional information
// regarding copyright ownership.  The ASF licenses this file
// to you under the Apache License, Version 2.0 (the
// "License"); you may not use this file except in compliance
// with the License.  You may obtain a copy of the License at
//
//   http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing,
// software distributed under the License is distributed on an
// "AS IS" BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY
// KIND, either express or implied.  See the License for the
// specific language governing permissions and limitations
// under the License.

use std::num::NonZeroU32;
use std::ops::Range;
use std::sync::OnceLock;
use unicode_width::UnicodeWidthChar;

const TAB_WIDTH: usize = 4;

/// Byte offset into the layer-wide source address space.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct BytePos(NonZeroU32);

/// Half-open range [start, end) in the global address space.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Span {
    pub start: BytePos,
    pub end: BytePos,
}

impl Span {
    pub fn subspan(self, start_byte: usize, end_byte: usize) -> Option<Span> {
        if end_byte < start_byte {
            return None;
        }
        let base = self.start.raw();
        let end = self.end.raw();
        let start = base.checked_add(u32::try_from(start_byte).ok()?)?;
        let sub_end = base.checked_add(u32::try_from(end_byte).ok()?)?;
        let sub_end = if sub_end == start {
            start.checked_add(1)?
        } else {
            sub_end
        };
        if sub_end > end {
            return None;
        }
        Some(Span {
            start: BytePos::new(start),
            end: BytePos::new(sub_end),
        })
    }
}

/// A value plus the source range it was parsed from.
#[derive(Debug, Clone, PartialEq)]
pub struct Spanned<T> {
    pub value: T,
    pub span: Span,
}

/// Decoded, human-facing coordinates.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Location<'a> {
    pub file: &'a str,
    /// 1-based line number.
    pub line: u32,
    /// 1-based Unicode scalar column for human navigation. Machine consumers
    /// should use `byte_offset`; display caret columns are measured separately.
    pub column: u32,
    /// 0-based byte offset within the file.
    pub byte_offset: u32,
}

#[derive(Debug, Default)]
pub struct SourceMap {
    files: Vec<SourceFile>,
    next_base: u32,
}

#[derive(Debug)]
struct SourceFile {
    path: String,
    content: String,
    base: u32,
    line_starts: OnceLock<Vec<u32>>,
}

#[derive(Debug, Clone)]
pub struct FileSpanBuilder {
    base: u32,
}

impl SourceMap {
    /// Registers a file, allocating the next disjoint base range.
    pub fn add_file(&mut self, path: String, content: String) -> FileSpanBuilder {
        let base = self.next_base.max(1);
        let len = u32::try_from(content.len()).unwrap_or(u32::MAX.saturating_sub(base + 1));
        self.next_base = base.saturating_add(len).saturating_add(1);
        self.files.push(SourceFile {
            path,
            content,
            base,
            line_starts: OnceLock::new(),
        });
        FileSpanBuilder { base }
    }

    pub fn lookup(&self, pos: BytePos) -> Option<Location<'_>> {
        let raw = pos.raw();
        let file = self.files.iter().find(|file| {
            let len = u32::try_from(file.content.len()).ok();
            len.is_some_and(|len| raw >= file.base && raw < file.base.saturating_add(len))
        })?;
        let offset = raw.checked_sub(file.base)?;
        let line_starts = file.line_starts();
        let line_idx = match line_starts.binary_search(&offset) {
            Ok(idx) => idx,
            Err(idx) => idx.saturating_sub(1),
        };
        let line_start = line_starts[line_idx];
        // get() keeps the fail-soft contract: a pos that is not a char
        // boundary (e.g. minted from a miscomputed byte offset) yields None
        // instead of a slice panic.
        let column = file
            .content
            .get(line_start as usize..offset as usize)?
            .chars()
            .filter(|c| *c != '\r')
            .count() as u32
            + 1;

        Some(Location {
            file: &file.path,
            line: line_idx as u32 + 1,
            column,
            byte_offset: offset,
        })
    }

    pub fn snippet(&self, span: Span) -> Option<&str> {
        let (file_idx, start, end) = self.resolve(span)?;
        self.files[file_idx].content.get(start as usize..end as usize)
    }

    pub fn render_annotated(&self, span: Span, message: &str) -> String {
        let Some(start) = self.lookup(span.start) else {
            return message.to_string();
        };
        let Some((file_idx, span_start, span_end)) = self.resolve(span) else {
            return message.to_string();
        };
        let file = &self.files[file_idx];
        let line_starts = file.line_starts();
        let line_idx = start.line.saturating_sub(1) as usize;
        let line_start = line_starts[line_idx] as usize;
        let line_end = file.content[line_start..]
            .find('\n')
            .map(|idx| line_start + idx)
            .unwrap_or(file.content.len());
        let source_line = file.content[line_start..line_end].trim_end_matches('\r');
        let caret_start = span_start as usize;
        let caret_start = caret_start.min(line_end);
        if !file.content.is_char_boundary(caret_start) {
            return message.to_string();
        }

        let requested_end = (span_end as usize).min(line_end);
        let caret_end = if requested_end <= caret_start {
            snap_forward_to_char_boundary(
                file.content.as_str(),
                caret_start.saturating_add(1).min(line_end),
                line_end,
            )
        } else {
            snap_forward_to_char_boundary(file.content.as_str(), requested_end, line_end)
        };
        let Some(caret_end) = caret_end else {
            return message.to_string();
        };

        let Some(prefix) = file.content.get(line_start..caret_start) else {
            return message.to_string();
        };
        let Some(highlighted) = file.content.get(caret_start..caret_end) else {
            return message.to_string();
        };
        let (source_line, _) = normalize_source_fragment(source_line, 0);
        let (_, padding) = normalize_source_fragment(prefix, 0);
        let (_, highlighted_end) = normalize_source_fragment(highlighted, padding);
        let width = highlighted_end.saturating_sub(padding).max(1);

        format!(
            "{}:{}:{}: {}\n  {}\n  {}{}",
            start.file,
            start.line,
            start.column,
            message,
            source_line,
            " ".repeat(padding),
            "^".repeat(width)
        )
    }

    pub fn resolve(&self, span: Span) -> Option<(usize, u32, u32)> {
        let start = span.start.raw();
        let end = span.end.raw();
        if end < start {
            return None;
        }
        self.files.iter().enumerate().find_map(|(idx, file)| {
            let len = u32::try_from(file.content.len()).ok()?;
            let file_end = file.base.checked_add(len)?;
            if start >= file.base && end <= file_end {
                Some((idx, start - file.base, end - file.base))
            } else {
                None
            }
        })
    }

    pub fn paths(&self) -> impl Iterator<Item = &str> {
        self.files.iter().map(|file| file.path.as_str())
    }

    pub fn path_at(&self, index: usize) -> Option<&str> {
        self.files.get(index).map(|file| file.path.as_str())
    }
}

impl FileSpanBuilder {
    pub fn span(&self, local_bytes: Range<usize>) -> Span {
        let start = self
            .base
            .saturating_add(u32::try_from(local_bytes.start).unwrap_or(u32::MAX));
        let end = self
            .base
            .saturating_add(u32::try_from(local_bytes.end).unwrap_or(u32::MAX));
        Span {
            start: BytePos::new(start),
            end: BytePos::new(end),
        }
    }
}

impl BytePos {
    fn new(raw: u32) -> Self {
        BytePos(NonZeroU32::new(raw.max(1)).expect("position values are forced non-zero"))
    }

    fn raw(self) -> u32 {
        self.0.get()
    }
}

impl SourceFile {
    fn line_starts(&self) -> &[u32] {
        self.line_starts.get_or_init(|| {
            let mut starts = vec![0];
            for (idx, byte) in self.content.bytes().enumerate() {
                if byte == b'\n' {
                    starts.push(u32::try_from(idx + 1).unwrap_or(u32::MAX));
                }
            }
            starts
        })
    }
}

fn snap_forward_to_char_boundary(content: &str, mut offset: usize, max: usize) -> Option<usize> {
    while offset < max && !content.is_char_boundary(offset) {
        offset += 1;
    }
    content.is_char_boundary(offset).then_some(offset)
}

fn normalize_source_fragment(s: &str, start_column: usize) -> (String, usize) {
    let mut normalized = String::with_capacity(s.len());
    let mut column = start_column;

    for ch in s.chars() {
        match ch {
            '\t' => {
                let spaces = TAB_WIDTH - (column % TAB_WIDTH);
                normalized.extend(std::iter::repeat(' ').take(spaces));
                column += spaces;
            }
            '\u{200d}' => {}
            '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}' => {
                normalized.push('\u{fffd}');
                column += display_columns('\u{fffd}');
            }
            _ => {
                normalized.push(ch);
                column += display_columns(ch);
            }
        }
    }

    (normalized, column)
}

fn display_columns(ch: char) -> usize {
    if ch == '\r' {
        0
    } else {
        ch.width().unwrap_or(0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn option_span_is_8_bytes() {
        assert_eq!(std::mem::size_of::<Option<Span>>(), 8);
    }

    #[test]
    fn add_file_allocates_disjoint_bases() {
        let mut map = SourceMap::default();
        let first = map.add_file("first.smdl".to_string(), "abc".to_string());
        let second = map.add_file("second.smdl".to_string(), "xyz".to_string());

        assert_eq!(map.lookup(first.span(1..2).start).unwrap().file, "first.smdl");
        assert_eq!(map.lookup(second.span(1..2).start).unwrap().file, "second.smdl");
        assert_ne!(first.span(0..1).start, second.span(0..1).start);
    }

    #[test]
    fn lookup_resolves_line_and_column() {
        let mut map = SourceMap::default();
        let spans = map.add_file("file.smdl".to_string(), "ab\ncd".to_string());

        assert_eq!(
            map.lookup(spans.span(0..1).start),
            Some(Location {
                file: "file.smdl",
                line: 1,
                column: 1,
                byte_offset: 0
            })
        );
        assert_eq!(map.lookup(spans.span(2..3).start).unwrap().column, 3);
        assert_eq!(
            map.lookup(spans.span(3..4).start),
            Some(Location {
                file: "file.smdl",
                line: 2,
                column: 1,
                byte_offset: 3
            })
        );
        assert_eq!(map.lookup(spans.span(4..5).start).unwrap().column, 2);
    }

    #[test]
    fn lookup_is_fail_soft_out_of_range() {
        let mut map = SourceMap::default();
        let spans = map.add_file("file.smdl".to_string(), "abc".to_string());
        assert!(map.lookup(spans.span(99..100).start).is_none());

        let mut other = SourceMap::default();
        let other_spans = other.add_file("other.smdl".to_string(), "abcdefghi".to_string());
        assert!(map.lookup(other_spans.span(5..6).start).is_none());
    }

    #[test]
    fn lookup_and_render_are_fail_soft_on_non_char_boundary() {
        let mut map = SourceMap::default();
        // "aé b": é occupies bytes 1..3, so byte 2 is not a char boundary.
        let spans = map.add_file("file.smdl".to_string(), "aé b".to_string());
        let mid_char = spans.span(2..3);

        assert!(map.lookup(mid_char.start).is_none());
        assert_eq!(map.render_annotated(mid_char, "boom"), "boom");
    }

    #[test]
    fn snippet_round_trips_source_text() {
        let mut map = SourceMap::default();
        let spans = map.add_file("file.smdl".to_string(), "hello world".to_string());

        assert_eq!(map.snippet(spans.span(6..11)), Some("world"));
    }

    #[test]
    fn path_at_returns_file_path_by_resolved_index() {
        let mut map = SourceMap::default();
        let spans = map.add_file("first.smdl".to_string(), "abc".to_string());
        map.add_file("second.smdl".to_string(), "def".to_string());
        let (index, _, _) = map.resolve(spans.span(0..1)).unwrap();

        assert_eq!(map.path_at(index), Some("first.smdl"));
        assert_eq!(map.path_at(99), None);
    }

    #[test]
    fn render_annotated_caret() {
        let mut map = SourceMap::default();
        let content = "name = \"révenue\"\r\nnext".to_string();
        let token = "révenue";
        let token_start = content.find(token).unwrap();
        let spans = map.add_file("file.smdl".to_string(), content);

        assert_eq!(
            map.render_annotated(spans.span(token_start..token_start + token.len()), "bad token"),
            r#"file.smdl:1:9: bad token
  name = "révenue"
          ^^^^^^^"#
        );
    }

    #[test]
    fn caret_aligns_with_tab_indentation() {
        let content = "\t\texpr = \"amount + ?\"".to_string();
        let mut map = SourceMap::default();
        let spans = map.add_file("file.smdl".to_string(), content.clone());
        let question = content.find('?').unwrap();

        assert_eq!(
            map.render_annotated(spans.span(question..question + 1), "bad token"),
            format!(
                "file.smdl:1:20: bad token\n  {}expr = \"amount + ?\"\n  {}^",
                " ".repeat(8),
                " ".repeat(25)
            )
        );
    }

    #[test]
    fn caret_aligns_after_wide_characters() {
        let content = "expr = \"亚洲 ?\"".to_string();
        let mut map = SourceMap::default();
        let spans = map.add_file("file.smdl".to_string(), content.clone());
        let question = content.find('?').unwrap();
        let rendered = map.render_annotated(spans.span(question..question + 1), "bad token");

        assert_eq!(caret_column(&rendered), 15);
    }

    #[test]
    fn caret_aligns_after_emoji() {
        let content = "expr = \"🙂 ?\"".to_string();
        let mut map = SourceMap::default();
        let spans = map.add_file("file.smdl".to_string(), content.clone());
        let question = content.find('?').unwrap();
        let rendered = map.render_annotated(spans.span(question..question + 1), "bad token");

        assert_eq!(caret_column(&rendered), 13);
    }

    #[test]
    fn caret_aligns_with_combining_marks() {
        let content = "expr = \"e\u{301} ?\"".to_string();
        let mut map = SourceMap::default();
        let spans = map.add_file("file.smdl".to_string(), content.clone());
        let question = content.find('?').unwrap();
        let rendered = map.render_annotated(spans.span(question..question + 1), "bad token");

        assert_eq!(caret_column(&rendered), 12);
    }

    #[test]
    fn bidi_controls_render_as_visible_placeholders() {
        let content = "expr = \"abc\u{202e} ?\"".to_string();
        let mut map = SourceMap::default();
        let spans = map.add_file("file.smdl".to_string(), content.clone());
        let question = content.find('?').unwrap();

        assert_eq!(
            map.render_annotated(spans.span(question..question + 1), "bad token"),
            r#"file.smdl:1:14: bad token
  expr = "abc� ?"
               ^"#
        );
    }

    #[test]
    fn zwj_before_span_does_not_shift_caret() {
        let content = "expr = \"👩\u{200d}💻 ?\"".to_string();
        let mut map = SourceMap::default();
        let spans = map.add_file("file.smdl".to_string(), content.clone());
        let question = content.find('?').unwrap();
        let rendered = map.render_annotated(spans.span(question..question + 1), "bad token");

        assert!(rendered.contains("expr = \"👩💻 ?\""));
        assert_eq!(caret_column(&rendered), 15);
    }

    #[test]
    fn zero_width_span_at_multibyte_character_still_renders_annotation() {
        let content = "é".to_string();
        let mut map = SourceMap::default();
        let spans = map.add_file("file.smdl".to_string(), content);

        assert_eq!(
            map.render_annotated(spans.span(0..0), "bad token"),
            r#"file.smdl:1:1: bad token
  é
  ^"#
        );
    }

    fn caret_column(rendered: &str) -> usize {
        rendered
            .lines()
            .nth(2)
            .expect("annotation should include caret line")
            .find('^')
            .expect("caret line should contain caret")
    }

    #[test]
    fn render_annotated_falls_back_without_resolution() {
        let mut map = SourceMap::default();
        let spans = map.add_file("file.smdl".to_string(), "abc".to_string());

        assert_eq!(map.render_annotated(spans.span(10..11), "bad token"), "bad token");
    }
}
