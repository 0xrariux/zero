// SPDX-License-Identifier: GPL-3.0-only
//! Lexer and shared parser for scalar code, direct calls, byte views and entry programs.
use std::collections::HashMap;
pub(crate) mod chain;
pub(crate) mod rule;
pub(crate) mod system;
pub const MAX_BYTES: usize = 1 << 20;
const MAX_DEPTH: usize = 64;
pub type Id = usize;

#[derive(Default, Debug, Clone)]
pub struct Contracts {
    pub no_stack: bool,
    pub max: Option<usize>,
}

#[derive(Clone, Copy)]
struct Token<'a> {
    text: &'a str,
    line: usize,
    column: usize,
}

fn lex<'a>(file: &str, source: &'a str) -> Result<Vec<Token<'a>>, String> {
    tokenize(file, source, false)
}
fn tokenize<'a>(file: &str, source: &'a str, system: bool) -> Result<Vec<Token<'a>>, String> {
    if source.len() > MAX_BYTES {
        return Err(format!("{file}:1:1: source exceeds {MAX_BYTES} bytes"));
    }
    let mut tokens = Vec::new();
    let (mut line, mut column) = (1, 1);
    let mut rest = source;
    while let Some(&first) = rest.as_bytes().first() {
        let size = match first {
            b' ' | b'\t' | b'\r' => {
                column += 1;
                rest = &rest[1..];
                continue;
            }
            b'/' if rest.starts_with("//") => {
                let end = rest.find('\n').unwrap_or(rest.len());
                column += rest[..end].chars().count();
                rest = &rest[end..];
                continue;
            }
            b'a'..=b'z' | b'A'..=b'Z' | b'_' => rest
                .bytes()
                .take_while(|c| c.is_ascii_alphanumeric() || *c == b'_')
                .count(),
            b'0' if system && rest.starts_with("0x") => {
                2 + rest[2..].bytes().take_while(u8::is_ascii_hexdigit).count()
            }
            b'>' if system && rest.starts_with(">>") => 2,
            b'*' | b'|' | b'^' if system => 1,
            b'0'..=b'9' => rest.bytes().take_while(u8::is_ascii_digit).count(),
            b'<' if rest.starts_with("<<") || rest.starts_with("<=") => 2,
            b'>' if rest.starts_with(">=") => 2,
            b'&' if rest.starts_with("&&") => 2,
            b'=' if rest.starts_with("==") => 2,
            b'!' if rest.starts_with("!=") => 2,
            b'-' if rest.starts_with("->") => 2,
            b'<' | b'>' | b'-' | b'&' | b'[' | b']' | b';' | b'@' | b'+' | b'(' | b')' | b'{'
            | b'}' | b'.' | b':' | b',' | b'=' | b'\n' => 1,
            _ => {
                return Err(format!(
                    "{file}:{line}:{column}: unsupported character or operation '{}'",
                    rest.chars().next().unwrap_or_default()
                ));
            }
        };
        tokens.push(Token {
            text: &rest[..size],
            line,
            column,
        });
        rest = &rest[size..];
        if first == b'\n' {
            line += 1;
            column = 1;
        } else {
            column += size;
        }
    }
    tokens.push(Token {
        text: "",
        line,
        column,
    });
    Ok(tokens)
}

struct Parser<'a> {
    file: &'a str,
    tokens: Vec<Token<'a>>,
    pos: usize,
    locals: HashMap<&'a str, Id>,
}

impl<'a> Parser<'a> {
    fn peek(&self) -> &'a str {
        self.tokens[self.pos].text
    }

    fn error(&self, cause: &str) -> String {
        let t = self.tokens[self.pos];
        let found = match t.text {
            "\n" => "end of line",
            "" => "end of file",
            other => other,
        };
        format!(
            "{}:{}:{}: {cause} (found '{found}')",
            self.file, t.line, t.column
        )
    }

    fn take(&mut self, text: &str) -> bool {
        if self.peek() == text {
            self.pos += 1;
            true
        } else {
            false
        }
    }

    fn expect(&mut self, text: &str) -> Result<(), String> {
        if self.take(text) {
            Ok(())
        } else {
            Err(self.error(&format!("expected '{text}'")))
        }
    }

    fn lines(&mut self) {
        while self.take("\n") {}
    }

    fn name(&mut self) -> Result<&'a str, String> {
        let s = self.peek();
        if !matches!(s.as_bytes().first(), Some(b'a'..=b'z' | b'A'..=b'Z' | b'_'))
            || matches!(s, "export" | "fn" | "let" | "return" | "u64")
        {
            return Err(self.error("expected non-reserved ASCII identifier"));
        }
        if self.locals.contains_key(s) {
            return Err(self.error("duplicate name"));
        }
        self.pos += 1;
        Ok(s)
    }

    fn contracts(&mut self) -> Result<Contracts, String> {
        let mut c = Contracts::default();
        self.lines();
        while self.take("@") {
            match self.peek() {
                "no_stack" if !c.no_stack => {
                    self.pos += 1;
                    c.no_stack = true;
                }
                "max_instructions" if c.max.is_none() => {
                    self.pos += 1;
                    self.expect("(")?;
                    c.max = Some(
                        self.peek()
                            .parse()
                            .map_err(|_| self.error("expected unsigned instruction budget"))?,
                    );
                    self.pos += 1;
                    self.expect(")")?;
                }
                "no_stack" | "max_instructions" => return Err(self.error("duplicate annotation")),
                _ => return Err(self.error("unknown annotation")),
            }
            self.lines();
        }
        Ok(c)
    }

    fn end_statement(&mut self) -> Result<(), String> {
        if !matches!(self.peek(), "\n" | "}") {
            return Err(self.error("expected newline or '}'"));
        }
        self.lines();
        Ok(())
    }
}
