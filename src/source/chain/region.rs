// SPDX-License-Identifier: GPL-3.0-only
//! A grant can enter only as a parameter. A lexical restriction replaces
//! the original target for the sole, terminal copy in this fragment.
use super::view::View;
use super::{Parser, lex};
use serde::Serialize;
use std::collections::BTreeMap;

type Result<T> = std::result::Result<T, String>;
pub(crate) type Slot = (u16, u16);

#[derive(Debug, Serialize, PartialEq, Eq, Clone, Copy)]
pub(crate) enum Kind {
    Direct,
    Payload,
    Field,
}

#[derive(Debug, Serialize)]
pub(crate) struct Region {
    pub name: String,
    pub kind: Kind,
    pub imports: BTreeMap<String, usize>,
    pub scratch: u16,
    pub delegate: Option<String>,
    pub reverse: bool,
    pub limit: u16,
    pub restrict: Option<Slot>,
    pub refusal: u16,
    pub offset: Option<Slot>,
    pub count: Option<Slot>,
    pub field_source: Option<Slot>,
    fields: Vec<(String, usize, usize)>,
    field_count: u16,
}

impl Region {
    pub fn validator(&self) -> Option<&str> {
        self.imports.keys().next().map(String::as_str)
    }
    pub fn arity(&self) -> usize {
        match self.kind {
            Kind::Direct => 4,
            Kind::Payload => 3,
            Kind::Field => 2,
        }
    }
    pub fn resolve(&mut self, file: &str, v: &View) -> Result<()> {
        let slot = |i: usize| {
            let (name, line, col) = &self.fields[i];
            v.fields
                .iter()
                .find(|f| f.name == *name)
                .map(|f| (f.offset, f.width))
                .ok_or_else(|| {
                    format!(
                        "{file}:{line}:{col}: unknown field {name} in {}",
                        v.structure
                    )
                })
        };
        self.offset = Some(slot(0)?);
        if self.kind == Kind::Field {
            let source = slot(1)?;
            if self.field_count != source.1 {
                let (_, line, col) = self.fields[1];
                return Err(format!(
                    "{file}:{line}:{col}: copy must cover exactly one field"
                ));
            }
            self.field_source = Some(source);
        } else {
            self.count = Some(slot(1)?);
        }
        Ok(())
    }
}

fn name<'a>(p: &mut Parser<'a>) -> Result<&'a str> {
    if matches!(
        p.peek(),
        "bytes"
            | "grant"
            | "validate"
            | "extent"
            | "restrict"
            | "region"
            | "bytes_of"
            | "else"
            | "if"
            | "import"
            | "struct"
            | "_"
    ) {
        return Err(p.error("reserved region identifier"));
    }
    let id = p.name()?;
    p.locals.insert(id, 0);
    Ok(id)
}
fn number(p: &mut Parser<'_>) -> Result<u16> {
    let n = p
        .peek()
        .parse::<u16>()
        .ok()
        .filter(|n| *n <= 4095)
        .ok_or_else(|| p.error("expected a static unsigned 12-bit bound"))?;
    p.pos += 1;
    Ok(n)
}
fn field(p: &mut Parser<'_>, binding: &str) -> Result<(String, usize, usize)> {
    p.expect(binding)?;
    p.expect(".")?;
    let t = p.tokens[p.pos];
    if !t
        .text
        .starts_with(|c: char| c.is_ascii_alphabetic() || c == '_')
    {
        return Err(p.error("expected a field of the validated record"));
    }
    p.pos += 1;
    Ok((t.text.into(), t.line, t.column))
}

pub(crate) fn parse(file: &str, src: &str) -> Result<Option<Region>> {
    let mut p = Parser {
        file,
        tokens: lex(file, src)?,
        pos: 0,
        locals: Default::default(),
    };
    p.lines();
    if !p.take("region") {
        return Ok(None);
    }
    p.expect("fn")?;
    let id = name(&mut p)?;
    p.expect("(")?;
    let first = name(&mut p)?;
    for token in [":", "bytes", ","] {
        p.expect(token)?;
    }
    let second = name(&mut p)?;
    p.expect(":")?;
    let (kind, dst, offset, count) = if p.take("bytes") {
        p.expect(",")?;
        let dst = name(&mut p)?;
        p.expect(":")?;
        p.expect("grant")?;
        (Kind::Payload, dst, "", "")
    } else {
        p.expect("grant")?;
        if p.take(",") {
            let offset = name(&mut p)?;
            for token in [":", "u64", ","] {
                p.expect(token)?;
            }
            let count = name(&mut p)?;
            p.expect(":")?;
            p.expect("u64")?;
            (Kind::Direct, second, offset, count)
        } else {
            (Kind::Field, second, "", "")
        }
    };
    for token in [")", "->", "u64", "{"] {
        p.expect(token)?;
    }
    p.lines();
    let scratch = if p.take("@") {
        p.expect("byte_register")?;
        p.expect("(")?;
        let n = number(&mut p)?;
        if !(11..=15).contains(&n) {
            return Err(p.error("expected volatile byte register 11..15"));
        }
        p.expect(")")?;
        p.end_statement()?;
        n
    } else {
        11
    };
    let mut imports = BTreeMap::new();
    let mut binding = "";
    let mut target = dst;
    let mut restrict = None;
    if kind != Kind::Direct {
        p.expect("let")?;
        binding = name(&mut p)?;
        for token in ["=", "validate", "("] {
            p.expect(token)?;
        }
        let validator = name(&mut p)?;
        imports.insert(validator.into(), if kind == Kind::Payload { 2 } else { 1 });
        p.expect(",")?;
        p.expect(first)?;
        if kind == Kind::Payload {
            for token in [",", "extent", "(", dst, ")"] {
                p.expect(token)?;
            }
        }
        p.expect(")")?;
        p.end_statement()?;
    } else if p.take("let") {
        target = name(&mut p)?;
        for token in ["=", "restrict", "(", dst, ","] {
            p.expect(token)?;
        }
        let start = number(&mut p)?;
        p.expect(",")?;
        let width = number(&mut p)?;
        if start + width > 4095 {
            return Err(p.error("subgrant end exceeds 4095"));
        }
        restrict = Some((start, width));
        p.expect(")")?;
        p.end_statement()?;
    }
    p.expect("return")?;
    let delegate = if p.take("call") {
        Some(name(&mut p)?.to_string())
    } else {
        None
    };
    let reverse = delegate.is_none() && kind == Kind::Direct && p.take("copy_checked_reverse");
    if delegate.is_none() && !reverse {
        p.expect("copy_checked")?;
    }
    p.expect("(")?;
    let source = match kind {
        Kind::Field => {
            p.expect("bytes_of")?;
            p.expect("(")?;
            let f = field(&mut p, binding)?;
            p.expect(")")?;
            Some(f)
        }
        Kind::Payload => {
            p.expect(second)?;
            None
        }
        Kind::Direct => {
            p.expect(first)?;
            None
        }
    };
    p.expect(",")?;
    if !p.take(target) {
        return Err(p.error("destination must be the current write grant"));
    }
    p.expect(",")?;
    let mut fields = vec![];
    let mut field_count = 0;
    if kind == Kind::Direct {
        p.expect(offset)?;
        p.expect(",")?;
        p.expect(count)?;
    } else {
        fields.push(field(&mut p, binding)?);
        p.expect(",")?;
        if let Some(f) = source {
            fields.push(f);
            field_count = number(&mut p)?;
        } else {
            fields.push(field(&mut p, binding)?);
        }
    }
    p.expect(",")?;
    let limit = number(&mut p)?;
    if limit == 0 {
        return Err(p.error("copy limit must be positive"));
    }
    p.expect(")")?;
    p.expect("else")?;
    let refusal = number(&mut p)?;
    if refusal != 0 && !(kind == Kind::Field && refusal == 3) {
        return Err(p.error("invalid refusal status for copy"));
    }
    p.end_statement()?;
    p.expect("}")?;
    p.lines();
    if !p.peek().is_empty() {
        return Err(p.error("unexpected text after region function"));
    }
    Ok(Some(Region {
        name: id.into(),
        kind,
        imports,
        scratch,
        delegate,
        reverse,
        limit,
        restrict,
        refusal,
        fields,
        field_count,
        offset: None,
        count: None,
        field_source: None,
    }))
}
