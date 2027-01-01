// SPDX-License-Identifier: GPL-3.0-only
//! A successful read introduces a scoped field namespace. There is no
//! expression for dereferencing bytes or for escaping the binding.
use super::{Parser, Reader, lex};
use serde::Serialize;
use std::collections::BTreeMap;

type Result<T> = std::result::Result<T, String>;

#[derive(Debug, Serialize)]
pub(crate) struct Field {
    pub name: String,
    pub offset: u16,
    pub width: u16,
}

#[derive(Debug, Serialize)]
pub(crate) struct View {
    pub structure: String,
    pub size: u16,
    pub align: u16,
    pub order: &'static str,
    pub fields: Vec<Field>,
    pub holes: Vec<(u16, u16)>,
    pub name: String,
    pub external: Option<String>,
    pub imports: BTreeMap<String, usize>,
    pub requires: Vec<(String, u16)>,
    pub arguments: Vec<String>,
}

impl View {
    pub fn callee(&self) -> &str {
        self.imports.keys().next().unwrap()
    }

    pub fn evaluate(
        &self,
        bytes: &[u8],
        arg: Option<u64>,
        call: impl FnOnce(&[u64]) -> Result<u64>,
    ) -> Result<u64> {
        if self.external.is_some() != arg.is_some() {
            return Err("view argument count mismatch".into());
        }
        let Some(record) = bytes.get(..self.size as usize) else {
            return Ok(2);
        };
        let mut values = BTreeMap::new();
        for f in &self.fields {
            let start = usize::from(f.offset);
            let width = usize::from(f.width);
            let mut word = [0; 8];
            word[..width].copy_from_slice(&record[start..start + width]);
            values.insert(f.name.as_str(), u64::from_le_bytes(word));
        }
        if self
            .requires
            .iter()
            .any(|(k, v)| values[k.as_str()] != u64::from(*v))
        {
            return Ok(0);
        }
        if let Some(v) = arg {
            values.insert("$arg", v);
        }
        call(
            &self
                .arguments
                .iter()
                .map(|k| values[k.as_str()])
                .collect::<Vec<_>>(),
        )
    }
}

fn ident<'a>(p: &mut Parser<'a>) -> Result<&'a str> {
    if matches!(
        p.peek(),
        "import"
            | "if"
            | "else"
            | "struct"
            | "size"
            | "align"
            | "little"
            | "bytes"
            | "read"
            | "u16"
            | "u32"
            | "never"
            | "entry"
            | "_"
    ) {
        return Err(p.error("reserved identifier"));
    }
    p.name()
}

fn fresh(p: &mut Parser<'_>, callee: &str) -> Result<String> {
    let k = ident(p)?;
    if k == callee {
        return Err(p.error("name collides with import"));
    }
    p.locals.insert(k, 0);
    Ok(k.into())
}

fn field(p: &mut Parser<'_>, binding: &str, fields: &[Field]) -> Result<String> {
    p.expect(binding)?;
    p.expect(".")?;
    if !fields.iter().any(|f| f.name == p.peek()) {
        return Err(p.error("unknown field in validated view"));
    }
    let name = p.peek().to_owned();
    p.pos += 1;
    Ok(name)
}

pub(crate) fn parse(file: &str, src: &str) -> Result<Option<View>> {
    let mut r = Reader {
        p: Parser {
            file,
            tokens: lex(file, src)?,
            pos: 0,
            locals: Default::default(),
        },
        imports: BTreeMap::new(),
    };
    r.p.lines();
    if !r.p.take("struct") {
        return Ok(None);
    }
    let structure = ident(&mut r.p)?;
    r.p.expect("size")?;
    let size = r.imm()?;
    if !(1..=4095).contains(&size) {
        return Err(r.p.error("record size must be in 1..4095"));
    }
    r.p.expect("align")?;
    let align = r.imm()?;
    if !matches!(align, 2 | 4 | 8) || !size.is_multiple_of(align) {
        return Err(r.p.error("alignment must be 2, 4 or 8 and divide the size"));
    }
    r.p.expect("little")?;
    r.p.expect("{")?;
    r.p.lines();
    let mut fields = Vec::<Field>::new();
    while !r.p.take("}") {
        if fields.len() == 6 {
            return Err(r.p.error("at most six fields"));
        }
        let name = ident(&mut r.p)?;
        if fields.iter().any(|f| f.name == name) {
            return Err(r.p.error("duplicate field"));
        }
        r.p.expect(":")?;
        let width = match r.p.peek() {
            "u16" => 2,
            "u32" => 4,
            "u64" => 8,
            _ => return Err(r.p.error("expected u16, u32 or u64 field")),
        };
        r.p.pos += 1;
        r.p.expect("@")?;
        let offset = r.imm()?;
        let end = offset
            .checked_add(width)
            .ok_or_else(|| r.p.error("field end overflows"))?;
        if end > size || width > align || !offset.is_multiple_of(width) {
            return Err(r
                .p
                .error("field outside record or incompatible natural alignment"));
        }
        if fields
            .iter()
            .any(|f| f.offset < end && offset < f.offset + f.width)
        {
            return Err(r.p.error("overlapping fields"));
        }
        fields.push(Field {
            name: name.into(),
            offset,
            width,
        });
        r.p.end_statement()?;
    }
    if fields.is_empty() {
        return Err(r.p.error("empty record"));
    }
    let mut ranges: Vec<_> = fields.iter().map(|f| (f.offset, f.width)).collect();
    ranges.sort_unstable();
    let mut holes = vec![];
    let mut cursor = 0;
    for (offset, width) in ranges.into_iter().chain([(size, 0)]) {
        if cursor < offset {
            holes.push((cursor, offset - cursor));
        }
        cursor = offset + width;
    }

    r.p.end_statement()?;
    r.p.locals.insert(structure, 0);
    r.imports()?;
    if r.imports.len() != 1 {
        return Err(r.p.error("expected one scalar import"));
    }
    let (callee, &arity) = r.imports.first_key_value().unwrap();
    let p = &mut r.p;
    for token in ["export", "fn"] {
        p.expect(token)?;
    }
    let name = fresh(p, callee)?;
    p.expect("(")?;
    let base = fresh(p, callee)?;
    p.expect(":")?;
    p.expect("bytes")?;
    let external = if p.take(",") {
        let k = fresh(p, callee)?;
        p.expect(":")?;
        p.expect("u64")?;
        Some(k)
    } else {
        None
    };
    for token in [")", "->", "u64", "{"] {
        p.expect(token)?;
    }
    p.lines();
    for token in ["return", "if", "let"] {
        p.expect(token)?;
    }
    let binding = fresh(p, callee)?;
    for token in ["=", "read", "(", structure, ",", &base, ")", "{"] {
        p.expect(token)?;
    }
    p.lines();
    let mut requires = Vec::<(String, u16)>::new();
    if p.take("if") {
        loop {
            let k = field(p, &binding, &fields)?;
            if requires.iter().any(|(v, _)| *v == k) {
                return Err(p.error("duplicate field guard"));
            }
            p.expect("==")?;
            let n = p
                .peek()
                .parse::<u16>()
                .ok()
                .filter(|n| *n <= 4095)
                .ok_or_else(|| p.error("expected a 12-bit unsigned field constant"))?;
            p.pos += 1;
            requires.push((k, n));
            if !p.take("&&") {
                break;
            }
        }
        p.expect("{")?;
        p.lines();
    }
    p.expect(callee)?;
    p.expect("(")?;
    let mut arguments = vec![];
    loop {
        if external.as_deref().is_some_and(|k| p.take(k)) {
            arguments.push("$arg".into());
        } else {
            arguments.push(field(p, &binding, &fields)?);
        }
        if !p.take(",") {
            break;
        }
    }
    if arguments.len() != arity || external.is_some() != arguments.iter().any(|k| k == "$arg") {
        return Err(p.error("wrong call arity or unused scalar argument"));
    }
    p.expect(")")?;
    p.lines();
    if !requires.is_empty() {
        for token in ["}", "else", "{", "0", "}"] {
            p.expect(token)?;
        }
        p.lines();
    }
    for token in ["}", "else", "{", "2", "}"] {
        p.expect(token)?;
    }
    p.lines();
    p.expect("}")?;
    p.lines();
    if !p.peek().is_empty() {
        return Err(p.error("unexpected text after view function"));
    }
    Ok(Some(View {
        structure: structure.into(),
        size,
        align,
        order: "little",
        fields,
        holes,
        name,
        external,
        imports: r.imports,
        requires,
        arguments,
    }))
}
