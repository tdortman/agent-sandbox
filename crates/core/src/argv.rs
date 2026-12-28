//! A command's argument list as one line of text that parses back exactly.
//!
//! An argument is written as it is unless it is empty, holds white space or a
//! control character, or begins with `"`. Such an argument is written in
//! double quotes with the escapes `\\`, `\"`, `\n`, `\r`, `\t` and `\u{hex}`.
//! Outside quotes a backslash or quote is an ordinary character.

use std::{fmt::Write as _, str::Chars};

/// `argv` as one line; [`parse_argv`] gives `argv` back.
#[must_use]
pub fn render_argv(argv: &[String]) -> String {
    let cap = argv.iter().map(String::len).sum::<usize>() + argv.len().saturating_sub(1);
    let mut line = String::with_capacity(cap);
    for (index, argument) in argv.iter().enumerate() {
        if index > 0 {
            line.push(' ');
        }
        push_argument(&mut line, argument);
    }
    line
}

fn push_argument(line: &mut String, argument: &str) {
    let quoted = argument.is_empty()
        || argument.starts_with('"')
        || argument.contains(|c: char| c.is_whitespace() || c.is_control());
    if !quoted {
        line.push_str(argument);
        return;
    }
    line.push('"');
    for c in argument.chars() {
        match c {
            '\\' | '"' => line.extend(['\\', c]),
            '\n' => line.push_str("\\n"),
            '\r' => line.push_str("\\r"),
            '\t' => line.push_str("\\t"),
            // Invisible, or shown like a plain space.
            c if c.is_control() || (c.is_whitespace() && c != ' ') => {
                // Writing to a string cannot fail.
                let _ = write!(line, "\\u{{{:x}}}", u32::from(c));
            }
            c => line.push(c),
        }
    }
    line.push('"');
}

/// The argument list `line` spells, or `None` for an unterminated quote, an
/// unknown escape, or text joined to a closing quote.
#[must_use]
pub fn parse_argv(line: &str) -> Option<Vec<String>> {
    let mut rest = line;
    let mut argv = Vec::new();
    loop {
        rest = rest.trim_start();
        if rest.is_empty() {
            return Some(argv);
        }
        if let Some(after_quote) = rest.strip_prefix('"') {
            let mut remaining = after_quote.chars();
            let mut argument = String::new();
            parse_quoted(&mut remaining, &mut argument)?;
            let after = remaining.as_str();
            if after.chars().next().is_some_and(|c| !c.is_whitespace()) {
                return None;
            }
            rest = after;
            argv.push(argument);
        } else {
            let end = rest.find(char::is_whitespace).unwrap_or(rest.len());
            argv.push(rest[..end].to_owned());
            rest = &rest[end..];
        }
    }
}

fn parse_quoted(chars: &mut Chars<'_>, argument: &mut String) -> Option<()> {
    loop {
        let c = match chars.next()? {
            '"' => return Some(()),
            '\\' => match chars.next()? {
                c @ ('\\' | '"') => c,
                'n' => '\n',
                'r' => '\r',
                't' => '\t',
                'u' => parse_code_point(chars)?,
                _ => return None,
            },
            c => c,
        };
        argument.push(c);
    }
}

/// The `{hex}` of a `\u` escape.
fn parse_code_point(chars: &mut Chars<'_>) -> Option<char> {
    if !chars.as_str().starts_with('{') {
        return None;
    }
    chars.next();
    let mut code = 0_u32;
    loop {
        match chars.next()? {
            '}' => return char::from_u32(code),
            digit => code = code.checked_mul(16)?.checked_add(digit.to_digit(16)?)?,
        }
    }
}
