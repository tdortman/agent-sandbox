//! A command's argument list as one line of text that parses back exactly.
//!
//! An argument is written as it is unless it is empty, holds white space or a
//! control character, or begins with `"`. Such an argument is written in
//! double quotes with the escapes `\\`, `\"`, `\n`, `\r`, `\t` and `\u{hex}`.
//! Outside quotes a backslash or quote is an ordinary character.

use std::{fmt::Write as _, iter::Peekable, str::Chars};

/// `argv` as one line; [`parse_argv`] gives `argv` back.
#[must_use]
pub fn render_argv(argv: &[String]) -> String {
    let mut line = String::new();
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
    let mut chars = line.chars().peekable();
    let mut argv = Vec::new();
    loop {
        while chars.next_if(|c| c.is_whitespace()).is_some() {}
        let Some(first) = chars.next() else {
            return Some(argv);
        };
        let mut argument = String::new();
        if first == '"' {
            parse_quoted(&mut chars, &mut argument)?;
            if chars.peek().is_some_and(|c| !c.is_whitespace()) {
                return None;
            }
        } else {
            argument.push(first);
            while let Some(c) = chars.next_if(|c| !c.is_whitespace()) {
                argument.push(c);
            }
        }
        argv.push(argument);
    }
}

fn parse_quoted(chars: &mut Peekable<Chars<'_>>, argument: &mut String) -> Option<()> {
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
fn parse_code_point(chars: &mut Peekable<Chars<'_>>) -> Option<char> {
    chars.next_if_eq(&'{')?;
    let mut code = 0_u32;
    loop {
        match chars.next()? {
            '}' => return char::from_u32(code),
            digit => code = code.checked_mul(16)?.checked_add(digit.to_digit(16)?)?,
        }
    }
}
