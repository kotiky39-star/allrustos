//! Shell grammar. Only input syntax produces operators; expansions are opaque argv bytes.
use alloc::{string::String, vec::Vec};
use core::{iter::Peekable, str::CharIndices};

use crate::environment::{Snapshot, valid_name};

const MAX_EXPANDED_BYTES: usize = 4096;

#[derive(Debug, PartialEq, Eq)]
pub struct Redirection {
    pub filename: String,
    pub append: bool,
}

#[derive(Debug, PartialEq, Eq)]
pub enum Command {
    Empty,
    Simple { argv: Vec<String>, redirect: Option<Redirection>, background: bool },
    Pipeline(Vec<Vec<String>>),
}

#[derive(Default)]
struct Parser {
    words: Vec<String>,
    word: String,
    word_open: bool,
    waiting: Option<bool>,
    redirect: Option<Redirection>,
    stages: Vec<Vec<String>>,
    budget: usize,
}

impl Parser {
    fn append(&mut self, value: &str) -> Result<(), &'static str> {
        self.budget = self.budget.checked_add(value.len()).ok_or("command expansion too long")?;
        if self.budget > MAX_EXPANDED_BYTES {
            return Err("command expansion too long");
        }
        self.word.push_str(value);
        self.word_open = true;
        Ok(())
    }

    fn character(&mut self, c: char) -> Result<(), &'static str> {
        self.append(c.encode_utf8(&mut [0; 4]))
    }

    fn finish_word(&mut self) -> Result<(), &'static str> {
        if !self.word_open {
            return Ok(());
        }
        self.word_open = false;
        let word = core::mem::take(&mut self.word);
        if let Some(append) = self.waiting.take() {
            if word.is_empty() {
                return Err("empty output filename");
            }
            self.redirect = Some(Redirection { filename: word, append });
        } else if self.redirect.is_some() {
            return Err("unexpected argument after output filename");
        } else {
            // Include the terminator that will be written onto the user stack.
            self.budget += 1;
            if self.budget > MAX_EXPANDED_BYTES {
                return Err("command expansion too long");
            }
            self.words.push(word);
        }
        Ok(())
    }

    fn pipe(&mut self) -> Result<(), &'static str> {
        self.finish_word()?;
        if self.redirect.is_some() || self.waiting.is_some() {
            return Err("cannot combine a pipeline with output redirection");
        }
        if self.words.first().is_none_or(String::is_empty) {
            return Err("missing command in pipeline");
        }
        self.stages.push(core::mem::take(&mut self.words));
        Ok(())
    }

    fn redirect(&mut self, append: bool) -> Result<(), &'static str> {
        self.finish_word()?;
        if !self.stages.is_empty() {
            return Err("cannot combine a pipeline with output redirection");
        }
        if self.words.first().is_none_or(String::is_empty) {
            return Err("missing command before redirection");
        }
        if self.redirect.is_some() || self.waiting.is_some() {
            return Err("only one output redirection is supported");
        }
        self.waiting = Some(append);
        Ok(())
    }

    fn variable(&mut self, line: &str, chars: &mut Peekable<CharIndices<'_>>, env: &Snapshot) -> Result<(), &'static str> {
        let Some(&(i, first)) = chars.peek() else { return self.character('$'); };
        let name = if first == '{' {
            chars.next();
            let end = chars.find_map(|(end, c)| (c == '}').then_some(end))
                .ok_or("unterminated variable name")?;
            &line[i + 1..end]
        } else if first == '_' || first.is_ascii_alphabetic() {
            chars.next();
            let mut end = i + 1;
            while let Some(&(index, c)) = chars.peek() {
                if c != '_' && !c.is_ascii_alphanumeric() {
                    break;
                }
                chars.next();
                end = index + 1;
            }
            &line[i..end]
        } else {
            return self.character('$');
        };
        if !valid_name(name) {
            return Err("invalid variable name");
        }
        // Undefined variables produce an empty argument, without splitting or
        // re-lexing the substituted string. No command/glob/tilde evaluation.
        self.append(env.as_ref().and_then(|vars| vars.get(name)).map_or("", String::as_str))
    }
}

/// Expand $NAME and ${NAME} except in single quotes or after an escape.
/// A raw, unquoted final '&' keeps the existing attached-background shorthand.
pub fn parse(line: &str, env: &Snapshot) -> Result<Command, &'static str> {
    let mut p = Parser::default();
    let mut quote = None;
    let mut background = false;
    let mut chars = line.char_indices().peekable();
    while let Some((i, c)) = chars.next() {
        match (quote, c) {
            (Some(q), c) if c == q => quote = None,
            (Some('\''), c) => p.character(c)?,
            (_, '$') => p.variable(line, &mut chars, env)?,
            (Some('"'), '\\') => {
                if chars.peek().is_some_and(|&(_, next)| matches!(next, '"' | '$' | '\\')) {
                    p.character(chars.next().expect("peeked escape").1)?;
                } else {
                    p.character(c)?;
                }
            }
            (Some(_), c) => p.character(c)?,
            (None, '\\') => p.character(chars.next().ok_or("trailing escape")?.1)?,
            (None, '\'' | '"') => {
                p.word_open = true;
                quote = Some(c);
            }
            (None, '|') => p.pipe()?,
            (None, '>') => {
                let append = chars.next_if(|&(_, next)| next == '>').is_some();
                p.redirect(append)?;
            }
            (None, '&') if line[i + 1..].trim_start().starts_with('|') => {
                return Err("cannot combine a pipeline with background execution");
            }
            (None, '&') if line[i + 1..].trim().is_empty() => {
                background = true;
                break;
            }
            (None, c) if c.is_whitespace() => p.finish_word()?,
            (None, c) => p.character(c)?,
        }
    }
    if quote.is_some() {
        return Err("unterminated quote");
    }
    p.finish_word()?;
    if p.waiting.is_some() {
        return Err("missing output filename");
    }
    if !p.stages.is_empty() {
        if background {
            return Err("cannot combine a pipeline with background execution");
        }
        p.pipe()?;
        return Ok(Command::Pipeline(p.stages));
    }
    if p.words.is_empty() {
        return Ok(Command::Empty);
    }
    if p.words[0].is_empty() {
        return Err("empty command name");
    }
    if p.redirect.is_some() && background {
        return Err("cannot combine output redirection with background execution");
    }
    Ok(Command::Simple { argv: p.words, redirect: p.redirect, background })
}
