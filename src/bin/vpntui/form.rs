//! A small form widget: text, secret (masked), checkbox and choice fields.
use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};

#[derive(Clone, Debug, PartialEq)]
pub enum Kind {
    Text,
    /// Masked on screen; paste is allowed, there is no copy.
    Secret,
    Check,
    Choice(Vec<String>),
}

#[derive(Clone, Debug)]
pub struct Field {
    pub label: String,
    pub kind: Kind,
    pub text: String,
    /// Cursor position in characters (text and secret fields).
    pub pos: usize,
    pub checked: bool,
    pub choice: usize,
    /// Shown dimmed under an empty text/secret field.
    pub hint: String,
}

impl Field {
    pub fn text(label: &str, value: &str) -> Self {
        Self { label: label.into(), kind: Kind::Text, text: value.into(), pos: value.chars().count(), checked: false, choice: 0, hint: String::new() }
    }
    pub fn secret(label: &str, hint: &str) -> Self {
        Self { label: label.into(), kind: Kind::Secret, text: String::new(), pos: 0, checked: false, choice: 0, hint: hint.into() }
    }
    pub fn check(label: &str, on: bool) -> Self {
        Self { label: label.into(), kind: Kind::Check, text: String::new(), pos: 0, checked: on, choice: 0, hint: String::new() }
    }
    pub fn choice(label: &str, options: &[&str], current: usize) -> Self {
        Self {
            label: label.into(),
            kind: Kind::Choice(options.iter().map(|s| s.to_string()).collect()),
            text: String::new(),
            pos: 0,
            checked: false,
            choice: current,
            hint: String::new(),
        }
    }
    pub fn hint(mut self, h: &str) -> Self {
        self.hint = h.into();
        self
    }

    fn byte_at(&self, chars: usize) -> usize {
        self.text.char_indices().nth(chars).map(|(i, _)| i).unwrap_or(self.text.len())
    }
    fn len(&self) -> usize {
        self.text.chars().count()
    }
    fn insert(&mut self, c: char) {
        let at = self.byte_at(self.pos);
        self.text.insert(at, c);
        self.pos += 1;
    }
    fn backspace(&mut self) {
        if self.pos > 0 {
            let at = self.byte_at(self.pos - 1);
            self.text.remove(at);
            self.pos -= 1;
        }
    }
    fn delete(&mut self) {
        if self.pos < self.len() {
            let at = self.byte_at(self.pos);
            self.text.remove(at);
        }
    }
}

#[derive(Clone, Debug, PartialEq)]
pub enum FormAction {
    None,
    Save,
    Cancel,
    /// F5: an extra action of the screen (e.g. send a test mail).
    Extra,
}

#[derive(Clone, Debug)]
pub struct Form {
    pub title: String,
    pub fields: Vec<Field>,
    pub cur: usize,
    pub error: Option<String>,
    pub footer: String,
}

impl Form {
    pub fn new(title: &str, fields: Vec<Field>, footer: &str) -> Self {
        Self { title: title.into(), fields, cur: 0, error: None, footer: footer.into() }
    }

    fn next(&mut self) {
        if self.cur + 1 < self.fields.len() {
            self.cur += 1;
        }
    }
    fn prev(&mut self) {
        self.cur = self.cur.saturating_sub(1);
    }

    pub fn handle_key(&mut self, k: KeyEvent) -> FormAction {
        let ctrl = k.modifiers.contains(KeyModifiers::CONTROL);
        match k.code {
            KeyCode::Esc => return FormAction::Cancel,
            KeyCode::F(10) => return FormAction::Save,
            KeyCode::F(5) => return FormAction::Extra,
            KeyCode::Char('s') | KeyCode::Char('S') if ctrl => return FormAction::Save,
            KeyCode::Tab | KeyCode::Down => self.next(),
            KeyCode::BackTab | KeyCode::Up => self.prev(),
            KeyCode::Home if ctrl => self.cur = 0,
            KeyCode::End if ctrl => self.cur = self.fields.len().saturating_sub(1),
            _ => {}
        }
        let last = self.cur + 1 == self.fields.len();
        let Some(f) = self.fields.get_mut(self.cur) else { return FormAction::None };
        match (&f.kind, k.code) {
            (Kind::Text | Kind::Secret, KeyCode::Char('u')) if ctrl => {
                f.text.clear();
                f.pos = 0;
            }
            (Kind::Text | Kind::Secret, KeyCode::Char(c)) if !ctrl && !k.modifiers.contains(KeyModifiers::ALT) => f.insert(c),
            (Kind::Text | Kind::Secret, KeyCode::Backspace) => f.backspace(),
            (Kind::Text | Kind::Secret, KeyCode::Delete) => f.delete(),
            (Kind::Text | Kind::Secret, KeyCode::Left) => f.pos = f.pos.saturating_sub(1),
            (Kind::Text | Kind::Secret, KeyCode::Right) => f.pos = (f.pos + 1).min(f.len()),
            (Kind::Text | Kind::Secret, KeyCode::Home) if !ctrl => f.pos = 0,
            (Kind::Text | Kind::Secret, KeyCode::End) if !ctrl => f.pos = f.len(),
            (Kind::Text | Kind::Secret, KeyCode::Enter) => {
                if last {
                    return FormAction::Save;
                }
                self.cur += 1;
            }
            (Kind::Check, KeyCode::Char(' ') | KeyCode::Enter) => f.checked = !f.checked,
            (Kind::Choice(opts), KeyCode::Right | KeyCode::Char(' ') | KeyCode::Enter) => f.choice = (f.choice + 1) % opts.len(),
            (Kind::Choice(opts), KeyCode::Left) => f.choice = (f.choice + opts.len() - 1) % opts.len(),
            _ => {}
        }
        FormAction::None
    }

    /// Terminal paste (bracketed paste, or typed by the console): one line into the
    /// current text/secret field.
    pub fn paste(&mut self, s: &str) {
        if let Some(f) = self.fields.get_mut(self.cur) {
            if matches!(f.kind, Kind::Text | Kind::Secret) {
                let line = s.lines().next().unwrap_or("");
                for c in line.chars().filter(|c| !c.is_control()) {
                    f.insert(c);
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key(code: KeyCode) -> KeyEvent {
        KeyEvent::new(code, KeyModifiers::NONE)
    }

    #[test]
    fn typing_editing_and_navigation() {
        let mut f = Form::new("t", vec![Field::text("a", ""), Field::secret("b", ""), Field::check("c", false)], "");
        for c in "ab".chars() {
            f.handle_key(key(KeyCode::Char(c)));
        }
        f.handle_key(key(KeyCode::Backspace));
        assert_eq!(f.fields[0].text, "a");
        f.handle_key(key(KeyCode::Tab));
        assert_eq!(f.cur, 1);
        f.handle_key(key(KeyCode::Char('x')));
        assert_eq!(f.fields[1].text, "x");
        f.handle_key(key(KeyCode::Tab));
        f.handle_key(key(KeyCode::Char(' ')));
        assert!(f.fields[2].checked);
        assert_eq!(f.handle_key(key(KeyCode::F(10))), FormAction::Save);
        assert_eq!(f.handle_key(key(KeyCode::Esc)), FormAction::Cancel);
    }

    #[test]
    fn paste_goes_into_secret_fields_as_one_clean_line() {
        let mut f = Form::new("t", vec![Field::secret("pass", "")], "");
        f.paste("p@ss#word\r\nsecond line\t");
        assert_eq!(f.fields[0].text, "p@ss#word");
    }

    #[test]
    fn cursor_editing_in_the_middle() {
        let mut f = Form::new("t", vec![Field::text("a", "héllo")], "");
        assert_eq!(f.fields[0].pos, 5);
        f.handle_key(key(KeyCode::Home));
        f.handle_key(key(KeyCode::Right));
        f.handle_key(key(KeyCode::Right));
        f.handle_key(key(KeyCode::Char('X')));
        assert_eq!(f.fields[0].text, "héXllo");
        f.handle_key(key(KeyCode::Backspace));
        f.handle_key(key(KeyCode::Delete));
        assert_eq!(f.fields[0].text, "hélo");
        f.handle_key(key(KeyCode::End));
        f.paste("Z");
        assert_eq!(f.fields[0].text, "héloZ");
        assert_eq!(f.fields[0].pos, 5);
    }

    #[test]
    fn choice_wraps_around() {
        let mut f = Form::new("t", vec![Field::choice("p", &["A", "B", "C"], 0)], "");
        f.handle_key(key(KeyCode::Left));
        assert_eq!(f.fields[0].choice, 2);
        f.handle_key(key(KeyCode::Right));
        assert_eq!(f.fields[0].choice, 0);
    }

    #[test]
    fn enter_on_last_text_field_saves() {
        let mut f = Form::new("t", vec![Field::text("a", "")], "");
        assert_eq!(f.handle_key(key(KeyCode::Enter)), FormAction::Save);
    }
}
