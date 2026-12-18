//! The report lines: one JSON object per line, written the way Python's `json.dumps` writes them (the keys in the order
//! they were given, `", "` and `": "` as separators, every character outside printable ASCII escaped), so the output
//! of this program and of the script it replaces can be compared line for line.
use serde_json::Value;
use std::io::Write;

/// `json.dumps(value)` of Python: default separators, `ensure_ascii`.
pub fn dumps(value: &Value) -> String {
    let mut out = String::new();
    write_value(value, &mut out);
    out
}

fn write_value(value: &Value, out: &mut String) {
    match value {
        Value::Null => out.push_str("null"),
        Value::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
        Value::Number(n) => out.push_str(&n.to_string()),
        Value::String(s) => write_string(s, out),
        Value::Array(items) => {
            out.push('[');
            for (i, item) in items.iter().enumerate() {
                if i > 0 {
                    out.push_str(", ");
                }
                write_value(item, out);
            }
            out.push(']');
        }
        Value::Object(map) => {
            out.push('{');
            for (i, (key, item)) in map.iter().enumerate() {
                if i > 0 {
                    out.push_str(", ");
                }
                write_string(key, out);
                out.push_str(": ");
                write_value(item, out);
            }
            out.push('}');
        }
    }
}

fn write_string(s: &str, out: &mut String) {
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '\u{8}' => out.push_str("\\b"),
            '\u{c}' => out.push_str("\\f"),
            ' '..='~' => out.push(c),
            _ => {
                let mut units = [0u16; 2];
                for unit in c.encode_utf16(&mut units) {
                    out.push_str(&format!("\\u{unit:04x}"));
                }
            }
        }
    }
    out.push('"');
}

/// An object whose keys keep the order they are given in.
#[macro_export]
macro_rules! obj {
    ($($key:literal => $value:expr),* $(,)?) => {{
        let mut map = serde_json::Map::new();
        $( map.insert($key.to_owned(), serde_json::json!($value)); )*
        map
    }};
}

/// Where the report lines go: a stream, flushed at every line (a long run shows its progress).
pub struct Report {
    sink: Box<dyn Write + Send>,
}

impl Report {
    pub fn new(sink: impl Write + Send + 'static) -> Self {
        Self {
            sink: Box::new(sink),
        }
    }

    pub fn stdout() -> Self {
        Self::new(std::io::stdout())
    }

    pub fn line(&mut self, fields: &serde_json::Map<String, Value>) {
        // A closed pipe ends the run the way it ends any program that writes to it.
        let text = dumps(&Value::Object(fields.clone()));
        if writeln!(self.sink, "{text}").is_err() || self.sink.flush().is_err() {
            std::process::exit(141);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn written_like_python() {
        let value =
            json!({"a": 1, "b": [true, null, "x\"y"], "c": {}, "d": [], "z": "é\u{1F600}\u{7f}\n"});
        assert_eq!(
            dumps(&value),
            concat!(
                r#"{"a": 1, "b": [true, null, "x\"y"], "c": {}, "d": [], "z": "#,
                r#""\u00e9\ud83d\ude00\u007f\n"}"#
            )
        );
    }

    #[test]
    fn keys_keep_the_order_they_were_given() {
        let value =
            obj! {"repository" => "a/b", "change" => "topics", "to" => ["x"], "applied" => false};
        assert_eq!(
            dumps(&Value::Object(value)),
            r#"{"repository": "a/b", "change": "topics", "to": ["x"], "applied": false}"#
        );
    }
}
