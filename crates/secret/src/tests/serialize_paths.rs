// SECR-17・TASK-516 (3/4・4/4): 応答・ログ・監査の各経路で、秘密の欄を書き出さない形の直列化を確かめる。
// 入れ物は試験専用で、`Serialize` は手書きにして秘密の欄を書き出さない（A1）。
// 出力に値の 4 つの形（SECR-14 と同じ 7 通り）が現れないことと、その照合の検出力を確かめる。

use super::{SecretString, match_values, matched_forms, sample_values};
use serde::ser::{Serialize, SerializeStruct, Serializer};
use std::collections::HashMap;

// 応答の本体。`presented` は書き出さない。
struct ResponseBody {
    error: &'static str,
    status: u16,
    #[allow(dead_code)]
    presented: SecretString,
}

impl Serialize for ResponseBody {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let mut st = s.serialize_struct("ResponseBody", 2)?;
        st.serialize_field("error", self.error)?;
        st.serialize_field("status", &self.status)?;
        st.end()
    }
}

// ログの構造化出力の 1 件。秘密の欄は書き出さない。
struct LogRecord {
    level: &'static str,
    event: &'static str,
    #[allow(dead_code)]
    credential: SecretString,
    #[allow(dead_code)]
    retry: Option<SecretString>,
}

impl Serialize for LogRecord {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let mut st = s.serialize_struct("LogRecord", 2)?;
        st.serialize_field("level", self.level)?;
        st.serialize_field("event", self.event)?;
        st.end()
    }
}

// 監査の出力の 1 件。入れ子の `response` は `ResponseBody` の `Serialize` を通る。
struct AuditEntry {
    action: &'static str,
    actor: &'static str,
    #[allow(dead_code)]
    presented: Vec<SecretString>,
    #[allow(dead_code)]
    by_key: HashMap<&'static str, SecretString>,
    response: ResponseBody,
}

impl Serialize for AuditEntry {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let mut st = s.serialize_struct("AuditEntry", 3)?;
        st.serialize_field("action", self.action)?;
        st.serialize_field("actor", self.actor)?;
        st.serialize_field("response", &self.response)?;
        st.end()
    }
}

// 欄を持たない出力用の型。
struct AuditView<'a> {
    action: &'a str,
    actor: &'a str,
}

impl<'a> From<&'a AuditEntry> for AuditView<'a> {
    fn from(e: &'a AuditEntry) -> Self {
        Self {
            action: e.action,
            actor: e.actor,
        }
    }
}

impl Serialize for AuditView<'_> {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let mut st = s.serialize_struct("AuditView", 2)?;
        st.serialize_field("action", self.action)?;
        st.serialize_field("actor", self.actor)?;
        st.end()
    }
}

// 陽性対照: 値を `SecretString` で持ち、書き出しの直前だけ `expose` で生の値を書き出す入れ物（生の `String` は持たない）。
struct RawResponseBody {
    error: &'static str,
    status: u16,
    presented: SecretString,
}

impl Serialize for RawResponseBody {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let mut st = s.serialize_struct("RawResponseBody", 3)?;
        st.serialize_field("error", self.error)?;
        st.serialize_field("status", &self.status)?;
        st.serialize_field("presented", self.presented.expose())?;
        st.end()
    }
}

fn response(v: &str) -> ResponseBody {
    ResponseBody {
        error: "login_failed",
        status: 401,
        presented: SecretString::new(v),
    }
}

fn log_record(v: &str) -> LogRecord {
    LogRecord {
        level: "warn",
        event: "auth_rejected",
        credential: SecretString::new(v),
        retry: Some(SecretString::new(v)),
    }
}

fn audit_entry(v: &str) -> AuditEntry {
    AuditEntry {
        action: "login",
        actor: "anonymous",
        presented: vec![SecretString::new(v), SecretString::new(v)],
        by_key: HashMap::from([("k", SecretString::new(v))]),
        response: response(v),
    }
}

// 値 1 つから、各経路の直列化の出力を (経路名, 出力) で返す。
fn serialized_outputs(v: &str) -> Vec<(&'static str, String)> {
    let r = response(v);
    let a = audit_entry(v);
    let mut jsonl = Vec::new();
    for _ in 0..2 {
        serde_json::to_writer(&mut jsonl, &log_record(v)).expect("log record");
        jsonl.push(b'\n');
    }
    vec![
        ("response", serde_json::to_string(&r).expect("response")),
        (
            "response pretty",
            serde_json::to_string_pretty(&r).expect("response pretty"),
        ),
        (
            "response bytes",
            String::from_utf8(serde_json::to_vec(&r).expect("response bytes")).expect("utf8"),
        ),
        ("log jsonl", String::from_utf8(jsonl).expect("utf8")),
        ("audit", serde_json::to_string(&a).expect("audit")),
        (
            "audit value",
            serde_json::to_value(&a).expect("audit value").to_string(),
        ),
        (
            "audit view",
            serde_json::to_string(&AuditView::from(&a)).expect("audit view"),
        ),
    ]
}

fn keys(v: &serde_json::Value) -> Vec<String> {
    let mut k: Vec<String> = v.as_object().expect("object").keys().cloned().collect();
    k.sort();
    k
}

// 各経路は期待した鍵だけを書き出し、秘密の欄の鍵は無い。秘密でない欄の値は出力に現れる。
#[test]
fn serialize_paths_write_expected_keys() {
    let v = &sample_values()[0];
    let r = serde_json::to_value(response(v)).unwrap();
    assert_eq!(keys(&r), ["error", "status"]);
    assert_eq!(r["error"], "login_failed");
    assert_eq!(r["status"], 401);
    let l = serde_json::to_value(log_record(v)).unwrap();
    assert_eq!(keys(&l), ["event", "level"]);
    assert_eq!(l["event"], "auth_rejected");
    let a = audit_entry(v);
    let av = serde_json::to_value(&a).unwrap();
    assert_eq!(keys(&av), ["action", "actor", "response"]);
    assert_eq!(keys(&av["response"]), ["error", "status"]);
    assert_eq!(av["action"], "login");
    let view = serde_json::to_value(AuditView::from(&a)).unwrap();
    assert_eq!(keys(&view), ["action", "actor"]);
    for k in ["presented", "credential", "retry", "by_key"] {
        for j in [&r, &l, &av, &view] {
            assert!(j.get(k).is_none(), "secret key {k}");
        }
    }
}

#[test]
fn serialized_outputs_cover_each_path() {
    let outs = serialized_outputs(&sample_values()[0]);
    let names: Vec<_> = outs.iter().map(|(n, _)| *n).collect();
    assert_eq!(
        names,
        [
            "response",
            "response pretty",
            "response bytes",
            "log jsonl",
            "audit",
            "audit value",
            "audit view"
        ]
    );
    for (name, out) in &outs {
        assert!(!out.is_empty(), "{name}");
    }
    let jsonl = &outs[3].1;
    assert!(jsonl.ends_with('\n'));
    let lines: Vec<_> = jsonl.lines().collect();
    assert_eq!(lines.len(), 2);
    for line in lines {
        serde_json::from_str::<serde_json::Value>(line).expect("json line");
    }
}

#[test]
fn serialized_outputs_have_no_raw_value() {
    for v in sample_values() {
        for (name, out) in serialized_outputs(&v) {
            assert!(!out.contains(&v), "{name}: value");
        }
    }
}

#[test]
fn serialized_outputs_are_same_for_values_of_different_length() {
    let [a, b] = sample_values();
    assert_ne!(a.len(), b.len());
    assert_eq!(serialized_outputs(&a), serialized_outputs(&b));
}

// 陽性対照: 生の値の欄を書き出す形では、検査が値を見つける。
#[test]
fn raw_field_serialization_contains_value() {
    for v in match_values() {
        let out = serde_json::to_string(&RawResponseBody {
            error: "login_failed",
            status: 401,
            presented: SecretString::new(v.as_str()),
        })
        .unwrap();
        assert_eq!(matched_forms(&out, &v), ["raw"]);
    }
}

// SECR-17: 各経路の出力に、値の 4 つの形（7 通り）のどれも現れない。
// 失敗の文言は経路名と形の名前だけにし、値を出さない。
#[test]
fn serialized_outputs_match_no_value_form() {
    for v in match_values() {
        let outs = serialized_outputs(&v);
        assert_eq!(outs.len(), 7);
        for (name, out) in outs {
            let hits = matched_forms(&out, &v);
            assert!(hits.is_empty(), "{name}: {hits:?}");
        }
    }
}

// 検出力: 符号化済みの既知解（手書き。`value_forms` を通さない）を `RawResponseBody` の欄に入れ、
// 直列化の 4 つの入口を通った後も形ごとに検出できる。パディングありは、なしの形にも当たる。
#[test]
fn matcher_detects_each_form_through_json() {
    let vectors: [(&str, &str, &[&str]); 10] = [
        ("ab~c", "ab~c", &["raw"]),
        ("ab~c", "YWJ+Yw==", &["base64 padded", "base64 unpadded"]),
        ("ab~c", "YWJ+Yw", &["base64 unpadded"]),
        (
            "ab~c",
            "YWJ-Yw==",
            &["base64url padded", "base64url unpadded"],
        ),
        ("ab~c", "YWJ-Yw", &["base64url unpadded"]),
        ("ab~c", "61627e63", &["hex lower"]),
        ("ab~c", "61627E63", &["hex upper"]),
        ("ab?d", "YWI/ZA", &["base64 unpadded"]),
        ("ab?d", "YWI_ZA", &["base64url unpadded"]),
        ("ab~c", "SecretString(<redacted>)", &[]),
    ];
    for (v, encoded, expected) in vectors {
        let body = || RawResponseBody {
            error: "login_failed",
            status: 401,
            presented: SecretString::new(encoded),
        };
        let outs = [
            serde_json::to_string(&body()).unwrap(),
            serde_json::to_string_pretty(&body()).unwrap(),
            String::from_utf8(serde_json::to_vec(&body()).unwrap()).unwrap(),
            serde_json::to_value(body()).unwrap().to_string(),
        ];
        for out in outs {
            assert_eq!(matched_forms(&out, v), expected, "{encoded}");
        }
    }
}
