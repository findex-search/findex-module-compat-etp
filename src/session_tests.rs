use super::*;
use findex_core::{MemorySearch, SearchBackend as _};
use findex_proto::v1::{Attributes, Result as QueryResult};

/// The core as a Session sees it: one User `alex` (password `secret`) over a fixed result list.
struct TestHost(MemorySearch);

impl EtpHost for TestHost {
    fn login(&self, user: &str, password: &str) -> Option<u64> {
        (user == "alex" && password == "secret").then_some(7)
    }
    fn query(&self, caller: u64, request: &QueryRequest) -> Result<QueryResponse, String> {
        assert_eq!(caller, 7, "queries run as the logged-in caller");
        self.0.query(request).map_err(|e| e.to_string())
    }
}

fn backend() -> TestHost {
    let entry = |path: &str, name: &str, kind: EntryKind, size: u64| QueryResult {
        device_id: "d1".into(),
        device_name: "phone".into(),
        display_parent_path: path.into(),
        display_name: name.into(),
        kind: kind.into(),
        attributes: Some(Attributes {
            size: Some(size),
            date_modified_ns: Some(0),
            ..Attributes::default()
        }),
        ..QueryResult::default()
    };
    TestHost(MemorySearch::new(vec![
        entry("/sdcard/DCIM", "cat.jpg", EntryKind::File, 42),
        entry("/sdcard", "DCIM", EntryKind::Folder, 0),
    ]))
}

fn logged_in(backend: &TestHost) -> Session {
    let mut s = Session::new(EtpSettings::default());
    s.handle("USER alex", backend);
    assert_eq!(s.handle("PASS secret", backend).0, "230 Logged on.\r\n");
    s
}

#[test]
fn rejects_commands_before_login() {
    let b = backend();
    let mut s = Session::new(EtpSettings::default());
    assert_eq!(s.handle("FEAT", &b).0, "530 Not logged on.\r\n");
}

#[test]
fn wrong_password_is_rejected() {
    let b = backend();
    let mut s = Session::new(EtpSettings::default());
    s.handle("USER alex", &b);
    assert_eq!(
        s.handle("PASS nope", &b).0,
        "530 Login or password incorrect!\r\n"
    );
    assert_eq!(s.handle("FEAT", &b).0, "530 Not logged on.\r\n");
}

#[test]
fn feat_advertises_everything() {
    let b = backend();
    let mut s = logged_in(&b);
    assert!(s.handle("FEAT", &b).0.contains("\r\n EVERYTHING\r\n"));
}

#[test]
fn query_renders_columns_then_name_line() {
    let b = backend();
    let mut s = logged_in(&b);
    for cmd in [
        "SITE EVERYTHING SEARCH cat",
        "SITE EVERYTHING PATH_COLUMN 1",
        "SITE EVERYTHING SIZE_COLUMN 1",
        "SITE EVERYTHING DATE_MODIFIED_COLUMN 1",
    ] {
        assert!(s.handle(cmd, &b).0.starts_with("200 "), "{cmd}");
    }
    let (reply, flow) = s.handle("SITE EVERYTHING QUERY", &b);
    assert_eq!(flow, Flow::Continue);
    assert_eq!(
        reply,
        "200-Query results\r\n RESULT_COUNT 1\r\n PATH phone\\sdcard\\DCIM\r\n SIZE 42\r\n \
         DATE_MODIFIED 116444736000000000\r\n FILE cat.jpg\r\n200 End.\r\n"
    );
}

#[test]
fn folders_report_unknown_size_and_sort_descending_works() {
    let b = backend();
    let mut s = logged_in(&b);
    s.handle("SITE EVERYTHING SEARCH ", &b);
    s.handle("SITE EVERYTHING SIZE_COLUMN 1", &b);
    assert_eq!(
        s.handle("SITE EVERYTHING SORT NAME_DESCENDING", &b).0,
        "200 Sort set to (NAME_DESCENDING).\r\n"
    );
    let reply = s.handle("SITE EVERYTHING QUERY", &b).0;
    let lines: Vec<&str> = reply.split("\r\n").collect();
    assert_eq!(
        lines[2..6],
        [
            &format!(" SIZE {}", u64::MAX),
            " FOLDER DCIM",
            " SIZE 42",
            " FILE cat.jpg"
        ]
    );
}

#[test]
fn unknown_sort_and_option_are_errors() {
    let b = backend();
    let mut s = logged_in(&b);
    assert_eq!(
        s.handle("SITE EVERYTHING SORT RUN_COUNT_ASCENDING", &b).0,
        "500 Unknown sort type.\r\n"
    );
    assert_eq!(
        s.handle("SITE EVERYTHING BOGUS 1", &b).0,
        "500 Unknown Everything command.\r\n"
    );
    assert_eq!(s.handle("SITE", &b).0, "500 SITE: Missing argument.\r\n");
}

#[test]
fn quit_closes() {
    let b = backend();
    let mut s = Session::default();
    assert_eq!(
        s.handle("QUIT", &b),
        ("221 Goodbye.\r\n".into(), Flow::Close)
    );
}

#[test]
fn path_styles() {
    let p = |style, path| present_path(style, "pc", path);
    assert_eq!(p(PathStyle::Prefix, "C:/Users/alex"), "pc\\C\\Users\\alex");
    assert_eq!(p(PathStyle::Prefix, "C:/"), "pc\\C\\");
    assert_eq!(p(PathStyle::Prefix, "/home/alex"), "pc\\home\\alex");
    assert_eq!(p(PathStyle::Unc, "C:/Users/alex"), "\\\\pc\\C\\Users\\alex");
    assert_eq!(p(PathStyle::Native, "C:/Users/alex"), "C:\\Users\\alex");
    assert_eq!("UNC".parse::<PathStyle>(), Ok(PathStyle::Unc));
    assert!("x".parse::<PathStyle>().is_err());
}

#[test]
fn filter_search_and_filter_flags_reach_the_backend() {
    let b = backend();
    let mut s = logged_in(&b);
    assert_eq!(
        s.handle("SITE EVERYTHING FILTER_SEARCH cat", &b).0,
        "200 Filter search set to (cat).\r\n"
    );
    assert_eq!(
        s.handle("SITE EVERYTHING FILTER_CASE 1", &b).0,
        "200 Filter case set to (1).\r\n"
    );
    assert!(
        s.handle("SITE EVERYTHING QUERY", &b)
            .0
            .contains(" RESULT_COUNT 1\r\n")
    );
}

#[test]
fn unsupported_match_option_fails_the_query_instead_of_lying() {
    let b = backend();
    let mut s = logged_in(&b);
    assert_eq!(
        s.handle("SITE EVERYTHING PREFIX 1", &b).0,
        "200 Prefix set to (1).\r\n"
    );
    assert!(s.handle("SITE EVERYTHING QUERY", &b).0.starts_with("501 "));
}

#[test]
fn inverse_size_and_attributes_sorts_are_known() {
    let b = backend();
    let mut s = logged_in(&b);
    for sort in ["INVERSE_SIZE_ASCENDING", "ATTRIBUTES_DESCENDING"] {
        assert!(
            s.handle(&format!("SITE EVERYTHING SORT {sort}"), &b)
                .0
                .starts_with("200 ")
        );
    }
}
