//! WebAssembly glue: the `findex:module` world exports, backed by [`Connection`].
//!
//! The only module allowed unsafe code: `wit-bindgen`'s generated ABI glue (`generate!` and
//! `export!`). No hand-written unsafe code lives here.
#![allow(unsafe_code)]

use std::cell::RefCell;

use findex_proto::v1::{QueryRequest, QueryResponse};
use prost::Message as _;

use crate::{Connection, EtpHost, EtpSettings, Flow, PathStyle};

/// Bindings generated from `wit/module.wit`. Generated code: the component ABI glue is unsafe
/// and doesn't follow our lint set, so lints are relaxed for this module only.
#[allow(clippy::all, clippy::pedantic)]
mod bindings {
    wit_bindgen::generate!({
        world: "module",
        path: "wit",
        pub_export_macro: true,
        default_bindings_module: "crate::guest::bindings",
    });
}

use bindings::Guest;
use bindings::findex::module::host;
use bindings::findex::module::types::{
    Choice, FieldError, HttpRequest, HttpResponse, Info, Listener, LogLevel, Setting, SettingKind,
    TcpOutput,
};

thread_local! {
    // One instance serves exactly one connection, so instance-global state is that connection.
    static CONNECTION: RefCell<Connection> = RefCell::new(Connection::default());
}

struct Host;

impl EtpHost for Host {
    fn login(&self, user: &str, token: &str) -> Option<u64> {
        host::login(user, token)
    }

    fn query(&self, caller: u64, request: &QueryRequest) -> Result<QueryResponse, String> {
        let reply = host::search(caller, &request.encode_to_vec())?;
        QueryResponse::decode(reply.as_slice()).map_err(|e| e.to_string())
    }
}

struct Etp;

impl Guest for Etp {
    fn info() -> Info {
        let choice = |value: &str, label: &str| Choice {
            value: value.into(),
            label: label.into(),
        };
        Info {
            name: "compat-etp".into(),
            version: env!("CARGO_PKG_VERSION").into(),
            description: "Works with the Everything app by voidtools: search findex from \
                Everything over ETP. Log in with your findex user name and an API token as the password. Plaintext: trusted networks only."
                .into(),
            author: "findex".into(),
            link: String::new(), // set once the repository is public
            http_routes: Vec::new(),
            folders: None,
            tcp_listeners: vec![Listener {
                name: "etp".into(),
                default_bind: "127.0.0.1:2121".into(),
            }],
            settings: vec![Setting {
                key: "path_style".into(),
                label: "Path style".into(),
                help: "How folder paths appear in Everything.".into(),
                kind: SettingKind::Choice(vec![
                    choice("prefix", r"Device first: pc\C\Users"),
                    choice("unc", r"UNC: \\pc\C\Users"),
                    choice("native", r"Native: C:\Users (ambiguous across devices)"),
                ]),
                default: "prefix".into(),
                group: "Display".into(),
                enabled_when: None,
            }],
        }
    }

    fn validate(_: Vec<(String, String)>) -> Vec<FieldError> {
        Vec::new()
    }

    fn handle_http(_: HttpRequest) -> HttpResponse {
        HttpResponse {
            status: 404,
            headers: Vec::new(),
            body: Vec::new(),
        }
    }

    fn tcp_open(_: String) -> TcpOutput {
        let path_style = match host::setting("path_style").map(|s| s.parse::<PathStyle>()) {
            Some(Ok(style)) => style,
            Some(Err(e)) => {
                host::log(LogLevel::Warn, &format!("{e}; using the default"));
                PathStyle::default()
            }
            None => PathStyle::default(),
        };
        CONNECTION.with_borrow_mut(|c| *c = Connection::new(EtpSettings { path_style }));
        TcpOutput {
            data: crate::Session::welcome().as_bytes().to_vec(),
            close: false,
        }
    }

    fn tcp_receive(data: Vec<u8>) -> TcpOutput {
        let (data, flow) = CONNECTION.with_borrow_mut(|c| c.receive(&data, &Host));
        TcpOutput {
            data,
            close: flow == Flow::Close,
        }
    }
}

bindings::export!(Etp);
