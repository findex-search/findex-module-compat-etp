//! One ETP control connection: login state, `SITE EVERYTHING` options, and query replies.
//!
//! Reply texts mirror voidtools' MIT-licensed `etp_server.c` (observed behaviour, not copied code)
//! because the Everything client parses them.

use std::fmt::Write as _;

use findex_proto::v1::{EntryKind, MatchOptions, QueryRequest, QueryResponse, SortField};

/// Settings of the `compat-etp` Module.
#[derive(Debug, Clone, Default)]
pub struct EtpSettings {
    /// How folder Paths are shown to the Everything client.
    pub path_style: PathStyle,
}

/// What a Session needs from the core: findex User logins and Queries run as that User.
pub trait EtpHost {
    /// Checks a findex User name and API Token; returns the caller handle on success.
    fn login(&self, user: &str, token: &str) -> Option<u64>;
    /// Runs a Query as `caller`.
    ///
    /// # Errors
    /// A message for the client when the Query can't be run.
    fn query(&self, caller: u64, request: &QueryRequest) -> Result<QueryResponse, String>;
}

/// How a folder Path is presented to Everything. Spike: which one works with Everything's link
/// types is being tested; see the issue tracker.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
#[non_exhaustive]
pub enum PathStyle {
    /// `pc\C\Users\alex`: Device first, drive colon removed (a `:` mid-path is invalid on NTFS).
    #[default]
    Prefix,
    /// `\\pc\C\Users\alex`: UNC-like, as if each Device were a server with drive shares.
    Unc,
    /// `C:\Users\alex`: the native Path with the Device dropped. Ambiguous across Devices.
    Native,
}

impl std::str::FromStr for PathStyle {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.to_ascii_lowercase().as_str() {
            "prefix" => Ok(Self::Prefix),
            "unc" => Ok(Self::Unc),
            "native" => Ok(Self::Native),
            other => Err(format!(
                "unknown path style {other:?} (expected prefix, unc or native)"
            )),
        }
    }
}

/// Whether the connection should stay open after a reply.
#[derive(Debug, PartialEq, Eq)]
pub enum Flow {
    /// Keep reading commands.
    Continue,
    /// Close after sending the reply.
    Close,
}

#[derive(Debug, Default, Clone, PartialEq, Eq)]
enum Login {
    #[default]
    NeedUser,
    NeedPassword {
        user: String,
    },
    LoggedIn {
        caller: u64,
    },
}

#[derive(Debug, Default)]
#[allow(clippy::struct_excessive_bools)] // Mirrors ETP's independent on/off switches one to one.
struct Columns {
    path: bool,
    size: bool,
    attributes: bool,
    date_modified: bool,
    date_created: bool,
}

/// State of one ETP connection.
#[derive(Debug, Default)]
pub struct Session {
    settings: EtpSettings,
    login: Login,
    search: String,
    options: MatchOptions,
    filter: String,
    filter_options: MatchOptions,
    sort: SortField,
    descending: bool,
    offset: u64,
    count: u32,
    columns: Columns,
}

/// Seconds between 1601-01-01 (FILETIME epoch) and 1970-01-01, in 100 ns ticks.
const FILETIME_UNIX_OFFSET: i64 = 116_444_736_000_000_000;

/// Converts Unix nanoseconds to a Windows FILETIME, which ETP sends for dates.
fn to_filetime(unix_ns: i64) -> i64 {
    unix_ns / 100 + FILETIME_UNIX_OFFSET
}

/// Folder Path as Everything shows it, per [`PathStyle`]. Separators become `\`.
fn present_path(style: PathStyle, device_id: &str, path: &str) -> String {
    let native = path.replace('/', "\\");
    if style == PathStyle::Native {
        return native;
    }
    // `C:\x` → `C\x`; `\home\x` → `home\x`.
    let relative = native.trim_start_matches('\\');
    let relative = match relative.split_once(":\\") {
        Some((drive, rest)) if drive.len() == 1 => format!("{drive}\\{rest}"),
        _ => relative.strip_suffix(':').unwrap_or(relative).to_owned(),
    };
    let joined = if relative.is_empty() {
        device_id.to_owned()
    } else {
        format!("{device_id}\\{relative}")
    };
    match style {
        PathStyle::Unc => format!("\\\\{joined}"),
        PathStyle::Prefix | PathStyle::Native => joined,
    }
}

fn parse_sort(name: &str) -> Option<(SortField, bool)> {
    let lower = name.to_ascii_lowercase();
    // `inverse_size_*` is Everything's largest-first size sort.
    if let Some(dir) = lower.strip_prefix("inverse_size_") {
        return match dir {
            "ascending" => Some((SortField::Size, true)),
            "descending" => Some((SortField::Size, false)),
            _ => None,
        };
    }
    let (field, descending) = if let Some(f) = lower.strip_suffix("_ascending") {
        (f, false)
    } else {
        (lower.strip_suffix("_descending")?, true)
    };
    let field = match field {
        "name" => SortField::Name,
        "path" => SortField::Path,
        "size" => SortField::Size,
        "extension" => SortField::Extension,
        "date_created" => SortField::DateCreated,
        "date_modified" => SortField::DateModified,
        "attributes" => SortField::Attributes,
        _ => return None,
    };
    Some((field, descending))
}

/// The match option an ETP option name controls, with its reply label.
fn match_flag<'a>(o: &'a mut MatchOptions, name: &str) -> Option<(&'a mut bool, &'static str)> {
    Some(match name {
        "case" => (&mut o.match_case, "Case"),
        "whole_word" => (&mut o.match_whole_word, "Whole word"),
        "path" => (&mut o.match_path, "Path"),
        "diacritics" => (&mut o.match_diacritics, "Diacritics"),
        "regex" => (&mut o.regex, "Regex"),
        "prefix" => (&mut o.match_prefix, "Prefix"),
        "suffix" => (&mut o.match_suffix, "Suffix"),
        "ignore_punctuation" => (&mut o.ignore_punctuation, "Ignore punctuation"),
        "ignore_whitespace" => (&mut o.ignore_whitespace, "Ignore whitespace"),
        _ => return None,
    })
}

fn flag(param: &str) -> bool {
    param.trim().parse::<i64>().is_ok_and(|v| v != 0)
}

impl Session {
    /// Creates a session that uses the given Settings.
    #[must_use]
    pub fn new(settings: EtpSettings) -> Self {
        Self {
            settings,
            ..Self::default()
        }
    }

    /// The greeting sent when a client connects.
    #[must_use]
    pub fn welcome() -> &'static str {
        "220 findex ETP compatibility endpoint\r\n"
    }

    /// Handles one command line (without CRLF) and returns the full reply.
    pub fn handle(&mut self, line: &str, host: &dyn EtpHost) -> (String, Flow) {
        let (command, param) = line.split_once(' ').unwrap_or((line, ""));
        let command = command.to_ascii_uppercase();
        let needs_login = !matches!(command.as_str(), "USER" | "PASS" | "QUIT" | "NOOP");
        if needs_login && !matches!(self.login, Login::LoggedIn { .. }) {
            return ("530 Not logged on.\r\n".into(), Flow::Continue);
        }
        let reply = match command.as_str() {
            "USER" => self.user(param),
            "PASS" => self.pass(param, host),
            "QUIT" => return ("221 Goodbye.\r\n".into(), Flow::Close),
            "NOOP" => "200 OK.\r\n".into(),
            "FEAT" => "211-Features:\r\n UTF8\r\n EVERYTHING\r\n211 End\r\n".into(),
            "SYST" => "215 UNIX emulated by findex\r\n".into(),
            "OPTS" if param.eq_ignore_ascii_case("UTF8 ON") => "200 UTF8 mode enabled.\r\n".into(),
            "OPTS" => "501 Invalid option.\r\n".into(),
            "TYPE" => "200 Type set.\r\n".into(),
            "PWD" | "XPWD" => "257 \"/\" is current directory.\r\n".into(),
            "SITE" => self.site(param, host),
            "EVERYTHING" => self.everything(param, host),
            _ => "502 Command not implemented.\r\n".into(),
        };
        (reply, Flow::Continue)
    }

    fn user(&mut self, name: &str) -> String {
        self.login = Login::NeedPassword {
            user: name.to_owned(),
        };
        format!("331 Password required for {name}\r\n")
    }

    /// Logs in as a findex User. The ETP password field carries an API Token of that User.
    fn pass(&mut self, password: &str, host: &dyn EtpHost) -> String {
        let Login::NeedPassword { user } = &self.login else {
            return "503 Invalid sequence of commands.\r\n".into();
        };
        if let Some(caller) = host.login(user, password) {
            self.login = Login::LoggedIn { caller };
            "230 Logged on.\r\n".into()
        } else {
            self.login = Login::NeedUser;
            "530 Login or password incorrect!\r\n".into()
        }
    }

    fn site(&mut self, param: &str, host: &dyn EtpHost) -> String {
        let (sub, rest) = param.split_once(' ').unwrap_or((param, ""));
        if sub.is_empty() {
            "500 SITE: Missing argument.\r\n".into()
        } else if sub.eq_ignore_ascii_case("EVERYTHING") {
            self.everything(rest, host)
        } else {
            "500 Unknown SITE command.\r\n".into()
        }
    }

    /// `EVERYTHING <option> <value>`. The value is not trimmed: names may start with spaces.
    fn everything(&mut self, param: &str, host: &dyn EtpHost) -> String {
        let (option, value) = param.split_once(' ').unwrap_or((param, ""));
        let option = option.to_ascii_lowercase();
        match option.as_str() {
            "search" => {
                value.clone_into(&mut self.search);
                format!("200 Search set to ({value}).\r\n")
            }
            "filter_search" => {
                value.clone_into(&mut self.filter);
                format!("200 Filter search set to ({value}).\r\n")
            }
            "sort" => match parse_sort(value.trim()) {
                Some((field, descending)) => {
                    self.sort = field;
                    self.descending = descending;
                    format!("200 Sort set to ({}).\r\n", value.trim())
                }
                None => "500 Unknown sort type.\r\n".into(),
            },
            "offset" => {
                self.offset = value.trim().parse().unwrap_or(0);
                format!("200 Offset set to ({}).\r\n", self.offset)
            }
            "count" => {
                self.count = value.trim().parse().unwrap_or(0);
                format!("200 Count set to ({}).\r\n", self.count)
            }
            "query" => self.query(host),
            _ => self.set_flag(&option, flag(value)),
        }
    }

    /// Match options (plain or `filter_`-prefixed) and result columns.
    fn set_flag(&mut self, option: &str, on: bool) -> String {
        let reply = |label: &str| format!("200 {label} set to ({}).\r\n", u8::from(on));
        if let Some(name) = option.strip_prefix("filter_") {
            if let Some((slot, label)) = match_flag(&mut self.filter_options, name) {
                *slot = on;
                return reply(&format!("Filter {}", label.to_ascii_lowercase()));
            }
        } else if let Some((slot, label)) = match_flag(&mut self.options, option) {
            *slot = on;
            return reply(label);
        }
        let (slot, label) = match option {
            "path_column" => (&mut self.columns.path, "Path column"),
            "size_column" => (&mut self.columns.size, "Size column"),
            "attributes_column" => (&mut self.columns.attributes, "Attributes column"),
            "date_modified_column" => (&mut self.columns.date_modified, "Date modified column"),
            "date_created_column" => (&mut self.columns.date_created, "Date created column"),
            // Display-only switches with no effect on which Results match; acknowledged so the
            // Everything app proceeds. These columns are never sent.
            "hide_empty_search_results"
            | "file_list_filename_column"
            | "date_recently_changed_column" => return reply(option),
            _ => return "500 Unknown Everything command.\r\n".into(),
        };
        *slot = on;
        reply(label)
    }

    fn query(&self, host: &dyn EtpHost) -> String {
        let Login::LoggedIn { caller } = self.login else {
            return "530 Not logged on.\r\n".into();
        };
        let request = QueryRequest {
            query: self.search.clone(),
            options: Some(self.options),
            filter: self.filter.clone(),
            filter_options: Some(self.filter_options),
            sort: self.sort.into(),
            descending: self.descending,
            offset: self.offset,
            count: self.count,
            ..QueryRequest::default()
        };
        match host.query(caller, &request) {
            // The protocol can't say that a list is incomplete; an empty one would be a lie.
            Ok(r) if r.partial && r.results.is_empty() => {
                "501 The search took too long, narrow it down.\r\n".into()
            }
            Ok(response) => self.render(&response),
            Err(e) => format!("501 {e}\r\n"),
        }
    }

    fn render(&self, response: &QueryResponse) -> String {
        let mut out = format!(
            "200-Query results\r\n RESULT_COUNT {}\r\n",
            response.total_results
        );
        for result in &response.results {
            let attrs = result.attributes.clone().unwrap_or_default();
            let is_folder = result.kind() == EntryKind::Folder;
            // `write!` to a String cannot fail; the results are ignored on purpose.
            if self.columns.path {
                let _ = write!(
                    out,
                    " PATH {}\r\n",
                    present_path(
                        self.settings.path_style,
                        &result.device_name,
                        &result.display_parent_path
                    )
                );
            }
            if self.columns.attributes {
                let _ = write!(
                    out,
                    " ATTRIBUTES {}\r\n",
                    attrs.windows_attributes.unwrap_or(0)
                );
            }
            if self.columns.size {
                let size = if is_folder {
                    u64::MAX
                } else {
                    attrs.size.unwrap_or(0)
                };
                let _ = write!(out, " SIZE {size}\r\n");
            }
            if self.columns.date_modified {
                let _ = write!(
                    out,
                    " DATE_MODIFIED {}\r\n",
                    attrs.date_modified_ns.map_or(0, to_filetime)
                );
            }
            if self.columns.date_created {
                let _ = write!(
                    out,
                    " DATE_CREATED {}\r\n",
                    attrs.date_created_ns.map_or(0, to_filetime)
                );
            }
            let kind = if is_folder { "FOLDER" } else { "FILE" };
            let _ = write!(out, " {kind} {}\r\n", result.display_name);
        }
        out.push_str("200 End.\r\n");
        out
    }
}

#[cfg(test)]
#[path = "session_tests.rs"]
mod tests;
