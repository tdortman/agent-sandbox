//! Prompt form types and shared form-building helpers.

use std::{
    borrow::Cow,
    collections::{BTreeMap, HashMap},
    path::{Path, PathBuf},
};

use agent_sandbox_core::{
    ApprovalScope, ApprovalTarget, PolicyListing, SandboxPaths, contract_project_path,
};
use serde::{Deserialize, Serialize};
use serde_json::Value;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PromptAction {
    Allow,
    Deny,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ApprovalFormContext {
    pub(crate) label: String,
    pub(crate) value: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct ApprovalFormPresentation {
    pub(crate) heading: String,
    pub(crate) subject: String,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub(crate) details: Vec<ApprovalFormContext>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) warning: Option<&'static str>,
    /// What a policy file allows; the form then asks yes or no.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) listing: Option<PolicyListing>,
}

impl ApprovalFormPresentation {
    pub(crate) fn new(heading: impl Into<String>, subject: impl Into<String>) -> Self {
        Self {
            heading: heading.into(),
            subject: subject.into(),
            details: Vec::new(),
            warning: None,
            listing: None,
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct ApprovalFormOption {
    pub(crate) value: String,
    pub(crate) label: String,
}

#[derive(Debug, Clone)]
pub struct ApprovalFormRequest {
    pub(crate) summary: String,
    pub(crate) context: Vec<ApprovalFormContext>,
    pub(crate) presentation: Option<ApprovalFormPresentation>,
    pub(crate) scopes: Vec<ApprovalScope>,
    pub(crate) fields: Vec<ApprovalFormField>,
}

#[derive(Debug, Clone, Serialize)]
pub struct ApprovalFormField {
    pub(crate) id: &'static str,
    pub(crate) label: String,
    #[serde(flatten)]
    pub(crate) control: ApprovalFormControl,
}

#[derive(Debug, Clone, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ApprovalFormControl {
    Text {
        value: String,
    },
    Choice {
        value: String,
        options: Vec<ApprovalFormOption>,
    },
}

impl ApprovalFormRequest {
    pub(crate) fn to_json(&self) -> Value {
        #[derive(Serialize)]
        struct WireScope {
            value: &'static str,
            label: &'static str,
        }
        #[derive(Serialize)]
        struct WireRequest<'a> {
            version: u8,
            summary: &'a str,
            context: &'a [ApprovalFormContext],
            #[serde(skip_serializing_if = "Option::is_none")]
            presentation: Option<&'a ApprovalFormPresentation>,
            scopes: Vec<WireScope>,
            fields: &'a [ApprovalFormField],
        }
        serde_json::to_value(WireRequest {
            version: 1,
            summary: &self.summary,
            context: &self.context,
            presentation: self.presentation.as_ref(),
            scopes: self
                .scopes
                .iter()
                .map(|scope| WireScope {
                    value: scope.as_str(),
                    label: match scope {
                        ApprovalScope::Once => "Once",
                        ApprovalScope::Session => "This session",
                        ApprovalScope::ProjectPackage => "This project, this package",
                        ApprovalScope::Project => "This project, all packages",
                        ApprovalScope::GlobalPackage => "All projects, this package",
                        ApprovalScope::Global => "Everywhere",
                    },
                })
                .collect(),
            fields: &self.fields,
        })
        .expect("ApprovalFormRequest serialization is infallible")
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApprovalFormResult {
    pub(crate) action: Option<PromptAction>,
    pub(crate) scope: ApprovalScope,
    pub(crate) values: HashMap<String, String>,
}

/// Maps a submitted review form to the rule target it describes, taking the
/// values the target is made of out of the form.
pub type TargetParser =
    Box<dyn Fn(&mut ApprovalFormResult) -> Option<ApprovalTarget> + Send + Sync>;

/// Identity of the UI client a push reached.
pub struct ClientContext<'a> {
    pub socket: &'a Path,
    pub paths: &'a SandboxPaths,
    pub session_id: Option<&'a str>,
    pub sandbox_session_id: Option<&'a str>,
}

/// Who and what a prompt is about, as carried by the push.
pub struct Origin<'a> {
    pub id: String,
    pub sandbox_session_id: Option<Cow<'a, str>>,
    pub package: Option<String>,
    pub paths: SandboxPaths,
}

/// Everything the driver needs to settle one pending request.
pub struct Prompt<'a> {
    pub origin: Origin<'a>,
    pub review: ApprovalFormRequest,
    pub parse_target: TargetParser,
}

/// Build a review prompt with a single editable `"target"` text field plus an
/// optional policy comment.
pub fn target_prompt<'a>(
    origin: Origin<'a>,
    session_id: Option<&str>,
    presentation: ApprovalFormPresentation,
    target_label: &str,
    default_target: String,
    parse_target: impl Fn(&mut ApprovalFormResult) -> Option<ApprovalTarget> + Send + Sync + 'static,
) -> Prompt<'a> {
    let review = review_form(&origin, session_id, presentation, vec![
        text_field("target", target_label, default_target),
        comment_field(),
    ]);
    Prompt {
        origin,
        review,
        parse_target: Box::new(parse_target),
    }
}

/// Format secret attribute pairs as `"key=value, ..."`, or `empty` when empty.
pub fn format_secret_attributes(attributes: &BTreeMap<String, String>, empty: &str) -> String {
    if attributes.is_empty() {
        empty.to_owned()
    } else {
        attributes
            .iter()
            .map(|(k, v)| format!("{k}={v}"))
            .collect::<Vec<_>>()
            .join(", ")
    }
}

pub fn suggest_project_rule_path(path: &Path, project_root: Option<&Path>) -> String {
    contract_project_path(path, project_root)
        .into_os_string()
        .into_string()
        .unwrap_or_else(|text| text.to_string_lossy().into_owned())
}

/// `text` without surrounding whitespace, in its own buffer.
pub fn trimmed(mut text: String) -> String {
    text.truncate(text.trim_end().len());
    let start = text.len() - text.trim_start().len();
    text.drain(..start);
    text
}

/// `value` as a rule path, exactly as typed: a name may begin or end with a
/// space.
pub fn valid_rule_path(value: String) -> Option<PathBuf> {
    (!value.is_empty() && !value.contains('\0')).then(|| PathBuf::from(value))
}

pub fn context_row(label: &str, value: impl Into<String>) -> ApprovalFormContext {
    ApprovalFormContext {
        label: label.into(),
        value: value.into(),
    }
}

/// Review form for `fields` plus the context rows and scope choices every kind
/// shows.
pub fn review_form(
    origin: &Origin<'_>,
    session_id: Option<&str>,
    presentation: ApprovalFormPresentation,
    fields: Vec<ApprovalFormField>,
) -> ApprovalFormRequest {
    let package = origin.package.as_deref();
    let project_root = origin.paths.project_root();
    let mut context = Vec::new();
    if let Some(pkg) = package {
        context.push(context_row("Package", pkg));
    }
    if let Some(project) = project_root {
        context.push(context_row("Project", project.display().to_string()));
    }
    if let Some(cwd) = origin.paths.cwd()
        && project_root.is_none_or(|project| project != cwd)
    {
        context.push(context_row("Working directory", cwd.display().to_string()));
    }
    context.push(context_row("Session", session_id.unwrap_or("Unavailable")));

    ApprovalFormRequest {
        summary: package.map_or_else(
            || "agent-sandbox".to_owned(),
            |p| format!("agent-sandbox ({p})"),
        ),
        context,
        presentation: Some(presentation),
        scopes: ApprovalScope::LADDER
            .into_iter()
            .filter(|scope| scope.is_available(session_id.is_some(), package.is_some()))
            .collect(),
        fields,
    }
}

pub fn text_field(id: &'static str, label: &str, value: String) -> ApprovalFormField {
    ApprovalFormField {
        id,
        label: label.into(),
        control: ApprovalFormControl::Text { value },
    }
}

pub fn comment_field() -> ApprovalFormField {
    text_field("comment", "Policy comment (optional)", String::new())
}

pub fn choice_field(
    id: &'static str,
    label: &str,
    value: &str,
    options: Vec<ApprovalFormOption>,
) -> ApprovalFormField {
    ApprovalFormField {
        id,
        label: label.into(),
        control: ApprovalFormControl::Choice {
            value: value.into(),
            options,
        },
    }
}
