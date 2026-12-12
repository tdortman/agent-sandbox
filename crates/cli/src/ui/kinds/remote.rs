use std::{path::Path, sync::Arc};

use agent_sandbox_core::{
    ApprovalTarget, ResourceKind,
    remote::{Access, EgressRule, RemoteRequest, accepts_entry},
};

use super::{
    filesystem::filesystem_presentation, http::http_presentation, network::network_presentation,
    resource::resource_presentation,
};
use crate::ui::{
    options::{ApprovalFormContext, ApprovalFormPresentation},
    prompt::{
        Fallback, FallbackTarget, Origin, Prompt, TextTarget, TextTitle, comment_field, prompt_tag,
        review_form, text_field,
    },
};

fn presentation(remote: &RemoteRequest) -> ApprovalFormPresentation {
    match &remote.access {
        Access::File { access, .. } => filesystem_presentation(*access, &remote.to_string()),
        Access::Device { access, .. } => resource_presentation(
            *access,
            ResourceKind::Device,
            Path::new(&remote.to_string()),
        ),
        Access::Http { request, ip, .. } => {
            let mut result = http_presentation(request);
            result.subject = format!("{}: {}", remote.destinations.join(", "), result.subject);
            result.details.push(ApprovalFormContext {
                label: "Destination IP".into(),
                value: ip.to_string(),
            });
            result
        }
        Access::Connect { .. } => network_presentation(&remote.to_string()),
        Access::Key { .. } => {
            ApprovalFormPresentation::new("Allow this SSH access?", remote.to_string())
        }
    }
}

pub fn prompt(
    session: Option<&str>,
    origin: Origin,
    request: &RemoteRequest,
    entries: Vec<String>,
) -> Prompt {
    let presentation = presentation(request);
    let tag = prompt_tag(origin.package.as_deref());
    let action_title = format!("{tag}: {} {}", presentation.heading, presentation.subject);
    if let Some(first) = entries.first() {
        let network = match &request.access {
            Access::Http { request, .. } => super::http::prompt(session, origin, *request.clone()),
            Access::Connect {
                host,
                names,
                port,
                review,
            } => super::network::prompt(session, origin, super::network::NetworkRequest {
                host: Some(match names.as_slice() {
                    [name] => name.clone(),
                    _ => host.to_string(),
                }),
                port: Some(*port),
                scheme: Some(
                    review
                        .as_ref()
                        .map_or("tcp", |r| r.protocol.as_str())
                        .to_owned(),
                ),
                url: None,
            }),
            _ => {
                return file_or_key_prompt(
                    session,
                    origin,
                    request,
                    entries,
                    presentation,
                    action_title,
                );
            }
        };
        let mut prompt = network;
        prompt.review.presentation = Some(presentation);
        prompt.fallback.action_title = action_title;
        prompt.review.fields.insert(
            prompt.review.fields.len() - 1,
            text_field("entry", "Save rule for", first.clone()),
        );
        let parse = prompt.parse_target;
        let access = request.access.clone();
        prompt.parse_target = Arc::new(move |form| {
            let entry = form.values.get("entry")?.trim();
            if !accepts_entry(&entries, Some(entry)) {
                return None;
            }
            let rule = match parse(form)? {
                ApprovalTarget::Http { target } => EgressRule::Http(Box::new(target)),
                ApprovalTarget::NetworkHost { host } => EgressRule::Host(host),
                _ => return None,
            };
            rule.covers(&access).then(|| ApprovalTarget::RemoteNetwork {
                entry: entry.to_owned(),
                rule,
            })
        });
        return prompt;
    }
    file_or_key_prompt(
        session,
        origin,
        request,
        entries,
        presentation,
        action_title,
    )
}

fn file_or_key_prompt(
    session: Option<&str>,
    origin: Origin,
    request: &RemoteRequest,
    entries: Vec<String>,
    presentation: ApprovalFormPresentation,
    action_title: String,
) -> Prompt {
    let tag = prompt_tag(origin.package.as_deref());
    let mut fields = Vec::new();
    let entry = entries.first().cloned();
    let mut parser = None;
    let target = if let Some(path) = request.access.literal_rule_path() {
        let default = path.to_string_lossy().into_owned();
        let access = request.access.clone();
        let initial = default.clone();
        let parse = move |text: &str, entry| {
            let path = (text != initial).then(|| Path::new(text).to_owned());
            if path
                .as_deref()
                .is_some_and(|rule| !access.accepts_rule_path(rule))
            {
                return None;
            }
            Some(ApprovalTarget::Remote { entry, path })
        };
        fields.push(text_field("target", "Path or pattern", default.clone()));
        let parse = Arc::new(parse);
        parser = Some(Arc::clone(&parse));
        FallbackTarget::Text(TextTarget {
            title: TextTitle::Fixed(format!(
                "{tag}: {} path or pattern",
                request.destinations.join(", ")
            )),
            default,
            parse: Arc::new(move |text| parse(text, entry.clone())),
        })
    } else {
        FallbackTarget::Fixed(ApprovalTarget::Remote { entry, path: None })
    };
    if let Some(first) = entries.first() {
        fields.push(text_field("entry", "Save rule for", first.clone()));
    }
    if parser.is_some() {
        fields.push(comment_field());
    }
    let review = review_form(&origin, session, presentation, fields);
    let fallback = Fallback {
        action_title,
        scope_phrase: "SSH access".into(),
        target,
    };
    Prompt {
        origin,
        review,
        fallback,
        parse_target: Arc::new(move |form| {
            let entry = form
                .values
                .get("entry")
                .map(|value| value.trim().to_owned());
            if !accepts_entry(&entries, entry.as_deref()) {
                return None;
            }
            match &parser {
                Some(parse) => parse(form.values.get("target")?, entry),
                None => Some(ApprovalTarget::Remote { entry, path: None }),
            }
        }),
    }
}

#[cfg(test)]
mod tests {
    use agent_sandbox_core::{DeviceAccess, FileAccess, ResourceAccess};

    use super::*;
    use crate::ui::kinds::test_support::{form_result, origin};

    #[test]
    fn remote_egress_reviews_keep_endpoint_and_ssh_selectors_separate() {
        let review = |access| {
            prompt(
                None,
                origin(None),
                &RemoteRequest {
                    destinations: vec!["worker1".into()],
                    access,
                },
                vec!["worker1".into()],
            )
        };
        let ip = std::net::Ipv4Addr::LOCALHOST.into();
        let names = vec!["repo.test".to_owned()];
        let tcp = review(Access::Connect {
            host: ip,
            port: 1234,
            names: names.clone(),
            review: None,
        });
        let mut form = form_result("*.test");
        form.values.insert("entry".into(), "worker*".into());
        assert_eq!(
            (tcp.parse_target)(&form),
            Some(ApprovalTarget::RemoteNetwork {
                entry: "worker*".into(),
                rule: EgressRule::Host("*.test".into()),
            })
        );
        form.values.insert("target".into(), "unrelated.test".into());
        assert!((tcp.parse_target)(&form).is_none());
        let http = review(Access::Http {
            request: Box::new(
                agent_sandbox_core::HttpRequest::parse_absolute("GET", "https://repo.test/pkg/a")
                    .unwrap(),
            ),
            ip,
            names,
        });
        form.values.insert("method".into(), "all".into());
        form.values
            .insert("url".into(), "https://repo.test/pkg/**".into());
        let Some(ApprovalTarget::RemoteNetwork {
            rule: EgressRule::Http(rule),
            ..
        }) = (http.parse_target)(&form)
        else {
            panic!("expected an edited HTTP rule");
        };
        assert!(
            rule.matches(
                &agent_sandbox_core::HttpRequest::parse_absolute("POST", "https://repo.test/pkg/b")
                    .unwrap()
            )
        );
        form.values
            .insert("url".into(), "https://repo.test/other".into());
        assert!((http.parse_target)(&form).is_none());
    }

    #[test]
    fn remote_file_review_uses_the_login_home_and_accepts_covering_absolute_rules() {
        let request = RemoteRequest {
            destinations: vec!["worker".into()],
            access: Access::File {
                path: "/cluster/users/account/repo/a/b.rs".into(),
                home: "/cluster/users/account".into(),
                workspace: None,
                access: FileAccess::Read,
            },
        };
        let prompt = prompt(None, origin(None), &request, vec![
            "worker".into(),
            "worker spare".into(),
        ]);
        let view = prompt.review.presentation.unwrap();
        assert_eq!(view.heading, "Read this file?");
        assert_eq!(view.subject, "worker: ~/repo/a/b.rs");
        let parse = |path, entry: &str| {
            let mut result = form_result(path);
            result.values.insert("entry".into(), entry.into());
            (prompt.parse_target)(&result)
        };
        assert_eq!(
            parse("~/repo/**/*.rs", "{work*,node?}"),
            Some(ApprovalTarget::Remote {
                entry: Some("{work*,node?}".into()),
                path: Some("~/repo/**/*.rs".into()),
            })
        );
        assert!(parse("/cluster/users/account/repo/**/*.rs", "worker spare").is_some());
        for invalid in ["", "spare*", "work[", "worker newhost", "work* -o"] {
            assert!(parse("~/repo/**", invalid).is_none());
        }
        for invalid in [
            "./**",
            "~/repo/*.rs",
            "/home/user/repo/**",
            "~/**/[",
            "~/../**",
        ] {
            assert!(parse(invalid, "worker").is_none());
        }
    }

    #[test]
    fn remote_device_review_names_the_right_and_host() {
        let request = RemoteRequest {
            destinations: vec!["worker".into()],
            access: Access::Device {
                path: "/dev/nvidia1".into(),
                home: "/dev".into(),
                workspace: None,
                access: ResourceAccess::Device(DeviceAccess::ReadWrite),
            },
        };
        let view = presentation(&request);
        assert_eq!(view.heading, "Read and write this device?");
        assert_eq!(view.subject, "worker: /dev/nvidia1");
        assert!(
            request
                .access
                .accepts_rule_path(Path::new("/dev/nvidia[0-9]"))
        );
        assert!(!request.access.accepts_rule_path(Path::new("/**")));
        assert!(!request.access.accepts_rule_path(Path::new("~/nvidia*")));
    }
}
