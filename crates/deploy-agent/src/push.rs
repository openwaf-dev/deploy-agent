//! `BuildImage`: build a deployment's image for another server and push it to this agent's image registry.
//!
//! A build server is configured with `OWDEPLOY_IMAGE_REGISTRY` (`host[:port]`, the name the servers that run its
//! images pull from, which must also reach this agent's Engine) and `OWDEPLOY_IMAGE_REGISTRY_AUTH_FILE` (one line
//! `username:password`, the credential that may push). The build is the one `DeployApp` runs (same builders, build
//! egress proxy, checks and SBOM); the image is then pushed as `<registry>/owd/<resource>:<deployment>` and removed
//! from this Engine (the layers stay in BuildKit's cache). The servers pull it by digest.

use bollard::auth::DockerCredentials;
use bollard::query_parameters::{PushImageOptionsBuilder, RemoveImageOptionsBuilder, TagImageOptionsBuilder};
use deploy_proto::msg::{BuildImageOutput, ImageBuild, LogStream, RegistryAuth, Source, feature};
use futures_util::StreamExt;
use tokio_util::sync::CancellationToken;

use crate::CANCELLED;
use crate::docker::{app_repository, message, valid_id};
use crate::events::Events;
use crate::failure::Failure;

pub const REGISTRY_ENV: &str = "OWDEPLOY_IMAGE_REGISTRY";
pub const AUTH_FILE_ENV: &str = "OWDEPLOY_IMAGE_REGISTRY_AUTH_FILE";

/// The registry this agent pushes to.
pub struct Registry {
    pub host: String,
    pub auth: RegistryAuth,
}

/// A registry host as images name it: `name[:port]`, no scheme, path or credentials.
fn host_ok(host: &str) -> bool {
    !host.is_empty()
        && host.len() <= 253
        && host.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b"-.:".contains(&b))
        && !host.starts_with(['-', '.', ':'])
}

/// The configured registry: None without `OWDEPLOY_IMAGE_REGISTRY`; Err when it is set but unusable.
pub fn registry() -> Result<Option<Registry>, String> {
    let host = match std::env::var(REGISTRY_ENV) {
        Ok(h) if !h.trim().is_empty() => h.trim().to_string(),
        _ => return Ok(None),
    };
    if !host_ok(&host) {
        return Err(format!("{REGISTRY_ENV}={host:?} is not a registry host (name[:port])"));
    }
    let path = std::env::var(AUTH_FILE_ENV).map_err(|_| format!("{REGISTRY_ENV} is set without {AUTH_FILE_ENV}"))?;
    let text = std::fs::read_to_string(&path).map_err(|e| format!("{AUTH_FILE_ENV} ({path}): {e}"))?;
    let line = text.lines().next().unwrap_or_default().trim();
    let Some((username, password)) = line.split_once(':').filter(|(u, p)| !u.is_empty() && !p.is_empty()) else {
        return Err(format!("{AUTH_FILE_ENV} ({path}) must hold one line username:password"));
    };
    Ok(Some(Registry {
        auth: RegistryAuth { server: host.clone(), username: username.into(), password: password.into() },
        host,
    }))
}

/// The features this agent announces: [`feature::ALL`], and [`feature::IMAGE_PUSH`] when it has a usable registry.
pub fn features() -> Vec<String> {
    let mut out: Vec<String> = feature::ALL.iter().map(|f| f.to_string()).collect();
    match registry() {
        Ok(Some(_)) => out.push(feature::IMAGE_PUSH.to_string()),
        Ok(None) => {}
        Err(e) => tracing::error!("image registry not usable, builds for other servers are off: {e}"),
    }
    out
}

/// Runs a `BuildImage`. Its log lines, its error and its error's cause never carry a registry credential.
pub async fn run(b: &ImageBuild, ev: &Events, cancel: &CancellationToken) -> Result<BuildImageOutput, Failure> {
    ev.redact_with(&b.build.registry_auth);
    let reg = registry()?.ok_or_else(|| format!("this agent has no image registry ({REGISTRY_ENV})"))?;
    ev.redact_with(std::slice::from_ref(&reg.auth));
    build(b, &reg, ev, cancel).await.map_err(|e| e.scrubbed(ev))
}

fn validate(b: &ImageBuild) -> Result<(), String> {
    if !valid_id(&b.resource) || !valid_id(&b.deployment) {
        return Err("invalid resource or deployment id".into());
    }
    if !matches!(b.source, Source::Git { .. }) {
        return Err("only a Git source is built for another server".into());
    }
    crate::egress::policy(b.build.egress.as_ref())?;
    if b.build.untrusted && !b.build.registry_auth.is_empty() {
        return Err("registry credentials are never used by an untrusted build".into());
    }
    Ok(())
}

async fn build(
    b: &ImageBuild,
    reg: &Registry,
    ev: &Events,
    cancel: &CancellationToken,
) -> Result<BuildImageOutput, Failure> {
    validate(b)?;
    let docker = crate::docker::client()?;
    let repo = app_repository(&b.resource);
    let tag_name = b.deployment.to_ascii_lowercase();
    let local = format!("{repo}:{tag_name}");
    let built =
        crate::deploy::build_git(&docker, &b.resource, &b.deployment, &local, &b.source, Some(&b.build), ev, cancel)
            .await?;
    let remote_repo = format!("{}/{repo}", reg.host);
    let remote = format!("{remote_repo}:{tag_name}");
    let pushed = push(&docker, &local, &remote_repo, &tag_name, reg, ev, cancel).await;
    // The image runs elsewhere: neither name stays on this Engine, whatever happened (BuildKit keeps the layers).
    for name in [&remote, &local] {
        let opts = RemoveImageOptionsBuilder::default().force(false).noprune(false).build();
        if let Err(e) = docker.remove_image(name, Some(opts), None).await
            && !crate::docker::is_not_found(&e)
        {
            tracing::warn!(image = name, "remove after push: {}", message(&e));
        }
    }
    let (image, image_id) = pushed?;
    ev.system(format!("Pushed {image}")).await;
    Ok(BuildImageOutput { image, image_id, commit: built.commit, known_hosts: built.known_hosts })
}

/// Tags `local` as `<remote_repo>:<tag>` and pushes it. Returns the image by digest and its ID.
async fn push(
    docker: &bollard::Docker,
    local: &str,
    remote_repo: &str,
    tag: &str,
    reg: &Registry,
    ev: &Events,
    cancel: &CancellationToken,
) -> Result<(String, String), Failure> {
    let remote = format!("{remote_repo}:{tag}");
    let opts = TagImageOptionsBuilder::default().repo(remote_repo).tag(tag).build();
    docker.tag_image(local, Some(opts)).await.map_err(|e| format!("tag {local} as {remote}: {}", message(&e)))?;
    ev.system(format!("Pushing {remote}")).await;
    let creds = DockerCredentials {
        username: Some(reg.auth.username.clone()),
        password: Some(reg.auth.password.clone()),
        serveraddress: Some(reg.auth.server.clone()),
        ..Default::default()
    };
    let opts = PushImageOptionsBuilder::default().tag(tag).build();
    let mut s = docker.push_image(remote_repo, Some(opts), Some(creds));
    loop {
        let item = tokio::select! {
            biased;
            _ = cancel.cancelled() => return Err(CANCELLED.into()),
            i = s.next() => i,
        };
        let Some(item) = item else { break };
        let info = item.map_err(|e| ev.scrub(&format!("push {remote}: {}", message(&e))))?;
        // Byte progress of each layer is noise; its state changes are not.
        if let Some(st) = info.status
            && info.progress_detail.is_none_or(|p| p.current.is_none())
        {
            ev.line(LogStream::Stdout, ev.scrub(&st)).await;
        }
    }
    let inspected =
        docker.inspect_image(&remote).await.map_err(|e| format!("inspect {remote} after the push: {}", message(&e)))?;
    let digest = pushed_digest(inspected.repo_digests.unwrap_or_default(), remote_repo)
        .ok_or_else(|| format!("the registry gave no digest for {remote}"))?;
    Ok((digest, inspected.id.unwrap_or_default()))
}

/// The `<remote_repo>@sha256:…` reference among an image's repository digests.
fn pushed_digest(repo_digests: Vec<String>, remote_repo: &str) -> Option<String> {
    repo_digests.into_iter().find(|d| {
        d.strip_prefix(remote_repo)
            .and_then(|r| r.strip_prefix("@sha256:"))
            .is_some_and(|hex| hex.len() == 64 && hex.bytes().all(|b| b.is_ascii_hexdigit()))
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_pushed_digest_is_the_remote_repositorys_even_on_a_registry_with_a_port() {
        let hex = "78d1254ba92ef606d215c36ccdb4eb000af5c0fa06425078086b69234272329b";
        let repo = "192.0.2.10:5000/owd/app_01";
        let digests = vec![
            format!("docker.io/library/app_01@sha256:{hex}"),
            format!("{repo}x@sha256:{hex}"),
            format!("{repo}@sha256:{hex}"),
        ];
        assert_eq!(pushed_digest(digests, repo), Some(format!("{repo}@sha256:{hex}")));
        assert_eq!(pushed_digest(vec![format!("{repo}:dep_01"), format!("{repo}@sha256:abc")], repo), None);
    }

    #[test]
    fn registry_hosts_are_names_with_an_optional_port() {
        for ok in ["192.0.2.10:5000", "registry.internal", "localhost:5000"] {
            assert!(host_ok(ok), "{ok}");
        }
        for bad in ["", "https://r.example", "r.example/owd", "user:pw@r.example", "-r", "R.example", ":5000"] {
            assert!(!host_ok(bad), "{bad}");
        }
    }

    #[test]
    fn only_git_sources_are_built_for_other_servers() {
        let build: deploy_proto::msg::BuildSpec = serde_json::from_value(serde_json::json!({
            "context": ".", "dockerfile": "Dockerfile", "args": {}, "target": null
        }))
        .unwrap();
        let mut b = ImageBuild {
            resource: "app_01".into(),
            deployment: "dep_01".into(),
            source: Source::Image { image: "busybox:1.37".into(), auth: None },
            build,
        };
        assert!(validate(&b).unwrap_err().contains("only a Git source"));
        b.source = Source::Git {
            url: "https://g.example/r.git".into(),
            reference: "main".into(),
            auth: None,
            ssh: None,
            commit: None,
        };
        assert!(validate(&b).is_ok());
        b.build.untrusted = true;
        b.build.registry_auth =
            vec![RegistryAuth { server: "ghcr.io".into(), username: "u".into(), password: "p".into() }];
        assert!(validate(&b).unwrap_err().contains("never used by an untrusted build"));
    }
}
