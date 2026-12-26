//! What has to be looked at in an uploaded app, and what came of it.
//!
//! Reading an app yields a list of checks: one per part of it that can hold a
//! weakness. Each stays open until someone closes it with evidence, so a run
//! cannot end with "the app looked fine" when half of it was never read. A
//! check that needs a device is kept apart: David has none, so it is never
//! counted as tested, and it does not hold up the run.

use serde::{Deserialize, Serialize};

/// Checks kept for one build. An app with thousands of exported components
/// would otherwise drown the rest.
pub const MAX_PER_BUILD: usize = 300;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CheckResult {
    /// Looked at properly, nothing wrong.
    Clean,
    /// A finding was recorded for it.
    Finding,
    /// The app has nothing this check is about.
    NotApplicable,
    /// Not settled; what is missing is in the note. Stays open.
    FollowUp,
}

impl CheckResult {
    pub fn parse(s: &str) -> Option<Self> {
        Some(match s.trim().to_ascii_lowercase().as_str() {
            "clean" => Self::Clean,
            "finding" => Self::Finding,
            "not_applicable" => Self::NotApplicable,
            "follow_up" => Self::FollowUp,
            _ => return None,
        })
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::Clean => "clean",
            Self::Finding => "finding",
            Self::NotApplicable => "not applicable",
            Self::FollowUp => "follow-up needed",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AppCheck {
    /// `c1`, `c2`, ...
    pub id: String,
    /// Package name.
    pub app: String,
    /// sha256 of the uploaded file: another build is checked afresh.
    pub build: String,
    /// The component, setting or host it is about.
    pub surface: String,
    /// Kind of weakness, such as exported_component or idor.
    pub area: String,
    pub needs_device: bool,
    /// The in-scope host, for a check of the app's backend.
    #[serde(default)]
    pub host: Option<String>,
    /// Where to start.
    #[serde(default)]
    pub hint: String,
    #[serde(default)]
    pub result: Option<CheckResult>,
    #[serde(default)]
    pub note: String,
    /// Request ids (`r12`) and fact or finding ids (`n7`).
    #[serde(default)]
    pub evidence: Vec<String>,
}

impl AppCheck {
    pub fn new(app: &str, build: &str, surface: &str, area: &str) -> Self {
        Self {
            id: String::new(),
            app: app.into(),
            build: build.into(),
            surface: surface.into(),
            area: area.into(),
            needs_device: false,
            host: None,
            hint: String::new(),
            result: None,
            note: String::new(),
            evidence: Vec::new(),
        }
    }

    pub fn is_open(&self) -> bool {
        matches!(self.result, None | Some(CheckResult::FollowUp))
    }

    pub fn line(&self) -> String {
        let mut s = format!("{} {} on {}", self.id, self.area, self.surface);
        if self.needs_device {
            s.push_str(" [needs a device]");
        }
        match self.result {
            None if !self.hint.is_empty() => s.push_str(&format!(" ({})", self.hint)),
            None => {}
            Some(r) => s.push_str(&format!(": {} {}", r.label(), self.note)),
        }
        s.trim_end().to_string()
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(transparent)]
pub struct AppChecks(Vec<AppCheck>);

impl AppChecks {
    /// Adds the checks this build does not have yet and returns how many were
    /// added and how many did not fit. What was settled before stays settled.
    pub fn add(&mut self, checks: Vec<AppCheck>) -> (usize, usize) {
        let (mut added, mut left_out) = (0, 0);
        for mut c in checks {
            let same_build = self.0.iter().filter(|k| k.build == c.build);
            if same_build
                .clone()
                .any(|k| k.surface == c.surface && k.area == c.area)
            {
                continue;
            }
            if same_build.count() >= MAX_PER_BUILD {
                left_out += 1;
                continue;
            }
            c.id = format!("c{}", self.0.len() + 1);
            self.0.push(c);
            added += 1;
        }
        (added, left_out)
    }

    pub fn all(&self) -> &[AppCheck] {
        &self.0
    }

    pub fn get_mut(&mut self, id: &str) -> Option<&mut AppCheck> {
        self.0.iter_mut().find(|c| c.id == id)
    }

    /// Open checks the run itself can settle.
    pub fn open(&self) -> impl Iterator<Item = &AppCheck> {
        self.0.iter().filter(|c| c.is_open() && !c.needs_device)
    }

    /// Checks nobody can settle without a device.
    pub fn need_device(&self) -> impl Iterator<Item = &AppCheck> {
        self.0.iter().filter(|c| c.is_open() && c.needs_device)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_build_is_listed_once_and_keeps_its_results() {
        let mut all = AppChecks::default();
        let device = |b: &str| AppCheck {
            needs_device: true,
            ..AppCheck::new("com.a", b, "com.a/.Main", "deep_link")
        };
        let list = |b: &str| vec![AppCheck::new("com.a", b, "com.a", "weak_crypto"), device(b)];
        assert_eq!(all.add(list("s1")), (2, 0));
        let c = all.get_mut("c1").unwrap();
        c.result = Some(CheckResult::Clean);
        assert_eq!(all.add(list("s1")), (0, 0));
        assert_eq!(all.open().count(), 0, "a device check holds nothing up");
        assert_eq!(all.need_device().count(), 1);
        assert_eq!(all.add(list("s2")), (2, 0), "another build is another app");
        assert_eq!(
            all.open().map(|c| c.id.as_str()).collect::<Vec<_>>(),
            ["c3"]
        );
        all.get_mut("c3").unwrap().result = Some(CheckResult::FollowUp);
        assert_eq!(all.open().count(), 1, "follow-up is not an answer");
        let many = (0..400).map(|n| AppCheck::new("b", "s3", &format!("x{n}"), "a"));
        assert_eq!(all.add(many.collect()), (300, 100));
        let text = serde_json::to_string(&all).unwrap();
        let back: AppChecks = serde_json::from_str(&text).unwrap();
        assert_eq!(back.all().len(), all.all().len());
    }
}
