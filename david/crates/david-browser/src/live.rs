//! A person drives the browser.
//!
//! The program reads one [`Ask`] per line on its standard input and answers
//! each with one [`Frame`] on its output, until an ask that ends the run. The
//! report follows as the last line. Nothing the person types is reported.

use std::io::{BufRead, Write};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::browser::{Browser, live_key};
use crate::{MAX_RESULT_BYTES, clip};

pub(crate) const ASK: &str = "david_ask";
/// The page asks for a new picture all the time, so without one it is gone.
const GONE: Duration = Duration::from_secs(45);
/// Time without any input after which the browser is given back.
const IDLE: Duration = Duration::from_secs(180);
/// Inputs one ask may carry.
const MAX_INPUTS: usize = 200;

/// One thing a person does. Places are fractions of the page's width and
/// height, so they hold for a picture of any size.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "do", rename_all = "snake_case", deny_unknown_fields)]
pub enum Input {
    Down {
        x: f64,
        y: f64,
    },
    Move {
        x: f64,
        y: f64,
        /// With the button held.
        #[serde(default)]
        held: bool,
    },
    Up {
        x: f64,
        y: f64,
    },
    Scroll {
        x: f64,
        y: f64,
        /// Pixels, downwards.
        dy: f64,
    },
    Text {
        text: String,
    },
    Key {
        key: String,
    },
    Back,
    Open {
        url: String,
    },
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Ask {
    #[serde(default)]
    pub inputs: Vec<Input>,
    /// Ends the run.
    #[serde(default)]
    pub end: bool,
}

/// The page as it is now. Its line starts with `{"frame"`, which the report's
/// does not.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Frame {
    /// JPEG in base64; empty if no picture could be taken.
    pub frame: String,
    pub url: String,
    pub title: String,
    /// Open tabs; the picture shows the newest.
    pub tabs: usize,
    pub seconds_left: u64,
    /// Why an input did nothing.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub problem: Option<String>,
}

impl Browser {
    /// Answers asks until the person ends the run, or says why it ended.
    pub(crate) fn live(&mut self) -> Result<(), String> {
        let tx = self.cdp.sender();
        std::thread::spawn(move || {
            for line in std::io::stdin().lock().lines().map_while(Result::ok) {
                // A line that is no JSON still gets its answer.
                let ask: Value = serde_json::from_str(&line).unwrap_or_default();
                if tx.send(json!({ ASK: ask })).is_err() {
                    return;
                }
            }
            let _ = tx.send(json!({ ASK: { "gone": true } }));
        });
        let mut used = Instant::now();
        loop {
            let gone = self.until(GONE);
            let ask = loop {
                if let Some(a) = self.asks.pop_front() {
                    break a;
                }
                if !self.pump(gone)? {
                    return Err(match self.deadline <= Instant::now() {
                        true => "the time was up".into(),
                        false => "the page that showed the browser was closed".into(),
                    });
                }
            };
            if ask["gone"] == true {
                return Err("the page that showed the browser was closed".into());
            }
            let mut problem = None;
            let ask: Ask = serde_json::from_value(ask).unwrap_or_else(|e| {
                problem = Some(clip(&e.to_string(), 200));
                Ask::default()
            });
            if ask.end {
                return Ok(());
            }
            if !ask.inputs.is_empty() {
                used = Instant::now();
            } else if used.elapsed() > IDLE {
                return Err("nobody used the browser for three minutes".into());
            }
            for i in ask.inputs.iter().take(MAX_INPUTS) {
                if let Err(e) = self.input(i) {
                    problem = Some(clip(&e, 200));
                }
            }
            let quiet = self.until(Duration::from_millis(if ask.inputs.is_empty() {
                250
            } else {
                120
            }));
            while self.pump(quiet)? {}
            let frame = self.frame(problem);
            let line = serde_json::to_string(&frame).map_err(|e| e.to_string())?;
            let mut out = std::io::stdout().lock();
            writeln!(out, "{line}")
                .and_then(|()| out.flush())
                .map_err(|_| "the sandbox stopped listening".to_string())?;
        }
    }

    fn frame(&mut self, problem: Option<String>) -> Frame {
        let shot = self.session().and_then(|s| {
            self.call(
                &s,
                "Page.captureScreenshot",
                json!({ "format": "jpeg", "quality": 60, "optimizeForSpeed": true }),
            )
        });
        let place = self
            .eval_json("[location.href, document.title]")
            .unwrap_or_default();
        let text = |v: &Value| clip(v.as_str().unwrap_or_default(), 500);
        Frame {
            problem: problem.or_else(|| shot.as_ref().err().cloned()),
            frame: shot
                .ok()
                .and_then(|r| r["data"].as_str().map(str::to_string))
                .unwrap_or_default(),
            url: text(&place[0]),
            title: text(&place[1]),
            tabs: self.tabs(),
            seconds_left: self
                .deadline
                .saturating_duration_since(Instant::now())
                .as_secs(),
        }
    }

    fn input(&mut self, i: &Input) -> Result<(), String> {
        match i {
            Input::Down { x, y } => {
                self.mouse("mouseMoved", *x, *y, false)?;
                self.mouse("mousePressed", *x, *y, true)
            }
            Input::Move { x, y, held } => self.mouse("mouseMoved", *x, *y, *held),
            // Its own effect may be to close or replace the page.
            Input::Up { x, y } => {
                let _ = self.mouse("mouseReleased", *x, *y, false);
                Ok(())
            }
            Input::Scroll { x, y, dy } => {
                let session = self.session()?;
                let (x, y) = self.place(*x, *y)?;
                self.call(
                    &session,
                    "Input.dispatchMouseEvent",
                    json!({ "type": "mouseWheel", "x": x, "y": y, "deltaX": 0,
                            "deltaY": dy.clamp(-3_000.0, 3_000.0) }),
                )
                .map(drop)
            }
            Input::Text { text } => {
                let session = self.session()?;
                if text.len() > MAX_RESULT_BYTES {
                    return Err("that text is too long".into());
                }
                self.call(&session, "Input.insertText", json!({ "text": text }))
                    .map(drop)
            }
            Input::Key { key } => {
                let key = live_key(key).ok_or("that key is not passed on")?;
                self.send_key(key).map(drop)
            }
            Input::Back => self.eval_json("history.back()").map(drop),
            Input::Open { url } => match url::Url::parse(url) {
                Ok(u) if matches!(u.scheme(), "http" | "https") => self.open(url).map(drop),
                _ => Err("give an address that starts with http or https".into()),
            },
        }
    }

    /// Fractions of the page as its own pixels.
    fn place(&mut self, x: f64, y: f64) -> Result<(f64, f64), String> {
        let session = self.session()?;
        let m = self.call(&session, "Page.getLayoutMetrics", json!({}))?;
        let v = &m["cssVisualViewport"];
        let at = |f: f64, size: &Value| {
            f.clamp(0.0, 1.0) * (size.as_f64().unwrap_or(0.0) - 1.0).max(0.0)
        };
        Ok((at(x, &v["clientWidth"]), at(y, &v["clientHeight"])))
    }

    fn mouse(&mut self, kind: &str, x: f64, y: f64, held: bool) -> Result<(), String> {
        let session = self.session()?;
        let (x, y) = self.place(x, y)?;
        let button = if kind == "mouseMoved" && !held {
            "none"
        } else {
            "left"
        };
        self.call(
            &session,
            "Input.dispatchMouseEvent",
            json!({ "type": kind, "x": x, "y": y, "button": button,
                    "buttons": u8::from(held), "clickCount": u8::from(kind != "mouseMoved") }),
        )
        .map(drop)
    }
}
