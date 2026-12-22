//! What it takes to send something to the target, for a run and for a retest,
//! and requests sent as a test account whose session may have ended.

use david_core::{Exchange, NodeId, Scope};

use crate::identities::{Identities, Identity};
use crate::net::{HttpCall, Net};
use crate::prove::{replayable, settle_identity};
use crate::run::{WritePolicy, is_safe_method};
use crate::sandbox::SandboxClient;

pub struct Reach<'a> {
    pub net: &'a Net,
    pub scope: &'a Scope,
    pub sandbox: Option<&'a SandboxClient>,
    pub identities: &'a Identities,
    pub writes: WritePolicy,
    /// Names this run's sandbox files.
    pub nonce: &'a str,
}

/// The parts of a request that do not depend on who sends it.
#[derive(Clone)]
pub struct Bare {
    pub method: String,
    pub url: String,
    pub headers: Vec<(String, String)>,
    pub body: Option<String>,
}

/// Exchanges of one request: two if the account had to be logged in again.
/// Neither is recorded yet.
pub struct Sent {
    pub first: Exchange,
    /// The same request with the new session. Only for requests that read.
    pub again: Option<Exchange>,
    /// The account's session had ended and was replaced.
    pub renewed: bool,
}

/// Said when a request that changes data met an ended session. It is not sent
/// again by itself: only its author can judge that.
pub const RENEWED: &str = "the account's session had ended while this was sent; it is logged in \
                           again now, and nothing was repeated";

impl Reach<'_> {
    pub fn call(&self, bare: &Bare, identity: Option<&Identity>) -> HttpCall {
        let mut headers = bare.headers.clone();
        if let Some(id) = identity {
            id.apply(&mut headers);
        }
        HttpCall {
            method: bare.method.clone(),
            url: bare.url.clone(),
            headers,
            body: bare.body.clone(),
            redact: self.identities.secrets(),
        }
    }

    async fn send_once(
        &self,
        bare: &Bare,
        identity: Option<&Identity>,
        intent: Option<NodeId>,
    ) -> Result<Exchange, String> {
        let replay = replayable(self.identities, &bare.headers, bare.body.as_deref());
        let mut ex = self.net.send(&self.call(bare, identity), intent).await?;
        ex.replay = replay;
        if let Some(id) = identity {
            settle_identity(self.identities, id, &mut ex);
        }
        Ok(ex)
    }

    /// Sends a request. If it was refused because the account's session had
    /// ended, the account is logged in again and a request that only reads is
    /// sent once more.
    pub async fn send(
        &self,
        bare: &Bare,
        identity: Option<&Identity>,
        intent: Option<NodeId>,
    ) -> Result<Sent, String> {
        let generation = identity.map(Identity::generation);
        let first = self.send_once(bare, identity, intent).await?;
        let mut out = Sent {
            first,
            again: None,
            renewed: false,
        };
        if let (Some(id), Some(generation)) = (identity, generation)
            && crate::login::looks_logged_out(id, &out.first)
            && crate::login::renew(self, id, generation).await
        {
            out.renewed = true;
            if is_safe_method(&bare.method) {
                out.again = Some(self.send_once(bare, identity, intent).await?);
            }
        }
        Ok(out)
    }
}
