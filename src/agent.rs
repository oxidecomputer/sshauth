/*
 * Copyright 2024 Oxide Computer Company
 */

use anyhow::{bail, Result};
use bytes::{Buf, BufMut, BytesMut};
use ssh_key::{PublicKey, Signature};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::UnixStream,
};

/*
 * These constants are lifted from IETF "draft-miller-ssh-agent-14", which
 * covers the SSH Agent Protocol:
 */
const SSH_AGENTC_REQUEST_IDENTITIES: u8 = 11;
const SSH_AGENTC_SIGN_REQUEST: u8 = 13;
const SSH_AGENT_FAILURE: u8 = 5;
const SSH_AGENT_SUCCESS: u8 = 6;
const SSH_AGENT_IDENTITIES_ANSWER: u8 = 12;
const SSH_AGENT_SIGN_RESPONSE: u8 = 14;

#[derive(Debug, Clone)]
enum AgentMessage {
    Failure,
    Success,
    IdentitiesAnswer(Vec<PublicKey>),
    SignResponse(Signature),
}

#[derive(Debug, Clone)]
enum ClientMessage {
    RequestIdentities,
    SignRequest(PublicKey, Vec<u8>),
}

impl ClientMessage {
    fn pack(&self) -> BytesMut {
        let mut buf = BytesMut::new();
        match self {
            ClientMessage::RequestIdentities => {
                buf.put_u32(1);
                buf.put_u8(SSH_AGENTC_REQUEST_IDENTITIES);
            }
            ClientMessage::SignRequest(key, data) => {
                /*
                 * Generate key blob...
                 */
                let blob = key.to_bytes().unwrap();
                let len = 1 + 4 + blob.len() + 4 + data.len() + 4;
                buf.put_u32(len.try_into().unwrap());
                buf.put_u8(SSH_AGENTC_SIGN_REQUEST);
                buf.put_u32(blob.len().try_into().unwrap());
                for b in blob {
                    buf.put_u8(b);
                }
                buf.put_u32(data.len().try_into().unwrap());
                for b in data {
                    buf.put_u8(*b);
                }
                buf.put_u32(0);
            }
        }
        buf
    }
}

enum State {
    Rest,
    Len(usize),
    Message(AgentMessage),
    Error,
}

struct PartialMessage {
    state: State,
    buf: BytesMut,
}

impl PartialMessage {
    fn new() -> PartialMessage {
        PartialMessage { buf: Default::default(), state: State::Rest }
    }

    fn add(&mut self, byt: u8) -> Result<()> {
        self.buf.put_u8(byt);

        match self.state {
            State::Error => {
                bail!("protocol error");
            }
            State::Message(_) => {
                bail!("must call take() after add()");
            }
            State::Rest => {
                if self.buf.len() < 4 {
                    /*
                     * Wait for more bytes to arrive.
                     */
                    return Ok(());
                }

                self.state = State::Len(self.buf.get_u32().try_into().unwrap());
            }
            State::Len(len) => {
                if len == 0 {
                    self.state = State::Error;
                    bail!("zero-length message");
                }

                if self.buf.len() > len {
                    /*
                     * We have too much message!
                     */
                    self.state = State::Error;
                    bail!("too much message (wanted {} bytes)", len);
                }

                if self.buf.len() < len {
                    /*
                     * Wait for more bytes to arrive.
                     */
                    return Ok(());
                }

                /*
                 * We have the whole message.
                 */
                match self.buf.get_u8() {
                    SSH_AGENT_FAILURE => {
                        self.state = State::Message(AgentMessage::Failure);
                    }
                    SSH_AGENT_SUCCESS => {
                        self.state = State::Message(AgentMessage::Success);
                    }
                    SSH_AGENT_IDENTITIES_ANSWER => {
                        if self.buf.remaining() < 4 {
                            self.state = State::Error;
                            bail!("identities answer too short");
                        }
                        let nkeys = self.buf.get_u32();
                        let mut keys = Vec::new();
                        for _ in 0..nkeys {
                            /*
                             * Read the key blob length (u32):
                             */
                            if self.buf.remaining() < 4 {
                                self.state = State::Error;
                                bail!("identities answer too short 2");
                            }
                            let keybloblen =
                                self.buf.get_u32().try_into().unwrap();

                            /*
                             * Read the key blob itself, and parse it as a
                             * public key. Skip keys that ssh-key cannot
                             * parse, we can't use them anyway.
                             */
                            if self.buf.remaining() < keybloblen {
                                self.state = State::Error;
                                bail!("identities answer too short 3");
                            }
                            let key = ssh_key::PublicKey::from_bytes(
                                self.buf.get(0..keybloblen).unwrap(),
                            )
                            .ok();
                            self.buf.advance(keybloblen);

                            /*
                             * Read the length of the comment string (u32):
                             */
                            if self.buf.remaining() < 4 {
                                self.state = State::Error;
                                bail!("identities answer too short 4");
                            }
                            let commlen =
                                self.buf.get_u32().try_into().unwrap();

                            /*
                             * Read the comment itself:
                             */
                            if self.buf.remaining() < commlen {
                                self.state = State::Error;
                                bail!("identities answer too short 5");
                            }
                            let s = String::from_utf8(
                                self.buf.get(0..commlen).unwrap().to_vec(),
                            );
                            self.buf.advance(commlen);

                            if let Ok(s) = s {
                                /*
                                 * Apply the comment to the key data we already
                                 * parsed, and add it to the response list.
                                 */
                                if let Some(mut key) = key {
                                    key.set_comment(s);
                                    keys.push(key);
                                }
                            } else {
                                self.state = State::Error;
                                bail!("comment string format wrong");
                            }
                        }
                        self.state = State::Message(
                            AgentMessage::IdentitiesAnswer(keys),
                        );
                    }
                    SSH_AGENT_SIGN_RESPONSE => {
                        if self.buf.remaining() < 4 {
                            self.state = State::Error;
                            bail!("signature answer too short");
                        }
                        let len = self.buf.get_u32().try_into().unwrap();
                        if self.buf.remaining() != len {
                            self.state = State::Error;
                            bail!(
                                "wanted {} got {}",
                                len,
                                self.buf.remaining()
                            );
                        }

                        let sig =
                            Signature::try_from(self.buf.get(0..len).unwrap())?;
                        self.buf.advance(len);

                        self.state =
                            State::Message(AgentMessage::SignResponse(sig));
                    }
                    n => {
                        self.state = State::Error;
                        bail!("unhandled message type {}", n);
                    }
                }
            }
        }

        Ok(())
    }

    fn take(&mut self) -> Option<AgentMessage> {
        let m = match &self.state {
            State::Message(m) => m.clone(),
            _ => return None,
        };
        self.state = State::Rest;
        self.buf.clear();
        Some(m)
    }
}

async fn connect(authsock: &str) -> Result<UnixStream> {
    Ok(UnixStream::connect(authsock).await?)
}

pub async fn list_keys(authsock: &str) -> Result<Vec<PublicKey>> {
    let mut uds = connect(authsock).await?;

    let buf = ClientMessage::RequestIdentities.pack();
    uds.write_all(&buf).await?;

    let mut par = PartialMessage::new();
    loop {
        par.add(uds.read_u8().await?)?;
        if let Some(m) = par.take() {
            match m {
                AgentMessage::IdentitiesAnswer(keys) => return Ok(keys),
                o => bail!("unexpected reply from SSH agent: {o:?}"),
            }
        }
    }
}

pub async fn sign(
    authsock: &str,
    key: &PublicKey,
    data: &[u8],
) -> Result<Signature> {
    let mut uds = connect(authsock).await?;

    let buf = ClientMessage::SignRequest(key.clone(), data.to_vec()).pack();
    uds.write_all(&buf).await?;

    let mut par = PartialMessage::new();
    loop {
        par.add(uds.read_u8().await?)?;
        if let Some(m) = par.take() {
            match m {
                AgentMessage::SignResponse(sig) => return Ok(sig),
                o => bail!("unexpected reply from SSH agent: {o:?}"),
            }
        }
    }
}

#[cfg(test)]
mod test {
    use super::*;

    fn put_string(buf: &mut BytesMut, s: &[u8]) {
        buf.put_u32(s.len().try_into().unwrap());
        buf.put_slice(s);
    }

    #[test]
    fn identities_answer_skips_unsupported_keys() {
        let known = PublicKey::from_openssh(include_str!(
            "../testdata/keys/ed25519/test-1.pub"
        ))
        .unwrap();

        /*
         * ssh-key fails with a different error for each of these: the first
         * has no "@" in the name, the second has two strings of key data.
         */
        for name in ["unknown", "unknown@example.com"] {
            let mut unsupported = BytesMut::new();
            put_string(&mut unsupported, name.as_bytes());
            put_string(&mut unsupported, &[0; 32]);
            put_string(&mut unsupported, &[0; 32]);

            let mut body = BytesMut::new();
            body.put_u8(SSH_AGENT_IDENTITIES_ANSWER);
            body.put_u32(2);
            put_string(&mut body, &unsupported);
            put_string(&mut body, b"unsupported");
            put_string(&mut body, &known.to_bytes().unwrap());
            put_string(&mut body, b"known");

            let mut msg = BytesMut::new();
            put_string(&mut msg, &body);

            let mut par = PartialMessage::new();
            for b in msg {
                par.add(b).expect(name);
            }
            let Some(AgentMessage::IdentitiesAnswer(keys)) = par.take() else {
                panic!("{name}: no identities answer");
            };
            assert_eq!(keys.len(), 1, "{name}");
            assert_eq!(keys[0].key_data(), known.key_data());
            assert_eq!(keys[0].comment().as_bytes(), b"known");
        }
    }

    #[tokio::test]
    async fn listing_keys() {
        let authsock = std::env::var("SSH_AUTH_SOCK").expect("SSH_AUTH_SOCK");

        let keys = list_keys(&authsock).await.unwrap();

        println!("keys = {keys:#?}");

        if let Some(pk) = keys
            .iter()
            .find(|key| key.comment().as_bytes().starts_with(b"PIV_slot_9A"))
        {
            println!(
                "fp = {}",
                pk.fingerprint(ssh_key::HashAlg::Sha256).to_string()
            );
            println!("ossh -> {}", pk.to_openssh().unwrap());
        }
    }

    #[tokio::test]
    async fn signing_something() {
        let authsock = std::env::var("SSH_AUTH_SOCK").expect("SSH_AUTH_SOCK");

        let keys = list_keys(&authsock).await.unwrap();

        let pk = if let Some(pk) = keys
            .iter()
            .find(|key| key.comment().as_bytes().starts_with(b"PIV_slot_9A"))
        {
            println!(
                "fp = {}",
                pk.fingerprint(ssh_key::HashAlg::Sha256).to_string()
            );
            println!("ossh -> {}", pk.to_openssh().unwrap());
            pk
        } else {
            println!("keys = {keys:#?}");
            panic!("could not find PIV_slot_9A key");
        };

        let sig = sign(&authsock, pk, b"abcdef").await.unwrap();

        println!("sig = {sig:?}");

        let tsig = crate::token::TokenSignature::try_from(sig.clone()).unwrap();

        println!("tsig = {tsig:?}");

        let bsig = Signature::try_from(&tsig).unwrap();

        println!("and back = {bsig:?}");

        assert_eq!(sig, bsig);
    }
}
