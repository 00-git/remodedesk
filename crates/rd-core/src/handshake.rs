//! 会话握手与加密
use chacha20poly1305::aead::{Aead, KeyInit};
use chacha20poly1305::{ChaCha20Poly1305, Key, Nonce};
use hkdf::Hkdf;
use hmac::{Hmac, Mac};
use sha2::{Digest, Sha256};
use x25519_dalek::{PublicKey as X25519Public, StaticSecret};

use crate::identity::{verify, Identity};

pub const PROTO_VERSION: u8 = 1;

const MAGIC_HELLO: u8 = 0x48; // 'H'
const MAGIC_REPLY: u8 = 0x52; // 'R'
const MAGIC_AUTH: u8 = 0x41; // 'A'
const MAGIC_OK: u8 = 0x4B; // 'K'
const MAGIC_FAIL: u8 = 0x46; // 'F'

#[derive(Debug, PartialEq, Eq)]
pub enum HandshakeError {
    Short,
    BadMagic,
    Version(u8),
    BadKey,
    BadSignature,
    BadCode,
    NotTrusted,
    OutOfOrder,
}

impl std::fmt::Display for HandshakeError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            HandshakeError::Short => write!(f, "报文太短"),
            HandshakeError::BadMagic => write!(f, "报文类型不认识"),
            HandshakeError::Version(v) => write!(f, "协议版本不支持: {v}"),
            HandshakeError::BadKey => write!(f, "公钥格式非法"),
            HandshakeError::BadSignature => write!(f, "签名校验失败"),
            HandshakeError::BadCode => write!(f, "配对码不正确"),
            HandshakeError::NotTrusted => write!(f, "这台设备没有被授权"),
            HandshakeError::OutOfOrder => write!(f, "握手步骤顺序错误"),
        }
    }
}

impl std::error::Error for HandshakeError {}

/// 握手成功后得到的会话密钥
pub struct Session {
    c2s: ChaCha20Poly1305,
    s2c: ChaCha20Poly1305,
    /// 控制通道（输入/速率/心跳）单独用一套密钥：
    /// 帧用帧序号当 nonce，控制包用计数器，混用同一个密钥会导致 nonce 碰撞。
    ctl_c2s: ChaCha20Poly1305,
    ctl_s2c: ChaCha20Poly1305,
    pub peer_pubkey: [u8; 32],
}

impl Session {
    pub fn seal_c2s(&self, seq: u64, plaintext: &[u8]) -> Option<Vec<u8>> {
        self.c2s.encrypt(&nonce(seq), plaintext).ok()
    }
    pub fn open_c2s(&self, seq: u64, ciphertext: &[u8]) -> Option<Vec<u8>> {
        self.c2s.decrypt(&nonce(seq), ciphertext).ok()
    }
    pub fn seal_s2c(&self, seq: u64, plaintext: &[u8]) -> Option<Vec<u8>> {
        self.s2c.encrypt(&nonce(seq), plaintext).ok()
    }
    pub fn open_s2c(&self, seq: u64, ciphertext: &[u8]) -> Option<Vec<u8>> {
        self.s2c.decrypt(&nonce(seq), ciphertext).ok()
    }
    pub fn seal_ctl_c2s(&self, seq: u64, plaintext: &[u8]) -> Option<Vec<u8>> {
        self.ctl_c2s.encrypt(&nonce(seq), plaintext).ok()
    }
    pub fn open_ctl_c2s(&self, seq: u64, ciphertext: &[u8]) -> Option<Vec<u8>> {
        self.ctl_c2s.decrypt(&nonce(seq), ciphertext).ok()
    }
    pub fn seal_ctl_s2c(&self, seq: u64, plaintext: &[u8]) -> Option<Vec<u8>> {
        self.ctl_s2c.encrypt(&nonce(seq), plaintext).ok()
    }
    pub fn open_ctl_s2c(&self, seq: u64, ciphertext: &[u8]) -> Option<Vec<u8>> {
        self.ctl_s2c.decrypt(&nonce(seq), ciphertext).ok()
    }
}

fn nonce(seq: u64) -> Nonce {
    let mut n = [0u8; 12];
    n[4..12].copy_from_slice(&seq.to_le_bytes());
    *Nonce::from_slice(&n)
}

fn transcript(
    client_pub: &[u8; 32],
    server_pub: &[u8; 32],
    c_eph: &[u8; 32],
    s_eph: &[u8; 32],
    nonce_c: &[u8; 32],
    nonce_s: &[u8; 32],
) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(b"remodedesk-handshake-v1");
    h.update([PROTO_VERSION]);
    h.update(client_pub);
    h.update(server_pub);
    h.update(c_eph);
    h.update(s_eph);
    h.update(nonce_c);
    h.update(nonce_s);
    h.finalize().into()
}

fn pairing_proof(code: &str, transcript_hash: &[u8; 32]) -> [u8; 16] {
    let digits: String = code.chars().filter(|c| c.is_ascii_digit()).collect();
    let mut mac =
        <Hmac<Sha256> as Mac>::new_from_slice(digits.as_bytes()).expect("hmac key");
    mac.update(b"remodedesk-pairing-v1");
    mac.update(transcript_hash);
    let full = mac.finalize().into_bytes();
    let mut out = [0u8; 16];
    out.copy_from_slice(&full[..16]);
    out
}

fn derive(shared: &[u8; 32], transcript_hash: &[u8; 32]) -> [[u8; 32]; 4] {
    let hk = Hkdf::<Sha256>::new(Some(transcript_hash), shared);
    let mut out = [[0u8; 32]; 4];
    let labels: [&[u8]; 4] = [
        b"remodedesk c2s",
        b"remodedesk s2c",
        b"remodedesk ctl c2s",
        b"remodedesk ctl s2c",
    ];
    for (i, label) in labels.iter().enumerate() {
        hk.expand(label, &mut out[i]).expect("hkdf expand");
    }
    out
}

fn make_session(shared: &[u8; 32], t: &[u8; 32], peer_pubkey: [u8; 32]) -> Session {
    let [c2s, s2c, ctl_c2s, ctl_s2c] = derive(shared, t);
    Session {
        c2s: ChaCha20Poly1305::new(Key::from_slice(&c2s)),
        s2c: ChaCha20Poly1305::new(Key::from_slice(&s2c)),
        ctl_c2s: ChaCha20Poly1305::new(Key::from_slice(&ctl_c2s)),
        ctl_s2c: ChaCha20Poly1305::new(Key::from_slice(&ctl_s2c)),
        peer_pubkey,
    }
}

// ---------------------------------------------------------------- 报文

pub struct Hello {
    pub client_pub: [u8; 32],
    pub c_eph: [u8; 32],
    pub nonce_c: [u8; 32],
}

impl Hello {
    pub fn encode(&self) -> Vec<u8> {
        let mut v = Vec::with_capacity(98);
        v.push(MAGIC_HELLO);
        v.push(PROTO_VERSION);
        v.extend_from_slice(&self.client_pub);
        v.extend_from_slice(&self.c_eph);
        v.extend_from_slice(&self.nonce_c);
        v
    }

    pub fn decode(buf: &[u8]) -> Result<Self, HandshakeError> {
        if buf.len() < 98 {
            return Err(HandshakeError::Short);
        }
        if buf[0] != MAGIC_HELLO {
            return Err(HandshakeError::BadMagic);
        }
        if buf[1] != PROTO_VERSION {
            return Err(HandshakeError::Version(buf[1]));
        }
        let mut client_pub = [0u8; 32];
        let mut c_eph = [0u8; 32];
        let mut nonce_c = [0u8; 32];
        client_pub.copy_from_slice(&buf[2..34]);
        c_eph.copy_from_slice(&buf[34..66]);
        nonce_c.copy_from_slice(&buf[66..98]);
        Ok(Self { client_pub, c_eph, nonce_c })
    }
}

pub struct Reply {
    pub server_pub: [u8; 32],
    pub s_eph: [u8; 32],
    pub nonce_s: [u8; 32],
    pub sig: [u8; 64],
}

impl Reply {
    pub fn encode(&self) -> Vec<u8> {
        let mut v = Vec::with_capacity(162);
        v.push(MAGIC_REPLY);
        v.push(PROTO_VERSION);
        v.extend_from_slice(&self.server_pub);
        v.extend_from_slice(&self.s_eph);
        v.extend_from_slice(&self.nonce_s);
        v.extend_from_slice(&self.sig);
        v
    }

    pub fn decode(buf: &[u8]) -> Result<Self, HandshakeError> {
        if buf.len() < 162 {
            return Err(HandshakeError::Short);
        }
        if buf[0] != MAGIC_REPLY {
            return Err(HandshakeError::BadMagic);
        }
        let mut server_pub = [0u8; 32];
        let mut s_eph = [0u8; 32];
        let mut nonce_s = [0u8; 32];
        let mut sig = [0u8; 64];
        server_pub.copy_from_slice(&buf[2..34]);
        s_eph.copy_from_slice(&buf[34..66]);
        nonce_s.copy_from_slice(&buf[66..98]);
        sig.copy_from_slice(&buf[98..162]);
        Ok(Self { server_pub, s_eph, nonce_s, sig })
    }
}

pub struct Auth {
    pub sig: [u8; 64],
    pub proof: Option<[u8; 16]>,
}

impl Auth {
    pub fn encode(&self) -> Vec<u8> {
        let mut v = Vec::with_capacity(83);
        v.push(MAGIC_AUTH);
        v.push(PROTO_VERSION);
        v.extend_from_slice(&self.sig);
        match self.proof {
            Some(p) => {
                v.push(1);
                v.extend_from_slice(&p);
            }
            None => v.push(0),
        }
        v
    }

    pub fn decode(buf: &[u8]) -> Result<Self, HandshakeError> {
        if buf.len() < 67 {
            return Err(HandshakeError::Short);
        }
        if buf[0] != MAGIC_AUTH {
            return Err(HandshakeError::BadMagic);
        }
        let mut sig = [0u8; 64];
        sig.copy_from_slice(&buf[2..66]);
        let proof = if buf[66] == 1 {
            if buf.len() < 83 {
                return Err(HandshakeError::Short);
            }
            let mut p = [0u8; 16];
            p.copy_from_slice(&buf[67..83]);
            Some(p)
        } else {
            None
        };
        Ok(Self { sig, proof })
    }
}

pub fn encode_ok() -> Vec<u8> {
    vec![MAGIC_OK, PROTO_VERSION]
}

pub fn encode_fail(reason: &str) -> Vec<u8> {
    let mut v = vec![MAGIC_FAIL, PROTO_VERSION];
    v.extend_from_slice(reason.as_bytes());
    v
}

/// 如果这是 FAIL 报文，返回拒绝原因
pub fn fail_reason(buf: &[u8]) -> Option<String> {
    if buf.len() >= 2 && buf[0] == MAGIC_FAIL {
        Some(String::from_utf8_lossy(&buf[2..]).to_string())
    } else {
        None
    }
}

// ---------------------------------------------------------------- 客户端

enum ClientState {
    WaitingReply,
    WaitingOk,
}

pub struct ClientHandshake {
    seed: [u8; 32],
    identity_pub: [u8; 32],
    eph_secret: StaticSecret,
    eph_public: [u8; 32],
    nonce_c: [u8; 32],
    pairing_code: Option<String>,
    state: ClientState,
    pending_shared: Option<[u8; 32]>,
    pending_transcript: Option<[u8; 32]>,
    server_pub: [u8; 32],
}

impl ClientHandshake {
    pub fn new(identity: &Identity, pairing_code: Option<String>) -> Result<Self, HandshakeError> {
        let mut eph = [0u8; 32];
        getrandom::getrandom(&mut eph).map_err(|_| HandshakeError::BadKey)?;
        let eph_secret = StaticSecret::from(eph);
        let eph_public = X25519Public::from(&eph_secret).to_bytes();
        let mut nonce_c = [0u8; 32];
        getrandom::getrandom(&mut nonce_c).map_err(|_| HandshakeError::BadKey)?;
        Ok(Self {
            seed: identity.seed(),
            identity_pub: identity.public_key(),
            eph_secret,
            eph_public,
            nonce_c,
            pairing_code,
            state: ClientState::WaitingReply,
            pending_shared: None,
            pending_transcript: None,
            server_pub: [0u8; 32],
        })
    }

    pub fn hello(&self) -> Vec<u8> {
        Hello {
            client_pub: self.identity_pub,
            c_eph: self.eph_public,
            nonce_c: self.nonce_c,
        }
        .encode()
    }

    /// 处理服务端 REPLY，返回要回的 AUTH
    pub fn on_reply(&mut self, buf: &[u8]) -> Result<Vec<u8>, HandshakeError> {
        if !matches!(self.state, ClientState::WaitingReply) {
            return Err(HandshakeError::OutOfOrder);
        }
        let reply = Reply::decode(buf)?;
        let t = transcript(
            &self.identity_pub,
            &reply.server_pub,
            &self.eph_public,
            &reply.s_eph,
            &self.nonce_c,
            &reply.nonce_s,
        );
        if !verify(&reply.server_pub, &t, &reply.sig) {
            return Err(HandshakeError::BadSignature);
        }
        let shared = self
            .eph_secret
            .diffie_hellman(&X25519Public::from(reply.s_eph))
            .to_bytes();
        let id = Identity::from_seed(&self.seed);
        let sig = id.sign(&t);
        let proof = self.pairing_code.as_ref().map(|c| pairing_proof(c, &t));
        self.pending_shared = Some(shared);
        self.pending_transcript = Some(t);
        self.server_pub = reply.server_pub;
        self.state = ClientState::WaitingOk;
        Ok(Auth { sig, proof }.encode())
    }

    /// 处理服务端 OK / FAIL，成功时返回会话
    pub fn on_ok(&mut self, buf: &[u8]) -> Result<Session, HandshakeError> {
        if !matches!(self.state, ClientState::WaitingOk) {
            return Err(HandshakeError::OutOfOrder);
        }
        if buf.len() < 2 {
            return Err(HandshakeError::Short);
        }
        if buf[0] == MAGIC_FAIL {
            let reason = String::from_utf8_lossy(&buf[2..]).to_string();
            return Err(if reason.contains("配对码") {
                HandshakeError::BadCode
            } else if reason.contains("授权") {
                HandshakeError::NotTrusted
            } else {
                HandshakeError::BadSignature
            });
        }
        if buf[0] != MAGIC_OK {
            return Err(HandshakeError::BadMagic);
        }
        let shared = self.pending_shared.take().ok_or(HandshakeError::OutOfOrder)?;
        let t = self.pending_transcript.take().ok_or(HandshakeError::OutOfOrder)?;
        Ok(make_session(&shared, &t, self.server_pub))
    }
}

// ---------------------------------------------------------------- 服务端

/// 验证码类型：临时码用成功一次就轮换，固定码由用户设定
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CodeKind {
    Temp,
    Fixed,
}

/// 一个可接受的验证码
#[derive(Debug, Clone)]
pub struct CodeSpec {
    pub kind: CodeKind,
    pub code: String,
}

/// 被控端准入策略：每次握手由调用方现读现给
#[derive(Debug, Clone, Default)]
pub struct HostPolicy {
    /// 总开关；关闭时连 HELLO 都不接
    pub allow_control: bool,
    /// 可接受的验证码；协助关闭时留空
    pub codes: Vec<CodeSpec>,
    /// 已配对设备
    pub trusted: Vec<crate::access::PairedDevice>,
}

/// `on_hello` 的两种结果
pub enum HelloReply {
    /// 继续握手，返回要发回的 REPLY
    Challenge(Vec<u8>),
    /// 直接拒绝，返回要发回的 FAIL
    Reject(Vec<u8>),
}

impl HelloReply {
    pub fn bytes(&self) -> &[u8] {
        match self {
            HelloReply::Challenge(v) | HelloReply::Reject(v) => v,
        }
    }

    pub fn is_reject(&self) -> bool {
        matches!(self, HelloReply::Reject(_))
    }
}

pub struct HostOutcome {
    pub session: Session,
    /// 对端身份公钥（首次配对时调用方应写入授权列表）
    pub peer_pubkey: [u8; 32],
    /// true = 这次是靠验证码进来的，调用方应把对端加入授权列表
    pub newly_paired: bool,
    /// 靠哪种码进来的；已配对设备为 None
    pub code_kind: Option<CodeKind>,
    /// 已配对设备的权限；新设备由调用方按 assist_permission 决定
    pub permission: Option<crate::trust::Permission>,
}

enum HostState {
    WaitingHello,
    /// 等对端回 AUTH 期间保留的中间状态。
    /// 临时公钥/nonce 已经揉进 transcript，这里只留继续计算需要的东西。
    WaitingAuth {
        client_pub: [u8; 32],
        transcript: [u8; 32],
        shared: [u8; 32],
        trusted: bool,
    },
}

pub struct HostHandshake {
    seed: [u8; 32],
    identity_pub: [u8; 32],
    allow_control: bool,
    codes: Vec<CodeSpec>,
    /// 从策略里解出来的公钥与权限
    trusted: Vec<([u8; 32], crate::trust::Permission)>,
    state: HostState,
}

impl HostHandshake {
    pub fn new(identity: &Identity, policy: HostPolicy) -> Self {
        let mut hs = Self {
            seed: identity.seed(),
            identity_pub: identity.public_key(),
            allow_control: policy.allow_control,
            codes: policy.codes,
            trusted: Vec::new(),
            state: HostState::WaitingHello,
        };
        hs.set_trusted(policy.trusted);
        hs
    }

    /// 换一份策略（调用方每轮 HELLO 前调用，让开关立刻生效）
    pub fn update_policy(&mut self, policy: HostPolicy) {
        self.allow_control = policy.allow_control;
        self.codes = policy.codes;
        self.set_trusted(policy.trusted);
    }

    fn set_trusted(&mut self, devices: Vec<crate::access::PairedDevice>) {
        self.trusted = devices
            .iter()
            .filter_map(|d| d.pubkey_bytes().map(|pk| (pk, d.permission)))
            .collect();
    }

    /// 处理 HELLO
    pub fn on_hello(&mut self, buf: &[u8]) -> Result<HelloReply, HandshakeError> {
        if !matches!(self.state, HostState::WaitingHello) {
            return Err(HandshakeError::OutOfOrder);
        }
        if !self.allow_control {
            // 明确回 FAIL：静默丢弃会让对端白等，也分不清"没开服务"和"被拒绝"
            return Ok(HelloReply::Reject(encode_fail("本机已关闭远程控制")));
        }
        let hello = Hello::decode(buf)?;
        let mut eph = [0u8; 32];
        getrandom::getrandom(&mut eph).map_err(|_| HandshakeError::BadKey)?;
        let s_secret = StaticSecret::from(eph);
        let s_eph = X25519Public::from(&s_secret).to_bytes();
        let mut nonce_s = [0u8; 32];
        getrandom::getrandom(&mut nonce_s).map_err(|_| HandshakeError::BadKey)?;

        let t = transcript(
            &hello.client_pub,
            &self.identity_pub,
            &hello.c_eph,
            &s_eph,
            &hello.nonce_c,
            &nonce_s,
        );
        let id = Identity::from_seed(&self.seed);
        let sig = id.sign(&t);
        let shared = s_secret
            .diffie_hellman(&X25519Public::from(hello.c_eph))
            .to_bytes();
        let trusted = self.trusted.iter().any(|(pk, _)| pk == &hello.client_pub);
        self.state = HostState::WaitingAuth {
            client_pub: hello.client_pub,
            transcript: t,
            shared,
            trusted,
        };
        Ok(HelloReply::Challenge(
            Reply {
                server_pub: self.identity_pub,
                s_eph,
                nonce_s,
                sig,
            }
            .encode(),
        ))
    }

    /// 处理 AUTH：成功返回 (要回给客户端的报文, 结果)
    pub fn on_auth(
        &mut self,
        buf: &[u8],
    ) -> (Vec<u8>, Result<HostOutcome, HandshakeError>) {
        let st = std::mem::replace(&mut self.state, HostState::WaitingHello);
        let HostState::WaitingAuth {
            client_pub,
            transcript: t,
            shared,
            trusted,
        } = st
        else {
            return (
                encode_fail("握手顺序错误"),
                Err(HandshakeError::OutOfOrder),
            );
        };

        let auth = match Auth::decode(buf) {
            Ok(a) => a,
            Err(e) => return (encode_fail(&e.to_string()), Err(e)),
        };
        if !verify(&client_pub, &t, &auth.sig) {
            return (
                encode_fail("签名校验失败"),
                Err(HandshakeError::BadSignature),
            );
        }

        let mut newly_paired = false;
        let mut code_kind = None;
        if !trusted {
            if self.codes.is_empty() {
                return (encode_fail("这台设备没有被授权"), Err(HandshakeError::NotTrusted));
            }
            let Some(proof) = auth.proof else {
                return (encode_fail("首次连接需要配对码"), Err(HandshakeError::BadCode));
            };
            let hit = self
                .codes
                .iter()
                .find(|spec| pairing_proof(&spec.code, &t) == proof);
            let Some(spec) = hit else {
                return (encode_fail("配对码不正确"), Err(HandshakeError::BadCode));
            };
            newly_paired = true;
            code_kind = Some(spec.kind);
        }
        let permission = self
            .trusted
            .iter()
            .find(|(pk, _)| pk == &client_pub)
            .map(|(_, p)| *p);

        let session = make_session(&shared, &t, client_pub);
        (
            encode_ok(),
            Ok(HostOutcome {
                session,
                peer_pubkey: client_pub,
                newly_paired,
                code_kind,
                permission,
            }),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::access::PairedDevice;
    use crate::trust::Permission;

    fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|b| format!("{b:02x}")).collect()
    }

    fn paired(pubkey: [u8; 32], permission: Permission) -> PairedDevice {
        PairedDevice {
            id: crate::identity::format_id(&pubkey).replace(' ', ""),
            name: "测试设备".into(),
            pk: hex(&pubkey),
            added: 1,
            permission,
            assist: false,
        }
    }

    fn policy(trusted: Vec<PairedDevice>, codes: Vec<CodeSpec>) -> HostPolicy {
        HostPolicy {
            allow_control: true,
            codes,
            trusted,
        }
    }

    fn spec(kind: CodeKind, value: &str) -> CodeSpec {
        CodeSpec {
            kind,
            code: value.to_string(),
        }
    }

    fn challenge(r: HelloReply) -> Vec<u8> {
        match r {
            HelloReply::Challenge(v) => v,
            HelloReply::Reject(_) => panic!("不应该被拒绝"),
        }
    }

    #[test]
    fn trusted_client_handshake_and_session() {
        let host_id = Identity::from_seed(&[11u8; 32]);
        let client_id = Identity::from_seed(&[22u8; 32]);
        let mut client = ClientHandshake::new(&client_id, None).expect("client");
        let mut host = HostHandshake::new(
            &host_id,
            policy(vec![paired(client_id.public_key(), Permission::Full)], vec![]),
        );

        let reply = challenge(host.on_hello(&client.hello()).expect("reply"));
        let auth = client.on_reply(&reply).expect("auth");
        let (ok, outcome) = host.on_auth(&auth);
        let outcome = outcome.expect("host outcome");
        assert!(!outcome.newly_paired);
        assert_eq!(outcome.peer_pubkey, client_id.public_key());
        assert_eq!(outcome.permission, Some(Permission::Full));
        assert_eq!(outcome.code_kind, None);

        let cs = client.on_ok(&ok).expect("client session");
        assert_eq!(cs.peer_pubkey, host_id.public_key());

        let ct = cs.seal_c2s(1, b"kb event").unwrap();
        assert_eq!(outcome.session.open_c2s(1, &ct).unwrap(), b"kb event");
        let ct2 = outcome.session.seal_s2c(1, b"frame header").unwrap();
        assert_eq!(cs.open_s2c(1, &ct2).unwrap(), b"frame header");
        assert!(outcome.session.open_c2s(2, &ct).is_none());
    }

    #[test]
    fn tampered_ciphertext_rejected() {
        let host_id = Identity::from_seed(&[31u8; 32]);
        let client_id = Identity::from_seed(&[32u8; 32]);
        let mut client = ClientHandshake::new(&client_id, None).unwrap();
        let mut host = HostHandshake::new(
            &host_id,
            policy(vec![paired(client_id.public_key(), Permission::Control)], vec![]),
        );
        let reply = challenge(host.on_hello(&client.hello()).unwrap());
        let auth = client.on_reply(&reply).unwrap();
        let (ok, outcome) = host.on_auth(&auth);
        let session = client.on_ok(&ok).unwrap();
        let _ = outcome.unwrap();

        let mut ct = session.seal_c2s(5, b"payload").unwrap();
        let last = ct.len() - 1;
        ct[last] ^= 0xff;
        assert!(session.open_c2s(5, &ct).is_none());
    }

    #[test]
    fn untrusted_without_code_rejected() {
        let host_id = Identity::from_seed(&[41u8; 32]);
        let client_id = Identity::from_seed(&[42u8; 32]);
        let mut client = ClientHandshake::new(&client_id, None).unwrap();
        let mut host = HostHandshake::new(&host_id, policy(vec![], vec![]));
        let reply = challenge(host.on_hello(&client.hello()).unwrap());
        let auth = client.on_reply(&reply).unwrap();
        let (_, outcome) = host.on_auth(&auth);
        assert_eq!(outcome.err(), Some(HandshakeError::NotTrusted));
    }

    #[test]
    fn control_disabled_rejects_at_hello() {
        let host_id = Identity::from_seed(&[43u8; 32]);
        let client_id = Identity::from_seed(&[44u8; 32]);
        let mut client = ClientHandshake::new(&client_id, Some("123456".into())).unwrap();
        let mut host = HostHandshake::new(
            &host_id,
            HostPolicy {
                allow_control: false,
                codes: vec![spec(CodeKind::Temp, "123456")],
                trusted: vec![paired(client_id.public_key(), Permission::Control)],
            },
        );

        let hello = client.hello();
        let reply = host.on_hello(&hello).unwrap();
        assert!(reply.is_reject(), "总开关关闭时必须拒绝");
        assert!(client.on_reply(reply.bytes()).is_err());
        // 状态没被推进：再来一次仍然拒绝
        assert!(host.on_hello(&hello).unwrap().is_reject());
    }

    #[test]
    fn allowed_policy_gets_challenge() {
        let host_id = Identity::from_seed(&[45u8; 32]);
        let client_id = Identity::from_seed(&[46u8; 32]);
        let mut client = ClientHandshake::new(&client_id, None).unwrap();
        let mut host = HostHandshake::new(
            &host_id,
            policy(vec![paired(client_id.public_key(), Permission::ViewOnly)], vec![]),
        );
        assert!(!host.on_hello(&client.hello()).unwrap().is_reject());
    }

    #[test]
    fn temp_code_marks_newly_paired_with_kind() {
        let host_id = Identity::from_seed(&[51u8; 32]);
        let client_id = Identity::from_seed(&[52u8; 32]);
        let mut client = ClientHandshake::new(&client_id, Some("123456".into())).unwrap();
        let mut host =
            HostHandshake::new(&host_id, policy(vec![], vec![spec(CodeKind::Temp, "123456")]));
        let reply = challenge(host.on_hello(&client.hello()).unwrap());
        let auth = client.on_reply(&reply).unwrap();
        let (ok, outcome) = host.on_auth(&auth);
        let outcome = outcome.expect("配对应该成功");
        assert!(outcome.newly_paired);
        assert_eq!(outcome.code_kind, Some(CodeKind::Temp));
        assert_eq!(outcome.permission, None, "新设备的权限由调用方决定");
        assert_eq!(outcome.peer_pubkey, client_id.public_key());
        client.on_ok(&ok).expect("client session");
    }

    #[test]
    fn fixed_code_is_reported_as_fixed() {
        let host_id = Identity::from_seed(&[53u8; 32]);
        let client_id = Identity::from_seed(&[54u8; 32]);
        let mut client = ClientHandshake::new(&client_id, Some("654321".into())).unwrap();
        let mut host =
            HostHandshake::new(&host_id, policy(vec![], vec![spec(CodeKind::Fixed, "654321")]));
        let reply = challenge(host.on_hello(&client.hello()).unwrap());
        let auth = client.on_reply(&reply).unwrap();
        let (_, outcome) = host.on_auth(&auth);
        let outcome = outcome.unwrap();
        assert!(outcome.newly_paired);
        assert_eq!(outcome.code_kind, Some(CodeKind::Fixed));
    }

    #[test]
    fn wrong_pairing_code_rejected() {
        let host_id = Identity::from_seed(&[61u8; 32]);
        let client_id = Identity::from_seed(&[62u8; 32]);
        let mut client = ClientHandshake::new(&client_id, Some("000000".into())).unwrap();
        let mut host =
            HostHandshake::new(&host_id, policy(vec![], vec![spec(CodeKind::Temp, "123456")]));
        let reply = challenge(host.on_hello(&client.hello()).unwrap());
        let auth = client.on_reply(&reply).unwrap();
        let (fail, outcome) = host.on_auth(&auth);
        assert_eq!(outcome.err(), Some(HandshakeError::BadCode));
        let e = client.on_ok(&fail).err();
        assert_eq!(e, Some(HandshakeError::BadCode));
    }

    #[test]
    fn rotated_code_no_longer_works() {
        let host_id = Identity::from_seed(&[63u8; 32]);
        let client_id = Identity::from_seed(&[64u8; 32]);
        // 用户手里是旧码，被控端已经轮换成新码
        let mut client = ClientHandshake::new(&client_id, Some("111111".into())).unwrap();
        let mut host =
            HostHandshake::new(&host_id, policy(vec![], vec![spec(CodeKind::Temp, "222222")]));
        let reply = challenge(host.on_hello(&client.hello()).unwrap());
        let auth = client.on_reply(&reply).unwrap();
        let (_, outcome) = host.on_auth(&auth);
        assert_eq!(outcome.err(), Some(HandshakeError::BadCode));
    }

    #[test]
    fn update_policy_takes_effect_immediately() {
        let host_id = Identity::from_seed(&[65u8; 32]);
        let client_id = Identity::from_seed(&[66u8; 32]);
        let mut client = ClientHandshake::new(&client_id, None).unwrap();
        // 实际使用时每个 HELLO 都重建状态机，这里模拟同一实例被换了策略
        let mut host = HostHandshake::new(
            &host_id,
            policy(vec![paired(client_id.public_key(), Permission::Control)], vec![]),
        );
        host.update_policy(HostPolicy {
            allow_control: false,
            codes: vec![],
            trusted: vec![paired(client_id.public_key(), Permission::Control)],
        });
        assert!(host.on_hello(&client.hello()).unwrap().is_reject());
    }

    #[test]
    fn broken_pubkey_in_policy_is_skipped() {
        let host_id = Identity::from_seed(&[67u8; 32]);
        let client_id = Identity::from_seed(&[68u8; 32]);
        let mut client = ClientHandshake::new(&client_id, None).unwrap();
        let mut broken = paired(client_id.public_key(), Permission::Control);
        broken.pk = "zz".into();
        let mut host = HostHandshake::new(&host_id, policy(vec![broken], vec![]));
        let reply = challenge(host.on_hello(&client.hello()).unwrap());
        let auth = client.on_reply(&reply).unwrap();
        let (_, outcome) = host.on_auth(&auth);
        assert_eq!(outcome.err(), Some(HandshakeError::NotTrusted));
    }

    #[test]
    fn tampered_reply_signature_rejected() {
        let host_id = Identity::from_seed(&[71u8; 32]);
        let client_id = Identity::from_seed(&[72u8; 32]);
        let mut client = ClientHandshake::new(&client_id, None).unwrap();
        let mut host = HostHandshake::new(
            &host_id,
            policy(vec![paired(client_id.public_key(), Permission::Control)], vec![]),
        );
        let mut reply = challenge(host.on_hello(&client.hello()).unwrap());
        let last = reply.len() - 1;
        reply[last] ^= 0x01;
        assert_eq!(client.on_reply(&reply).err(), Some(HandshakeError::BadSignature));
    }

    #[test]
    fn hello_decode_rejects_short_and_bad_version() {        assert!(matches!(Hello::decode(&[0x48]), Err(HandshakeError::Short)));
        let mut h = Hello {
            client_pub: [1u8; 32],
            c_eph: [2u8; 32],
            nonce_c: [3u8; 32],
        }
        .encode();
        h[1] = 9;
        assert!(matches!(Hello::decode(&h), Err(HandshakeError::Version(9))));
    }

    #[test]
    fn fail_reason_is_readable() {
        let pkt = encode_fail("本机已关闭远程控制");
        assert_eq!(fail_reason(&pkt).as_deref(), Some("本机已关闭远程控制"));
        assert!(fail_reason(&encode_ok()).is_none());
        assert!(fail_reason(b"").is_none());
    }
}