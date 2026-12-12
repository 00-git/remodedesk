// Cloudflare Worker 版信令服务（#17）：同一套 /announce /lookup 语义，用 Workers KV 存记录。
//
// 绑定：RD_KV（KV namespace）  可选密钥：RD_TOKEN（访问令牌）
// 部署：见 deploy/signaling/README.md

const SIG_DOMAIN = "remodedesk-signaling-v1";
const MAX_ENDPOINT = 256;
const MAX_TTL = 3600;

const enc = new TextEncoder();

function hex(bytes) {
  return [...new Uint8Array(bytes)].map((b) => b.toString(16).padStart(2, "0")).join("");
}

function fromHex(s) {
  if (typeof s !== "string" || s.length % 2 !== 0 || !/^[0-9a-fA-F]*$/.test(s)) return null;
  const out = new Uint8Array(s.length / 2);
  for (let i = 0; i < out.length; i++) out[i] = parseInt(s.slice(i * 2, i * 2 + 2), 16);
  return out;
}

async function sha256(bytes) {
  return new Uint8Array(await crypto.subtle.digest("SHA-256", bytes));
}

async function hmac(keyBytes, message) {
  const key = await crypto.subtle.importKey("raw", keyBytes, { name: "HMAC", hash: "SHA-256" }, false, [
    "sign",
  ]);
  return new Uint8Array(await crypto.subtle.sign("HMAC", key, enc.encode(message)));
}

async function expectedSig(h, epWord, exp) {
  const hBytes = fromHex(h);
  const key = await sha256(new Uint8Array([...enc.encode(SIG_DOMAIN), ...hBytes]));
  return hex(await hmac(key, `${h}|${epWord}|${exp}`));
}

function json(body, status = 200) {
  return new Response(JSON.stringify(body), {
    status,
    headers: { "content-type": "application/json; charset=utf-8" },
  });
}

async function announce(request, env) {
  let body;
  try {
    body = await request.json();
  } catch {
    return json({ err: "bad_json" }, 400);
  }
  const h = String(body.h ?? "").toLowerCase();
  const epWord = String(body.ep ?? "").toLowerCase();
  const sig = String(body.sig ?? "").toLowerCase();
  const exp = Number(body.exp ?? 0);
  const now = Math.floor(Date.now() / 1000);

  if (!/^[0-9a-f]{64}$/.test(h)) return json({ err: "rejected", why: "h 必须是 32 字节十六进制" }, 400);
  const epBytes = fromHex(epWord);
  if (!epBytes || epBytes.length === 0 || epBytes.length > MAX_ENDPOINT)
    return json({ err: "rejected", why: "ep 必须是十六进制且不超过 256 字节" }, 400);
  try {
    new TextDecoder("utf-8", { fatal: true }).decode(epBytes);
  } catch {
    return json({ err: "rejected", why: "ep 不是合法文本" }, 400);
  }
  if (!Number.isInteger(exp) || exp <= now || exp > now + MAX_TTL)
    return json({ err: "rejected", why: "exp 超出允许范围" }, 400);
  if ((await expectedSig(h, epWord, exp)) !== sig) return json({ err: "rejected", why: "签名不正确" }, 400);

  // KV 的 TTL 至少 60 秒，多给一点余量由我们自己按 exp 判定过期
  await env.RD_KV.put(h, JSON.stringify({ ep: epWord, sig, exp, last_seen: now }), {
    expirationTtl: Math.max(60, exp - now + 60),
  });
  return json({ ok: true });
}

async function lookup(url, env) {
  const h = url.searchParams.get("h");
  if (!h) return json({ err: "missing_h" }, 400);
  const raw = await env.RD_KV.get(h.toLowerCase());
  if (!raw) return json({ err: "not_found" }, 404);
  const rec = JSON.parse(raw);
  if (rec.exp <= Math.floor(Date.now() / 1000)) return json({ err: "not_found" }, 404);
  return json(rec);
}

export default {
  async fetch(request, env) {
    const token = env.RD_TOKEN;
    if (token && request.headers.get("authorization") !== `Bearer ${token}`) {
      return json({ err: "unauthorized" }, 401);
    }
    const url = new URL(request.url);
    if (url.pathname === "/health") {
      // KV 不支持计数，返回 ok 即可；客户端只关心能不能连通
      return json({ ok: true, records: 0, backend: "cloudflare-kv" });
    }
    if (url.pathname === "/announce" && request.method === "POST") return announce(request, env);
    if (url.pathname === "/lookup" && request.method === "GET") return lookup(url, env);
    return json({ err: "no_route" }, 404);
  },
};
