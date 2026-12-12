// AWS Lambda 版信令服务（#17）：同一套 /announce /lookup 语义，用 DynamoDB 存记录。
// 表：分区键 h（字符串），TTL 属性 exp（DynamoDB 自动清理过期项）。
// 环境变量：TABLE（必填）、RD_TOKEN（可选访问令牌）。Node 18+ 运行时自带 AWS SDK v3。

import { DynamoDBClient, GetItemCommand, PutItemCommand } from "@aws-sdk/client-dynamodb";

const SIG_DOMAIN = "remodedesk-signaling-v1";
const MAX_ENDPOINT = 256;
const MAX_TTL = 3600;
const enc = new TextEncoder();
const ddb = new DynamoDBClient({});

const hex = (bytes) =>
  [...new Uint8Array(bytes)].map((b) => b.toString(16).padStart(2, "0")).join("");

function fromHex(s) {
  if (typeof s !== "string" || s.length % 2 !== 0 || !/^[0-9a-fA-F]*$/.test(s)) return null;
  const out = new Uint8Array(s.length / 2);
  for (let i = 0; i < out.length; i++) out[i] = parseInt(s.slice(i * 2, i * 2 + 2), 16);
  return out;
}

async function sha256(bytes) {
  return new Uint8Array(await crypto.subtle.digest("SHA-256", bytes));
}

async function expectedSig(h, epWord, exp) {
  const key = await sha256(new Uint8Array([...enc.encode(SIG_DOMAIN), ...fromHex(h)]));
  const k = await crypto.subtle.importKey("raw", key, { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  const mac = await crypto.subtle.sign("HMAC", k, enc.encode(`${h}|${epWord}|${exp}`));
  return hex(mac);
}

const json = (body, statusCode = 200) => ({
  statusCode,
  headers: { "content-type": "application/json; charset=utf-8" },
  body: JSON.stringify(body),
});

async function announce(event) {
  let body;
  try {
    body = JSON.parse(event.body ?? "{}");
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

  await ddb.send(
    new PutItemCommand({
      TableName: process.env.TABLE,
      Item: {
        h: { S: h },
        ep: { S: epWord },
        sig: { S: sig },
        exp: { N: String(exp) },
        last_seen: { N: String(now) },
      },
    }),
  );
  return json({ ok: true });
}

async function lookup(event) {
  const h = (event.queryStringParameters?.h ?? "").toLowerCase();
  if (!h) return json({ err: "missing_h" }, 400);
  const res = await ddb.send(
    new GetItemCommand({ TableName: process.env.TABLE, Key: { h: { S: h } } }),
  );
  const item = res.Item;
  const exp = Number(item?.exp?.N ?? 0);
  if (!item || exp <= Math.floor(Date.now() / 1000)) return json({ err: "not_found" }, 404);
  return json({
    ep: item.ep.S,
    sig: item.sig.S,
    exp,
    last_seen: Number(item.last_seen?.N ?? 0),
  });
}

export const handler = async (event) => {
  const token = process.env.RD_TOKEN;
  if (token) {
    const auth = event.headers?.authorization ?? event.headers?.Authorization ?? "";
    if (auth !== `Bearer ${token}`) return json({ err: "unauthorized" }, 401);
  }
  const path = event.rawPath ?? event.path ?? "/";
  const method = event.requestContext?.http?.method ?? event.httpMethod ?? "GET";
  if (path === "/health") return json({ ok: true, records: 0, backend: "dynamodb" });
  if (path === "/announce" && method === "POST") return announce(event);
  if (path === "/lookup" && method === "GET") return lookup(event);
  return json({ err: "no_route" }, 404);
};
