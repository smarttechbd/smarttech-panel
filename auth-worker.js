/*
================================================================================
SmartTech Panel — Auth Worker (Google Sign-In)
Google ID token যাচাই করে, D1 ডাটাবেসে ইউজার খোঁজে/বানায়, সেশন টোকেন দেয়।
এই ফাইলে কোনো Secret / API key / পাসওয়ার্ড নেই — tokeninfo দিয়ে যাচাই হয়,
তাই Client Secret-এর দরকার নেই।

সেটআপ — PC থেকে, ধাপে ধাপে:
(ক) Cloudflare ড্যাশবোর্ড → Workers & Pages → D1 → Create database
    নাম: smarttech-panel-db → Create
    তারপর ওই ডাটাবেস খুলে Console ট্যাবে নিচের SQL চালাও:
    ---
    CREATE TABLE IF NOT EXISTS users (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      username TEXT UNIQUE NOT NULL,
      email TEXT UNIQUE NOT NULL,
      name TEXT,
      password_hash TEXT,
      google_id TEXT UNIQUE,
      balance INTEGER DEFAULT 0,
      created_at TEXT
    );
    CREATE TABLE IF NOT EXISTS sessions (
      token TEXT PRIMARY KEY,
      user_id INTEGER NOT NULL,
      expires_at TEXT NOT NULL
    );
    ---
    (Worker নিজেও প্রথম কলে এই টেবিল বানিয়ে নেয়, তবুও উপরের ধাপটা করে নিলে ভালো।)
(খ) Workers & Pages → Create Worker → নাম: smarttech-panel-auth
    এই ফাইলটা পুরো paste করে Deploy চাপো।
    তারপর ওই Worker-এর Settings → Variables → D1 database bindings-এ
    Add binding চাপো: Variable name = DB, D1 database = smarttech-panel-db → Deploy।
(গ) আপডেট করা index.html-টা smmpanel সাইটে deploy করো।

মনে রাখবে: Google-এর OAuth অ্যাপ এখন Testing mode-এ আছে — যতদিন Publish না করবে,
ততদিন শুধু OAuth consent screen-এ Test users হিসেবে যোগ করা Google অ্যাকাউন্টগুলোই
Google দিয়ে লগইন করতে পারবে।
================================================================================
*/

// Google Client ID — পাবলিক, ফ্রন্টএন্ডে থাকা নিরাপদ। এটা Secret নয়।
const GOOGLE_CLIENT_ID = "537273346331-flen7o6f387897ttf02sfdoe1ll0umb1.apps.googleusercontent.com";

// সেশন কতদিন থাকবে
const SESSION_DAYS = 30;

// কোন সাইটগুলো এই Worker-কে ডাকতে পারবে
const ALLOWED_ORIGINS = [
  "https://smmpanel.smarttechbd-help.workers.dev",
  "https://demo.smarttechbd-help.workers.dev",
  "http://localhost:3000",
  "http://localhost:8000",
  "http://127.0.0.1:3000",
  "http://127.0.0.1:8000",
];

function corsHeaders(request) {
  const origin = request.headers.get("Origin") || "";
  const allowed = ALLOWED_ORIGINS.includes(origin) ? origin : ALLOWED_ORIGINS[0];
  return {
    "Access-Control-Allow-Origin": allowed,
    "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
    "Access-Control-Allow-Headers": "Content-Type",
  };
}

function jsonResponse(data, status, request) {
  return new Response(JSON.stringify(data), {
    status: status,
    headers: { "Content-Type": "application/json", ...corsHeaders(request) },
  });
}

// টেবিল না থাকলে বানিয়ে নাও (প্রথম কলে একবার চললেই হয়)
async function ensureTables(env) {
  if (!env.DB) return;
  await env.DB.prepare(
    "CREATE TABLE IF NOT EXISTS users (" +
      "id INTEGER PRIMARY KEY AUTOINCREMENT, " +
      "username TEXT UNIQUE NOT NULL, " +
      "email TEXT UNIQUE NOT NULL, " +
      "name TEXT, " +
      "password_hash TEXT, " +
      "google_id TEXT UNIQUE, " +
      "balance INTEGER DEFAULT 0, " +
      "created_at TEXT" +
      ")"
  ).run();
  await env.DB.prepare(
    "CREATE TABLE IF NOT EXISTS sessions (" +
      "token TEXT PRIMARY KEY, " +
      "user_id INTEGER NOT NULL, " +
      "expires_at TEXT NOT NULL" +
      ")"
  ).run();
}

// Google-এর tokeninfo দিয়ে ID token যাচাই করো — টোকেন আসল কিনা, এই অ্যাপের কিনা, ইমেইল ভেরিফায়েড কিনা
async function verifyGoogleToken(credential) {
  const url = "https://oauth2.googleapis.com/tokeninfo?id_token=" + encodeURIComponent(credential);
  let res;
  try {
    res = await fetch(url);
  } catch (e) {
    return { ok: false, error: "Google-এর সাথে সংযোগ হয়নি।" };
  }
  let data;
  try {
    data = await res.json();
  } catch (e) {
    return { ok: false, error: "Google থেকে ভুল জবাব এসেছে।" };
  }
  if (!res.ok || !data || data.error) {
    return { ok: false, error: "Google টোকেন যাচাই হয়নি।" };
  }
  // aud = এই OAuth Client-এর ID হতে হবে — অন্য অ্যাপের টোকেন দিয়ে ঢোকা যাবে না
  if (data.aud !== GOOGLE_CLIENT_ID) {
    return { ok: false, error: "টোকেনটি এই অ্যাপের নয়।" };
  }
  if (data.email_verified !== "true" && data.email_verified !== true) {
    return { ok: false, error: "Google ইমেইল ভেরিফায়েড নয়।" };
  }
  if (!data.email || !data.sub) {
    return { ok: false, error: "Google থেকে ইমেইল পাওয়া যায়নি।" };
  }
  return {
    ok: true,
    sub: data.sub,
    email: data.email,
    name: data.name || "",
  };
}

// ইমেইল থেকে ইউজারনেম বানাও (শুধু ছোট হাতের অক্ষর, সংখ্যা, _)
function baseUsername(email) {
  const prefix = (email.split("@")[0] || "user").toLowerCase().replace(/[^a-z0-9_]/g, "");
  return prefix || "user";
}

// ইউজারনেম আগে থেকে থাকলে শেষে নম্বর যোগ করো (যেমন: rahim, rahim2, rahim3)
async function uniqueUsername(env, base) {
  let name = base;
  let i = 1;
  for (;;) {
    const row = await env.DB.prepare("SELECT id FROM users WHERE username = ?").bind(name).first();
    if (!row) return name;
    i++;
    name = base + i;
  }
}

function publicUser(row) {
  return {
    id: row.id,
    username: row.username,
    email: row.email,
    name: row.name || "",
    google_id: row.google_id || "",
    balance: row.balance || 0,
  };
}

async function createSession(env, userId) {
  const token = crypto.randomUUID();
  const expiresAt = new Date(Date.now() + SESSION_DAYS * 24 * 60 * 60 * 1000).toISOString();
  await env.DB.prepare("INSERT INTO sessions (token, user_id, expires_at) VALUES (?, ?, ?)")
    .bind(token, userId, expiresAt)
    .run();
  return token;
}

export default {
  async fetch(request, env, ctx) {
    const url = new URL(request.url);
    const path = url.pathname;

    // Preflight request for CORS
    if (request.method === "OPTIONS") {
      return new Response(null, { status: 204, headers: corsHeaders(request) });
    }

    // Health check
    if (request.method === "GET" && path === "/") {
      return new Response("SmartTech Panel auth worker is running.", {
        status: 200,
        headers: { "Content-Type": "text/plain", ...corsHeaders(request) },
      });
    }

    if (!env.DB) {
      return jsonResponse(
        { ok: false, error: "D1 database bind করা হয়নি — Worker-এর Settings-এ DB নামে smarttech-panel-db বাঁধতে হবে।" },
        500,
        request
      );
    }

    try {
      await ensureTables(env);
    } catch (e) {
      return jsonResponse({ ok: false, error: "ডাটাবেস টেবিল বানানো যায়নি: " + (e && e.message ? e.message : "unknown") }, 500, request);
    }

    // POST /api/google-login { credential } — Google ID token দিয়ে লগইন/সাইন আপ
    if (request.method === "POST" && path === "/api/google-login") {
      let input;
      try {
        input = await request.json();
      } catch (e) {
        return jsonResponse({ ok: false, error: "JSON body লাগবে।" }, 400, request);
      }
      const credential = input && input.credential;
      if (!credential) {
        return jsonResponse({ ok: false, error: "Google টোকেন পাওয়া যায়নি।" }, 400, request);
      }

      const verified = await verifyGoogleToken(credential);
      if (!verified.ok) {
        return jsonResponse({ ok: false, error: verified.error }, 401, request);
      }

      // আগে থেকে আছে কিনা দেখো — Google ID দিয়ে, না পেলে ইমেইল দিয়ে
      let user = await env.DB.prepare("SELECT * FROM users WHERE google_id = ?")
        .bind(verified.sub)
        .first();
      if (!user) {
        user = await env.DB.prepare("SELECT * FROM users WHERE email = ?")
          .bind(verified.email.toLowerCase())
          .first();
      }

      if (user) {
        // পুরনো ইউজার (আগে পাসওয়ার্ড দিয়ে সাইন আপ করেছিল) — Google ID যোগ করে দাও
        if (!user.google_id) {
          await env.DB.prepare("UPDATE users SET google_id = ?, name = COALESCE(NULLIF(name, ''), ?) WHERE id = ?")
            .bind(verified.sub, verified.name, user.id)
            .run();
          user.google_id = verified.sub;
          if (!user.name) user.name = verified.name;
        }
      } else {
        // নতুন ইউজার — Google দিয়ে সাইন আপ
        const username = await uniqueUsername(env, baseUsername(verified.email));
        const now = new Date().toISOString();
        const result = await env.DB.prepare(
          "INSERT INTO users (username, email, name, password_hash, google_id, balance, created_at) VALUES (?, ?, ?, NULL, ?, 0, ?)"
        )
          .bind(username, verified.email.toLowerCase(), verified.name, verified.sub, now)
          .run();
        user = await env.DB.prepare("SELECT * FROM users WHERE id = ?")
          .bind(result.meta.last_row_id)
          .first();
        if (!user) {
          return jsonResponse({ ok: false, error: "ইউজার বানানো যায়নি — আবার চেষ্টা করুন।" }, 500, request);
        }
      }

      const token = await createSession(env, user.id);
      return jsonResponse({ ok: true, token: token, user: publicUser(user) }, 200, request);
    }

    // GET /api/session?token=... — সেশন টোকেন ঠিক আছে কিনা দেখো
    if (request.method === "GET" && path === "/api/session") {
      const token = url.searchParams.get("token");
      if (!token) {
        return jsonResponse({ ok: false, error: "token লাগবে।" }, 400, request);
      }
      const row = await env.DB.prepare(
        "SELECT s.token, s.expires_at, u.id, u.username, u.email, u.name, u.google_id, u.balance " +
          "FROM sessions s JOIN users u ON u.id = s.user_id WHERE s.token = ?"
      )
        .bind(token)
        .first();
      if (!row) {
        return jsonResponse({ ok: false, error: "সেশন পাওয়া যায়নি।" }, 401, request);
      }
      if (Date.parse(row.expires_at) < Date.now()) {
        await env.DB.prepare("DELETE FROM sessions WHERE token = ?").bind(token).run();
        return jsonResponse({ ok: false, error: "সেশনের মেয়াদ শেষ।" }, 401, request);
      }
      return jsonResponse(
        {
          ok: true,
          user: {
            id: row.id,
            username: row.username,
            email: row.email,
            name: row.name || "",
            google_id: row.google_id || "",
            balance: row.balance || 0,
          },
        },
        200,
        request
      );
    }

    // POST /api/logout { token } — সেশন মুছে দাও
    if (request.method === "POST" && path === "/api/logout") {
      let input;
      try {
        input = await request.json();
      } catch (e) {
        input = {};
      }
      const token = input && input.token;
      if (token) {
        await env.DB.prepare("DELETE FROM sessions WHERE token = ?").bind(token).run();
      }
      return jsonResponse({ ok: true }, 200, request);
    }

    // Unknown route
    return jsonResponse({ ok: false, error: "Not found / route পাওয়া যায়নি" }, 404, request);
  },
};
