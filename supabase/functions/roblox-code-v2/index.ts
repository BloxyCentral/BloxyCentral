import "jsr:@supabase/functions-js/edge-runtime.d.ts";
import { createClient } from "https://esm.sh/@supabase/supabase-js@2";

const EXPECTED_HOSTNAMES = new Set(["bloxycentral.github.io", "bloxycentral.online", "www.bloxycentral.online"]);
const ALLOWED_ORIGINS = new Set(Array.from(EXPECTED_HOSTNAMES, hostname => `https://${hostname}`));
const EXPECTED_ACTION = "login";
const WORDS = ["amber","anchor","apple","apricot","arch","arrow","artist","autumn","badge","bamboo","beacon","berry","birch","bison","blossom","bluebird","breeze","brook","cactus","candle","canvas","canyon","captain","caramel","cedar","celery","cherry","chess","cinder","citrus","clover","cloud","comet","coral","cosmic","cotton","cricket","crystal","daisy","dancer","daylight","delta","desert","diamond","dolphin","dragon","dream","drift","eagle","earth","echo","ember","emerald","falcon","feather","fern","firefly","flame","flower","forest","fortune","fossil","galaxy","garden","gentle","ginger","glacier","glimmer","golden","granite","grape","harbor","harmony","hazel","hero","hidden","honey","horizon","island","ivory","jasmine","jelly","jigsaw","journey","juniper","keystone","kitten","lantern","lavender","lemon","lilac","lizard","lotus","lucky","magnet","maple","marble","marigold","meadow","meteor","midnight","miracle","misty","monarch","monkey","mountain","nectar","nebula","nectarine","night","oasis","ocean","olive","onyx","orchid","otter","owl","panda","peach","pebble","pepper","phoenix","piano","pilot","pine","planet","plum","pocket","polaris","poncho","poppy","prairie","prism","puzzle","quartz","rabbit","rainbow","raven","reed","ribbon","river","robin","rocket","rose","safari","saffron","sailor","sandstone","scarlet","shadow","silver","simple","skyline","smile","snowflake","solar","sparrow","spice","spider","sprout","star","stone","storm","summer","sunrise","sunset","sunshine","swift","tango","temple","thunder","timber","tiger","toffee","topaz","tulip","velvet","violet","viridian","walnut","waterfall","whisper","willow","winter","wonder","yonder","zephyr"];
const cors = {
  "Access-Control-Allow-Origin": "https://bloxycentral.github.io",
  "Access-Control-Allow-Headers": "apikey, authorization, content-type, x-client-info",
  "Access-Control-Allow-Methods": "POST, OPTIONS",
  "Vary": "Origin",
  "Content-Type": "application/json",
};

function canonicalCode(value: string) {
  return value.normalize("NFKC").replace(/[\u200B-\u200D\u2060\uFEFF]/g, "").trim()
    .replace(/\s*\|\s*/g, " | ").replace(/\s+/g, " ").toLowerCase();
}
async function sha256(value: string) {
  const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(value));
  return Array.from(new Uint8Array(digest), b => b.toString(16).padStart(2, "0")).join("");
}
function randomWord() {
  // Rejection sampling avoids modulo bias in the uniformly generated word index.
  const limit = Math.floor(0x100000000 / WORDS.length) * WORDS.length;
  const sample = new Uint32Array(1);
  do { crypto.getRandomValues(sample); } while (sample[0] >= limit);
  return WORDS[sample[0] % WORDS.length];
}
function makePhrase() {
  return "BloxyCentral " + randomWord() + " " + randomWord() + " " + randomWord();
}
async function verifyTurnstile(token: string) {
  if (!token || token.length > 4096) return { ok: false, status: 400, error: "turnstile_token_required" };
  const secret = Deno.env.get("TURNSTILE_SECRET_KEY");
  if (!secret) return { ok: false, status: 503, error: "turnstile_not_configured" };
  try {
    const response = await fetch("https://challenges.cloudflare.com/turnstile/v0/siteverify", {
      method: "POST",
      headers: { "Content-Type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({ secret, response: token }).toString(),
      signal: AbortSignal.timeout(10000),
    });
    if (!response.ok) return { ok: false, status: 502, error: "turnstile_provider_error" };
    const result = await response.json();
    if (result?.success !== true) return { ok: false, status: 400, error: "turnstile_invalid_or_expired" };
    if (!EXPECTED_HOSTNAMES.has(result?.hostname)) return { ok: false, status: 403, error: "turnstile_hostname_mismatch" };
    if (result?.action !== EXPECTED_ACTION) return { ok: false, status: 403, error: "turnstile_action_mismatch" };
    return { ok: true, status: 200 };
  } catch {
    return { ok: false, status: 502, error: "turnstile_provider_unavailable" };
  }
}

Deno.serve(async (req: Request) => {
  const origin = req.headers.get("origin") ?? "";
  const headers = { ...cors, "Access-Control-Allow-Origin": ALLOWED_ORIGINS.has(origin) ? origin : "https://bloxycentral.github.io" };
  const json = (body: unknown, status = 200) =>
    new Response(JSON.stringify(body), { status, headers });
  if (req.method === "OPTIONS") return new Response("ok", { headers });
  if (req.method !== "POST") return json({ success: false, ok: false, error: "method_not_allowed" }, 405);

  try {
    const raw = await req.text();
    if (raw.length > 8192) return json({ success: false, ok: false, error: "invalid_request" }, 413);
    let body: any;
    try { body = JSON.parse(raw); } catch { return json({ success: false, ok: false, error: "invalid_request" }, 400); }
    const username = typeof body?.username === "string" ? body.username.trim() : "";
    const token = typeof body?.turnstile_token === "string" ? body.turnstile_token.trim() : "";
    if (!/^[A-Za-z0-9_]{3,20}$/.test(username)) return json({ success: false, ok: false, error: "invalid_username" }, 400);

    // Verify the single-use token before contacting Roblox or creating a challenge.
    const botCheck = await verifyTurnstile(token);
    if (!botCheck.ok) return json({ success: false, ok: false, error: botCheck.error }, botCheck.status);

    const lookup = await fetch("https://users.roblox.com/v1/usernames/users", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ usernames: [username], excludeBannedUsers: false }),
      signal: AbortSignal.timeout(10000),
    });
    if (!lookup.ok) return json({ success: false, ok: false, error: "roblox_lookup_failed" }, 502);
    const result = await lookup.json();
    const robloxUser = result?.data?.[0];
    if (!robloxUser?.id || !robloxUser?.name) return json({ success: false, ok: false, error: "roblox_user_not_found" }, 404);

    const code = makePhrase();
    const codeHash = await sha256(canonicalCode(code));
    const url = Deno.env.get("SUPABASE_URL");
    const serviceKey = Deno.env.get("SUPABASE_SERVICE_ROLE_KEY");
    if (!url || !serviceKey) return json({ success: false, ok: false, error: "login_backend_not_configured" }, 503);
    const supabase = createClient(url, serviceKey, { auth: { autoRefreshToken: false, persistSession: false } });

    // Keep other tabs' unexpired challenges valid. Each challenge expires and is consumed separately.
    const expiresAt = new Date(Date.now() + 15 * 60 * 1000).toISOString();
    const { data: challenge, error } = await supabase.from("roblox_login_challenges").insert({
      roblox_user_id: String(robloxUser.id),
      roblox_username: String(robloxUser.name),
      code_hash: codeHash,
      expires_at: expiresAt,
    }).select("id").single();
    if (error || !challenge?.id) return json({ success: false, ok: false, error: "challenge_create_failed" }, 500);

    return json({
      success: true,
      ok: true,
      challenge_id: challenge.id,
      username: String(robloxUser.name),
      roblox_user_id: String(robloxUser.id),
      profile_url: `https://www.roblox.com/users/${encodeURIComponent(String(robloxUser.id))}/profile`,
      expires_at: expiresAt,
      code,
      expires_in_minutes: 15,
    });
  } catch {
    // Do not emit request bodies, tokens or secrets into function logs.
    return json({ success: false, ok: false, error: "internal_error" }, 500);
  }
});
