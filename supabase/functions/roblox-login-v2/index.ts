import "jsr:@supabase/functions-js/edge-runtime.d.ts";
import { createClient } from "https://esm.sh/@supabase/supabase-js@2";

const cors={"Access-Control-Allow-Origin":"*","Access-Control-Allow-Headers":"authorization, x-client-info, apikey, content-type","Access-Control-Allow-Methods":"POST, OPTIONS","Content-Type":"application/json"};
const json=(body:unknown,status=200)=>new Response(JSON.stringify(body),{status,headers:cors});
const EXPECTED_HOSTNAMES = new Set(["bloxycentral.github.io", "bloxycentral.online", "www.bloxycentral.online"]);
const OWNER_USERNAME="IchDerMeister0";
const OWNER_UID="59f4e842-b734-40b2-952a-688653500d15";

async function sha256(value:string){const hash=await crypto.subtle.digest("SHA-256",new TextEncoder().encode(value));return Array.from(new Uint8Array(hash)).map(b=>b.toString(16).padStart(2,"0")).join("")}

function canonicalCode(value: string) {
  return value.normalize("NFKC").replace(/[\u200B-\u200D\u2060\uFEFF]/g, "").trim()
    .replace(/\s*\|\s*/g, " | ").replace(/\s+/g, " ").toLowerCase();
}
function bioContainsCode(bio: string, code: string) {
  // Roblox may normalize line breaks, Unicode spaces and zero-width formatting when a bio is saved.
  // Compare complete words, so a partial word or a longer lookalike code cannot authenticate.
  const normalize = (value: string) => canonicalCode(value).replace(/\|/g, " ").replace(/\s+/g, " ").trim();
  const expected = normalize(code);
  const text = normalize(bio);
  return new RegExp(`(?:^|[^a-z0-9_])${expected}(?=$|[^a-z0-9_])`).test(text);
}
async function verifyTurnstile(token: string): Promise<{ ok: boolean; status: number; error?: string }> {
  if (!token || token.length > 4096) return { ok: false, status: 400, error: "turnstile_token_required" };
  const secret = Deno.env.get("TURNSTILE_SECRET_KEY");
  if (!secret) return { ok: false, status: 503, error: "turnstile_not_configured" };
  try {
    const form = new URLSearchParams({ secret, response: token });
    const response = await fetch("https://challenges.cloudflare.com/turnstile/v0/siteverify", {
      method: "POST", headers: { "Content-Type": "application/x-www-form-urlencoded" }, body: form.toString(),
      signal: AbortSignal.timeout(10000),
    });
    if (!response.ok) return { ok: false, status: 502, error: "turnstile_provider_error" };
    const result = await response.json();
    if (result?.success !== true) return { ok: false, status: 400, error: "turnstile_invalid_or_expired" };
    if (!EXPECTED_HOSTNAMES.has(result?.hostname)) return { ok: false, status: 403, error: "turnstile_hostname_mismatch" };
    if (result?.action !== "login") return { ok: false, status: 403, error: "turnstile_action_mismatch" };
    return { ok: true, status: 200 };
  } catch { return { ok: false, status: 502, error: "turnstile_provider_unavailable" }; }
}
function randomPassword(){const a="ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789!@#$%^&*";const b=new Uint8Array(32);crypto.getRandomValues(b);return Array.from(b,x=>a[x%a.length]).join("")}

async function lookup(username:string){
  const r=await fetch("https://users.roblox.com/v1/usernames/users",{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify({usernames:[username],excludeBannedUsers:false}),signal:AbortSignal.timeout(10000)});
  if(!r.ok)throw new Error("roblox_lookup_failed");
  const j=await r.json(),u=j?.data?.[0];
  return u?.id?{id:String(u.id),name:String(u.name)}:null;
}

async function description(id:string){
  const r=await fetch(`https://users.roblox.com/v1/users/${encodeURIComponent(id)}`,{
    cache:"no-store",headers:{"Accept":"application/json","Cache-Control":"no-cache","Pragma":"no-cache"},
    signal:AbortSignal.timeout(10000),
  });
  if(!r.ok)throw new Error("roblox_profile_failed");
  const j=await r.json();
  return String(j?.description??"");
}

async function robloxAvatarUrl(id:string):Promise<string|null>{
  try{
    const url=`https://thumbnails.roblox.com/v1/users/avatar-headshot?userIds=${encodeURIComponent(id)}&size=420x420&format=Png&isCircular=false`;
    const r=await fetch(url,{headers:{"Accept":"application/json"},signal:AbortSignal.timeout(6000)});
    if(!r.ok)return null;
    const j=await r.json();
    const imageUrl=j?.data?.[0]?.imageUrl;
    return typeof imageUrl==="string"&&imageUrl.startsWith("https://")?imageUrl:null;
  }catch{return null}
}

async function findValidChallenge(db:ReturnType<typeof createClient>,robloxId:string,code:string,challengeId:string){
  const hash=await sha256(canonicalCode(code)),now=new Date().toISOString();
  const columns="id,code_hash,expires_at,used_at,roblox_user_id,roblox_username";
  if(challengeId){
    const {data,error}=await db.from("roblox_login_challenges").select(columns)
      .eq("id",challengeId).eq("code_hash",hash).eq("roblox_user_id",robloxId).maybeSingle();
    if(error)throw new Error("challenge_lookup_failed");
    if(!data)return null;
    if(data.used_at)throw new Error("challenge_already_used");
    if(!Number.isFinite(Date.parse(data.expires_at))||Date.parse(data.expires_at)<=Date.now())throw new Error("challenge_expired");
    return data;
  }
  // Compatibility for earlier clients: accept only an already-issued, live challenge with this exact hash.
  const {data,error}=await db.from("roblox_login_challenges").select(columns)
    .eq("roblox_user_id",robloxId).eq("code_hash",hash).is("used_at",null).gt("expires_at",now)
    .order("created_at",{ascending:false}).limit(1).maybeSingle();
  if(error)throw new Error("challenge_lookup_failed");
  return data;
}

Deno.serve(async(req)=>{
  if(req.method==="OPTIONS")return new Response("ok",{headers:cors});
  if(req.method!=="POST")return json({error:"method_not_allowed"},405);
  try{
    const raw=await req.text();
    if(raw.length>8192)return json({error:"invalid_request"},413);
    let body:any;
    try{body=JSON.parse(raw)}catch{return json({error:"invalid_request"},400)}
    if(!body||typeof body!=="object"||Array.isArray(body))return json({error:"invalid_request"},400);
    const username=typeof body.username==="string"?body.username.trim():"";
    const rawCode=typeof body.code==="string"?body.code:"";
    const code=canonicalCode(rawCode);
    const ownerUid=typeof body.owner_uid==="string"?body.owner_uid.trim():"";
    const challengeId=typeof body.challenge_id==="string"?body.challenge_id.trim():"";
    if(!/^[A-Za-z0-9_]{3,20}$/.test(username))return json({error:"invalid_username"},400);
    if(rawCode.length>160||ownerUid.length>64)return json({error:"invalid_request"},400);
    if(challengeId&&!/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(challengeId))return json({error:"invalid_challenge_id"},400);
    const botCheck=await verifyTurnstile(String(body.turnstile_token??"").trim());
    if(!botCheck.ok)return json({error:botCheck.error},botCheck.status);
    if(!/^bloxycentral(?: \|)? [a-z]+ [a-z]+ [a-z]+$/.test(code))return json({error:"username_and_three_word_code_required"},400);

    const projectUrl=Deno.env.get("SUPABASE_URL"),serviceKey=Deno.env.get("SUPABASE_SERVICE_ROLE_KEY"),anonKey=Deno.env.get("SUPABASE_ANON_KEY");
    if(!projectUrl||!serviceKey||!anonKey)return json({error:"login_backend_not_configured"},503);
    const supabase=createClient(projectUrl,serviceKey,{auth:{autoRefreshToken:false,persistSession:false}});
    const roblox=await lookup(username);
    if(!roblox)return json({error:"roblox_user_not_found"},404);
    const challenge=await findValidChallenge(supabase,roblox.id,code,challengeId);
    if(!challenge)return json({error:"challenge_not_found_or_expired"},400);
    const bio=await description(roblox.id);
    if(!canonicalCode(bio))return json({error:"roblox_bio_empty",can_retry:true,retry_after_seconds:10},400);
    if(!bioContainsCode(bio,code))return json({error:"roblox_bio_pending",can_retry:true,retry_after_seconds:10},400);

    const isOwner=roblox.name.toLowerCase()===OWNER_USERNAME.toLowerCase();
    if(isOwner&&ownerUid!==OWNER_UID)return json({error:"owner_uid_required_or_invalid"},403);

    // Atomically consume the challenge before account/session mutation. Parallel verification cannot reuse it.
    const now=new Date().toISOString();
    const claim=await supabase.from("roblox_login_challenges").update({used_at:now})
      .eq("id",challenge.id).is("used_at",null).gt("expires_at",now).select("id").maybeSingle();
    if(claim.error)return json({error:"challenge_consume_failed"},500);
    if(!claim.data)return json({error:"challenge_already_used_or_expired"},409);

    const avatarUrl=await robloxAvatarUrl(roblox.id);
    const password=randomPassword();
    let userId:string|null=null;
    let email:string|null=null;

    if(isOwner){
      const {data:owner,error:ownerError}=await supabase.auth.admin.getUserById(OWNER_UID);
      if(ownerError||!owner?.user)return json({error:"owner_auth_user_not_found"},500);
      userId=owner.user.id;
      email=owner.user.email??`roblox_${roblox.id}@accounts.neondice.invalid`;
      const {error}=await supabase.auth.admin.updateUserById(userId,{password,email_confirm:true,user_metadata:{roblox_username:roblox.name,roblox_user_id:roblox.id,neondice_owner:true}});
      if(error)return json({error:"owner_account_update_failed"},500);
    }else{
      const {data:existing,error:accountLookupError}=await supabase.from("profiles").select("id").eq("roblox_user_id",roblox.id).maybeSingle();
      if(accountLookupError)return json({error:"account_lookup_failed"},500);
      if(existing?.id){
        userId=existing.id;
        const {data:u,error}=await supabase.auth.admin.updateUserById(userId,{password,email_confirm:true,user_metadata:{roblox_username:roblox.name,roblox_user_id:roblox.id}});
        if(error||!u?.user)return json({error:"account_update_failed"},500);
        email=u.user.email??`roblox_${roblox.id}@accounts.neondice.invalid`;
      }else{
        const {data:u,error}=await supabase.auth.admin.createUser({email:`roblox_${roblox.id}@accounts.neondice.invalid`,password,email_confirm:true,user_metadata:{roblox_username:roblox.name,roblox_user_id:roblox.id}});
        if(error||!u?.user)return json({error:"account_create_failed"},500);
        userId=u.user.id;
        email=u.user.email??null;
      }
    }

    const profileUpdate={id:userId,username:roblox.name,roblox_username:roblox.name,roblox_user_id:roblox.id,roblox_verified:true,auth_method:"roblox_bio",last_login_at:now,...(avatarUrl?{avatar_url:avatarUrl}:{})};
    const {error:profileError}=await supabase.from("profiles").upsert(profileUpdate,{onConflict:"id"});
    if(profileError)return json({error:"profile_update_failed"},500);

    await supabase.from("roblox_login_challenges").update({auth_user_id:userId}).eq("id",challenge.id).eq("used_at",now);
    if(!email)return json({error:"session_auth_not_configured"},503);
    const authClient=createClient(projectUrl,anonKey,{auth:{autoRefreshToken:false,persistSession:false,detectSessionInUrl:false}});
    const {data:signedIn,error:signInError}=await authClient.auth.signInWithPassword({email,password});
    if(signInError||!signedIn.session)return json({error:"session_create_failed"},500);
    return json({ok:true,session:signedIn.session,username:roblox.name,roblox_user_id:roblox.id,avatar_url:avatarUrl,is_owner:isOwner});
  }catch(e){
    const error=e instanceof Error?e.message:"internal_error";
    const status=error==="challenge_already_used"?409:error==="challenge_expired"?400:
      ["roblox_lookup_failed","roblox_profile_failed"].includes(error)?502:500;
    const known=new Set(["challenge_lookup_failed","challenge_already_used","challenge_expired","roblox_lookup_failed","roblox_profile_failed"]);
    return json({error:known.has(error)?error:"internal_error"},status);
  }
});
