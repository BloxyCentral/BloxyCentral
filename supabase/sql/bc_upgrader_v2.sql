-- BloxyCentral Upgrader v2. Additive migration for the existing BIGINT Gems,
-- public.profiles, public.inventory and public.item_catalog schema.
-- Run only after a production backup. No sample players/items are inserted.
begin;

create table if not exists public.bc_upgrade_attempts (
  id uuid primary key default gen_random_uuid(),
  user_id uuid not null references auth.users(id) on delete restrict,
  request_id uuid not null,
  request_payload jsonb not null,
  stake_gems bigint not null check (stake_gems >= 0),
  stake_items jsonb not null default '[]'::jsonb,
  stake_total bigint not null check (stake_total > 0),
  target_catalog_item_id bigint references public.item_catalog(id) on delete restrict,
  target_value bigint not null check (target_value > 0),
  chance numeric(12,10) not null check (chance >= 0 and chance <= 0.95),
  win_start numeric(8,4) not null check (win_start >= 0 and win_start < 360),
  landing_angle numeric(16,12) not null check (landing_angle >= 0 and landing_angle < 360),
  won boolean not null,
  created_at timestamptz not null default now()
);
create unique index if not exists bc_upgrade_attempts_request_idx
  on public.bc_upgrade_attempts(user_id,request_id);
create index if not exists bc_upgrade_attempts_user_idx
  on public.bc_upgrade_attempts(user_id,created_at desc);
alter table public.bc_upgrade_attempts enable row level security;
revoke all on public.bc_upgrade_attempts from public,anon,authenticated;
grant select on public.bc_upgrade_attempts to authenticated;
drop policy if exists bc_upgrade_attempts_read_own on public.bc_upgrade_attempts;
create policy bc_upgrade_attempts_read_own on public.bc_upgrade_attempts
  for select to authenticated using (user_id=(select auth.uid()));

create or replace function public.bc_upgrade_targets(
  p_min_value bigint default 0,
  p_query text default '')
returns table(target_catalog_item_id bigint,item_name text,category text,
  variant text,gem_value bigint,image_url text,available_quantity bigint)
language plpgsql stable security definer set search_path = '' as $fn$
begin
  if auth.uid() is null or not public.neondice_is_verified(auth.uid()) then
    raise exception 'verification_required';
  end if;
  return query
  select c.id,c.item_name,c.category,c.variant,c.gem_value,c.image_url,
    sum(i.quantity)::bigint
  from public.upgrader_config u
  join public.inventory i on i.user_id=u.owner_user_id
    and i.quantity>0 and i.deleted_at is null
    and (to_jsonb(i)->>'reserved_tx') is null
  join public.item_catalog c on c.id=i.catalog_item_id and c.active=true
  where u.id=true and c.gem_value>=greatest(coalesce(p_min_value,0),1)
    and c.gem_value<=1000000000000
    and lower(trim(c.category)) in ('huge','titan','titanic')
    and (coalesce(trim(p_query),'')='' or
      c.item_name ilike '%' || left(trim(p_query),60) || '%')
  group by c.id,c.item_name,c.category,c.variant,c.gem_value,c.image_url
  order by c.gem_value,c.item_name,c.variant
  limit 120;
end $fn$;
revoke execute on function public.bc_upgrade_targets(bigint,text) from public,anon;
grant execute on function public.bc_upgrade_targets(bigint,text) to authenticated;

create or replace function public.bc_upgrade_spin(
  p_stake_gems bigint,
  p_inventory_ids bigint[],
  p_target_catalog_item_id bigint,
  p_custom_target_gems bigint,
  p_win_start numeric,
  p_request_id uuid)
returns jsonb language plpgsql security definer set search_path = '' as $fn$
declare
  v_uid uuid := auth.uid();
  v_profile public.profiles%rowtype;
  v_owner_profile public.profiles%rowtype;
  v_inventory public.inventory%rowtype;
  v_target public.item_catalog%rowtype;
  v_owner_target public.inventory%rowtype;
  v_owner_uid uuid;
  v_piece record;
  v_stake_total bigint := 0;
  v_target_value bigint;
  v_chance numeric;
  v_landing numeric;
  v_won boolean;
  v_items jsonb := '[]'::jsonb;
  v_attempt uuid;
  v_random_bytes bytea;
  v_existing public.bc_upgrade_attempts%rowtype;
  v_request_payload jsonb;
  v_lock_uid uuid;
begin
  if v_uid is null or not public.neondice_is_verified(v_uid) then
    raise exception 'verification_required';
  end if;
  perform public.neondice_assert_can_play();
  if p_request_id is null then raise exception 'request_id_required'; end if;
  if p_stake_gems is null or p_stake_gems<0 or p_stake_gems>1000000000000 then
    raise exception 'invalid_gem_stake';
  end if;
  if coalesce(cardinality(p_inventory_ids),0)>50 or
     coalesce(array_ndims(p_inventory_ids),1)<>1 then
    raise exception 'too_many_stake_items';
  end if;
  if p_win_start is null or p_win_start<0 or p_win_start>=360 or
     p_win_start<>trunc(p_win_start,4) then
    raise exception 'invalid_win_start';
  end if;
  if (p_target_catalog_item_id is null)=(p_custom_target_gems is null) then
    raise exception 'select_exactly_one_target';
  end if;
  v_request_payload:=jsonb_build_object('stake_gems',p_stake_gems,
    'inventory_ids',p_inventory_ids,'target_catalog_item_id',p_target_catalog_item_id,
    'custom_target_gems',p_custom_target_gems,'win_start',p_win_start);

  select owner_user_id into v_owner_uid from public.upgrader_config where id=true;
  if v_owner_uid is null then raise exception 'owner_not_configured'; end if;
  -- Match the arcade lock order before touching inventory. Every new spin
  -- locks the player and house profiles by UUID, including house-owned spins.
  for v_lock_uid in
    select distinct x from unnest(array[v_uid,v_owner_uid]) x order by x
  loop
    perform 1 from public.profiles where id=v_lock_uid for update;
    if not found then raise exception 'profile_not_found'; end if;
  end loop;
  select * into v_profile from public.profiles where id=v_uid;
  if not found then raise exception 'profile_not_found'; end if;
  -- The profile lock serializes retries from the same user. Return the original
  -- result before checking inventory quantities, since it was already consumed.
  select * into v_existing from public.bc_upgrade_attempts
    where user_id=v_uid and request_id=p_request_id;
  if found then
    if v_existing.request_payload<>v_request_payload then
      raise exception 'request_id_conflict';
    end if;
    return jsonb_build_object('ok',true,'attempt_id',v_existing.id,
      'won',v_existing.won,'stake_gems',v_existing.stake_gems,
      'stake_total',v_existing.stake_total,
      'target_catalog_item_id',v_existing.target_catalog_item_id,
      'target_value',v_existing.target_value,'chance',v_existing.chance,
      'win_start',v_existing.win_start,'landing_angle',v_existing.landing_angle);
  end if;
  if v_profile.gems<p_stake_gems then
    raise exception 'insufficient_gems';
  end if;
  v_stake_total:=p_stake_gems;
  -- The array may contain repeated IDs to stake multiple units from one row.
  for v_piece in
    select ids.id,count(*)::integer as units
      from unnest(coalesce(p_inventory_ids,'{}'::bigint[])) as ids(id)
      group by ids.id order by ids.id
  loop
    if v_piece.id is null or v_piece.id<1 then raise exception 'invalid_inventory_id'; end if;
    select * into v_inventory from public.inventory
      where id=v_piece.id and user_id=v_uid and deleted_at is null for update;
    if not found or v_inventory.quantity<v_piece.units or
       lower(trim(v_inventory.item_name))='spielpunkte' or
       coalesce(v_inventory.gem_value,0)<1 or
       (to_jsonb(v_inventory)->>'reserved_tx') is not null then
      raise exception 'stake_item_not_available';
    end if;
    v_stake_total:=v_stake_total + v_inventory.gem_value*v_piece.units;
    v_items:=v_items || jsonb_build_array(jsonb_build_object(
      'inventory_id',v_inventory.id,'item_name',v_inventory.item_name,
      'variant',coalesce(v_inventory.variant,'Normal'),
      'gem_value',v_inventory.gem_value,'quantity',v_piece.units));
  end loop;
  if v_stake_total<1 or v_stake_total>1000000000000 then
    raise exception 'invalid_total_stake';
  end if;

  select * into v_owner_profile from public.profiles
    where id=v_owner_uid;
  if not found then raise exception 'owner_profile_not_found'; end if;

  if p_target_catalog_item_id is not null then
    select * into v_target from public.item_catalog
      where id=p_target_catalog_item_id and active=true
        and lower(trim(category)) in ('huge','titan','titanic') for share;
    if not found or coalesce(v_target.gem_value,0)<1 or
       v_target.gem_value>1000000000000 then
      raise exception 'invalid_target_item';
    end if;
    v_target_value:=v_target.gem_value;
    select i.* into v_owner_target from public.inventory i
      where i.user_id=v_owner_uid and i.catalog_item_id=v_target.id
        and i.quantity>0 and i.deleted_at is null
        and (to_jsonb(i)->>'reserved_tx') is null
      order by i.id limit 1 for update;
    if not found then raise exception 'target_out_of_stock'; end if;
  else
    if p_custom_target_gems<1 or p_custom_target_gems>1000000000000 then
      raise exception 'invalid_custom_target';
    end if;
    v_target_value:=p_custom_target_gems;
    if v_owner_profile.gems::numeric + (case when v_uid=v_owner_uid then 0 else p_stake_gems end)
       < v_target_value then
      raise exception 'house_gems_reserve_insufficient';
    end if;
  end if;
  if v_target_value::numeric < v_stake_total::numeric*1.2 then
    raise exception 'target_below_minimum_1_2x';
  end if;

  v_chance:=round(least(0.95::numeric,
    (v_stake_total::numeric/v_target_value::numeric)*0.9::numeric),10);
  -- pgcrypto bytes give a uniform 48-bit wheel coordinate.
  v_random_bytes:=extensions.gen_random_bytes(6);
  v_landing:=trunc((
    get_byte(v_random_bytes,0)::numeric*1099511627776+
    get_byte(v_random_bytes,1)::numeric*4294967296+
    get_byte(v_random_bytes,2)::numeric*16777216+
    get_byte(v_random_bytes,3)::numeric*65536+
    get_byte(v_random_bytes,4)::numeric*256+
    get_byte(v_random_bytes,5)::numeric
  )/281474976710656*360,12);
  v_won:=mod(v_landing-p_win_start+360,360)<v_chance*360;
  insert into public.bc_upgrade_attempts(user_id,request_id,request_payload,
    stake_gems,stake_items,
    stake_total,target_catalog_item_id,target_value,chance,win_start,landing_angle,won)
  values(v_uid,p_request_id,v_request_payload,p_stake_gems,v_items,
    v_stake_total,p_target_catalog_item_id,
    v_target_value,v_chance,p_win_start,v_landing,v_won)
  returning id into v_attempt;

  update public.profiles set gems=gems-p_stake_gems
    where id=v_uid and gems>=p_stake_gems;
  if not found then raise exception 'gem_stake_race'; end if;
  update public.profiles set gems=gems+p_stake_gems
    where id=v_owner_uid;
  for v_piece in select * from jsonb_to_recordset(v_items)
    as x(inventory_id bigint,quantity integer)
  loop
    update public.inventory set quantity=quantity-v_piece.quantity
      where id=v_piece.inventory_id and user_id=v_uid
        and quantity>=v_piece.quantity and deleted_at is null;
    if not found then raise exception 'stake_item_race'; end if;
  end loop;
  if v_won then
    if p_target_catalog_item_id is not null then
      update public.inventory set quantity=quantity-1
        where id=v_owner_target.id and user_id=v_owner_uid
          and quantity>0 and deleted_at is null;
      if not found then raise exception 'target_stock_race'; end if;
      insert into public.inventory(user_id,item_name,quantity,catalog_item_id,
        gem_value,variant,image_url)
      values(v_uid,v_target.item_name,1,v_target.id,v_target.gem_value,
        v_target.variant,v_target.image_url)
      on conflict (user_id,item_name,(coalesce(variant,'Normal'::text)))
      do update set quantity=public.inventory.quantity+1,
        catalog_item_id=excluded.catalog_item_id,
        gem_value=excluded.gem_value,
        image_url=excluded.image_url,
        deleted_at=null;
    else
      update public.profiles set gems=gems-v_target_value
        where id=v_owner_uid and gems>=v_target_value;
      if not found then raise exception 'house_gems_reserve_race'; end if;
      update public.profiles set gems=gems+v_target_value where id=v_uid;
    end if;
  end if;
  return jsonb_build_object('ok',true,'attempt_id',v_attempt,'won',v_won,
    'stake_gems',p_stake_gems,'stake_total',v_stake_total,
    'target_catalog_item_id',p_target_catalog_item_id,
    'target_value',v_target_value,'chance',v_chance,
    'win_start',p_win_start,'landing_angle',v_landing);
end $fn$;
revoke execute on function public.bc_upgrade_spin(bigint,bigint[],bigint,bigint,numeric,uuid)
  from public,anon;
grant execute on function public.bc_upgrade_spin(bigint,bigint[],bigint,bigint,numeric,uuid)
  to authenticated;
commit;
