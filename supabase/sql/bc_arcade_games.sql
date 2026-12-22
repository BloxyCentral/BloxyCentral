-- BloxyCentral arcade: additive Coinflip and Color Dice migration.
-- Does not modify Number Dice, P2P, deposits, existing balances or old games.
-- Apply only after a database backup. Review against the production schema first.
-- Color Dice: each player selects two different, nonoverlapping colors (1..6).
-- Four fair color dice are rolled each round; most matching dice wins. Ties reroll.
-- A tie after 32 rounds refunds both stakes, an extremely unlikely safety bound.
-- Coinflip: creator chooses 0 or 1; joiner takes the opposite side.

create schema if not exists private;

create table if not exists public.bc_arcade_games (
  id uuid primary key default gen_random_uuid(),
  game_type text not null check (game_type in ('coinflip', 'color_dice')),
  bet_type text not null check (bet_type in ('gem', 'item')),
  status text not null default 'open' check (status in ('open', 'finished', 'cancelled')),
  creator_id uuid not null references public.profiles(id),
  creator_name text not null,
  request_id uuid not null,
  request_payload jsonb not null,
  joiner_id uuid references public.profiles(id),
  joiner_name text,
  gem_stake bigint not null default 0 check (gem_stake >= 0),
  creator_item_value bigint not null default 0 check (creator_item_value >= 0),
  joiner_item_value bigint not null default 0 check (joiner_item_value >= 0),
  creator_colors smallint[],
  joiner_colors smallint[],
  creator_coin_side smallint,
  client_seed text,
  server_seed_hash text not null,
  revealed_server_seed text,
  result_rolls jsonb,
  winner_id uuid references public.profiles(id),
  fee_gems bigint not null default 0 check (fee_gems >= 0),
  payout_gems bigint not null default 0 check (payout_gems >= 0),
  created_at timestamptz not null default now(),
  joined_at timestamptz,
  finished_at timestamptz,
  constraint bc_arcade_bet_shape check (
    (bet_type = 'gem' and gem_stake > 0 and creator_item_value = 0 and joiner_item_value = 0)
    or (bet_type = 'item' and gem_stake = 0)
  )
);

create index if not exists bc_arcade_games_type_status_created_idx
  on public.bc_arcade_games(game_type, status, created_at desc);
create index if not exists bc_arcade_games_creator_idx
  on public.bc_arcade_games(creator_id, created_at desc);
create index if not exists bc_arcade_games_joiner_idx
  on public.bc_arcade_games(joiner_id, created_at desc);
create unique index if not exists bc_arcade_games_request_idx
  on public.bc_arcade_games(creator_id, request_id);

create table if not exists private.bc_arcade_seeds (
  game_id uuid primary key references public.bc_arcade_games(id) on delete cascade,
  server_seed text not null
);

alter table private.bc_arcade_seeds enable row level security;

create table if not exists public.bc_arcade_stakes (
  id bigint generated always as identity primary key,
  game_id uuid not null references public.bc_arcade_games(id),
  owner_id uuid not null references public.profiles(id),
  inventory_id bigint not null references public.inventory(id),
  item_name text not null,
  catalog_item_id bigint not null references public.item_catalog(id),
  gem_value bigint not null check (gem_value > 0),
  variant text,
  image_url text,
  settled_to uuid references public.profiles(id),
  settled_at timestamptz,
  created_at timestamptz not null default now(),
  unique(game_id, owner_id, inventory_id)
);

create index if not exists bc_arcade_stakes_game_idx
  on public.bc_arcade_stakes(game_id);

create table if not exists public.bc_arcade_ledger (
  id bigint generated always as identity primary key,
  game_id uuid not null references public.bc_arcade_games(id),
  user_id uuid not null references public.profiles(id),
  delta bigint not null,
  kind text not null check (kind in ('stake_escrow','cancel_refund','draw_refund','winner_payout','owner_fee')),
  created_at timestamptz not null default now()
);

create index if not exists bc_arcade_ledger_user_idx
  on public.bc_arcade_ledger(user_id, created_at desc);

alter table public.bc_arcade_games enable row level security;
alter table public.bc_arcade_stakes enable row level security;
alter table public.bc_arcade_ledger enable row level security;

drop policy if exists bc_arcade_games_read on public.bc_arcade_games;
create policy bc_arcade_games_read on public.bc_arcade_games
  for select to authenticated using (not public.neondice_is_current_user_restricted());

drop policy if exists bc_arcade_stakes_read on public.bc_arcade_stakes;
create policy bc_arcade_stakes_read on public.bc_arcade_stakes
  for select to authenticated using (
    exists (select 1 from public.bc_arcade_games g where g.id = bc_arcade_stakes.game_id)
  );

drop policy if exists bc_arcade_ledger_read on public.bc_arcade_ledger;
create policy bc_arcade_ledger_read on public.bc_arcade_ledger
  for select to authenticated using (user_id = (select auth.uid()));

revoke all on public.bc_arcade_games, public.bc_arcade_stakes,
  public.bc_arcade_ledger from public, anon, authenticated;
grant select on public.bc_arcade_games, public.bc_arcade_stakes,
  public.bc_arcade_ledger to authenticated;
revoke all on private.bc_arcade_seeds from public, anon, authenticated;

-- The helper validates catalog ownership and removes exactly one copy per ID.
-- The caller's transaction rolls back every debit if any selected item fails.
create or replace function private.bc_arcade_escrow_items(
  p_game_id uuid, p_user_id uuid, p_inventory_ids bigint[]
) returns bigint
language plpgsql security definer set search_path = ''
as $$
declare
  v_id bigint;
  v_item public.inventory%rowtype;
  v_catalog public.item_catalog%rowtype;
  v_total bigint := 0;
  v_count integer;
begin
  if auth.uid() is distinct from p_user_id then raise exception 'not_authenticated'; end if;
  v_count := coalesce(array_length(p_inventory_ids, 1), 0);
  if v_count < 1 or v_count > 20 then raise exception 'select_1_to_20_pets'; end if;
  if exists(select 1 from unnest(p_inventory_ids) x where x is null) then
    raise exception 'invalid_inventory_selection';
  end if;
  if (select count(distinct x) from unnest(p_inventory_ids) x) <> v_count then
    raise exception 'duplicate_inventory_id';
  end if;

  for v_id in select x from unnest(p_inventory_ids) x order by x loop
    select * into v_item from public.inventory
    where id = v_id and user_id = p_user_id for update;
    if not found or v_item.quantity < 1 or v_item.deleted_at is not null
      or (to_jsonb(v_item)->>'reserved_tx') is not null then
      raise exception 'pet_not_available';
    end if;
    if v_item.catalog_item_id is null then raise exception 'pet_catalog_missing'; end if;
    select * into v_catalog from public.item_catalog
    where id = v_item.catalog_item_id and active = true;
    if not found or lower(v_catalog.category) not in ('huge','titan','titanic')
      or coalesce(v_catalog.gem_value, 0) < 1 then
      raise exception 'only_valued_huge_titan_or_titanic_pets';
    end if;
    update public.inventory set quantity = quantity - 1
    where id = v_id and user_id = p_user_id and quantity >= 1;
    if not found then raise exception 'pet_not_available'; end if;
    insert into public.bc_arcade_stakes(
      game_id, owner_id, inventory_id, item_name, catalog_item_id,
      gem_value, variant, image_url
    ) values (
      p_game_id, p_user_id, v_id, v_item.item_name, v_catalog.id,
      v_catalog.gem_value, v_item.variant, v_item.image_url
    );
    v_total := v_total + v_catalog.gem_value;
  end loop;
  return v_total;
end;
$$;

create or replace function private.bc_arcade_release_items(
  p_game_id uuid, p_winner_id uuid default null
) returns void
language plpgsql security definer set search_path = ''
as $$
declare
  v_stake public.bc_arcade_stakes%rowtype;
  v_recipient uuid;
begin
  for v_stake in
    select * from public.bc_arcade_stakes
    where game_id = p_game_id and settled_at is null order by id for update
  loop
    v_recipient := coalesce(p_winner_id, v_stake.owner_id);
    insert into public.inventory(
      user_id, item_name, quantity, catalog_item_id, gem_value,
      variant, image_url, deleted_at
    ) values (
      v_recipient, v_stake.item_name, 1, v_stake.catalog_item_id,
      v_stake.gem_value, v_stake.variant, v_stake.image_url, null
    )
    on conflict (user_id, item_name, (coalesce(variant, 'Normal'::text)))
    do update set
      quantity = public.inventory.quantity + 1,
      catalog_item_id = coalesce(public.inventory.catalog_item_id, excluded.catalog_item_id),
      gem_value = coalesce(public.inventory.gem_value, excluded.gem_value),
      image_url = coalesce(public.inventory.image_url, excluded.image_url),
      deleted_at = null;
    update public.bc_arcade_stakes
      set settled_to = v_recipient, settled_at = now() where id = v_stake.id;
  end loop;
end;
$$;

-- Digest bytes are rejection-sampled, avoiding modulo bias for six colors.
create or replace function private.bc_arcade_color(
  p_seed text, p_game_id uuid, p_client_seed text,
  p_round integer, p_die integer
) returns smallint
language plpgsql immutable strict set search_path = ''
as $$
declare
  v_hash bytea;
  v_index integer;
  v_byte integer;
begin
  v_hash := extensions.digest(
    convert_to(p_seed || ':' || p_game_id::text || ':' || p_client_seed || ':' ||
      p_round::text || ':' || p_die::text, 'UTF8'), 'sha256');
  for v_index in 0..31 loop
    v_byte := get_byte(v_hash, v_index);
    if v_byte < 252 then return (v_byte % 6 + 1)::smallint; end if;
  end loop;
  raise exception 'random_rejection_exhausted';
end;
$$;

create or replace function public.bc_arcade_create(
  p_request_id uuid,
  p_game_type text,
  p_gems bigint default 0,
  p_inventory_ids bigint[] default null,
  p_colors smallint[] default null,
  p_coin_side smallint default null
) returns public.bc_arcade_games
language plpgsql security definer set search_path = ''
as $$
declare
  v_uid uuid := auth.uid();
  v_profile public.profiles%rowtype;
  v_game public.bc_arcade_games%rowtype;
  v_seed text;
  v_hash text;
  v_bet_type text;
  v_value bigint;
  v_payload jsonb;
begin
  perform public.neondice_assert_can_play();
  if v_uid is null then raise exception 'not_authenticated'; end if;
  if not public.is_verified_player(v_uid) then raise exception 'verification_required'; end if;
  if p_request_id is null then raise exception 'request_id_required'; end if;
  if p_game_type is null or p_game_type not in ('coinflip','color_dice') then raise exception 'invalid_game_type'; end if;
  if p_game_type = 'coinflip' then
    if p_coin_side is null or p_coin_side not in (0,1) then raise exception 'choose_coin_side'; end if;
    if coalesce(array_length(p_colors,1),0) <> 0 then raise exception 'coinflip_has_no_colors'; end if;
  else
    if p_coin_side is not null then raise exception 'color_dice_has_no_coin_side'; end if;
    if coalesce(array_length(p_colors,1),0) <> 2
      or p_colors[1] is null or p_colors[2] is null
      or p_colors[1] not between 1 and 6 or p_colors[2] not between 1 and 6
      or p_colors[1] = p_colors[2] then
      raise exception 'choose_two_different_colors';
    end if;
  end if;
  if p_gems is null or p_gems < 0 or p_gems > 1000000000000000 then
    raise exception 'invalid_gem_stake';
  end if;
  if (p_gems > 0) = (coalesce(array_length(p_inventory_ids,1),0) > 0) then
    raise exception 'choose_gems_or_pets';
  end if;
  v_bet_type := case when p_gems > 0 then 'gem' else 'item' end;

  select * into v_profile from public.profiles where id = v_uid for update;
  if not found then raise exception 'profile_missing'; end if;
  v_payload := jsonb_build_object('game_type',p_game_type,'gems',p_gems,
    'inventory_ids',to_jsonb(coalesce(p_inventory_ids,'{}'::bigint[])),
    'colors',to_jsonb(p_colors),'coin_side',p_coin_side);
  select * into v_game from public.bc_arcade_games
    where creator_id=v_uid and request_id=p_request_id;
  if found then
    if v_game.request_payload<>v_payload then raise exception 'request_payload_mismatch'; end if;
    return v_game;
  end if;
  if v_bet_type = 'gem' and v_profile.gems < p_gems then
    raise exception 'insufficient_gems';
  end if;

  v_seed := encode(extensions.gen_random_bytes(32),'hex');
  v_hash := encode(extensions.digest(decode(v_seed,'hex'),'sha256'),'hex');
  insert into public.bc_arcade_games(
    game_type, bet_type, creator_id, creator_name, request_id, request_payload, gem_stake,
    creator_colors, creator_coin_side, server_seed_hash
  ) values (
    p_game_type, v_bet_type, v_uid,
    coalesce(nullif(v_profile.username,''),nullif(v_profile.roblox_username,''),'Player'),p_request_id,v_payload,
    p_gems, case when p_game_type='color_dice' then p_colors else null end,
    p_coin_side, v_hash
  ) returning * into v_game;
  insert into private.bc_arcade_seeds(game_id,server_seed) values(v_game.id,v_seed);

  if v_bet_type = 'gem' then
    update public.profiles
      set gems = gems - p_gems
      where id = v_uid and gems >= p_gems;
    if not found then raise exception 'insufficient_gems'; end if;
    insert into public.bc_arcade_ledger(game_id,user_id,delta,kind)
      values(v_game.id,v_uid,-p_gems,'stake_escrow');
  else
    v_value := private.bc_arcade_escrow_items(v_game.id,v_uid,p_inventory_ids);
    update public.bc_arcade_games set creator_item_value = v_value
      where id = v_game.id returning * into v_game;
  end if;
  return v_game;
end;
$$;

create or replace function public.bc_arcade_cancel(p_game_id uuid)
returns public.bc_arcade_games
language plpgsql security definer set search_path = ''
as $$
declare
  v_uid uuid := auth.uid();
  v_game public.bc_arcade_games%rowtype;
begin
  -- A signed-in creator may reclaim an unjoined stake even if later restricted.
  if v_uid is null then raise exception 'not_authenticated'; end if;
  select * into v_game from public.bc_arcade_games
    where id = p_game_id for update;
  if not found then raise exception 'game_not_found'; end if;
  if v_game.creator_id <> v_uid then raise exception 'not_creator'; end if;
  if v_game.status <> 'open' then raise exception 'game_not_open'; end if;
  if v_game.bet_type = 'gem' then
    update public.profiles set gems = gems + v_game.gem_stake where id = v_uid;
    insert into public.bc_arcade_ledger(game_id,user_id,delta,kind)
      values(v_game.id,v_uid,v_game.gem_stake,'cancel_refund');
  else
    perform private.bc_arcade_release_items(v_game.id,null);
  end if;
  update public.bc_arcade_games
    set status='cancelled', finished_at=clock_timestamp()
    where id=v_game.id returning * into v_game;
  return v_game;
end;
$$;

-- Join and settlement are one transaction. Repeating the RPC cannot pay twice.
create or replace function public.bc_arcade_join(
  p_game_id uuid,
  p_inventory_ids bigint[] default null,
  p_colors smallint[] default null,
  p_client_seed text default null
) returns public.bc_arcade_games
language plpgsql security definer set search_path = ''
as $$
declare
  v_uid uuid := auth.uid();
  v_game public.bc_arcade_games%rowtype;
  v_profile public.profiles%rowtype;
  v_seed text;
  v_client_seed text;
  v_owner uuid;
  v_lock_id uuid;
  v_value bigint;
  v_min bigint;
  v_max bigint;
  v_coin smallint;
  v_roll smallint;
  v_round integer;
  v_die integer;
  v_creator_hits integer;
  v_joiner_hits integer;
  v_dice jsonb;
  v_rolls jsonb := '[]'::jsonb;
  v_winner uuid;
  v_pot bigint;
  v_fee bigint := 0;
  v_payout bigint := 0;
  v_now timestamptz := clock_timestamp();
begin
  perform public.neondice_assert_can_play();
  if v_uid is null then raise exception 'not_authenticated'; end if;
  if not public.is_verified_player(v_uid) then raise exception 'verification_required'; end if;
  select * into v_game from public.bc_arcade_games
    where id = p_game_id for update;
  if not found then raise exception 'game_not_found'; end if;
  if v_game.status <> 'open' or v_game.joiner_id is not null then raise exception 'game_not_open'; end if;
  if v_game.creator_id = v_uid then raise exception 'cannot_join_own_game'; end if;
  if v_game.bet_type = 'gem' and coalesce(array_length(p_inventory_ids,1),0) <> 0 then
    raise exception 'gem_game_has_no_pets';
  end if;
  if v_game.bet_type = 'item' and coalesce(array_length(p_inventory_ids,1),0) = 0 then
    raise exception 'select_matching_pets';
  end if;
  if v_game.game_type = 'color_dice' then
    if coalesce(array_length(p_colors,1),0) <> 2
      or p_colors[1] is null or p_colors[2] is null
      or p_colors[1] not between 1 and 6 or p_colors[2] not between 1 and 6
      or p_colors[1] = p_colors[2]
      or p_colors[1] = any(v_game.creator_colors)
      or p_colors[2] = any(v_game.creator_colors) then
      raise exception 'choose_two_unclaimed_colors';
    end if;
  elsif coalesce(array_length(p_colors,1),0) <> 0 then
    raise exception 'coinflip_has_no_colors';
  end if;
  v_client_seed := coalesce(nullif(btrim(p_client_seed),''), v_uid::text);
  if length(v_client_seed) > 100 then raise exception 'client_seed_too_long'; end if;

  if v_game.bet_type = 'gem' then
    select nullif(btrim(value),'')::uuid into v_owner
      from public.platform_settings where key='owner_user_id' limit 1;
    if v_owner is null then raise exception 'owner_not_configured'; end if;
    for v_lock_id in
      select distinct x from unnest(array[v_game.creator_id,v_uid,v_owner]) x order by x
    loop
      perform 1 from public.profiles where id=v_lock_id for update;
      if not found then raise exception 'profile_missing'; end if;
    end loop;
  else
    select * into v_profile from public.profiles where id=v_uid for update;
    if not found then raise exception 'profile_missing'; end if;
  end if;
  select * into v_profile from public.profiles where id=v_uid;

  if v_game.bet_type = 'gem' then
    update public.profiles
      set gems=gems-v_game.gem_stake
      where id=v_uid and gems>=v_game.gem_stake;
    if not found then raise exception 'insufficient_gems'; end if;
    insert into public.bc_arcade_ledger(game_id,user_id,delta,kind)
      values(v_game.id,v_uid,-v_game.gem_stake,'stake_escrow');
  else
    v_value := private.bc_arcade_escrow_items(v_game.id,v_uid,p_inventory_ids);
    v_min := (v_game.creator_item_value * 95 + 99) / 100;
    v_max := (v_game.creator_item_value * 110) / 100;
    if v_value < v_min or v_value > v_max then
      raise exception 'pet_value_out_of_range_%_%',v_min,v_max;
    end if;
  end if;

  select server_seed into v_seed from private.bc_arcade_seeds
    where game_id=v_game.id for update;
  if not found then raise exception 'game_seed_missing'; end if;
  if encode(extensions.digest(decode(v_seed,'hex'),'sha256'),'hex')
     <> v_game.server_seed_hash then raise exception 'game_seed_mismatch'; end if;

  if v_game.game_type = 'coinflip' then
    v_coin := (get_byte(extensions.digest(
      convert_to(v_seed || ':' || v_game.id::text || ':' || v_client_seed || ':coin','UTF8'),
      'sha256'),0) % 2)::smallint;
    v_winner := case when v_coin = v_game.creator_coin_side
      then v_game.creator_id else v_uid end;
    v_rolls := jsonb_build_array(jsonb_build_object('coin',v_coin));
  else
    for v_round in 1..32 loop
      v_dice := '[]'::jsonb;
      v_creator_hits := 0;
      v_joiner_hits := 0;
      for v_die in 1..4 loop
        v_roll := private.bc_arcade_color(v_seed,v_game.id,v_client_seed,v_round,v_die);
        v_dice := v_dice || to_jsonb(v_roll);
        if v_roll = any(v_game.creator_colors) then v_creator_hits := v_creator_hits+1; end if;
        if v_roll = any(p_colors) then v_joiner_hits := v_joiner_hits+1; end if;
      end loop;
      v_rolls := v_rolls || jsonb_build_array(jsonb_build_object(
        'dice',v_dice,'creator_hits',v_creator_hits,'joiner_hits',v_joiner_hits));
      if v_creator_hits <> v_joiner_hits then
        v_winner := case when v_creator_hits > v_joiner_hits
          then v_game.creator_id else v_uid end;
        exit;
      end if;
    end loop;
  end if;

  if v_winner is null then
    if v_game.bet_type = 'gem' then
      update public.profiles set gems=gems+v_game.gem_stake
        where id=v_game.creator_id;
      update public.profiles set gems=gems+v_game.gem_stake
        where id=v_uid;
      insert into public.bc_arcade_ledger(game_id,user_id,delta,kind)
        values(v_game.id,v_game.creator_id,v_game.gem_stake,'draw_refund'),
              (v_game.id,v_uid,v_game.gem_stake,'draw_refund');
    else
      perform private.bc_arcade_release_items(v_game.id,null);
    end if;
  elsif v_game.bet_type = 'gem' then
    v_pot := v_game.gem_stake * 2;
    v_fee := v_pot * 5 / 100;
    v_payout := v_pot - v_fee;
    update public.profiles set gems=gems+v_payout where id=v_winner;
    insert into public.bc_arcade_ledger(game_id,user_id,delta,kind)
      values(v_game.id,v_winner,v_payout,'winner_payout');
    if v_fee > 0 then
      update public.profiles set gems=gems+v_fee where id=v_owner;
      insert into public.bc_arcade_ledger(game_id,user_id,delta,kind)
        values(v_game.id,v_owner,v_fee,'owner_fee');
    end if;
  else
    perform private.bc_arcade_release_items(v_game.id,v_winner);
  end if;

  update public.profiles
    set games_played=games_played+1,
        wagered_gems=wagered_gems+case when v_winner is not null and v_game.bet_type='gem' then v_game.gem_stake else 0 end,
        games_won=games_won+case when id=v_winner then 1 else 0 end
    where id in (v_game.creator_id,v_uid);

  update public.bc_arcade_games set
    status='finished', joiner_id=v_uid,
    joiner_name=coalesce(nullif(v_profile.username,''),nullif(v_profile.roblox_username,''),'Player'),
    joiner_colors=case when game_type='color_dice' then p_colors else null end,
    joiner_item_value=coalesce(v_value,0),
    client_seed=v_client_seed,
    revealed_server_seed=v_seed,
    result_rolls=v_rolls,
    winner_id=v_winner,
    fee_gems=v_fee,
    payout_gems=v_payout,
    joined_at=v_now, finished_at=clock_timestamp()
    where id=v_game.id returning * into v_game;
  return v_game;
end;
$$;

revoke all on function private.bc_arcade_escrow_items(uuid,uuid,bigint[]),
  private.bc_arcade_release_items(uuid,uuid),
  private.bc_arcade_color(text,uuid,text,integer,integer)
  from public, anon, authenticated;
revoke all on function public.bc_arcade_create(uuid,text,bigint,bigint[],smallint[],smallint),
  public.bc_arcade_join(uuid,bigint[],smallint[],text),
  public.bc_arcade_cancel(uuid)
  from public, anon, authenticated;
grant execute on function public.bc_arcade_create(uuid,text,bigint,bigint[],smallint[],smallint),
  public.bc_arcade_join(uuid,bigint[],smallint[],text),
  public.bc_arcade_cancel(uuid)
  to authenticated;
