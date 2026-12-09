-- galera.fit: cole tudo isto no Supabase em SQL Editor > New query > Run

-- 1) Tabela única de dados do app
create table if not exists public.docs (
  path text primary key,
  col text not null,
  id text not null,
  owner uuid not null default auth.uid() references auth.users(id) on delete cascade,
  data jsonb not null default '{}'::jsonb,
  updated_at timestamptz not null default now()
);
create index if not exists docs_col_idx on public.docs(col);
alter table public.docs enable row level security;

-- 2) Funções de ajuda (rodam com permissão do sistema para evitar laço nas regras)
create or replace function public.gf_my_groups() returns text[]
language sql stable security definer set search_path = public as $$
  select coalesce(array(select jsonb_array_elements_text(data->'gs') from docs where path = 'gm/' || auth.uid()::text), '{}')
$$;
create or replace function public.gf_groups_of(u uuid) returns text[]
language sql stable security definer set search_path = public as $$
  select coalesce(array(select jsonb_array_elements_text(data->'gs') from docs where path = 'gm/' || u::text), '{}')
$$;
create or replace function public.gf_is_pub(u uuid) returns boolean
language sql stable security definer set search_path = public as $$
  select coalesce((select (data->>'pub')::boolean from docs where path = 'profiles/' || u::text), false)
$$;
create or replace function public.gf_shares(u uuid) returns boolean
language sql stable security definer set search_path = public as $$
  select public.gf_my_groups() && public.gf_groups_of(u)
$$;

-- 3) Quem pode ler
drop policy if exists gf_read on public.docs;
create policy gf_read on public.docs for select to authenticated using (
  owner = auth.uid()
  or (col = 'groups' and id = any(public.gf_my_groups()))
  or (col = 'gm' and public.gf_shares(owner))
  or col = 'rx'
  or col like 'cm/%/c'
  or (col = 'profiles' and (public.gf_is_pub(owner) or public.gf_shares(owner)))
  or (col = 'ck' and (public.gf_is_pub(owner) or public.gf_shares(owner)))
  or (col like 'posts/%/p' and (
        ((data->>'pub')::boolean is true and public.gf_is_pub(owner))
        or exists (select 1 from jsonb_array_elements_text(coalesce(data->'gs','[]'::jsonb)) g where g = any(public.gf_my_groups()))
     ))
);

-- 3b) Grupos privados: quem tem o link de convite vê só nome, emoji e descrição
create or replace function public.gf_group_preview(gid text) returns jsonb
language sql stable security definer set search_path = public as $$
  select jsonb_build_object('name', data->>'name', 'emoji', data->>'emoji', 'desc', data->>'desc', 'color', data->>'color')
  from docs where path = 'groups/' || gid
$$;
revoke all on function public.gf_group_preview(text) from public, anon;
grant execute on function public.gf_group_preview(text) to authenticated;

-- 4) Quem pode criar, mudar e apagar (cada uma só o que é seu; grupos qualquer uma do app)
drop policy if exists gf_insert on public.docs;
create policy gf_insert on public.docs for insert to authenticated with check (
  owner = auth.uid() and (
    col = 'groups'
    or split_part(path, '/', 2) = auth.uid()::text
    or (path like 'data/users/%' and split_part(path, '/', 3) = auth.uid()::text)
  )
);
drop policy if exists gf_update on public.docs;
create policy gf_update on public.docs for update to authenticated
  using (owner = auth.uid() or (col = 'groups' and id = any(public.gf_my_groups())))
  with check (owner = auth.uid() or (col = 'groups' and id = any(public.gf_my_groups())));
drop policy if exists gf_delete on public.docs;
create policy gf_delete on public.docs for delete to authenticated using (owner = auth.uid());

-- 5) Fotos: "media" (feed e perfil, pública) e "privado" (fotos de progresso, só a dona)
insert into storage.buckets (id, name, public) values ('media', 'media', true) on conflict (id) do nothing;
insert into storage.buckets (id, name, public) values ('privado', 'privado', false) on conflict (id) do nothing;

drop policy if exists gf_media_up on storage.objects;
create policy gf_media_up on storage.objects for insert to authenticated
  with check (bucket_id in ('media', 'privado') and (storage.foldername(name))[1] = auth.uid()::text);
drop policy if exists gf_media_del on storage.objects;
create policy gf_media_del on storage.objects for delete to authenticated
  using (bucket_id in ('media', 'privado') and (storage.foldername(name))[1] = auth.uid()::text);
drop policy if exists gf_priv_read on storage.objects;
create policy gf_priv_read on storage.objects for select to authenticated
  using (bucket_id = 'privado' and (storage.foldername(name))[1] = auth.uid()::text);

grant select, insert, update, delete on public.docs to authenticated;

-- 6) Atualiza a API para enxergar a tabela nova
notify pgrst, 'reload schema';
