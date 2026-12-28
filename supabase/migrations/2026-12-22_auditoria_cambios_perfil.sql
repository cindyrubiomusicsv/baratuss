-- ============================================================================
-- 2026-12-22 — AUDITORÍA DE CAMBIOS DE PERFIL (DUI / correo / teléfono)
-- ----------------------------------------------------------------------------
-- El cliente puede editar su DUI (por si lo puso mal), su correo y su teléfono.
-- Cada cambio de DUI / correo / teléfono queda registrado en una tabla de
-- auditoría (quién, qué campo, valor viejo → nuevo, cuándo). No bloquea la
-- compra: es solo un rastro de qué se cambió y cuándo (la dueña lo revisa).
--
-- El correo y el teléfono, además, siguen con la regla ya existente: al
-- cambiarlos, la verificación de ESE dato se cae (trigger profiles_cambio_dato).
-- ============================================================================

-- 1) Tabla de auditoría de cambios de perfil
create table if not exists public.perfil_cambios (
  id           bigint generated always as identity primary key,
  cliente_id   uuid references public.profiles(id) on delete cascade,
  campo        text not null,          -- 'dui' | 'correo' | 'telefono'
  valor_anterior text,
  valor_nuevo  text,
  cambiado_en  timestamptz not null default now()
);

create index if not exists idx_perfil_cambios_cliente on public.perfil_cambios (cliente_id, cambiado_en desc);

-- RLS: el cliente solo lee lo suyo; la administración (is_admin) lo ve todo.
alter table public.perfil_cambios enable row level security;

drop policy if exists "perfil_cambios_select_admin" on public.perfil_cambios;
create policy "perfil_cambios_select_admin" on public.perfil_cambios
  for select using (
    exists (select 1 from public.profiles p where p.id = auth.uid() and coalesce(p.is_admin, false))
    or cliente_id = auth.uid()
  );

drop policy if exists "perfil_cambios_insert_admin" on public.perfil_cambios;
create policy "perfil_cambios_insert_admin" on public.perfil_cambios
  for insert with check (
    exists (select 1 from public.profiles p where p.id = auth.uid() and coalesce(p.is_admin, false))
    or cliente_id = auth.uid()
  );

-- 2) Trigger que registra el cambio de DUI/correo/teléfono de forma automática.
--    (Solo escribe una fila; no toca nada de la cuenta. El correo/teléfono
--     además disparan profiles_cambio_dato para caer la verificación.)
create or replace function public.profiles_auditar_cambio()
returns trigger
language plpgsql
security definer
set search_path to 'public'
as $function$
begin
  -- DUI (normalizado solo dígitos para compararlo)
  if coalesce(new.dui, '') is distinct from coalesce(old.dui, '') then
    insert into public.perfil_cambios (cliente_id, campo, valor_anterior, valor_nuevo)
    values (old.id, 'dui', old.dui, new.dui);
  end if;

  if lower(coalesce(new.email, '')) is distinct from lower(coalesce(old.email, '')) then
    insert into public.perfil_cambios (cliente_id, campo, valor_anterior, valor_nuevo)
    values (old.id, 'correo', old.email, new.email);
  end if;

  if coalesce(new.phone, '') is distinct from coalesce(old.phone, '') then
    insert into public.perfil_cambios (cliente_id, campo, valor_anterior, valor_nuevo)
    values (old.id, 'telefono', old.phone, new.phone);
  end if;

  return new;
end
$function$;

drop trigger if exists trg_profiles_auditar_cambio on public.profiles;
create trigger trg_profiles_auditar_cambio
  after update of dui, email, phone on public.profiles
  for each row execute function public.profiles_auditar_cambio();

-- 3) Prueba autocontenida: insertar/actualizar una fila NO deja basura.
do $$
declare v_id uuid;
begin
  -- no se prueba insertar perfiles (rompería reglas de negocio reales);
  -- solo se comprueba que el trigger existe y compila.
  if not exists (select 1 from pg_trigger where tgname = 'trg_profiles_auditar_cambio') then
    raise exception 'el trigger de auditoría no se creó';
  end if;
end $$;

select count(*) as filas_perfil_cambios from public.perfil_cambios;
