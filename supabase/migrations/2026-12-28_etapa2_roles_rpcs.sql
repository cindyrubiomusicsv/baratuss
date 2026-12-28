-- ========================================================================
-- BARATUSS — Etapa 2 · Backend de roles (RPCs de gestión de staff)
-- Fecha: 2026-12-28 · parte del plan roles/permisos (copia de compratelosv)
--
-- Problema: el panel ya tiene permisos granulares (Store.can), pero no hay
-- capa de cuentas reales por rol: el login siempre setea role='admin' y no
-- hay forma de asignar/leer el rol de un empleado.
--
-- Solución (aditiva; no toca datos ni quita nada):
--   1) perfil_panel()       -> dice QUIÉN es el que entró (rol, estado,
--                              si debe cambiar clave, nombre, correo).
--   2) admin_list_users()   -> lista de cuentas (admin ve todo).
--   3) admin_set_role()     -> cambia el rol de un usuario (lista cerrada).
--   4) admin_set_active()   -> activa/desactiva un usuario sin borrarlo.
--   5) admin_set_must_change_password() -> fuerza cambio de contraseña.
--
-- TODAS validan is_admin() internamente (SECURITY DEFINER, sin recursión).
-- La creación de cuentas (correo+clave temporal) NO es SQL: es Auth Admin
-- API, va como edge function en la Etapa 4 (pantalla Usuarios).
-- ========================================================================

-- ROLES válidos (espejo del CHECK constraint de profiles)
-- Lee el rol propio; si no hay sesión, devuelve null.

-- ---------- 1) Perfil de la persona autenticada ----------
create or replace function public.perfil_panel()
returns table (
  id uuid,
  name text,
  email text,
  role text,
  is_admin boolean,
  active boolean,
  must_change_password boolean
)
language sql
security definer
set search_path = public
stable
as $$
  select p.id, p.name, p.email, p.role, p.is_admin, p.active, p.must_change_password
  from public.profiles p
  where p.id = auth.uid()
  limit 1;
$$;

revoke all on function public.perfil_panel() from public;
grant execute on function public.perfil_panel() to authenticated;

-- ---------- 2) Lista de usuarios (solo admin) ----------
create or replace function public.admin_list_users()
returns table (
  id uuid,
  name text,
  email text,
  phone text,
  dui text,
  role text,
  is_admin boolean,
  active boolean,
  must_change_password boolean,
  created_at timestamptz
)
language plpgsql
security definer
set search_path = public
as $$
begin
  if not public.is_admin() then
    raise exception 'no_autorizado' using errcode = '42501';
  end if;
  return query
    select p.id, p.name, p.email, p.phone, p.dui, p.role, p.is_admin,
           p.active, p.must_change_password, p.created_at
    from public.profiles p
    order by p.created_at asc;
end;
$$;

revoke all on function public.admin_list_users() from public;
grant execute on function public.admin_list_users() to authenticated;

-- ---------- 3) Cambiar rol (solo admin, lista cerrada) ----------
create or replace function public.admin_set_role(
  p_user_id uuid,
  p_role text
)
returns void
language plpgsql
security definer
set search_path = public
as $$
begin
  if not public.is_admin() then
    raise exception 'no_autorizado' using errcode = '42501';
  end if;
  if p_role not in ('admin','operador','vendedor','cajero','bodeguero',
                    'transportista','contador','community_manager','cliente') then
    raise exception 'rol_invalido' using errcode = '22000';
  end if;
  update public.profiles
     set role = p_role, updated_at = now()
   where id = p_user_id;
  if not found then
    raise exception 'usuario_no_existe' using errcode = '02000';
  end if;
end;
$$;

revoke all on function public.admin_set_role(uuid, text) from public;
grant execute on function public.admin_set_role(uuid, text) to authenticated;

-- ---------- 4) Activar/desactivar (solo admin) ----------
create or replace function public.admin_set_active(
  p_user_id uuid,
  p_active boolean
)
returns void
language plpgsql
security definer
set search_path = public
as $$
begin
  if not public.is_admin() then
    raise exception 'no_autorizado' using errcode = '42501';
  end if;
  update public.profiles
     set active = p_active, updated_at = now()
   where id = p_user_id;
  if not found then
    raise exception 'usuario_no_existe' using errcode = '02000';
  end if;
end;
$$;

revoke all on function public.admin_set_active(uuid, boolean) from public;
grant execute on function public.admin_set_active(uuid, boolean) to authenticated;

-- ---------- 5) Forzar cambio de contraseña (solo admin) ----------
create or replace function public.admin_set_must_change_password(
  p_user_id uuid,
  p_flag boolean
)
returns void
language plpgsql
security definer
set search_path = public
as $$
begin
  if not public.is_admin() then
    raise exception 'no_autorizado' using errcode = '42501';
  end if;
  update public.profiles
     set must_change_password = p_flag, updated_at = now()
   where id = p_user_id;
  if not found then
    raise exception 'usuario_no_existe' using errcode = '02000';
  end if;
end;
$$;

revoke all on function public.admin_set_must_change_password(uuid, boolean) from public;
grant execute on function public.admin_set_must_change_password(uuid, boolean) to authenticated;

-- ---------- 6) El usuario cambia su propia contraseña temporal ----------
-- Marca must_change_password = false tras un cambio exitoso. La validación
-- de la clave real la hace Supabase Auth; esto solo limpia el flag.
create or replace function public.self_clear_must_change_password()
returns void
language plpgsql
security definer
set search_path = public
as $$
begin
  update public.profiles
     set must_change_password = false, updated_at = now()
   where id = auth.uid();
end;
$$;

revoke all on function public.self_clear_must_change_password() from public;
grant execute on function public.self_clear_must_change_password() to authenticated;
