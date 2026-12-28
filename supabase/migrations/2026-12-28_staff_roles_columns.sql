-- ============================================================
-- Etapa 1: modelo de datos para roles/permisos por cuenta
-- ------------------------------------------------------------
-- Agrega a profiles las columnas de staff SIN tocar lo existente:
--   role                -> texto, default 'cliente' (sin panel)
--   must_change_password-> bool, para forzar cambio de clave
--   active              -> bool, desactivar un empleado sin borrarlo
-- Se conserva is_admin (admin total). Es aditiva: no borra columnas.
-- ============================================================

-- 1) columna role (default seguro: 'cliente' = sin acceso al panel)
do $$
begin
  if not exists (
    select 1 from information_schema.columns
    where table_schema='public' and table_name='profiles' and column_name='role'
  ) then
    alter table public.profiles
      add column role text not null default 'cliente';
  end if;
end $$;

-- 2) must_change_password (contraseña temporal -> forzar cambio al entrar)
do $$
begin
  if not exists (
    select 1 from information_schema.columns
    where table_schema='public' and table_name='profiles' and column_name='must_change_password'
  ) then
    alter table public.profiles
      add column must_change_password boolean not null default false;
  end if;
end $$;

-- 3) active (desactivar empleado sin borrar la cuenta)
do $$
begin
  if not exists (
    select 1 from information_schema.columns
    where table_schema='public' and table_name='profiles' and column_name='active'
  ) then
    alter table public.profiles
      add column active boolean not null default true;
  end if;
end $$;

-- ============================================================
-- CHECK de rol: valores cerrados (los 8 roles + cliente)
-- Sin lista fija, un typo en role deja un rol fantasma sin permiso.
-- ============================================================
do $$
begin
  if not exists (
    select 1 from pg_constraint
    where conname = 'profiles_role_check' and conrelid = 'public.profiles'::regclass
  ) then
    alter table public.profiles
      add constraint profiles_role_check check (
        role in ('admin','operador','vendedor','cajero','bodeguero',
                 'transportista','contador','community_manager','cliente')
      );
  end if;
end $$;

-- ============================================================
-- Seed de seguridad: la dueña (admin total de hoy) queda role='admin'.
-- No toca is_admin ni nada más; solo alinea role con su estatus actual.
-- ============================================================
update public.profiles
   set role = 'admin'
 where is_admin = true
   and (role is null or role = 'cliente');
