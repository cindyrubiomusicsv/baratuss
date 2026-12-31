-- ========================================================================
-- BARATUSS — Eximir la creación de EMPLEADOS del candado de verificación
--
-- El trigger `auth_usuario_sin_verificar()` exige correo Y teléfono ya
-- verificados en `verif_datos` al crear una cuenta (regla del registro de
-- cliente: nadie se registra sin confirmar antes). Pero un EMPLEADO lo crea
-- la admin desde el panel (edge admin-usuarios) y no pasa por ese preregistro:
-- no tiene verif_datos previo, así que el createUser reventaba con
-- "Database error creating new user".
--
-- Solución: la edge marca el usuario con user_metadata.admin_created='true';
-- el trigger exime esas creaciones. Los clientes siguen igual (sin el flag,
-- siguen exigiendo verificación previa).
-- ========================================================================

create or replace function public.auth_usuario_sin_verificar()
returns trigger
language plpgsql
security definer
set search_path = public
as $$
declare
  v_rol text;
  v_correo text;
  tel_raw text;
  tel8 text;
  hay_correo boolean;
  hay_tel boolean;
begin
  -- Empleados creados desde el panel: eximidos del candado de verificación.
  if coalesce(new.raw_user_meta_data ->> 'admin_created', '') = 'true' then
    return new;
  end if;

  -- La administración crea cuentas a mano (panel/dashboard): exenta
  begin
    v_rol := coalesce(current_setting('request.jwt.claims', true)::jsonb ->> 'role', '');
  exception when others then
    v_rol := '';
  end;
  if v_rol = 'service_role' or session_user in ('postgres', 'supabase_admin') then
    return new;
  end if;

  v_correo := lower(trim(coalesce(new.email, '')));
  tel_raw  := regexp_replace(coalesce(new.raw_user_meta_data ->> 'phone', ''), '\D', '', 'g');
  tel8     := right(tel_raw, 8);

  select exists (
    select 1 from public.verif_datos v
     where v.tipo = 'correo' and v.revocado_en is null and lower(v.dato) = v_correo
  ) into hay_correo;

  select exists (
    select 1 from public.verif_datos v
     where v.tipo = 'telefono' and v.revocado_en is null
       and right(regexp_replace(v.dato, '\D', '', 'g'), 8) = tel8
       and length(tel8) = 8
  ) into hay_tel;

  if not hay_correo or not hay_tel then
    raise exception 'cuenta_sin_confirmar: confirmá tu correo y tu WhatsApp antes de crear la cuenta';
  end if;

  return new;
end
$$;
