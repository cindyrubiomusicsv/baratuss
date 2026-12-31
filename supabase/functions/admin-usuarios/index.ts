// ============================================================
// admin-usuarios — gestión de cuentas de trabajo (solo admin)
//   listar        → cuentas con rol de panel
//   crear         → cuenta nueva (Auth Admin) + rol + cambio de clave forzado
//   cambiar_role  → asignar un rol (lista cerrada)
//   activar       → activar / desactivar
//   reset_clave   → forzar cambio de contraseña al siguiente ingreso
// Nunca toca las cuentas de administración fijas.
// ============================================================
import { createClient } from 'https://esm.sh/@supabase/supabase-js@2';

const SB_URL = Deno.env.get('SUPABASE_URL')!;
const SR = Deno.env.get('SB_SERVICE_ROLE_KEY') || Deno.env.get('SUPABASE_SERVICE_ROLE_KEY')!;
const ANON = Deno.env.get('SUPABASE_ANON_KEY')!;

const CORS = {
  'Access-Control-Allow-Origin': '*',
  'Access-Control-Allow-Headers': 'authorization, x-client-info, apikey, content-type',
  'Access-Control-Allow-Methods': 'POST, OPTIONS'
};

const json = (b: unknown, s = 200) =>
  new Response(JSON.stringify(b), { status: s, headers: { ...CORS, 'Content-Type': 'application/json' } });

const ADMINS_FIJOS = ['baratusses@gmail.com', 'cindyrubiomusic@gmail.com'];

const ROLES_VALIDOS = [
  'admin', 'operador', 'vendedor', 'cajero', 'bodeguero',
  'transportista', 'contador', 'community_manager', 'cliente'
];

Deno.serve(async (req) => {
  if (req.method === 'OPTIONS') return new Response('ok', { headers: CORS });
  if (req.method !== 'POST') return json({ ok: false, error: 'metodo' }, 405);

  const token = (req.headers.get('Authorization') || '').replace(/^Bearer\s+/i, '').trim();
  if (!token) return json({ ok: false, error: 'sin_sesion' }, 401);

  const admin = createClient(SB_URL, SR, { auth: { persistSession: false } });
  const quien = createClient(SB_URL, ANON, { global: { headers: { Authorization: 'Bearer ' + token } } });

  const { data: usr, error: eUsr } = await quien.auth.getUser(token);
  if (eUsr || !usr?.user) return json({ ok: false, error: 'sesion_invalida' }, 401);

  const { data: perfil } = await admin.from('profiles')
    .select('id,email,is_admin,role').eq('id', usr.user.id).maybeSingle();
  const esAdmin = !!perfil?.is_admin || ADMINS_FIJOS.includes(String(perfil?.email || '').toLowerCase());
  if (!esAdmin) return json({ ok: false, error: 'solo_admin' }, 403);

  let cuerpo: any = {};
  try { cuerpo = await req.json(); } catch { cuerpo = {}; }
  const accion = String(cuerpo.accion || '');

  // ---------- LISTAR (staff con rol) ----------
  if (accion === 'listar') {
    const { data: perfiles } = await admin.from('profiles')
      .select('id,name,email,phone,role,is_admin,active,must_change_password,created_at')
      .order('created_at', { ascending: true });
    const usuarios = (perfiles || []).map((p: any) => ({
      id: p.id,
      nombre: p.name || '',
      correo: p.email || '',
      telefono: p.phone || '',
      rol: p.role || 'cliente',
      admin: !!p.is_admin,
      estado: p.active === false ? 'inactivo' : (p.must_change_password ? 'pendiente-cambio-clave' : 'activo'),
      must_change_password: !!p.must_change_password,
      alta: p.created_at
    }));
    return json({ ok: true, usuarios });
  }

  // ---------- CREAR ----------
  if (accion === 'crear') {
    const nombre = String(cuerpo.nombre || '').trim();
    const correo = String(cuerpo.correo || '').trim().toLowerCase();
    const clave = String(cuerpo.clave || '');
    const rol = String(cuerpo.rol || '');

    if (!nombre || !correo) return json({ ok: false, error: 'faltan_datos', mensaje: 'Falta el nombre o el correo.' }, 400);
    if (!/^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(correo)) return json({ ok: false, error: 'correo_invalido', mensaje: 'El correo no es válido.' }, 400);
    if (clave.length < 8) return json({ ok: false, error: 'clave_corta', mensaje: 'La contraseña temporal debe tener al menos 8 caracteres.' }, 400);
    if (!ROLES_VALIDOS.includes(rol) || rol === 'cliente') return json({ ok: false, error: 'rol_invalido', mensaje: 'Rol inválido para una cuenta de trabajo.' }, 400);

    // ya existe?
    const { data: duplicado } = await admin.auth.admin.listUsers({ page: 1, perPage: 1000 });
    const existe = (duplicado?.users || []).find((u: any) => String(u.email || '').toLowerCase() === correo);
    if (existe) return json({ ok: false, error: 'ya_existe', mensaje: 'Ya existe una cuenta con ese correo.' }, 409);

    // 1) crear el usuario de Auth (contraseña temporal)
    const { data: nuevo, error: eCreate } = await admin.auth.admin.createUser({
      email: correo,
      password: clave,
      email_confirm: true,
      user_metadata: { name: nombre, role: rol, admin_created: 'true' }
    });
    if (eCreate) return json({ ok: false, error: eCreate.message, mensaje: 'No se pudo crear la cuenta: ' + eCreate.message }, 400);

    // 2) asegurar el perfil en profiles con el rol
    const { data: yaPerfil } = await admin.from('profiles').select('id').eq('id', nuevo.user!.id).maybeSingle();
    if (!yaPerfil) {
      await admin.from('profiles').insert({
        id: nuevo.user!.id, name: nombre, email: correo,
        role: rol, must_change_password: true, active: true, is_admin: false
      });
    } else {
      await admin.from('profiles').update({
        name: nombre, email: correo, role: rol, must_change_password: true, active: true
      }).eq('id', nuevo.user!.id);
    }

    return json({
      ok: true,
      usuario: { id: nuevo.user!.id, nombre, correo, rol, estado: 'pendiente-cambio-clave' }
    });
  }

  // ---------- CAMBIAR ROL ----------
  if (accion === 'cambiar_role') {
    const id = String(cuerpo.id || '');
    const rol = String(cuerpo.rol || '');
    if (!id || !ROLES_VALIDOS.includes(rol)) return json({ ok: false, error: 'rol_invalido', mensaje: 'Rol inválido.' }, 400);
    const { data: objetivo } = await admin.from('profiles').select('email').eq('id', id).maybeSingle();
    if (objetivo && ADMINS_FIJOS.includes(String(objetivo.email || '').toLowerCase()) && rol !== 'admin') {
      return json({ ok: false, error: 'no_degradar_admin', mensaje: 'No se puede quitar el rol de administradora a esa cuenta.' }, 403);
    }
    const { error } = await admin.from('profiles').update({ role: rol, updated_at: new Date().toISOString() }).eq('id', id);
    if (error) return json({ ok: false, error: error.message }, 400);
    return json({ ok: true });
  }

  // ---------- ACTIVAR / DESACTIVAR ----------
  if (accion === 'activar') {
    const id = String(cuerpo.id || '');
    const activo = cuerpo.activo !== false;
    if (!id) return json({ ok: false, error: 'falta_id' }, 400);
    const { data: objetivo } = await admin.from('profiles').select('email,is_admin').eq('id', id).maybeSingle();
    if (objetivo?.is_admin && !activo) {
      return json({ ok: false, error: 'no_desactivar_admin', mensaje: 'No se puede desactivar una cuenta de administración.' }, 403);
    }
    const { error } = await admin.from('profiles').update({ active: activo, updated_at: new Date().toISOString() }).eq('id', id);
    if (error) return json({ ok: false, error: error.message }, 400);

    /* Bloqueo real de acceso: el usuario desactivado no puede entrar. */
    const { data: usuarios } = await admin.auth.admin.getUserById(id);
    if (usuarios?.user) {
      await admin.auth.admin.updateUserById(id, { ban_duration: activo ? 'none' : '876000h' });
    }
    return json({ ok: true });
  }

  // ---------- FORZAR CAMBIO DE CLAVE ----------
  if (accion === 'reset_clave') {
    const id = String(cuerpo.id || '');
    if (!id) return json({ ok: false, error: 'falta_id' }, 400);
    const { error } = await admin.from('profiles').update({ must_change_password: true, updated_at: new Date().toISOString() }).eq('id', id);
    if (error) return json({ ok: false, error: error.message }, 400);
    return json({ ok: true });
  }

  return json({ ok: false, error: 'accion_desconocida' }, 400);
});
